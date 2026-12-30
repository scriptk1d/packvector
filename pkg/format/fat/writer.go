// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package fat

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	fatSectorSize       = 512
	fatHybridSpoolLimit = 16 << 20
	fat16MinClusters    = 4096
	fat16MaxClusters    = 65520
	fat16RootEntries    = 512
	fat32MinClusters    = 65536
	fat32TargetMaxClus  = 262144
)

func newFATWriter(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("fat: output writer is nil")
	}
	return &fatWriter{
		ctx: ctx,
		out: w,
		now: time.Now().UTC(),
		root: &fatNode{
			isDir:    true,
			mode:     fs.ModeDir | 0o755,
			children: make(map[string]*fatNode),
		},
	}, nil
}

const fatSpoolSlabSize = 512 << 10

var (
	fatSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, fatSpoolSlabSize)
			return &b
		},
	}
	fatZeroBuf [64 << 10]byte
)

type fatSpool struct {
	slabs    [fatHybridSpoolLimit / fatSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *fatSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-fat-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(fatSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		fatSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *fatSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > fatHybridSpoolLimit {
		if err := s.spillToFile(); err != nil {
			return 0, err
		}
	}
	if s.spilled {
		n, err := s.tmp.Write(p)
		s.size += int64(n)
		return n, err
	}
	written := 0
	for written < len(p) {
		slabIdx := int(s.size / fatSpoolSlabSize)
		slabOff := int(s.size % fatSpoolSlabSize)
		if slabIdx >= len(s.slabs) {
			if err := s.spillToFile(); err != nil {
				return written, err
			}
			n, err := s.tmp.Write(p[written:])
			s.size += int64(n)
			return written + n, err
		}
		ptr := s.slabs[slabIdx]
		if ptr == nil {
			ptr = fatSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

type fatSpoolCursor struct {
	s   *fatSpool
	off int64
	buf []byte
}

func (s *fatSpool) openCursor() (*fatSpoolCursor, error) {
	var buf []byte
	if s.spilled {
		if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		buf = vfs.GetLargeBuf()
	}
	return &fatSpoolCursor{s: s, buf: buf}, nil
}

func (c *fatSpoolCursor) close() {
	if c.buf != nil {
		vfs.PutLargeBuf(c.buf)
		c.buf = nil
	}
}

func (c *fatSpoolCursor) skip(n int64) error {
	if n <= 0 {
		return nil
	}
	c.off += n
	if c.s.spilled {
		_, err := c.s.tmp.Seek(n, io.SeekCurrent)
		return err
	}
	return nil
}

func (c *fatSpoolCursor) copyTo(dst io.Writer, n int64) error {
	if n <= 0 {
		return nil
	}
	if !c.s.spilled {
		rem := n
		for rem > 0 {
			slabIdx := int(c.off / fatSpoolSlabSize)
			slabOff := int(c.off % fatSpoolSlabSize)
			take := int(min(rem, int64(fatSpoolSlabSize-slabOff)))
			if _, err := dst.Write((*c.s.slabs[slabIdx])[slabOff : slabOff+take]); err != nil {
				return err
			}
			c.off += int64(take)
			rem -= int64(take)
		}
		return nil
	}
	rem := n
	for rem > 0 {
		want := int(min(rem, int64(len(c.buf))))
		nr, rErr := c.s.tmp.Read(c.buf[:want])
		if nr > 0 {
			if _, wErr := dst.Write(c.buf[:nr]); wErr != nil {
				return wErr
			}
			c.off += int64(nr)
			rem -= int64(nr)
		}
		if rErr != nil {
			if rErr == io.EOF && rem == 0 {
				return nil
			}
			return rErr
		}
	}
	return nil
}

func (s *fatSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			fatSlabPool.Put(s.slabs[i])
			s.slabs[i] = nil
		}
	}
	s.numSlabs = 0
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type fatNode struct {
	name         string
	isDir        bool
	mode         fs.FileMode
	modTime      time.Time
	size         int64
	superseded   bool
	children     map[string]*fatNode
	order        []string
	parent       *fatNode
	sfn          [11]byte
	firstCluster uint32
	clusterCount uint32
	dirBytes     []byte
}

type fatWriter struct {
	ctx       context.Context
	out       io.Writer
	comment   string
	now       time.Time
	spool     fatSpool
	root      *fatNode
	fileOrder []*fatNode
	mu        sync.Mutex
	closed    bool
	active    bool
}

func (fw *fatWriter) SetComment(comment string) error {
	fw.mu.Lock()
	fw.comment = strings.TrimSpace(comment)
	fw.mu.Unlock()
	return nil
}

func (fw *fatWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) *fatNode {
	parts := strings.Split(cleanPath, "/")
	cur := fw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			node = &fatNode{
				name:     seg,
				isDir:    !last || isDir,
				mode:     fs.ModeDir | 0o755,
				modTime:  hdr.ModTime,
				children: make(map[string]*fatNode),
				parent:   cur,
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		} else if last && !isDir && !node.isDir {
			// Mark previous regular file payload as superseded so spool offset stays aligned.
			node.superseded = true
			newNode := &fatNode{
				name:     seg,
				isDir:    false,
				children: make(map[string]*fatNode),
				parent:   cur,
			}
			cur.children[seg] = newNode
			node = newNode
		}
		if last {
			node.isDir = isDir
			node.mode = hdr.Mode
			if node.mode == 0 {
				if isDir {
					node.mode = fs.ModeDir | 0o755
				} else {
					node.mode = 0o644
				}
			}
			node.modTime = hdr.ModTime
		}
		cur = node
	}
	return cur
}

func (fw *fatWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/")
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return fatNoopCloser{}, nil
	}
	if hdr.Mode&fs.ModeSymlink != 0 {
		// FAT does not support POSIX symbolic links.
		return fatNoopCloser{}, nil
	}

	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return nil, errors.New("fat: writer is closed")
	}
	if isDir {
		fw.ensureNodeLocked(cleanPath, true, hdr)
		return fatNoopCloser{}, nil
	}
	if fw.active {
		return nil, errors.New("fat: concurrent CreateEntry streams are not supported")
	}
	fw.active = true
	return &fatEntryWriter{
		fw:        fw,
		cleanPath: cleanPath,
		hdr:       hdr,
	}, nil
}

type fatNoopCloser struct{}

func (fatNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (fatNoopCloser) Close() error                { return nil }

type fatEntryWriter struct {
	fw        *fatWriter
	cleanPath string
	hdr       vfs.EntryHeader
	written   int64
	closed    bool
}

func (ew *fatEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("fat: write to closed entry")
	}
	n, err := ew.fw.spool.Write(p)
	ew.written += int64(n)
	return n, err
}

func (ew *fatEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	ew.fw.mu.Lock()
	defer ew.fw.mu.Unlock()
	ew.fw.active = false
	if ew.fw.closed {
		return errors.New("fat: writer is closed")
	}
	node := ew.fw.ensureNodeLocked(ew.cleanPath, false, ew.hdr)
	node.size = ew.written
	ew.fw.fileOrder = append(ew.fw.fileOrder, node)
	return nil
}

func (fw *fatWriter) Close() error {
	fw.mu.Lock()
	if fw.closed {
		fw.mu.Unlock()
		return nil
	}
	if fw.active {
		fw.mu.Unlock()
		return errors.New("fat: cannot close while an entry stream is open")
	}
	fw.closed = true
	fw.mu.Unlock()
	defer fw.spool.cleanup()

	if err := fw.ctx.Err(); err != nil {
		return err
	}

	fw.root.isDir = true
	fw.root.mode = fs.ModeDir | 0o755
	fw.root.modTime = fw.now
	fw.root.parent = fw.root

	// Collect all directories in deterministic BFS order and assign deduplicated 8.3 SFNs.
	var allDirs []*fatNode
	queue := []*fatNode{fw.root}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		slices.Sort(d.order)
		assignFATShortNames(d)
		allDirs = append(allDirs, d)
		for _, name := range d.order {
			ch := d.children[name]
			if ch.isDir {
				queue = append(queue, ch)
			}
		}
	}
	subdirs := allDirs[1:]

	hasVolLabel := fw.comment != ""
	rootSlotCount := countFATDirSlots(fw.root, true, hasVolLabel)

	// Check if FAT16 with 512B clusters fits (<= 512 root slots and <= 65520 clusters).
	calcUsed := func(spc int64, includeRoot bool) uint32 {
		clusBytes := spc * fatSectorSize
		var total uint32
		if includeRoot {
			rootBytes := int64(countFATDirSlots(fw.root, true, hasVolLabel)) * 32
			total += uint32(max(1, (rootBytes+clusBytes-1)/clusBytes))
		}
		for _, sd := range subdirs {
			sdBytes := int64(countFATDirSlots(sd, false, false)) * 32
			total += uint32(max(1, (sdBytes+clusBytes-1)/clusBytes))
		}
		for _, fn := range fw.fileOrder {
			if fn.superseded || fn.size <= 0 {
				continue
			}
			total += uint32((fn.size + clusBytes - 1) / clusBytes)
		}
		return total
	}

	useFAT32 := rootSlotCount > fat16RootEntries
	var spc int64 = 1
	var usedClusters uint32
	if !useFAT32 {
		usedClusters = calcUsed(1, false)
		if usedClusters > fat16MaxClusters {
			useFAT32 = true
		}
	}

	if useFAT32 {
		spc = 1
		usedClusters = calcUsed(1, true)
		if usedClusters > fat32TargetMaxClus {
			for _, cand := range []int64{2, 4, 8, 16, 32, 64} {
				u := calcUsed(cand, true)
				if u < fat32MinClusters {
					break
				}
				spc = cand
				usedClusters = u
				if u <= fat32TargetMaxClus {
					break
				}
			}
		}
	}

	clusterBytes := spc * fatSectorSize
	var (
		kind           fatKind
		reservedSecs   uint32
		rootEntCnt     uint16
		rootDirSectors uint32
		totalClusters  uint32
		fatSecs        uint32
	)

	if !useFAT32 {
		kind = fat16
		reservedSecs = 1
		rootEntCnt = fat16RootEntries
		rootDirSectors = uint32((fat16RootEntries*32 + fatSectorSize - 1) / fatSectorSize)
		totalClusters = max(fat16MinClusters, usedClusters)
		fatBytes := uint32(totalClusters+2) * 2
		fatSecs = (fatBytes + fatSectorSize - 1) / fatSectorSize
	} else {
		kind = fat32
		reservedSecs = 32
		rootEntCnt = 0
		rootDirSectors = 0
		totalClusters = max(fat32MinClusters, usedClusters)
		fatBytes := uint32(totalClusters+2) * 4
		fatSecs = (fatBytes + fatSectorSize - 1) / fatSectorSize
	}

	totalSectors := reservedSecs + 2*fatSecs + rootDirSectors + totalClusters*uint32(spc)

	// Assign clusters to directories (root if FAT32, then subdirs) and regular files.
	nextClus := uint32(2)
	if kind == fat32 {
		rootBytes := int64(countFATDirSlots(fw.root, true, hasVolLabel)) * 32
		fw.root.firstCluster = nextClus
		fw.root.clusterCount = uint32(max(1, (rootBytes+clusterBytes-1)/clusterBytes))
		nextClus += fw.root.clusterCount
	}
	for _, sd := range subdirs {
		sdBytes := int64(countFATDirSlots(sd, false, false)) * 32
		sd.firstCluster = nextClus
		sd.clusterCount = uint32(max(1, (sdBytes+clusterBytes-1)/clusterBytes))
		nextClus += sd.clusterCount
	}
	for _, fn := range fw.fileOrder {
		if fn.superseded || fn.size <= 0 {
			fn.firstCluster = 0
			fn.clusterCount = 0
			continue
		}
		fn.firstCluster = nextClus
		fn.clusterCount = uint32((fn.size + clusterBytes - 1) / clusterBytes)
		nextClus += fn.clusterCount
	}

	// Build directory buffers now that all firstCluster values are resolved.
	for _, d := range allDirs {
		d.dirBytes = fw.buildDirBytes(d, kind, clusterBytes)
	}

	// Build FAT table.
	fatBuf := make([]byte, fatSecs*fatSectorSize)
	writeChain := func(start, count uint32) {
		if start < 2 || count == 0 {
			return
		}
		for i := uint32(0); i < count; i++ {
			c := start + i
			next := c + 1
			if i == count-1 {
				if kind == fat16 {
					next = 0xffff
				} else {
					next = 0x0fffffff
				}
			}
			if kind == fat16 {
				binary.LittleEndian.PutUint16(fatBuf[c*2:c*2+2], uint16(next))
			} else {
				binary.LittleEndian.PutUint32(fatBuf[c*4:c*4+4], next)
			}
		}
	}

	if kind == fat16 {
		binary.LittleEndian.PutUint16(fatBuf[0:2], 0xfff8)
		binary.LittleEndian.PutUint16(fatBuf[2:4], 0xffff)
	} else {
		binary.LittleEndian.PutUint32(fatBuf[0:4], 0x0ffffff8)
		binary.LittleEndian.PutUint32(fatBuf[4:8], 0x0fffffff)
		writeChain(fw.root.firstCluster, fw.root.clusterCount)
	}
	for _, sd := range subdirs {
		writeChain(sd.firstCluster, sd.clusterCount)
	}
	for _, fn := range fw.fileOrder {
		if !fn.superseded && fn.firstCluster >= 2 {
			writeChain(fn.firstCluster, fn.clusterCount)
		}
	}

	volLab := formatFATVolumeLabel(fw.comment)
	volID := uint32(fw.now.UnixNano() ^ 0x50564641)

	// 1. Write Reserved Area (Boot Sector + FAT32 FSInfo & Backup Boot Sectors).
	if kind == fat16 {
		bpb := buildFAT16BPB(spc, reservedSecs, rootEntCnt, totalSectors, fatSecs, volID, volLab)
		if _, err := fw.out.Write(bpb); err != nil {
			return err
		}
	} else {
		bpb := buildFAT32BPB(spc, reservedSecs, totalSectors, fatSecs, fw.root.firstCluster, volID, volLab)
		freeClus := totalClusters - usedClusters
		fsi := buildFAT32FSInfo(freeClus, nextClus)
		sec2 := make([]byte, fatSectorSize)
		sec2[510], sec2[511] = 0x55, 0xaa

		rsvd := make([]byte, reservedSecs*fatSectorSize)
		copy(rsvd[0*fatSectorSize:], bpb)
		copy(rsvd[1*fatSectorSize:], fsi)
		copy(rsvd[2*fatSectorSize:], sec2)
		copy(rsvd[6*fatSectorSize:], bpb)
		copy(rsvd[7*fatSectorSize:], fsi)
		copy(rsvd[8*fatSectorSize:], sec2)
		if _, err := fw.out.Write(rsvd); err != nil {
			return err
		}
	}

	// 2. Write FAT1 and FAT2.
	if _, err := fw.out.Write(fatBuf); err != nil {
		return err
	}
	if _, err := fw.out.Write(fatBuf); err != nil {
		return err
	}

	// 3. Write Root Directory (FAT16 fixed region or FAT32 clusters) + Subdirectory clusters.
	if kind == fat16 {
		rootRegion := make([]byte, rootDirSectors*fatSectorSize)
		copy(rootRegion, fw.root.dirBytes)
		if _, err := fw.out.Write(rootRegion); err != nil {
			return err
		}
	} else {
		if err := writePaddedClusterBytes(fw.out, fw.root.dirBytes, int(fw.root.clusterCount)*int(clusterBytes)); err != nil {
			return err
		}
	}
	for _, sd := range subdirs {
		if err := writePaddedClusterBytes(fw.out, sd.dirBytes, int(sd.clusterCount)*int(clusterBytes)); err != nil {
			return err
		}
	}

	// 4. Stream file payloads sequentially from spool, padding each file to cluster boundary.
	cur, err := fw.spool.openCursor()
	if err != nil {
		return err
	}
	defer cur.close()
	for _, fn := range fw.fileOrder {
		if fn.superseded {
			if err := cur.skip(fn.size); err != nil {
				return err
			}
			continue
		}
		if fn.size <= 0 {
			continue
		}
		if err := cur.copyTo(fw.out, fn.size); err != nil {
			return err
		}
		rem := (clusterBytes - (fn.size % clusterBytes)) % clusterBytes
		if err := writeZeros(fw.out, rem, fatZeroBuf[:]); err != nil {
			return err
		}
	}

	// 5. Pad remaining free data clusters with zeros.
	freeBytes := int64(totalClusters-usedClusters) * clusterBytes
	return writeZeros(fw.out, freeBytes, fatZeroBuf[:])
}

func buildFAT16BPB(spc int64, rsvd uint32, rootEntCnt uint16, totSec, fatSz, volID uint32, volLab [11]byte) []byte {
	b := make([]byte, fatSectorSize)
	b[0], b[1], b[2] = 0xeb, 0x3c, 0x90
	copy(b[3:11], "MSWIN4.1")
	binary.LittleEndian.PutUint16(b[11:13], fatSectorSize)
	b[13] = byte(spc)
	binary.LittleEndian.PutUint16(b[14:16], uint16(rsvd))
	b[16] = 2
	binary.LittleEndian.PutUint16(b[17:19], rootEntCnt)
	if totSec < 65536 {
		binary.LittleEndian.PutUint16(b[19:21], uint16(totSec))
	} else {
		binary.LittleEndian.PutUint32(b[32:36], totSec)
	}
	b[21] = 0xf8
	binary.LittleEndian.PutUint16(b[22:24], uint16(fatSz))
	binary.LittleEndian.PutUint16(b[24:26], 63)
	binary.LittleEndian.PutUint16(b[26:28], 255)
	b[36] = 0x80
	b[38] = 0x29
	binary.LittleEndian.PutUint32(b[39:43], volID)
	copy(b[43:54], volLab[:])
	copy(b[54:62], "FAT16   ")
	b[510], b[511] = 0x55, 0xaa
	return b
}

func buildFAT32BPB(spc int64, rsvd, totSec, fatSz, rootClus, volID uint32, volLab [11]byte) []byte {
	b := make([]byte, fatSectorSize)
	b[0], b[1], b[2] = 0xeb, 0x58, 0x90
	copy(b[3:11], "MSWIN4.1")
	binary.LittleEndian.PutUint16(b[11:13], fatSectorSize)
	b[13] = byte(spc)
	binary.LittleEndian.PutUint16(b[14:16], uint16(rsvd))
	b[16] = 2
	b[21] = 0xf8
	binary.LittleEndian.PutUint16(b[24:26], 63)
	binary.LittleEndian.PutUint16(b[26:28], 255)
	binary.LittleEndian.PutUint32(b[32:36], totSec)
	binary.LittleEndian.PutUint32(b[36:40], fatSz)
	binary.LittleEndian.PutUint32(b[44:48], rootClus)
	binary.LittleEndian.PutUint16(b[48:50], 1)
	binary.LittleEndian.PutUint16(b[50:52], 6)
	b[64] = 0x80
	b[66] = 0x29
	binary.LittleEndian.PutUint32(b[67:71], volID)
	copy(b[71:82], volLab[:])
	copy(b[82:90], "FAT32   ")
	b[510], b[511] = 0x55, 0xaa
	return b
}

func buildFAT32FSInfo(freeCount, nextFree uint32) []byte {
	b := make([]byte, fatSectorSize)
	binary.LittleEndian.PutUint32(b[0:4], 0x41615252)
	binary.LittleEndian.PutUint32(b[484:488], 0x61417272)
	binary.LittleEndian.PutUint32(b[488:492], freeCount)
	binary.LittleEndian.PutUint32(b[492:496], nextFree)
	binary.LittleEndian.PutUint32(b[508:512], 0xaa550000)
	return b
}

func countFATDirSlots(d *fatNode, isRoot, hasVolLabel bool) int {
	slots := 0
	if isRoot {
		if hasVolLabel {
			slots++
		}
	} else {
		slots += 2 // "." and ".."
	}
	for _, name := range d.order {
		u16 := encodeFATNameUTF16(name)
		numLFN := max(1, (len(u16)+12)/13)
		slots += numLFN + 1
	}
	return slots
}

func (fw *fatWriter) buildDirBytes(d *fatNode, kind fatKind, clusterBytes int64) []byte {
	isRoot := d == fw.root
	hasVolLabel := isRoot && fw.comment != ""
	slots := countFATDirSlots(d, isRoot, hasVolLabel)
	buf := make([]byte, slots*32)
	off := 0

	putCluster := func(ent []byte, clus uint32) {
		if kind == fat32 {
			binary.LittleEndian.PutUint16(ent[20:22], uint16(clus>>16))
		}
		binary.LittleEndian.PutUint16(ent[26:28], uint16(clus))
	}

	if isRoot {
		if hasVolLabel {
			ent := buf[off : off+32]
			lab := formatFATVolumeLabel(fw.comment)
			copy(ent[0:11], lab[:])
			ent[11] = 0x08
			dosD, dosT, _ := encodeDOSDateTime(fw.now)
			binary.LittleEndian.PutUint16(ent[22:24], dosT)
			binary.LittleEndian.PutUint16(ent[24:26], dosD)
			off += 32
		}
	} else {
		dotDate, dotTime, _ := encodeDOSDateTime(fw.resolveTime(d.modTime))
		dot := buf[off : off+32]
		copy(dot[0:11], ".          ")
		dot[11] = 0x10
		binary.LittleEndian.PutUint16(dot[14:16], dotTime)
		binary.LittleEndian.PutUint16(dot[16:18], dotDate)
		binary.LittleEndian.PutUint16(dot[18:20], dotDate)
		binary.LittleEndian.PutUint16(dot[22:24], dotTime)
		binary.LittleEndian.PutUint16(dot[24:26], dotDate)
		putCluster(dot, d.firstCluster)
		off += 32

		parentClus := uint32(0)
		if d.parent != nil && d.parent != fw.root {
			parentClus = d.parent.firstCluster
		}
		pDate, pTime, _ := encodeDOSDateTime(fw.resolveTime(d.parent.modTime))
		dotdot := buf[off : off+32]
		copy(dotdot[0:11], "..         ")
		dotdot[11] = 0x10
		binary.LittleEndian.PutUint16(dotdot[14:16], pTime)
		binary.LittleEndian.PutUint16(dotdot[16:18], pDate)
		binary.LittleEndian.PutUint16(dotdot[18:20], pDate)
		binary.LittleEndian.PutUint16(dotdot[22:24], pTime)
		binary.LittleEndian.PutUint16(dotdot[24:26], pDate)
		putCluster(dotdot, parentClus)
		off += 32
	}

	lfnOffsets := [13]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30}
	for _, name := range d.order {
		ch := d.children[name]
		u16 := encodeFATNameUTF16(name)
		numLFN := max(1, (len(u16)+12)/13)
		sum := lfnShortNameChecksum(ch.sfn[:])

		for seq := numLFN; seq >= 1; seq-- {
			lfn := buf[off : off+32]
			ord := byte(seq)
			if seq == numLFN {
				ord |= 0x40
			}
			lfn[0] = ord
			lfn[11] = 0x0f
			lfn[13] = sum
			startUnit := (seq - 1) * 13
			for k, byteOff := range lfnOffsets {
				idx := startUnit + k
				var val uint16
				if idx < len(u16) {
					val = u16[idx]
				} else if idx == len(u16) {
					val = 0x0000
				} else {
					val = 0xffff
				}
				binary.LittleEndian.PutUint16(lfn[byteOff:byteOff+2], val)
			}
			off += 32
		}

		ent := buf[off : off+32]
		copy(ent[0:11], ch.sfn[:])
		if ch.isDir {
			ent[11] = 0x10
		} else {
			attr := byte(0x20)
			if ch.mode != 0 && ch.mode.Perm()&0o200 == 0 {
				attr |= 0x01
			}
			ent[11] = attr
		}
		dosD, dosT, tenths := encodeDOSDateTime(fw.resolveTime(ch.modTime))
		ent[13] = tenths
		binary.LittleEndian.PutUint16(ent[14:16], dosT)
		binary.LittleEndian.PutUint16(ent[16:18], dosD)
		binary.LittleEndian.PutUint16(ent[18:20], dosD)
		binary.LittleEndian.PutUint16(ent[22:24], dosT)
		binary.LittleEndian.PutUint16(ent[24:26], dosD)
		putCluster(ent, ch.firstCluster)
		if !ch.isDir {
			binary.LittleEndian.PutUint32(ent[28:32], uint32(ch.size))
		}
		off += 32
	}
	_ = clusterBytes
	return buf
}

func (fw *fatWriter) resolveTime(t time.Time) time.Time {
	if t.IsZero() {
		return fw.now
	}
	return t.UTC()
}

func encodeDOSDateTime(t time.Time) (date, clock uint16, tenths byte) {
	if t.IsZero() {
		t = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	} else {
		t = t.UTC()
	}
	year := max(1980, min(2107, t.Year()))
	date = uint16(((year - 1980) << 9) | (int(t.Month()) << 5) | t.Day())
	clock = uint16((t.Hour() << 11) | (t.Minute() << 5) | (t.Second() / 2))
	tenths = byte((t.Second()%2)*100 + t.Nanosecond()/10_000_000)
	return date, clock, tenths
}

func encodeFATNameUTF16(name string) []uint16 {
	u := utf16.Encode([]rune(name))
	if len(u) > 255 {
		u = u[:255]
	}
	return u
}

func formatFATVolumeLabel(comment string) [11]byte {
	var out [11]byte
	for i := range out {
		out[i] = ' '
	}
	n := 0
	for i := 0; i < len(comment) && n < 11; i++ {
		c := comment[i]
		if c >= 0x20 && c < 0x7f {
			out[n] = c
			n++
		}
	}
	return out
}

func assignFATShortNames(dir *fatNode) {
	used := make(map[[11]byte]bool, len(dir.order))
	for _, name := range dir.order {
		ch := dir.children[name]
		stem, ext, lossy := build83Basis(name)
		var cand [11]byte
		if !lossy {
			cand = pack83(stem, ext)
			if !used[cand] {
				used[cand] = true
				ch.sfn = cand
				continue
			}
		}
		for n := 1; ; n++ {
			tail := fmt.Sprintf("~%d", n)
			keep := max(1, 8-len(tail))
			if keep > len(stem) {
				keep = len(stem)
			}
			tStem := stem[:keep] + tail
			cand = pack83(tStem, ext)
			if !used[cand] {
				used[cand] = true
				ch.sfn = cand
				break
			}
		}
	}
}

func build83Basis(name string) (stem, ext string, lossy bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed != name {
		lossy = true
	}
	trimmed = strings.TrimLeft(trimmed, ".")
	if len(trimmed) != len(strings.TrimSpace(name)) {
		lossy = true
	}

	dot := strings.LastIndexByte(trimmed, '.')
	rawStem := trimmed
	rawExt := ""
	if dot >= 0 {
		rawStem = trimmed[:dot]
		rawExt = trimmed[dot+1:]
	}

	cleanPart := func(s string, maxLen int, isExt bool) string {
		var b strings.Builder
		for _, r := range s {
			if r == ' ' || r == '.' {
				lossy = true
				continue
			}
			var c byte
			switch {
			case r >= 'a' && r <= 'z':
				c = byte(r - 'a' + 'A')
			case r < 0x80 && isValid83Byte(byte(r)):
				c = byte(r)
			default:
				c = '_'
				lossy = true
			}
			if b.Len() < maxLen {
				b.WriteByte(c)
			} else {
				lossy = true
			}
		}
		if !isExt && b.Len() == 0 {
			lossy = true
			return "FILE"
		}
		return b.String()
	}

	stem = cleanPart(rawStem, 8, false)
	if rawExt != "" {
		ext = cleanPart(rawExt, 3, true)
	}
	return stem, ext, lossy
}

func isValid83Byte(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '(', ')', '-', '@', '^', '_', '`', '{', '}', '~':
		return true
	default:
		return false
	}
}

func pack83(stem, ext string) [11]byte {
	var out [11]byte
	for i := range out {
		out[i] = ' '
	}
	copy(out[0:8], stem)
	copy(out[8:11], ext)
	return out
}

func writePaddedClusterBytes(w io.Writer, b []byte, total int) error {
	if len(b) > total {
		b = b[:total]
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	rem := int64(total - len(b))
	if rem <= 0 {
		return nil
	}
	return writeZeros(w, rem, fatZeroBuf[:])
}

func writeZeros(w io.Writer, n int64, buf []byte) error {
	for n > 0 {
		chunk := min(n, int64(len(buf)))
		if _, err := w.Write(buf[:chunk]); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}
