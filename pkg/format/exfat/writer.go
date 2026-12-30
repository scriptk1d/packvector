// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package exfat

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	exfatEntryAllocBitmap = 0x81
	exfatEntryUpcaseTable = 0x82
	exfatAttrArchive      = 0x0020
	exfatAttrReadOnly     = 0x0001
	exfatFlagAllocPos     = 0x01

	exfatSectorSize       = 512
	exfatBPSShift         = 9
	exfatDefaultSPCShift  = 4 // 8 KiB clusters so Cluster 2=Bitmap, 3=Up-case, 4=Root
	exfatHybridSpoolLimit = 16 << 20
)

func newExFATWriter(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("exfat: output writer is nil")
	}
	return &exfatWriter{
		ctx: ctx,
		out: w,
		now: time.Now().UTC(),
		root: &exfatNode{
			isDir:    true,
			mode:     fs.ModeDir | 0o755,
			children: make(map[string]*exfatNode),
		},
	}, nil
}

const exfatSpoolSlabSize = 512 << 10

var (
	exfatSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, exfatSpoolSlabSize)
			return &b
		},
	}
	exfatZeroBuf [64 << 10]byte
)

type exfatSpool struct {
	slabs    [exfatHybridSpoolLimit / exfatSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *exfatSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-exfat-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(exfatSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		exfatSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *exfatSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > exfatHybridSpoolLimit {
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
		slabIdx := int(s.size / exfatSpoolSlabSize)
		slabOff := int(s.size % exfatSpoolSlabSize)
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
			ptr = exfatSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

type exfatSpoolCursor struct {
	s   *exfatSpool
	off int64
	buf []byte
}

func (s *exfatSpool) openCursor() (*exfatSpoolCursor, error) {
	var buf []byte
	if s.spilled {
		if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		buf = vfs.GetLargeBuf()
	}
	return &exfatSpoolCursor{s: s, buf: buf}, nil
}

func (c *exfatSpoolCursor) close() {
	if c.buf != nil {
		vfs.PutLargeBuf(c.buf)
		c.buf = nil
	}
}

func (c *exfatSpoolCursor) skip(n int64) error {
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

func (c *exfatSpoolCursor) copyTo(dst io.Writer, n int64) error {
	if n <= 0 {
		return nil
	}
	if !c.s.spilled {
		rem := n
		for rem > 0 {
			slabIdx := int(c.off / exfatSpoolSlabSize)
			slabOff := int(c.off % exfatSpoolSlabSize)
			take := int(min(rem, int64(exfatSpoolSlabSize-slabOff)))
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

func (s *exfatSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			exfatSlabPool.Put(s.slabs[i])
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

type exfatNode struct {
	name         string
	isDir        bool
	mode         fs.FileMode
	modTime      time.Time
	size         int64
	superseded   bool
	children     map[string]*exfatNode
	order        []string
	firstCluster uint32
	clusterCount uint32
	dirBytes     []byte
}

type exfatWriter struct {
	ctx       context.Context
	out       io.Writer
	comment   string
	now       time.Time
	spool     exfatSpool
	root      *exfatNode
	fileOrder []*exfatNode
	mu        sync.Mutex
	closed    bool
	active    bool
}

func (ew *exfatWriter) SetComment(comment string) error {
	ew.mu.Lock()
	ew.comment = strings.TrimSpace(comment)
	ew.mu.Unlock()
	return nil
}

func (ew *exfatWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) *exfatNode {
	parts := strings.Split(cleanPath, "/")
	cur := ew.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			node = &exfatNode{
				name:     seg,
				isDir:    !last || isDir,
				mode:     fs.ModeDir | 0o755,
				modTime:  hdr.ModTime,
				children: make(map[string]*exfatNode),
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		} else if last && !isDir && !node.isDir {
			node.superseded = true
			newNode := &exfatNode{
				name:     seg,
				isDir:    false,
				children: make(map[string]*exfatNode),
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

func (ew *exfatWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/")
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return exfatNoopCloser{}, nil
	}
	if hdr.Mode&fs.ModeSymlink != 0 {
		// exFAT does not support POSIX symbolic links.
		return exfatNoopCloser{}, nil
	}

	ew.mu.Lock()
	defer ew.mu.Unlock()
	if ew.closed {
		return nil, errors.New("exfat: writer is closed")
	}
	if isDir {
		ew.ensureNodeLocked(cleanPath, true, hdr)
		return exfatNoopCloser{}, nil
	}
	if ew.active {
		return nil, errors.New("exfat: concurrent CreateEntry streams are not supported")
	}
	ew.active = true
	return &exfatEntryWriter{
		ew:        ew,
		cleanPath: cleanPath,
		hdr:       hdr,
	}, nil
}

type exfatNoopCloser struct{}

func (exfatNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (exfatNoopCloser) Close() error                { return nil }

type exfatEntryWriter struct {
	ew        *exfatWriter
	cleanPath string
	hdr       vfs.EntryHeader
	written   int64
	closed    bool
}

func (sw *exfatEntryWriter) Write(p []byte) (int, error) {
	if sw.closed {
		return 0, errors.New("exfat: write to closed entry")
	}
	n, err := sw.ew.spool.Write(p)
	sw.written += int64(n)
	return n, err
}

func (sw *exfatEntryWriter) Close() error {
	if sw.closed {
		return nil
	}
	sw.closed = true
	sw.ew.mu.Lock()
	defer sw.ew.mu.Unlock()
	sw.ew.active = false
	if sw.ew.closed {
		return errors.New("exfat: writer is closed")
	}
	node := sw.ew.ensureNodeLocked(sw.cleanPath, false, sw.hdr)
	node.size = sw.written
	sw.ew.fileOrder = append(sw.ew.fileOrder, node)
	return nil
}

func (ew *exfatWriter) Close() error {
	ew.mu.Lock()
	if ew.closed {
		ew.mu.Unlock()
		return nil
	}
	if ew.active {
		ew.mu.Unlock()
		return errors.New("exfat: cannot close while an entry stream is open")
	}
	ew.closed = true
	ew.mu.Unlock()
	defer ew.spool.cleanup()

	if err := ew.ctx.Err(); err != nil {
		return err
	}

	ew.root.isDir = true
	ew.root.mode = fs.ModeDir | 0o755
	ew.root.modTime = ew.now

	var allDirs []*exfatNode
	queue := []*exfatNode{ew.root}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		slices.Sort(d.order)
		allDirs = append(allDirs, d)
		for _, name := range d.order {
			ch := d.children[name]
			if ch.isDir {
				queue = append(queue, ch)
			}
		}
	}
	subdirs := allDirs[1:]

	upcaseBytes, upcaseMap := buildExFATUpcaseTable()
	upcaseChecksum := exfatChecksum32(upcaseBytes)

	hasLabel := ew.comment != ""
	countDirBytes := func(d *exfatNode, isRoot bool) int64 {
		slots := 0
		if isRoot {
			slots += 2 // 0x81 Allocation Bitmap + 0x82 Up-case Table
			if hasLabel {
				slots++ // 0x83 Volume Label
			}
		}
		for _, name := range d.order {
			u16 := encodeExFATName(name)
			numC1 := max(1, (len(u16)+14)/15)
			slots += 2 + numC1 // 0x85 + 0xC0 + numC1 * 0xC1
		}
		return int64(slots) * 32
	}

	// Pick spcShift >= 4 (clusterSize >= 8192) so Cluster 2 (Bitmap) and Cluster 3 (Up-case)
	// each occupy exactly 1 cluster, placing Root Directory cleanly at Cluster 4.
	spcShift := byte(exfatDefaultSPCShift)
	var clusterSize int64
	var usedClusters uint32
	var clusterCount uint32
	for {
		clusterSize = int64(1) << (exfatBPSShift + spcShift)
		if int64(len(upcaseBytes)) > clusterSize {
			spcShift++
			continue
		}
		rootClusCnt := uint32(max(1, (countDirBytes(ew.root, true)+clusterSize-1)/clusterSize))
		var subClusCnt uint32
		for _, sd := range subdirs {
			subClusCnt += uint32(max(1, (countDirBytes(sd, false)+clusterSize-1)/clusterSize))
		}
		var fileClusCnt uint32
		for _, fn := range ew.fileOrder {
			if fn.superseded || fn.size <= 0 {
				continue
			}
			fileClusCnt += uint32((fn.size + clusterSize - 1) / clusterSize)
		}
		usedClusters = 2 + rootClusCnt + subClusCnt + fileClusCnt // Cluster 2 (Bitmap) + Cluster 3 (Up-case) + ...
		clusterCount = max(8, usedClusters)
		bitmapBytesNeeded := (int64(clusterCount) + 7) / 8
		if bitmapBytesNeeded <= clusterSize || spcShift >= 16 {
			break
		}
		spcShift++
	}

	// Assign cluster numbers: Cluster 2=Bitmap, Cluster 3=Up-case, Cluster 4=Root Dir, then subdirs, then files.
	nextClus := uint32(4)
	rootDirBytesLen := countDirBytes(ew.root, true)
	ew.root.firstCluster = nextClus
	ew.root.clusterCount = uint32(max(1, (rootDirBytesLen+clusterSize-1)/clusterSize))
	nextClus += ew.root.clusterCount

	for _, sd := range subdirs {
		sdLen := countDirBytes(sd, false)
		sd.firstCluster = nextClus
		sd.clusterCount = uint32(max(1, (sdLen+clusterSize-1)/clusterSize))
		nextClus += sd.clusterCount
	}
	for _, fn := range ew.fileOrder {
		if fn.superseded || fn.size <= 0 {
			fn.firstCluster = 0
			fn.clusterCount = 0
			continue
		}
		fn.firstCluster = nextClus
		fn.clusterCount = uint32((fn.size + clusterSize - 1) / clusterSize)
		nextClus += fn.clusterCount
	}

	bitmapLen := (uint64(clusterCount) + 7) / 8
	bitmapBuf := make([]byte, clusterSize)
	for c := uint32(2); c < 2+usedClusters; c++ {
		idx := c - 2
		bitmapBuf[idx/8] |= 1 << (idx % 8)
	}

	// Build directory entry sets for root and all subdirectories.
	ew.root.dirBytes = ew.buildRootDirBytes(bitmapLen, uint64(len(upcaseBytes)), upcaseChecksum, clusterSize, upcaseMap)
	for _, sd := range subdirs {
		sd.dirBytes = ew.buildDirBytes(sd, clusterSize, upcaseMap)
	}

	// Build FAT table (Clusters 0..1 reserved, Cluster 2 Bitmap, Cluster 3 Up-case, Cluster 4+ Root & Subdirs).
	fatOffset := uint32(24)
	fatEntries := uint64(clusterCount) + 2
	fatSectors := uint32((fatEntries*4 + exfatSectorSize - 1) / exfatSectorSize)
	heapOffset := fatOffset + fatSectors
	spc := uint64(1) << spcShift
	volumeLength := uint64(heapOffset) + uint64(clusterCount)*spc

	fatBuf := make([]byte, fatSectors*exfatSectorSize)
	binary.LittleEndian.PutUint32(fatBuf[0:4], 0xfffffff8)
	binary.LittleEndian.PutUint32(fatBuf[4:8], 0xffffffff)
	binary.LittleEndian.PutUint32(fatBuf[8:12], 0xffffffff)  // Cluster 2: Allocation Bitmap (1 cluster)
	binary.LittleEndian.PutUint32(fatBuf[12:16], 0xffffffff) // Cluster 3: Up-case Table (1 cluster)
	writeExFATChain := func(start, count uint32) {
		for i := uint32(0); i < count; i++ {
			c := start + i
			val := c + 1
			if i == count-1 {
				val = 0xffffffff
			}
			binary.LittleEndian.PutUint32(fatBuf[c*4:c*4+4], val)
		}
	}
	writeExFATChain(ew.root.firstCluster, ew.root.clusterCount)
	for _, sd := range subdirs {
		writeExFATChain(sd.firstCluster, sd.clusterCount)
	}

	// Build 12-sector Main Boot Region + Sector 11 VBR Checksum, then duplicate for Backup Boot Region.
	percentInUse := byte(min(100, (uint64(usedClusters)*100)/uint64(clusterCount)))
	volSerial := uint32(ew.now.UnixNano() ^ 0x45584641)
	bootRegion := buildExFATBootRegion(
		volumeLength, fatOffset, fatSectors, heapOffset, clusterCount,
		ew.root.firstCluster, volSerial, spcShift, percentInUse,
	)

	// 1. Write Main Boot Region (Sectors 0..11) and Backup Boot Region (Sectors 12..23).
	if _, err := ew.out.Write(bootRegion); err != nil {
		return err
	}
	if _, err := ew.out.Write(bootRegion); err != nil {
		return err
	}

	// 2. Write FAT.
	if _, err := ew.out.Write(fatBuf); err != nil {
		return err
	}

	// 3. Write Cluster 2 (Allocation Bitmap).
	if _, err := ew.out.Write(bitmapBuf); err != nil {
		return err
	}

	// 4. Write Cluster 3 (Up-case Table, padded to clusterSize).
	upcaseCluster := make([]byte, clusterSize)
	copy(upcaseCluster, upcaseBytes)
	if _, err := ew.out.Write(upcaseCluster); err != nil {
		return err
	}

	// 5. Write Cluster 4+ (Root Directory) and Subdirectories.
	if err := writeExFATClusterBytes(ew.out, ew.root.dirBytes, int(ew.root.clusterCount)*int(clusterSize)); err != nil {
		return err
	}
	for _, sd := range subdirs {
		if err := writeExFATClusterBytes(ew.out, sd.dirBytes, int(sd.clusterCount)*int(clusterSize)); err != nil {
			return err
		}
	}

	// 6. Stream regular file payloads sequentially from spool, padding each to clusterSize.
	cur, err := ew.spool.openCursor()
	if err != nil {
		return err
	}
	defer cur.close()
	for _, fn := range ew.fileOrder {
		if fn.superseded {
			if err := cur.skip(fn.size); err != nil {
				return err
			}
			continue
		}
		if fn.size <= 0 {
			continue
		}
		if err := cur.copyTo(ew.out, fn.size); err != nil {
			return err
		}
		rem := (clusterSize - (fn.size % clusterSize)) % clusterSize
		if err := writeExFATZeros(ew.out, rem, exfatZeroBuf[:]); err != nil {
			return err
		}
	}

	// 7. Pad remaining unused heap clusters with zeros.
	freeBytes := int64(clusterCount-usedClusters) * clusterSize
	return writeExFATZeros(ew.out, freeBytes, exfatZeroBuf[:])
}

func buildExFATBootRegion(
	volumeLen uint64,
	fatOff, fatLen, heapOff, clusCnt, rootClus, volSerial uint32,
	spcShift, percentInUse byte,
) []byte {
	reg := make([]byte, 12*exfatSectorSize)
	boot := reg[0:exfatSectorSize]
	boot[0], boot[1], boot[2] = 0xeb, 0x76, 0x90
	copy(boot[3:11], "EXFAT   ")
	binary.LittleEndian.PutUint64(boot[64:72], 0)
	binary.LittleEndian.PutUint64(boot[72:80], volumeLen)
	binary.LittleEndian.PutUint32(boot[80:84], fatOff)
	binary.LittleEndian.PutUint32(boot[84:88], fatLen)
	binary.LittleEndian.PutUint32(boot[88:92], heapOff)
	binary.LittleEndian.PutUint32(boot[92:96], clusCnt)
	binary.LittleEndian.PutUint32(boot[96:100], rootClus)
	binary.LittleEndian.PutUint32(boot[100:104], volSerial)
	binary.LittleEndian.PutUint16(boot[104:106], 0x0100) // revision 1.0
	binary.LittleEndian.PutUint16(boot[106:108], 0x0000) // VolumeFlags
	boot[108] = exfatBPSShift
	boot[109] = spcShift
	boot[110] = 1    // NumberOfFats
	boot[111] = 0x80 // DriveSelect
	boot[112] = percentInUse
	boot[510], boot[511] = 0x55, 0xaa

	// Sectors 1..8: Extended Boot Sectors with 0xAA550000 signature at [508:512].
	for s := 1; s <= 8; s++ {
		ext := reg[s*exfatSectorSize : (s+1)*exfatSectorSize]
		binary.LittleEndian.PutUint32(ext[508:512], 0xaa550000)
	}
	// Sectors 9..10 remain zero (OEM Parameters & Reserved).

	// Sector 11: Main Boot Checksum over Sectors 0..10 skipping VolumeFlags (106,107) and PercentInUse (112).
	var sum uint32
	for idx := 0; idx < 11*exfatSectorSize; idx++ {
		if idx == 106 || idx == 107 || idx == 112 {
			continue
		}
		sum = (((sum & 1) << 31) | (sum >> 1)) + uint32(reg[idx])
	}
	ckSec := reg[11*exfatSectorSize : 12*exfatSectorSize]
	for off := 0; off < exfatSectorSize; off += 4 {
		binary.LittleEndian.PutUint32(ckSec[off:off+4], sum)
	}
	return reg
}

func (ew *exfatWriter) buildRootDirBytes(bitmapLen, upcaseLen uint64, upcaseChecksum uint32, clusterSize int64, upcaseMap []uint16) []byte {
	var out bytes.Buffer

	// 1. 0x81 Allocation Bitmap entry (Cluster 2).
	bm := make([]byte, 32)
	bm[0] = exfatEntryAllocBitmap
	binary.LittleEndian.PutUint32(bm[20:24], 2)
	binary.LittleEndian.PutUint64(bm[24:32], bitmapLen)
	out.Write(bm)

	// 2. 0x82 Up-case Table entry (Cluster 3).
	uc := make([]byte, 32)
	uc[0] = exfatEntryUpcaseTable
	binary.LittleEndian.PutUint32(uc[4:8], upcaseChecksum)
	binary.LittleEndian.PutUint32(uc[20:24], 3)
	binary.LittleEndian.PutUint64(uc[24:32], upcaseLen)
	out.Write(uc)

	// 3. 0x83 Volume Label entry (when comment is non-empty).
	if ew.comment != "" {
		u16 := utf16.Encode([]rune(ew.comment))
		if len(u16) > 11 {
			u16 = u16[:11]
		}
		vl := make([]byte, 32)
		vl[0] = exfatEntryVolumeLabel
		vl[1] = byte(len(u16))
		for i, c := range u16 {
			binary.LittleEndian.PutUint16(vl[2+i*2:4+i*2], c)
		}
		out.Write(vl)
	}

	// 4. Child file/directory entry sets.
	ew.appendChildEntrySets(&out, ew.root, clusterSize, upcaseMap)
	return out.Bytes()
}

func (ew *exfatWriter) buildDirBytes(d *exfatNode, clusterSize int64, upcaseMap []uint16) []byte {
	var out bytes.Buffer
	ew.appendChildEntrySets(&out, d, clusterSize, upcaseMap)
	return out.Bytes()
}

func (ew *exfatWriter) appendChildEntrySets(out *bytes.Buffer, d *exfatNode, clusterSize int64, upcaseMap []uint16) {
	for _, name := range d.order {
		ch := d.children[name]
		u16 := encodeExFATName(name)
		numC1 := max(1, (len(u16)+14)/15)
		secCount := byte(1 + numC1)
		entrySet := make([]byte, (2+numC1)*32)

		// 0x85 File Directory Entry
		fe := entrySet[0:32]
		fe[0] = exfatEntryFile
		fe[1] = secCount
		var attrs uint16
		if ch.isDir {
			attrs = exfatAttrDirectory
		} else {
			attrs = exfatAttrArchive
			if ch.mode != 0 && ch.mode.Perm()&0o200 == 0 {
				attrs |= exfatAttrReadOnly
			}
		}
		binary.LittleEndian.PutUint16(fe[4:6], attrs)
		mt := ch.modTime
		if mt.IsZero() {
			mt = ew.now
		}
		ts, inc10ms := encodeExFATTimestamp(mt)
		binary.LittleEndian.PutUint32(fe[8:12], ts)
		binary.LittleEndian.PutUint32(fe[12:16], ts)
		binary.LittleEndian.PutUint32(fe[16:20], ts)
		fe[20] = inc10ms
		fe[21] = inc10ms
		fe[22] = 0x80 // Valid UTC+0 offset
		fe[23] = 0x80
		fe[24] = 0x80

		// 0xC0 Stream Extension Directory Entry
		se := entrySet[32:64]
		se[0] = exfatEntryStreamExt
		if ch.isDir {
			// Directories have FAT chains written for safe traversal and ValidDataLength == DataLength == allocated bytes.
			se[1] = exfatFlagAllocPos
			dirAllocated := uint64(ch.clusterCount) * uint64(clusterSize)
			binary.LittleEndian.PutUint64(se[8:16], dirAllocated)
			binary.LittleEndian.PutUint32(se[20:24], ch.firstCluster)
			binary.LittleEndian.PutUint64(se[24:32], dirAllocated)
		} else if ch.size > 0 {
			se[1] = exfatFlagAllocPos | exfatFlagNoFatChain
			binary.LittleEndian.PutUint64(se[8:16], uint64(ch.size))
			binary.LittleEndian.PutUint32(se[20:24], ch.firstCluster)
			binary.LittleEndian.PutUint64(se[24:32], uint64(ch.size))
		} else {
			se[1] = exfatFlagAllocPos
			binary.LittleEndian.PutUint64(se[8:16], 0)
			binary.LittleEndian.PutUint32(se[20:24], 0)
			binary.LittleEndian.PutUint64(se[24:32], 0)
		}
		se[3] = byte(len(u16))
		binary.LittleEndian.PutUint16(se[4:6], exfatNameHash(u16, upcaseMap))

		// 0xC1 File Name Directory Entries
		for k := 0; k < numC1; k++ {
			fn := entrySet[(2+k)*32 : (3+k)*32]
			fn[0] = exfatEntryFileName
			fn[1] = 0x00
			for j := 0; j < 15; j++ {
				idx := k*15 + j
				if idx >= len(u16) {
					break
				}
				binary.LittleEndian.PutUint16(fn[2+j*2:4+j*2], u16[idx])
			}
		}

		// Compute 16-bit SetChecksum across entrySet skipping bytes 2 and 3.
		setSum := exfatEntrySetChecksum(entrySet)
		binary.LittleEndian.PutUint16(fe[2:4], setSum)
		out.Write(entrySet)
	}
}

func buildExFATUpcaseTable() (compressed []byte, upMap []uint16) {
	upMap = make([]uint16, 65536)
	for cp := 0; cp <= 0xffff; cp++ {
		up := uint16(cp)
		r := rune(cp)
		if r < 0xd800 || r > 0xdfff {
			u := unicode.ToUpper(r)
			if u >= 0 && u <= 0xffff && (u < 0xd800 || u > 0xdfff) {
				up = uint16(u)
			}
		}
		upMap[cp] = up
	}

	var buf bytes.Buffer
	writeU16 := func(v uint16) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], v)
		buf.Write(b[:])
	}

	for i := 0; i <= 0xffff; {
		if upMap[i] == uint16(i) {
			run := 1
			for i+run <= 0xffff && upMap[i+run] == uint16(i+run) && run < 0xffff {
				run++
			}
			if run >= 3 || i == 0xffff {
				writeU16(0xffff)
				writeU16(uint16(run))
				i += run
				continue
			}
		}
		writeU16(upMap[i])
		i++
	}
	return buf.Bytes(), upMap
}

func exfatChecksum32(data []byte) uint32 {
	var sum uint32
	for _, b := range data {
		sum = (((sum & 1) << 31) | (sum >> 1)) + uint32(b)
	}
	return sum
}

func exfatEntrySetChecksum(entrySet []byte) uint16 {
	var sum uint16
	for idx, b := range entrySet {
		if idx == 2 || idx == 3 {
			continue
		}
		sum = (((sum & 1) << 15) | (sum >> 1)) + uint16(b)
	}
	return sum
}

func exfatNameHash(nameU16 []uint16, upMap []uint16) uint16 {
	var hash uint16
	for _, u := range nameU16 {
		up := upMap[u]
		lo := byte(up)
		hi := byte(up >> 8)
		hash = (((hash & 1) << 15) | (hash >> 1)) + uint16(lo)
		hash = (((hash & 1) << 15) | (hash >> 1)) + uint16(hi)
	}
	return hash
}

func encodeExFATName(name string) []uint16 {
	u := utf16.Encode([]rune(name))
	if len(u) > 255 {
		u = u[:255]
	}
	return u
}

func encodeExFATTimestamp(t time.Time) (ts uint32, inc10ms byte) {
	t = t.UTC()
	year := max(1980, min(2107, t.Year()))
	ts = uint32(t.Second()/2) |
		(uint32(t.Minute()) << 5) |
		(uint32(t.Hour()) << 11) |
		(uint32(t.Day()) << 16) |
		(uint32(t.Month()) << 21) |
		(uint32(year-1980) << 25)
	inc10ms = byte((t.Second()%2)*100 + t.Nanosecond()/10_000_000)
	return ts, inc10ms
}

func writeExFATClusterBytes(w io.Writer, b []byte, total int) error {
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
	return writeExFATZeros(w, rem, exfatZeroBuf[:])
}

func writeExFATZeros(w io.Writer, n int64, buf []byte) error {
	for n > 0 {
		chunk := min(n, int64(len(buf)))
		if _, err := w.Write(buf[:chunk]); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}
