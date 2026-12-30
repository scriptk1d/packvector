// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package iso

import (
	"bytes"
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
	isoSectorSize       = 2048
	isoHybridSpoolLimit = 16 << 20
	isoSystemSectors    = 16
	isoMaxExtentLen     = (1 << 32) - isoSectorSize
)

func newISOWriter(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("iso: output writer is nil")
	}
	return &isoWriter{
		ctx: ctx,
		out: w,
		now: time.Now().UTC(),
		root: &isoDirNode{
			children: make(map[string]*isoDirNode),
		},
	}, nil
}

const isoSpoolSlabSize = 512 << 10

var (
	isoSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, isoSpoolSlabSize)
			return &b
		},
	}
	isoZeroSector [isoSectorSize]byte
)

type isoPayloadSpool struct {
	slabs    [isoHybridSpoolLimit / isoSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *isoPayloadSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-iso-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(isoSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		isoSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *isoPayloadSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > isoHybridSpoolLimit {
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
		slabIdx := int(s.size / isoSpoolSlabSize)
		slabOff := int(s.size % isoSpoolSlabSize)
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
			ptr = isoSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

func (s *isoPayloadSpool) padToSector() error {
	rem := s.size % isoSectorSize
	if rem == 0 {
		return nil
	}
	_, err := s.Write(isoZeroSector[:isoSectorSize-rem])
	return err
}

func (s *isoPayloadSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
	if !s.spilled {
		rem := s.size
		for i := 0; i < s.numSlabs && rem > 0; i++ {
			n := int(min(int64(isoSpoolSlabSize), rem))
			if _, err := dst.Write((*s.slabs[i])[:n]); err != nil {
				return err
			}
			rem -= int64(n)
		}
		return nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)
	for {
		n, rErr := s.tmp.Read(buf)
		if n > 0 {
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return wErr
			}
		}
		if rErr == io.EOF {
			return nil
		}
		if rErr != nil {
			return rErr
		}
	}
}

func (s *isoPayloadSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			isoSlabPool.Put(s.slabs[i])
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

type isoDirNode struct {
	name       string
	isDir      bool
	mode       fs.FileMode
	modTime    time.Time
	linkTarget string
	spoolStart int64 // byte offset inside spool (sector-aligned)
	size       int64
	children   map[string]*isoDirNode
	order      []string

	isoName string

	// Computed during layout
	parent     *isoDirNode
	pvdLBA     uint32
	pvdLen     uint32
	jolietLBA  uint32
	jolietLen  uint32
	ceBlocks   [][]byte
	ceStartLBA uint32
	pvdRecords []byte
	jolietRecs []byte
}

type isoWriter struct {
	ctx     context.Context
	out     io.Writer
	comment string
	now     time.Time
	spool   isoPayloadSpool
	root    *isoDirNode
	mu      sync.Mutex
	closed  bool
	active  bool
}

func (iw *isoWriter) SetComment(comment string) error {
	iw.mu.Lock()
	iw.comment = strings.TrimSpace(comment)
	iw.mu.Unlock()
	return nil
}

func (iw *isoWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) *isoDirNode {
	parts := strings.Split(cleanPath, "/")
	cur := iw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			node = &isoDirNode{
				name:     seg,
				isDir:    !last || isDir,
				children: make(map[string]*isoDirNode),
				parent:   cur,
			}
			if !last {
				node.mode = fs.ModeDir | 0o755
				node.modTime = hdr.ModTime
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		}
		if last {
			node.isDir = isDir
			node.mode = hdr.Mode
			node.modTime = hdr.ModTime
			node.linkTarget = hdr.LinkTarget
		}
		cur = node
	}
	return cur
}

func (iw *isoWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return isoNoopCloser{}, nil
	}

	iw.mu.Lock()
	defer iw.mu.Unlock()
	if iw.closed {
		return nil, errors.New("iso: writer is closed")
	}
	if hdr.Mode.IsDir() || hdr.Mode&fs.ModeSymlink != 0 {
		node := iw.ensureNodeLocked(cleanPath, hdr.Mode.IsDir(), hdr)
		if hdr.Mode&fs.ModeSymlink != 0 {
			node.isDir = false
			node.mode = hdr.Mode
			if node.mode.Perm() == 0 {
				node.mode |= 0o777
			}
			node.linkTarget = hdr.LinkTarget
			node.size = 0
		}
		return isoNoopCloser{}, nil
	}
	if iw.active {
		return nil, errors.New("iso: concurrent CreateEntry streams are not supported")
	}
	iw.active = true
	if err := iw.spool.padToSector(); err != nil {
		iw.active = false
		return nil, err
	}
	startOff := iw.spool.size
	return &isoEntryWriter{
		iw:        iw,
		cleanPath: cleanPath,
		hdr:       hdr,
		startOff:  startOff,
	}, nil
}

type isoNoopCloser struct{}

func (isoNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (isoNoopCloser) Close() error                { return nil }

type isoEntryWriter struct {
	iw        *isoWriter
	cleanPath string
	hdr       vfs.EntryHeader
	startOff  int64
	written   int64
	closed    bool
}

func (ew *isoEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("iso: write to closed entry")
	}
	n, err := ew.iw.spool.Write(p)
	ew.written += int64(n)
	return n, err
}

func (ew *isoEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	ew.iw.mu.Lock()
	defer ew.iw.mu.Unlock()
	ew.iw.active = false
	if ew.iw.closed {
		return errors.New("iso: writer is closed")
	}
	if err := ew.iw.spool.padToSector(); err != nil {
		return err
	}
	node := ew.iw.ensureNodeLocked(ew.cleanPath, false, ew.hdr)
	node.spoolStart = ew.startOff
	node.size = ew.written
	return nil
}

func (iw *isoWriter) Close() error {
	iw.mu.Lock()
	if iw.closed {
		iw.mu.Unlock()
		return nil
	}
	iw.closed = true
	iw.mu.Unlock()
	defer iw.spool.cleanup()

	if err := iw.spool.padToSector(); err != nil {
		return err
	}

	// Collect all directories in deterministic BFS order for ISO 9660 path tables.
	iw.root.isDir = true
	iw.root.mode = fs.ModeDir | 0o755
	iw.root.modTime = iw.now
	iw.root.parent = iw.root

	var allDirs []*isoDirNode
	queue := []*isoDirNode{iw.root}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		allDirs = append(allDirs, d)
		slices.Sort(d.order)
		assignISOShortNames(d)
		for _, name := range d.order {
			ch := d.children[name]
			if ch.isDir {
				queue = append(queue, ch)
			}
		}
	}

	// Build Type L / Type M path tables placeholders first to know exact sector sizes.
	// Note that directory order and names don't depend on LBA numbers!
	pvdPTL, pvdPTM := buildISOPathTable(allDirs, false)
	jolPTL, jolPTM := buildISOPathTable(allDirs, true)

	pvdPTLSectors := sectorsForBytes(len(pvdPTL))
	pvdPTMSectors := sectorsForBytes(len(pvdPTM))
	jolPTLSectors := sectorsForBytes(len(jolPTL))
	jolPTMSectors := sectorsForBytes(len(jolPTM))

	// Pre-compute byte sizes of every PVD directory (+ SUSP CE blocks) and Joliet directory.
	for _, d := range allDirs {
		pvdBytes, ceBlocks := sizeAndBuildISODir(d, false, true, nil)
		d.pvdLen = uint32(sectorsForBytes(pvdBytes) * isoSectorSize)
		d.ceBlocks = ceBlocks

		jolBytes, _ := sizeAndBuildISODir(d, true, false, nil)
		d.jolietLen = uint32(sectorsForBytes(jolBytes) * isoSectorSize)
	}

	// Assign sequential LBAs starting at sector 19 (after 16 sys + PVD + SVD + Terminator).
	curLBA := uint32(isoSystemSectors + 3)

	pvdPTLLBA := curLBA
	curLBA += uint32(pvdPTLSectors)
	pvdPTMLBA := curLBA
	curLBA += uint32(pvdPTMSectors)

	jolPTLLBA := curLBA
	curLBA += uint32(jolPTLSectors)
	jolPTMLBA := curLBA
	curLBA += uint32(jolPTMSectors)

	for _, d := range allDirs {
		d.pvdLBA = curLBA
		curLBA += d.pvdLen / isoSectorSize
		if len(d.ceBlocks) > 0 {
			d.ceStartLBA = curLBA
			curLBA += uint32(len(d.ceBlocks))
		}
	}

	for _, d := range allDirs {
		d.jolietLBA = curLBA
		curLBA += d.jolietLen / isoSectorSize
	}

	dataStartLBA := curLBA
	payloadSectors := uint32(iw.spool.size / isoSectorSize)
	totalSectors := dataStartLBA + payloadSectors

	// Rebuild path tables and directory blocks with resolved LBAs.
	pvdPTL, pvdPTM = buildISOPathTable(allDirs, false)
	jolPTL, jolPTM = buildISOPathTable(allDirs, true)

	fileLBABase := func(n *isoDirNode) uint32 {
		if n.size == 0 {
			return 0
		}
		return dataStartLBA + uint32(n.spoolStart/isoSectorSize)
	}
	for _, d := range allDirs {
		_, d.ceBlocks = sizeAndBuildISODir(d, false, true, fileLBABase)
		d.pvdRecords, _ = buildDirStreamAndCE(d, false, true, fileLBABase)
		d.jolietRecs, _ = buildDirStreamAndCE(d, true, false, fileLBABase)
	}

	// Emit Volume Descriptors (Sectors 0..18).
	volLabel := iw.comment
	if volLabel == "" {
		volLabel = "PACKVECTOR_ISO"
	}
	sysArea := make([]byte, isoSystemSectors*isoSectorSize)
	if _, err := iw.out.Write(sysArea); err != nil {
		return err
	}

	pvd := buildVolumeDescriptor(1, volLabel, totalSectors, len(pvdPTL), pvdPTLLBA, pvdPTMLBA, iw.root.pvdLBA, iw.root.pvdLen, iw.now, false)
	if _, err := iw.out.Write(pvd); err != nil {
		return err
	}
	svd := buildVolumeDescriptor(2, volLabel, totalSectors, len(jolPTL), jolPTLLBA, jolPTMLBA, iw.root.jolietLBA, iw.root.jolietLen, iw.now, true)
	if _, err := iw.out.Write(svd); err != nil {
		return err
	}
	term := make([]byte, isoSectorSize)
	term[0] = 255
	copy(term[1:6], "CD001")
	term[6] = 1
	if _, err := iw.out.Write(term); err != nil {
		return err
	}

	writePadded := func(b []byte) error {
		if len(b) == 0 {
			return nil
		}
		if _, err := iw.out.Write(b); err != nil {
			return err
		}
		if rem := len(b) % isoSectorSize; rem != 0 {
			if _, err := iw.out.Write(isoZeroSector[:isoSectorSize-rem]); err != nil {
				return err
			}
		}
		return nil
	}

	if err := writePadded(pvdPTL); err != nil {
		return err
	}
	if err := writePadded(pvdPTM); err != nil {
		return err
	}
	if err := writePadded(jolPTL); err != nil {
		return err
	}
	if err := writePadded(jolPTM); err != nil {
		return err
	}

	for _, d := range allDirs {
		if err := writePadded(d.pvdRecords); err != nil {
			return err
		}
		for _, ce := range d.ceBlocks {
			if err := writePadded(ce); err != nil {
				return err
			}
		}
	}
	for _, d := range allDirs {
		if err := writePadded(d.jolietRecs); err != nil {
			return err
		}
	}

	return iw.spool.copyTo(iw.out)
}

func sectorsForBytes(n int) int {
	if n <= 0 {
		return 1
	}
	return (n + isoSectorSize - 1) / isoSectorSize
}

func assignISOShortNames(dir *isoDirNode) {
	used := make(map[string]int, len(dir.order))
	for _, name := range dir.order {
		ch := dir.children[name]
		base := sanitizeISOSegment(name, !ch.isDir)
		if count, exists := used[base]; exists {
			used[base] = count + 1
			base = disambiguateISOName(base, count+1, !ch.isDir)
		} else {
			used[base] = 1
		}
		ch.isoName = base
	}
}

func sanitizeISOSegment(name string, isFile bool) string {
	var b strings.Builder
	dot := -1
	if isFile {
		dot = strings.LastIndexByte(name, '.')
	}
	stem := name
	ext := ""
	if dot > 0 {
		stem = name[:dot]
		ext = name[dot+1:]
	}
	clean := func(s string, maxLen int) string {
		b.Reset()
		for i := 0; i < len(s) && b.Len() < maxLen; i++ {
			c := s[i]
			if c >= 'a' && c <= 'z' {
				c = c - 'a' + 'A'
			}
			if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
				b.WriteByte(c)
			} else {
				b.WriteByte('_')
			}
		}
		if b.Len() == 0 {
			return "FILE"
		}
		return b.String()
	}
	s := clean(stem, 8)
	if !isFile {
		return s
	}
	if ext != "" {
		e := clean(ext, 3)
		return s + "." + e + ";1"
	}
	return s + ".;1"
}

func disambiguateISOName(base string, idx int, isFile bool) string {
	tag := fmt.Sprintf("~%d", idx)
	if !isFile {
		prefix := base
		if len(prefix)+len(tag) > 8 {
			prefix = prefix[:max(1, 8-len(tag))]
		}
		return prefix + tag
	}
	noVer := strings.TrimSuffix(base, ";1")
	stem, ext, hasDot := strings.Cut(noVer, ".")
	if len(stem)+len(tag) > 8 {
		stem = stem[:max(1, 8-len(tag))]
	}
	if hasDot && ext != "" {
		return stem + tag + "." + ext + ";1"
	}
	return stem + tag + ".;1"
}

func buildISOPathTable(dirs []*isoDirNode, useJoliet bool) ([]byte, []byte) {
	var bufL, bufM bytes.Buffer
	dirIndex := make(map[*isoDirNode]uint16, len(dirs))
	limit := min(len(dirs), 65535)
	for i := range limit {
		dirIndex[dirs[i]] = uint16(i + 1)
	}
	for i := range limit {
		d := dirs[i]
		parentNum := uint16(1)
		if p := d.parent; p != nil {
			if idx, ok := dirIndex[p]; ok {
				parentNum = idx
			}
		}
		var nameBytes []byte
		if i == 0 {
			nameBytes = []byte{0x00}
		} else if useJoliet {
			nameBytes = encodeJolietName(d.name, 64)
		} else {
			nameBytes = []byte(d.isoName)
		}
		if len(nameBytes) > 255 {
			nameBytes = nameBytes[:255]
		}
		lba := d.pvdLBA
		if useJoliet {
			lba = d.jolietLBA
		}

		writePTEntry(&bufL, nameBytes, lba, parentNum, false)
		writePTEntry(&bufM, nameBytes, lba, parentNum, true)
	}
	return bufL.Bytes(), bufM.Bytes()
}

func writePTEntry(dst *bytes.Buffer, name []byte, lba uint32, parent uint16, bigEndian bool) {
	dst.WriteByte(byte(len(name)))
	dst.WriteByte(0)
	var b4 [4]byte
	var b2 [2]byte
	if bigEndian {
		binary.BigEndian.PutUint32(b4[:], lba)
		binary.BigEndian.PutUint16(b2[:], parent)
	} else {
		binary.LittleEndian.PutUint32(b4[:], lba)
		binary.LittleEndian.PutUint16(b2[:], parent)
	}
	dst.Write(b4[:])
	dst.Write(b2[:])
	dst.Write(name)
	if len(name)%2 != 0 {
		dst.WriteByte(0)
	}
}

func sizeAndBuildISODir(dir *isoDirNode, useJoliet bool, rockRidge bool, fileLBA func(*isoDirNode) uint32) (int, [][]byte) {
	raw, ce := buildDirStreamAndCE(dir, useJoliet, rockRidge, fileLBA)
	return len(raw), ce
}

func buildDirStreamAndCE(dir *isoDirNode, useJoliet bool, rockRidge bool, fileLBA func(*isoDirNode) uint32) ([]byte, [][]byte) {
	var out bytes.Buffer
	var ceBlocks [][]byte
	nextCESector := dir.ceStartLBA

	emitRec := func(rec []byte) {
		inSec := out.Len() % isoSectorSize
		if inSec+len(rec) > isoSectorSize {
			pad := make([]byte, isoSectorSize-inSec)
			out.Write(pad)
		}
		out.Write(rec)
	}

	selfLBA := dir.pvdLBA
	selfLen := dir.pvdLen
	parentLBA := dir.parent.pvdLBA
	parentLen := dir.parent.pvdLen
	if useJoliet {
		selfLBA = dir.jolietLBA
		selfLen = dir.jolietLen
		parentLBA = dir.parent.jolietLBA
		parentLen = dir.parent.jolietLen
	}

	var selfSU, parentSU []byte
	if rockRidge {
		var sp [7]byte
		sp[0], sp[1], sp[2], sp[3], sp[4], sp[5], sp[6] = 'S', 'P', 7, 1, 0xBE, 0xEF, 0
		var rr [5]byte
		rr[0], rr[1], rr[2], rr[3], rr[4] = 'R', 'R', 5, 1, 0x99
		selfSU = append(selfSU, sp[:]...)
		selfSU = append(selfSU, rr[:]...)
		selfSU = append(selfSU, encodeRRPX(dir.mode, 2)...)
		parentSU = encodeRRPX(dir.parent.mode, 2)
	}

	emitRec(encodeDirRecord([]byte{0x00}, selfLBA, selfLen, dir.modTime, 0x02, selfSU))
	emitRec(encodeDirRecord([]byte{0x01}, parentLBA, parentLen, dir.parent.modTime, 0x02, parentSU))

	for _, name := range dir.order {
		ch := dir.children[name]
		var isoID []byte
		if useJoliet {
			isoID = encodeJolietName(ch.name, 103)
		} else {
			isoID = []byte(ch.isoName)
		}

		var suInline []byte
		var slRec []byte
		if rockRidge {
			suInline = append(suInline, 'R', 'R', 5, 1, 0x99)
			suInline = append(suInline, encodeRRNM(ch.name)...)
			mode := ch.mode
			if ch.isDir {
				if mode == 0 {
					mode = fs.ModeDir | 0o755
				}
				suInline = append(suInline, encodeRRPX(mode, 2)...)
			} else if ch.linkTarget != "" || ch.mode&fs.ModeSymlink != 0 {
				if mode == 0 {
					mode = fs.ModeSymlink | 0o777
				}
				suInline = append(suInline, encodeRRPX(mode, 1)...)
				slRec = encodeRRSL(ch.linkTarget)
				// If combined inline size <= 254, keep SL inline.
				baseLen := 33 + len(isoID)
				if baseLen%2 != 0 {
					baseLen++
				}
				if baseLen+len(suInline)+len(slRec) <= 254 {
					suInline = append(suInline, slRec...)
					slRec = nil
				}
			} else {
				if mode == 0 {
					mode = 0o644
				}
				suInline = append(suInline, encodeRRPX(mode, 1)...)
			}
		}

		// If inline SUSP exceeds single Directory Record limit (254 bytes), spill to CE sector.
		baseLen := 33 + len(isoID)
		if baseLen%2 != 0 {
			baseLen++
		}
		if len(slRec) > 0 || baseLen+len(suInline) > 254 {
			if len(slRec) > 0 && baseLen+len(suInline) <= 226 {
				ceSec := make([]byte, isoSectorSize)
				copy(ceSec, slRec)
				ceBlocks = append(ceBlocks, ceSec)
				suInline = append(suInline, encodeRRCE(nextCESector, 0, uint32(len(slRec)))...)
				nextCESector++
			} else {
				var overflow []byte
				if rockRidge {
					overflow = append(overflow, encodeRRNM(ch.name)...)
					if len(slRec) > 0 {
						overflow = append(overflow, slRec...)
					}
					mode := ch.mode
					if mode == 0 {
						mode = 0o644
						if ch.isDir {
							mode = fs.ModeDir | 0o755
						}
					}
					suInline = encodeRRPX(mode, 1)
				}
				if len(overflow) > 0 {
					ceSec := make([]byte, isoSectorSize)
					n := copy(ceSec, overflow)
					ceBlocks = append(ceBlocks, ceSec)
					suInline = append(suInline, encodeRRCE(nextCESector, 0, uint32(n))...)
					nextCESector++
				}
			}
		}

		if ch.isDir {
			lba := ch.pvdLBA
			dlen := ch.pvdLen
			if useJoliet {
				lba = ch.jolietLBA
				dlen = ch.jolietLen
			}
			emitRec(encodeDirRecord(isoID, lba, dlen, ch.modTime, 0x02, suInline))
			continue
		}

		startLBA := uint32(0)
		if fileLBA != nil {
			startLBA = fileLBA(ch)
		}
		if ch.size <= isoMaxExtentLen {
			emitRec(encodeDirRecord(isoID, startLBA, uint32(ch.size), ch.modTime, 0x00, suInline))
		} else {
			rem := ch.size
			curLBA := startLBA
			for rem > 0 {
				chunk := min(rem, int64(isoMaxExtentLen))
				rem -= chunk
				var flags byte
				if rem > 0 {
					flags = 0x80 // multi-extent non-final
				}
				emitRec(encodeDirRecord(isoID, curLBA, uint32(chunk), ch.modTime, flags, suInline))
				curLBA += uint32((chunk + isoSectorSize - 1) / isoSectorSize)
			}
		}
	}

	if out.Len() == 0 {
		out.Write(make([]byte, isoSectorSize))
	} else if rem := out.Len() % isoSectorSize; rem != 0 {
		out.Write(make([]byte, isoSectorSize-rem))
	}
	return out.Bytes(), ceBlocks
}

func encodeDirRecord(rawName []byte, lba, dataLen uint32, modTime time.Time, flags byte, sysUse []byte) []byte {
	hdrLen := 33 + len(rawName)
	padBeforeSU := 0
	if hdrLen%2 != 0 {
		padBeforeSU = 1
	}
	total := hdrLen + padBeforeSU + len(sysUse)
	if total%2 != 0 {
		total++
	}
	if total > 254 {
		// Truncate excess sysUse safely so byte length field stays valid.
		sysUse = sysUse[:max(0, 254-hdrLen-padBeforeSU)]
		total = hdrLen + padBeforeSU + len(sysUse)
		if total%2 != 0 {
			total--
		}
	}
	rec := make([]byte, total)
	rec[0] = byte(total)
	rec[1] = 0
	putBoth32(rec[2:10], lba)
	putBoth32(rec[10:18], dataLen)
	encodeISODirTime(rec[18:25], modTime)
	rec[25] = flags
	rec[26] = 0
	rec[27] = 0
	putBoth16(rec[28:32], 1)
	rec[32] = byte(len(rawName))
	copy(rec[33:], rawName)
	copy(rec[hdrLen+padBeforeSU:], sysUse)
	return rec
}

func encodeRRNM(name string) []byte {
	b := []byte(name)
	if len(b) > 250 {
		b = b[:250]
	}
	out := make([]byte, 5+len(b))
	out[0], out[1] = 'N', 'M'
	out[2] = byte(len(out))
	out[3] = 1
	out[4] = 0
	copy(out[5:], b)
	return out
}

func encodeRRPX(mode fs.FileMode, nlink uint32) []byte {
	posix := uint32(mode.Perm())
	switch {
	case mode.IsDir():
		posix |= 0o040000
	case mode&fs.ModeSymlink != 0:
		posix |= 0o120000
	default:
		posix |= 0o100000
	}
	out := make([]byte, 36)
	out[0], out[1] = 'P', 'X'
	out[2] = 36
	out[3] = 1
	putBoth32(out[4:12], posix)
	putBoth32(out[12:20], nlink)
	putBoth32(out[20:28], 0) // uid
	putBoth32(out[28:36], 0) // gid
	return out
}

func encodeRRSL(target string) []byte {
	var comps []byte
	parts := strings.Split(target, "/")
	for i, seg := range parts {
		switch {
		case i == 0 && seg == "":
			comps = append(comps, 0x08, 0) // root "/"
		case seg == "":
			continue
		case seg == ".":
			comps = append(comps, 0x02, 0)
		case seg == "..":
			comps = append(comps, 0x04, 0)
		default:
			if len(seg) > 240 {
				seg = seg[:240]
			}
			comps = append(comps, 0x00, byte(len(seg)))
			comps = append(comps, seg...)
		}
	}
	if len(comps) > 245 {
		comps = comps[:245]
	}
	out := make([]byte, 5+len(comps))
	out[0], out[1] = 'S', 'L'
	out[2] = byte(len(out))
	out[3] = 1
	out[4] = 0
	copy(out[5:], comps)
	return out
}

func encodeRRCE(lba, off, length uint32) []byte {
	out := make([]byte, 28)
	out[0], out[1] = 'C', 'E'
	out[2] = 28
	out[3] = 1
	putBoth32(out[4:12], lba)
	putBoth32(out[12:20], off)
	putBoth32(out[20:28], length)
	return out
}

func buildVolumeDescriptor(vdType byte, label string, totalSectors uint32, ptLen int, ptL, ptM, rootLBA, rootLen uint32, now time.Time, joliet bool) []byte {
	vd := make([]byte, isoSectorSize)
	vd[0] = vdType
	copy(vd[1:6], "CD001")
	vd[6] = 1

	fillText := func(off, size int, s string) {
		if joliet {
			enc := encodeJolietName(s, size/2)
			for i := 0; i+1 < size; i += 2 {
				vd[off+i] = 0x00
				vd[off+i+1] = ' '
			}
			copy(vd[off:off+min(len(enc), size)], enc)
			return
		}
		for i := range size {
			vd[off+i] = ' '
		}
		up := strings.ToUpper(s)
		copy(vd[off:off+min(len(up), size)], up)
	}

	fillText(8, 32, "PACKVECTOR")
	fillText(40, 32, label)
	putBoth32(vd[80:88], totalSectors)
	if joliet {
		copy(vd[88:91], "%/E")
	}
	putBoth16(vd[120:124], 1)
	putBoth16(vd[124:128], 1)
	putBoth16(vd[128:132], isoSectorSize)
	putBoth32(vd[132:140], uint32(ptLen))
	binary.LittleEndian.PutUint32(vd[140:144], ptL)
	binary.BigEndian.PutUint32(vd[148:152], ptM)

	rootRec := encodeDirRecord([]byte{0x00}, rootLBA, rootLen, now, 0x02, nil)
	copy(vd[156:190], rootRec[:min(len(rootRec), 34)])

	fillText(190, 128, "PACKVECTOR VOLUME SET")
	fillText(318, 128, "PACKVECTOR")
	fillText(446, 128, "PACKVECTOR")
	fillText(574, 128, "PACKVECTOR ISO 9660 + JOLIET + ROCK RIDGE")

	decTime := formatISODecTime(now)
	copy(vd[813:830], decTime)
	copy(vd[830:847], decTime)
	copy(vd[847:864], "0000000000000000\x00")
	copy(vd[864:881], "0000000000000000\x00")
	vd[881] = 1
	return vd
}

func formatISODecTime(t time.Time) []byte {
	if t.IsZero() {
		t = time.Unix(0, 0).UTC()
	} else {
		t = t.UTC()
	}
	s := fmt.Sprintf("%04d%02d%02d%02d%02d%02d00\x00",
		t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second())
	return []byte(s)
}

func encodeISODirTime(dst []byte, t time.Time) {
	if t.IsZero() {
		t = time.Unix(0, 0).UTC()
	} else {
		t = t.UTC()
	}
	year := max(0, min(255, t.Year()-1900))
	dst[0] = byte(year)
	dst[1] = byte(t.Month())
	dst[2] = byte(t.Day())
	dst[3] = byte(t.Hour())
	dst[4] = byte(t.Minute())
	dst[5] = byte(t.Second())
	dst[6] = 0
}

func encodeJolietName(s string, maxUnits int) []byte {
	u := utf16.Encode([]rune(s))
	if len(u) > maxUnits {
		u = u[:maxUnits]
	}
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.BigEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func putBoth16(dst []byte, v uint16) {
	binary.LittleEndian.PutUint16(dst[0:2], v)
	binary.BigEndian.PutUint16(dst[2:4], v)
}

func putBoth32(dst []byte, v uint32) {
	binary.LittleEndian.PutUint32(dst[0:4], v)
	binary.BigEndian.PutUint32(dst[4:8], v)
}
