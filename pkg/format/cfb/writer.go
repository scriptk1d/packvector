// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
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
	cfbSectorSize       = 512
	cfbMiniSectorSize   = 64
	cfbMiniCutoff       = 4096
	cfbEntriesPerFAT    = cfbSectorSize / 4 // 128
	cfbDirEntrySize     = 128
	cfbDirsPerSector    = cfbSectorSize / cfbDirEntrySize // 4
	cfbHeaderDIFATCount = 109
	cfbDIFATSlotsPerSec = cfbEntriesPerFAT - 1 // 127
	cfbHybridSpoolLimit = 16 << 20

	cfbColorRed   uint8 = 0
	cfbColorBlack uint8 = 1
)

func newCFBWriter(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("cfb: output writer is nil")
	}
	return &cfbWriter{
		ctx:      ctx,
		out:      w,
		fatSpool: &cfbSpool{},
		root: &cfbNode{
			name:     "Root Entry",
			objType:  dirTypeRoot,
			modTime:  time.Now().UTC(),
			children: make(map[string]*cfbNode),
		},
	}, nil
}

const cfbSpoolSlabSize = 512 << 10

var (
	cfbSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, cfbSpoolSlabSize)
			return &b
		},
	}
	cfbZeroSector [cfbSectorSize]byte
)

type cfbSpool struct {
	slabs    [cfbHybridSpoolLimit / cfbSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *cfbSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-cfb-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(cfbSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		cfbSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *cfbSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > cfbHybridSpoolLimit {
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
		slabIdx := int(s.size / cfbSpoolSlabSize)
		slabOff := int(s.size % cfbSpoolSlabSize)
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
			ptr = cfbSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

func (s *cfbSpool) padToSector() error {
	rem := s.size % cfbSectorSize
	if rem == 0 {
		return nil
	}
	_, err := s.Write(cfbZeroSector[:cfbSectorSize-rem])
	return err
}

func (s *cfbSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
	if !s.spilled {
		rem := s.size
		for i := 0; i < s.numSlabs && rem > 0; i++ {
			n := int(min(int64(cfbSpoolSlabSize), rem))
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

func (s *cfbSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			cfbSlabPool.Put(s.slabs[i])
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

type cfbNode struct {
	name       string
	u16        []uint16
	objType    uint8
	modTime    time.Time
	size       int64
	useMini    bool
	startSect  uint32 // mini-sector start when useMini, FAT sector start assigned in Close otherwise
	spoolStart int64  // byte offset inside fatSpool when !useMini && size >= cfbMiniCutoff

	children map[string]*cfbNode
	sorted   []*cfbNode

	// Directory table assignment & RB-tree links
	dirID   uint32
	color   uint8
	leftID  uint32
	rightID uint32
	childID uint32
}

type cfbWriter struct {
	ctx        context.Context
	out        io.Writer
	root       *cfbNode
	miniStream bytes.Buffer
	miniFAT    []uint32
	fatSpool   *cfbSpool
	fatStreams []*cfbNode
	mu         sync.Mutex
	closed     bool
	active     *cfbEntryWriter
}

func (cw *cfbWriter) SetComment(string) error { return nil }

func (cw *cfbWriter) ensurePathLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) (*cfbNode, error) {
	parts := strings.Split(cleanPath, "/")
	if len(parts) > maxDirDepth {
		return nil, fmt.Errorf("cfb: directory depth %d exceeds limit %d", len(parts), maxDirDepth)
	}
	cur := cw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		u16 := utf16.Encode([]rune(seg))
		if len(u16) == 0 || len(u16) > 31 {
			return nil, fmt.Errorf("cfb: entry segment %q must be 1..31 UTF-16 code units", seg)
		}
		last := i == len(parts)-1

		node, exactOK := cur.children[seg]
		if !exactOK {
			// Check for case-insensitive MS-CFB sibling collision.
			for _, existing := range cur.children {
				if cfbCompareUTF16Names(existing.u16, u16) == 0 {
					node = existing
					break
				}
			}
		}

		if node != nil {
			if !last {
				if node.objType != dirTypeStorage {
					return nil, fmt.Errorf("cfb: path component %q is a stream, not a storage", seg)
				}
				cur = node
				continue
			}
			if isDir && node.objType == dirTypeStorage {
				if !hdr.ModTime.IsZero() {
					node.modTime = hdr.ModTime
				}
				return node, nil
			}
			return nil, fmt.Errorf("cfb: duplicate case-insensitive entry %q", cleanPath)
		}

		objType := dirTypeStorage
		if last && !isDir {
			objType = dirTypeStream
		}
		node = &cfbNode{
			name:     seg,
			u16:      u16,
			objType:  objType,
			modTime:  hdr.ModTime,
			children: make(map[string]*cfbNode),
			leftID:   noStream,
			rightID:  noStream,
			childID:  noStream,
		}
		if objType == dirTypeStream {
			node.startSect = endOfChain
		}
		cur.children[seg] = node
		cur = node
	}
	return cur, nil
}

func (cw *cfbWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rawNorm := strings.ReplaceAll(hdr.Path, "\\", "/")
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(rawNorm, "/")
	cleanPath := strings.Trim(path.Clean("/"+rawNorm), "/")
	if cleanPath == "" || cleanPath == "." {
		return cfbNoopCloser{}, nil
	}

	cw.mu.Lock()
	defer cw.mu.Unlock()
	if cw.closed {
		return nil, errors.New("cfb: writer is closed")
	}
	if cw.active != nil {
		return nil, errors.New("cfb: concurrent CreateEntry streams are not supported")
	}

	if isDir {
		if _, err := cw.ensurePathLocked(cleanPath, true, hdr); err != nil {
			return nil, err
		}
		return cfbNoopCloser{}, nil
	}

	// Validate path components before accepting payload writes.
	parts := strings.Split(cleanPath, "/")
	if len(parts) > maxDirDepth {
		return nil, fmt.Errorf("cfb: directory depth %d exceeds limit %d", len(parts), maxDirDepth)
	}
	for _, seg := range parts {
		u16 := utf16.Encode([]rune(seg))
		if len(u16) == 0 || len(u16) > 31 {
			return nil, fmt.Errorf("cfb: entry segment %q must be 1..31 UTF-16 code units", seg)
		}
	}

	ew := &cfbEntryWriter{
		cw:        cw,
		cleanPath: cleanPath,
		hdr:       hdr,
	}
	cw.active = ew
	return ew, nil
}

type cfbNoopCloser struct{}

func (cfbNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (cfbNoopCloser) Close() error                { return nil }

type cfbEntryWriter struct {
	cw         *cfbWriter
	cleanPath  string
	hdr        vfs.EntryHeader
	miniBuf    []byte
	inFATSpool bool
	spoolStart int64
	written    int64
	closed     bool
}

func (ew *cfbEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("cfb: write to closed entry")
	}
	if err := ew.cw.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ew.written+int64(len(p)) > 0xffffffff {
		return 0, fmt.Errorf("cfb: stream %q exceeds 4 GiB CFBF v3 limit", ew.cleanPath)
	}

	if !ew.inFATSpool {
		if int64(len(ew.miniBuf))+int64(len(p)) < cfbMiniCutoff {
			ew.miniBuf = append(ew.miniBuf, p...)
			ew.written += int64(len(p))
			return len(p), nil
		}
		if err := ew.cw.fatSpool.padToSector(); err != nil {
			return 0, err
		}
		ew.spoolStart = ew.cw.fatSpool.size
		ew.inFATSpool = true
		if len(ew.miniBuf) > 0 {
			if _, err := ew.cw.fatSpool.Write(ew.miniBuf); err != nil {
				return 0, err
			}
			ew.miniBuf = nil
		}
	}

	n, err := ew.cw.fatSpool.Write(p)
	ew.written += int64(n)
	return n, err
}

func (ew *cfbEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true

	ew.cw.mu.Lock()
	defer ew.cw.mu.Unlock()
	if ew.cw.active == ew {
		ew.cw.active = nil
	}
	if ew.cw.closed {
		return errors.New("cfb: writer is closed")
	}

	node, err := ew.cw.ensurePathLocked(ew.cleanPath, false, ew.hdr)
	if err != nil {
		return err
	}
	node.size = ew.written

	if ew.written == 0 {
		node.startSect = endOfChain
		return nil
	}

	if !ew.inFATSpool {
		// Store in MiniStream (64-byte mini-sectors) and record chain in MiniFAT.
		startMini := uint32(len(ew.cw.miniFAT))
		numMini := (len(ew.miniBuf) + cfbMiniSectorSize - 1) / cfbMiniSectorSize
		ew.cw.miniStream.Write(ew.miniBuf)
		if rem := len(ew.miniBuf) % cfbMiniSectorSize; rem != 0 {
			var zeros [cfbMiniSectorSize]byte
			ew.cw.miniStream.Write(zeros[:cfbMiniSectorSize-rem])
		}
		for i := range numMini {
			next := endOfChain
			if i+1 < numMini {
				next = startMini + uint32(i+1)
			}
			ew.cw.miniFAT = append(ew.cw.miniFAT, next)
		}
		node.useMini = true
		node.startSect = startMini
		ew.miniBuf = nil
		return nil
	}

	if err := ew.cw.fatSpool.padToSector(); err != nil {
		return err
	}
	node.useMini = false
	node.spoolStart = ew.spoolStart
	ew.cw.fatStreams = append(ew.cw.fatStreams, node)
	return nil
}

func (cw *cfbWriter) Close() error {
	cw.mu.Lock()
	if cw.closed {
		cw.mu.Unlock()
		return nil
	}
	active := cw.active
	cw.active = nil
	cw.closed = true
	cw.mu.Unlock()

	defer cw.fatSpool.cleanup()
	if active != nil {
		return errors.New("cfb: closed while entry stream still open")
	}

	if err := cw.fatSpool.padToSector(); err != nil {
		return err
	}

	// 1. Sort every storage's children in strict MS-CFB order and assign dense directory IDs in BFS order.
	allNodes := make([]*cfbNode, 0, 64)
	cw.root.dirID = 0
	cw.root.color = cfbColorBlack
	cw.root.leftID = noStream
	cw.root.rightID = noStream
	cw.root.childID = noStream
	allNodes = append(allNodes, cw.root)

	for qi := 0; qi < len(allNodes); qi++ {
		parent := allNodes[qi]
		if parent.objType != dirTypeRoot && parent.objType != dirTypeStorage {
			continue
		}
		if len(parent.children) == 0 {
			parent.childID = noStream
			continue
		}
		parent.sorted = make([]*cfbNode, 0, len(parent.children))
		for _, ch := range parent.children {
			parent.sorted = append(parent.sorted, ch)
		}
		slices.SortFunc(parent.sorted, func(a, b *cfbNode) int {
			return cfbCompareUTF16Names(a.u16, b.u16)
		})
		for _, ch := range parent.sorted {
			ch.dirID = uint32(len(allNodes))
			allNodes = append(allNodes, ch)
		}
		parent.childID = buildBalancedCFBRedBlackTree(parent.sorted)
	}

	// 2. Compute sector counts for Directory, MiniFAT, MiniStream, and FAT streams.
	dirSectors := (len(allNodes) + cfbDirsPerSector - 1) / cfbDirsPerSector
	miniStreamBytes := cw.miniStream.Bytes()
	miniStreamSectors := 0
	if len(miniStreamBytes) > 0 {
		miniStreamSectors = (len(miniStreamBytes) + cfbSectorSize - 1) / cfbSectorSize
	}
	miniFATSectors := 0
	if len(cw.miniFAT) > 0 {
		miniFATSectors = (len(cw.miniFAT)*4 + cfbSectorSize - 1) / cfbSectorSize
	}

	var fatStreamSectsTotal int
	for _, n := range cw.fatStreams {
		fatStreamSectsTotal += int((n.size + cfbSectorSize - 1) / cfbSectorSize)
	}

	nonFATSectors := dirSectors + miniFATSectors + miniStreamSectors + fatStreamSectsTotal
	numFATSectors := 1
	numDIFATSectors := 0
	for {
		numDIFATSectors = 0
		if numFATSectors > cfbHeaderDIFATCount {
			numDIFATSectors = (numFATSectors - cfbHeaderDIFATCount + cfbDIFATSlotsPerSec - 1) / cfbDIFATSlotsPerSec
		}
		if numFATSectors*cfbEntriesPerFAT >= nonFATSectors+numFATSectors+numDIFATSectors {
			break
		}
		numFATSectors++
	}
	if numFATSectors > 65536 {
		return errors.New("cfb: image exceeds maximum FAT sector count (65536)")
	}

	totalSectors := nonFATSectors + numFATSectors + numDIFATSectors

	// 3. Allocate sequential sectors and build the FAT table.
	fatLen := numFATSectors * cfbEntriesPerFAT
	fat := make([]uint32, fatLen)
	for i := range fat {
		fat[i] = freeSect
	}

	curSect := uint32(0)

	// Overflow DIFAT sectors (0 .. numDIFATSectors-1)
	firstDIFAT := endOfChain
	if numDIFATSectors > 0 {
		firstDIFAT = curSect
		for range numDIFATSectors {
			fat[curSect] = difatSect
			curSect++
		}
	}

	// FAT sectors
	fatSectIDs := make([]uint32, numFATSectors)
	for i := range numFATSectors {
		fatSectIDs[i] = curSect
		fat[curSect] = fatSect
		curSect++
	}

	allocChain := func(count int) uint32 {
		if count <= 0 {
			return endOfChain
		}
		start := curSect
		for i := range count {
			next := endOfChain
			if i+1 < count {
				next = curSect + 1
			}
			fat[curSect] = next
			curSect++
		}
		return start
	}

	firstDirSect := allocChain(dirSectors)
	firstMiniFAT := allocChain(miniFATSectors)
	if miniStreamSectors > 0 {
		cw.root.startSect = allocChain(miniStreamSectors)
		cw.root.size = int64(len(miniStreamBytes))
	} else {
		cw.root.startSect = endOfChain
		cw.root.size = 0
	}

	for _, n := range cw.fatStreams {
		nSects := int((n.size + cfbSectorSize - 1) / cfbSectorSize)
		n.startSect = allocChain(nSects)
	}

	if int(curSect) != totalSectors {
		return fmt.Errorf("cfb: internal sector layout mismatch (%d != %d)", curSect, totalSectors)
	}

	// 4. Emit CFBF v3 Header (512 bytes).
	var hdr [cfbHeaderSize]byte
	copy(hdr[0:8], cfbMagic)
	binary.LittleEndian.PutUint16(hdr[24:26], 0x003e) // minor version
	binary.LittleEndian.PutUint16(hdr[26:28], 3)      // major version 3
	binary.LittleEndian.PutUint16(hdr[28:30], 0xfffe) // little-endian
	binary.LittleEndian.PutUint16(hdr[30:32], 9)      // 2^9 = 512B sectors
	binary.LittleEndian.PutUint16(hdr[32:34], 6)      // 2^6 = 64B mini sectors
	// hdr[40:44] numDirSectors MUST be 0 for v3.
	binary.LittleEndian.PutUint32(hdr[44:48], uint32(numFATSectors))
	binary.LittleEndian.PutUint32(hdr[48:52], firstDirSect)
	binary.LittleEndian.PutUint32(hdr[56:60], cfbMiniCutoff)
	binary.LittleEndian.PutUint32(hdr[60:64], firstMiniFAT)
	binary.LittleEndian.PutUint32(hdr[64:68], uint32(miniFATSectors))
	binary.LittleEndian.PutUint32(hdr[68:72], firstDIFAT)
	binary.LittleEndian.PutUint32(hdr[72:76], uint32(numDIFATSectors))

	for i := range cfbHeaderDIFATCount {
		slot := freeSect
		if i < numFATSectors {
			slot = fatSectIDs[i]
		}
		binary.LittleEndian.PutUint32(hdr[76+i*4:76+(i+1)*4], slot)
	}
	if _, err := cw.out.Write(hdr[:]); err != nil {
		return err
	}

	// 5. Emit overflow DIFAT sectors (if numFATSectors > 109).
	var secBuf [cfbSectorSize]byte
	if numDIFATSectors > 0 {
		remIdx := cfbHeaderDIFATCount
		for d := range numDIFATSectors {
			for i := range cfbDIFATSlotsPerSec {
				slot := freeSect
				if remIdx < numFATSectors {
					slot = fatSectIDs[remIdx]
					remIdx++
				}
				binary.LittleEndian.PutUint32(secBuf[i*4:(i+1)*4], slot)
			}
			nextDIFAT := endOfChain
			if d+1 < numDIFATSectors {
				nextDIFAT = firstDIFAT + uint32(d+1)
			}
			binary.LittleEndian.PutUint32(secBuf[cfbDIFATSlotsPerSec*4:cfbSectorSize], nextDIFAT)
			if _, err := cw.out.Write(secBuf[:]); err != nil {
				return err
			}
		}
	}

	// 6. Emit FAT sectors.
	for fsIdx := range numFATSectors {
		base := fsIdx * cfbEntriesPerFAT
		for i := range cfbEntriesPerFAT {
			binary.LittleEndian.PutUint32(secBuf[i*4:(i+1)*4], fat[base+i])
		}
		if _, err := cw.out.Write(secBuf[:]); err != nil {
			return err
		}
	}

	// 7. Emit Directory sectors.
	dirBuf := make([]byte, dirSectors*cfbSectorSize)
	for i := len(allNodes); i < dirSectors*cfbDirsPerSector; i++ {
		off := i * cfbDirEntrySize
		binary.LittleEndian.PutUint32(dirBuf[off+68:off+72], noStream)
		binary.LittleEndian.PutUint32(dirBuf[off+72:off+76], noStream)
		binary.LittleEndian.PutUint32(dirBuf[off+76:off+80], noStream)
	}
	for i, n := range allNodes {
		encodeCFBDirEntry(dirBuf[i*cfbDirEntrySize:(i+1)*cfbDirEntrySize], n)
	}
	if _, err := cw.out.Write(dirBuf); err != nil {
		return err
	}

	// 8. Emit MiniFAT sectors.
	if miniFATSectors > 0 {
		miniFATTotal := miniFATSectors * cfbEntriesPerFAT
		for idx := 0; idx < miniFATTotal; idx += cfbEntriesPerFAT {
			for i := range cfbEntriesPerFAT {
				val := freeSect
				if idx+i < len(cw.miniFAT) {
					val = cw.miniFAT[idx+i]
				}
				binary.LittleEndian.PutUint32(secBuf[i*4:(i+1)*4], val)
			}
			if _, err := cw.out.Write(secBuf[:]); err != nil {
				return err
			}
		}
	}

	// 9. Emit MiniStream sectors (padded to 512B sector boundary).
	if miniStreamSectors > 0 {
		if _, err := cw.out.Write(miniStreamBytes); err != nil {
			return err
		}
		if rem := len(miniStreamBytes) % cfbSectorSize; rem != 0 {
			var zeros [cfbSectorSize]byte
			if _, err := cw.out.Write(zeros[:cfbSectorSize-rem]); err != nil {
				return err
			}
		}
	}

	// 10. Emit large FAT streams (>= 4096B).
	return cw.fatSpool.copyTo(cw.out)
}

func cfbUpperCodeUnit(u uint16) uint16 {
	if u >= 'a' && u <= 'z' {
		return u - 'a' + 'A'
	}
	if u < 0x80 {
		return u
	}
	up := unicode.ToUpper(rune(u))
	if up >= 0 && up <= 0xffff {
		return uint16(up)
	}
	return u
}

func cfbCompareUTF16Names(a, b []uint16) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	for i := range a {
		ua := cfbUpperCodeUnit(a[i])
		ub := cfbUpperCodeUnit(b[i])
		if ua != ub {
			if ua < ub {
				return -1
			}
			return 1
		}
	}
	return 0
}

// buildBalancedCFBRedBlackTree constructs a valid, minimal-height MS-CFB Red-Black Tree
// over nodes sorted in strict MS-CFB order and returns the root directory ID.
func buildBalancedCFBRedBlackTree(sorted []*cfbNode) uint32 {
	n := len(sorted)
	if n == 0 {
		return noStream
	}
	maxDepth := bits.Len(uint(n)) - 1
	var build func(lo, hi, depth int) uint32
	build = func(lo, hi, depth int) uint32 {
		if lo > hi {
			return noStream
		}
		mid := lo + (hi-lo)/2
		nd := sorted[mid]
		if depth > 0 && depth == maxDepth {
			nd.color = cfbColorRed
		} else {
			nd.color = cfbColorBlack
		}
		nd.leftID = build(lo, mid-1, depth+1)
		nd.rightID = build(mid+1, hi, depth+1)
		return nd.dirID
	}
	return build(0, n-1, 0)
}

func encodeCFBDirEntry(dst []byte, n *cfbNode) {
	u16 := n.u16
	if len(u16) == 0 {
		u16 = utf16.Encode([]rune(n.name))
	}
	if len(u16) > 31 {
		u16 = u16[:31]
	}
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(dst[i*2:(i+1)*2], v)
	}
	binary.LittleEndian.PutUint16(dst[len(u16)*2:(len(u16)+1)*2], 0)
	binary.LittleEndian.PutUint16(dst[64:66], uint16((len(u16)+1)*2))

	dst[66] = n.objType
	dst[67] = n.color
	binary.LittleEndian.PutUint32(dst[68:72], n.leftID)
	binary.LittleEndian.PutUint32(dst[72:76], n.rightID)
	binary.LittleEndian.PutUint32(dst[76:80], n.childID)

	ft := timeToFiletime(n.modTime)
	binary.LittleEndian.PutUint64(dst[100:108], ft)
	binary.LittleEndian.PutUint64(dst[108:116], ft)

	startSect := n.startSect
	if n.objType == dirTypeStorage {
		startSect = 0
	}
	binary.LittleEndian.PutUint32(dst[116:120], startSect)
	binary.LittleEndian.PutUint64(dst[120:128], uint64(max(n.size, 0)))
}

func timeToFiletime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	const epochDiff = 116444736000000000
	u := t.UTC()
	ticks := u.Unix()*10_000_000 + int64(u.Nanosecond())/100 + epochDiff
	if ticks <= 0 {
		return 0
	}
	return uint64(ticks)
}
