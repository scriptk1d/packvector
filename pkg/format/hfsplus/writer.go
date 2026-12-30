// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package hfsplus

import (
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
	hfsBlockSize        = 4096
	hfsBTreeNodeSize    = 4096
	hfsExtNodeSize      = 4096
	hfsHybridSpoolLimit = 16 << 20

	hfsExtentsCNID    uint32 = 3
	hfsAllocationCNID uint32 = 6
	hfsFirstUserCNID  uint32 = 16

	btNodeIndex  int8 = 0
	btNodeHeader int8 = 1
	btNodeMap    int8 = 2
	btNodeLeaf   int8 = -1
)

func newHFSPlusWriter(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("hfsplus: output writer is nil")
	}
	return &hfsWriter{
		ctx: ctx,
		out: w,
		now: time.Now().UTC(),
		root: &hfsNode{
			isDir:    true,
			cnid:     hfsRootCNID,
			mode:     fs.ModeDir | 0o755,
			children: make(map[string]*hfsNode),
			folded:   make(map[string]string),
		},
	}, nil
}

const hfsSpoolSlabSize = 512 << 10

var (
	hfsSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, hfsSpoolSlabSize)
			return &b
		},
	}
	hfsZeroBlock [hfsBlockSize]byte
)

type hfsSpool struct {
	slabs    [hfsHybridSpoolLimit / hfsSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *hfsSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-hfsplus-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(hfsSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		hfsSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *hfsSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > hfsHybridSpoolLimit {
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
		slabIdx := int(s.size / hfsSpoolSlabSize)
		slabOff := int(s.size % hfsSpoolSlabSize)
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
			ptr = hfsSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

func (s *hfsSpool) copyRangeDirect(dst io.Writer, off, length int64) error {
	if length <= 0 {
		return nil
	}
	cur := off
	rem := length
	for rem > 0 {
		slabIdx := int(cur / hfsSpoolSlabSize)
		slabOff := int(cur % hfsSpoolSlabSize)
		take := int(min(rem, int64(hfsSpoolSlabSize-slabOff)))
		if _, err := dst.Write((*s.slabs[slabIdx])[slabOff : slabOff+take]); err != nil {
			return err
		}
		cur += int64(take)
		rem -= int64(take)
	}
	return nil
}

func (s *hfsSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			hfsSlabPool.Put(s.slabs[i])
			s.slabs[i] = nil
		}
	}
	s.numSlabs = 0
	s.spilled = false
	s.size = 0
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type hfsNode struct {
	name       string
	isDir      bool
	isSymlink  bool
	cnid       uint32
	mode       fs.FileMode
	uid        int
	gid        int
	modTime    time.Time
	size       int64
	superseded bool
	children   map[string]*hfsNode
	folded     map[string]string
	order      []string
	parent     *hfsNode

	startBlock uint32
	blockCount uint32
}

type hfsWriter struct {
	ctx       context.Context
	out       io.Writer
	comment   string
	now       time.Time
	spool     hfsSpool
	root      *hfsNode
	fileOrder []*hfsNode
	mu        sync.Mutex
	closed    bool
	active    bool
}

func (hw *hfsWriter) SetComment(comment string) error {
	hw.mu.Lock()
	hw.comment = strings.TrimSpace(comment)
	hw.mu.Unlock()
	return nil
}

func (hw *hfsWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) *hfsNode {
	parts := strings.Split(cleanPath, "/")
	cur := hw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		foldKey := hfsFoldStringKey(seg)
		existingName, hasFold := cur.folded[foldKey]
		var node *hfsNode
		if hasFold {
			node = cur.children[existingName]
		}
		if node == nil {
			node = &hfsNode{
				name:     seg,
				isDir:    !last || isDir,
				mode:     fs.ModeDir | 0o755,
				modTime:  hdr.ModTime,
				children: make(map[string]*hfsNode),
				folded:   make(map[string]string),
				parent:   cur,
			}
			cur.children[seg] = node
			cur.folded[foldKey] = seg
			cur.order = append(cur.order, seg)
		} else if last && !isDir && !node.isDir {
			node.superseded = true
			newNode := &hfsNode{
				name:     seg,
				children: make(map[string]*hfsNode),
				folded:   make(map[string]string),
				parent:   cur,
			}
			delete(cur.children, existingName)
			cur.children[seg] = newNode
			cur.folded[foldKey] = seg
			if existingName != seg {
				for idx, o := range cur.order {
					if o == existingName {
						cur.order[idx] = seg
						break
					}
				}
			}
			node = newNode
		}
		if last {
			node.isDir = isDir
			node.isSymlink = !isDir && hdr.Mode&fs.ModeSymlink != 0
			node.mode = hdr.Mode
			if node.mode == 0 {
				if isDir {
					node.mode = fs.ModeDir | 0o755
				} else if node.isSymlink {
					node.mode = fs.ModeSymlink | 0o777
				} else {
					node.mode = 0o644
				}
			} else if node.isSymlink && node.mode.Perm() == 0 {
				node.mode |= 0o777
			}
			node.uid = hdr.UID
			node.gid = hdr.GID
			node.modTime = hdr.ModTime
		}
		cur = node
	}
	return cur
}

func (hw *hfsWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/")
	isSym := hdr.Mode&fs.ModeSymlink != 0
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return hfsNoopCloser{}, nil
	}

	hw.mu.Lock()
	defer hw.mu.Unlock()
	if hw.closed {
		return nil, errors.New("hfsplus: writer is closed")
	}
	if isDir {
		hw.ensureNodeLocked(cleanPath, true, hdr)
		return hfsNoopCloser{}, nil
	}
	if isSym {
		node := hw.ensureNodeLocked(cleanPath, false, hdr)
		symBytes := []byte(hdr.LinkTarget)
		node.size = int64(len(symBytes))
		if len(symBytes) > 0 {
			if _, err := hw.spool.Write(symBytes); err != nil {
				return nil, err
			}
			hw.fileOrder = append(hw.fileOrder, node)
		}
		return hfsNoopCloser{}, nil
	}
	if hw.active {
		return nil, errors.New("hfsplus: concurrent CreateEntry streams are not supported")
	}
	hw.active = true
	return &hfsEntryWriter{
		hw:        hw,
		cleanPath: cleanPath,
		hdr:       hdr,
	}, nil
}

type hfsNoopCloser struct{}

func (hfsNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (hfsNoopCloser) Close() error                { return nil }

type hfsEntryWriter struct {
	hw        *hfsWriter
	cleanPath string
	hdr       vfs.EntryHeader
	written   int64
	closed    bool
}

func (ew *hfsEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("hfsplus: write to closed entry")
	}
	n, err := ew.hw.spool.Write(p)
	ew.written += int64(n)
	return n, err
}

func (ew *hfsEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	ew.hw.mu.Lock()
	defer ew.hw.mu.Unlock()
	ew.hw.active = false
	if ew.hw.closed {
		return errors.New("hfsplus: writer is closed")
	}
	node := ew.hw.ensureNodeLocked(ew.cleanPath, false, ew.hdr)
	node.size = ew.written
	if ew.written > 0 {
		ew.hw.fileOrder = append(ew.hw.fileOrder, node)
	}
	return nil
}

func (hw *hfsWriter) Close() error {
	hw.mu.Lock()
	if hw.closed {
		hw.mu.Unlock()
		return nil
	}
	if hw.active {
		hw.mu.Unlock()
		return errors.New("hfsplus: cannot close while an entry stream is open")
	}
	hw.closed = true
	hw.mu.Unlock()
	defer hw.spool.cleanup()

	if err := hw.ctx.Err(); err != nil {
		return err
	}

	volName := hw.comment
	if volName == "" {
		volName = "PackVector"
	}
	hw.root.name = volName
	hw.root.isDir = true
	hw.root.cnid = hfsRootCNID
	hw.root.mode = fs.ModeDir | 0o755
	hw.root.modTime = hw.now

	// Assign CNIDs >= 16 deterministically in BFS order.
	nextCNID := hfsFirstUserCNID
	var allDirs []*hfsNode
	var allFiles []*hfsNode
	queue := []*hfsNode{hw.root}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		slices.Sort(d.order)
		allDirs = append(allDirs, d)
		for _, name := range d.order {
			ch := d.children[name]
			ch.cnid = nextCNID
			nextCNID++
			if ch.isDir {
				queue = append(queue, ch)
			} else {
				allFiles = append(allFiles, ch)
			}
		}
	}

	folderCount := uint32(len(allDirs) - 1) // TN1150: folderCount excludes root folder
	fileCount := uint32(len(allFiles))

	// First compute data block counts per file to know total dataBlocks before fixed-point layout.
	var dataBlocks uint32
	for _, fn := range hw.fileOrder {
		if fn.superseded || fn.size <= 0 {
			continue
		}
		fn.blockCount = uint32((fn.size + hfsBlockSize - 1) / hfsBlockSize)
		dataBlocks += fn.blockCount
	}

	// Build catalog records ONCE into a pooled arena and plan Catalog B-Tree layout.
	// File dataFork startBlock values are patched in-place once allocBlocks is solved.
	arena := getHFSCatArena()
	defer putHFSCatArena(arena)
	hw.buildCatalogRecordsInto(arena, allDirs, allFiles)
	plan, err := planHFSBTree(arena, hfsBTreeNodeSize)
	if err != nil {
		return err
	}
	catNodes := plan.totalNodes

	const extNodes = uint32(1)
	nonAllocBlocks := 1 + extNodes + catNodes + dataBlocks + 1 // Block 0 VH + Extents + Catalog + Data + Last Block altVH
	allocBlocks := uint32(1)
	var totalBlocks uint32
	for {
		totalBlocks = nonAllocBlocks + allocBlocks
		need := max(1, (totalBlocks+(8*hfsBlockSize)-1)/(8*hfsBlockSize))
		if need == allocBlocks {
			break
		}
		allocBlocks = need
	}

	allocStartBlock := uint32(1)
	extStartBlock := allocStartBlock + allocBlocks
	catStartBlock := extStartBlock + extNodes
	dataStartBlock := catStartBlock + catNodes

	curDataBlock := dataStartBlock
	for _, fn := range hw.fileOrder {
		if fn.superseded || fn.size <= 0 {
			fn.startBlock = 0
			continue
		}
		fn.startBlock = curDataBlock
		curDataBlock += fn.blockCount
	}

	// Patch finalized startBlock directly into the already-built Catalog file records.
	for i := range arena.recs {
		r := &arena.recs[i]
		if r.fileNode != nil && r.fileNode.size > 0 {
			off := r.recOff + r.keyLen + 104
			binary.BigEndian.PutUint32(arena.buf[off:off+4], r.fileNode.startBlock)
		}
	}

	// Build 512B Volume Header (used for both Primary at +1024 and Alternate at totalSize - 1024).
	var vh [512]byte
	buildHFSVolumeHeaderInto(
		vh[:],
		hw.now, fileCount, folderCount, totalBlocks, 0, nextCNID,
		allocStartBlock, allocBlocks,
		extStartBlock, extNodes,
		catStartBlock, catNodes,
	)

	// 1. Write Block 0 (1024B zero pad + 512B VH + 2560B zero pad).
	var blkBuf [hfsBlockSize]byte
	copy(blkBuf[hfsVolHeaderOff:hfsVolHeaderOff+512], vh[:])
	if _, err := hw.out.Write(blkBuf[:]); err != nil {
		return err
	}

	// 2. Stream MSB-first Allocation Bitmap covering all totalBlocks (all allocated).
	if err := writeHFSAllocBitmap(hw.out, blkBuf[:], allocBlocks, totalBlocks); err != nil {
		return err
	}

	// 3. Write Extents Overflow B-Tree header node (Node 0 only).
	encodeBTreeHeaderNodeInto(blkBuf[:], hfsExtNodeSize, 0, 0, 0, 0, 0, 10, 1, 0x00, 0x0002, nil)
	if _, err := hw.out.Write(blkBuf[:hfsExtNodeSize]); err != nil {
		return err
	}

	// 4. Stream Catalog B-Tree nodes using reusable block buffer.
	if err := writeHFSBTreeTo(hw.out, blkBuf[:], arena, plan, hfsBTreeNodeSize, 516, 0xcf, 0x0006); err != nil {
		return err
	}

	// 5. Stream file/symlink payloads sequentially from spool, padding each to 4096B block boundary.
	if !hw.spool.spilled {
		var curOff int64
		for _, fn := range hw.fileOrder {
			if fn.superseded {
				curOff += fn.size
				continue
			}
			if fn.size <= 0 {
				continue
			}
			if err := hw.spool.copyRangeDirect(hw.out, curOff, fn.size); err != nil {
				return err
			}
			curOff += fn.size
			if rem := int(fn.size % hfsBlockSize); rem != 0 {
				if _, err := hw.out.Write(hfsZeroBlock[:hfsBlockSize-rem]); err != nil {
					return err
				}
			}
		}
	} else {
		if _, err := hw.spool.tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		copyBuf := vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(copyBuf)
		for _, fn := range hw.fileOrder {
			if fn.superseded {
				if fn.size > 0 {
					if _, err := hw.spool.tmp.Seek(fn.size, io.SeekCurrent); err != nil {
						return err
					}
				}
				continue
			}
			if fn.size <= 0 {
				continue
			}
			rem := fn.size
			for rem > 0 {
				want := int(min(rem, int64(len(copyBuf))))
				n, rErr := hw.spool.tmp.Read(copyBuf[:want])
				if n > 0 {
					if _, wErr := hw.out.Write(copyBuf[:n]); wErr != nil {
						return wErr
					}
					rem -= int64(n)
				}
				if rErr != nil {
					if rErr == io.EOF && rem == 0 {
						break
					}
					if rErr == io.EOF {
						return io.ErrUnexpectedEOF
					}
					return rErr
				}
			}
			if remPad := int(fn.size % hfsBlockSize); remPad != 0 {
				if _, err := hw.out.Write(hfsZeroBlock[:hfsBlockSize-remPad]); err != nil {
					return err
				}
			}
		}
	}

	// 6. Write Final Block containing Alternate Volume Header at [totalSize - 1024 : totalSize - 512].
	clear(blkBuf[:])
	copy(blkBuf[hfsBlockSize-1024:hfsBlockSize-512], vh[:])
	_, err = hw.out.Write(blkBuf[:])
	return err
}

func writeHFSAllocBitmap(w io.Writer, blkBuf []byte, allocBlocks, totalBlocks uint32) error {
	bitsPerBlock := uint32(hfsBlockSize) * 8
	remBits := totalBlocks
	for range allocBlocks {
		if remBits >= bitsPerBlock {
			for i := range blkBuf {
				blkBuf[i] = 0xff
			}
			remBits -= bitsPerBlock
		} else {
			clear(blkBuf)
			fullBytes := int(remBits / 8)
			for i := range fullBytes {
				blkBuf[i] = 0xff
			}
			if tail := remBits % 8; tail != 0 {
				blkBuf[fullBytes] = byte(0xff << (8 - tail))
			}
			remBits = 0
		}
		if _, err := w.Write(blkBuf); err != nil {
			return err
		}
	}
	return nil
}

func buildHFSVolumeHeaderInto(
	vh []byte,
	now time.Time,
	fileCount, folderCount, totalBlocks, freeBlocks, nextCNID uint32,
	allocStart, allocBlocks uint32,
	extStart, extBlocks uint32,
	catStart, catBlocks uint32,
) {
	clear(vh[:512])
	binary.BigEndian.PutUint16(vh[0:2], hfsPlusSig)
	binary.BigEndian.PutUint16(vh[2:4], 4)
	binary.BigEndian.PutUint32(vh[4:8], 0x00000100) // kHFSVolumeUnmountedMask
	binary.BigEndian.PutUint32(vh[8:12], 0x31302e30)
	macNow := encodeHFSTime(now)
	binary.BigEndian.PutUint32(vh[16:20], macNow)
	binary.BigEndian.PutUint32(vh[20:24], macNow)
	binary.BigEndian.PutUint32(vh[28:32], macNow)
	binary.BigEndian.PutUint32(vh[32:36], fileCount)
	binary.BigEndian.PutUint32(vh[36:40], folderCount)
	binary.BigEndian.PutUint32(vh[40:44], hfsBlockSize)
	binary.BigEndian.PutUint32(vh[44:48], totalBlocks)
	binary.BigEndian.PutUint32(vh[48:52], freeBlocks)
	binary.BigEndian.PutUint32(vh[52:56], 0)
	binary.BigEndian.PutUint32(vh[56:60], hfsBlockSize*4)
	binary.BigEndian.PutUint32(vh[60:64], hfsBlockSize*4)
	binary.BigEndian.PutUint32(vh[64:68], nextCNID)
	binary.BigEndian.PutUint32(vh[68:72], 1)
	binary.BigEndian.PutUint64(vh[72:80], 1) // MacRoman encoding bit

	writeHFSForkData(vh[112:192], int64(allocBlocks)*hfsBlockSize, hfsBlockSize, allocStart, allocBlocks)
	writeHFSForkData(vh[192:272], int64(extBlocks)*hfsBlockSize, hfsBlockSize, extStart, extBlocks)
	writeHFSForkData(vh[272:352], int64(catBlocks)*hfsBlockSize, hfsBlockSize, catStart, catBlocks)
}

func writeHFSForkData(dst []byte, logicalSize int64, clumpSize, startBlock, blockCount uint32) {
	binary.BigEndian.PutUint64(dst[0:8], uint64(logicalSize))
	binary.BigEndian.PutUint32(dst[8:12], clumpSize)
	binary.BigEndian.PutUint32(dst[12:16], blockCount)
	if blockCount > 0 {
		binary.BigEndian.PutUint32(dst[16:20], startBlock)
		binary.BigEndian.PutUint32(dst[20:24], blockCount)
	}
}

type hfsCatRecord struct {
	parentID uint32
	u16Start int
	u16Len   int
	keyLen   int
	recOff   int
	recLen   int
	fileNode *hfsNode
}

type hfsBTNodeSpec struct {
	nodeID      uint32
	kind        int8
	height      uint8
	fLink       uint32
	bLink       uint32
	startIdx    int
	endIdx      int
	firstKeyOff int
	firstKeyLen int
}

type hfsCatArena struct {
	u16       []uint16
	buf       []byte
	recs      []hfsCatRecord
	btNodes   []hfsBTNodeSpec
	curLevel  []int
	nextLevel []int
	mapBits   []byte
}

var hfsCatArenaPool = sync.Pool{
	New: func() any { return &hfsCatArena{} },
}

func getHFSCatArena() *hfsCatArena {
	a := hfsCatArenaPool.Get().(*hfsCatArena)
	a.u16 = a.u16[:0]
	a.buf = a.buf[:0]
	a.recs = a.recs[:0]
	a.btNodes = a.btNodes[:0]
	a.curLevel = a.curLevel[:0]
	a.nextLevel = a.nextLevel[:0]
	a.mapBits = a.mapBits[:0]
	return a
}

func putHFSCatArena(a *hfsCatArena) {
	if a == nil {
		return
	}
	for i := range a.recs {
		a.recs[i].fileNode = nil
	}
	if cap(a.buf) <= hfsHybridSpoolLimit && cap(a.recs) <= 1<<18 && cap(a.u16) <= 1<<20 {
		hfsCatArenaPool.Put(a)
	}
}

func allocArenaSlice(buf *[]byte, n int) (int, []byte) {
	off := len(*buf)
	if cap(*buf) < off+n {
		grown := make([]byte, off, max(off+n, max(cap(*buf)*2, 4096)))
		copy(grown, *buf)
		*buf = grown
	}
	*buf = (*buf)[:off+n]
	s := (*buf)[off : off+n]
	clear(s)
	return off, s
}

func appendHFSNameU16(dst []uint16, name string) []uint16 {
	start := len(dst)
	ascii := true
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		limit := min(len(name), 255)
		if cap(dst) < start+limit {
			grown := make([]uint16, start, max(start+limit, max(cap(dst)*2, 256)))
			copy(grown, dst)
			dst = grown
		}
		dst = dst[:start+limit]
		for i := range limit {
			c := name[i]
			if c == ':' {
				c = '/'
			}
			dst[start+i] = uint16(c)
		}
		return dst
	}
	for _, r := range name {
		if r == ':' {
			r = '/'
		}
		if r >= 0x10000 {
			if len(dst)-start+2 > 255 {
				break
			}
			dst = utf16.AppendRune(dst, r)
		} else {
			if len(dst)-start+1 > 255 {
				break
			}
			dst = append(dst, uint16(r))
		}
	}
	return dst
}

func (hw *hfsWriter) buildCatalogRecordsInto(arena *hfsCatArena, allDirs []*hfsNode, allFiles []*hfsNode) {
	needRecs := (len(allDirs) + len(allFiles)) * 2
	if cap(arena.recs) < needRecs {
		arena.recs = make([]hfsCatRecord, 0, needRecs)
	}
	if cap(arena.buf) < needRecs*180 {
		arena.buf = make([]byte, 0, needRecs*180)
	}

	writeKey := func(dst []byte, parentID uint32, nameU16 []uint16) int {
		keyBodyLen := 6 + len(nameU16)*2
		binary.BigEndian.PutUint16(dst[0:2], uint16(keyBodyLen))
		binary.BigEndian.PutUint32(dst[2:6], parentID)
		binary.BigEndian.PutUint16(dst[6:8], uint16(len(nameU16)))
		for i, c := range nameU16 {
			binary.BigEndian.PutUint16(dst[8+i*2:10+i*2], c)
		}
		return 2 + keyBodyLen
	}
	writeThreadData := func(dst []byte, recType uint16, parentID uint32, nameU16 []uint16) {
		binary.BigEndian.PutUint16(dst[0:2], recType)
		binary.BigEndian.PutUint32(dst[4:8], parentID)
		binary.BigEndian.PutUint16(dst[8:10], uint16(len(nameU16)))
		for i, c := range nameU16 {
			binary.BigEndian.PutUint16(dst[10+i*2:12+i*2], c)
		}
	}

	for _, d := range allDirs {
		parentID := uint32(1)
		if d != hw.root && d.parent != nil {
			parentID = d.parent.cnid
		}
		u16Start := len(arena.u16)
		arena.u16 = appendHFSNameU16(arena.u16, d.name)
		u16Len := len(arena.u16) - u16Start
		nameU16 := arena.u16[u16Start : u16Start+u16Len]

		kLen := 8 + u16Len*2
		recLen := kLen + 88
		recOff, rec := allocArenaSlice(&arena.buf, recLen)
		writeKey(rec[:kLen], parentID, nameU16)
		hw.fillHFSFolderData(rec[kLen:], d)
		arena.recs = append(arena.recs, hfsCatRecord{
			parentID: parentID,
			u16Start: u16Start,
			u16Len:   u16Len,
			keyLen:   kLen,
			recOff:   recOff,
			recLen:   recLen,
		})

		tRecLen := 8 + 10 + u16Len*2
		tRecOff, tRec := allocArenaSlice(&arena.buf, tRecLen)
		writeKey(tRec[:8], d.cnid, nil)
		writeThreadData(tRec[8:], recFolderThread, parentID, nameU16)
		arena.recs = append(arena.recs, hfsCatRecord{
			parentID: d.cnid,
			keyLen:   8,
			recOff:   tRecOff,
			recLen:   tRecLen,
		})
	}

	for _, f := range allFiles {
		parentID := f.parent.cnid
		u16Start := len(arena.u16)
		arena.u16 = appendHFSNameU16(arena.u16, f.name)
		u16Len := len(arena.u16) - u16Start
		nameU16 := arena.u16[u16Start : u16Start+u16Len]

		kLen := 8 + u16Len*2
		recLen := kLen + 248
		recOff, rec := allocArenaSlice(&arena.buf, recLen)
		writeKey(rec[:kLen], parentID, nameU16)
		hw.fillHFSFileData(rec[kLen:], f)
		arena.recs = append(arena.recs, hfsCatRecord{
			parentID: parentID,
			u16Start: u16Start,
			u16Len:   u16Len,
			keyLen:   kLen,
			recOff:   recOff,
			recLen:   recLen,
			fileNode: f,
		})

		tRecLen := 8 + 10 + u16Len*2
		tRecOff, tRec := allocArenaSlice(&arena.buf, tRecLen)
		writeKey(tRec[:8], f.cnid, nil)
		writeThreadData(tRec[8:], recFileThread, parentID, nameU16)
		arena.recs = append(arena.recs, hfsCatRecord{
			parentID: f.cnid,
			keyLen:   8,
			recOff:   tRecOff,
			recLen:   tRecLen,
		})
	}

	u16All := arena.u16
	slices.SortFunc(arena.recs, func(a, b hfsCatRecord) int {
		if a.parentID < b.parentID {
			return -1
		}
		if a.parentID > b.parentID {
			return 1
		}
		return hfsCompareUTF16(u16All[a.u16Start:a.u16Start+a.u16Len], u16All[b.u16Start:b.u16Start+b.u16Len])
	})
}

func (hw *hfsWriter) fillHFSFolderData(data []byte, d *hfsNode) {
	binary.BigEndian.PutUint16(data[0:2], recFolder)
	binary.BigEndian.PutUint16(data[2:4], 0x0002) // kHFSThreadExistsMask
	binary.BigEndian.PutUint32(data[4:8], uint32(len(d.order)))
	binary.BigEndian.PutUint32(data[8:12], d.cnid)

	mt := hw.resolveTime(d.modTime)
	macTS := encodeHFSTime(mt)
	binary.BigEndian.PutUint32(data[12:16], macTS)
	binary.BigEndian.PutUint32(data[16:20], macTS)
	binary.BigEndian.PutUint32(data[20:24], macTS)
	binary.BigEndian.PutUint32(data[24:28], macTS)

	childDirs := uint32(0)
	for _, name := range d.order {
		if d.children[name].isDir {
			childDirs++
		}
	}
	writeHFSBSDInfo(data[32:48], d.uid, d.gid, d.mode, true, 2+childDirs)
}

func (hw *hfsWriter) fillHFSFileData(data []byte, f *hfsNode) {
	binary.BigEndian.PutUint16(data[0:2], recFile)
	binary.BigEndian.PutUint16(data[2:4], 0x0002) // kHFSThreadExistsMask
	binary.BigEndian.PutUint32(data[8:12], f.cnid)

	mt := hw.resolveTime(f.modTime)
	macTS := encodeHFSTime(mt)
	binary.BigEndian.PutUint32(data[12:16], macTS)
	binary.BigEndian.PutUint32(data[16:20], macTS)
	binary.BigEndian.PutUint32(data[20:24], macTS)
	binary.BigEndian.PutUint32(data[24:28], macTS)

	writeHFSBSDInfo(data[32:48], f.uid, f.gid, f.mode, false, 1)
	if f.isSymlink {
		// Apple HFS+ symlink FinderInfo ('slnk' / 'rhap').
		copy(data[48:52], "slnk")
		copy(data[52:56], "rhap")
	}
	writeHFSForkData(data[88:168], f.size, hfsBlockSize, f.startBlock, f.blockCount)
}

func writeHFSBSDInfo(dst []byte, uid, gid int, mode fs.FileMode, isDir bool, linkCount uint32) {
	binary.BigEndian.PutUint32(dst[0:4], uint32(uid))
	binary.BigEndian.PutUint32(dst[4:8], uint32(gid))
	rawMode := uint16(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		rawMode |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		rawMode |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		rawMode |= 0o1000
	}
	switch {
	case isDir:
		rawMode |= 0x4000
	case mode&fs.ModeSymlink != 0:
		rawMode |= 0xa000
	default:
		rawMode |= 0x8000
	}
	binary.BigEndian.PutUint16(dst[10:12], rawMode)
	binary.BigEndian.PutUint32(dst[12:16], linkCount)
}

type hfsBTreePlan struct {
	treeDepth    uint16
	rootNode     uint32
	firstLeaf    uint32
	lastLeaf     uint32
	totalNodes   uint32
	mapNodeCount int
	firstMapID   uint32
}

func planHFSBTree(arena *hfsCatArena, nodeSize int) (hfsBTreePlan, error) {
	recs := arena.recs
	if len(recs) == 0 {
		return hfsBTreePlan{totalNodes: 1}, nil
	}

	// 1. Pack sorted records into Leaf Nodes (node IDs 1 .. L).
	arena.btNodes = arena.btNodes[:0]
	arena.curLevel = arena.curLevel[:0]
	cur := hfsBTNodeSpec{kind: btNodeLeaf, height: 1, startIdx: 0}
	usedBytes := 14
	for i := range recs {
		r := &recs[i]
		if 14+r.recLen+4 > nodeSize {
			return hfsBTreePlan{}, errors.New("hfsplus: catalog record exceeds B-Tree node size")
		}
		need := r.recLen + 2
		if i > cur.startIdx && usedBytes+need+2 > nodeSize {
			cur.endIdx = i
			cur.firstKeyOff = recs[cur.startIdx].recOff
			cur.firstKeyLen = recs[cur.startIdx].keyLen
			idx := len(arena.btNodes)
			arena.btNodes = append(arena.btNodes, cur)
			arena.curLevel = append(arena.curLevel, idx)
			cur = hfsBTNodeSpec{kind: btNodeLeaf, height: 1, startIdx: i}
			usedBytes = 14
		}
		usedBytes += need
	}
	if cur.startIdx < len(recs) {
		cur.endIdx = len(recs)
		cur.firstKeyOff = recs[cur.startIdx].recOff
		cur.firstKeyLen = recs[cur.startIdx].keyLen
		idx := len(arena.btNodes)
		arena.btNodes = append(arena.btNodes, cur)
		arena.curLevel = append(arena.curLevel, idx)
	}

	nextID := uint32(1)
	for i, nodeIdx := range arena.curLevel {
		nd := &arena.btNodes[nodeIdx]
		nd.nodeID = nextID
		nextID++
		if i > 0 {
			nd.bLink = nd.nodeID - 1
		}
		if i+1 < len(arena.curLevel) {
			nd.fLink = nd.nodeID + 1
		}
	}

	firstLeaf := arena.btNodes[arena.curLevel[0]].nodeID
	lastLeaf := arena.btNodes[arena.curLevel[len(arena.curLevel)-1]].nodeID

	// 2. If > 1 leaf node, build Index Node levels bottom-up until a single root Index Node remains.
	curHeight := uint8(1)
	for len(arena.curLevel) > 1 {
		curHeight++
		arena.nextLevel = arena.nextLevel[:0]
		idxSpec := hfsBTNodeSpec{kind: btNodeIndex, height: curHeight, startIdx: arena.curLevel[0]}
		idxUsed := 14
		for i, childNodeIdx := range arena.curLevel {
			child := &arena.btNodes[childNodeIdx]
			need := (child.firstKeyLen + 4) + 2
			if childNodeIdx > idxSpec.startIdx && idxUsed+need+2 > nodeSize {
				idxSpec.endIdx = childNodeIdx
				idxSpec.firstKeyOff = arena.btNodes[idxSpec.startIdx].firstKeyOff
				idxSpec.firstKeyLen = arena.btNodes[idxSpec.startIdx].firstKeyLen
				nIdx := len(arena.btNodes)
				arena.btNodes = append(arena.btNodes, idxSpec)
				arena.nextLevel = append(arena.nextLevel, nIdx)
				idxSpec = hfsBTNodeSpec{kind: btNodeIndex, height: curHeight, startIdx: childNodeIdx}
				idxUsed = 14
			}
			idxUsed += need
			_ = i
		}
		lastChildIdx := arena.curLevel[len(arena.curLevel)-1]
		if idxSpec.startIdx <= lastChildIdx {
			idxSpec.endIdx = lastChildIdx + 1
			idxSpec.firstKeyOff = arena.btNodes[idxSpec.startIdx].firstKeyOff
			idxSpec.firstKeyLen = arena.btNodes[idxSpec.startIdx].firstKeyLen
			nIdx := len(arena.btNodes)
			arena.btNodes = append(arena.btNodes, idxSpec)
			arena.nextLevel = append(arena.nextLevel, nIdx)
		}
		for i, nodeIdx := range arena.nextLevel {
			nd := &arena.btNodes[nodeIdx]
			nd.nodeID = nextID
			nextID++
			if i > 0 {
				nd.bLink = nd.nodeID - 1
			}
			if i+1 < len(arena.nextLevel) {
				nd.fLink = nd.nodeID + 1
			}
		}
		arena.curLevel, arena.nextLevel = arena.nextLevel, arena.curLevel
	}

	rootNode := arena.btNodes[arena.curLevel[0]].nodeID
	totalNodes := uint32(1 + len(arena.btNodes))

	headerMapBits := (nodeSize - 256) * 8
	mapNodeCount := 0
	var firstMapID uint32
	if int(totalNodes) > headerMapBits {
		mapCapBits := (nodeSize - 18) * 8
		remBits := int(totalNodes) - headerMapBits
		firstMapID = nextID
		for remBits > 0 {
			nextID++
			totalNodes++
			mapNodeCount++
			remBits -= mapCapBits - 1
		}
	}

	return hfsBTreePlan{
		treeDepth:    uint16(curHeight),
		rootNode:     rootNode,
		firstLeaf:    firstLeaf,
		lastLeaf:     lastLeaf,
		totalNodes:   totalNodes,
		mapNodeCount: mapNodeCount,
		firstMapID:   firstMapID,
	}, nil
}

func writeHFSBTreeTo(
	w io.Writer,
	nodeBuf []byte,
	arena *hfsCatArena,
	plan hfsBTreePlan,
	nodeSize int,
	maxKeyLen uint16,
	keyCompareType uint8,
	attributes uint32,
) error {
	mapBytesLen := (int(plan.totalNodes) + 7) / 8
	needMap := max(nodeSize-256, mapBytesLen)
	if cap(arena.mapBits) < needMap {
		arena.mapBits = make([]byte, needMap)
	} else {
		arena.mapBits = arena.mapBits[:needMap]
		clear(arena.mapBits)
	}
	for n := uint32(0); n < plan.totalNodes; n++ {
		arena.mapBits[n/8] |= 0x80 >> (n % 8)
	}

	headerMapSlice := arena.mapBits[:nodeSize-256]
	encodeBTreeHeaderNodeInto(
		nodeBuf, nodeSize, plan.firstMapID, plan.treeDepth, plan.rootNode, uint32(len(arena.recs)),
		plan.firstLeaf, maxKeyLen, plan.totalNodes, keyCompareType, attributes, headerMapSlice,
	)
	binary.BigEndian.PutUint32(nodeBuf[14+14:14+18], plan.lastLeaf)
	if _, err := w.Write(nodeBuf[:nodeSize]); err != nil {
		return err
	}

	for i := range arena.btNodes {
		nd := &arena.btNodes[i]
		clear(nodeBuf[:nodeSize])
		binary.BigEndian.PutUint32(nodeBuf[0:4], nd.fLink)
		binary.BigEndian.PutUint32(nodeBuf[4:8], nd.bLink)
		nodeBuf[8] = byte(nd.kind)
		nodeBuf[9] = nd.height
		numRecs := nd.endIdx - nd.startIdx
		binary.BigEndian.PutUint16(nodeBuf[10:12], uint16(numRecs))

		off := 14
		if nd.kind == btNodeLeaf {
			for rIdx := 0; rIdx < numRecs; rIdx++ {
				rec := &arena.recs[nd.startIdx+rIdx]
				copy(nodeBuf[off:], arena.buf[rec.recOff:rec.recOff+rec.recLen])
				binary.BigEndian.PutUint16(nodeBuf[nodeSize-2*(rIdx+1):nodeSize-2*rIdx], uint16(off))
				off += rec.recLen
			}
		} else {
			for cIdx := 0; cIdx < numRecs; cIdx++ {
				child := &arena.btNodes[nd.startIdx+cIdx]
				kLen := child.firstKeyLen
				copy(nodeBuf[off:], arena.buf[child.firstKeyOff:child.firstKeyOff+kLen])
				binary.BigEndian.PutUint32(nodeBuf[off+kLen:off+kLen+4], child.nodeID)
				binary.BigEndian.PutUint16(nodeBuf[nodeSize-2*(cIdx+1):nodeSize-2*cIdx], uint16(off))
				off += kLen + 4
			}
		}
		binary.BigEndian.PutUint16(nodeBuf[nodeSize-2*(numRecs+1):nodeSize-2*numRecs], uint16(off))
		if _, err := w.Write(nodeBuf[:nodeSize]); err != nil {
			return err
		}
	}

	mapOff := nodeSize - 256
	recSize := nodeSize - 18
	for i := range plan.mapNodeCount {
		clear(nodeBuf[:nodeSize])
		var fLink uint32
		if i+1 < plan.mapNodeCount {
			fLink = plan.firstMapID + uint32(i+1)
		}
		binary.BigEndian.PutUint32(nodeBuf[0:4], fLink)
		nodeBuf[8] = byte(btNodeMap)
		binary.BigEndian.PutUint16(nodeBuf[10:12], 1)
		if mapOff < len(arena.mapBits) {
			copy(nodeBuf[14:14+recSize], arena.mapBits[mapOff:])
		}
		mapOff += recSize
		binary.BigEndian.PutUint16(nodeBuf[nodeSize-2:nodeSize], 14)
		binary.BigEndian.PutUint16(nodeBuf[nodeSize-4:nodeSize-2], uint16(14+recSize))
		if _, err := w.Write(nodeBuf[:nodeSize]); err != nil {
			return err
		}
	}
	return nil
}

func encodeBTreeHeaderNodeInto(
	node []byte,
	nodeSize int,
	fLink uint32,
	treeDepth uint16,
	rootNode, leafRecords, firstLeaf uint32,
	maxKeyLen uint16,
	totalNodes uint32,
	keyCompareType uint8,
	attributes uint32,
	mapSlice []byte,
) {
	clear(node[:nodeSize])
	binary.BigEndian.PutUint32(node[0:4], fLink)
	node[8] = byte(btNodeHeader)
	node[9] = 0
	binary.BigEndian.PutUint16(node[10:12], 3) // HeaderRec + UserData + MapRec

	// BTHeaderRec at +14 (106 bytes)
	binary.BigEndian.PutUint16(node[14+0:14+2], treeDepth)
	binary.BigEndian.PutUint32(node[14+2:14+6], rootNode)
	binary.BigEndian.PutUint32(node[14+6:14+10], leafRecords)
	binary.BigEndian.PutUint32(node[14+10:14+14], firstLeaf)
	binary.BigEndian.PutUint32(node[14+14:14+18], firstLeaf)
	binary.BigEndian.PutUint16(node[14+18:14+20], uint16(nodeSize))
	binary.BigEndian.PutUint16(node[14+20:14+22], maxKeyLen)
	binary.BigEndian.PutUint32(node[14+22:14+26], totalNodes)
	binary.BigEndian.PutUint32(node[14+26:14+30], 0) // freeNodes
	binary.BigEndian.PutUint32(node[14+32:14+36], uint32(nodeSize))
	node[14+36] = 0 // btreeType
	node[14+37] = keyCompareType
	binary.BigEndian.PutUint32(node[14+38:14+42], attributes)

	// Record 2 (Map Record) at +248
	mapLen := nodeSize - 256
	if len(mapSlice) > 0 {
		copy(node[248:248+mapLen], mapSlice)
	} else {
		node[248] = 0x80 // node 0 used
	}

	// Trailing record offset table (offsets for rec0=14, rec1=120, rec2=248, free=nodeSize-8)
	binary.BigEndian.PutUint16(node[nodeSize-2:nodeSize], 14)
	binary.BigEndian.PutUint16(node[nodeSize-4:nodeSize-2], 120)
	binary.BigEndian.PutUint16(node[nodeSize-6:nodeSize-4], 248)
	binary.BigEndian.PutUint16(node[nodeSize-8:nodeSize-6], uint16(nodeSize-8))
}

func (hw *hfsWriter) resolveTime(t time.Time) time.Time {
	if t.IsZero() {
		return hw.now
	}
	return t.UTC()
}

func encodeHFSTime(t time.Time) uint32 {
	if t.IsZero() {
		return 0
	}
	sec := t.UTC().Unix() - hfsEpochOffset
	if sec < 0 {
		return 0
	}
	return uint32(sec)
}

func encodeHFSName(name string) []uint16 {
	// HFS+ stores ':' on disk as '/' and converts back on read.
	return appendHFSNameU16(nil, name)
}

func hfsFoldChar(u uint16) (uint16, bool) {
	if u == 0 ||
		(u >= 0x200c && u <= 0x200f) ||
		(u >= 0x202a && u <= 0x202e) ||
		(u >= 0x206a && u <= 0x206f) ||
		u == 0xfeff {
		return 0, false
	}
	if u >= 'A' && u <= 'Z' {
		return u + ('a' - 'A'), true
	}
	if u >= 0x80 && (u < 0xd800 || u > 0xdfff) {
		lo := unicode.ToLower(rune(u))
		if lo >= 0 && lo <= 0xffff && (lo < 0xd800 || lo > 0xdfff) {
			return uint16(lo), true
		}
	}
	return u, true
}

func hfsFoldStringKey(name string) string {
	allASCII := true
	needsTransform := len(name) > 255
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 0x80 {
			allASCII = false
			break
		}
		if c == 0 || c == ':' || (c >= 'A' && c <= 'Z') {
			needsTransform = true
		}
	}
	if allASCII {
		if !needsTransform {
			return name
		}
		var buf [255]byte
		limit := min(len(name), 255)
		n := 0
		for i := range limit {
			c := name[i]
			if c == 0 {
				continue
			}
			if c == ':' {
				c = '/'
			} else if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[n] = c
			n++
		}
		return string(buf[:n])
	}

	var uBuf [255]uint16
	u := appendHFSNameU16(uBuf[:0], name)
	var fBuf [255]uint16
	folded := fBuf[:0]
	for _, c := range u {
		if fc, ok := hfsFoldChar(c); ok {
			folded = append(folded, fc)
		}
	}
	return string(utf16.Decode(folded))
}

func hfsCompareUTF16(a, b []uint16) int {
	ia, ib := 0, 0
	for {
		var ca, cb uint16
		var okA, okB bool
		for ia < len(a) {
			ca, okA = hfsFoldChar(a[ia])
			ia++
			if okA {
				break
			}
		}
		for ib < len(b) {
			cb, okB = hfsFoldChar(b[ib])
			ib++
			if okB {
				break
			}
		}
		if !okA && !okB {
			break
		}
		if !okA {
			return -1
		}
		if !okB {
			return 1
		}
		if ca < cb {
			return -1
		}
		if ca > cb {
			return 1
		}
	}
	return 0
}
