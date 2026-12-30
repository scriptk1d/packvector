// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ext4

import (
	"context"
	"crypto/rand"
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

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	extBlockSize       int64  = 4096
	extLogBlockSize    uint32 = 2 // 1024 << 2 = 4096
	extInodeSize       uint16 = 256
	extExtraISize      uint16 = 32
	extBlocksPerGroup  uint32 = 32768
	extFirstIno        uint32 = 11
	extMaxNameLen      int    = 255
	extHybridSpoolCap  int64  = 16 << 20
	extMaxExtentBlocks uint64 = 32768
	extMaxEntriesLeaf  int    = 340 // (4096 - 12) / 12

	extFeatIncompatFiletype uint32 = 0x0002
	extFeatIncompatExtents  uint32 = 0x0040

	extFeatROCompatSparseSuper uint32 = 0x0001
	extFeatROCompatLargeFile   uint32 = 0x0002
	extFeatROCompatDirNlink    uint32 = 0x0020

	extFTRegFile uint8 = 1
	extFTDir     uint8 = 2
	extFTSymlink uint8 = 7
)

const extSpoolSlabSize = 512 << 10

var (
	extSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, extSpoolSlabSize)
			return &b
		},
	}
	extZeroBuf [64 << 10]byte
)

type extSpool struct {
	slabs    [extHybridSpoolCap / extSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *extSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-ext4-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(extSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		extSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *extSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > extHybridSpoolCap {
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
		slabIdx := int(s.size / extSpoolSlabSize)
		slabOff := int(s.size % extSpoolSlabSize)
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
			ptr = extSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

func (s *extSpool) padToBlock() error {
	rem := s.size % extBlockSize
	if rem == 0 {
		return nil
	}
	_, err := s.Write(extZeroBuf[:extBlockSize-rem])
	return err
}

func (s *extSpool) readAt(dst []byte, off int64) error {
	if len(dst) == 0 {
		return nil
	}
	if !s.spilled {
		if off < 0 || off+int64(len(dst)) > s.size {
			return io.ErrUnexpectedEOF
		}
		pos := 0
		cur := off
		for pos < len(dst) {
			slabIdx := int(cur / extSpoolSlabSize)
			slabOff := int(cur % extSpoolSlabSize)
			take := min(len(dst)-pos, extSpoolSlabSize-slabOff)
			copy(dst[pos:pos+take], (*s.slabs[slabIdx])[slabOff:slabOff+take])
			pos += take
			cur += int64(take)
		}
		return nil
	}
	_, err := s.tmp.ReadAt(dst, off)
	return err
}

func (s *extSpool) copyRangeTo(dst io.Writer, off, length int64, buf []byte) error {
	if length <= 0 {
		return nil
	}
	if !s.spilled {
		if off < 0 || off+length > s.size {
			return io.ErrUnexpectedEOF
		}
		cur := off
		rem := length
		for rem > 0 {
			slabIdx := int(cur / extSpoolSlabSize)
			slabOff := int(cur % extSpoolSlabSize)
			take := int(min(rem, int64(extSpoolSlabSize-slabOff)))
			if _, err := dst.Write((*s.slabs[slabIdx])[slabOff : slabOff+take]); err != nil {
				return err
			}
			cur += int64(take)
			rem -= int64(take)
		}
		return nil
	}
	cur := off
	rem := length
	for rem > 0 {
		want := int(min(rem, int64(len(buf))))
		nr, rErr := s.tmp.ReadAt(buf[:want], cur)
		if nr > 0 {
			if _, wErr := dst.Write(buf[:nr]); wErr != nil {
				return wErr
			}
			cur += int64(nr)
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

func (s *extSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			extSlabPool.Put(s.slabs[i])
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

type extNode struct {
	name       string
	isDir      bool
	isSym      bool
	mode       fs.FileMode
	modTime    time.Time
	uid        int
	gid        int
	linkTarget string

	size        int64
	spoolOff    int64
	numDataBlks uint64

	children map[string]*extNode
	order    []string

	// Layout computed in Close().
	ino         uint32
	nlink       uint16
	dirBlocks   [][]byte
	symBlocks   [][]byte
	flags       uint32
	totalBlocks uint64
	iBlock      [60]byte
}

type ext4Writer struct {
	ctx     context.Context
	out     io.Writer
	spool   extSpool
	comment string
	now     time.Time
	root    *extNode

	// Internal tuning hooks (zero means defaults) for testing multi-group / 64-bit / depth>0 extent trees.
	maxExtentBlocks uint64
	force64Bit      bool
	blocksPerGroup  uint32

	mu     sync.Mutex
	closed bool
	active bool
}

func newExt4Writer(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("ext4: output writer is nil")
	}
	now := time.Now().UTC()
	return &ext4Writer{
		ctx: ctx,
		out: w,
		now: now,
		root: &extNode{
			isDir:    true,
			mode:     fs.ModeDir | 0o755,
			modTime:  now,
			children: make(map[string]*extNode),
		},
	}, nil
}

func (ew *ext4Writer) SetComment(comment string) error {
	ew.mu.Lock()
	ew.comment = strings.TrimSpace(comment)
	ew.mu.Unlock()
	return nil
}

func normalizeExtMode(hdr vfs.EntryHeader, isDir, isSym bool) fs.FileMode {
	if hdr.Mode == 0 {
		if isDir {
			return fs.ModeDir | 0o755
		}
		if isSym {
			return fs.ModeSymlink | 0o777
		}
		return 0o644
	}
	m := hdr.Mode
	if isDir {
		m |= fs.ModeDir
	}
	if isSym {
		m |= fs.ModeSymlink
		if m.Perm() == 0 {
			m |= 0o777
		}
	}
	return m
}

func encodeExtPOSIXMode(m fs.FileMode, isDir, isSym bool) uint16 {
	var typ uint16 = 0x8000
	if isDir {
		typ = 0x4000
	} else if isSym {
		typ = 0xa000
	}
	perm := uint16(m.Perm())
	if m&fs.ModeSetuid != 0 {
		perm |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		perm |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		perm |= 0o1000
	}
	return typ | perm
}

func (ew *ext4Writer) ensureNodeLocked(cleanPath string, isDir, isSym bool, hdr vfs.EntryHeader) (*extNode, error) {
	parts := strings.Split(cleanPath, "/")
	cur := ew.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if len(seg) > extMaxNameLen {
			return nil, fmt.Errorf("ext4: filename component %q exceeds %d bytes", seg, extMaxNameLen)
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			if !cur.isDir {
				return nil, fmt.Errorf("ext4: parent %q is not a directory", cur.name)
			}
			node = &extNode{
				name:     seg,
				isDir:    !last || isDir,
				isSym:    last && isSym,
				children: make(map[string]*extNode),
			}
			if !last {
				node.mode = fs.ModeDir | 0o755
				node.modTime = hdr.ModTime
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		}
		if last {
			if !isDir && node.isDir && len(node.children) > 0 {
				return nil, fmt.Errorf("ext4: cannot replace non-empty directory %q", cleanPath)
			}
			node.isDir = isDir
			node.isSym = isSym
			node.mode = normalizeExtMode(hdr, isDir, isSym)
			node.modTime = hdr.ModTime
			node.uid = max(hdr.UID, 0)
			node.gid = max(hdr.GID, 0)
			if isSym {
				node.linkTarget = hdr.LinkTarget
				node.size = int64(len(hdr.LinkTarget))
				node.numDataBlks = 0
				node.spoolOff = 0
			}
		}
		cur = node
	}
	return cur, nil
}

func (ew *ext4Writer) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")

	ew.mu.Lock()
	defer ew.mu.Unlock()
	if ew.closed {
		return nil, errors.New("ext4: writer is closed")
	}

	if cleanPath == "" || cleanPath == "." {
		if hdr.Mode.IsDir() {
			ew.root.mode = normalizeExtMode(hdr, true, false)
			if !hdr.ModTime.IsZero() {
				ew.root.modTime = hdr.ModTime
			}
			ew.root.uid = max(hdr.UID, 0)
			ew.root.gid = max(hdr.GID, 0)
		}
		return extNoopCloser{}, nil
	}

	isDir := hdr.Mode.IsDir()
	isSym := !isDir && hdr.Mode&fs.ModeSymlink != 0
	if isDir || isSym {
		if _, err := ew.ensureNodeLocked(cleanPath, isDir, isSym, hdr); err != nil {
			return nil, err
		}
		return extNoopCloser{}, nil
	}

	if ew.active {
		return nil, errors.New("ext4: concurrent CreateEntry streams are not supported")
	}
	for _, seg := range strings.Split(cleanPath, "/") {
		if len(seg) > extMaxNameLen {
			return nil, fmt.Errorf("ext4: filename component %q exceeds %d bytes", seg, extMaxNameLen)
		}
	}
	if err := ew.spool.padToBlock(); err != nil {
		return nil, err
	}
	ew.active = true
	return &extEntryWriter{
		ew:        ew,
		cleanPath: cleanPath,
		hdr:       hdr,
		startOff:  ew.spool.size,
	}, nil
}

type extNoopCloser struct{}

func (extNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (extNoopCloser) Close() error                { return nil }

type extEntryWriter struct {
	ew        *ext4Writer
	cleanPath string
	hdr       vfs.EntryHeader
	startOff  int64
	written   int64
	closed    bool
}

func (w *extEntryWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("ext4: write to closed entry")
	}
	if err := w.ew.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.ew.spool.Write(p)
	w.written += int64(n)
	return n, err
}

func (w *extEntryWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	ew := w.ew
	ew.mu.Lock()
	defer ew.mu.Unlock()
	ew.active = false
	if ew.closed {
		return errors.New("ext4: writer is closed")
	}
	if err := ew.spool.padToBlock(); err != nil {
		return err
	}
	node, err := ew.ensureNodeLocked(w.cleanPath, false, false, w.hdr)
	if err != nil {
		return err
	}
	node.size = w.written
	node.spoolOff = w.startOff
	if w.written > 0 {
		node.numDataBlks = uint64((w.written + extBlockSize - 1) / extBlockSize)
	} else {
		node.numDataBlks = 0
	}
	return nil
}

func isSparseSuperGroup(g uint64) bool {
	if g <= 1 {
		return true
	}
	if g%2 == 0 {
		return false
	}
	for _, p := range []uint64{3, 5, 7} {
		v := p
		for v < g {
			v *= p
		}
		if v == g {
			return true
		}
	}
	return false
}

func buildExtDirBlocks(d, parent *extNode) [][]byte {
	type dirRec struct {
		ino   uint32
		ftype uint8
		name  string
	}
	recs := make([]dirRec, 0, len(d.order)+2)
	recs = append(recs,
		dirRec{ino: d.ino, ftype: extFTDir, name: "."},
		dirRec{ino: parent.ino, ftype: extFTDir, name: ".."},
	)
	for _, name := range d.order {
		ch := d.children[name]
		ft := extFTRegFile
		if ch.isDir {
			ft = extFTDir
		} else if ch.isSym {
			ft = extFTSymlink
		}
		recs = append(recs, dirRec{ino: ch.ino, ftype: ft, name: name})
	}

	var blocks [][]byte
	cur := make([]byte, extBlockSize)
	pos := 0
	lastStart := -1
	for _, r := range recs {
		need := (8 + len(r.name) + 3) &^ 3
		if pos+need > int(extBlockSize) {
			if lastStart >= 0 {
				binary.LittleEndian.PutUint16(cur[lastStart+4:lastStart+6], uint16(int(extBlockSize)-lastStart))
			}
			blocks = append(blocks, cur)
			cur = make([]byte, extBlockSize)
			pos = 0
			lastStart = -1
		}
		binary.LittleEndian.PutUint32(cur[pos:pos+4], r.ino)
		binary.LittleEndian.PutUint16(cur[pos+4:pos+6], uint16(need))
		cur[pos+6] = byte(len(r.name))
		cur[pos+7] = r.ftype
		copy(cur[pos+8:], r.name)
		lastStart = pos
		pos += need
	}
	if lastStart >= 0 {
		binary.LittleEndian.PutUint16(cur[lastStart+4:lastStart+6], uint16(int(extBlockSize)-lastStart))
	}
	blocks = append(blocks, cur)
	return blocks
}

type extLeafRun struct {
	logical   uint32
	phys      uint64
	lenBlocks uint16
}

type extIdxEntry struct {
	logical uint32
	leafBlk uint64
}

type extGroupChunk struct {
	fromSpool    bool
	spoolOff     int64
	numSpoolBlks uint64
	blocks       [][]byte
}

type extGroupAlloc struct {
	groupIdx      uint64
	firstBlk      uint64
	hasSuper      bool
	blockBitmapAt uint64
	inodeBitmapAt uint64
	inodeTableAt  uint64
	overhead      uint64
	dataStartBlk  uint64
	nextFreeBlk   uint64
	maxEndBlk     uint64
	groupBlocks   uint64
	freeBlocks    uint64
	freeInodes    uint64
	usedDirs      uint64
	chunks        []extGroupChunk
	allocatedBlks []uint64 // blocks allocated to data/dir/extent in this group
}

func (ew *ext4Writer) Close() error {
	ew.mu.Lock()
	if ew.closed {
		ew.mu.Unlock()
		return nil
	}
	if ew.active {
		ew.mu.Unlock()
		return errors.New("ext4: cannot close archive while entry stream is still open")
	}
	ew.closed = true
	ew.mu.Unlock()

	defer ew.spool.cleanup()

	if err := ew.spool.padToBlock(); err != nil {
		return err
	}

	// 1. Ensure lost+found exists under root.
	if _, exists := ew.root.children["lost+found"]; !exists {
		ew.root.children["lost+found"] = &extNode{
			name:     "lost+found",
			isDir:    true,
			mode:     fs.ModeDir | 0o700,
			modTime:  ew.now,
			children: make(map[string]*extNode),
		}
		ew.root.order = append(ew.root.order, "lost+found")
	}

	// 2. Collect all nodes in deterministic BFS order and assign 1-based EXT4 inode numbers.
	// Inode 2 = root; inode 11 = lost+found (if dir); inodes 12+ = remaining user entries.
	var allNodes []*extNode
	parentMap := make(map[*extNode]*extNode)
	parentMap[ew.root] = ew.root

	var bfsQueue []*extNode
	bfsQueue = append(bfsQueue, ew.root)
	for len(bfsQueue) > 0 {
		n := bfsQueue[0]
		bfsQueue = bfsQueue[1:]
		allNodes = append(allNodes, n)
		if n.isDir {
			slices.Sort(n.order)
			subdirs := 0
			for _, name := range n.order {
				ch := n.children[name]
				parentMap[ch] = n
				if ch.isDir {
					subdirs++
				}
				bfsQueue = append(bfsQueue, ch)
			}
			nlink := 2 + subdirs
			if nlink > 65000 {
				n.nlink = 1
			} else {
				n.nlink = uint16(nlink)
			}
		} else {
			n.nlink = 1
		}
	}

	ew.root.ino = extRootInode
	nextIno := extFirstIno
	lfNode := ew.root.children["lost+found"]
	if lfNode != nil && lfNode.isDir {
		lfNode.ino = extFirstIno
		nextIno = extFirstIno + 1
	}
	for _, n := range allNodes {
		if n == ew.root || (lfNode != nil && lfNode.isDir && n == lfNode) {
			continue
		}
		n.ino = nextIno
		nextIno++
	}
	maxAssignedIno := nextIno - 1

	// 3. Serialize directory blocks and slow symlink blocks, and compute total data blocks needed.
	var neededDataBlocks uint64
	for _, n := range allNodes {
		if n.isDir {
			n.dirBlocks = buildExtDirBlocks(n, parentMap[n])
			n.size = int64(len(n.dirBlocks)) * extBlockSize
			n.numDataBlks = uint64(len(n.dirBlocks))
			neededDataBlocks += n.numDataBlks
		} else if n.isSym && len(n.linkTarget) > 60 {
			rem := []byte(n.linkTarget)
			for len(rem) > 0 {
				blk := make([]byte, extBlockSize)
				take := min(len(rem), int(extBlockSize))
				copy(blk, rem[:take])
				n.symBlocks = append(n.symBlocks, blk)
				rem = rem[take:]
			}
			n.numDataBlks = uint64(len(n.symBlocks))
			neededDataBlocks += n.numDataBlks
		} else if !n.isSym {
			neededDataBlocks += n.numDataBlks
		}
	}

	blocksPerGrp := ew.blocksPerGroup
	if blocksPerGrp == 0 {
		blocksPerGrp = extBlocksPerGroup
	}
	maxExtLen := ew.maxExtentBlocks
	if maxExtLen == 0 || maxExtLen > extMaxExtentBlocks {
		maxExtLen = extMaxExtentBlocks
	}

	// Worst-case extent tree blocks if files span multiple groups or get split.
	worstExtentSlack := uint64(len(allNodes))*2 + (neededDataBlocks/maxExtLen)*2 + 32

	// 4. Solve numGroups, inodesPerGroup, descSize.
	descSize := uint16(32)
	if ew.force64Bit {
		descSize = 64
	}
	inodesPerGroup := uint64(128)
	minInodesNeeded := uint64(maxAssignedIno)
	if minInodesNeeded > inodesPerGroup {
		inodesPerGroup = ((minInodesNeeded + 15) / 16) * 16
	}
	if inodesPerGroup > 8192 {
		inodesPerGroup = 8192
	}

	var numGroups uint64 = 1
	for {
		if numGroups*inodesPerGroup < minInodesNeeded {
			inodesPerGroup = min(16384, max(inodesPerGroup, ((minInodesNeeded+numGroups-1)/numGroups+15)/16*16))
		}
		if uint64(blocksPerGrp)*numGroups > 0xffffffff && descSize == 32 {
			descSize = 64
		}
		bgdBlocks := (numGroups*uint64(descSize) + uint64(extBlockSize) - 1) / uint64(extBlockSize)
		inodeTblBlocks := inodesPerGroup / 16

		var totalUsable uint64
		for g := range numGroups {
			ov := uint64(2) + inodeTblBlocks
			if isSparseSuperGroup(g) {
				ov += 1 + bgdBlocks
			}
			if uint64(blocksPerGrp) > ov {
				totalUsable += uint64(blocksPerGrp) - ov
			}
		}
		if totalUsable >= neededDataBlocks+worstExtentSlack && numGroups*inodesPerGroup >= minInodesNeeded {
			break
		}
		numGroups++
	}

	bgdBlocks := (numGroups*uint64(descSize) + uint64(extBlockSize) - 1) / uint64(extBlockSize)
	inodeTblBlocks := inodesPerGroup / 16

	groups := make([]extGroupAlloc, numGroups)
	for g := range numGroups {
		first := g * uint64(blocksPerGrp)
		hasSup := isSparseSuperGroup(g)
		metaLead := uint64(0)
		if hasSup {
			metaLead = 1 + bgdBlocks
		}
		bmapBlk := first + metaLead
		imapBlk := bmapBlk + 1
		itblBlk := imapBlk + 1
		dataStart := itblBlk + inodeTblBlocks
		ov := dataStart - first
		groups[g] = extGroupAlloc{
			groupIdx:      g,
			firstBlk:      first,
			hasSuper:      hasSup,
			blockBitmapAt: bmapBlk,
			inodeBitmapAt: imapBlk,
			inodeTableAt:  itblBlk,
			overhead:      ov,
			dataStartBlk:  dataStart,
			nextFreeBlk:   dataStart,
			maxEndBlk:     first + uint64(blocksPerGrp),
		}
	}

	// 5. Block allocation helpers across groups.
	curGroup := uint64(0)
	allocFromSpool := func(spoolOff int64, count uint64) ([]extLeafRun, error) {
		var runs []extLeafRun
		var logical uint32
		rem := count
		curSpool := spoolOff
		for rem > 0 {
			for curGroup < numGroups && groups[curGroup].nextFreeBlk >= groups[curGroup].maxEndBlk {
				curGroup++
			}
			if curGroup >= numGroups {
				return nil, errors.New("ext4: internal allocator out of blocks")
			}
			grp := &groups[curGroup]
			avail := grp.maxEndBlk - grp.nextFreeBlk
			take := min(rem, min(avail, maxExtLen))
			phys := grp.nextFreeBlk
			grp.chunks = append(grp.chunks, extGroupChunk{
				fromSpool:    true,
				spoolOff:     curSpool,
				numSpoolBlks: take,
			})
			for i := range take {
				grp.allocatedBlks = append(grp.allocatedBlks, phys+i)
			}
			runs = append(runs, extLeafRun{
				logical:   logical,
				phys:      phys,
				lenBlocks: uint16(take),
			})
			grp.nextFreeBlk += take
			logical += uint32(take)
			curSpool += int64(take) * extBlockSize
			rem -= take
		}
		return runs, nil
	}

	allocMemBlocks := func(blocks [][]byte) ([]extLeafRun, error) {
		var runs []extLeafRun
		var logical uint32
		idx := 0
		for idx < len(blocks) {
			for curGroup < numGroups && groups[curGroup].nextFreeBlk >= groups[curGroup].maxEndBlk {
				curGroup++
			}
			if curGroup >= numGroups {
				return nil, errors.New("ext4: internal allocator out of blocks")
			}
			grp := &groups[curGroup]
			avail := int(min(grp.maxEndBlk-grp.nextFreeBlk, maxExtLen))
			take := min(len(blocks)-idx, avail)
			phys := grp.nextFreeBlk
			grp.chunks = append(grp.chunks, extGroupChunk{
				fromSpool: false,
				blocks:    blocks[idx : idx+take],
			})
			for i := range take {
				grp.allocatedBlks = append(grp.allocatedBlks, phys+uint64(i))
			}
			runs = append(runs, extLeafRun{
				logical:   logical,
				phys:      phys,
				lenBlocks: uint16(take),
			})
			grp.nextFreeBlk += uint64(take)
			logical += uint32(take)
			idx += take
		}
		return runs, nil
	}

	buildExtentTree := func(n *extNode, runs []extLeafRun) error {
		n.flags = extFlagExtents
		var totalBlks uint64
		for _, r := range runs {
			totalBlks += uint64(r.lenBlocks)
		}

		if len(runs) <= 4 {
			binary.LittleEndian.PutUint16(n.iBlock[0:2], extExtentMagic)
			binary.LittleEndian.PutUint16(n.iBlock[2:4], uint16(len(runs)))
			binary.LittleEndian.PutUint16(n.iBlock[4:6], 4)
			binary.LittleEndian.PutUint16(n.iBlock[6:8], 0)
			for i, r := range runs {
				off := 12 + i*12
				binary.LittleEndian.PutUint32(n.iBlock[off:off+4], r.logical)
				binary.LittleEndian.PutUint16(n.iBlock[off+4:off+6], r.lenBlocks)
				binary.LittleEndian.PutUint16(n.iBlock[off+6:off+8], uint16(r.phys>>32))
				binary.LittleEndian.PutUint32(n.iBlock[off+8:off+12], uint32(r.phys))
			}
			n.totalBlocks = totalBlks
			return nil
		}

		// Depth >= 1: emit 4096-byte leaf extent blocks (up to 340 extents per block).
		var idxEntries []extIdxEntry
		for i := 0; i < len(runs); i += extMaxEntriesLeaf {
			end := min(i+extMaxEntriesLeaf, len(runs))
			chunk := runs[i:end]
			leafBlk := make([]byte, extBlockSize)
			binary.LittleEndian.PutUint16(leafBlk[0:2], extExtentMagic)
			binary.LittleEndian.PutUint16(leafBlk[2:4], uint16(len(chunk)))
			binary.LittleEndian.PutUint16(leafBlk[4:6], uint16(extMaxEntriesLeaf))
			binary.LittleEndian.PutUint16(leafBlk[6:8], 0)
			for j, r := range chunk {
				off := 12 + j*12
				binary.LittleEndian.PutUint32(leafBlk[off:off+4], r.logical)
				binary.LittleEndian.PutUint16(leafBlk[off+4:off+6], r.lenBlocks)
				binary.LittleEndian.PutUint16(leafBlk[off+6:off+8], uint16(r.phys>>32))
				binary.LittleEndian.PutUint32(leafBlk[off+8:off+12], uint32(r.phys))
			}
			allocRes, err := allocMemBlocks([][]byte{leafBlk})
			if err != nil {
				return err
			}
			totalBlks++
			idxEntries = append(idxEntries, extIdxEntry{
				logical: chunk[0].logical,
				leafBlk: allocRes[0].phys,
			})
		}

		depth := uint16(1)
		for len(idxEntries) > 4 {
			var nextLevel []extIdxEntry
			for i := 0; i < len(idxEntries); i += extMaxEntriesLeaf {
				end := min(i+extMaxEntriesLeaf, len(idxEntries))
				chunk := idxEntries[i:end]
				idxBlk := make([]byte, extBlockSize)
				binary.LittleEndian.PutUint16(idxBlk[0:2], extExtentMagic)
				binary.LittleEndian.PutUint16(idxBlk[2:4], uint16(len(chunk)))
				binary.LittleEndian.PutUint16(idxBlk[4:6], uint16(extMaxEntriesLeaf))
				binary.LittleEndian.PutUint16(idxBlk[6:8], depth)
				for j, e := range chunk {
					off := 12 + j*12
					binary.LittleEndian.PutUint32(idxBlk[off:off+4], e.logical)
					binary.LittleEndian.PutUint32(idxBlk[off+4:off+8], uint32(e.leafBlk))
					binary.LittleEndian.PutUint16(idxBlk[off+8:off+10], uint16(e.leafBlk>>32))
				}
				allocRes, err := allocMemBlocks([][]byte{idxBlk})
				if err != nil {
					return err
				}
				totalBlks++
				nextLevel = append(nextLevel, extIdxEntry{
					logical: chunk[0].logical,
					leafBlk: allocRes[0].phys,
				})
			}
			idxEntries = nextLevel
			depth++
		}

		binary.LittleEndian.PutUint16(n.iBlock[0:2], extExtentMagic)
		binary.LittleEndian.PutUint16(n.iBlock[2:4], uint16(len(idxEntries)))
		binary.LittleEndian.PutUint16(n.iBlock[4:6], 4)
		binary.LittleEndian.PutUint16(n.iBlock[6:8], depth)
		for i, e := range idxEntries {
			off := 12 + i*12
			binary.LittleEndian.PutUint32(n.iBlock[off:off+4], e.logical)
			binary.LittleEndian.PutUint32(n.iBlock[off+4:off+8], uint32(e.leafBlk))
			binary.LittleEndian.PutUint16(n.iBlock[off+8:off+10], uint16(e.leafBlk>>32))
		}
		n.totalBlocks = totalBlks
		return nil
	}

	// 6. Allocate blocks and build extent trees for all nodes.
	for _, n := range allNodes {
		switch {
		case n.isDir:
			runs, err := allocMemBlocks(n.dirBlocks)
			if err != nil {
				return err
			}
			if err := buildExtentTree(n, runs); err != nil {
				return err
			}
		case n.isSym:
			if len(n.linkTarget) <= 60 {
				copy(n.iBlock[:], n.linkTarget)
				n.flags = 0
				n.totalBlocks = 0
			} else {
				runs, err := allocMemBlocks(n.symBlocks)
				if err != nil {
					return err
				}
				if err := buildExtentTree(n, runs); err != nil {
					return err
				}
			}
		default:
			if n.numDataBlks == 0 {
				if err := buildExtentTree(n, nil); err != nil {
					return err
				}
			} else {
				runs, err := allocFromSpool(n.spoolOff, n.numDataBlks)
				if err != nil {
					return err
				}
				if err := buildExtentTree(n, runs); err != nil {
					return err
				}
			}
		}
	}

	// 7. Compute exact group sizes, free counts, and total image blocks.
	var totalBlocks uint64
	var totalFreeBlocks uint64
	var totalFreeInodes uint64

	usedInodesInGroup := make([]uint64, numGroups)
	usedDirsInGroup := make([]uint64, numGroups)
	usedInodesInGroup[0] = 10 // inodes 1..10 reserved in group 0

	nodesByGroup := make([][]*extNode, numGroups)
	for _, n := range allNodes {
		g := uint64(n.ino-1) / inodesPerGroup
		nodesByGroup[g] = append(nodesByGroup[g], n)
		if n.ino > 10 {
			usedInodesInGroup[g]++
		}
		if n.isDir {
			usedDirsInGroup[g]++
		}
	}

	for g := range numGroups {
		grp := &groups[g]
		if g < numGroups-1 {
			grp.groupBlocks = uint64(blocksPerGrp)
		} else {
			usedBlksInLast := grp.nextFreeBlk - grp.firstBlk
			minBlks := grp.overhead + 8
			if numGroups == 1 {
				minBlks = max(minBlks, 64)
			}
			grp.groupBlocks = min(uint64(blocksPerGrp), max(minBlks, usedBlksInLast+4))
		}
		usedTotal := grp.overhead + uint64(len(grp.allocatedBlks))
		grp.freeBlocks = grp.groupBlocks - usedTotal
		grp.freeInodes = inodesPerGroup - usedInodesInGroup[g]
		grp.usedDirs = usedDirsInGroup[g]

		totalBlocks += grp.groupBlocks
		totalFreeBlocks += grp.freeBlocks
		totalFreeInodes += grp.freeInodes
	}

	is64Bit := totalBlocks > 0xffffffff || ew.force64Bit
	if is64Bit && descSize < 64 {
		// Note: descSize was computed earlier; if force64Bit is set, descSize is already 64.
		descSize = 64
	}

	// 8. Build Block Group Descriptor Table.
	bgdTable := make([]byte, int(bgdBlocks)*int(extBlockSize))
	for g := range numGroups {
		grp := &groups[g]
		off := int(g) * int(descSize)
		binary.LittleEndian.PutUint32(bgdTable[off+0:off+4], uint32(grp.blockBitmapAt))
		binary.LittleEndian.PutUint32(bgdTable[off+4:off+8], uint32(grp.inodeBitmapAt))
		binary.LittleEndian.PutUint32(bgdTable[off+8:off+12], uint32(grp.inodeTableAt))
		binary.LittleEndian.PutUint16(bgdTable[off+12:off+14], uint16(grp.freeBlocks))
		binary.LittleEndian.PutUint16(bgdTable[off+14:off+16], uint16(grp.freeInodes))
		binary.LittleEndian.PutUint16(bgdTable[off+16:off+18], uint16(grp.usedDirs))
		if descSize >= 64 {
			binary.LittleEndian.PutUint32(bgdTable[off+32:off+36], uint32(grp.blockBitmapAt>>32))
			binary.LittleEndian.PutUint32(bgdTable[off+36:off+40], uint32(grp.inodeBitmapAt>>32))
			binary.LittleEndian.PutUint32(bgdTable[off+40:off+44], uint32(grp.inodeTableAt>>32))
			binary.LittleEndian.PutUint16(bgdTable[off+44:off+46], uint16(grp.freeBlocks>>16))
			binary.LittleEndian.PutUint16(bgdTable[off+46:off+48], uint16(grp.freeInodes>>16))
			binary.LittleEndian.PutUint16(bgdTable[off+48:off+50], uint16(grp.usedDirs>>16))
		}
	}

	// 9. Build common Superblock template.
	var fsUUID [16]byte
	_, _ = rand.Read(fsUUID[:])
	fsUUID[6] = (fsUUID[6] & 0x0f) | 0x40
	fsUUID[8] = (fsUUID[8] & 0x3f) | 0x80

	incompat := extFeatIncompatFiletype | extFeatIncompatExtents
	if is64Bit {
		incompat |= extFeatIncompat64Bit
	}
	roCompat := extFeatROCompatSparseSuper | extFeatROCompatLargeFile | extFeatROCompatDirNlink
	nowSec := uint32(max(ew.now.Unix(), 0))

	buildSuperblock := func(groupNum uint64) [1024]byte {
		var sb [1024]byte
		binary.LittleEndian.PutUint32(sb[0x00:0x04], uint32(numGroups*inodesPerGroup))
		binary.LittleEndian.PutUint32(sb[0x04:0x08], uint32(totalBlocks))
		binary.LittleEndian.PutUint32(sb[0x08:0x0c], 0)
		binary.LittleEndian.PutUint32(sb[0x0c:0x10], uint32(totalFreeBlocks))
		binary.LittleEndian.PutUint32(sb[0x10:0x14], uint32(totalFreeInodes))
		binary.LittleEndian.PutUint32(sb[0x14:0x18], 0) // s_first_data_block = 0 for 4 KiB blocks
		binary.LittleEndian.PutUint32(sb[0x18:0x1c], extLogBlockSize)
		binary.LittleEndian.PutUint32(sb[0x1c:0x20], extLogBlockSize)
		binary.LittleEndian.PutUint32(sb[0x20:0x24], blocksPerGrp)
		binary.LittleEndian.PutUint32(sb[0x24:0x28], blocksPerGrp)
		binary.LittleEndian.PutUint32(sb[0x28:0x2c], uint32(inodesPerGroup))
		binary.LittleEndian.PutUint32(sb[0x2c:0x30], 0)
		binary.LittleEndian.PutUint32(sb[0x30:0x34], nowSec)
		binary.LittleEndian.PutUint16(sb[0x34:0x36], 0)
		binary.LittleEndian.PutUint16(sb[0x36:0x38], 0xffff)
		binary.LittleEndian.PutUint16(sb[0x38:0x3a], extMagic)
		binary.LittleEndian.PutUint16(sb[0x3a:0x3c], 1) // EXT4_VALID_FS
		binary.LittleEndian.PutUint16(sb[0x3c:0x3e], 1) // EXT4_ERRORS_CONTINUE
		binary.LittleEndian.PutUint16(sb[0x3e:0x40], 0)
		binary.LittleEndian.PutUint32(sb[0x40:0x44], nowSec)
		binary.LittleEndian.PutUint32(sb[0x44:0x48], 0)
		binary.LittleEndian.PutUint32(sb[0x48:0x4c], 0) // Linux
		binary.LittleEndian.PutUint32(sb[0x4c:0x50], 1) // EXT4_DYNAMIC_REV
		binary.LittleEndian.PutUint16(sb[0x50:0x52], 0)
		binary.LittleEndian.PutUint16(sb[0x52:0x54], 0)
		binary.LittleEndian.PutUint32(sb[0x54:0x58], extFirstIno)
		binary.LittleEndian.PutUint16(sb[0x58:0x5a], extInodeSize)
		binary.LittleEndian.PutUint16(sb[0x5a:0x5c], uint16(groupNum))
		binary.LittleEndian.PutUint32(sb[0x5c:0x60], 0)
		binary.LittleEndian.PutUint32(sb[0x60:0x64], incompat)
		binary.LittleEndian.PutUint32(sb[0x64:0x68], roCompat)
		copy(sb[0x68:0x78], fsUUID[:])
		if ew.comment != "" {
			vol := []byte(ew.comment)
			copy(sb[0x78:0x88], vol[:min(len(vol), 16)])
		}
		if is64Bit {
			binary.LittleEndian.PutUint16(sb[0xfe:0x100], descSize)
			binary.LittleEndian.PutUint32(sb[0x150:0x154], uint32(totalBlocks>>32))
			binary.LittleEndian.PutUint32(sb[0x158:0x15c], uint32(totalFreeBlocks>>32))
		}
		binary.LittleEndian.PutUint32(sb[0x108:0x10c], nowSec)
		binary.LittleEndian.PutUint16(sb[0x15c:0x15e], extExtraISize)
		binary.LittleEndian.PutUint16(sb[0x15e:0x160], extExtraISize)
		return sb
	}

	// 10. Emit every block group cleanly to ew.out.
	var ioBuf []byte
	if ew.spool.spilled {
		ioBuf = vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(ioBuf)
	}
	var itable []byte

	setBit := func(bmap []byte, idx uint64) {
		bmap[idx/8] |= 1 << (idx % 8)
	}

	for g := range numGroups {
		grp := &groups[g]

		if grp.hasSuper {
			var sbBlk [extBlockSize]byte
			sb := buildSuperblock(g)
			if g == 0 {
				copy(sbBlk[extSuperblockOff:], sb[:])
			} else {
				copy(sbBlk[0:], sb[:])
			}
			if _, err := ew.out.Write(sbBlk[:]); err != nil {
				return err
			}
			if _, err := ew.out.Write(bgdTable); err != nil {
				return err
			}
		}

		// Block bitmap (4096 bytes): mark overhead + allocated blocks + padding bits >= groupBlocks.
		var bmap [extBlockSize]byte
		for b := uint64(0); b < grp.overhead; b++ {
			setBit(bmap[:], b)
		}
		for _, phys := range grp.allocatedBlks {
			setBit(bmap[:], phys-grp.firstBlk)
		}
		for b := grp.groupBlocks; b < uint64(extBlockSize)*8; b++ {
			setBit(bmap[:], b)
		}
		if _, err := ew.out.Write(bmap[:]); err != nil {
			return err
		}

		// Inode bitmap (4096 bytes): mark reserved (1..10 in group 0) + group nodes + padding bits >= inodesPerGroup.
		var imap [extBlockSize]byte
		if g == 0 {
			for bit := uint64(0); bit < 10; bit++ {
				setBit(imap[:], bit)
			}
		}
		for _, n := range nodesByGroup[g] {
			idx := uint64(n.ino-1) % inodesPerGroup
			setBit(imap[:], idx)
		}
		for bit := inodesPerGroup; bit < uint64(extBlockSize)*8; bit++ {
			setBit(imap[:], bit)
		}
		if _, err := ew.out.Write(imap[:]); err != nil {
			return err
		}

		// Inode table (inodesPerGroup * 256 bytes).
		itableLen := int(inodeTblBlocks * uint64(extBlockSize))
		if cap(itable) < itableLen {
			itable = make([]byte, itableLen)
		} else {
			itable = itable[:itableLen]
			clear(itable)
		}
		for _, n := range nodesByGroup[g] {
			idx := int(uint64(n.ino-1) % inodesPerGroup)
			raw := itable[idx*int(extInodeSize) : (idx+1)*int(extInodeSize)]
			binary.LittleEndian.PutUint16(raw[0x00:0x02], encodeExtPOSIXMode(n.mode, n.isDir, n.isSym))
			binary.LittleEndian.PutUint16(raw[0x02:0x04], uint16(n.uid))
			binary.LittleEndian.PutUint32(raw[0x04:0x08], uint32(n.size))
			ts := nowSec
			if !n.modTime.IsZero() && n.modTime.Unix() >= 0 {
				ts = uint32(n.modTime.Unix())
			}
			binary.LittleEndian.PutUint32(raw[0x08:0x0c], ts)
			binary.LittleEndian.PutUint32(raw[0x0c:0x10], ts)
			binary.LittleEndian.PutUint32(raw[0x10:0x14], ts)
			binary.LittleEndian.PutUint16(raw[0x18:0x1a], uint16(n.gid))
			binary.LittleEndian.PutUint16(raw[0x1a:0x1c], n.nlink)
			sectors := n.totalBlocks * uint64(extBlockSize/512)
			binary.LittleEndian.PutUint32(raw[0x1c:0x20], uint32(sectors))
			binary.LittleEndian.PutUint32(raw[0x20:0x24], n.flags)
			copy(raw[0x28:0x64], n.iBlock[:])
			binary.LittleEndian.PutUint32(raw[0x64:0x68], 1) // i_generation
			if !n.isDir && !n.isSym {
				binary.LittleEndian.PutUint32(raw[0x6c:0x70], uint32(uint64(n.size)>>32))
			}
			binary.LittleEndian.PutUint16(raw[0x76:0x78], uint16(sectors>>32))
			binary.LittleEndian.PutUint16(raw[0x78:0x7a], uint16(n.uid>>16))
			binary.LittleEndian.PutUint16(raw[0x7a:0x7c], uint16(n.gid>>16))
			binary.LittleEndian.PutUint16(raw[0x80:0x82], extExtraISize)
		}
		if _, err := ew.out.Write(itable); err != nil {
			return err
		}

		// Data area chunks for group g.
		for _, ch := range grp.chunks {
			if !ch.fromSpool {
				for _, blk := range ch.blocks {
					if _, err := ew.out.Write(blk); err != nil {
						return err
					}
				}
				continue
			}
			if err := ew.spool.copyRangeTo(ew.out, ch.spoolOff, int64(ch.numSpoolBlks)*extBlockSize, ioBuf); err != nil {
				return err
			}
		}

		// Trailing unused blocks in group g (batched in 64 KiB writes).
		usedInGroup := grp.overhead + uint64(len(grp.allocatedBlks))
		if grp.groupBlocks > usedInGroup {
			zeroBytes := int64(grp.groupBlocks-usedInGroup) * extBlockSize
			for zeroBytes > 0 {
				chunk := min(zeroBytes, int64(len(extZeroBuf)))
				if _, err := ew.out.Write(extZeroBuf[:chunk]); err != nil {
					return err
				}
				zeroBytes -= chunk
			}
		}
	}

	return nil
}
