// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package hfsplus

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

type hfsSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *hfsSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.mem.Len()+len(p) > hfsHybridSpoolLimit {
		f, err := os.CreateTemp("", "packvector-hfsplus-*.spool")
		if err != nil {
			return 0, err
		}
		if s.mem.Len() > 0 {
			if _, err := io.Copy(f, &s.mem); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			s.mem.Reset()
		}
		s.tmp = f
		s.spilled = true
	}
	var (
		n   int
		err error
	)
	if s.spilled {
		n, err = s.tmp.Write(p)
	} else {
		n, err = s.mem.Write(p)
	}
	s.size += int64(n)
	return n, err
}

func (s *hfsSpool) reader() (io.Reader, error) {
	if !s.spilled {
		return bytes.NewReader(s.mem.Bytes()), nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.tmp, nil
}

func (s *hfsSpool) cleanup() {
	s.mem.Reset()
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

	// Build catalog records and pack Catalog B-Tree first to know catTotalNodes!
	// Note: File record dataFork extents depend on dataStartBlock, which shifts linearly once allocBlocks is known,
	// and does not affect record sizes! So we estimate B-Tree node count first, solve allocBlocks fixed-point,
	// assign final file startBlocks, then build final Catalog B-Tree bytes.
	estCatRecords := hw.buildCatalogRecords(allDirs, allFiles)
	catBTreeDry, _, err := buildHFSBTree(estCatRecords, hfsBTreeNodeSize, 516, 0xcf, 0x0006)
	if err != nil {
		return err
	}
	catNodes := uint32(len(catBTreeDry) / hfsBTreeNodeSize)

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

	// Rebuild Catalog B-Tree with final file startBlock extents.
	catRecords := hw.buildCatalogRecords(allDirs, allFiles)
	catBTree, _, err := buildHFSBTree(catRecords, hfsBTreeNodeSize, 516, 0xcf, 0x0006)
	if err != nil {
		return err
	}
	if uint32(len(catBTree)/hfsBTreeNodeSize) != catNodes {
		return errors.New("hfsplus: catalog B-tree node count changed unexpectedly")
	}

	// Build empty Extents Overflow B-Tree (Header Node 0 only).
	extBTree, _, err := buildHFSBTree(nil, hfsExtNodeSize, 10, 0x00, 0x0002)
	if err != nil {
		return err
	}

	// Build MSB-first Allocation Bitmap covering all totalBlocks (all allocated).
	allocBitmap := make([]byte, allocBlocks*hfsBlockSize)
	for b := uint32(0); b < totalBlocks; b++ {
		allocBitmap[b/8] |= 0x80 >> (b % 8)
	}

	// Build 512B Volume Header (used for both Primary at +1024 and Alternate at totalSize - 1024).
	vh := buildHFSVolumeHeader(
		hw.now, fileCount, folderCount, totalBlocks, 0, nextCNID,
		allocStartBlock, allocBlocks,
		extStartBlock, extNodes,
		catStartBlock, catNodes,
	)

	// 1. Write Block 0 (1024B zero pad + 512B VH + 2560B zero pad).
	block0 := make([]byte, hfsBlockSize)
	copy(block0[hfsVolHeaderOff:hfsVolHeaderOff+512], vh)
	if _, err := hw.out.Write(block0); err != nil {
		return err
	}

	// 2. Write Allocation Bitmap file.
	if _, err := hw.out.Write(allocBitmap); err != nil {
		return err
	}

	// 3. Write Extents Overflow B-Tree header node.
	if _, err := hw.out.Write(extBTree); err != nil {
		return err
	}

	// 4. Write Catalog B-Tree.
	if _, err := hw.out.Write(catBTree); err != nil {
		return err
	}

	// 5. Stream file/symlink payloads sequentially from spool, padding each to 4096B block boundary.
	sr, err := hw.spool.reader()
	if err != nil {
		return err
	}
	copyBuf := make([]byte, 64<<10)
	zeroBuf := make([]byte, hfsBlockSize)
	for _, fn := range hw.fileOrder {
		if fn.superseded {
			if fn.size > 0 {
				if _, err := io.CopyBuffer(io.Discard, io.LimitReader(sr, fn.size), copyBuf); err != nil {
					return err
				}
			}
			continue
		}
		if fn.size <= 0 {
			continue
		}
		if _, err := io.CopyBuffer(hw.out, io.LimitReader(sr, fn.size), copyBuf); err != nil {
			return err
		}
		if rem := int(fn.size % hfsBlockSize); rem != 0 {
			if _, err := hw.out.Write(zeroBuf[:hfsBlockSize-rem]); err != nil {
				return err
			}
		}
	}

	// 6. Write Final Block containing Alternate Volume Header at [totalSize - 1024 : totalSize - 512].
	lastBlock := make([]byte, hfsBlockSize)
	copy(lastBlock[hfsBlockSize-1024:hfsBlockSize-512], vh)
	_, err = hw.out.Write(lastBlock)
	return err
}

func buildHFSVolumeHeader(
	now time.Time,
	fileCount, folderCount, totalBlocks, freeBlocks, nextCNID uint32,
	allocStart, allocBlocks uint32,
	extStart, extBlocks uint32,
	catStart, catBlocks uint32,
) []byte {
	vh := make([]byte, 512)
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
	return vh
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
	nameU16  []uint16
	keyBytes []byte
	recBytes []byte
}

func (hw *hfsWriter) buildCatalogRecords(allDirs []*hfsNode, allFiles []*hfsNode) []hfsCatRecord {
	recs := make([]hfsCatRecord, 0, (len(allDirs)+len(allFiles))*2)

	addFolder := func(d *hfsNode) {
		parentID := uint32(1)
		if d != hw.root && d.parent != nil {
			parentID = d.parent.cnid
		}
		nameU16 := encodeHFSName(d.name)
		key := buildHFSCatalogKey(parentID, nameU16)
		data := hw.buildHFSFolderData(d)
		rec := make([]byte, len(key)+len(data))
		copy(rec, key)
		copy(rec[len(key):], data)
		recs = append(recs, hfsCatRecord{parentID: parentID, nameU16: nameU16, keyBytes: key, recBytes: rec})

		tKey := buildHFSCatalogKey(d.cnid, nil)
		tData := buildHFSThreadData(recFolderThread, parentID, nameU16)
		tRec := make([]byte, len(tKey)+len(tData))
		copy(tRec, tKey)
		copy(tRec[len(tKey):], tData)
		recs = append(recs, hfsCatRecord{parentID: d.cnid, nameU16: nil, keyBytes: tKey, recBytes: tRec})
	}

	addFile := func(f *hfsNode) {
		parentID := f.parent.cnid
		nameU16 := encodeHFSName(f.name)
		key := buildHFSCatalogKey(parentID, nameU16)
		data := hw.buildHFSFileData(f)
		rec := make([]byte, len(key)+len(data))
		copy(rec, key)
		copy(rec[len(key):], data)
		recs = append(recs, hfsCatRecord{parentID: parentID, nameU16: nameU16, keyBytes: key, recBytes: rec})

		tKey := buildHFSCatalogKey(f.cnid, nil)
		tData := buildHFSThreadData(recFileThread, parentID, nameU16)
		tRec := make([]byte, len(tKey)+len(tData))
		copy(tRec, tKey)
		copy(tRec[len(tKey):], tData)
		recs = append(recs, hfsCatRecord{parentID: f.cnid, nameU16: nil, keyBytes: tKey, recBytes: tRec})
	}

	for _, d := range allDirs {
		addFolder(d)
	}
	for _, f := range allFiles {
		addFile(f)
	}

	slices.SortFunc(recs, func(a, b hfsCatRecord) int {
		if a.parentID < b.parentID {
			return -1
		}
		if a.parentID > b.parentID {
			return 1
		}
		return hfsCompareUTF16(a.nameU16, b.nameU16)
	})
	return recs
}

func (hw *hfsWriter) buildHFSFolderData(d *hfsNode) []byte {
	data := make([]byte, 88)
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
	return data
}

func (hw *hfsWriter) buildHFSFileData(f *hfsNode) []byte {
	data := make([]byte, 248)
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
	return data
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

func buildHFSCatalogKey(parentID uint32, nameU16 []uint16) []byte {
	keyLen := 6 + len(nameU16)*2
	b := make([]byte, 2+keyLen)
	binary.BigEndian.PutUint16(b[0:2], uint16(keyLen))
	binary.BigEndian.PutUint32(b[2:6], parentID)
	binary.BigEndian.PutUint16(b[6:8], uint16(len(nameU16)))
	for i, c := range nameU16 {
		binary.BigEndian.PutUint16(b[8+i*2:10+i*2], c)
	}
	return b
}

func buildHFSThreadData(recType uint16, parentID uint32, nameU16 []uint16) []byte {
	b := make([]byte, 10+len(nameU16)*2)
	binary.BigEndian.PutUint16(b[0:2], recType)
	binary.BigEndian.PutUint32(b[4:8], parentID)
	binary.BigEndian.PutUint16(b[8:10], uint16(len(nameU16)))
	for i, c := range nameU16 {
		binary.BigEndian.PutUint16(b[10+i*2:12+i*2], c)
	}
	return b
}

type btBuiltNode struct {
	nodeID   uint32
	kind     int8
	height   uint8
	fLink    uint32
	bLink    uint32
	firstKey []byte
	records  [][]byte
}

func buildHFSBTree(recs []hfsCatRecord, nodeSize int, maxKeyLen uint16, keyCompareType uint8, attributes uint32) ([]byte, uint32, error) {
	if len(recs) == 0 {
		node0 := encodeBTreeHeaderNode(nodeSize, 0, 0, 0, 0, 0, maxKeyLen, 1, keyCompareType, attributes, nil)
		return node0, 0, nil
	}

	// 1. Pack sorted records into Leaf Nodes (node IDs 1 .. L).
	var leaves []*btBuiltNode
	cur := &btBuiltNode{kind: btNodeLeaf, height: 1}
	usedBytes := 14
	for _, r := range recs {
		need := len(r.recBytes) + 2
		if len(cur.records) > 0 && usedBytes+need+2 > nodeSize {
			leaves = append(leaves, cur)
			cur = &btBuiltNode{kind: btNodeLeaf, height: 1}
			usedBytes = 14
		}
		if 14+len(r.recBytes)+4 > nodeSize {
			return nil, 0, errors.New("hfsplus: catalog record exceeds B-Tree node size")
		}
		if len(cur.records) == 0 {
			cur.firstKey = r.keyBytes
		}
		cur.records = append(cur.records, r.recBytes)
		usedBytes += need
	}
	if len(cur.records) > 0 {
		leaves = append(leaves, cur)
	}

	nextID := uint32(1)
	for i, lf := range leaves {
		lf.nodeID = nextID
		nextID++
		if i > 0 {
			lf.bLink = lf.nodeID - 1
		}
		if i+1 < len(leaves) {
			lf.fLink = lf.nodeID + 1
		}
	}

	firstLeaf := leaves[0].nodeID
	lastLeaf := leaves[len(leaves)-1].nodeID

	allNodes := make([]*btBuiltNode, 0, len(leaves)+16)
	allNodes = append(allNodes, leaves...)

	// 2. If > 1 leaf node, build Index Node levels bottom-up until a single root Index Node remains.
	curLevel := leaves
	curHeight := uint8(1)
	for len(curLevel) > 1 {
		curHeight++
		var nextLevel []*btBuiltNode
		idxNode := &btBuiltNode{kind: btNodeIndex, height: curHeight}
		idxUsed := 14
		for _, child := range curLevel {
			irec := make([]byte, len(child.firstKey)+4)
			copy(irec, child.firstKey)
			binary.BigEndian.PutUint32(irec[len(child.firstKey):], child.nodeID)
			need := len(irec) + 2
			if len(idxNode.records) > 0 && idxUsed+need+2 > nodeSize {
				nextLevel = append(nextLevel, idxNode)
				idxNode = &btBuiltNode{kind: btNodeIndex, height: curHeight}
				idxUsed = 14
			}
			if len(idxNode.records) == 0 {
				idxNode.firstKey = child.firstKey
			}
			idxNode.records = append(idxNode.records, irec)
			idxUsed += need
		}
		if len(idxNode.records) > 0 {
			nextLevel = append(nextLevel, idxNode)
		}
		for i, nd := range nextLevel {
			nd.nodeID = nextID
			nextID++
			if i > 0 {
				nd.bLink = nd.nodeID - 1
			}
			if i+1 < len(nextLevel) {
				nd.fLink = nd.nodeID + 1
			}
		}
		allNodes = append(allNodes, nextLevel...)
		curLevel = nextLevel
	}

	rootNode := curLevel[0].nodeID
	treeDepth := uint16(curHeight)
	totalNodes := uint32(1 + len(allNodes))

	// Check if Map Nodes are needed when totalNodes exceeds Header Node 0's inline map record.
	headerMapBits := (nodeSize - 256) * 8
	var mapNodes []*btBuiltNode
	if int(totalNodes) > headerMapBits {
		mapCapBits := (nodeSize - 18) * 8
		remBits := int(totalNodes) - headerMapBits
		for remBits > 0 {
			mn := &btBuiltNode{
				nodeID: nextID,
				kind:   btNodeMap,
				height: 0,
			}
			nextID++
			totalNodes++
			mapNodes = append(mapNodes, mn)
			remBits -= mapCapBits - 1 // -1 accounts for this map node's own bit
		}
	}

	// Build complete node-used bitmap (nodes 0..totalNodes-1).
	mapBytesLen := (int(totalNodes) + 7) / 8
	fullMap := make([]byte, max(nodeSize-256, mapBytesLen))
	for n := uint32(0); n < totalNodes; n++ {
		fullMap[n/8] |= 0x80 >> (n % 8)
	}

	var out bytes.Buffer
	headerMapSlice := fullMap[:nodeSize-256]
	var headerFLink uint32
	if len(mapNodes) > 0 {
		headerFLink = mapNodes[0].nodeID
	}
	node0 := encodeBTreeHeaderNode(
		nodeSize, headerFLink, treeDepth, rootNode, uint32(len(recs)),
		firstLeaf, maxKeyLen, totalNodes, keyCompareType, attributes, headerMapSlice,
	)
	// Update lastLeafNode in node0[14+14:14+18].
	binary.BigEndian.PutUint32(node0[14+14:14+18], lastLeaf)
	out.Write(node0)

	for _, nd := range allNodes {
		out.Write(encodeBTreeNode(nd, nodeSize))
	}

	mapOff := nodeSize - 256
	for i, mn := range mapNodes {
		if i+1 < len(mapNodes) {
			mn.fLink = mapNodes[i+1].nodeID
		}
		recSize := nodeSize - 18
		rec := make([]byte, recSize)
		if mapOff < len(fullMap) {
			copy(rec, fullMap[mapOff:])
		}
		mapOff += recSize
		mn.records = [][]byte{rec}
		out.Write(encodeBTreeNode(mn, nodeSize))
	}

	return out.Bytes(), rootNode, nil
}

func encodeBTreeHeaderNode(
	nodeSize int,
	fLink uint32,
	treeDepth uint16,
	rootNode, leafRecords, firstLeaf uint32,
	maxKeyLen uint16,
	totalNodes uint32,
	keyCompareType uint8,
	attributes uint32,
	mapSlice []byte,
) []byte {
	node := make([]byte, nodeSize)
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
	return node
}

func encodeBTreeNode(nd *btBuiltNode, nodeSize int) []byte {
	node := make([]byte, nodeSize)
	binary.BigEndian.PutUint32(node[0:4], nd.fLink)
	binary.BigEndian.PutUint32(node[4:8], nd.bLink)
	node[8] = byte(nd.kind)
	node[9] = nd.height
	binary.BigEndian.PutUint16(node[10:12], uint16(len(nd.records)))

	off := 14
	for i, rec := range nd.records {
		copy(node[off:], rec)
		binary.BigEndian.PutUint16(node[nodeSize-2*(i+1):nodeSize-2*i], uint16(off))
		off += len(rec)
	}
	binary.BigEndian.PutUint16(node[nodeSize-2*(len(nd.records)+1):nodeSize-2*len(nd.records)], uint16(off))
	return node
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
	onDisk := strings.ReplaceAll(name, ":", "/")
	u := utf16.Encode([]rune(onDisk))
	if len(u) > 255 {
		u = u[:255]
	}
	return u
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
	u := encodeHFSName(name)
	folded := make([]uint16, 0, len(u))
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
