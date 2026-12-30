// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package erofs

import (
	"bytes"
	"cmp"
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
	erofsBlockSize       int64 = 4096
	erofsBlockBits       uint8 = 12
	erofsHybridSpoolCap  int64 = 16 << 20
	erofsMaxNameLen      int   = 255
	erofsCompactInodeSz  int64 = 32
	erofsExtendedInodeSz int64 = 64

	erofsFTRegFile uint8 = 1
	erofsFTDir     uint8 = 2
	erofsFTSymlink uint8 = 7
)

type erofsSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *erofsSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && int64(s.mem.Len())+int64(len(p)) > erofsHybridSpoolCap {
		f, err := os.CreateTemp("", "packvector-erofs-*.spool")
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

func (s *erofsSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)
	if !s.spilled {
		_, err := io.CopyBuffer(dst, &s.mem, buf)
		return err
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.CopyBuffer(dst, s.tmp, buf)
	return err
}

func (s *erofsSpool) cleanup() {
	s.mem.Reset()
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type erofsNode struct {
	name       string
	isDir      bool
	isSym      bool
	mode       fs.FileMode
	modTime    time.Time
	uid        int
	gid        int
	linkTarget string

	size       int64
	rawBlkAddr uint32
	inlineTail []byte

	children map[string]*erofsNode
	order    []string

	// Layout computed in Close().
	nid        uint64
	ino        uint32
	nlink      uint32
	extended   bool
	inodeSize  int64
	layout     uint8
	dirFullBlk [][]byte
	dirTail    []byte
}

type erofsWriter struct {
	ctx      context.Context
	rawOut   io.Writer
	seekOut  io.WriteSeeker
	seekBase int64
	spool    *erofsSpool
	dataSink io.Writer
	curBlk   uint32

	comment string
	now     time.Time
	root    *erofsNode

	mu     sync.Mutex
	closed bool
	active bool
}

func newEROFSWriter(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("erofs: output writer is nil")
	}
	now := time.Now().UTC()
	ew := &erofsWriter{
		ctx:    ctx,
		rawOut: w,
		curBlk: 1, // Block 0 holds 1024B zero padding + superblock.
		now:    now,
		root: &erofsNode{
			isDir:    true,
			mode:     fs.ModeDir | 0o755,
			modTime:  now,
			children: make(map[string]*erofsNode),
		},
	}

	if ws, ok := w.(io.WriteSeeker); ok {
		if base, err := ws.Seek(0, io.SeekCurrent); err == nil {
			var block0 [erofsBlockSize]byte
			if _, wErr := ws.Write(block0[:]); wErr != nil {
				return nil, wErr
			}
			ew.seekOut = ws
			ew.seekBase = base
			ew.dataSink = ws
			return ew, nil
		}
	}

	ew.spool = &erofsSpool{}
	ew.dataSink = ew.spool
	return ew, nil
}

func (ew *erofsWriter) SetComment(comment string) error {
	ew.mu.Lock()
	ew.comment = strings.TrimSpace(comment)
	ew.mu.Unlock()
	return nil
}

func normalizeEROFSMode(hdr vfs.EntryHeader, isDir, isSym bool) fs.FileMode {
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

func encodeEROFSPOSIXMode(m fs.FileMode, isDir, isSym bool) uint16 {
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

func needExtendedEROFSInode(modTime time.Time, uid, gid int, size int64, nlink uint32) bool {
	return !modTime.IsZero() || uid > 0xffff || gid > 0xffff || size > 0xffffffff || nlink > 0xffff
}

func (ew *erofsWriter) ensureNodeLocked(cleanPath string, isDir, isSym bool, hdr vfs.EntryHeader) (*erofsNode, error) {
	parts := strings.Split(cleanPath, "/")
	cur := ew.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if len(seg) > erofsMaxNameLen {
			return nil, fmt.Errorf("erofs: filename component %q exceeds %d bytes", seg, erofsMaxNameLen)
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			if !cur.isDir {
				return nil, fmt.Errorf("erofs: parent %q is not a directory", cur.name)
			}
			node = &erofsNode{
				name:     seg,
				isDir:    !last || isDir,
				isSym:    last && isSym,
				children: make(map[string]*erofsNode),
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
				return nil, fmt.Errorf("erofs: cannot replace non-empty directory %q", cleanPath)
			}
			node.isDir = isDir
			node.isSym = isSym
			node.mode = normalizeEROFSMode(hdr, isDir, isSym)
			node.modTime = hdr.ModTime
			node.uid = max(hdr.UID, 0)
			node.gid = max(hdr.GID, 0)
			if isSym {
				node.linkTarget = hdr.LinkTarget
				node.size = int64(len(hdr.LinkTarget))
				node.inlineTail = nil
				node.rawBlkAddr = 0
			}
		}
		cur = node
	}
	return cur, nil
}

func (ew *erofsWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")

	ew.mu.Lock()
	defer ew.mu.Unlock()
	if ew.closed {
		return nil, errors.New("erofs: writer is closed")
	}

	if cleanPath == "" || cleanPath == "." {
		if hdr.Mode.IsDir() {
			ew.root.mode = normalizeEROFSMode(hdr, true, false)
			if !hdr.ModTime.IsZero() {
				ew.root.modTime = hdr.ModTime
			}
			ew.root.uid = max(hdr.UID, 0)
			ew.root.gid = max(hdr.GID, 0)
		}
		return erofsNoopCloser{}, nil
	}

	isDir := hdr.Mode.IsDir()
	isSym := !isDir && hdr.Mode&fs.ModeSymlink != 0
	if isDir || isSym {
		if _, err := ew.ensureNodeLocked(cleanPath, isDir, isSym, hdr); err != nil {
			return nil, err
		}
		return erofsNoopCloser{}, nil
	}

	if ew.active {
		return nil, errors.New("erofs: concurrent CreateEntry streams are not supported")
	}
	for _, seg := range strings.Split(cleanPath, "/") {
		if len(seg) > erofsMaxNameLen {
			return nil, fmt.Errorf("erofs: filename component %q exceeds %d bytes", seg, erofsMaxNameLen)
		}
	}
	ew.active = true
	return &erofsEntryWriter{
		ew:        ew,
		cleanPath: cleanPath,
		hdr:       hdr,
		buf:       make([]byte, 0, erofsBlockSize),
	}, nil
}

type erofsNoopCloser struct{}

func (erofsNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (erofsNoopCloser) Close() error                { return nil }

type erofsEntryWriter struct {
	ew         *erofsWriter
	cleanPath  string
	hdr        vfs.EntryHeader
	buf        []byte
	startBlk   uint32
	wroteBlock bool
	written    int64
	closed     bool
}

func (w *erofsEntryWriter) writeFullBlock(blk []byte) error {
	if !w.wroteBlock {
		w.startBlk = w.ew.curBlk
		w.wroteBlock = true
	}
	if _, err := w.ew.dataSink.Write(blk); err != nil {
		return err
	}
	w.ew.curBlk++
	return nil
}

func (w *erofsEntryWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("erofs: write to closed entry")
	}
	if err := w.ew.ctx.Err(); err != nil {
		return 0, err
	}
	total := 0
	for len(p) > 0 {
		space := int(erofsBlockSize) - len(w.buf)
		take := min(space, len(p))
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		total += take
		w.written += int64(take)
		if len(w.buf) == int(erofsBlockSize) {
			if err := w.writeFullBlock(w.buf); err != nil {
				return total, err
			}
			w.buf = w.buf[:0]
		}
	}
	return total, nil
}

func (w *erofsEntryWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	ew := w.ew
	ew.mu.Lock()
	defer ew.mu.Unlock()
	ew.active = false
	if ew.closed {
		return errors.New("erofs: writer is closed")
	}

	uid := max(w.hdr.UID, 0)
	gid := max(w.hdr.GID, 0)
	inoSz := erofsCompactInodeSz
	if needExtendedEROFSInode(w.hdr.ModTime, uid, gid, w.written, 1) {
		inoSz = erofsExtendedInodeSz
	}

	var tail []byte
	var layout uint8 = erofsLayoutFlatPlain
	if len(w.buf) > 0 {
		if inoSz+int64(len(w.buf)) <= erofsBlockSize {
			layout = erofsLayoutFlatInline
			tail = append([]byte(nil), w.buf...)
		} else {
			var padded [erofsBlockSize]byte
			copy(padded[:], w.buf)
			if err := w.writeFullBlock(padded[:]); err != nil {
				return err
			}
		}
		w.buf = nil
	}

	node, err := ew.ensureNodeLocked(w.cleanPath, false, false, w.hdr)
	if err != nil {
		return err
	}
	node.size = w.written
	node.rawBlkAddr = w.startBlk
	node.inlineTail = tail
	node.layout = layout
	return nil
}

type erofsDirentSpec struct {
	name  string
	nid   uint64
	ftype uint8
}

func planEROFSDirSizing(d *erofsNode) (fullBlocks int, tailLen int, totalSize int64) {
	// Entry list always includes "." and ".." sorted alongside children.
	names := make([]string, 0, len(d.order)+2)
	names = append(names, ".", "..")
	names = append(names, d.order...)
	slices.Sort(names)

	curCount := 0
	curBytes := 0
	for _, nm := range names {
		need := 12 + len(nm)
		if curCount > 0 && curBytes+need > int(erofsBlockSize) {
			fullBlocks++
			curCount = 0
			curBytes = 0
		}
		curCount++
		curBytes += need
	}
	return fullBlocks, curBytes, int64(fullBlocks)*erofsBlockSize + int64(curBytes)
}

func buildEROFSDirBlocks(d, parent *erofsNode, flatInline bool) (fullBlocks [][]byte, inlineTail []byte) {
	specs := make([]erofsDirentSpec, 0, len(d.order)+2)
	specs = append(specs,
		erofsDirentSpec{name: ".", nid: d.nid, ftype: erofsFTDir},
		erofsDirentSpec{name: "..", nid: parent.nid, ftype: erofsFTDir},
	)
	for _, name := range d.order {
		ch := d.children[name]
		ft := erofsFTRegFile
		if ch.isDir {
			ft = erofsFTDir
		} else if ch.isSym {
			ft = erofsFTSymlink
		}
		specs = append(specs, erofsDirentSpec{name: name, nid: ch.nid, ftype: ft})
	}
	slices.SortFunc(specs, func(a, b erofsDirentSpec) int {
		return cmp.Compare(a.name, b.name)
	})

	emitBlock := func(group []erofsDirentSpec, padToBlock bool) []byte {
		headerBytes := len(group) * 12
		totalLen := headerBytes
		for _, g := range group {
			totalLen += len(g.name)
		}
		outLen := totalLen
		if padToBlock {
			outLen = int(erofsBlockSize)
		}
		blk := make([]byte, outLen)
		nameCursor := headerBytes
		for i, g := range group {
			ent := blk[i*12 : i*12+12]
			binary.LittleEndian.PutUint64(ent[0:8], g.nid)
			binary.LittleEndian.PutUint16(ent[8:10], uint16(nameCursor))
			ent[10] = g.ftype
			copy(blk[nameCursor:], g.name)
			nameCursor += len(g.name)
		}
		return blk
	}

	var cur []erofsDirentSpec
	curBytes := 0
	for _, sp := range specs {
		need := 12 + len(sp.name)
		if len(cur) > 0 && curBytes+need > int(erofsBlockSize) {
			fullBlocks = append(fullBlocks, emitBlock(cur, true))
			cur = nil
			curBytes = 0
		}
		cur = append(cur, sp)
		curBytes += need
	}
	if len(cur) > 0 {
		if flatInline {
			inlineTail = emitBlock(cur, false)
		} else {
			fullBlocks = append(fullBlocks, emitBlock(cur, true))
		}
	}
	return fullBlocks, inlineTail
}

func (ew *erofsWriter) Close() error {
	ew.mu.Lock()
	if ew.closed {
		ew.mu.Unlock()
		return nil
	}
	if ew.active {
		ew.mu.Unlock()
		return errors.New("erofs: cannot close archive while entry stream is still open")
	}
	ew.closed = true
	ew.mu.Unlock()

	defer func() {
		if ew.spool != nil {
			ew.spool.cleanup()
		}
	}()

	// 1. Walk tree in deterministic BFS order (root first -> nid 0).
	var allNodes []*erofsNode
	parentMap := make(map[*erofsNode]*erofsNode)
	parentMap[ew.root] = ew.root
	queue := []*erofsNode{ew.root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		n.ino = uint32(len(allNodes) + 1)
		allNodes = append(allNodes, n)
		if n.isDir {
			slices.Sort(n.order)
			subdirs := uint32(0)
			for _, name := range n.order {
				ch := n.children[name]
				parentMap[ch] = n
				if ch.isDir {
					subdirs++
				}
				queue = append(queue, ch)
			}
			n.nlink = 2 + subdirs
		} else {
			n.nlink = 1
		}
	}

	// 2. Pass 1: determine inode size, layout (FLAT_PLAIN vs FLAT_INLINE), and exact NID slots.
	metaOff := int64(0)
	for _, n := range allNodes {
		var tailLen int64
		if n.isDir {
			fullBlks, tLen, dirSize := planEROFSDirSizing(n)
			n.size = dirSize
			n.extended = needExtendedEROFSInode(n.modTime, n.uid, n.gid, n.size, n.nlink)
			n.inodeSize = erofsCompactInodeSz
			if n.extended {
				n.inodeSize = erofsExtendedInodeSz
			}
			if tLen > 0 && tLen < int(erofsBlockSize) && n.inodeSize+int64(tLen) <= erofsBlockSize {
				n.layout = erofsLayoutFlatInline
				tailLen = int64(tLen)
			} else {
				n.layout = erofsLayoutFlatPlain
			}
			_ = fullBlks
		} else if n.isSym {
			n.size = int64(len(n.linkTarget))
			n.extended = needExtendedEROFSInode(n.modTime, n.uid, n.gid, n.size, n.nlink)
			n.inodeSize = erofsCompactInodeSz
			if n.extended {
				n.inodeSize = erofsExtendedInodeSz
			}
			if n.size > 0 && n.inodeSize+n.size <= erofsBlockSize {
				n.layout = erofsLayoutFlatInline
				n.inlineTail = []byte(n.linkTarget)
				tailLen = n.size
			} else {
				n.layout = erofsLayoutFlatPlain
			}
		} else {
			n.extended = needExtendedEROFSInode(n.modTime, n.uid, n.gid, n.size, n.nlink)
			n.inodeSize = erofsCompactInodeSz
			if n.extended {
				n.inodeSize = erofsExtendedInodeSz
			}
			tailLen = int64(len(n.inlineTail))
		}

		// Ensure neither an extended inode nor inline tail data crosses a 4096-byte metadata block boundary.
		if (metaOff%erofsBlockSize)+n.inodeSize+tailLen > erofsBlockSize {
			metaOff = ((metaOff + erofsBlockSize - 1) / erofsBlockSize) * erofsBlockSize
		}
		n.nid = uint64(metaOff / 32)
		used := n.inodeSize + tailLen
		metaOff += ((used + 31) / 32) * 32
	}

	metaAreaBytes := ((metaOff + erofsBlockSize - 1) / erofsBlockSize) * erofsBlockSize
	if metaAreaBytes == 0 {
		metaAreaBytes = erofsBlockSize
	}

	// 3. Pass 2: materialize directory blocks and slow symlinks into data area.
	for _, n := range allNodes {
		if n.isDir {
			fullBlks, inlineTail := buildEROFSDirBlocks(n, parentMap[n], n.layout == erofsLayoutFlatInline)
			n.dirFullBlk = fullBlks
			n.dirTail = inlineTail
			if len(fullBlks) > 0 {
				n.rawBlkAddr = ew.curBlk
				for _, blk := range fullBlks {
					if _, err := ew.dataSink.Write(blk); err != nil {
						return err
					}
					ew.curBlk++
				}
			}
		} else if n.isSym && n.layout == erofsLayoutFlatPlain && n.size > 0 {
			n.rawBlkAddr = ew.curBlk
			rem := []byte(n.linkTarget)
			for len(rem) > 0 {
				var blk [erofsBlockSize]byte
				take := min(len(rem), int(erofsBlockSize))
				copy(blk[:], rem[:take])
				if _, err := ew.dataSink.Write(blk[:]); err != nil {
					return err
				}
				ew.curBlk++
				rem = rem[take:]
			}
		}
	}

	metaBlkAddr := ew.curBlk
	totalBlocks := metaBlkAddr + uint32(metaAreaBytes/erofsBlockSize)

	// 4. Encode all inodes + inline tails into metadata area buffer.
	metaArea := make([]byte, metaAreaBytes)
	for _, n := range allNodes {
		off := int(n.nid * 32)
		formatWord := uint16(0) | (uint16(n.layout) << 1)
		if n.extended {
			formatWord |= 1
		}
		modeWord := encodeEROFSPOSIXMode(n.mode, n.isDir, n.isSym)

		if !n.extended {
			ino := metaArea[off : off+32]
			binary.LittleEndian.PutUint16(ino[0:2], formatWord)
			binary.LittleEndian.PutUint16(ino[2:4], 0) // xattr_icount
			binary.LittleEndian.PutUint16(ino[4:6], modeWord)
			binary.LittleEndian.PutUint16(ino[6:8], uint16(n.nlink))
			binary.LittleEndian.PutUint32(ino[8:12], uint32(n.size))
			binary.LittleEndian.PutUint32(ino[12:16], 0)
			binary.LittleEndian.PutUint32(ino[16:20], n.rawBlkAddr)
			binary.LittleEndian.PutUint32(ino[20:24], n.ino)
			binary.LittleEndian.PutUint16(ino[24:26], uint16(n.uid))
			binary.LittleEndian.PutUint16(ino[26:28], uint16(n.gid))
		} else {
			ino := metaArea[off : off+64]
			binary.LittleEndian.PutUint16(ino[0:2], formatWord)
			binary.LittleEndian.PutUint16(ino[2:4], 0)
			binary.LittleEndian.PutUint16(ino[4:6], modeWord)
			binary.LittleEndian.PutUint16(ino[6:8], 0)
			binary.LittleEndian.PutUint64(ino[8:16], uint64(n.size))
			binary.LittleEndian.PutUint32(ino[16:20], n.rawBlkAddr)
			binary.LittleEndian.PutUint32(ino[20:24], n.ino)
			binary.LittleEndian.PutUint32(ino[24:28], uint32(n.uid))
			binary.LittleEndian.PutUint32(ino[28:32], uint32(n.gid))
			if !n.modTime.IsZero() && n.modTime.Unix() >= 0 {
				binary.LittleEndian.PutUint64(ino[32:40], uint64(n.modTime.Unix()))
				binary.LittleEndian.PutUint32(ino[40:44], uint32(n.modTime.Nanosecond()))
			}
			binary.LittleEndian.PutUint32(ino[44:48], n.nlink)
		}

		tailOff := off + int(n.inodeSize)
		if n.isDir && len(n.dirTail) > 0 {
			copy(metaArea[tailOff:], n.dirTail)
		} else if len(n.inlineTail) > 0 {
			copy(metaArea[tailOff:], n.inlineTail)
		}
	}

	// 5. Build 4096-byte Block 0 with 1024-byte zero offset + 128-byte superblock.
	var block0 [erofsBlockSize]byte
	sb := block0[erofsSuperblockOff : erofsSuperblockOff+128]
	binary.LittleEndian.PutUint32(sb[0:4], erofsMagic)
	sb[12] = erofsBlockBits
	sb[13] = 0
	binary.LittleEndian.PutUint16(sb[14:16], uint16(ew.root.nid))
	binary.LittleEndian.PutUint64(sb[16:24], uint64(len(allNodes)))
	binary.LittleEndian.PutUint64(sb[24:32], uint64(max(ew.now.Unix(), 0)))
	binary.LittleEndian.PutUint32(sb[32:36], 0)
	binary.LittleEndian.PutUint32(sb[36:40], totalBlocks)
	binary.LittleEndian.PutUint32(sb[40:44], metaBlkAddr)
	binary.LittleEndian.PutUint32(sb[44:48], 0)
	_, _ = rand.Read(sb[48:64])
	sb[54] = (sb[54] & 0x0f) | 0x40
	sb[56] = (sb[56] & 0x3f) | 0x80
	if ew.comment != "" {
		vol := []byte(ew.comment)
		copy(sb[64:80], vol[:min(len(vol), 16)])
	}

	if ew.seekOut != nil {
		if _, err := ew.seekOut.Write(metaArea); err != nil {
			return err
		}
		endPos, err := ew.seekOut.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		if _, err := ew.seekOut.Seek(ew.seekBase, io.SeekStart); err != nil {
			return err
		}
		if _, err := ew.seekOut.Write(block0[:]); err != nil {
			return err
		}
		_, err = ew.seekOut.Seek(endPos, io.SeekStart)
		return err
	}

	if _, err := ew.rawOut.Write(block0[:]); err != nil {
		return err
	}
	if err := ew.spool.copyTo(ew.rawOut); err != nil {
		return err
	}
	_, err := ew.rawOut.Write(metaArea)
	return err
}
