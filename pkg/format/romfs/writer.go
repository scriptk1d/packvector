// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package romfs

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type romfsWriteNode struct {
	name     string
	fType    uint32
	exec     bool
	data     []byte
	children map[string]*romfsWriteNode
	sorted   []*romfsWriteNode
	// Layout offsets computed during Close.
	hdrOff     uint32
	firstChild uint32
	nextSib    uint32
	dotOff     uint32
	dotDotOff  uint32
}

type archiveWriter struct {
	dst    io.Writer
	label  string
	root   *romfsWriteNode
	closed bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("romfs: nil writer")
	}
	return &archiveWriter{
		dst:   w,
		label: "packvector-romfs",
		root: &romfsWriteNode{
			fType:    romfsTypeDir,
			children: make(map[string]*romfsWriteNode),
		},
	}, nil
}

func (w *archiveWriter) SetComment(comment string) error {
	if comment != "" {
		w.label = comment
	}
	return nil
}

func (w *archiveWriter) ensureParent(cleanPath string) (*romfsWriteNode, string) {
	parts := strings.Split(cleanPath, "/")
	cur := w.root
	for _, seg := range parts[:len(parts)-1] {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		next, ok := cur.children[seg]
		if !ok || next.children == nil {
			next = &romfsWriteNode{
				name:     seg,
				fType:    romfsTypeDir,
				children: make(map[string]*romfsWriteNode),
			}
			cur.children[seg] = next
		}
		cur = next
	}
	return cur, parts[len(parts)-1]
}

func (w *archiveWriter) addNode(hdr vfs.EntryHeader) (*romfsWriteNode, bool) {
	clean := strings.Trim(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	if clean == "" || clean == "." {
		return nil, false
	}
	parent, leaf := w.ensureParent(clean)
	if leaf == "" || leaf == "." || leaf == ".." {
		return nil, false
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		if _, ok := parent.children[leaf]; !ok {
			parent.children[leaf] = &romfsWriteNode{
				name:     leaf,
				fType:    romfsTypeDir,
				children: make(map[string]*romfsWriteNode),
			}
		}
		return nil, false
	}
	if hdr.Mode&fs.ModeSymlink != 0 && hdr.LinkTarget != "" {
		parent.children[leaf] = &romfsWriteNode{
			name:  leaf,
			fType: romfsTypeSymlink,
			data:  []byte(hdr.LinkTarget),
		}
		return nil, false
	}
	node := &romfsWriteNode{
		name:  leaf,
		fType: romfsTypeFile,
		exec:  hdr.Mode&0o111 != 0,
	}
	parent.children[leaf] = node
	return node, true
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("romfs: writer closed")
	}
	node, isReg := w.addNode(hdr)
	if !isReg {
		return nopWriteCloser{}, nil
	}
	eb := &romfsEntryBuf{node: node}
	if hdr.UncompressedSize > 0 && hdr.UncompressedSize <= 64<<20 {
		eb.buf.Grow(int(hdr.UncompressedSize))
	}
	return eb, nil
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	for it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		node, isReg := w.addNode(it.Header)
		if !isReg || it.Open == nil || !it.Header.Mode.IsRegular() {
			continue
		}
		rc, err := it.Open(ctx)
		if err != nil {
			return err
		}
		if it.Header.UncompressedSize > 0 && it.Header.UncompressedSize <= 64<<20 {
			buf := make([]byte, it.Header.UncompressedSize)
			n, rErr := io.ReadFull(rc, buf)
			_ = rc.Close()
			if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
				return rErr
			}
			node.data = buf[:n]
			if onBytes != nil && n > 0 {
				onBytes(int64(n), int64(n))
			}
		} else {
			data, rErr := io.ReadAll(rc)
			_ = rc.Close()
			if rErr != nil {
				return rErr
			}
			node.data = data
			if onBytes != nil && len(data) > 0 {
				onBytes(int64(len(data)), int64(len(data)))
			}
		}
	}
	return nil
}

func romfsHeaderSpan(name string, dataLen int) uint32 {
	nameSpan := uint32(romfsAlign16(int64(len(name) + 1)))
	dataSpan := uint32(romfsAlign16(int64(dataLen)))
	return 16 + nameSpan + dataSpan
}

var zeroPad1024 [1024]byte

// romfsStreamOut buffers the first min(512, cursor) bytes so the superblock
// checksum at offset 12..16 can be finalized before streaming the rest directly
// to the underlying buffered writer without allocating a full-image copy.
type romfsStreamOut struct {
	bw         *bufio.Writer
	head       [512]byte
	headTarget int
	headLen    int
	flushed    bool
	err        error
}

func (s *romfsStreamOut) WriteBytes(p []byte) {
	if s.err != nil || len(p) == 0 {
		return
	}
	if !s.flushed {
		rem := s.headTarget - s.headLen
		if rem > 0 {
			n := copy(s.head[s.headLen:s.headTarget], p)
			s.headLen += n
			p = p[n:]
		}
		if s.headLen == s.headTarget {
			s.flushHead()
			if s.err != nil {
				return
			}
		}
	}
	if len(p) > 0 {
		_, s.err = s.bw.Write(p)
	}
}

func (s *romfsStreamOut) flushHead() {
	if s.flushed {
		return
	}
	s.flushed = true
	sbChk := -romfsChecksum(s.head[:s.headLen])
	binary.BigEndian.PutUint32(s.head[12:16], sbChk)
	_, s.err = s.bw.Write(s.head[:s.headLen])
}

func (s *romfsStreamOut) WriteHeader(hdrScratch []byte, nextWord, specInfo, size uint32, name string, data []byte) []byte {
	nameSpan := int(romfsAlign16(int64(len(name) + 1)))
	hdrLen := 16 + nameSpan
	if cap(hdrScratch) < hdrLen {
		hdrScratch = make([]byte, hdrLen)
	} else {
		hdrScratch = hdrScratch[:hdrLen]
		clear(hdrScratch[16:])
	}

	binary.BigEndian.PutUint32(hdrScratch[0:4], nextWord)
	binary.BigEndian.PutUint32(hdrScratch[4:8], specInfo)
	binary.BigEndian.PutUint32(hdrScratch[8:12], size)
	binary.BigEndian.PutUint32(hdrScratch[12:16], 0)
	copy(hdrScratch[16:16+len(name)], name)

	chk := -romfsChecksum(hdrScratch)
	binary.BigEndian.PutUint32(hdrScratch[12:16], chk)

	s.WriteBytes(hdrScratch)
	if len(data) > 0 {
		s.WriteBytes(data)
		if rem := len(data) & 15; rem != 0 {
			s.WriteBytes(zeroPad1024[:16-rem])
		}
	}
	return hdrScratch
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	// Sort all directories deterministically.
	var sortTree func(n *romfsWriteNode)
	sortTree = func(n *romfsWriteNode) {
		if n.children == nil {
			return
		}
		n.sorted = make([]*romfsWriteNode, 0, len(n.children))
		for _, ch := range n.children {
			n.sorted = append(n.sorted, ch)
		}
		slices.SortFunc(n.sorted, func(a, b *romfsWriteNode) int {
			return cmp.Compare(a.name, b.name)
		})
		for _, ch := range n.sorted {
			sortTree(ch)
		}
	}
	sortTree(w.root)

	volSpan := uint32(romfsAlign16(int64(len(w.label) + 1)))
	cursor := uint32(16) + volSpan

	// Pass 1: assign offsets for every directory's "." / ".." entries and child subtrees.
	var layoutDir func(dir *romfsWriteNode, parentFirstChild uint32)
	layoutDir = func(dir *romfsWriteNode, parentFirstChild uint32) {
		dir.dotOff = cursor
		cursor += romfsHeaderSpan(".", 0)
		dir.dotDotOff = cursor
		cursor += romfsHeaderSpan("..", 0)
		dir.firstChild = dir.dotOff
		if parentFirstChild == 0 {
			parentFirstChild = dir.dotOff
		}

		for _, ch := range dir.sorted {
			ch.hdrOff = cursor
			if ch.fType == romfsTypeDir {
				cursor += romfsHeaderSpan(ch.name, 0)
				layoutDir(ch, dir.firstChild)
			} else {
				cursor += romfsHeaderSpan(ch.name, len(ch.data))
			}
		}

		for i, ch := range dir.sorted {
			if i+1 < len(dir.sorted) {
				ch.nextSib = dir.sorted[i+1].hdrOff
			}
		}
	}
	layoutDir(w.root, 0)

	bw := bufio.NewWriterSize(w.dst, 64*1024)
	out := romfsStreamOut{
		bw:         bw,
		headTarget: min(int(cursor), 512),
	}

	// Emit superblock.
	sb := make([]byte, 16+volSpan)
	copy(sb[0:8], romfsMagic)
	binary.BigEndian.PutUint32(sb[8:12], cursor)
	binary.BigEndian.PutUint32(sb[12:16], 0)
	copy(sb[16:16+len(w.label)], w.label)
	out.WriteBytes(sb)

	// Pass 2: stream all directory and file headers + payloads.
	hdrScratch := make([]byte, 0, 256)
	var emitDir func(dir *romfsWriteNode, parentFirstChild uint32)
	emitDir = func(dir *romfsWriteNode, parentFirstChild uint32) {
		if out.err != nil {
			return
		}
		if parentFirstChild == 0 {
			parentFirstChild = dir.dotOff
		}
		hdrScratch = out.WriteHeader(hdrScratch, dir.dotDotOff|romfsTypeHardLink, dir.firstChild, 0, ".", nil)
		var firstReal uint32
		if len(dir.sorted) > 0 {
			firstReal = dir.sorted[0].hdrOff
		}
		hdrScratch = out.WriteHeader(hdrScratch, firstReal|romfsTypeHardLink, parentFirstChild, 0, "..", nil)

		for _, ch := range dir.sorted {
			nextWord := ch.nextSib | ch.fType
			if ch.exec {
				nextWord |= romfsFlagExec
			}
			if ch.fType == romfsTypeDir {
				hdrScratch = out.WriteHeader(hdrScratch, nextWord, ch.firstChild, 0, ch.name, nil)
				emitDir(ch, dir.firstChild)
			} else {
				hdrScratch = out.WriteHeader(hdrScratch, nextWord, 0, uint32(len(ch.data)), ch.name, ch.data)
			}
			if out.err != nil {
				return
			}
		}
	}
	emitDir(w.root, 0)

	// Pad image to 1024-byte boundary (standard Linux romfs alignment).
	paddedTotal := (cursor + 1023) &^ 1023
	if pad := int(paddedTotal - cursor); pad > 0 {
		out.WriteBytes(zeroPad1024[:pad])
	}
	if !out.flushed && out.err == nil {
		out.flushHead()
	}
	if out.err != nil {
		return out.err
	}
	return bw.Flush()
}

type romfsEntryBuf struct {
	node *romfsWriteNode
	buf  bytes.Buffer
}

func (e *romfsEntryBuf) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *romfsEntryBuf) Close() error {
	e.node.data = e.buf.Bytes()
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
