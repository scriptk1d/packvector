// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cramfs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"runtime"
	"slices"
	"strings"
	"sync"

	kpzlib "github.com/klauspost/compress/zlib"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type cramfsWriteNode struct {
	name     string
	mode     uint16
	uid      uint16
	gid      uint8
	data     []byte
	children map[string]*cramfsWriteNode
	sorted   []*cramfsWriteNode
	// Computed layout fields during Close.
	dirOff   uint32
	dirSize  uint32
	dataOff  uint32
	compBlks [][]byte
}

func modeToCramFSPOSIX(m fs.FileMode) uint16 {
	perm := uint16(m.Perm())
	switch {
	case m.IsDir():
		return 0o040000 | perm
	case m&fs.ModeSymlink != 0:
		return 0o120000 | 0o777
	default:
		if perm == 0 {
			perm = 0o644
		}
		return 0o100000 | perm
	}
}

func encodeCramFSInode(dst []byte, mode, uid uint16, size uint32, gid uint8, namelen, offset uint32) {
	binary.LittleEndian.PutUint16(dst[0:2], mode)
	binary.LittleEndian.PutUint16(dst[2:4], uid)
	binary.LittleEndian.PutUint32(dst[4:8], (size&0x00FFFFFF)|(uint32(gid)<<24))
	binary.LittleEndian.PutUint32(dst[8:12], ((namelen>>2)&0x3F)|((offset>>2)<<6))
}

type archiveWriter struct {
	dst     io.Writer
	level   int
	workers int
	label   string
	root    *cramfsWriteNode
	closed  bool
}

func (Driver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("cramfs: nil writer")
	}
	lvl := opts.Level
	if lvl < 1 || lvl > 9 {
		lvl = 5
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	return &archiveWriter{
		dst:     w,
		level:   lvl,
		workers: min(workers, 16),
		label:   "Compressed",
		root: &cramfsWriteNode{
			mode:     0o040755,
			children: make(map[string]*cramfsWriteNode),
		},
	}, nil
}

func (w *archiveWriter) SetComment(comment string) error {
	if comment != "" {
		w.label = comment
	}
	return nil
}

func (w *archiveWriter) ensureParent(cleanPath string) (*cramfsWriteNode, string) {
	parts := strings.Split(cleanPath, "/")
	cur := w.root
	for _, seg := range parts[:len(parts)-1] {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if len(seg) > 252 {
			seg = seg[:252]
		}
		next, ok := cur.children[seg]
		if !ok || next.children == nil {
			next = &cramfsWriteNode{
				name:     seg,
				mode:     0o040755,
				children: make(map[string]*cramfsWriteNode),
			}
			cur.children[seg] = next
		}
		cur = next
	}
	leaf := parts[len(parts)-1]
	if len(leaf) > 252 {
		leaf = leaf[:252]
	}
	return cur, leaf
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("cramfs: writer closed")
	}
	clean := strings.Trim(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	if clean == "" || clean == "." {
		return nopWriteCloser{}, nil
	}

	parent, leaf := w.ensureParent(clean)
	if leaf == "" || leaf == "." || leaf == ".." {
		return nopWriteCloser{}, nil
	}

	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		if _, ok := parent.children[leaf]; !ok {
			parent.children[leaf] = &cramfsWriteNode{
				name:     leaf,
				mode:     modeToCramFSPOSIX(hdr.Mode | fs.ModeDir),
				uid:      uint16(hdr.UID),
				gid:      uint8(hdr.GID),
				children: make(map[string]*cramfsWriteNode),
			}
		}
		return nopWriteCloser{}, nil
	}

	if hdr.Mode&fs.ModeSymlink != 0 && hdr.LinkTarget != "" {
		parent.children[leaf] = &cramfsWriteNode{
			name: leaf,
			mode: 0o120777,
			uid:  uint16(hdr.UID),
			gid:  uint8(hdr.GID),
			data: []byte(hdr.LinkTarget),
		}
		return nopWriteCloser{}, nil
	}

	node := &cramfsWriteNode{
		name: leaf,
		mode: modeToCramFSPOSIX(hdr.Mode),
		uid:  uint16(hdr.UID),
		gid:  uint8(hdr.GID),
	}
	parent.children[leaf] = node
	eb := &cramfsEntryBuf{node: node}
	if hdr.UncompressedSize > 0 && hdr.UncompressedSize <= cramfsMaxFileSize {
		eb.buf.Grow(int(hdr.UncompressedSize))
	}
	return eb, nil
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	for it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if it.Open != nil && it.Header.Mode.IsRegular() && it.Header.UncompressedSize > 0 && it.Header.UncompressedSize <= cramfsMaxFileSize {
			clean := strings.Trim(strings.ReplaceAll(it.Header.Path, "\\", "/"), "/")
			if clean == "" || clean == "." {
				continue
			}
			parent, leaf := w.ensureParent(clean)
			if leaf == "" || leaf == "." || leaf == ".." {
				continue
			}
			rc, err := it.Open(ctx)
			if err != nil {
				return err
			}
			buf := make([]byte, it.Header.UncompressedSize)
			n, rErr := io.ReadFull(rc, buf)
			_ = rc.Close()
			if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
				return rErr
			}
			parent.children[leaf] = &cramfsWriteNode{
				name: leaf,
				mode: modeToCramFSPOSIX(it.Header.Mode),
				uid:  uint16(max(it.Header.UID, 0)),
				gid:  uint8(max(it.Header.GID, 0)),
				data: buf[:n],
			}
			if onBytes != nil && n > 0 {
				onBytes(int64(n), int64(n))
			}
			continue
		}
		ew, err := w.CreateEntry(ctx, it.Header)
		if err != nil {
			return err
		}
		if it.Open != nil && it.Header.Mode.IsRegular() {
			rc, err := it.Open(ctx)
			if err != nil {
				_ = ew.Close()
				return err
			}
			n, copyErr := io.Copy(ew, rc)
			_ = rc.Close()
			cErr := ew.Close()
			if copyErr != nil {
				return copyErr
			}
			if cErr != nil {
				return cErr
			}
			if onBytes != nil && n > 0 {
				onBytes(n, n)
			}
		} else {
			if err := ew.Close(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	// 1. Collect all directories and data-bearing nodes in deterministic sorted order.
	var dirs []*cramfsWriteNode
	var dataNodes []*cramfsWriteNode
	totalFiles := uint32(1) // root inode
	var collect func(n *cramfsWriteNode) error
	collect = func(n *cramfsWriteNode) error {
		if n.children != nil {
			dirs = append(dirs, n)
			n.sorted = make([]*cramfsWriteNode, 0, len(n.children))
			for _, ch := range n.children {
				n.sorted = append(n.sorted, ch)
			}
			slices.SortFunc(n.sorted, func(a, b *cramfsWriteNode) int {
				return cmp.Compare(a.name, b.name)
			})
			for _, ch := range n.sorted {
				totalFiles++
				if err := collect(ch); err != nil {
					return err
				}
			}
			return nil
		}
		if int64(len(n.data)) > cramfsMaxFileSize {
			return errors.New("cramfs: file exceeds 16 MiB CramFS inode size limit")
		}
		if len(n.data) > 0 {
			dataNodes = append(dataNodes, n)
		}
		return nil
	}
	if err := collect(w.root); err != nil {
		return err
	}

	// 2. Compress all 4 KiB blocks across dataNodes in parallel.
	var totalBlocks uint32
	if err := w.compressDataNodes(dataNodes, &totalBlocks); err != nil {
		return err
	}

	// 3. Lay out directory tables sequentially right after the 76-byte superblock.
	cursor := uint32(cramfsSuperSize)
	for _, d := range dirs {
		if len(d.sorted) == 0 {
			continue
		}
		d.dirOff = cursor
		var sz uint32
		for _, ch := range d.sorted {
			paddedName := uint32((len(ch.name) + 3) &^ 3)
			sz += 12 + paddedName
		}
		d.dirSize = sz
		cursor += sz
	}

	// 4. Lay out compressed file/symlink data blocks (4-byte aligned).
	for _, fn := range dataNodes {
		cursor = (cursor + 3) &^ 3
		fn.dataOff = cursor
		cursor += uint32(len(fn.compBlks) * 4)
		for _, blk := range fn.compBlks {
			cursor += uint32(len(blk))
		}
	}

	// Pad total image size to 4-byte boundary.
	totalSize := (cursor + 3) &^ 3
	img := make([]byte, totalSize)

	// 5. Write directory tables.
	for _, d := range dirs {
		pos := d.dirOff
		for _, ch := range d.sorted {
			paddedName := uint32((len(ch.name) + 3) &^ 3)
			var sizeField, offField uint32
			if ch.children != nil {
				sizeField = ch.dirSize
				offField = ch.dirOff
			} else {
				sizeField = uint32(len(ch.data))
				offField = ch.dataOff
			}
			encodeCramFSInode(img[pos:pos+12], ch.mode, ch.uid, sizeField, ch.gid, paddedName, offField)
			copy(img[pos+12:pos+12+uint32(len(ch.name))], ch.name)
			pos += 12 + paddedName
		}
	}

	// 6. Write file/symlink block pointer tables and compressed blocks.
	for _, fn := range dataNodes {
		ptrPos := fn.dataOff
		dataPos := fn.dataOff + uint32(len(fn.compBlks)*4)
		for i, blk := range fn.compBlks {
			copy(img[dataPos:], blk)
			dataPos += uint32(len(blk))
			binary.LittleEndian.PutUint32(img[ptrPos+uint32(i*4):ptrPos+uint32(i*4)+4], dataPos)
		}
	}

	// 7. Write 76-byte superblock + root inode, then compute CRC-32 IEEE with bytes [32:36] zeroed.
	binary.LittleEndian.PutUint32(img[0:4], cramfsMagic)
	binary.LittleEndian.PutUint32(img[4:8], totalSize)
	binary.LittleEndian.PutUint32(img[8:12], cramfsFlagFSIDV2|cramfsFlagSortedDirs)
	copy(img[16:32], cramfsSignature)
	binary.LittleEndian.PutUint32(img[40:44], totalBlocks)
	binary.LittleEndian.PutUint32(img[44:48], totalFiles)
	copy(img[48:64], w.label)
	encodeCramFSInode(img[64:76], w.root.mode, 0, w.root.dirSize, 0, 0, w.root.dirOff)

	crc := crc32.ChecksumIEEE(img)
	binary.LittleEndian.PutUint32(img[32:36], crc)

	_, err := w.dst.Write(img)
	return err
}

var cramfsZlibEncPools [10]sync.Pool

func getCramFSZlibWriter(level int, dst io.Writer) (*kpzlib.Writer, error) {
	lvl := max(1, min(level, 9))
	if zw, _ := cramfsZlibEncPools[lvl].Get().(*kpzlib.Writer); zw != nil {
		zw.Reset(dst)
		return zw, nil
	}
	return kpzlib.NewWriterLevel(dst, lvl)
}

func putCramFSZlibWriter(level int, zw *kpzlib.Writer) {
	if zw == nil {
		return
	}
	lvl := max(1, min(level, 9))
	zw.Reset(io.Discard)
	cramfsZlibEncPools[lvl].Put(zw)
}

func (w *archiveWriter) compressDataNodes(nodes []*cramfsWriteNode, totalBlocks *uint32) error {
	if len(nodes) == 0 {
		return nil
	}
	type blkJob struct {
		node *cramfsWriteNode
		idx  int
		raw  []byte
	}
	var jobs []blkJob
	for _, fn := range nodes {
		nblks := (len(fn.data) + cramfsBlockSize - 1) / cramfsBlockSize
		fn.compBlks = make([][]byte, nblks)
		*totalBlocks += uint32(nblks)
		for i := range nblks {
			start := i * cramfsBlockSize
			end := min(start+cramfsBlockSize, len(fn.data))
			jobs = append(jobs, blkJob{node: fn, idx: i, raw: fn.data[start:end]})
		}
	}

	workers := min(w.workers, len(jobs))
	if workers <= 1 || len(jobs) < 4 {
		var buf bytes.Buffer
		buf.Grow(cramfsBlockSize + 64)
		zw, err := getCramFSZlibWriter(w.level, &buf)
		if err != nil {
			return err
		}
		defer putCramFSZlibWriter(w.level, zw)
		for _, j := range jobs {
			buf.Reset()
			zw.Reset(&buf)
			if _, err := zw.Write(j.raw); err != nil {
				return err
			}
			if err := zw.Close(); err != nil {
				return err
			}
			j.node.compBlks[j.idx] = bytes.Clone(buf.Bytes())
		}
		return nil
	}

	jobCh := make(chan blkJob, min(len(jobs), workers*4))
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			buf.Grow(cramfsBlockSize + 64)
			zw, err := getCramFSZlibWriter(w.level, &buf)
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			defer putCramFSZlibWriter(w.level, zw)
			for j := range jobCh {
				buf.Reset()
				zw.Reset(&buf)
				if _, wErr := zw.Write(j.raw); wErr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = wErr
					}
					errMu.Unlock()
					return
				}
				if cErr := zw.Close(); cErr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = cErr
					}
					errMu.Unlock()
					return
				}
				j.node.compBlks[j.idx] = bytes.Clone(buf.Bytes())
			}
		}()
	}
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)
	wg.Wait()
	return firstErr
}

type cramfsEntryBuf struct {
	node *cramfsWriteNode
	buf  bytes.Buffer
}

func (e *cramfsEntryBuf) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *cramfsEntryBuf) Close() error {
	e.node.data = e.buf.Bytes()
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
