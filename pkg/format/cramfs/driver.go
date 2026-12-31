// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cramfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"runtime"
	"strings"
	"sync"

	kpzlib "github.com/klauspost/compress/zlib"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	cramfsMagic          uint32 = 0x28cd3d45
	cramfsSignature             = "Compressed ROMFS"
	cramfsSuperSize      int64  = 76
	cramfsBlockSize      int    = 4096
	cramfsFlagFSIDV2     uint32 = 0x00000001
	cramfsFlagSortedDirs uint32 = 0x00000002
	cramfsMaxDepth       int    = 128
	cramfsMaxEntries     int    = 500_000
	cramfsMaxFileSize    int64  = (1 << 24) - 1 // 24-bit inode size field (16 MiB - 1)
)

var cramfsZlibDecPool sync.Pool

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Linux CramFS (.cramfs) filesystem images.
type Driver struct{}

func (Driver) ID() string           { return "cramfs" }
func (Driver) Extensions() []string { return []string{".cramfs"} }

func detectCramFSOffset(header []byte) (int64, bool) {
	for _, off := range []int64{0, 512} {
		if int64(len(header)) < off+32 {
			continue
		}
		if binary.LittleEndian.Uint32(header[off:off+4]) == cramfsMagic &&
			string(header[off+16:off+32]) == cramfsSignature {
			return off, true
		}
	}
	return 0, false
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if _, ok := detectCramFSOffset(p.Header); ok {
		if strings.HasSuffix(strings.ToLower(p.Name), ".cramfs") {
			return 100
		}
		return 95
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "cramfs",
		MinLevel:       1,
		MaxLevel:       9,
		DefaultLevel:   5,
		PreservesPOSIX: true,
	}, true
}

type cramfsInode struct {
	mode    uint16
	uid     uint16
	size    uint32
	gid     uint8
	namelen uint32
	offset  uint32
}

func parseCramFSInode(b []byte) cramfsInode {
	w1 := binary.LittleEndian.Uint32(b[4:8])
	w2 := binary.LittleEndian.Uint32(b[8:12])
	return cramfsInode{
		mode:    binary.LittleEndian.Uint16(b[0:2]),
		uid:     binary.LittleEndian.Uint16(b[2:4]),
		size:    w1 & 0x00FFFFFF,
		gid:     uint8(w1 >> 24),
		namelen: (w2 & 0x3F) << 2,
		offset:  (w2 >> 6) << 2,
	}
}

func cramfsPOSIXToMode(posix uint16) fs.FileMode {
	perm := fs.FileMode(posix & 0o777)
	switch posix & 0o170000 {
	case 0o040000:
		return fs.ModeDir | perm
	case 0o120000:
		return fs.ModeSymlink | perm
	case 0o010000:
		return fs.ModeNamedPipe | perm
	case 0o020000:
		return fs.ModeDevice | fs.ModeCharDevice | perm
	case 0o060000:
		return fs.ModeDevice | perm
	case 0o140000:
		return fs.ModeSocket | perm
	default:
		return perm
	}
}

type cramfsEntryMeta struct {
	dataOffset int64
	size       int64
}

type archiveReader struct {
	src     io.ReaderAt
	baseOff int64
	imgSize int64
	label   string
	entries []vfs.Entry
	metas   []cramfsEntryMeta
	workers int
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("cramfs: nil reader")
	}

	var lead [600]byte
	n, err := r.ReadAt(lead[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	baseOff, ok := detectCramFSOffset(lead[:n])
	if !ok {
		return nil, errors.New("cramfs: invalid superblock magic or signature")
	}

	var sb [cramfsSuperSize]byte
	if _, err := r.ReadAt(sb[:], baseOff); err != nil {
		return nil, fmt.Errorf("cramfs: read superblock: %w", err)
	}
	sbSize := int64(binary.LittleEndian.Uint32(sb[4:8]))
	imgSize := sbSize
	if opts.Size > 0 && (imgSize <= 0 || baseOff+imgSize > opts.Size) {
		imgSize = opts.Size - baseOff
	}
	label := strings.TrimRight(string(sb[48:64]), "\x00")
	rootIno := parseCramFSInode(sb[64:76])

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	ar := &archiveReader{
		src:     r,
		baseOff: baseOff,
		imgSize: imgSize,
		label:   label,
		workers: workers,
	}

	if err := ar.walkDir("", rootIno, 0, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return ar, nil
}

func (r *archiveReader) walkDir(prefix string, dirIno cramfsInode, depth int, onIndexed func(int)) error {
	if depth > cramfsMaxDepth {
		return errors.New("cramfs: directory nesting exceeds maximum depth")
	}
	if dirIno.size == 0 {
		return nil
	}
	dirOff := int64(dirIno.offset)
	dirEnd := dirOff + int64(dirIno.size)
	if dirOff < cramfsSuperSize || dirEnd > r.imgSize {
		return errors.New("cramfs: directory table out of bounds")
	}

	buf := make([]byte, dirIno.size)
	if _, err := r.src.ReadAt(buf, r.baseOff+dirOff); err != nil {
		return fmt.Errorf("cramfs: read directory at %d: %w", dirOff, err)
	}

	pos := 0
	for pos+12 <= len(buf) {
		if len(r.entries) >= cramfsMaxEntries {
			return errors.New("cramfs: entry count exceeds maximum limit")
		}
		ino := parseCramFSInode(buf[pos : pos+12])
		pos += 12
		nlen := int(ino.namelen)
		if pos+nlen > len(buf) {
			return errors.New("cramfs: truncated directory entry name")
		}
		rawName := strings.TrimRight(string(buf[pos:pos+nlen]), "\x00")
		pos += nlen

		cleanName := strings.Trim(strings.ReplaceAll(rawName, "\\", "/"), "/")
		if cleanName == "" || cleanName == "." || cleanName == ".." {
			continue
		}
		fullPath := cleanName
		if prefix != "" {
			fullPath = prefix + "/" + cleanName
		}

		mode := cramfsPOSIXToMode(ino.mode)
		id := vfs.EntryID(len(r.entries))
		switch {
		case mode.IsDir():
			r.entries = append(r.entries, vfs.Entry{
				ID:     id,
				Path:   fullPath + "/",
				Mode:   mode,
				UID:    int(ino.uid),
				GID:    int(ino.gid),
				Method: "Zlib",
			})
			r.metas = append(r.metas, cramfsEntryMeta{})
			if onIndexed != nil && len(r.entries)%512 == 0 {
				onIndexed(len(r.entries))
			}
			if err := r.walkDir(fullPath, ino, depth+1, onIndexed); err != nil {
				return err
			}

		case mode&fs.ModeSymlink != 0:
			targetBytes, err := r.readCompressedPayload(int64(ino.offset), int64(ino.size))
			if err != nil {
				return fmt.Errorf("cramfs: read symlink %s: %w", fullPath, err)
			}
			r.entries = append(r.entries, vfs.Entry{
				ID:         id,
				Path:       fullPath,
				Mode:       mode,
				UID:        int(ino.uid),
				GID:        int(ino.gid),
				LinkTarget: string(targetBytes),
				Method:     "Zlib",
			})
			r.metas = append(r.metas, cramfsEntryMeta{})

		default:
			r.entries = append(r.entries, vfs.Entry{
				ID:               id,
				Path:             fullPath,
				Mode:             mode,
				UID:              int(ino.uid),
				GID:              int(ino.gid),
				UncompressedSize: int64(ino.size),
				CompressedSize:   int64(ino.size),
				Method:           "Zlib",
			})
			r.metas = append(r.metas, cramfsEntryMeta{
				dataOffset: int64(ino.offset),
				size:       int64(ino.size),
			})
		}

		if onIndexed != nil && len(r.entries)%512 == 0 {
			onIndexed(len(r.entries))
		}
	}
	return nil
}

func (r *archiveReader) readCompressedPayload(dataOffset, size int64) ([]byte, error) {
	if size <= 0 {
		return nil, nil
	}
	nblocks := int((size + int64(cramfsBlockSize) - 1) / int64(cramfsBlockSize))
	ptrBytes := int64(nblocks) * 4
	if dataOffset < cramfsSuperSize || dataOffset+ptrBytes > r.imgSize {
		return nil, errors.New("cramfs: block pointer table out of bounds")
	}

	rawPtrs := make([]byte, ptrBytes)
	if _, err := r.src.ReadAt(rawPtrs, r.baseOff+dataOffset); err != nil {
		return nil, err
	}

	out := make([]byte, 0, size)
	prevEnd := dataOffset + ptrBytes
	var compBuf []byte
	for i := range nblocks {
		endOff := int64(binary.LittleEndian.Uint32(rawPtrs[i*4 : i*4+4]))
		if endOff < prevEnd || endOff > r.imgSize {
			return nil, fmt.Errorf("cramfs: block %d offset %d out of bounds", i, endOff)
		}
		compLen := int(endOff - prevEnd)
		wantLen := int(min(int64(cramfsBlockSize), size-int64(len(out))))
		if compLen == 0 {
			// Sparse zero block.
			out = append(out, make([]byte, wantLen)...)
			prevEnd = endOff
			continue
		}
		if cap(compBuf) < compLen {
			compBuf = make([]byte, compLen)
		} else {
			compBuf = compBuf[:compLen]
		}
		if _, err := r.src.ReadAt(compBuf, r.baseOff+prevEnd); err != nil {
			return nil, err
		}
		br := bytes.NewReader(compBuf)
		var zr io.ReadCloser
		if pooled, ok := cramfsZlibDecPool.Get().(io.ReadCloser); ok && pooled != nil {
			if resetter, ok := pooled.(kpzlib.Resetter); ok && resetter.Reset(br, nil) == nil {
				zr = pooled
			}
		}
		if zr == nil {
			var err error
			zr, err = kpzlib.NewReader(br)
			if err != nil {
				return nil, err
			}
		}
		baseLen := len(out)
		out = out[:baseLen+wantLen]
		nRead, readErr := io.ReadFull(zr, out[baseLen:])
		closeErr := zr.Close()
		cramfsZlibDecPool.Put(zr)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		out = out[:baseLen+nRead]
		prevEnd = endOff
	}
	return out, nil
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "cramfs",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return r.label }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	idx := int(id)
	if idx < 0 || idx >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &r.entries[idx]
	m := r.metas[idx]
	if e.IsDir() || e.IsSymlink() || m.size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	payload, err := r.readCompressedPayload(m.dataOffset, m.size)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(payload)), nil
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("cramfs: nil sink")
	}

	var ids []vfs.EntryID
	if len(targets) == 0 {
		ids = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			ids[i] = vfs.EntryID(i)
		}
	} else {
		ids = targets
	}

	if !sink.ThreadSafe() || r.workers <= 1 || len(ids) < 4 {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			idx := int(id)
			if idx < 0 || idx >= len(r.entries) {
				return vfs.ErrEntryNotFound
			}
			rc, err := r.OpenEntry(ctx, id)
			if err != nil {
				return err
			}
			err = sink.ConsumeEntry(ctx, &r.entries[idx], rc)
			_ = rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}

	var fileIDs []vfs.EntryID
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		idx := int(id)
		if idx < 0 || idx >= len(r.entries) {
			return vfs.ErrEntryNotFound
		}
		if r.entries[idx].IsDir() {
			if err := sink.ConsumeEntry(ctx, &r.entries[idx], bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		fileIDs = append(fileIDs, id)
	}
	if len(fileIDs) == 0 {
		return nil
	}

	workers := min(r.workers, len(fileIDs))
	workCh := make(chan vfs.EntryID, min(len(fileIDs), workers*4))
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	setErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		errMu.Unlock()
	}

	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for id := range workCh {
				if runCtx.Err() != nil {
					return
				}
				idx := int(id)
				rc, err := r.OpenEntry(runCtx, id)
				if err != nil {
					setErr(err)
					return
				}
				err = sink.ConsumeEntry(runCtx, &r.entries[idx], rc)
				_ = rc.Close()
				if err != nil {
					setErr(err)
					return
				}
			}
		}()
	}

	for _, id := range fileIDs {
		select {
		case <-runCtx.Done():
		case workCh <- id:
			continue
		}
		break
	}
	close(workCh)
	wg.Wait()
	return firstErr
}
