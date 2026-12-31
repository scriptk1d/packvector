// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package romfs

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

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	romfsMagic      = "-rom1fs-"
	romfsMaxDepth   = 128
	romfsMaxEntries = 500_000

	romfsTypeHardLink uint32 = 0
	romfsTypeDir      uint32 = 1
	romfsTypeFile     uint32 = 2
	romfsTypeSymlink  uint32 = 3
	romfsTypeBlkDev   uint32 = 4
	romfsTypeChrDev   uint32 = 5
	romfsTypeSocket   uint32 = 6
	romfsTypeFIFO     uint32 = 7
	romfsFlagExec     uint32 = 8
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Linux RomFS (.romfs) filesystem images.
type Driver struct{}

func (Driver) ID() string           { return "romfs" }
func (Driver) Extensions() []string { return []string{".romfs"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 16 && string(p.Header[:8]) == romfsMagic {
		if strings.HasSuffix(strings.ToLower(p.Name), ".romfs") {
			return 100
		}
		return 96
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "romfs",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

func romfsAlign16(n int64) int64 {
	return (n + 15) &^ 15
}

func romfsChecksum(b []byte) uint32 {
	var sum uint32
	for i := 0; i+4 <= len(b); i += 4 {
		sum += binary.BigEndian.Uint32(b[i : i+4])
	}
	return sum
}

type romfsEntryMeta struct {
	dataOffset int64
	size       int64
}

type archiveReader struct {
	src     io.ReaderAt
	imgSize int64
	label   string
	entries []vfs.Entry
	metas   []romfsEntryMeta
	workers int
	visited map[int64]bool
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("romfs: nil reader")
	}
	var head [512]byte
	n, err := r.ReadAt(head[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if n < 32 || string(head[:8]) != romfsMagic {
		return nil, errors.New("romfs: invalid magic header")
	}

	fullSize := int64(binary.BigEndian.Uint32(head[8:12]))
	imgSize := fullSize
	if opts.Size > 0 && (imgSize <= 0 || imgSize > opts.Size) {
		imgSize = opts.Size
	}
	if imgSize < 32 {
		return nil, errors.New("romfs: image too small")
	}

	// Read NUL-terminated volume label starting at byte 16.
	volName, rootOff, err := readRomFSString(r, 16, imgSize)
	if err != nil {
		return nil, fmt.Errorf("romfs: read volume label: %w", err)
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	ar := &archiveReader{
		src:     r,
		imgSize: imgSize,
		label:   volName,
		workers: workers,
		visited: make(map[int64]bool),
	}
	if err := ar.walkDir("", rootOff, 0, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	ar.visited = nil
	return ar, nil
}

func readRomFSString(r io.ReaderAt, off, limit int64) (string, int64, error) {
	if off < 0 || off >= limit {
		return "", 0, errors.New("romfs: string offset out of bounds")
	}
	maxRead := min(int64(4096), limit-off)
	buf := make([]byte, maxRead)
	n, err := r.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0, err
	}
	buf = buf[:n]
	nul := bytes.IndexByte(buf, 0)
	if nul < 0 {
		return "", 0, errors.New("romfs: unterminated string")
	}
	nextOff := off + romfsAlign16(int64(nul+1))
	return string(buf[:nul]), nextOff, nil
}

func (r *archiveReader) walkDir(prefix string, firstOff int64, depth int, onIndexed func(int)) error {
	if depth > romfsMaxDepth {
		return errors.New("romfs: directory nesting exceeds maximum depth")
	}
	cur := firstOff
	for cur != 0 {
		if cur < 16 || cur+16 > r.imgSize {
			return fmt.Errorf("romfs: header offset %d out of bounds", cur)
		}
		if r.visited[cur] {
			return errors.New("romfs: cycle detected in directory chain")
		}
		r.visited[cur] = true

		if len(r.entries) >= romfsMaxEntries {
			return errors.New("romfs: entry count exceeds maximum limit")
		}

		var fh [16]byte
		if _, err := r.src.ReadAt(fh[:], cur); err != nil {
			return err
		}
		nextWord := binary.BigEndian.Uint32(fh[0:4])
		specInfo := int64(binary.BigEndian.Uint32(fh[4:8]))
		fileSize := int64(binary.BigEndian.Uint32(fh[8:12]))

		nextOff := int64(nextWord &^ 0xF)
		fType := nextWord & 0x7
		isExec := nextWord&romfsFlagExec != 0

		name, dataOff, err := readRomFSString(r.src, cur+16, r.imgSize)
		if err != nil {
			return err
		}

		cleanName := strings.Trim(strings.ReplaceAll(name, "\\", "/"), "/")
		if cleanName == "" || cleanName == "." || cleanName == ".." {
			cur = nextOff
			continue
		}

		fullPath := cleanName
		if prefix != "" {
			fullPath = prefix + "/" + cleanName
		}

		id := vfs.EntryID(len(r.entries))
		switch fType {
		case romfsTypeDir:
			r.entries = append(r.entries, vfs.Entry{
				ID:     id,
				Path:   fullPath + "/",
				Mode:   fs.ModeDir | 0o755,
				Method: "Store",
			})
			r.metas = append(r.metas, romfsEntryMeta{})
			if onIndexed != nil && len(r.entries)%512 == 0 {
				onIndexed(len(r.entries))
			}
			if specInfo != 0 {
				if err := r.walkDir(fullPath, specInfo, depth+1, onIndexed); err != nil {
					return err
				}
			}

		case romfsTypeSymlink:
			if dataOff+fileSize > r.imgSize {
				return fmt.Errorf("romfs: symlink %s out of bounds", fullPath)
			}
			linkBuf := make([]byte, fileSize)
			if fileSize > 0 {
				if _, err := r.src.ReadAt(linkBuf, dataOff); err != nil {
					return err
				}
			}
			r.entries = append(r.entries, vfs.Entry{
				ID:         id,
				Path:       fullPath,
				Mode:       fs.ModeSymlink | 0o777,
				LinkTarget: string(linkBuf),
				Method:     "Store",
			})
			r.metas = append(r.metas, romfsEntryMeta{})

		case romfsTypeFile:
			if dataOff+fileSize > r.imgSize {
				return fmt.Errorf("romfs: file %s payload out of bounds", fullPath)
			}
			mode := fs.FileMode(0o644)
			if isExec {
				mode = 0o755
			}
			r.entries = append(r.entries, vfs.Entry{
				ID:               id,
				Path:             fullPath,
				Mode:             mode,
				UncompressedSize: fileSize,
				CompressedSize:   fileSize,
				Method:           "Store",
			})
			r.metas = append(r.metas, romfsEntryMeta{
				dataOffset: dataOff,
				size:       fileSize,
			})
		}

		if onIndexed != nil && len(r.entries)%512 == 0 {
			onIndexed(len(r.entries))
		}
		cur = nextOff
	}
	return nil
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "romfs",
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
	return io.NopCloser(io.NewSectionReader(r.src, m.dataOffset, m.size)), nil
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("romfs: nil sink")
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
