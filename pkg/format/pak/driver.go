// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pak

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	pakMagic      = "PACK"
	pakHeaderSize = 12
	pakEntrySize  = 64
	pakNameMax    = 56
	pakMaxEntries = 500_000
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for id Tech / Quake PACK (.pak) archives.
type Driver struct{}

func (Driver) ID() string           { return "pak" }
func (Driver) Extensions() []string { return []string{".pak"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= pakHeaderSize && string(p.Header[:4]) == pakMagic {
		dirOff := int64(binary.LittleEndian.Uint32(p.Header[4:8]))
		dirSize := int64(binary.LittleEndian.Uint32(p.Header[8:12]))
		if dirSize%pakEntrySize == 0 && (p.Size == 0 || (dirOff >= pakHeaderSize && dirOff+dirSize <= p.Size)) {
			if strings.HasSuffix(strings.ToLower(p.Name), ".pak") {
				return 100
			}
			return 95
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "pak",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

type pakEntryMeta struct {
	dataOffset int64
	size       int64
}

type archiveReader struct {
	src     io.ReaderAt
	size    int64
	entries []vfs.Entry
	metas   []pakEntryMeta
	workers int
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("pak: nil reader")
	}
	if opts.Size < pakHeaderSize {
		return nil, errors.New("pak: archive too small")
	}

	var hdr [pakHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil && err != io.EOF {
		return nil, fmt.Errorf("pak: read header: %w", err)
	}
	if string(hdr[:4]) != pakMagic {
		return nil, errors.New("pak: invalid PACK magic")
	}

	dirOff := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	dirSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if dirSize%pakEntrySize != 0 {
		return nil, fmt.Errorf("pak: misaligned directory size %d", dirSize)
	}
	if dirOff < pakHeaderSize || dirOff+dirSize > opts.Size {
		return nil, fmt.Errorf("pak: directory table out of bounds (off=%d size=%d file=%d)", dirOff, dirSize, opts.Size)
	}

	numFiles := int(dirSize / pakEntrySize)
	if numFiles > pakMaxEntries {
		return nil, errors.New("pak: entry limit exceeded")
	}

	dirBuf := make([]byte, dirSize)
	if dirSize > 0 {
		if _, err := r.ReadAt(dirBuf, dirOff); err != nil && err != io.EOF {
			return nil, fmt.Errorf("pak: read directory table: %w", err)
		}
	}

	dirSet := make(map[string]struct{})
	rawEntries := make([]vfs.Entry, 0, numFiles)
	rawMetas := make([]pakEntryMeta, 0, numFiles)

	for i := range numFiles {
		rec := dirBuf[i*pakEntrySize : (i+1)*pakEntrySize]
		nameRaw := rec[:pakNameMax]
		if nul := bytes.IndexByte(nameRaw, 0); nul >= 0 {
			nameRaw = nameRaw[:nul]
		}
		cleanPath := strings.Trim(strings.ReplaceAll(string(nameRaw), "\\", "/"), "/")
		cleanPath = strings.TrimPrefix(path.Clean("/"+cleanPath), "/")
		if cleanPath == "" || cleanPath == "." {
			continue
		}

		dataOff := int64(binary.LittleEndian.Uint32(rec[56:60]))
		dataSize := int64(binary.LittleEndian.Uint32(rec[60:64]))
		if dataSize > 0 && (dataOff < pakHeaderSize || dataOff+dataSize > opts.Size) {
			return nil, fmt.Errorf("pak: entry %q data out of bounds", cleanPath)
		}

		for pdir := path.Dir(cleanPath); pdir != "." && pdir != "/" && pdir != ""; pdir = path.Dir(pdir) {
			dirSet[pdir] = struct{}{}
		}

		flags := vfs.EntryFlagRawUTF8
		if vfs.LooksLikeNestedArchive(cleanPath) {
			flags |= vfs.EntryFlagNestedHint
		}
		rawEntries = append(rawEntries, vfs.Entry{
			StreamID:         -1,
			RawName:          bytes.Clone(nameRaw),
			Path:             cleanPath,
			UncompressedSize: dataSize,
			CompressedSize:   dataSize,
			PhysicalOffset:   dataOff,
			Mode:             0o644,
			UID:              -1,
			GID:              -1,
			Method:           "Store",
			Flags:            flags,
		})
		rawMetas = append(rawMetas, pakEntryMeta{
			dataOffset: dataOff,
			size:       dataSize,
		})
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)

	entries := make([]vfs.Entry, 0, len(dirs)+len(rawEntries))
	metas := make([]pakEntryMeta, 0, len(dirs)+len(rawMetas))
	for _, d := range dirs {
		entries = append(entries, vfs.Entry{
			ID:       vfs.EntryID(len(entries)),
			StreamID: -1,
			RawName:  []byte(d),
			Path:     d,
			Mode:     fs.ModeDir | 0o755,
			UID:      -1,
			GID:      -1,
			Method:   "Store",
			Flags:    vfs.EntryFlagRawUTF8,
		})
		metas = append(metas, pakEntryMeta{})
	}
	for i := range rawEntries {
		rawEntries[i].ID = vfs.EntryID(len(entries))
		entries = append(entries, rawEntries[i])
		metas = append(metas, rawMetas[i])
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	return &archiveReader{
		src:     r,
		size:    opts.Size,
		entries: entries,
		metas:   metas,
		workers: workers,
	}, nil
}

func (a *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "pak",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (a *archiveReader) Comment() string      { return "PACK" }
func (a *archiveReader) Entries() []vfs.Entry { return a.entries }
func (a *archiveReader) Close() error         { return nil }

func (a *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(a, name)
}

func (a *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	idx := int(id)
	if idx < 0 || idx >= len(a.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	if a.entries[idx].IsDir() {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	m := a.metas[idx]
	if m.size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(io.NewSectionReader(a.src, m.dataOffset, m.size)), nil
}

func (a *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("pak: nil sink")
	}
	var ids []vfs.EntryID
	if len(targets) == 0 {
		ids = make([]vfs.EntryID, len(a.entries))
		for i := range a.entries {
			ids[i] = vfs.EntryID(i)
		}
	} else {
		ids = targets
	}
	if !sink.ThreadSafe() || a.workers <= 1 || len(ids) < 4 {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			idx := int(id)
			if idx < 0 || idx >= len(a.entries) {
				return vfs.ErrEntryNotFound
			}
			rc, err := a.OpenEntry(ctx, id)
			if err != nil {
				return err
			}
			err = sink.ConsumeEntry(ctx, &a.entries[idx], rc)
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
		if idx < 0 || idx >= len(a.entries) {
			return vfs.ErrEntryNotFound
		}
		if a.entries[idx].IsDir() {
			if err := sink.ConsumeEntry(ctx, &a.entries[idx], bytes.NewReader(nil)); err != nil {
				return err
			}
		} else {
			fileIDs = append(fileIDs, id)
		}
	}
	if len(fileIDs) == 0 {
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := min(a.workers, len(fileIDs))
	jobs := make(chan vfs.EntryID, workers*2)
	var firstErr error
	var errOnce sync.Once
	setErr := func(err error) {
		if err != nil {
			errOnce.Do(func() {
				firstErr = err
				cancel()
			})
		}
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				rc, err := a.OpenEntry(ctx, id)
				if err != nil {
					setErr(err)
					return
				}
				cErr := sink.ConsumeEntry(ctx, &a.entries[id], rc)
				_ = rc.Close()
				if cErr != nil {
					setErr(cErr)
					return
				}
			}
		}()
	}
	for _, id := range fileIDs {
		select {
		case <-ctx.Done():
		case jobs <- id:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	return firstErr
}
