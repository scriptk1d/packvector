// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mar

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
	marMagic        uint32 = 0x4D415231 // "MAR1" big-endian
	marHeaderSize   int64  = 8
	marMaxIndexSize int64  = 128 << 20
	marMaxEntries          = 500_000
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Mozilla Archive (.mar) v1 and v2 files.
type Driver struct{}

func (Driver) ID() string           { return "mar" }
func (Driver) Extensions() []string { return []string{".mar"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 8 {
		if binary.BigEndian.Uint32(p.Header[0:4]) == marMagic {
			idxOff := binary.BigEndian.Uint32(p.Header[4:8])
			if idxOff >= uint32(marHeaderSize) {
				if strings.HasSuffix(strings.ToLower(p.Name), ".mar") {
					return 100
				}
				return 98
			}
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "mar",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

type marEntryMeta struct {
	dataOffset int64
	length     int64
}

type archiveReader struct {
	src     io.ReaderAt
	size    int64
	entries []vfs.Entry
	metas   []marEntryMeta
	workers int
}

func sanitizeMARPath(raw string) (string, bool) {
	raw = strings.ReplaceAll(raw, "\\", "/")
	raw = strings.TrimLeft(raw, "/")
	clean := path.Clean("/" + raw)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." {
		return "", false
	}
	return clean, true
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("mar: nil reader")
	}
	if opts.Size < marHeaderSize+4 {
		return nil, errors.New("mar: archive too small")
	}

	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("mar: read header: %w", err)
	}
	if binary.BigEndian.Uint32(hdr[0:4]) != marMagic {
		return nil, errors.New("mar: invalid magic signature")
	}
	indexOffset := int64(binary.BigEndian.Uint32(hdr[4:8]))
	if indexOffset < marHeaderSize || indexOffset+4 > opts.Size {
		return nil, fmt.Errorf("mar: index offset %d out of bounds (size %d)", indexOffset, opts.Size)
	}

	var idxSizeBuf [4]byte
	if _, err := r.ReadAt(idxSizeBuf[:], indexOffset); err != nil {
		return nil, fmt.Errorf("mar: read index size: %w", err)
	}
	indexSize := int64(binary.BigEndian.Uint32(idxSizeBuf[:]))
	if indexSize < 0 || indexSize > marMaxIndexSize || indexOffset+4+indexSize > opts.Size {
		return nil, fmt.Errorf("mar: invalid index size %d", indexSize)
	}

	idxBuf := make([]byte, indexSize)
	if indexSize > 0 {
		if _, err := r.ReadAt(idxBuf, indexOffset+4); err != nil {
			return nil, fmt.Errorf("mar: read index table: %w", err)
		}
	}

	var rawEntries []vfs.Entry
	var rawMetas []marEntryMeta
	dirSet := make(map[string]struct{})

	off := 0
	for off < len(idxBuf) {
		if len(rawEntries) >= marMaxEntries {
			return nil, errors.New("mar: entry count exceeds limit")
		}
		if off+13 > len(idxBuf) {
			return nil, errors.New("mar: truncated index entry")
		}
		dataOff := int64(binary.BigEndian.Uint32(idxBuf[off : off+4]))
		dataLen := int64(binary.BigEndian.Uint32(idxBuf[off+4 : off+8]))
		flags := binary.BigEndian.Uint32(idxBuf[off+8 : off+12])
		off += 12

		nul := bytes.IndexByte(idxBuf[off:], 0)
		if nul < 0 {
			return nil, errors.New("mar: unterminated entry name in index")
		}
		rawName := string(idxBuf[off : off+nul])
		off += nul + 1

		if dataOff < 0 || dataLen < 0 || dataOff > opts.Size || dataLen > opts.Size-dataOff {
			return nil, fmt.Errorf("mar: entry %q data range out of bounds", rawName)
		}

		cleanPath, ok := sanitizeMARPath(rawName)
		if !ok {
			continue
		}
		for d := path.Dir(cleanPath); d != "." && d != "/" && d != ""; d = path.Dir(d) {
			if _, exists := dirSet[d]; exists {
				break
			}
			dirSet[d] = struct{}{}
		}

		mode := fs.FileMode(flags & 0o777)
		if mode == 0 {
			mode = 0o644
		}
		rawEntries = append(rawEntries, vfs.Entry{
			Path:             cleanPath,
			Mode:             mode,
			UncompressedSize: dataLen,
			CompressedSize:   dataLen,
			Method:           "store",
		})
		rawMetas = append(rawMetas, marEntryMeta{
			dataOffset: dataOff,
			length:     dataLen,
		})
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)

	entries := make([]vfs.Entry, 0, len(dirs)+len(rawEntries))
	metas := make([]marEntryMeta, 0, len(dirs)+len(rawEntries))
	for _, d := range dirs {
		entries = append(entries, vfs.Entry{
			ID:   vfs.EntryID(len(entries)),
			Path: d,
			Mode: fs.ModeDir | 0o755,
		})
		metas = append(metas, marEntryMeta{})
	}
	for i := range rawEntries {
		e := rawEntries[i]
		e.ID = vfs.EntryID(len(entries))
		entries = append(entries, e)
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
		FormatID:        "mar",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (a *archiveReader) Comment() string      { return "Mozilla MAR1" }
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
	if m.length == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(io.NewSectionReader(a.src, m.dataOffset, m.length)), nil
}

func (a *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("mar: nil sink")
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
