// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wad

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
	wadHeaderSize = 12
	wadMaxLumps   = 500_000
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Doom IWAD/PWAD and Quake/GoldSrc WAD2/WAD3 (.wad) archives.
type Driver struct{}

func (Driver) ID() string           { return "wad" }
func (Driver) Extensions() []string { return []string{".wad"} }

func wadEntrySizeForMagic(magic string) int64 {
	switch magic {
	case "IWAD", "PWAD":
		return 16
	case "WAD2", "WAD3":
		return 32
	default:
		return 0
	}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= wadHeaderSize {
		magic := string(p.Header[:4])
		entSize := wadEntrySizeForMagic(magic)
		if entSize > 0 {
			numLumps := int64(binary.LittleEndian.Uint32(p.Header[4:8]))
			dirOff := int64(binary.LittleEndian.Uint32(p.Header[8:12]))
			if numLumps <= wadMaxLumps && (p.Size == 0 || (dirOff >= wadHeaderSize && dirOff+numLumps*entSize <= p.Size)) {
				if strings.HasSuffix(strings.ToLower(p.Name), ".wad") {
					return 100
				}
				return 94
			}
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "wad",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

type wadEntryMeta struct {
	dataOffset int64
	size       int64
}

type archiveReader struct {
	src     io.ReaderAt
	size    int64
	magic   string
	entries []vfs.Entry
	metas   []wadEntryMeta
	workers int
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("wad: nil reader")
	}
	if opts.Size < wadHeaderSize {
		return nil, errors.New("wad: archive too small")
	}

	var hdr [wadHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil && err != io.EOF {
		return nil, fmt.Errorf("wad: read header: %w", err)
	}
	magic := string(hdr[:4])
	entSize := wadEntrySizeForMagic(magic)
	if entSize == 0 {
		return nil, fmt.Errorf("wad: unsupported magic %q", magic)
	}

	numLumps := int(binary.LittleEndian.Uint32(hdr[4:8]))
	dirOff := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if numLumps > wadMaxLumps {
		return nil, errors.New("wad: lump limit exceeded")
	}
	dirSize := int64(numLumps) * entSize
	if dirOff < wadHeaderSize || dirOff+dirSize > opts.Size {
		return nil, fmt.Errorf("wad: directory table out of bounds (off=%d size=%d file=%d)", dirOff, dirSize, opts.Size)
	}

	dirBuf := make([]byte, dirSize)
	if dirSize > 0 {
		if _, err := r.ReadAt(dirBuf, dirOff); err != nil && err != io.EOF {
			return nil, fmt.Errorf("wad: read directory: %w", err)
		}
	}

	entries := make([]vfs.Entry, 0, numLumps)
	metas := make([]wadEntryMeta, 0, numLumps)
	seen := make(map[string]int, numLumps)

	for i := range numLumps {
		rec := dirBuf[int64(i)*entSize : int64(i+1)*entSize]
		filePos := int64(binary.LittleEndian.Uint32(rec[0:4]))
		var dataSize int64
		var nameRaw []byte
		if entSize == 16 {
			dataSize = int64(binary.LittleEndian.Uint32(rec[4:8]))
			nameRaw = rec[8:16]
		} else {
			dataSize = int64(binary.LittleEndian.Uint32(rec[4:8])) // disksize
			nameRaw = rec[16:32]
		}
		if nul := bytes.IndexByte(nameRaw, 0); nul >= 0 {
			nameRaw = nameRaw[:nul]
		}
		name := strings.TrimSpace(strings.ReplaceAll(string(nameRaw), "\\", "/"))
		name = strings.Trim(name, "/")
		if name == "" {
			name = fmt.Sprintf("lump_%05d", i)
		}
		if cnt := seen[name]; cnt > 0 {
			name = fmt.Sprintf("%s_%d", name, cnt+1)
		}
		seen[name]++

		if dataSize > 0 && (filePos < wadHeaderSize || filePos+dataSize > opts.Size) {
			return nil, fmt.Errorf("wad: lump %q data out of bounds", name)
		}

		entries = append(entries, vfs.Entry{
			ID:               vfs.EntryID(len(entries)),
			StreamID:         -1,
			RawName:          bytes.Clone(nameRaw),
			Path:             name,
			UncompressedSize: dataSize,
			CompressedSize:   dataSize,
			PhysicalOffset:   filePos,
			Mode:             0o644,
			UID:              -1,
			GID:              -1,
			Method:           "Store",
			Flags:            vfs.EntryFlagRawUTF8,
		})
		metas = append(metas, wadEntryMeta{
			dataOffset: filePos,
			size:       dataSize,
		})
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	return &archiveReader{
		src:     r,
		size:    opts.Size,
		magic:   magic,
		entries: entries,
		metas:   metas,
		workers: workers,
	}, nil
}

func (a *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "wad",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (a *archiveReader) Comment() string      { return a.magic }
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
	m := a.metas[idx]
	if m.size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(io.NewSectionReader(a.src, m.dataOffset, m.size)), nil
}

func (a *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("wad: nil sink")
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

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := min(a.workers, len(ids))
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
				idx := int(id)
				if idx < 0 || idx >= len(a.entries) {
					setErr(vfs.ErrEntryNotFound)
					return
				}
				rc, err := a.OpenEntry(ctx, id)
				if err != nil {
					setErr(err)
					return
				}
				cErr := sink.ConsumeEntry(ctx, &a.entries[idx], rc)
				_ = rc.Close()
				if cErr != nil {
					setErr(cErr)
					return
				}
			}
		}()
	}
	for _, id := range ids {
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
