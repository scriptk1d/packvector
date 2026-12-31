// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pck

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
	pckMagic          uint32 = 0x43504447 // "GDPC" little-endian
	pckFlagEncrypted  uint32 = 1 << 0
	pckEntryEncrypted uint32 = 1 << 0
	pckEntryRemoval   uint32 = 1 << 1
	pckMaxEntries            = 500_000
	pckMaxPathLen            = 64 << 10
	pckV1HeaderSize   int64  = 88  // magic(4)+ver(4)+engine(12)+reserved(64)+count(4)
	pckV2HeaderSize   int64  = 100 // magic(4)+ver(4)+engine(12)+flags(4)+fileBase(8)+reserved(64)+count(4)
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Godot Engine (.pck) v1 and v2 archives.
type Driver struct{}

func (Driver) ID() string           { return "pck" }
func (Driver) Extensions() []string { return []string{".pck"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 8 {
		sig := binary.LittleEndian.Uint32(p.Header[0:4])
		ver := binary.LittleEndian.Uint32(p.Header[4:8])
		if sig == pckMagic && (ver == 1 || ver == 2) {
			if strings.HasSuffix(strings.ToLower(p.Name), ".pck") {
				return 100
			}
			return 98
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "pck",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

type pckEntryMeta struct {
	dataOffset int64
	size       int64
	md5        [16]byte
}

type archiveReader struct {
	src       io.ReaderAt
	size      int64
	version   uint32
	engineVer [3]uint32
	entries   []vfs.Entry
	metas     []pckEntryMeta
	workers   int
}

func sanitizePCKPath(raw string) (string, bool) {
	raw = strings.TrimRight(raw, "\x00")
	raw = strings.ReplaceAll(raw, "\\", "/")
	raw = strings.TrimPrefix(raw, "res://")
	raw = strings.TrimPrefix(raw, "user://")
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
		return nil, errors.New("pck: nil reader")
	}
	if opts.Size < pckV1HeaderSize {
		return nil, errors.New("pck: archive too small")
	}

	var hdr [100]byte
	hdrRead := min(int(opts.Size), len(hdr))
	if _, err := r.ReadAt(hdr[:hdrRead], 0); err != nil && err != io.EOF {
		return nil, fmt.Errorf("pck: read header: %w", err)
	}

	if binary.LittleEndian.Uint32(hdr[0:4]) != pckMagic {
		return nil, errors.New("pck: invalid magic signature")
	}
	ver := binary.LittleEndian.Uint32(hdr[4:8])
	engineVer := [3]uint32{
		binary.LittleEndian.Uint32(hdr[8:12]),
		binary.LittleEndian.Uint32(hdr[12:16]),
		binary.LittleEndian.Uint32(hdr[16:20]),
	}

	var (
		flags     uint32
		fileBase  uint64
		fileCount uint32
		dirOffset int64
	)
	switch ver {
	case 1:
		fileCount = binary.LittleEndian.Uint32(hdr[84:88])
		dirOffset = pckV1HeaderSize
	case 2:
		if opts.Size < pckV2HeaderSize {
			return nil, errors.New("pck: truncated v2 header")
		}
		flags = binary.LittleEndian.Uint32(hdr[20:24])
		if flags&pckFlagEncrypted != 0 {
			return nil, errors.New("pck: encrypted directory is not supported")
		}
		fileBase = binary.LittleEndian.Uint64(hdr[24:32])
		fileCount = binary.LittleEndian.Uint32(hdr[96:100])
		dirOffset = pckV2HeaderSize
	default:
		return nil, fmt.Errorf("pck: unsupported pack version %d", ver)
	}

	if fileCount > pckMaxEntries {
		return nil, fmt.Errorf("pck: entry count %d exceeds limit", fileCount)
	}

	sr := io.NewSectionReader(r, dirOffset, opts.Size-dirOffset)
	var rawEntries []vfs.Entry
	var rawMetas []pckEntryMeta
	dirSet := make(map[string]struct{})

	var fixedBuf [36]byte
	for i := range fileCount {
		var lenBuf [4]byte
		if _, err := io.ReadFull(sr, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("pck: read entry %d path length: %w", i, err)
		}
		pathLen := binary.LittleEndian.Uint32(lenBuf[:])
		if pathLen == 0 || pathLen > pckMaxPathLen {
			return nil, fmt.Errorf("pck: invalid path length %d at entry %d", pathLen, i)
		}
		pathBytes := make([]byte, pathLen)
		if _, err := io.ReadFull(sr, pathBytes); err != nil {
			return nil, fmt.Errorf("pck: read entry %d path: %w", i, err)
		}

		fixedLen := 32 // offset(8) + size(8) + md5(16)
		if ver >= 2 {
			fixedLen = 36 // + flags(4)
		}
		if _, err := io.ReadFull(sr, fixedBuf[:fixedLen]); err != nil {
			return nil, fmt.Errorf("pck: read entry %d metadata: %w", i, err)
		}

		relOffset := binary.LittleEndian.Uint64(fixedBuf[0:8])
		fileSize := binary.LittleEndian.Uint64(fixedBuf[8:16])
		var md5Sum [16]byte
		copy(md5Sum[:], fixedBuf[16:32])
		var entryFlags uint32
		if ver >= 2 {
			entryFlags = binary.LittleEndian.Uint32(fixedBuf[32:36])
		}
		if entryFlags&pckEntryRemoval != 0 {
			continue
		}
		if entryFlags&pckEntryEncrypted != 0 {
			return nil, fmt.Errorf("pck: encrypted entry %d is not supported", i)
		}

		absOffset := relOffset
		if ver >= 2 {
			absOffset += fileBase
		}
		if absOffset > uint64(opts.Size) || fileSize > uint64(opts.Size)-absOffset {
			return nil, fmt.Errorf("pck: entry %d data range out of bounds", i)
		}

		cleanPath, ok := sanitizePCKPath(string(pathBytes))
		if !ok {
			continue
		}

		for d := path.Dir(cleanPath); d != "." && d != "/" && d != ""; d = path.Dir(d) {
			if _, exists := dirSet[d]; exists {
				break
			}
			dirSet[d] = struct{}{}
		}

		rawEntries = append(rawEntries, vfs.Entry{
			Path:             cleanPath,
			Mode:             0o644,
			UncompressedSize: int64(fileSize),
			CompressedSize:   int64(fileSize),
			Method:           "store",
		})
		rawMetas = append(rawMetas, pckEntryMeta{
			dataOffset: int64(absOffset),
			size:       int64(fileSize),
			md5:        md5Sum,
		})
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)

	entries := make([]vfs.Entry, 0, len(dirs)+len(rawEntries))
	metas := make([]pckEntryMeta, 0, len(dirs)+len(rawEntries))
	for _, d := range dirs {
		entries = append(entries, vfs.Entry{
			ID:   vfs.EntryID(len(entries)),
			Path: d,
			Mode: fs.ModeDir | 0o755,
		})
		metas = append(metas, pckEntryMeta{})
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
		src:       r,
		size:      opts.Size,
		version:   ver,
		engineVer: engineVer,
		entries:   entries,
		metas:     metas,
		workers:   workers,
	}, nil
}

func (a *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "pck",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (a *archiveReader) Comment() string {
	return fmt.Sprintf("Godot PCK v%d (engine %d.%d.%d)", a.version, a.engineVer[0], a.engineVer[1], a.engineVer[2])
}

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
		return errors.New("pck: nil sink")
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
