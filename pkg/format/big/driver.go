// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package big

import (
	"context"
	"encoding/binary"
	"errors"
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
	bigMagicF       uint32 = 0x42494746 // "BIGF" big-endian
	bigMagic4       uint32 = 0x42494734 // "BIG4" big-endian
	bigHeaderSize   int64  = 16
	bigMaxIndexSize int64  = 64 << 20
	bigMaxEntries          = 500_000
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Electronic Arts BIG (BIGF/BIG4 .big) archives.
type Driver struct{}

func (Driver) ID() string           { return "big" }
func (Driver) Extensions() []string { return []string{".big"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 16 {
		magic := binary.BigEndian.Uint32(p.Header[0:4])
		if magic == bigMagicF || magic == bigMagic4 {
			hdrSize := binary.BigEndian.Uint32(p.Header[12:16])
			if hdrSize >= uint32(bigHeaderSize) {
				if strings.HasSuffix(strings.ToLower(p.Name), ".big") {
					return 100
				}
				return 96
			}
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "big",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

type bigEntryMeta struct {
	dataOffset int64
	length     int64
}

type archiveReader struct {
	src     io.ReaderAt
	size    int64
	magic   string
	entries []vfs.Entry
	metas   []bigEntryMeta
	workers int
}

func sanitizeBIGPath(raw string) (string, bool) {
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
		return nil, errors.New("big: nil reader")
	}
	if opts.Size < bigHeaderSize {
		return nil, vfs.ErrUnsupportedFormat
	}

	var hdr [16]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	magic := binary.BigEndian.Uint32(hdr[0:4])
	var magicStr string
	switch magic {
	case bigMagicF:
		magicStr = "BIGF"
	case bigMagic4:
		magicStr = "BIG4"
	default:
		return nil, vfs.ErrUnsupportedFormat
	}

	numFiles := binary.BigEndian.Uint32(hdr[8:12])
	headerSize := int64(binary.BigEndian.Uint32(hdr[12:16]))
	if numFiles > bigMaxEntries || headerSize < bigHeaderSize || headerSize > opts.Size {
		return nil, vfs.ErrCorruptArchive
	}

	indexLen := headerSize - bigHeaderSize
	if indexLen > bigMaxIndexSize {
		return nil, vfs.ErrCorruptArchive
	}
	var indexBuf []byte
	if indexLen > 0 {
		var err error
		indexBuf, err = vfs.ReadBytesZeroCopy(r, bigHeaderSize, indexLen)
		if err != nil {
			return nil, err
		}
	}

	entries := make([]vfs.Entry, 0, numFiles)
	metas := make([]bigEntryMeta, 0, numFiles)
	pos := 0
	for range numFiles {
		if pos+9 > len(indexBuf) {
			return nil, vfs.ErrCorruptArchive
		}
		off := int64(binary.BigEndian.Uint32(indexBuf[pos : pos+4]))
		length := int64(binary.BigEndian.Uint32(indexBuf[pos+4 : pos+8]))
		pos += 8

		end := pos
		for end < len(indexBuf) && indexBuf[end] != 0 {
			end++
		}
		if end >= len(indexBuf) {
			return nil, vfs.ErrCorruptArchive
		}
		rawName := string(indexBuf[pos:end])
		pos = end + 1

		if off < bigHeaderSize || off+length > opts.Size {
			return nil, vfs.ErrCorruptArchive
		}
		clean, ok := sanitizeBIGPath(rawName)
		if !ok {
			continue
		}
		var flags vfs.EntryFlags = vfs.EntryFlagRawUTF8
		if vfs.LooksLikeNestedArchive(clean) {
			flags |= vfs.EntryFlagNestedHint
		}
		id := vfs.EntryID(len(entries))
		entries = append(entries, vfs.Entry{
			ID:               id,
			RawName:          []byte(rawName),
			Path:             clean,
			UncompressedSize: length,
			CompressedSize:   length,
			PhysicalOffset:   off,
			Mode:             0o644,
			UID:              -1,
			GID:              -1,
			Method:           "Store",
			Flags:            flags,
		})
		metas = append(metas, bigEntryMeta{
			dataOffset: off,
			length:     length,
		})
		if opts.OnEntryIndexed != nil && len(entries)%4096 == 0 {
			opts.OnEntryIndexed(len(entries))
		}
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = min(max(runtime.GOMAXPROCS(0), 1), 8)
	}
	return &archiveReader{
		src:     r,
		size:    opts.Size,
		magic:   magicStr,
		entries: entries,
		metas:   metas,
		workers: workers,
	}, nil
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "big",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return r.magic }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.metas) {
		return nil, vfs.ErrEntryNotFound
	}
	m := r.metas[id]
	return io.NopCloser(io.NewSectionReader(r.src, m.dataOffset, m.length)), nil
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	var ids []vfs.EntryID
	if len(targets) == 0 {
		ids = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			ids[i] = vfs.EntryID(i)
		}
	} else {
		ids = slices.Clone(targets)
	}
	slices.SortFunc(ids, func(a, b vfs.EntryID) int {
		if int(a) >= len(r.metas) || int(b) >= len(r.metas) {
			return int(a) - int(b)
		}
		if r.metas[a].dataOffset < r.metas[b].dataOffset {
			return -1
		}
		if r.metas[a].dataOffset > r.metas[b].dataOffset {
			return 1
		}
		return 0
	})

	if !sink.ThreadSafe() || r.workers <= 1 || len(ids) <= 4 {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			if int(id) >= len(r.entries) {
				continue
			}
			entry := r.entries[id]
			m := r.metas[id]
			if err := sink.ConsumeEntry(ctx, &entry, io.NewSectionReader(r.src, m.dataOffset, m.length)); err != nil {
				return err
			}
		}
		return nil
	}

	ctxRun, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan vfs.EntryID, min(len(ids), r.workers*4))
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	setErr := func(err error) {
		if err != nil {
			errOnce.Do(func() {
				firstErr = err
				cancel()
			})
		}
	}
	for range r.workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctxRun.Err() != nil {
					return
				}
				if int(id) >= len(r.entries) {
					continue
				}
				entry := r.entries[id]
				m := r.metas[id]
				if err := sink.ConsumeEntry(ctxRun, &entry, io.NewSectionReader(r.src, m.dataOffset, m.length)); err != nil {
					setErr(err)
					return
				}
			}
		}()
	}
	for _, id := range ids {
		if ctxRun.Err() != nil {
			break
		}
		jobs <- id
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}
