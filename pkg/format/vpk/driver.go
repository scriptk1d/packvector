// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vpk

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
	vpkMagic              uint32 = 0x55AA1234
	vpkInlineArchiveIndex uint16 = 0x7FFF
	vpkEntryTerminator    uint16 = 0xFFFF
	vpkMaxTreeSize        int64  = 128 << 20
	vpkMaxEntries                = 500_000
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Valve VPK (.vpk) v1 and v2 archives.
type Driver struct{}

func (Driver) ID() string           { return "vpk" }
func (Driver) Extensions() []string { return []string{".vpk"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 12 {
		sig := binary.LittleEndian.Uint32(p.Header[0:4])
		ver := binary.LittleEndian.Uint32(p.Header[4:8])
		if sig == vpkMagic && (ver == 1 || ver == 2) {
			if strings.HasSuffix(strings.ToLower(p.Name), ".vpk") {
				return 100
			}
			return 98
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "vpk",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

type vpkEntryMeta struct {
	preload      []byte
	archiveIndex uint16
	dataOffset   int64
	entryLength  int64
}

type archiveReader struct {
	src     io.ReaderAt
	size    int64
	version uint32
	entries []vfs.Entry
	metas   []vpkEntryMeta
	workers int
}

func readCString(buf []byte, off int) (string, int, error) {
	if off >= len(buf) {
		return "", off, io.ErrUnexpectedEOF
	}
	idx := bytes.IndexByte(buf[off:], 0)
	if idx < 0 {
		return "", off, errors.New("vpk: unterminated string in directory tree")
	}
	return string(buf[off : off+idx]), off + idx + 1, nil
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("vpk: nil reader")
	}
	if opts.Size < 12 {
		return nil, errors.New("vpk: archive too small")
	}

	var hdr [28]byte
	hdrRead := min(int(opts.Size), len(hdr))
	if _, err := r.ReadAt(hdr[:hdrRead], 0); err != nil && err != io.EOF {
		return nil, fmt.Errorf("vpk: read header: %w", err)
	}

	sig := binary.LittleEndian.Uint32(hdr[0:4])
	if sig != vpkMagic {
		return nil, errors.New("vpk: invalid magic signature")
	}
	ver := binary.LittleEndian.Uint32(hdr[4:8])
	treeSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))

	var headerSize int64
	switch ver {
	case 1:
		headerSize = 12
	case 2:
		if opts.Size < 28 {
			return nil, errors.New("vpk: truncated v2 header")
		}
		headerSize = 28
	default:
		return nil, fmt.Errorf("vpk: unsupported version %d", ver)
	}

	if treeSize < 0 || treeSize > vpkMaxTreeSize || headerSize+treeSize > opts.Size {
		return nil, fmt.Errorf("vpk: invalid directory tree size %d", treeSize)
	}

	treeBuf := make([]byte, treeSize)
	if treeSize > 0 {
		if _, err := r.ReadAt(treeBuf, headerSize); err != nil && err != io.EOF {
			return nil, fmt.Errorf("vpk: read directory tree: %w", err)
		}
	}

	dataBase := headerSize + treeSize
	var rawEntries []vfs.Entry
	var rawMetas []vpkEntryMeta
	dirSet := make(map[string]struct{})

	pos := 0
	for pos < len(treeBuf) {
		ext, next, err := readCString(treeBuf, pos)
		if err != nil {
			return nil, err
		}
		pos = next
		if ext == "" {
			break
		}

		for pos < len(treeBuf) {
			dir, next, err := readCString(treeBuf, pos)
			if err != nil {
				return nil, err
			}
			pos = next
			if dir == "" {
				break
			}

			for pos < len(treeBuf) {
				name, next, err := readCString(treeBuf, pos)
				if err != nil {
					return nil, err
				}
				pos = next
				if name == "" {
					break
				}
				if len(rawEntries) >= vpkMaxEntries {
					return nil, errors.New("vpk: entry limit exceeded")
				}
				if pos+18 > len(treeBuf) {
					return nil, errors.New("vpk: truncated directory entry")
				}

				crcVal := binary.LittleEndian.Uint32(treeBuf[pos : pos+4])
				preloadBytes := int(binary.LittleEndian.Uint16(treeBuf[pos+4 : pos+6]))
				archiveIdx := binary.LittleEndian.Uint16(treeBuf[pos+6 : pos+8])
				entryOff := int64(binary.LittleEndian.Uint32(treeBuf[pos+8 : pos+12]))
				entryLen := int64(binary.LittleEndian.Uint32(treeBuf[pos+12 : pos+16]))
				term := binary.LittleEndian.Uint16(treeBuf[pos+16 : pos+18])
				pos += 18

				if term != vpkEntryTerminator {
					return nil, fmt.Errorf("vpk: invalid entry terminator 0x%04x", term)
				}
				if pos+preloadBytes > len(treeBuf) {
					return nil, errors.New("vpk: truncated preload payload")
				}
				var preload []byte
				if preloadBytes > 0 {
					preload = bytes.Clone(treeBuf[pos : pos+preloadBytes])
					pos += preloadBytes
				}

				fileName := name
				if ext != " " {
					fileName = name + "." + ext
				}
				cleanDir := strings.Trim(strings.ReplaceAll(dir, "\\", "/"), "/")
				var fullPath string
				if cleanDir == "" || cleanDir == " " {
					fullPath = fileName
				} else {
					fullPath = cleanDir + "/" + fileName
				}
				fullPath = strings.TrimPrefix(path.Clean("/"+fullPath), "/")

				// Track parent directories so tree views have explicit directory entries.
				for pdir := path.Dir(fullPath); pdir != "." && pdir != "/" && pdir != ""; pdir = path.Dir(pdir) {
					dirSet[pdir] = struct{}{}
				}

				var physOff int64
				if archiveIdx == vpkInlineArchiveIndex {
					physOff = dataBase + entryOff
					if entryLen > 0 && (physOff < dataBase || physOff+entryLen > opts.Size) {
						return nil, fmt.Errorf("vpk: entry %q data out of bounds", fullPath)
					}
				}

				totalSize := int64(preloadBytes) + entryLen
				flags := vfs.EntryFlagRawUTF8 | vfs.EntryFlagHasCRC32
				if vfs.LooksLikeNestedArchive(fullPath) {
					flags |= vfs.EntryFlagNestedHint
				}

				rawEntries = append(rawEntries, vfs.Entry{
					StreamID:         -1,
					RawName:          []byte(fullPath),
					Path:             fullPath,
					UncompressedSize: totalSize,
					CompressedSize:   totalSize,
					PhysicalOffset:   physOff,
					Mode:             0o644,
					UID:              -1,
					GID:              -1,
					CRC32:            crcVal,
					Method:           "Store",
					Flags:            flags,
				})
				rawMetas = append(rawMetas, vpkEntryMeta{
					preload:      preload,
					archiveIndex: archiveIdx,
					dataOffset:   physOff,
					entryLength:  entryLen,
				})
			}
		}
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)

	entries := make([]vfs.Entry, 0, len(dirs)+len(rawEntries))
	metas := make([]vpkEntryMeta, 0, len(dirs)+len(rawMetas))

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
		metas = append(metas, vpkEntryMeta{})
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
		version: ver,
		entries: entries,
		metas:   metas,
		workers: workers,
	}, nil
}

func (a *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "vpk",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (a *archiveReader) Comment() string      { return fmt.Sprintf("VPK v%d", a.version) }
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
	e := a.entries[idx]
	if e.IsDir() {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	m := a.metas[idx]
	if m.entryLength == 0 {
		return io.NopCloser(bytes.NewReader(m.preload)), nil
	}
	if m.archiveIndex != vpkInlineArchiveIndex {
		return nil, fmt.Errorf("vpk: entry %q resides in external archive chunk %03d", e.Path, m.archiveIndex)
	}
	sec := io.NewSectionReader(a.src, m.dataOffset, m.entryLength)
	if len(m.preload) == 0 {
		return io.NopCloser(sec), nil
	}
	return io.NopCloser(io.MultiReader(bytes.NewReader(m.preload), sec)), nil
}

func (a *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("vpk: nil sink")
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
