// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// ReaderCaps declares physical characteristics and encryption state of an opened archive.
type ReaderCaps struct {
	FormatID        string
	Topology        TopologyKind
	HeaderEncrypted bool
	IsMultiVolume   bool
	IsSFX           bool
	VolumeCount     int
	SupportsFastIdx bool
}

// WithMultiVolumeCaps wraps r so its Caps() reports IsMultiVolume=true and the stitched VolumeCount.
func WithMultiVolumeCaps(r ArchiveReader, volumeCount int) ArchiveReader {
	if r == nil || volumeCount <= 1 {
		return r
	}
	return &multiVolumeArchiveReader{
		ArchiveReader: r,
		volumeCount:   volumeCount,
	}
}

type multiVolumeArchiveReader struct {
	ArchiveReader
	volumeCount int
}

func (m *multiVolumeArchiveReader) Caps() ReaderCaps {
	c := m.ArchiveReader.Caps()
	c.IsMultiVolume = true
	if m.volumeCount > c.VolumeCount {
		c.VolumeCount = m.volumeCount
	}
	return c
}

// ArchiveReader is the unified read-only and batch-extraction contract implemented by all format drivers.
type ArchiveReader interface {
	fs.FS
	io.Closer

	// Caps returns the topology and capability descriptor for this archive instance.
	Caps() ReaderCaps

	// Comment returns any archive-level comment string.
	Comment() string

	// Entries returns the flat slice of indexed entries where slice index equals Entry.ID.
	Entries() []Entry

	// OpenEntry opens a single entry stream by dense ID for in-memory preview or random extraction.
	OpenEntry(ctx context.Context, id EntryID) (io.ReadCloser, error)

	// ExtractBatch decodes the specified target entries (or all entries if targets is empty)
	// in optimal physical order and forwards each entry to sink.
	ExtractBatch(ctx context.Context, targets []EntryID, sink EntrySink) error
}

// EntrySink decouples archive stream decoding from disk extraction, hash verification, or nested mounting.
type EntrySink interface {
	ConsumeEntry(ctx context.Context, entry *Entry, r io.Reader) error
	ThreadSafe() bool
}

// FSFileAdapter implements fs.File over an Entry and an opened io.ReadCloser so format drivers
// can satisfy fs.FS.Open trivially.
type FSFileAdapter struct {
	Entry Entry
	RC    io.ReadCloser
}

func (f *FSFileAdapter) Stat() (fs.FileInfo, error) { return entryFileInfo{e: f.Entry}, nil }

func (f *FSFileAdapter) Read(p []byte) (int, error) {
	if f.RC == nil {
		return 0, io.EOF
	}
	return f.RC.Read(p)
}

func (f *FSFileAdapter) Close() error {
	if f.RC == nil {
		return nil
	}
	return f.RC.Close()
}

type entryFileInfo struct {
	e Entry
}

func (fi entryFileInfo) Name() string {
	trimmed := strings.TrimSuffix(fi.e.Path, "/")
	if trimmed == "" || trimmed == "." {
		return "."
	}
	return path.Base(trimmed)
}
func (fi entryFileInfo) Size() int64        { return max(fi.e.UncompressedSize, 0) }
func (fi entryFileInfo) Mode() fs.FileMode  { return fi.e.Mode }
func (fi entryFileInfo) ModTime() time.Time { return fi.e.ModTime }
func (fi entryFileInfo) IsDir() bool        { return fi.e.IsDir() }
func (fi entryFileInfo) Sys() any           { return &fi.e }

type fsDirFile struct {
	FSFileAdapter
	r        ArchiveReader
	dirClean string
	loaded   bool
	children []fs.DirEntry
	pos      int
}

func (d *fsDirFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if !d.loaded {
		d.loaded = true
		d.children = collectFSDirChildren(d.r.Entries(), d.dirClean)
	}
	if n <= 0 {
		out := d.children[d.pos:]
		d.pos = len(d.children)
		return out, nil
	}
	if d.pos >= len(d.children) {
		return nil, io.EOF
	}
	end := min(d.pos+n, len(d.children))
	out := d.children[d.pos:end]
	d.pos = end
	return out, nil
}

func collectFSDirChildren(entries []Entry, dirClean string) []fs.DirEntry {
	byName := make(map[string]Entry)
	explicit := make(map[string]bool)
	prefix := ""
	if dirClean != "" {
		prefix = dirClean + "/"
	}
	for i := range entries {
		ep := strings.Trim(entries[i].Path, "/")
		if ep == "" || ep == "." {
			continue
		}
		var rel string
		if prefix == "" {
			rel = ep
		} else {
			if !strings.HasPrefix(ep, prefix) {
				continue
			}
			rel = ep[len(prefix):]
		}
		if rel == "" {
			continue
		}
		if slash := strings.IndexByte(rel, '/'); slash >= 0 {
			childName := rel[:slash]
			if !explicit[childName] {
				if _, ok := byName[childName]; !ok {
					childPath := childName + "/"
					if prefix != "" {
						childPath = prefix + childPath
					}
					byName[childName] = Entry{
						Path:    childPath,
						Mode:    fs.ModeDir | 0o755,
						ModTime: entries[i].ModTime,
					}
				}
			}
		} else {
			byName[rel] = entries[i]
			explicit[rel] = true
		}
	}
	out := make([]fs.DirEntry, 0, len(byName))
	for _, e := range byName {
		out = append(out, fs.FileInfoToDirEntry(entryFileInfo{e: e}))
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int {
		return cmp.Compare(a.Name(), b.Name())
	})
	return out
}

// OpenFSByPath provides a shared fs.FS.Open helper over any ArchiveReader.
func OpenFSByPath(r ArchiveReader, name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return &fsDirFile{
			FSFileAdapter: FSFileAdapter{
				Entry: Entry{Path: ".", Mode: fs.ModeDir | 0o755},
				RC:    io.NopCloser(bytes.NewReader(nil)),
			},
			r:        r,
			dirClean: "",
		}, nil
	}
	clean := strings.TrimSuffix(name, "/")
	childPrefix := clean + "/"
	entries := r.Entries()

	var (
		hasChild     bool
		childModTime time.Time
	)
	for i := range entries {
		ep := strings.TrimSuffix(entries[i].Path, "/")
		if ep == clean {
			if entries[i].IsDir() {
				return &fsDirFile{
					FSFileAdapter: FSFileAdapter{
						Entry: entries[i],
						RC:    io.NopCloser(bytes.NewReader(nil)),
					},
					r:        r,
					dirClean: clean,
				}, nil
			}
			rc, err := r.OpenEntry(context.Background(), entries[i].ID)
			if err != nil {
				return nil, err
			}
			return &FSFileAdapter{Entry: entries[i], RC: rc}, nil
		}
		if !hasChild && strings.HasPrefix(ep, childPrefix) {
			hasChild = true
			childModTime = entries[i].ModTime
		}
	}
	if hasChild {
		return &fsDirFile{
			FSFileAdapter: FSFileAdapter{
				Entry: Entry{
					Path:    childPrefix,
					Mode:    fs.ModeDir | 0o755,
					ModTime: childModTime,
				},
				RC: io.NopCloser(bytes.NewReader(nil)),
			},
			r:        r,
			dirClean: clean,
		}, nil
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}
