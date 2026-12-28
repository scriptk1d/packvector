// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"path"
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

func (fi entryFileInfo) Name() string       { return path.Base(strings.TrimSuffix(fi.e.Path, "/")) }
func (fi entryFileInfo) Size() int64        { return max(fi.e.UncompressedSize, 0) }
func (fi entryFileInfo) Mode() fs.FileMode  { return fi.e.Mode }
func (fi entryFileInfo) ModTime() time.Time { return fi.e.ModTime }
func (fi entryFileInfo) IsDir() bool        { return fi.e.IsDir() }
func (fi entryFileInfo) Sys() any           { return &fi.e }

// OpenFSByPath provides a shared fs.FS.Open helper over any ArchiveReader.
func OpenFSByPath(r ArchiveReader, name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	clean := strings.TrimSuffix(name, "/")
	entries := r.Entries()
	for i := range entries {
		ep := strings.TrimSuffix(entries[i].Path, "/")
		if ep == clean {
			if entries[i].IsDir() {
				return &FSFileAdapter{Entry: entries[i], RC: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			rc, err := r.OpenEntry(context.Background(), entries[i].ID)
			if err != nil {
				return nil, err
			}
			return &FSFileAdapter{Entry: entries[i], RC: rc}, nil
		}
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}
