// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// VolumePart represents one opened random-access volume segment.
type VolumePart struct {
	Name   string
	Reader io.ReaderAt
	Closer io.Closer
	Size   int64
}

// VolumeOpener abstracts opening sibling parts of a multi-volume archive.
type VolumeOpener interface {
	OpenVolume(name string) (VolumePart, error)
}

// OSVolumeOpener resolves sibling volume files from a local directory.
type OSVolumeOpener struct {
	Dir string
}

func (o OSVolumeOpener) OpenVolume(name string) (VolumePart, error) {
	full := filepath.Join(o.Dir, filepath.Base(name))
	f, err := os.Open(full)
	if err != nil {
		return VolumePart{}, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return VolumePart{}, err
	}
	return VolumePart{
		Name:   filepath.Base(name),
		Reader: f,
		Closer: f,
		Size:   st.Size(),
	}, nil
}

// MultiVolumeReaderAt concatenates multiple ordered VolumePart segments into a unified io.ReaderAt.
type MultiVolumeReaderAt struct {
	parts   []VolumePart
	offsets []int64 // Cumulative starting offset of each part
	total   int64
	once    sync.Once
}

// NewMultiVolumeReaderAt builds a virtual contiguous random-access reader over ordered parts.
func NewMultiVolumeReaderAt(parts []VolumePart) *MultiVolumeReaderAt {
	offsets := make([]int64, len(parts))
	var acc int64
	for i, p := range parts {
		offsets[i] = acc
		acc += p.Size
	}
	return &MultiVolumeReaderAt{
		parts:   parts,
		offsets: offsets,
		total:   acc,
	}
}

// TotalSize returns the combined byte size across all volumes.
func (m *MultiVolumeReaderAt) TotalSize() int64 { return m.total }

// VolumeCount returns the number of concatenated volume parts.
func (m *MultiVolumeReaderAt) VolumeCount() int { return len(m.parts) }

// ReadAt reads across volume boundaries transparently.
func (m *MultiVolumeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("vfs: negative ReadAt offset %d", off)
	}
	if off >= m.total {
		return 0, io.EOF
	}

	idx := sort.Search(len(m.offsets), func(i int) bool {
		return m.offsets[i]+m.parts[i].Size > off
	})

	var totalRead int
	curOff := off
	for len(p) > 0 && idx < len(m.parts) {
		part := m.parts[idx]
		partOff := curOff - m.offsets[idx]
		avail := part.Size - partOff
		chunk := p
		if int64(len(chunk)) > avail {
			chunk = p[:avail]
		}
		n, err := part.Reader.ReadAt(chunk, partOff)
		totalRead += n
		curOff += int64(n)
		p = p[n:]
		if err != nil && err != io.EOF {
			return totalRead, err
		}
		if int64(n) < avail {
			break
		}
		idx++
	}
	if len(p) > 0 && curOff >= m.total {
		return totalRead, io.EOF
	}
	return totalRead, nil
}

// Close closes all underlying volume handles once.
func (m *MultiVolumeReaderAt) Close() error {
	var firstErr error
	m.once.Do(func() {
		for _, p := range m.parts {
			if p.Closer != nil {
				if err := p.Closer.Close(); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
	})
	return firstErr
}

// SplitVolumeWriter splits sequential archive output across fixed-size volume files (.001, .002, ...).
type SplitVolumeWriter struct {
	basePath   string
	limitBytes int64
	volIndex   int
	curBytes   int64
	curFile    *os.File
	paths      []string
}

// NewSplitVolumeWriter creates an io.WriteCloser that rotates volume files every limitBytes.
func NewSplitVolumeWriter(basePath string, limitBytes int64) (*SplitVolumeWriter, error) {
	if limitBytes <= 0 {
		return nil, fmt.Errorf("vfs: split volume size must be positive")
	}
	w := &SplitVolumeWriter{
		basePath:   basePath,
		limitBytes: limitBytes,
	}
	if err := w.rotate(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *SplitVolumeWriter) rotate() error {
	if w.curFile != nil {
		if err := w.curFile.Close(); err != nil {
			return err
		}
	}
	w.volIndex++
	partPath := fmt.Sprintf("%s.%03d", w.basePath, w.volIndex)
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	w.curFile = f
	w.curBytes = 0
	w.paths = append(w.paths, partPath)
	return nil
}

func (w *SplitVolumeWriter) Write(p []byte) (int, error) {
	var written int
	for len(p) > 0 {
		rem := w.limitBytes - w.curBytes
		if rem <= 0 {
			if err := w.rotate(); err != nil {
				return written, err
			}
			rem = w.limitBytes
		}
		chunk := p
		if int64(len(chunk)) > rem {
			chunk = p[:rem]
		}
		n, err := w.curFile.Write(chunk)
		written += n
		w.curBytes += int64(n)
		p = p[n:]
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func (w *SplitVolumeWriter) Close() error {
	if w.curFile == nil {
		return nil
	}
	err := w.curFile.Close()
	w.curFile = nil
	return err
}

// CreatedVolumes returns all volume paths generated so far.
func (w *SplitVolumeWriter) CreatedVolumes() []string {
	return append([]string(nil), w.paths...)
}
