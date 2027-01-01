// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"io"
	"os"
)

// SparseFileReader streams a sparse *os.File while synthesizing zero-filled hole regions
// directly in user space via clear() (compiled to SIMD memclr) instead of issuing kernel
// read() syscalls over holes. For files >= 16 MiB it also hints FADV_DONTNEED on Close
// so archiving huge images does not evict the host page cache.
type SparseFileReader struct {
	f       *os.File
	size    int64
	extents []SparseExtent
	extIdx  int
	pos     int64
	closed  bool
}

// NewSparseFileReader wraps f using pre-scanned non-hole data extents from ScanSparseExtents.
// Callers retain ownership via Close() on the returned reader.
func NewSparseFileReader(f *os.File, size int64, extents []SparseExtent) *SparseFileReader {
	return &SparseFileReader{
		f:       f,
		size:    size,
		extents: extents,
	}
}

func (s *SparseFileReader) Read(p []byte) (int, error) {
	if s.closed {
		return 0, os.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if s.pos >= s.size {
		return 0, io.EOF
	}

	// Advance past any extents already completely consumed.
	for s.extIdx < len(s.extents) && s.pos >= s.extents[s.extIdx].Offset+s.extents[s.extIdx].Length {
		s.extIdx++
	}

	remFile := s.size - s.pos
	want := int64(len(p))
	if want > remFile {
		want = remFile
	}

	// Trailing hole after last data extent: zero-fill in user space with 0 syscalls.
	if s.extIdx >= len(s.extents) {
		clear(p[:want])
		s.pos += want
		return int(want), nil
	}

	ext := s.extents[s.extIdx]
	// Hole before the next data extent: zero-fill in user space with 0 syscalls.
	if s.pos < ext.Offset {
		holeLen := ext.Offset - s.pos
		if want > holeLen {
			want = holeLen
		}
		clear(p[:want])
		s.pos += want
		return int(want), nil
	}

	// Inside a real data extent: read directly via ReadAt so the OS fd offset is never disturbed.
	extRem := (ext.Offset + ext.Length) - s.pos
	if want > extRem {
		want = extRem
	}
	n, err := s.f.ReadAt(p[:want], s.pos)
	s.pos += int64(n)
	if err == io.EOF && s.pos < s.size {
		// Short read before logical EOF (e.g. concurrent truncation or unaligned tail): zero-pad remainder.
		if int64(n) < want {
			clear(p[n:want])
			s.pos += want - int64(n)
			return int(want), nil
		}
		return n, nil
	}
	return n, err
}

func (s *SparseFileReader) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.size >= 16<<20 {
		AdviseDontNeed(s.f, 0, s.size)
	}
	return s.f.Close()
}

// DontNeedFileCloser wraps an *os.File so large sequential reads (>= 16 MiB) release
// consumed page-cache pages via AdviseDontNeed upon Close, preventing page-cache thrashing.
type DontNeedFileCloser struct {
	*os.File
	size   int64
	closed bool
}

// NewDontNeedFileCloser wraps f to hint AdviseDontNeed on Close when size >= 16 MiB.
func NewDontNeedFileCloser(f *os.File, size int64) io.ReadCloser {
	if f == nil || size < 16<<20 {
		return f
	}
	return &DontNeedFileCloser{File: f, size: size}
}

func (d *DontNeedFileCloser) Close() error {
	if d.closed {
		return nil
	}
	d.closed = true
	AdviseDontNeed(d.File, 0, d.size)
	return d.File.Close()
}

// OpenOptimizedPackInput opens a regular file for packing with:
//   - Sparse zero-hole skipping via SEEK_DATA/SEEK_HOLE for sparse files >= 1 MiB
//   - Sequential readahead hints (FADV_SEQUENTIAL + FADV_WILLNEED / F_RDAHEAD) for dense files >= 256 KiB
//   - Automatic FADV_DONTNEED page-cache release on Close for large files >= 16 MiB
func OpenOptimizedPackInput(diskPath string) (io.ReadCloser, error) {
	f, err := os.Open(diskPath)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return f, nil
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	sz := st.Size()
	if sz >= 1<<20 {
		if extents, ok := ScanSparseExtents(f, sz); ok {
			var dataBytes int64
			for _, e := range extents {
				dataBytes += e.Length
			}
			// Use SparseFileReader whenever at least 25% of the file is zero holes.
			if dataBytes < sz-(sz/4) {
				return NewSparseFileReader(f, sz, extents), nil
			}
		}
	}
	if sz >= 256<<10 {
		AdviseSequential(f, 0, sz)
	}
	return NewDontNeedFileCloser(f, sz), nil
}
