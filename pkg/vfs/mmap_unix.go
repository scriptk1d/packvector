// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build unix

package vfs

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// OpenFastReaderAt wraps an open regular file in a host-RAM-adaptive memory-mapped ReaderAt.
// Small/medium files (<= IOBudget.MmapMaxBytes) are fully mapped for zero-syscall ReadAt & BytesAt;
// huge multi-GB files use a thread-safe sliding mmap window with automatic eviction.
// Close() unmaps any active mapping and closes f.
func OpenFastReaderAt(f *os.File, size int64) (FastReaderAt, error) {
	b := CurrentIOBudget()
	return OpenFastReaderAtWithBudget(f, size, b.MmapMaxBytes, b.MmapWindowBytes)
}

// OpenFastReaderAtWithBudget allows callers/tests to specify explicit full-mmap and window thresholds.
func OpenFastReaderAtWithBudget(f *os.File, size, maxFullMmap, windowBytes int64) (FastReaderAt, error) {
	if f == nil {
		return nil, errors.New("vfs: nil file")
	}
	if size <= 0 {
		return &fileFallbackReaderAt{f: f}, nil
	}

	// Full-file read-only mapping when file fits within RAM budget.
	if maxFullMmap > 0 && size <= maxFullMmap && size <= int64(int(^uint(0)>>1)) {
		data, err := unix.Mmap(int(f.Fd()), 0, int(size), unix.PROT_READ, unix.MAP_SHARED)
		if err == nil {
			// Hint sequential prefetch for smaller archives; leave large ones demand-paged.
			if size <= 64<<20 {
				_ = unix.Madvise(data, unix.MADV_WILLNEED)
			}
			return &fullMmapReaderAt{
				f:    f,
				data: data,
				size: size,
			}, nil
		}
	}

	// Sliding-window mmap for huge archives exceeding maxFullMmap.
	pageSize := int64(os.Getpagesize())
	if pageSize <= 0 {
		pageSize = 4096
	}
	if windowBytes < pageSize {
		windowBytes = 64 << 20
	}
	windowBytes = (windowBytes / pageSize) * pageSize
	if windowBytes > size {
		windowBytes = size
	}
	if windowBytes > 0 && windowBytes <= int64(int(^uint(0)>>1)) {
		AdviseSequential(f, 0, 0)
		return &windowMmapReaderAt{
			f:           f,
			size:        size,
			windowBytes: windowBytes,
			pageSize:    pageSize,
		}, nil
	}

	AdviseSequential(f, 0, 0)
	return &fileFallbackReaderAt{f: f}, nil
}

type fileFallbackReaderAt struct {
	f      *os.File
	closed atomic.Bool
}

func (r *fileFallbackReaderAt) ReadAt(p []byte, off int64) (int, error) {
	return r.f.ReadAt(p, off)
}

func (r *fileFallbackReaderAt) BytesAt(_, _ int64) ([]byte, bool) {
	return nil, false
}

func (r *fileFallbackReaderAt) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	return r.f.Close()
}

type fullMmapReaderAt struct {
	mu     sync.RWMutex
	f      *os.File
	data   []byte
	size   int64
	closed bool
}

func (m *fullMmapReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("vfs: negative ReadAt offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return 0, os.ErrClosed
	}
	if off >= m.size {
		m.mu.RUnlock()
		return 0, io.EOF
	}
	n := copy(p, m.data[off:])
	m.mu.RUnlock()
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *fullMmapReaderAt) BytesAt(off, length int64) ([]byte, bool) {
	if off < 0 || length < 0 {
		return nil, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed || off+length > m.size {
		return nil, false
	}
	return m.data[off : off+length], true
}

func (m *fullMmapReaderAt) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	data := m.data
	m.data = nil
	f := m.f
	m.mu.Unlock()

	var firstErr error
	if data != nil {
		if err := unix.Munmap(data); err != nil {
			firstErr = err
		}
	}
	if f != nil {
		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type windowMmapReaderAt struct {
	mu          sync.RWMutex
	f           *os.File
	size        int64
	windowBytes int64
	pageSize    int64
	winOff      int64
	winData     []byte
	closed      bool
}

func (w *windowMmapReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("vfs: negative ReadAt offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= w.size {
		return 0, io.EOF
	}
	want := len(p)
	eof := false
	if off+int64(want) > w.size {
		want = int(w.size - off)
		eof = true
	}

	// Fast path: read fits completely within currently mapped window (shared read lock, 0 syscalls).
	w.mu.RLock()
	if w.closed {
		w.mu.RUnlock()
		return 0, os.ErrClosed
	}
	if w.winData != nil && off >= w.winOff && off+int64(want) <= w.winOff+int64(len(w.winData)) {
		rel := off - w.winOff
		n := copy(p[:want], w.winData[rel:rel+int64(want)])
		w.mu.RUnlock()
		if eof {
			return n, io.EOF
		}
		return n, nil
	}
	w.mu.RUnlock()

	// Oversized read larger than half a window: bypass window thrash and pread directly.
	if int64(want) > w.windowBytes/2 {
		return w.f.ReadAt(p, off)
	}

	// Slow path: slide page-aligned window to cover [off, off+want).
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return 0, os.ErrClosed
	}
	// Re-check in case another goroutine already slid the window for us.
	if w.winData != nil && off >= w.winOff && off+int64(want) <= w.winOff+int64(len(w.winData)) {
		rel := off - w.winOff
		n := copy(p[:want], w.winData[rel:rel+int64(want)])
		w.mu.Unlock()
		if eof {
			return n, io.EOF
		}
		return n, nil
	}

	if w.winData != nil {
		_ = unix.Madvise(w.winData, unix.MADV_DONTNEED)
		_ = unix.Munmap(w.winData)
		w.winData = nil
	}

	alignedOff := (off / w.pageSize) * w.pageSize
	mapLen := min(w.windowBytes, w.size-alignedOff)
	mapped, err := unix.Mmap(int(w.f.Fd()), alignedOff, int(mapLen), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		w.mu.Unlock()
		return w.f.ReadAt(p, off)
	}
	w.winOff = alignedOff
	w.winData = mapped
	rel := off - alignedOff
	if rel+int64(want) <= int64(len(mapped)) {
		n := copy(p[:want], mapped[rel:rel+int64(want)])
		w.mu.Unlock()
		if eof {
			return n, io.EOF
		}
		return n, nil
	}
	w.mu.Unlock()
	return w.f.ReadAt(p, off)
}

func (w *windowMmapReaderAt) BytesAt(_, _ int64) ([]byte, bool) {
	// Sliding window may be unmapped on subsequent reads, so never hand out raw slices.
	return nil, false
}

func (w *windowMmapReaderAt) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	data := w.winData
	w.winData = nil
	f := w.f
	w.mu.Unlock()

	var firstErr error
	if data != nil {
		if err := unix.Munmap(data); err != nil {
			firstErr = err
		}
	}
	if f != nil {
		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (r *fileFallbackReaderAt) UnderlyingFile() *os.File { return r.f }
func (m *fullMmapReaderAt) UnderlyingFile() *os.File     { return m.f }
func (w *windowMmapReaderAt) UnderlyingFile() *os.File   { return w.f }
