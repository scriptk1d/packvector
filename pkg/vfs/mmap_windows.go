// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package vfs

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// OpenFastReaderAt wraps an open regular file on Windows using CreateFileMapping + MapViewOfFile
// for files within the host-RAM mmap budget, falling back cleanly to *os.File for huge files.
func OpenFastReaderAt(f *os.File, size int64) (FastReaderAt, error) {
	b := CurrentIOBudget()
	return OpenFastReaderAtWithBudget(f, size, b.MmapMaxBytes, b.MmapWindowBytes)
}

func OpenFastReaderAtWithBudget(f *os.File, size, maxFullMmap, _ int64) (FastReaderAt, error) {
	if f == nil {
		return nil, errors.New("vfs: nil file")
	}
	if size <= 0 || maxFullMmap <= 0 || size > maxFullMmap || size > int64(int(^uint(0)>>1)) {
		return &fileFallbackReaderAt{f: f}, nil
	}
	hMap, err := windows.CreateFileMapping(windows.Handle(f.Fd()), nil, windows.PAGE_READONLY, uint32(size>>32), uint32(size), nil)
	if err != nil {
		return &fileFallbackReaderAt{f: f}, nil
	}
	addr, err := windows.MapViewOfFile(hMap, windows.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil {
		_ = windows.CloseHandle(hMap)
		return &fileFallbackReaderAt{f: f}, nil
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(addr)), int(size))
	return &winMmapReaderAt{
		f:    f,
		hMap: hMap,
		addr: addr,
		data: data,
		size: size,
	}, nil
}

type fileFallbackReaderAt struct {
	f      *os.File
	closed atomic.Bool
}

func (r *fileFallbackReaderAt) ReadAt(p []byte, off int64) (int, error) { return r.f.ReadAt(p, off) }
func (r *fileFallbackReaderAt) BytesAt(_, _ int64) ([]byte, bool)       { return nil, false }
func (r *fileFallbackReaderAt) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	return r.f.Close()
}

type winMmapReaderAt struct {
	mu     sync.RWMutex
	f      *os.File
	hMap   windows.Handle
	addr   uintptr
	data   []byte
	size   int64
	closed bool
}

func (m *winMmapReaderAt) ReadAt(p []byte, off int64) (int, error) {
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

func (m *winMmapReaderAt) BytesAt(off, length int64) ([]byte, bool) {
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

func (m *winMmapReaderAt) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	addr := m.addr
	hMap := m.hMap
	m.data = nil
	f := m.f
	m.mu.Unlock()

	var firstErr error
	if addr != 0 {
		if err := windows.UnmapViewOfFile(addr); err != nil {
			firstErr = err
		}
	}
	if hMap != 0 {
		if err := windows.CloseHandle(hMap); err != nil && firstErr == nil {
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
