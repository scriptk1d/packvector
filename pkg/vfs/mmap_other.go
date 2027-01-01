// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !unix && !windows

package vfs

import (
	"errors"
	"os"
	"sync/atomic"
)

func OpenFastReaderAt(f *os.File, size int64) (FastReaderAt, error) {
	b := CurrentIOBudget()
	return OpenFastReaderAtWithBudget(f, size, b.MmapMaxBytes, b.MmapWindowBytes)
}

func OpenFastReaderAtWithBudget(f *os.File, _, _, _ int64) (FastReaderAt, error) {
	if f == nil {
		return nil, errors.New("vfs: nil file")
	}
	return &fileFallbackReaderAt{f: f}, nil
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
