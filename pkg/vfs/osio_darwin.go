// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package vfs

import (
	"os"

	"golang.org/x/sys/unix"
)

// AdviseSequential enables Darwin kernel read-ahead hints on the open file descriptor.
func AdviseSequential(f *os.File, _, _ int64) {
	if f == nil {
		return
	}
	_, _ = unix.FcntlInt(f.Fd(), unix.F_RDAHEAD, 1)
}

// AdviseRandom disables speculative sequential read-ahead on Darwin.
func AdviseRandom(f *os.File) {
	if f == nil {
		return
	}
	_, _ = unix.FcntlInt(f.Fd(), unix.F_RDAHEAD, 0)
}

// AdviseDontNeed is a no-op on Darwin.
func AdviseDontNeed(_ *os.File, _, _ int64) {}

// PreallocateFile is a safe best-effort no-op on Darwin.
func PreallocateFile(_ *os.File, _ int64) error { return nil }

// CopyFileRange falls back to user-space copy on Darwin.
func CopyFileRange(_, _ *os.File, _ int64) (int64, bool) { return 0, false }

// CopyFileRangeAt falls back to user-space copy on Darwin.
func CopyFileRangeAt(_, _ *os.File, _, _ int64) (int64, bool) { return 0, false }

// CloneFile is a no-op fallback on Darwin fd-level API.
func CloneFile(_, _ *os.File) bool { return false }

// CloneFileRange is a no-op fallback on Darwin.
func CloneFileRange(_, _ *os.File, _, _, _ int64) bool { return false }

// ScanSparseExtents falls back to full-file scanning on Darwin.
func ScanSparseExtents(_ *os.File, _ int64) ([]SparseExtent, bool) { return nil, false }
