// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package vfs

import (
	"os"

	"golang.org/x/sys/unix"
)

// AdviseSequential informs the Linux page cache to aggressively prefetch sequential reads.
func AdviseSequential(f *os.File, off, length int64) {
	if f == nil {
		return
	}
	fd := int(f.Fd())
	_ = unix.Fadvise(fd, off, length, unix.FADV_SEQUENTIAL)
	if length > 0 && length <= 64<<20 {
		_ = unix.Fadvise(fd, off, length, unix.FADV_WILLNEED)
	}
}

// AdviseRandom informs the Linux page cache to disable speculative sequential readahead.
func AdviseRandom(f *os.File) {
	if f == nil {
		return
	}
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_RANDOM)
}

// AdviseDontNeed releases already-consumed file pages from the OS page cache.
func AdviseDontNeed(f *os.File, off, length int64) {
	if f == nil || length <= 0 {
		return
	}
	_ = unix.Fadvise(int(f.Fd()), off, length, unix.FADV_DONTNEED)
}

// PreallocateFile reserves contiguous filesystem extents without changing logical file size.
func PreallocateFile(f *os.File, size int64) error {
	if f == nil || size < 64<<10 {
		return nil
	}
	// FALLOC_FL_KEEP_SIZE preallocates extents while keeping EOF at 0 until bytes are written.
	err := unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, size)
	if err == unix.EOPNOTSUPP || err == unix.ENOSYS || err == unix.EINVAL {
		return nil
	}
	return err
}

// CopyFileRange performs a kernel-space zero-copy transfer between two regular files.
func CopyFileRange(dst, src *os.File, length int64) (int64, bool) {
	if dst == nil || src == nil || length <= 0 {
		return 0, false
	}
	var total int64
	rem := length
	for rem > 0 {
		chunk := int(min(rem, 1<<30))
		n, err := unix.CopyFileRange(int(src.Fd()), nil, int(dst.Fd()), nil, chunk, 0)
		if err != nil {
			if total == 0 {
				return 0, false
			}
			return total, false
		}
		if n == 0 {
			break
		}
		total += int64(n)
		rem -= int64(n)
	}
	return total, true
}
