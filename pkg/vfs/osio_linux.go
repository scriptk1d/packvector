// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package vfs

import (
	"io"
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

// CopyFileRangeAt performs a kernel-space zero-copy transfer starting at an explicit source
// offset without mutating src's current file offset.
func CopyFileRangeAt(dst, src *os.File, srcOff, length int64) (int64, bool) {
	if dst == nil || src == nil || srcOff < 0 || length <= 0 {
		return 0, false
	}
	off := srcOff
	var total int64
	rem := length
	for rem > 0 {
		chunk := int(min(rem, 1<<30))
		n, err := unix.CopyFileRange(int(src.Fd()), &off, int(dst.Fd()), nil, chunk, 0)
		if err != nil {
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

// CloneFile attempts an O(1) copy-on-write reflink clone via Linux FICLONE ioctl.
// Returns true on filesystems that support reflinks (Btrfs, XFS, bcachefs), false otherwise.
func CloneFile(dst, src *os.File) bool {
	if dst == nil || src == nil {
		return false
	}
	return unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())) == nil
}

// CloneFileRange attempts an O(1) copy-on-write range reflink via Linux FICLONERANGE ioctl.
func CloneFileRange(dst, src *os.File, srcOff, dstOff, length int64) bool {
	if dst == nil || src == nil || srcOff < 0 || dstOff < 0 || length <= 0 {
		return false
	}
	params := &unix.FileCloneRange{
		Src_fd:      int64(src.Fd()),
		Src_offset:  uint64(srcOff),
		Src_length:  uint64(length),
		Dest_offset: uint64(dstOff),
	}
	return unix.IoctlFileCloneRange(int(dst.Fd()), params) == nil
}

// ScanSparseExtents uses Linux SEEK_DATA/SEEK_HOLE to enumerate non-hole data extents
// in O(extents) time, enabling sparse files and disk images to skip zero regions completely.
func ScanSparseExtents(f *os.File, size int64) ([]SparseExtent, bool) {
	if f == nil || size <= 0 {
		return nil, false
	}
	fd := int(f.Fd())
	origOff, err := unix.Seek(fd, 0, io.SeekCurrent)
	if err != nil {
		return nil, false
	}
	defer func() {
		_, _ = unix.Seek(fd, origOff, io.SeekStart)
	}()

	var extents []SparseExtent
	var off int64
	for off < size {
		dataOff, err := unix.Seek(fd, off, unix.SEEK_DATA)
		if err != nil {
			if err == unix.ENXIO {
				// Remaining tail is all hole.
				break
			}
			return nil, false
		}
		if dataOff >= size {
			break
		}
		holeOff, err := unix.Seek(fd, dataOff, unix.SEEK_HOLE)
		if err != nil {
			return nil, false
		}
		if holeOff > size {
			holeOff = size
		}
		if holeOff > dataOff {
			extents = append(extents, SparseExtent{
				Offset: dataOff,
				Length: holeOff - dataOff,
			})
		}
		if holeOff <= dataOff {
			break
		}
		off = holeOff
	}
	return extents, true
}
