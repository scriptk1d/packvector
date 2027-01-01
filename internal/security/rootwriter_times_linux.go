// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package security

import (
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// setFileModTime sets atime and mtime directly on an open file descriptor via futimens
// (SYS_UTIMENSAT with NULL pathname), avoiding a second path walk and openat/close round-trip.
func setFileModTime(f *os.File, mtime time.Time) bool {
	if f == nil || mtime.IsZero() {
		return false
	}
	ts := unix.NsecToTimespec(mtime.UnixNano())
	times := [2]unix.Timespec{ts, ts}
	rawConn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	_ = rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			unix.SYS_UTIMENSAT,
			fd,
			0,
			uintptr(unsafe.Pointer(&times[0])),
			0,
			0,
			0,
		)
		ok = errno == 0
	})
	return ok
}
