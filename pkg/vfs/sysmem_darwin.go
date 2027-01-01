// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package vfs

import "golang.org/x/sys/unix"

func detectSystemMemory() (totalRAM, availRAM uint64) {
	if v, err := unix.SysctlUint64("hw.memsize"); err == nil && v > 0 {
		return v, v / 2
	}
	return 0, 0
}
