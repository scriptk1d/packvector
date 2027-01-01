// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin && !windows

package vfs

func detectSystemMemory() (totalRAM, availRAM uint64) {
	return 0, 0
}
