// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package vfs

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func detectSystemMemory() (totalRAM, availRAM uint64) {
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				totalRAM = parseMeminfoKB(line) * 1024
			} else if strings.HasPrefix(line, "MemAvailable:") {
				availRAM = parseMeminfoKB(line) * 1024
			}
			if totalRAM > 0 && availRAM > 0 {
				return totalRAM, availRAM
			}
		}
	}
	var si unix.Sysinfo_t
	if err := unix.Sysinfo(&si); err == nil {
		unit := uint64(si.Unit)
		if unit == 0 {
			unit = 1
		}
		totalRAM = uint64(si.Totalram) * unit
		availRAM = (uint64(si.Freeram) + uint64(si.Bufferram)) * unit
	}
	return totalRAM, availRAM
}

func parseMeminfoKB(line string) uint64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	v, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return v
}
