// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"io"
	"sync"
)

// IOBudget describes host-RAM-adaptive buffer, spool, and memory-mapping budgets.
type IOBudget struct {
	TotalRAM        uint64
	AvailRAM        uint64
	MmapMaxBytes    int64 // Max file size eligible for full-file read-only mmap
	MmapWindowBytes int64 // Sliding mmap window size for archives larger than MmapMaxBytes
	WriteBufBytes   int   // Output bufio buffer size for packing archives
	LargeBufBytes   int   // Large streaming copy buffer size
	SpoolMemBytes   int64 // In-memory spool threshold before spilling to temp disk
}

// FastReaderAt extends io.ReaderAt with lifecycle management and optional zero-copy slice access.
type FastReaderAt interface {
	io.ReaderAt
	io.Closer
	// BytesAt returns a zero-copy read-only slice for [off, off+length) when backed by a full memory mapping.
	// Callers must NOT mutate the returned slice and must NOT retain it after Close().
	BytesAt(off, length int64) ([]byte, bool)
}

// ComputeIOBudget derives conservative, high-throughput I/O budgets from total and available host RAM.
func ComputeIOBudget(totalRAM, availRAM uint64) IOBudget {
	if totalRAM == 0 {
		totalRAM = 4 << 30 // 4 GiB safe fallback
	}
	if availRAM == 0 || availRAM > totalRAM {
		availRAM = totalRAM / 2
	}

	// Full-file mmap budget: up to 25% of available RAM, clamped to [64 MiB, 2 GiB].
	mmapMax := int64(availRAM / 4)
	const minMmap int64 = 64 << 20
	const maxMmap int64 = 2 << 30
	if mmapMax < minMmap {
		mmapMax = minMmap
	}
	if mmapMax > maxMmap {
		mmapMax = maxMmap
	}

	// Sliding window for huge multi-GB archives: 64 MiB on <= 8 GiB hosts, 128 MiB on > 8 GiB hosts.
	windowBytes := int64(64 << 20)
	if availRAM >= 8<<30 {
		windowBytes = 128 << 20
	}

	// Output bufio buffer: scales 1 MiB -> 4 MiB -> 8 MiB with available RAM.
	writeBuf := 1 << 20
	largeBuf := LargeBufSize
	spoolMem := int64(32 << 20)
	switch {
	case availRAM >= 16<<30:
		writeBuf = 8 << 20
		largeBuf = 4 << 20
		spoolMem = 128 << 20
	case availRAM >= 4<<30:
		writeBuf = 4 << 20
		largeBuf = 2 << 20
		spoolMem = 64 << 20
	}

	return IOBudget{
		TotalRAM:        totalRAM,
		AvailRAM:        availRAM,
		MmapMaxBytes:    mmapMax,
		MmapWindowBytes: windowBytes,
		WriteBufBytes:   writeBuf,
		LargeBufBytes:   largeBuf,
		SpoolMemBytes:   spoolMem,
	}
}

var (
	cachedBudgetOnce sync.Once
	cachedBudget     IOBudget
)

// CurrentIOBudget returns the host-RAM-adaptive I/O budget probed once at process startup.
func CurrentIOBudget() IOBudget {
	cachedBudgetOnce.Do(func() {
		total, avail := detectSystemMemory()
		cachedBudget = ComputeIOBudget(total, avail)
	})
	return cachedBudget
}
