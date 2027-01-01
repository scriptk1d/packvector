// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"io"
	"os"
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

// SparseExtent describes a contiguous non-hole data range within a sparse file.
type SparseExtent struct {
	Offset int64
	Length int64
}

// FastReaderAt extends io.ReaderAt with lifecycle management and optional zero-copy slice access.
type FastReaderAt interface {
	io.ReaderAt
	io.Closer
	// BytesAt returns a zero-copy read-only slice for [off, off+length) when backed by a full memory mapping.
	// Callers must NOT mutate the returned slice and must NOT retain it after Close().
	BytesAt(off, length int64) ([]byte, bool)
}

// underlyingFileProvider is an optional interface implemented by file-backed readers.
type underlyingFileProvider interface {
	UnderlyingFile() *os.File
}

// ReadBytesZeroCopy returns a read-only byte slice for [off, off+length).
// When r implements FastReaderAt and is backed by a full memory mapping, it returns a
// zero-copy, zero-allocation slice directly into the mapped page cache. Otherwise it
// allocates a buffer and reads via ReadAt. Callers must NOT mutate the returned slice.
func ReadBytesZeroCopy(r io.ReaderAt, off, length int64) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	if fr, ok := r.(FastReaderAt); ok {
		if data, ok := fr.BytesAt(off, length); ok {
			return data, nil
		}
	}
	buf := make([]byte, length)
	n, err := r.ReadAt(buf, off)
	if err != nil {
		if err == io.EOF && int64(n) == length {
			return buf, nil
		}
		return nil, err
	}
	if int64(n) < length {
		return nil, io.ErrUnexpectedEOF
	}
	return buf, nil
}

// FastCopySpan copies length bytes from src at offset off into dst using the fastest
// available mechanism:
//  1. Zero-copy mmap slice write (when src implements FastReaderAt with BytesAt)
//  2. Kernel-space copy_file_range (when both src and dst are backed by *os.File on Linux)
//  3. Pooled RAM-scaled streaming buffer fallback
func FastCopySpan(dst io.Writer, src io.ReaderAt, off, length int64) (int64, error) {
	if length <= 0 {
		return 0, nil
	}
	if fr, ok := src.(FastReaderAt); ok {
		if data, ok := fr.BytesAt(off, length); ok {
			const writeChunk = 4 << 20
			var total int64
			for len(data) > 0 {
				take := len(data)
				if take > writeChunk {
					take = writeChunk
				}
				nw, err := dst.Write(data[:take])
				total += int64(nw)
				if err != nil {
					return total, err
				}
				if nw != take {
					return total, io.ErrShortWrite
				}
				data = data[take:]
			}
			return total, nil
		}
	}
	if dstFile, ok := dst.(*os.File); ok {
		var srcFile *os.File
		if f, ok := src.(*os.File); ok {
			srcFile = f
		} else if p, ok := src.(underlyingFileProvider); ok {
			srcFile = p.UnderlyingFile()
		}
		if srcFile != nil {
			if n, ok := CopyFileRangeAt(dstFile, srcFile, off, length); ok && n == length {
				return n, nil
			}
		}
	}

	buf := GetLargeBuf()
	defer PutLargeBuf(buf)
	var total int64
	rem := length
	for rem > 0 {
		toRead := len(buf)
		if rem < int64(toRead) {
			toRead = int(rem)
		}
		nr, rErr := src.ReadAt(buf[:toRead], off)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			total += int64(nw)
			if wErr != nil {
				return total, wErr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
			off += int64(nr)
			rem -= int64(nr)
		}
		if rErr != nil {
			if rErr == io.EOF && rem == 0 {
				break
			}
			return total, rErr
		}
		if nr == 0 {
			return total, io.ErrUnexpectedEOF
		}
	}
	return total, nil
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
