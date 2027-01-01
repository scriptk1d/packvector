// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package vfs

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestBatchFileIO_IOUringWriteAndReadBatch(t *testing.T) {
	ring, err := NewBatchFileIO(64)
	if err != nil {
		t.Fatalf("NewBatchFileIO: %v", err)
	}
	defer ring.Close()

	dir := t.TempDir()
	const fileCount = 96 // Exceeds single 64-entry SQ ring to test multi-batch chunking.
	files := make([]*os.File, fileCount)
	payloads := make([][]byte, fileCount)
	writeOps := make([]BatchWriteOp, fileCount)

	for i := range fileCount {
		p := filepath.Join(dir, fmt.Sprintf("f_%03d.bin", i))
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		files[i] = f
		data := bytes.Repeat([]byte{byte(i + 1)}, 4096)
		payloads[i] = data
		writeOps[i] = BatchWriteOp{Fd: int(f.Fd()), Data: data, Offset: 0}
	}

	if err := ring.WriteFilesBatch(writeOps); err != nil {
		t.Fatalf("WriteFilesBatch: %v", err)
	}

	readOps := make([]BatchReadOp, fileCount)
	for i := range fileCount {
		readOps[i] = BatchReadOp{
			Fd:     int(files[i].Fd()),
			Buf:    make([]byte, 4096),
			Offset: 0,
		}
	}
	if err := ring.ReadRangesBatch(readOps); err != nil {
		t.Fatalf("ReadRangesBatch: %v", err)
	}
	for i := range fileCount {
		if readOps[i].N != 4096 || !bytes.Equal(readOps[i].Buf, payloads[i]) {
			t.Fatalf("file %d readback mismatch: n=%d", i, readOps[i].N)
		}
	}
	t.Logf("BatchFileIO UsingIOUring=%v (96x4KiB write+read verified)", ring.UsingIOUring())
}

func BenchmarkBatchFileIO_IOUring_vs_StandardSyscall_64x4KiB(b *testing.B) {
	ring, err := NewBatchFileIO(64)
	if err != nil {
		b.Fatal(err)
	}
	defer ring.Close()

	dir := b.TempDir()
	const nFiles = 64
	const blockSize = 4096
	files := make([]*os.File, nFiles)
	writeOps := make([]BatchWriteOp, nFiles)
	readOps := make([]BatchReadOp, nFiles)
	payload := bytes.Repeat([]byte("P"), blockSize)

	for i := range nFiles {
		f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("b_%02d.bin", i)), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if err != nil {
			b.Fatal(err)
		}
		defer f.Close()
		files[i] = f
		writeOps[i] = BatchWriteOp{Fd: int(f.Fd()), Data: payload, Offset: 0}
		readOps[i] = BatchReadOp{Fd: int(f.Fd()), Buf: make([]byte, blockSize), Offset: 0}
	}
	if err := ring.WriteFilesBatch(writeOps); err != nil {
		b.Fatal(err)
	}

	b.Run("Standard_Pread_64x4KiB", func(b *testing.B) {
		b.SetBytes(nFiles * blockSize)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for j := range nFiles {
				_, _ = files[j].ReadAt(readOps[j].Buf, 0)
			}
		}
	})

	b.Run("IOUring_BatchRead_64x4KiB", func(b *testing.B) {
		if !ring.UsingIOUring() {
			b.Skip("io_uring unavailable in this environment")
		}
		b.SetBytes(nFiles * blockSize)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := ring.ReadRangesBatch(readOps); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Standard_Pwrite_64x4KiB", func(b *testing.B) {
		b.SetBytes(nFiles * blockSize)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for j := range nFiles {
				_, _ = files[j].WriteAt(payload, 0)
			}
		}
	})

	b.Run("IOUring_BatchWrite_64x4KiB", func(b *testing.B) {
		if !ring.UsingIOUring() {
			b.Skip("io_uring unavailable in this environment")
		}
		b.SetBytes(nFiles * blockSize)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := ring.WriteFilesBatch(writeOps); err != nil {
				b.Fatal(err)
			}
		}
	})
}
