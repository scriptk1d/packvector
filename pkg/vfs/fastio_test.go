// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestComputeIOBudgetScaling(t *testing.T) {
	low := ComputeIOBudget(2<<30, 1<<30)
	if low.MmapMaxBytes != 256<<20 || low.WriteBufBytes != 1<<20 || low.MmapWindowBytes != 64<<20 {
		t.Fatalf("unexpected low-RAM budget: %+v", low)
	}
	mid := ComputeIOBudget(16<<30, 8<<30)
	if mid.MmapMaxBytes != 2<<30 || mid.WriteBufBytes != 4<<20 || mid.MmapWindowBytes != 128<<20 || mid.LargeBufBytes != 2<<20 {
		t.Fatalf("unexpected mid-RAM budget: %+v", mid)
	}
	high := ComputeIOBudget(64<<30, 32<<30)
	if high.MmapMaxBytes != 2<<30 || high.WriteBufBytes != 8<<20 || high.LargeBufBytes != 4<<20 || high.SpoolMemBytes != 128<<20 {
		t.Fatalf("unexpected high-RAM budget: %+v", high)
	}
	cur := CurrentIOBudget()
	if cur.TotalRAM == 0 || cur.MmapMaxBytes < 64<<20 || cur.WriteBufBytes < 1<<20 {
		t.Fatalf("unexpected CurrentIOBudget: %+v", cur)
	}
}

func TestFastReaderAtFullAndSlidingWindowMmap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.bin")
	payload := make([]byte, 2<<20+137)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xFF)
	}
	if err := os.WriteFile(path, payload, 0o644); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	// 1. Full-file mmap mode
	f1, err := os.Open(path)
	if err != nil {
		t.Fatalf("open f1: %v", err)
	}
	fr1, err := OpenFastReaderAtWithBudget(f1, int64(len(payload)), 8<<20, 256<<10)
	if err != nil {
		t.Fatalf("OpenFastReaderAt full failed: %v", err)
	}
	buf := make([]byte, 4096)
	for _, off := range []int64{0, 4095, 1 << 20, int64(len(payload)) - 100} {
		n, rErr := fr1.ReadAt(buf, off)
		want := payload[off:min(off+4096, int64(len(payload)))]
		if n != len(want) || !bytes.Equal(buf[:n], want) {
			t.Fatalf("full mmap ReadAt(%d) mismatch: n=%d err=%v", off, n, rErr)
		}
		if off+4096 > int64(len(payload)) && rErr != io.EOF {
			t.Fatalf("expected io.EOF at tail, got %v", rErr)
		}
	}
	if raw, ok := fr1.BytesAt(12345, 512); !ok || !bytes.Equal(raw, payload[12345:12345+512]) {
		t.Fatalf("full mmap BytesAt failed or mismatch: ok=%v", ok)
	}
	if err := fr1.Close(); err != nil {
		t.Fatalf("full mmap Close failed: %v", err)
	}
	// Double close is idempotent.
	if err := fr1.Close(); err != nil {
		t.Fatalf("full mmap second Close failed: %v", err)
	}

	// 2. Sliding-window mmap mode (force maxFullMmap=128KiB, window=256KiB on 2MiB file) + concurrent readers
	f2, err := os.Open(path)
	if err != nil {
		t.Fatalf("open f2: %v", err)
	}
	fr2, err := OpenFastReaderAtWithBudget(f2, int64(len(payload)), 128<<10, 256<<10)
	if err != nil {
		t.Fatalf("OpenFastReaderAt window failed: %v", err)
	}
	if _, ok := fr2.BytesAt(0, 64); ok {
		t.Fatal("sliding-window mmap must not expose raw BytesAt slices")
	}

	var wg sync.WaitGroup
	offsets := []int64{0, 128 << 10, 256<<10 - 17, 700 << 10, 1500 << 10, int64(len(payload)) - 50}
	for g := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			local := make([]byte, 1024)
			for i := range 24 {
				off := offsets[(i+worker)%len(offsets)]
				n, rErr := fr2.ReadAt(local, off)
				want := payload[off:min(off+1024, int64(len(payload)))]
				if n != len(want) || !bytes.Equal(local[:n], want) {
					t.Errorf("window ReadAt(%d) mismatch: n=%d err=%v", off, n, rErr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if err := fr2.Close(); err != nil {
		t.Fatalf("window Close failed: %v", err)
	}
}

func TestOSIOHintsPreallocateAndCopyFileRange(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.bin")
	dstPath := filepath.Join(dir, "dst.bin")
	payload := bytes.Repeat([]byte("PACKVECTOR-FASTIO-ZERO-COPY-"), 4096) // ~112 KiB
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}

	srcF, err := os.Open(srcPath)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	defer srcF.Close()
	AdviseSequential(srcF, 0, int64(len(payload)))
	AdviseRandom(srcF)

	dstF, err := os.Create(dstPath)
	if err != nil {
		t.Fatalf("create dst: %v", err)
	}
	if err := PreallocateFile(dstF, int64(len(payload))); err != nil {
		t.Fatalf("PreallocateFile failed: %v", err)
	}
	if n, ok := CopyFileRange(dstF, srcF, int64(len(payload))); ok {
		if n != int64(len(payload)) {
			t.Fatalf("CopyFileRange wrote %d, want %d", n, len(payload))
		}
		_ = dstF.Close()
		got, err := os.ReadFile(dstPath)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("CopyFileRange payload mismatch: err=%v len=%d", err, len(got))
		}
	} else {
		_ = dstF.Close()
	}
	AdviseDontNeed(srcF, 0, int64(len(payload)))
}

func BenchmarkReaderAt_OSFile_vs_FastMmap(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "bench.bin")
	const size = 16 << 20
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i * 13)
	}
	if err := os.WriteFile(path, payload, 0o644); err != nil {
		b.Fatal(err)
	}

	// Simulate metadata/central-directory/small-entry random 64-byte reads.
	offsets := make([]int64, 1024)
	for i := range offsets {
		offsets[i] = int64((i * 15973) % (size - 64))
	}

	b.Run("OSFile_ReadAt_64B", func(b *testing.B) {
		f, err := os.Open(path)
		if err != nil {
			b.Fatal(err)
		}
		defer f.Close()
		var buf [64]byte
		b.SetBytes(64)
		b.ResetTimer()
		for i := range b.N {
			if _, err := f.ReadAt(buf[:], offsets[i&1023]); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("FastMmap_ReadAt_64B", func(b *testing.B) {
		f, err := os.Open(path)
		if err != nil {
			b.Fatal(err)
		}
		fr, err := OpenFastReaderAt(f, size)
		if err != nil {
			b.Fatal(err)
		}
		defer fr.Close()
		var buf [64]byte
		b.SetBytes(64)
		b.ResetTimer()
		for i := range b.N {
			if _, err := fr.ReadAt(buf[:], offsets[i&1023]); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("FastMmap_BytesAt_ZeroCopy_64B", func(b *testing.B) {
		f, err := os.Open(path)
		if err != nil {
			b.Fatal(err)
		}
		fr, err := OpenFastReaderAt(f, size)
		if err != nil {
			b.Fatal(err)
		}
		defer fr.Close()
		var acc byte
		b.SetBytes(64)
		b.ResetTimer()
		for i := range b.N {
			sl, ok := fr.BytesAt(offsets[i&1023], 64)
			if !ok {
				b.Fatal("expected BytesAt ok")
			}
			acc ^= sl[0]
		}
		_ = acc
	})
}
