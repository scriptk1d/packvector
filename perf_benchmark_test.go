// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package packvector_test

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestMeasureThroughputProfile(t *testing.T) {
	if os.Getenv("PV_PERF_MEASURE") == "" {
		t.Skip("set PV_PERF_MEASURE=1 to print throughput profile")
	}

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "dataset")

	// Build a realistic mixed workload: 4,000 small files (like a rootfs/node_modules) + 16 x 2 MiB binary/text blobs (~48 MiB total)
	rng := rand.New(rand.NewPCG(42, 99))
	baseChunk := make([]byte, 64<<10)
	for i := range baseChunk {
		baseChunk[i] = byte('a' + (i+rng.IntN(7))%26)
	}

	for d := range 40 {
		dirPath := filepath.Join(srcDir, fmt.Sprintf("pkg_%02d/sub", d))
		if err := os.MkdirAll(dirPath, 0o755); err != nil {
			t.Fatal(err)
		}
		for f := range 100 {
			sz := 512 + ((d*100+f)*37)%4096
			if err := os.WriteFile(filepath.Join(dirPath, fmt.Sprintf("file_%03d.go", f)), baseChunk[:sz], 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	blobDir := filepath.Join(srcDir, "blobs")
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}
	largeBlob := bytes.Repeat(baseChunk, 32) // 2 MiB
	for b := range 16 {
		if err := os.WriteFile(filepath.Join(blobDir, fmt.Sprintf("asset_%02d.bin", b)), largeBlob, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name   string
		ext    string
		format string
		codec  string
		level  int
	}{
		{"tar (store)", ".tar", "tar", "", 0},
		{"tar.zst (lvl 3)", ".tar.zst", "tar", "zstd", 3},
		{"tar.gz (pgzip)", ".tar.gz", "tar", "gzip", 5},
		{"tar.xz (parallel)", ".tar.xz", "tar", "xz", 5},
		{"zip (deflate)", ".zip", "zip", "deflate", 5},
		{"zip (zstd)", "-zstd.zip", "zip", "zstd", 3},
	}

	ctx := context.Background()
	for _, tc := range cases {
		arcPath := filepath.Join(tmp, "out"+tc.ext)

		tPack := time.Now()
		res, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: arcPath,
			FormatID:   tc.format,
			Inputs:     []string{srcDir},
			WriteOpts: vfs.WriteOptions{
				CodecID: tc.codec,
				Level:   tc.level,
			},
		})
		packDur := time.Since(tPack)
		if err != nil {
			t.Fatalf("pack %s: %v", tc.name, err)
		}

		tOpen := time.Now()
		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
			t.Fatalf("open %s: %v", tc.name, err)
		}
		openDur := time.Since(tOpen)

		var progressCalls atomic.Int64
		extDir := filepath.Join(tmp, "ext_"+tc.format+"_"+tc.codec)
		tExt := time.Now()
		_, err = sess.ExtractActive(ctx, extDir, false, nil, security.RootWriterOptions{
			OnProgress: func(_, _ int64) {
				progressCalls.Add(1)
			},
		})
		extDur := time.Since(tExt)
		sess.Close()
		if err != nil {
			t.Fatalf("extract %s: %v", tc.name, err)
		}

		rawMB := float64(res.RawBytes) / (1024.0 * 1024.0)
		t.Logf("%-18s | Files=%d (%.1f MiB) | PACK=%7v (%6.1f MB/s) | OPEN=%7v | EXTRACT=%7v (%6.1f MB/s) | ProgressCallbacks=%d",
			tc.name, res.EntriesCount, rawMB,
			packDur.Round(time.Millisecond), rawMB/packDur.Seconds(),
			openDur.Round(time.Millisecond),
			extDur.Round(time.Millisecond), rawMB/extDur.Seconds(),
			progressCalls.Load(),
		)
	}
}

func TestHighFileCountParallelZipAndTarNoDeadlockRegression(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "many")
	for d := range 30 {
		sub := filepath.Join(srcDir, fmt.Sprintf("dir_%02d", d))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		for f := range 100 {
			if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f_%03d.txt", f)), []byte("packvector high throughput parallel payload\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	ctx := t.Context()
	for _, ext := range []string{".zip", ".tar", ".tar.zst"} {
		arcPath := filepath.Join(tmp, "many"+ext)
		start := time.Now()
		if _, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: arcPath,
			Inputs:     []string{srcDir},
		}); err != nil {
			t.Fatalf("pack 3000 files %s: %v", ext, err)
		}
		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
			sess.Close()
			t.Fatalf("open 3000 files %s: %v", ext, err)
		}
		// Verify parallel integrity test, parallel audit, and parallel extraction on 3,000+ files
		if res, err := sess.TestActiveIntegrity(ctx, nil, nil); err != nil || len(res.FailedEntries) > 0 {
			sess.Close()
			t.Fatalf("integrity 3000 files %s: %+v err=%v", ext, res, err)
		}
		if _, err := sess.RunDeepSecurityAudit(ctx, 3000, nil); err != nil {
			sess.Close()
			t.Fatalf("deep audit 3000 files %s: %v", ext, err)
		}
		if _, err := sess.ExtractActive(ctx, filepath.Join(tmp, "out"+ext), false, nil, security.RootWriterOptions{FastOverwrite: true}); err != nil {
			sess.Close()
			t.Fatalf("extract 3000 files %s: %v", ext, err)
		}
		sess.Close()
		maxLifecycle := 8 * time.Second
		if runtime.GOOS == "windows" {
			maxLifecycle = 20 * time.Second
		}
		if elapsed := time.Since(start); elapsed > maxLifecycle {
			t.Fatalf("3000-file full lifecycle for %s took too long: %s", ext, elapsed)
		}
	}
}

func TestMeasureZipRawCopyMutationProfile(t *testing.T) {
	if os.Getenv("PV_PERF_MEASURE") == "" {
		t.Skip("set PV_PERF_MEASURE=1 to print raw-copy mutation profile")
	}

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "dataset")
	rng := rand.New(rand.NewPCG(42, 99))
	chunk := make([]byte, 64<<10)
	for i := range chunk {
		chunk[i] = byte('a' + (i+rng.IntN(13))%26)
	}
	for d := range 40 {
		dirPath := filepath.Join(srcDir, fmt.Sprintf("pkg_%02d/sub", d))
		if err := os.MkdirAll(dirPath, 0o755); err != nil {
			t.Fatal(err)
		}
		for f := range 100 {
			sz := 512 + ((d*100+f)*37)%4096
			if err := os.WriteFile(filepath.Join(dirPath, fmt.Sprintf("file_%03d.go", f)), chunk[:sz], 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	bigFile := filepath.Join(srcDir, "payload_32m.bin")
	if err := os.WriteFile(bigFile, bytes.Repeat(chunk, 512), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	for _, encrypted := range []bool{false, true} {
		label := "Plain .zip (RawCopy)"
		wOpts := vfs.WriteOptions{CodecID: "deflate", Level: 5}
		if encrypted {
			label = "AES-256 .zip (RawCopy)"
			wOpts.Encryption = vfs.EncryptAES256
			wOpts.Password = []byte("secret123")
		}
		arcPath := filepath.Join(tmp, fmt.Sprintf("mut_%v.zip", encrypted))
		tPack := time.Now()
		res, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: arcPath,
			Inputs:     []string{srcDir},
			WriteOpts:  wOpts,
		})
		packDur := time.Since(tPack)
		if err != nil {
			t.Fatal(err)
		}

		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
			sess.Close()
			t.Fatal(err)
		}
		tRen := time.Now()
		if _, err := sess.RenamePathInActive(ctx, "dataset/payload_32m.bin", "renamed_32m.bin", nil, nil); err != nil {
			sess.Close()
			t.Fatal(err)
		}
		renDur := time.Since(tRen)

		tDel := time.Now()
		if _, err := sess.DeletePathsFromActive(ctx, []string{"dataset/renamed_32m.bin"}, nil, nil); err != nil {
			sess.Close()
			t.Fatal(err)
		}
		delDur := time.Since(tDel)
		sess.Close()

		rawMB := float64(res.RawBytes) / (1024.0 * 1024.0)
		t.Logf("%-24s | Entries=%d (%.1f MiB) | Pack=%v | RawCopy Rename=%v | RawCopy Delete=%v",
			label, res.EntriesCount, rawMB, packDur.Round(time.Millisecond), renDur.Round(time.Millisecond), delDur.Round(time.Millisecond))
	}
}
