// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package recovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateVerifyAndRepairCorruptedArchive(t *testing.T) {
	tmp := t.TempDir()
	origPath := filepath.Join(tmp, "payload.tar.zst")
	recPath := origPath + ".pvrec"

	// 2.5 MiB pseudo-random payload (realistic incompressible archive bytes).
	origData := make([]byte, (2<<20)+512<<10+123)
	if _, err := rand.Read(origData); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(origPath, origData, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ctx := context.Background()
	prot, err := Create(ctx, origPath, recPath, CreateOptions{RedundancyPercent: 15})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if prot.ParityShards < 4 {
		t.Fatalf("expected >=4 parity shards, got %d", prot.ParityShards)
	}
	t.Logf("Protected %.2f MiB (%d+%d shards, SIMD=%s) in %s",
		float64(len(origData))/(1<<20), prot.DataShards, prot.ParityShards, prot.SIMDUsed, prot.Elapsed)

	// Clean verification
	vClean, err := Verify(ctx, origPath, recPath)
	if err != nil {
		t.Fatalf("Verify clean: %v", err)
	}
	if len(vClean.DamagedData) != 0 || !vClean.Repairable {
		t.Fatalf("expected clean healthy archive, got %+v", vClean)
	}

	// Corrupt 3 distinct shards + truncate tail slightly!
	corrupted := bytes.Clone(origData)
	// Smash shard 0
	for i := 0; i < 4096; i++ {
		corrupted[i] ^= 0xFF
	}
	// Zero out shard 5
	off5 := int(prot.ShardSize) * 5
	for i := 0; i < 8192 && off5+i < len(corrupted); i++ {
		corrupted[off5+i] = 0
	}
	// Truncate last 10 KiB (damages final shard)
	corrupted = corrupted[:len(corrupted)-10240]

	if err := os.WriteFile(origPath, corrupted, 0o644); err != nil {
		t.Fatalf("write corrupted: %v", err)
	}

	vBad, err := Verify(ctx, origPath, recPath)
	if err != nil {
		t.Fatalf("Verify damaged: %v", err)
	}
	if len(vBad.DamagedData) != 3 || !vBad.Repairable {
		t.Fatalf("expected 3 damaged repairable shards, got damaged=%v repairable=%v", vBad.DamagedData, vBad.Repairable)
	}

	repairedPath := filepath.Join(tmp, "repaired.tar.zst")
	rep, err := Repair(ctx, origPath, recPath, repairedPath)
	if err != nil {
		t.Fatalf("Repair: %v", err)
	}
	if rep.RecoveredCount != 3 {
		t.Fatalf("expected 3 recovered shards, got %d", rep.RecoveredCount)
	}
	got, err := os.ReadFile(repairedPath)
	if err != nil {
		t.Fatalf("ReadFile repaired: %v", err)
	}
	if !bytes.Equal(got, origData) {
		t.Fatalf("repaired bytes differ from original!")
	}
	t.Logf("Repaired %d corrupted/truncated shards (SIMD=%s) in %s", rep.RecoveredCount, rep.SIMDUsed, rep.Elapsed)
}

func TestRepairFailsWhenBeyondParityBudget(t *testing.T) {
	tmp := t.TempDir()
	origPath := filepath.Join(tmp, "small.bin")
	recPath := origPath + ".pvrec"

	origData := make([]byte, 128<<10)
	_, _ = rand.Read(origData)
	_ = os.WriteFile(origPath, origData, 0o644)

	ctx := context.Background()
	prot, err := Create(ctx, origPath, recPath, CreateOptions{RedundancyPercent: 10})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Wipe the entire archive (all K shards damaged > M parity)
	_ = os.WriteFile(origPath, make([]byte, len(origData)), 0o644)
	if _, err := Repair(ctx, origPath, recPath, origPath+".fixed"); err == nil {
		t.Fatalf("expected ErrTooManyDamaged for K=%d M=%d all-wiped", prot.DataShards, prot.ParityShards)
	}
}

func BenchmarkRecoveryCreate_8MiB(b *testing.B) {
	tmp := b.TempDir()
	origPath := filepath.Join(tmp, "bench.bin")
	recPath := origPath + ".pvrec"
	data := make([]byte, 8<<20)
	_, _ = rand.Read(data)
	_ = os.WriteFile(origPath, data, 0o644)

	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		if _, err := Create(context.Background(), origPath, recPath, CreateOptions{RedundancyPercent: 10}); err != nil {
			b.Fatal(err)
		}
	}
}
