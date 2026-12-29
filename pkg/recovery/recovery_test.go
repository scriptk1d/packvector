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

func TestInPlaceRepairWithoutFullCopyAndSmallEdgeFiles(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Test tiny edge file sizes (0, 37, 100 bytes) against strict parseHeader geometry bounds.
	for _, sz := range []int{0, 37, 100} {
		p := filepath.Join(tmp, filepath.Base(tmp)+"_tiny_"+string(rune('a'+sz%26)))
		orig := make([]byte, sz)
		_, _ = rand.Read(orig)
		if err := os.WriteFile(p, orig, 0o644); err != nil {
			t.Fatalf("write tiny %d: %v", sz, err)
		}
		if _, err := Create(ctx, p, p+".pvrec", CreateOptions{RedundancyPercent: 50}); err != nil {
			t.Fatalf("Create tiny %d: %v", sz, err)
		}
		vr, err := Verify(ctx, p, p+".pvrec")
		if err != nil || !vr.Repairable || len(vr.DamagedData) != 0 {
			t.Fatalf("Verify tiny %d failed: rep=%+v err=%v", sz, vr, err)
		}
	}

	// 2. Test in-place repair (outputPath == archivePath) preserving the file in place
	// even when damaged shards are corrupted AND extra trailing garbage was appended.
	arcPath := filepath.Join(tmp, "inplace.tar.zst")
	recPath := arcPath + ".pvrec"
	origData := make([]byte, 1<<20+777)
	if _, err := rand.Read(origData); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(arcPath, origData, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	prot, err := Create(ctx, arcPath, recPath, CreateOptions{RedundancyPercent: 25})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	stBefore, err := os.Stat(arcPath)
	if err != nil {
		t.Fatalf("Stat before: %v", err)
	}

	mutated := bytes.Clone(origData)
	// Corrupt shard 1 and shard 3, plus append 4096 bytes of trailing garbage so size > OriginalSize.
	for i := 0; i < 1024; i++ {
		mutated[int(prot.ShardSize)+i] ^= 0xAA
		mutated[int(prot.ShardSize)*3+i] ^= 0x55
	}
	mutated = append(mutated, bytes.Repeat([]byte{0xEE}, 4096)...)
	if err := os.WriteFile(arcPath, mutated, 0o644); err != nil {
		t.Fatalf("WriteFile mutated: %v", err)
	}
	stMut, _ := os.Stat(arcPath)

	rep, err := Repair(ctx, arcPath, recPath, arcPath)
	if err != nil {
		t.Fatalf("in-place Repair: %v", err)
	}
	if rep.RecoveredCount != 2 {
		t.Fatalf("expected 2 recovered shards, got %d", rep.RecoveredCount)
	}

	stAfter, err := os.Stat(arcPath)
	if err != nil {
		t.Fatalf("Stat after: %v", err)
	}
	if !os.SameFile(stMut, stAfter) {
		t.Fatalf("expected in-place repair to patch existing inode without 2x temp copy (before=%v, mut=%v, after=%v)",
			stBefore.Name(), stMut.Name(), stAfter.Name())
	}

	got, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatalf("ReadFile after in-place repair: %v", err)
	}
	if !bytes.Equal(got, origData) {
		t.Fatalf("in-place repaired content mismatch")
	}
}

func TestForgedHeaderDiskBombRejectionAndLargeGeometry(t *testing.T) {
	// Verify >1 GiB geometry scales k to maxDataShards (200) and supports multi-TB archives.
	kLarge, _, shardLarge := chooseGeometry(800<<30, 10) // 800 GiB archive (> 640 GiB)
	if kLarge != maxDataShards {
		t.Fatalf("expected k=%d for 800 GiB archive, got %d", maxDataShards, kLarge)
	}
	if shardLarge > maxShardBytes {
		t.Fatalf("expected shardSize <= maxShardBytes, got %d", shardLarge)
	}

	// Craft a forged disk-bomb header claiming origSize = 1 TiB on k=4, shardSize=4096.
	hashes := make([][32]byte, 5)
	bomb1 := marshalHeader(recordHeader{
		Version:      recVersion,
		DataShards:   4,
		ParityShards: 1,
		OriginalSize: 1 << 40, // 1 TiB disk bomb!
		ShardSize:    4096,
		ShardHashes:  hashes,
	})
	if _, err := parseHeader(bytes.NewReader(bomb1)); err == nil {
		t.Fatalf("expected parseHeader to reject 1 TiB disk-bomb header")
	}

	// Craft an under-filled forged header where origSize <= (k-1)*shardSize (4 shards of 4096, origSize=4096).
	bomb2 := marshalHeader(recordHeader{
		Version:      recVersion,
		DataShards:   4,
		ParityShards: 1,
		OriginalSize: 4096,
		ShardSize:    4096,
		ShardHashes:  hashes,
	})
	if _, err := parseHeader(bytes.NewReader(bomb2)); err == nil {
		t.Fatalf("expected parseHeader to reject origSize <= (k-1)*shardSize")
	}

	// Verify > 4 GiB shardSize (e.g. 8 GiB shard for 1.6 TiB archive) is accepted by parseHeader,
	// while > 64 GiB shardSize is rejected.
	bigHashes := make([][32]byte, 3)
	valid8GiB := marshalHeader(recordHeader{
		Version:      recVersion,
		DataShards:   2,
		ParityShards: 1,
		OriginalSize: 15 << 30,
		ShardSize:    8 << 30,
		ShardHashes:  bigHashes,
	})
	if _, err := parseHeader(bytes.NewReader(valid8GiB)); err != nil {
		t.Fatalf("expected 8 GiB shardSize to be valid, got: %v", err)
	}

	tooHugeShard := marshalHeader(recordHeader{
		Version:      recVersion,
		DataShards:   2,
		ParityShards: 1,
		OriginalSize: 200 << 30,
		ShardSize:    128 << 30,
		ShardHashes:  bigHashes,
	})
	if _, err := parseHeader(bytes.NewReader(tooHugeShard)); err == nil {
		t.Fatalf("expected >64 GiB shardSize to be rejected")
	}
}

func TestMultiVolumePVREVDeletedAndCorruptedVolumeReconstruction(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Create 5 split archive volumes: .001..004 are 320 KiB each, .005 is an unaligned 137,777-byte tail.
	sizes := []int{320 << 10, 320 << 10, 320 << 10, 320 << 10, 137777}
	volPaths := make([]string, len(sizes))
	origVols := make([][]byte, len(sizes))

	for i, sz := range sizes {
		vp := filepath.Join(tmp, "archive.tar.zst.00"+string(rune('1'+i)))
		buf := make([]byte, sz)
		if _, err := rand.Read(buf); err != nil {
			t.Fatalf("rand.Read vol %d: %v", i, err)
		}
		if err := os.WriteFile(vp, buf, 0o644); err != nil {
			t.Fatalf("WriteFile vol %d: %v", i, err)
		}
		volPaths[i] = vp
		origVols[i] = buf
	}

	prot, err := CreateVolumeSet(ctx, volPaths, "", VolumeOptions{RecoveryVolumes: 2})
	if err != nil {
		t.Fatalf("CreateVolumeSet: %v", err)
	}
	if len(prot.RecoveryPaths) != 2 {
		t.Fatalf("expected 2 .pvrev files, got %v", prot.RecoveryPaths)
	}
	if filepath.Base(prot.RecoveryPaths[0]) != "archive.tar.zst.r01.pvrev" ||
		filepath.Base(prot.RecoveryPaths[1]) != "archive.tar.zst.r02.pvrev" {
		t.Fatalf("unexpected recovery filenames: %v", prot.RecoveryPaths)
	}

	// Clean verification
	vClean, err := VerifyVolumeSet(ctx, volPaths[0])
	if err != nil {
		t.Fatalf("VerifyVolumeSet clean: %v", err)
	}
	if vClean.HealthyData != 5 || vClean.HealthyRecovery != 2 || !vClean.Repairable {
		t.Fatalf("expected 5+2 healthy volumes, got %+v", vClean)
	}

	// Completely DELETE .001 from disk AND CORRUPT .003!
	if err := os.Remove(volPaths[0]); err != nil {
		t.Fatalf("Remove .001: %v", err)
	}
	corrupt3 := bytes.Clone(origVols[2])
	for i := 0; i < 16384; i++ {
		corrupt3[i+4096] ^= 0xFF
	}
	if err := os.WriteFile(volPaths[2], corrupt3[:len(corrupt3)-555], 0o644); err != nil {
		t.Fatalf("corrupt .003: %v", err)
	}

	// DiscoverRecoveryVolumes must succeed whether given .002, deleted .001, or .r01.pvrev!
	for _, probe := range []string{volPaths[1], volPaths[0], prot.RecoveryPaths[0]} {
		revs, dErr := DiscoverRecoveryVolumes(probe)
		if dErr != nil || len(revs) != 2 {
			t.Fatalf("DiscoverRecoveryVolumes(%s): got %v err=%v", filepath.Base(probe), revs, dErr)
		}
	}

	// VerifyVolumeSet passing surviving .002 (while .001 is deleted!)
	vDamaged, err := VerifyVolumeSet(ctx, volPaths[1])
	if err != nil {
		t.Fatalf("VerifyVolumeSet damaged: %v", err)
	}
	if vDamaged.HealthyData != 3 || len(vDamaged.MissingData) != 1 || vDamaged.MissingData[0] != 0 ||
		len(vDamaged.DamagedData) != 2 || !vDamaged.Repairable {
		t.Fatalf("unexpected damaged verify report: %+v", vDamaged)
	}

	// RepairVolumeSet passing archive.tar.zst.r01.pvrev while .001 is missing and .003 is corrupted!
	rep, err := RepairVolumeSet(ctx, prot.RecoveryPaths[0], 0)
	if err != nil {
		t.Fatalf("RepairVolumeSet: %v", err)
	}
	if rep.RecoveredCount != 2 {
		t.Fatalf("expected 2 reconstructed volumes, got %d", rep.RecoveredCount)
	}

	// Confirm all 5 data volumes on disk now match their original bytes & exact lengths!
	for i, vp := range volPaths {
		got, rErr := os.ReadFile(vp)
		if rErr != nil {
			t.Fatalf("ReadFile reconstructed vol %d: %v", i, rErr)
		}
		if !bytes.Equal(got, origVols[i]) {
			t.Fatalf("reconstructed volume %s differs from original!", filepath.Base(vp))
		}
	}

	// Reject path-traversal basenames in forged PVREV001 headers.
	badHdr := marshalRevHeader(revHeader{
		Version:     revVersion,
		ParityIndex: 0,
		DataCount:   1,
		ParityCount: 1,
		ShardSize:   64,
		VolumeNames: []string{"../pwned"},
		VolumeSizes: []int64{32},
		ShardHashes: make([][32]byte, 2),
	})
	if _, err := parseRevHeader(bytes.NewReader(badHdr)); err == nil {
		t.Fatalf("expected parseRevHeader to reject path-traversal volume name")
	}
}
