// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package recovery

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPAR2CreateVerifyAndRepair(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	fileA := filepath.Join(tmp, "payload.bin")
	fileB := filepath.Join(tmp, "notes.txt")
	origA := bytes.Repeat([]byte("PACKVECTOR-PAR2-DATA-BLOCK-0123456789ABCDEF\n"), 900)
	origB := []byte("secondary archive member protected by PAR 2.0 GF(2^16) parity slices\n")
	if err := os.WriteFile(fileA, origA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, origB, 0o644); err != nil {
		t.Fatal(err)
	}

	idxPath := filepath.Join(tmp, "backup.par2")
	rep, err := CreatePAR2(ctx, []string{fileA, fileB}, idxPath, PAR2Options{
		RedundancyPercent: 25,
		SliceSize:         1024,
	})
	if err != nil {
		t.Fatalf("CreatePAR2: %v", err)
	}
	if rep.DataSlices < 30 || rep.ParitySlices < 8 || len(rep.VolumePaths) == 0 {
		t.Fatalf("unexpected PAR2 create report: %+v", rep)
	}

	// Verify healthy dataset.
	vRep, err := VerifyPAR2(ctx, idxPath)
	if err != nil {
		t.Fatalf("VerifyPAR2 healthy: %v", err)
	}
	if vRep.HealthySlices != vRep.TotalDataSlices || vRep.NeededRecovery != 0 {
		t.Fatalf("expected all slices healthy, got %+v", vRep)
	}

	// Corrupt multiple non-adjacent slices of fileA and delete fileB completely!
	corrupted := append([]byte(nil), origA...)
	corrupted[100] ^= 0xAA
	corrupted[4200] ^= 0x55
	corrupted[9500] ^= 0xFF
	if err := os.WriteFile(fileA, corrupted, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(fileB); err != nil {
		t.Fatal(err)
	}

	vDamaged, err := VerifyPAR2(ctx, idxPath)
	if err != nil {
		t.Fatalf("VerifyPAR2 damaged: %v", err)
	}
	if !vDamaged.Repairable || vDamaged.NeededRecovery != 4 || len(vDamaged.MissingFiles) != 1 {
		t.Fatalf("expected repairable 4 missing slices, got %+v", vDamaged)
	}

	rRep, err := RepairPAR2(ctx, idxPath)
	if err != nil {
		t.Fatalf("RepairPAR2: %v", err)
	}
	if rRep.RecoveredSlices != 4 || len(rRep.RepairedFiles) != 2 {
		t.Fatalf("unexpected PAR2 repair report: %+v", rRep)
	}

	gotA, err := os.ReadFile(fileA)
	if err != nil || !bytes.Equal(gotA, origA) {
		t.Fatalf("repaired fileA mismatch: err=%v len=%d/%d", err, len(gotA), len(origA))
	}
	gotB, err := os.ReadFile(fileB)
	if err != nil || !bytes.Equal(gotB, origB) {
		t.Fatalf("repaired fileB mismatch: err=%v", err)
	}

	vAfter, err := VerifyPAR2(ctx, idxPath)
	if err != nil || vAfter.HealthySlices != vAfter.TotalDataSlices || vAfter.NeededRecovery != 0 {
		t.Fatalf("expected 100%% healthy after repair, got err=%v rep=%+v", err, vAfter)
	}
}
