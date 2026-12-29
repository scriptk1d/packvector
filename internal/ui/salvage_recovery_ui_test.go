// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/scriptk1d/packvector/internal/ui"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func TestSalvageModalScanAndRecoveryModalPAR2Flow(t *testing.T) {
	tmp := t.TempDir()

	// Build a valid ZIP and truncate its Central Directory / EOCD completely to force Salvage scan.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, err := zw.Create("docs/important.txt")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("salvaged document content preserved in local header")
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := zipBuf.Bytes()
	cdOff := bytes.Index(raw, []byte{'P', 'K', 0x01, 0x02})
	if cdOff <= 30 {
		t.Fatalf("unexpected CD offset %d", cdOff)
	}
	damagedZip := filepath.Join(tmp, "truncated.zip")
	if err := os.WriteFile(damagedZip, raw[:cdOff], 0o644); err != nil {
		t.Fatal(err)
	}

	wb := ui.NewWorkbench("", ui.ViewBrowser)
	defer wb.Session.Close()

	wb.OpenSalvageModal(damagedZip)
	entries := wb.SalvageEntries.Peek()
	if len(entries) != 1 || entries[0].Path != "docs/important.txt" {
		t.Fatalf("expected 1 salvaged entry docs/important.txt, got %+v (status=%q)", entries, wb.SalvageStatus.Peek())
	}

	// Verify PAR 2.0 mode inside RecoveryModal creates, verifies, and repairs damaged archive.
	cleanZip := filepath.Join(tmp, "clean.zip")
	if err := os.WriteFile(cleanZip, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := wb.Session.OpenRootFile(t.Context(), cleanZip, nil); err != nil {
		t.Fatal(err)
	}
	wb.OpenRecoveryModal()
	wb.RecoveryUsePAR2.Set(true)
	wb.TriggerCreateRecoveryRecord()
	if st := wb.RecoveryStatus.Peek(); st != "healthy" {
		t.Fatalf("expected healthy PAR2 status after create, got %q (%s)", st, wb.RecoverySummary.Peek())
	}

	// Flip a byte inside clean.zip and verify + repair via PAR 2.0 modal triggers.
	corrupt := append([]byte(nil), raw...)
	corrupt[10] ^= 0xFF
	if err := os.WriteFile(cleanZip, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	wb.TriggerVerifyRecoveryRecord()
	if st := wb.RecoveryStatus.Peek(); st != "repairable" || !wb.RecoveryCanRepair.Peek() {
		t.Fatalf("expected repairable PAR2 status, got %q canRepair=%v (%s)", st, wb.RecoveryCanRepair.Peek(), wb.RecoverySummary.Peek())
	}
	wb.TriggerRepairWithRecoveryRecord()
	repaired, err := os.ReadFile(cleanZip)
	if err != nil || !bytes.Equal(repaired, raw) {
		t.Fatalf("PAR2 repair through UI Workbench did not restore byte-for-byte archive: err=%v status=%q summary=%q", err, wb.RecoveryStatus.Peek(), wb.RecoverySummary.Peek())
	}
}
