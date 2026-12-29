// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"debug/pe"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func TestWindowsPEAndPOSIXSFXCreation(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcFile := filepath.Join(tmp, "payload.txt")
	if err := os.WriteFile(srcFile, []byte("self-extracting verified payload\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Windows PE32+ (.exe) SFX stub validation via stdlib debug/pe + ZIP VFS extraction.
	exePath := filepath.Join(tmp, "installer.exe")
	res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: exePath,
		CreateSFX:  true,
		SFXTarget:  "windows",
		SFXBanner:  "PackVector Windows SFX Test",
		Inputs:     []string{srcFile},
		WriteOpts:  vfs.WriteOptions{CodecID: "deflate", Level: 6},
	})
	if err != nil || res.EntriesCount != 1 {
		t.Fatalf("ExecutePack Windows PE SFX: err=%v res=%+v", err, res)
	}

	rawPE, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	peFile, err := pe.NewFile(bytes.NewReader(rawPE))
	if err != nil {
		t.Fatalf("generated PE SFX failed debug/pe validation: %v", err)
	}
	defer peFile.Close()
	if peFile.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("unexpected PE machine: 0x%x", peFile.Machine)
	}
	syms, err := peFile.ImportedSymbols()
	if err != nil || len(syms) < 4 {
		t.Fatalf("expected valid KERNEL32 import table symbols, got len=%d err=%v (%v)", len(syms), err, syms)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, exePath, nil); err != nil {
		t.Fatalf("OpenRootFile PE SFX: %v", err)
	}
	info, ok := sess.InspectPhysicalInfo(false)
	if !ok || !info.IsSFX || info.FormatID != "ZIP" {
		t.Fatalf("expected SFX ZIP inspection metadata, got ok=%v info=%+v", ok, info)
	}
	if e, ok := sess.FindEntryByPath("payload.txt"); !ok || e.UncompressedSize != 33 {
		t.Fatalf("missing payload.txt inside PE SFX: ok=%v entry=%+v", ok, e)
	}

	// 2. POSIX Shell SFX (.sh) verification (both inspection & execution in temp dir).
	shPath := filepath.Join(tmp, "bundle.sh")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: shPath,
		CreateSFX:  true,
		SFXTarget:  "posix",
		SFXBanner:  "POSIX SFX Banner",
		Inputs:     []string{srcFile},
		WriteOpts:  vfs.WriteOptions{CodecID: "deflate", Level: 5},
	}); err != nil {
		t.Fatalf("ExecutePack POSIX SFX: %v", err)
	}

	extractDir := filepath.Join(tmp, "extracted_sh")
	cmd := exec.Command("sh", shPath, "--dir", extractDir)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("executing POSIX SFX failed: %v\noutput: %s", runErr, string(out))
	}
	if !bytes.Contains(out, []byte("POSIX SFX Banner")) {
		t.Fatalf("expected SFX banner in stdout, got %q", string(out))
	}
	gotData, err := os.ReadFile(filepath.Join(extractDir, "payload.txt"))
	if err != nil || string(gotData) != "self-extracting verified payload\n" {
		t.Fatalf("POSIX SFX extracted content mismatch: err=%v data=%q", err, string(gotData))
	}
}
