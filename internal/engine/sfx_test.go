// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"debug/pe"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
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

func TestSevenZipWindowsPEAndPOSIXSFXCreation(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcFile := filepath.Join(tmp, "payload7z.txt")
	const wantBody = "sevenzip-sfx-verified-payload-12345\n"
	if err := os.WriteFile(srcFile, []byte(wantBody), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Windows PE32+ 7z SFX (.exe)
	exePath := filepath.Join(tmp, "installer7z.exe")
	res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: exePath,
		FormatID:   "7z",
		CreateSFX:  true,
		SFXTarget:  "windows",
		SFXBanner:  "PackVector 7z Win SFX",
		Inputs:     []string{srcFile},
		WriteOpts:  vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: true},
	})
	if err != nil || res.EntriesCount != 1 {
		t.Fatalf("ExecutePack 7z Windows PE SFX: err=%v res=%+v", err, res)
	}

	rawPE, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	peFile, err := pe.NewFile(bytes.NewReader(rawPE))
	if err != nil {
		t.Fatalf("generated 7z PE SFX failed debug/pe validation: %v", err)
	}
	defer peFile.Close()
	if peFile.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("unexpected 7z PE machine: 0x%x", peFile.Machine)
	}
	syms, err := peFile.ImportedSymbols()
	if err != nil || len(syms) < 4 {
		t.Fatalf("expected valid KERNEL32 import symbols in 7z PE SFX, got len=%d err=%v", len(syms), err)
	}

	sessWin := engine.NewSession()
	defer sessWin.Close()
	if err := sessWin.OpenRootFile(ctx, exePath, nil); err != nil {
		t.Fatalf("OpenRootFile 7z PE SFX: %v", err)
	}
	infoWin, ok := sessWin.InspectPhysicalInfo(false)
	if !ok || !infoWin.IsSFX || infoWin.FormatID != "7Z" {
		t.Fatalf("expected SFX 7Z metadata, got ok=%v info=%+v", ok, infoWin)
	}
	tiWin, err := sessWin.TestActiveIntegrity(ctx, nil, nil)
	if err != nil || len(tiWin.FailedEntries) > 0 || tiWin.TestedFiles != 1 {
		t.Fatalf("TestActiveIntegrity 7z PE SFX failed: err=%v ti=%+v", err, tiWin)
	}

	// 2. POSIX 7z SFX (.7z.sh) inferred from filename without explicit FormatID
	shPath := filepath.Join(tmp, "bundle.7z.sh")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: shPath,
		CreateSFX:  true,
		SFXTarget:  "posix",
		SFXBanner:  "7z POSIX Banner",
		Inputs:     []string{srcFile},
		WriteOpts:  vfs.WriteOptions{CodecID: "lzma2", Level: 5},
	}); err != nil {
		t.Fatalf("ExecutePack 7z POSIX SFX: %v", err)
	}

	rawSH, err := os.ReadFile(shPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawSH, []byte("# PACKVECTOR_7Z_PAYLOAD_BELOW")) {
		t.Fatalf("expected 7z SFX marker in %s", shPath)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(shPath)
		if err != nil || st.Mode().Perm()&0o111 == 0 {
			t.Fatalf("expected executable permissions on 7z POSIX SFX, got mode=%v err=%v", st.Mode(), err)
		}
	}

	sessSH := engine.NewSession()
	defer sessSH.Close()
	if err := sessSH.OpenRootFile(ctx, shPath, nil); err != nil {
		t.Fatalf("OpenRootFile 7z POSIX SFX: %v", err)
	}
	infoSH, ok := sessSH.InspectPhysicalInfo(false)
	if !ok || !infoSH.IsSFX || infoSH.FormatID != "7Z" {
		t.Fatalf("expected SFX 7Z metadata for .7z.sh, got ok=%v info=%+v", ok, infoSH)
	}
	ent, ok := sessSH.FindEntryByPath("payload7z.txt")
	if !ok {
		t.Fatal("missing payload7z.txt inside 7z POSIX SFX")
	}
	gotPreview, _, _, err := sessSH.ReadEntryPreviewWithLimit(ctx, ent.ID, 4096)
	if err != nil || string(gotPreview) != wantBody {
		t.Fatalf("7z POSIX SFX entry read mismatch: err=%v got=%q", err, string(gotPreview))
	}

	// Verify --help works without external extractors.
	helpCmd := exec.Command("sh", shPath, "--help")
	helpOut, helpErr := helpCmd.CombinedOutput()
	if helpErr != nil || !strings.Contains(string(helpOut), "Usage:") {
		t.Fatalf("expected --help usage output, err=%v out=%q", helpErr, string(helpOut))
	}

	// Verify POSIX 7z SFX execution fallback using a mock 7zz tool in an isolated PATH.
	mockBinDir := filepath.Join(tmp, "mockbin")
	if err := os.MkdirAll(mockBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mockLog := filepath.Join(tmp, "mock7zz.log")
	mockScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"" + mockLog + "\"\n"
	if err := os.WriteFile(filepath.Join(mockBinDir, "7zz"), []byte(mockScript), 0o755); err != nil {
		t.Fatal(err)
	}
	extractDir := filepath.Join(tmp, "extracted_7z_sh")
	runCmd := exec.Command("sh", shPath, "--dir", extractDir)
	runCmd.Env = []string{"PATH=" + mockBinDir + ":/bin:/usr/bin"}
	out, runErr := runCmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("executing 7z POSIX SFX with mock 7zz failed: %v\noutput: %s", runErr, string(out))
	}
	if !strings.Contains(string(out), "7z POSIX Banner") {
		t.Fatalf("expected banner in 7z POSIX SFX output, got %q", string(out))
	}
	loggedArgs, err := os.ReadFile(mockLog)
	if err != nil || !strings.Contains(string(loggedArgs), "x -y -o"+extractDir) {
		t.Fatalf("expected mock 7zz invocation with -o%s, err=%v got=%q", extractDir, err, string(loggedArgs))
	}
}
