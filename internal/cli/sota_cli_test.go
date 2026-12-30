// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/cli"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
	"github.com/scriptk1d/packvector/pkg/recovery"
)

func TestCLIProtectRepairSIMDAndFilters(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, "keep.go"), []byte("package main\nfunc main(){}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "skip.tmp"), []byte("temporary noise"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "notes.md"), []byte("# PackVector Notes\n"), 0o644)

	arcPath := filepath.Join(tmp, "bundle.tar.zst")
	var out, errBuf bytes.Buffer
	ctx := context.Background()

	// 1. Pack with -x exclude filter
	code := cli.Run(ctx, []string{"pack", "-o", arcPath, "-x", "*.tmp", srcDir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack failed (%d): %s", code, errBuf.String())
	}

	// 2. List with -i include filter
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"ls", "-i", "*.go", arcPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("ls failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "keep.go") || strings.Contains(out.String(), "skip.tmp") || strings.Contains(out.String(), "notes.md") {
		t.Fatalf("unexpected filtered ls output:\n%s", out.String())
	}

	// 3. Protect with SIMD Reed-Solomon (.pvrec)
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"protect", "-r", "20", arcPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("protect failed (%d): %s", code, errBuf.String())
	}

	// Corrupt first 32 bytes of archive and repair!
	origBytes, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(origBytes)
	for i := 0; i < min(32, len(corrupt)); i++ {
		corrupt[i] ^= 0xAA
	}
	if err := os.WriteFile(arcPath, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"repair", arcPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("repair failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	repaired, _ := os.ReadFile(arcPath)
	if !bytes.Equal(repaired, origBytes) {
		t.Fatalf("repaired archive does not match original")
	}

	// 4. Extract with -i include filter
	extDir := filepath.Join(tmp, "out")
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"extract", "-o", extDir, "-i", "*.md", "-smart-root=false", arcPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("extract failed (%d): %s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(extDir, "src", "notes.md")); err != nil {
		t.Fatalf("expected notes.md to be extracted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(extDir, "src", "keep.go")); err == nil {
		t.Fatalf("expected keep.go to be excluded by -i '*.md'")
	}

	// 5. Pack to stdout (-o -)
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"pack", "-o", "-", "-format", "tar", "-codec", "zstd", srcDir}, &out, &errBuf)
	if code != 0 || out.Len() == 0 {
		t.Fatalf("pack stdout failed (%d, len=%d): %s", code, out.Len(), errBuf.String())
	}

	// 6. SIMD info & quick bench
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"simd", "-bench"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "SIMD Backend:") {
		t.Fatalf("simd failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	t.Logf("CLI simd -bench output:\n%s", out.String())

	// 7. JSON outputs for ls, info, audit, simd, dedup & built-in bench
	for _, argv := range [][]string{
		{"ls", "-json", arcPath},
		{"info", "-json", arcPath},
		{"audit", "-json", arcPath},
		{"dedup", "-json", arcPath},
		{"simd", "-json"},
		{"bench", "-mb", "1", "-json"},
	} {
		out.Reset()
		errBuf.Reset()
		code = cli.Run(ctx, argv, &out, &errBuf)
		if code != 0 || !strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
			t.Fatalf("cli %v failed (%d): out=%q err=%q", argv, code, out.String(), errBuf.String())
		}
	}

	// 8. Checksum manifest generation & round-trip verification
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"checksum", arcPath}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "keep.go") {
		t.Fatalf("checksum generate failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	manifestPath := filepath.Join(tmp, "SHA256SUMS.txt")
	if err := os.WriteFile(manifestPath, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"checksum", "-verify", manifestPath, arcPath}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "Verified") {
		t.Fatalf("checksum verify failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// 9. Multi-archive batch extract (2 archives in one invocation)
	arc2 := filepath.Join(tmp, "second.zip")
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"pack", "-o", arc2, srcDir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack second.zip failed (%d): %s", code, errBuf.String())
	}
	batchOut := filepath.Join(tmp, "batch_out")
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"extract", "-o", batchOut, arcPath, arc2}, &out, &errBuf)
	if code != 0 || strings.Count(out.String(), "Extracted ") != 2 {
		t.Fatalf("multi-archive extract failed (%d): out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIBatchRenameConvertSFXRecoveryAnd7zSFX(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcDir := filepath.Join(tmp, "docs")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, "draft_alpha.txt"), []byte("alpha-body"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "draft_beta.txt"), []byte("beta-body"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "keep_note.md"), []byte("note-body"), 0o644)

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, args, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// 1. Pack 7z POSIX SFX via inferred .7z.sh extension
	sfx7zSh := filepath.Join(tmp, "archive.7z.sh")
	code, out, errOut := run("pack", "-sfx", "-sfx-target", "posix", "-sfx-banner", "CLI 7z SFX", "-o", sfx7zSh, srcDir)
	if code != 0 {
		t.Fatalf("pack -sfx .7z.sh failed (%d): out=%q err=%q", code, out, errOut)
	}
	rawSH, err := os.ReadFile(sfx7zSh)
	if err != nil || !bytes.Contains(rawSH, []byte("# PACKVECTOR_7Z_PAYLOAD_BELOW")) {
		t.Fatalf("expected 7z SFX stub marker in %s (err=%v)", sfx7zSh, err)
	}
	code, out, errOut = run("info", sfx7zSh)
	if code != 0 || !strings.Contains(out, "7Z") {
		t.Fatalf("info on .7z.sh failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 2. Pack writable zip and exercise rn -dry-run, rn -json, rn -find/-replace/-prefix/-pad, and classic single rn
	arcZip := filepath.Join(tmp, "work.zip")
	if code, _, errOut := run("pack", "-o", arcZip, srcDir); code != 0 {
		t.Fatalf("pack work.zip failed (%d): %s", code, errOut)
	}

	code, out, errOut = run("rn", "-dry-run", "-find", "draft_", "-replace", "final_{num}_", "-prefix", "v1_", "-pad", "3", arcZip, "docs/*.txt")
	if code != 0 || !strings.Contains(out, "v1_final_001_alpha.txt") || !strings.Contains(out, "v1_final_002_beta.txt") {
		t.Fatalf("rn -dry-run unexpected (%d): out=%q err=%q", code, out, errOut)
	}
	// Dry-run must leave archive unmodified
	code, lsOut, _ := run("ls", arcZip)
	if code != 0 || !strings.Contains(lsOut, "draft_alpha.txt") {
		t.Fatalf("expected dry-run not to modify archive, ls=%q", lsOut)
	}

	// JSON dry-run output check
	code, jsonOut, errOut := run("rn", "-dry-run", "-json", "-prefix", "p_", arcZip, "docs/*.txt")
	if code != 0 {
		t.Fatalf("rn -dry-run -json failed (%d): %s", code, errOut)
	}
	var parsed struct {
		DryRun  bool `json:"dry_run"`
		Changed int  `json:"changed"`
	}
	if jErr := json.Unmarshal([]byte(jsonOut), &parsed); jErr != nil || !parsed.DryRun || parsed.Changed != 2 {
		t.Fatalf("invalid rn -dry-run -json output: err=%v parsed=%+v raw=%q", jErr, parsed, jsonOut)
	}

	// Execute batch rename
	code, out, errOut = run("rn", "-find", "draft_", "-replace", "final_{num}_", "-prefix", "v1_", "-pad", "3", arcZip, "docs/*.txt")
	if code != 0 || !strings.Contains(out, "Renamed 2") {
		t.Fatalf("rn batch execute failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, lsOut, _ = run("ls", arcZip)
	if code != 0 || !strings.Contains(lsOut, "v1_final_001_alpha.txt") || !strings.Contains(lsOut, "v1_final_002_beta.txt") || !strings.Contains(lsOut, "keep_note.md") {
		t.Fatalf("unexpected entries after batch rn:\n%s", lsOut)
	}

	// Classic single-entry rename remains 100% compatible
	if code, _, errOut := run("rn", arcZip, "docs/keep_note.md", "notes_final.md"); code != 0 {
		t.Fatalf("classic single rn failed (%d): %s", code, errOut)
	}
	if code, out, _ := run("cat", arcZip, "docs/notes_final.md"); code != 0 || out != "note-body" {
		t.Fatalf("cat after classic rn failed (%d): out=%q", code, out)
	}

	// 3. Convert work.zip -> 7z SFX + .pvrec recovery sidecar
	convSFX := filepath.Join(tmp, "converted.7z.sh")
	code, out, errOut = run("convert", "-sfx", "-sfx-target", "posix", "-sfx-banner", "Converted Banner", "-recovery", "-o", convSFX, arcZip)
	if code != 0 || !strings.Contains(out, "Converted") {
		t.Fatalf("convert -sfx -recovery failed (%d): out=%q err=%q", code, out, errOut)
	}
	if vr, vErr := recovery.Verify(ctx, convSFX, convSFX+".pvrec"); vErr != nil || len(vr.DamagedData) > 0 {
		t.Fatalf("expected valid .pvrec from convert -recovery: err=%v vr=%+v", vErr, vr)
	}
	if code, out, errOut := run("test", convSFX); code != 0 || !strings.Contains(out, "OK:") {
		t.Fatalf("test converted 7z SFX failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 4. LZIP (.tar.lz and standalone .lz) CLI round-trip verification
	tarLZ := filepath.Join(tmp, "bundle.tar.lz")
	if code, _, errOut := run("pack", "-o", tarLZ, srcDir); code != 0 {
		t.Fatalf("pack .tar.lz failed (%d): %s", code, errOut)
	}
	if code, out, errOut := run("ls", tarLZ); code != 0 || !strings.Contains(out, "draft_alpha.txt") {
		t.Fatalf("ls .tar.lz failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := run("test", tarLZ); code != 0 || !strings.Contains(out, "OK:") {
		t.Fatalf("test .tar.lz failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 5. Comprehensive built-in benchmark JSON & text reports across categories
	code, benchJSON, errOut := run("bench", "-mb", "1", "-json")
	if code != 0 {
		t.Fatalf("bench -mb 1 -json failed (%d): %s", code, errOut)
	}
	var benchRep struct {
		Arch    string `json:"arch"`
		Metrics []struct {
			Category    string  `json:"category"`
			Name        string  `json:"name"`
			PackMBs     float64 `json:"pack_mb_s"`
			ExtractMBs  float64 `json:"extract_mb_s"`
			Throughput  float64 `json:"throughput_mb_s"`
			FilesPerSec float64 `json:"files_per_sec"`
			AllocKiB    int64   `json:"alloc_kib"`
		} `json:"metrics"`
	}
	if jErr := json.Unmarshal([]byte(benchJSON), &benchRep); jErr != nil {
		t.Fatalf("decode bench JSON: %v\nraw=%s", jErr, benchJSON)
	}
	cats := map[string]bool{}
	for _, m := range benchRep.Metrics {
		cats[m.Category] = true
	}
	for _, want := range []string{"codec", "container", "security", "simd"} {
		if !cats[want] {
			t.Errorf("expected CLI bench JSON to include category %q; got %v", want, cats)
		}
	}
}
