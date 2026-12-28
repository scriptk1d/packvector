// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/cli"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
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
