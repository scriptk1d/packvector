// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_AllSubcommandsEndToEndCoverage(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Create test inputs.
	f1 := filepath.Join(tmp, "alpha.txt")
	f2 := filepath.Join(tmp, "beta.txt")
	f3 := filepath.Join(tmp, "dup.txt")
	if err := os.WriteFile(f1, []byte("hello packvector alpha line\n"), 0o644); err != nil {
		t.Fatalf("write f1: %v", err)
	}
	if err := os.WriteFile(f2, []byte("beta content 12345\n"), 0o644); err != nil {
		t.Fatalf("write f2: %v", err)
	}
	if err := os.WriteFile(f3, []byte("beta content 12345\n"), 0o644); err != nil {
		t.Fatalf("write f3: %v", err)
	}

	// 1. version, help, simd, desktop-entry, completion (all shells).
	for _, argv := range [][]string{
		{"help"},
		{"version"},
		{"simd"},
		{"desktop-entry", "/usr/bin/packvector"},
		{"completion", "bash"},
		{"completion", "zsh"},
		{"completion", "fish"},
		{"completion", "powershell"},
	} {
		code, stdout, stderr := runCLIForTest(ctx, argv...)
		if code != 0 || strings.TrimSpace(stdout) == "" {
			t.Errorf("cmd %v failed: code=%d stderr=%q", argv, code, stderr)
		}
	}

	// 2. pack -> ls -> search -> grep -> cat -> info -> test -> hash -> audit -> dedup -> checksum.
	arcA := filepath.Join(tmp, "arcA.zip")
	if code, _, stderr := runCLIForTest(ctx, "pack", "-test", "-comment", "initial-note", "-o", arcA, f1, f2, f3); code != 0 {
		t.Fatalf("pack arcA failed: %d %s", code, stderr)
	}

	for _, argv := range [][]string{
		{"ls", arcA},
		{"search", "alpha", arcA},
		{"grep", "packvector", arcA},
		{"cat", arcA, "alpha.txt"},
		{"info", "-sha256", arcA},
		{"test", arcA},
		{"hash", arcA},
		{"audit", arcA},
		{"dedup", "-min-bytes", "1", arcA},
		{"comment", arcA},
	} {
		code, _, stderr := runCLIForTest(ctx, argv...)
		if code != 0 {
			t.Errorf("cmd %v failed: code=%d stderr=%q", argv, code, stderr)
		}
	}

	// 3. checksum generate + verify.
	sumsFile := filepath.Join(tmp, "SHA256SUMS.txt")
	code, stdout, stderr := runCLIForTest(ctx, "checksum", "-alg", "sha256", arcA)
	if code != 0 || strings.TrimSpace(stdout) == "" {
		t.Fatalf("checksum generate failed: %d %s", code, stderr)
	}
	if err := os.WriteFile(sumsFile, []byte(stdout), 0o644); err != nil {
		t.Fatalf("write sums: %v", err)
	}
	if code, _, stderr := runCLIForTest(ctx, "checksum", "-verify", sumsFile, arcA); code != 0 {
		t.Errorf("checksum verify failed: %d %s", code, stderr)
	}

	// 4. convert -> diff.
	arcB := filepath.Join(tmp, "arcB.tar.zst")
	if code, _, stderr := runCLIForTest(ctx, "convert", "-o", arcB, arcA); code != 0 {
		t.Fatalf("convert failed: %d %s", code, stderr)
	}
	if code, _, stderr := runCLIForTest(ctx, "diff", arcA, arcB); code != 0 {
		t.Errorf("diff failed: %d %s", code, stderr)
	}

	// 5. add, rn, rm, comment -set on zip.
	f4 := filepath.Join(tmp, "gamma.txt")
	_ = os.WriteFile(f4, []byte("gamma"), 0o644)
	if code, _, stderr := runCLIForTest(ctx, "add", arcA, f4); code != 0 {
		t.Errorf("add failed: %d %s", code, stderr)
	}
	if code, _, stderr := runCLIForTest(ctx, "rn", arcA, "gamma.txt", "delta.txt"); code != 0 {
		t.Errorf("rn failed: %d %s", code, stderr)
	}
	if code, _, stderr := runCLIForTest(ctx, "rm", arcA, "delta.txt"); code != 0 {
		t.Errorf("rm failed: %d %s", code, stderr)
	}
	if code, _, stderr := runCLIForTest(ctx, "comment", "-set", "updated-note", arcA); code != 0 {
		t.Errorf("comment -set failed: %d %s", code, stderr)
	}

	// 6. protect (.pvrec) + repair.
	recFile := filepath.Join(tmp, "arcA.pvrec")
	if code, _, stderr := runCLIForTest(ctx, "protect", "-r", "20", "-o", recFile, arcA); code != 0 {
		t.Errorf("protect failed: %d %s", code, stderr)
	} else {
		repaired := filepath.Join(tmp, "arcA.repaired.zip")
		if code, _, stderr := runCLIForTest(ctx, "repair", "-rec", recFile, "-o", repaired, arcA); code != 0 {
			t.Errorf("repair failed: %d %s", code, stderr)
		}
	}

	// 7. Password file (-p-file) pack + test round-trip.
	pwdFile := filepath.Join(tmp, "pass.txt")
	_ = os.WriteFile(pwdFile, []byte("my-secret-pass\n"), 0o600)
	encArc := filepath.Join(tmp, "enc.zip")
	if code, _, stderr := runCLIForTest(ctx, "pack", "-p-file", pwdFile, "-o", encArc, f1); code != 0 {
		t.Errorf("pack -p-file failed: %d %s", code, stderr)
	} else if code, _, stderr := runCLIForTest(ctx, "test", "-p-file", pwdFile, encArc); code != 0 {
		t.Errorf("test -p-file failed: %d %s", code, stderr)
	}
}
