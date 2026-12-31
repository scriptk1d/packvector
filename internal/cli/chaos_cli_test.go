// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func runCLIForTest(ctx context.Context, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(ctx, args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// C15 [Inaction / Missing Args & Unknown Subcommands] (P1)
// Unknown subcommands and missing mandatory positional arguments across core CLI subcommands
// must return non-zero exit codes cleanly without panicking or writing stray files.
func TestChaos_C15_CLIUnknownAndMissingArgs(t *testing.T) {
	ctx := context.Background()

	// Unknown subcommand must exit non-zero (expected 2).
	if code, _, stderr := runCLIForTest(ctx, "definitely-not-a-subcommand"); code == 0 {
		t.Fatalf("unknown subcommand returned exit code 0 (stderr=%q)", stderr)
	}

	// Subcommands requiring at least one positional argument must reject empty invocation.
	missingArgCmds := [][]string{
		{"ls"},
		{"search"},
		{"search", "only-query"},
		{"grep"},
		{"grep", "only-query"},
		{"extract"},
		{"pack"},
		{"pack", "-o", filepath.Join(t.TempDir(), "empty.zip")},
		{"add"},
		{"rm"},
		{"rn"},
		{"cat"},
		{"test"},
		{"info"},
		{"convert"},
		{"diff"},
		{"diff", "only-one.zip"},
		{"audit"},
		{"hash"},
		{"dedup"},
		{"protect"},
		{"repair"},
	}

	for _, argv := range missingArgCmds {
		code, _, stderr := runCLIForTest(ctx, argv...)
		if code == 0 {
			t.Errorf("command %v with missing args returned exit code 0; want non-zero (stderr=%q)", argv, stderr)
		}
	}
}

// C16 [Invalid / Extreme & Malicious Flags] (P0)
// Extreme compression levels, invalid negative strip counts, unknown overwrite policies,
// malformed regex patterns, empty output targets, and pack -delete on a failing output target
// must never panic, never silently succeed on invalid flags, and NEVER delete source files on failure.
func TestChaos_C16_CLIExtremeAndMaliciousFlags(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcFile := filepath.Join(tmp, "precious.txt")
	srcPayload := []byte("CRITICAL-SOURCE-DATA-MUST-SURVIVE-FAILED-PACK")
	if err := os.WriteFile(srcFile, srcPayload, 0o644); err != nil {
		t.Fatalf("write source file: %v", err)
	}

	// Build a valid archive for extract/search/grep flag boundary probes.
	validArc := filepath.Join(tmp, "valid.zip")
	if code, _, stderr := runCLIForTest(ctx, "pack", "-o", validArc, srcFile); code != 0 {
		t.Fatalf("setup pack failed (code=%d): %s", code, stderr)
	}

	// 1. pack -o "" <src> must fail cleanly.
	if code, _, _ := runCLIForTest(ctx, "pack", "-o", "", srcFile); code == 0 {
		t.Errorf("pack -o \"\" returned 0; want non-zero")
	}

	// 2. pack -delete-after when one input fails must fail AND preserve existing source files intact.
	missingInput := filepath.Join(tmp, "does-not-exist.txt")
	failOut := filepath.Join(tmp, "fail_delete_after.zip")
	code, _, stderr := runCLIForTest(ctx, "pack", "-delete-after", "-o", failOut, srcFile, missingInput)
	if code == 0 {
		t.Errorf("pack -delete-after with missing input returned 0; want non-zero (stderr=%q)", stderr)
	}
	gotSrc, err := os.ReadFile(srcFile)
	if err != nil {
		t.Fatalf("P0 DATA LOSS: pack -delete-after deleted source file on failed pack: %v", err)
	}
	if !bytes.Equal(gotSrc, srcPayload) {
		t.Fatalf("P0 DATA CORRUPTION: source file modified after failed pack -delete-after")
	}

	// 3. Extreme compression levels (-l 999, -l -5) must not panic; either clamp safely or fail cleanly.
	for _, lvl := range []string{"999", "-5"} {
		outLvl := filepath.Join(tmp, "lvl_"+strings.TrimPrefix(lvl, "-")+".zip")
		_, _, _ = runCLIForTest(ctx, "pack", "-l", lvl, "-o", outLvl, srcFile)
	}

	// 4. Malformed regex in search & grep must return non-zero without panicking.
	if code, _, _ := runCLIForTest(ctx, "search", "-regex", "[unclosed(", validArc); code == 0 {
		t.Errorf("search -regex \"[unclosed(\" returned 0; want non-zero")
	}
	if code, _, _ := runCLIForTest(ctx, "grep", "-regex", "[unclosed(", validArc); code == 0 {
		t.Errorf("grep -regex \"[unclosed(\" returned 0; want non-zero")
	}

	// 5. Invalid extract flags: negative -strip and bogus -overwrite must fail or be safely rejected.
	destNegStrip := filepath.Join(tmp, "ext_neg_strip")
	if code, _, _ := runCLIForTest(ctx, "extract", "-strip", "-1", "-o", destNegStrip, validArc); code == 0 {
		t.Errorf("extract -strip -1 returned 0; want non-zero rejection of negative strip count")
	}

	destBogusPolicy := filepath.Join(tmp, "ext_bogus_policy")
	if code, _, _ := runCLIForTest(ctx, "extract", "-overwrite", "bogus-policy-xyz", "-o", destBogusPolicy, validArc); code == 0 {
		t.Errorf("extract -overwrite bogus-policy-xyz returned 0; want non-zero rejection of unknown policy")
	}
}

// C17 [Repetition / Overwrite Skip Invariant & Duplicate Pack Inputs] (P0)
// Extracting with -overwrite skip must preserve pre-existing destination files byte-for-byte.
// Packing duplicate input file arguments must not panic or produce a corrupted archive.
func TestChaos_C17_CLIOverwriteSkipAndDuplicateInputs(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcFile := filepath.Join(tmp, "doc.txt")
	if err := os.WriteFile(srcFile, []byte("ARCHIVE-VERSION"), 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}

	// Pack with duplicate identical input paths.
	dupArc := filepath.Join(tmp, "dup_inputs.zip")
	code, _, stderr := runCLIForTest(ctx, "pack", "-o", dupArc, srcFile, srcFile)
	if code != 0 {
		t.Fatalf("pack with duplicate inputs failed (code=%d): %s", code, stderr)
	}

	// Verify archive passes integrity test.
	if code, _, stderr := runCLIForTest(ctx, "test", dupArc); code != 0 {
		t.Fatalf("test on duplicate-input archive failed (code=%d): %s", code, stderr)
	}

	// Pre-populate destination with sentinel content and extract with -overwrite skip.
	destDir := filepath.Join(tmp, "dest_skip")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("mkdir dest: %v", err)
	}
	sentinelPath := filepath.Join(destDir, "doc.txt")
	sentinelBytes := []byte("PRE-EXISTING-USER-FILE-DO-NOT-OVERWRITE")
	if err := os.WriteFile(sentinelPath, sentinelBytes, 0o644); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	if code, _, stderr := runCLIForTest(ctx, "extract", "-overwrite", "skip", "-o", destDir, dupArc); code != 0 {
		t.Fatalf("extract -overwrite skip failed (code=%d): %s", code, stderr)
	}

	got, err := os.ReadFile(sentinelPath)
	if err != nil {
		t.Fatalf("read sentinel after extract skip: %v", err)
	}
	if !bytes.Equal(got, sentinelBytes) {
		t.Fatalf("P0 SILENT OVERWRITE: -overwrite skip overwrote existing file: got %q, want %q", string(got), string(sentinelBytes))
	}
}

// C18 [Reordering / Interruption — Pre-Canceled Context] (P0)
// Running pack or extract with an already-canceled context must abort cleanly with a non-zero exit code
// (no false-success exit code 0).
func TestChaos_C18_CLICanceledContextNoFalseSuccess(t *testing.T) {
	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "payload.bin")
	if err := os.WriteFile(srcFile, bytes.Repeat([]byte("PACKVECTOR-CANCEL-TEST"), 2048), 0o644); err != nil {
		t.Fatalf("write payload: %v", err)
	}

	// Build a valid archive first using live context.
	validArc := filepath.Join(tmp, "valid.zip")
	if code, _, stderr := runCLIForTest(context.Background(), "pack", "-o", validArc, srcFile); code != 0 {
		t.Fatalf("setup pack failed (code=%d): %s", code, stderr)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	// Pack with canceled context must NOT report exit code 0.
	outCanceled := filepath.Join(tmp, "canceled_out.zip")
	if code, _, stderr := runCLIForTest(canceledCtx, "pack", "-o", outCanceled, srcFile); code == 0 {
		t.Errorf("P0 FALSE SUCCESS: pack with canceled context returned exit code 0 (stderr=%q)", stderr)
	}

	// Extract with canceled context must NOT report exit code 0.
	destCanceled := filepath.Join(tmp, "canceled_extract")
	if code, _, stderr := runCLIForTest(canceledCtx, "extract", "-o", destCanceled, validArc); code == 0 {
		t.Errorf("P0 FALSE SUCCESS: extract with canceled context returned exit code 0 (stderr=%q)", stderr)
	}
}

// C19 [Environment Changed — Corrupted Archives & Read-Only Output Dir] (P0)
// Subcommands (ls, test, info, audit, extract) on corrupted/truncated .pck and .mar archives
// must return non-zero without panicking; pack into a read-only directory must return non-zero.
func TestChaos_C19_CLICorruptedArchivesAndReadOnlyDest(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Truncated/corrupted Godot PCK and Mozilla MAR headers.
	corruptFiles := map[string][]byte{
		"corrupt.pck": append([]byte("GDPC"), []byte{0x02, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x7F}...),
		"corrupt.mar": append([]byte("MAR1"), []byte{0x7F, 0xFF, 0xFF, 0xFF}...),
	}

	for name, data := range corruptFiles {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		for _, sub := range []string{"ls", "test", "info", "audit"} {
			if code, _, _ := runCLIForTest(ctx, sub, p); code == 0 {
				t.Errorf("%s on %s returned exit code 0; want non-zero", sub, name)
			}
		}
		extDir := filepath.Join(tmp, "ext_"+name)
		if code, _, _ := runCLIForTest(ctx, "extract", "-o", extDir, p); code == 0 {
			t.Errorf("extract on %s returned exit code 0; want non-zero", name)
		}
	}

	// Read-only output directory check (skip on Windows or root where chmod 0555 does not block writes).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roDir := filepath.Join(tmp, "readonly_out")
		if err := os.MkdirAll(roDir, 0o555); err != nil {
			t.Fatalf("mkdir readonly: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

		srcFile := filepath.Join(tmp, "hello.txt")
		if err := os.WriteFile(srcFile, []byte("hello"), 0o644); err != nil {
			t.Fatalf("write hello.txt: %v", err)
		}
		outRO := filepath.Join(roDir, "blocked.pck")
		if code, _, _ := runCLIForTest(ctx, "pack", "-o", outRO, srcFile); code == 0 {
			t.Errorf("pack into read-only directory returned exit code 0; want non-zero")
		}
	}
}
