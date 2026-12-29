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
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func TestCLITestInfoConvertAndDiffWorkflow(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcA := filepath.Join(tmp, "srcA")
	srcB := filepath.Join(tmp, "srcB")
	if err := os.MkdirAll(filepath.Join(srcA, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcB, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcA, "cfg", "app.toml"), []byte("mode = 'v1'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcA, "obsolete.txt"), []byte("remove me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcB, "cfg", "app.toml"), []byte("mode = 'v2-updated'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcB, "added.txt"), []byte("brand new payload\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	zipA := filepath.Join(tmp, "a.zip")
	zipB := filepath.Join(tmp, "b.zip")
	tarZst := filepath.Join(tmp, "converted.tar.zst")
	encZip := filepath.Join(tmp, "encrypted.zip")

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, args, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// 1. Pack both fixtures
	if code, _, errOut := run("pack", "-o", zipA, filepath.Join(srcA, "cfg"), filepath.Join(srcA, "obsolete.txt")); code != 0 {
		t.Fatalf("pack zipA failed (%d): %s", code, errOut)
	}
	if code, _, errOut := run("pack", "-o", zipB, filepath.Join(srcB, "cfg"), filepath.Join(srcB, "added.txt")); code != 0 {
		t.Fatalf("pack zipB failed (%d): %s", code, errOut)
	}

	// 2. Test integrity
	code, out, errOut := run("test", zipA)
	if code != 0 || !strings.Contains(out, "OK: all entries decompressed and verified cleanly") {
		t.Fatalf("test zipA failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 3. Info with SHA-256
	code, out, errOut = run("info", "-sha256", zipA)
	if code != 0 || !strings.Contains(out, "Format:") || !strings.Contains(out, "SHA-256:") {
		t.Fatalf("info zipA failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 4. Convert .zip -> .tar.zst and .tar.zst -> AES-256 .zip
	code, out, errOut = run("convert", "-o", tarZst, zipA)
	if code != 0 || !strings.Contains(out, "Converted") {
		t.Fatalf("convert zip->tar.zst failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("test", tarZst)
	if code != 0 {
		t.Fatalf("test converted.tar.zst failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("convert", "-o", encZip, "-out-p", "topsecret99", "-comment", "CLI Converted", tarZst)
	if code != 0 {
		t.Fatalf("convert tar.zst->encZip failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("test", "-p", "topsecret99", encZip)
	if code != 0 {
		t.Fatalf("test encrypted.zip failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("info", "-p", "topsecret99", encZip)
	if code != 0 || !strings.Contains(out, "CLI Converted") {
		t.Fatalf("info encrypted.zip missing comment (%d): out=%q err=%q", code, out, errOut)
	}

	// 5. Diff zipA vs zipB (added, removed, modified) + -exit-code
	code, out, errOut = run("diff", "-exit-code", zipA, zipB)
	if code != 1 {
		t.Fatalf("expected diff -exit-code=1 when archives differ, got %d (out=%q err=%q)", code, out, errOut)
	}
	for _, want := range []string{"Added: 1", "Removed: 1", "Modified: 1", "added.txt", "obsolete.txt", "cfg/app.toml"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected diff output to contain %q, got:\n%s", want, out)
		}
	}

	// Identical archive diff exits 0 even with -exit-code
	code, out, errOut = run("diff", "-exit-code", zipA, zipA)
	if code != 0 || !strings.Contains(out, "Added: 0 | Removed: 0 | Modified: 0") {
		t.Fatalf("expected identical diff exit 0, got %d (out=%q err=%q)", code, out, errOut)
	}

	// 6. Recursive CLI search (glob, regex, ext filter, invalid regex exit 2)
	code, out, errOut = run("search", "*.toml", zipA)
	if code != 0 || !strings.Contains(out, "cfg/app.toml") {
		t.Fatalf("search *.toml failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("search", "-regex", `^obsolete\..*`, zipA)
	if code != 0 || !strings.Contains(out, "obsolete.txt") {
		t.Fatalf("search -regex failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, _, _ = run("search", "-regex", "[bad", zipA)
	if code != 2 {
		t.Fatalf("expected invalid regex search to exit 2, got %d", code)
	}
}

func TestCLICommercialSubcommandsAndFlags(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcDir := filepath.Join(tmp, "bundle")
	subDir := filepath.Join(srcDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(subDir, "alpha.txt"), []byte("Line One\nFindMeHere\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "extra.txt"), []byte("Extra Data\n"), 0o644)
	pwdFile := filepath.Join(tmp, "pass.txt")
	_ = os.WriteFile(pwdFile, []byte("PassWord123!\n"), 0o600)

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, args, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	arcPath := filepath.Join(tmp, "app.zip")
	if code, _, errOut := run("pack", "-o", arcPath, "-prefix", "v1", "-comment", "InitNote", srcDir); code != 0 {
		t.Fatalf("pack -prefix -comment failed (%d): %s", code, errOut)
	}
	// comment inspect + comment -set
	code, out, errOut := run("comment", arcPath)
	if code != 0 || strings.TrimSpace(out) != "InitNote" {
		t.Fatalf("comment read failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut := run("comment", "-set", "UpdatedNote", arcPath); code != 0 {
		t.Fatalf("comment -set failed (%d): %s", code, errOut)
	}
	if code, out, _ := run("comment", arcPath); code != 0 || strings.TrimSpace(out) != "UpdatedNote" {
		t.Fatalf("expected UpdatedNote, got %q", out)
	}

	// add, rn, cat, grep, rm
	if code, _, errOut := run("add", "-prefix", "v1/added", arcPath, filepath.Join(tmp, "extra.txt")); code != 0 {
		t.Fatalf("add failed (%d): %s", code, errOut)
	}
	if code, _, errOut := run("rn", arcPath, "v1/added/extra.txt", "extra2.txt"); code != 0 {
		t.Fatalf("rn failed (%d): %s", code, errOut)
	}
	code, out, errOut = run("cat", arcPath, "v1/added/extra2.txt")
	if code != 0 || out != "Extra Data\n" {
		t.Fatalf("cat failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("grep", "-path", "*alpha*", "findmehere", arcPath)
	if code != 0 || !strings.Contains(out, ":2:FindMeHere") {
		t.Fatalf("grep failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut := run("rm", arcPath, "v1/added/extra2.txt"); code != 0 {
		t.Fatalf("rm failed (%d): %s", code, errOut)
	}

	// Encrypted pack via -p-file + flat extract 'e' + multi-archive test
	encArc := filepath.Join(tmp, "enc.zip")
	if code, _, errOut := run("pack", "-o", encArc, "-p-file", pwdFile, srcDir); code != 0 {
		t.Fatalf("pack -p-file failed (%d): %s", code, errOut)
	}
	flatDir := filepath.Join(tmp, "flat_e")
	if code, _, errOut := run("e", "-o", flatDir, "-p-file", pwdFile, encArc); code != 0 {
		t.Fatalf("e flat extract failed (%d): %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(flatDir, "alpha.txt")); err != nil {
		t.Fatalf("expected alpha.txt flat in %s: %v", flatDir, err)
	}

	// Verify -overwrite skip preserves existing file AND keeps source archive safe when conflicts were skipped.
	stripDir := filepath.Join(tmp, "strip_dir")
	_ = os.MkdirAll(stripDir, 0o755)
	_ = os.WriteFile(filepath.Join(stripDir, "alpha.txt"), []byte("keep-old"), 0o644)
	if code, _, errOut := run("x", "-o", stripDir, "-smart-root=false", "-overwrite", "skip", "-flat", "-delete-after", arcPath); code != 0 {
		t.Fatalf("extract skip failed (%d): %s", code, errOut)
	}
	gotKeep, _ := os.ReadFile(filepath.Join(stripDir, "alpha.txt"))
	if string(gotKeep) != "keep-old" {
		t.Fatalf("expected -overwrite skip to preserve existing file, got %q", gotKeep)
	}
	if _, statErr := os.Stat(arcPath); statErr != nil {
		t.Fatalf("expected source kept when conflict skip occurred: %v", statErr)
	}

	// Clean extract with -strip and -delete-after removes source archive cleanly.
	stripCleanDir := filepath.Join(tmp, "strip_clean_dir")
	if code, _, errOut := run("x", "-o", stripCleanDir, "-smart-root=false", "-strip", "1", "-delete-after", arcPath); code != 0 {
		t.Fatalf("extract strip/delete-after failed (%d): %s", code, errOut)
	}
	if _, statErr := os.Stat(filepath.Join(stripCleanDir, "bundle", "sub", "alpha.txt")); statErr != nil {
		t.Fatalf("expected stripped alpha.txt in %s: %v", stripCleanDir, statErr)
	}
	if _, statErr := os.Stat(arcPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected -delete-after to remove %s cleanly", arcPath)
	}

	// Multi-archive test/info + version flag
	if code, out, errOut := run("test", "-p-file", pwdFile, encArc, encArc); code != 0 || strings.Count(out, "==>") != 2 {
		t.Fatalf("multi-archive test failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, _ := run("-v"); code != 0 || !strings.Contains(out, "PackVector") {
		t.Fatalf("-v flag failed: code=%d out=%q", code, out)
	}
}
