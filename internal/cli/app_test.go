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
