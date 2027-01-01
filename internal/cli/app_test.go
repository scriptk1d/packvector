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
	"time"

	"github.com/scriptk1d/packvector/internal/cli"

	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzw"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/arj"
	_ "github.com/scriptk1d/packvector/pkg/format/asar"
	_ "github.com/scriptk1d/packvector/pkg/format/cfb"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/cramfs"
	_ "github.com/scriptk1d/packvector/pkg/format/deb"
	_ "github.com/scriptk1d/packvector/pkg/format/erofs"
	_ "github.com/scriptk1d/packvector/pkg/format/exfat"
	_ "github.com/scriptk1d/packvector/pkg/format/ext4"
	_ "github.com/scriptk1d/packvector/pkg/format/fat"
	_ "github.com/scriptk1d/packvector/pkg/format/hfsplus"
	_ "github.com/scriptk1d/packvector/pkg/format/lzh"
	_ "github.com/scriptk1d/packvector/pkg/format/ntfs"
	_ "github.com/scriptk1d/packvector/pkg/format/pak"
	_ "github.com/scriptk1d/packvector/pkg/format/romfs"
	_ "github.com/scriptk1d/packvector/pkg/format/rpm"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/squashfs"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/udf"
	_ "github.com/scriptk1d/packvector/pkg/format/big"
	_ "github.com/scriptk1d/packvector/pkg/format/bsa"
	_ "github.com/scriptk1d/packvector/pkg/format/mar"
	_ "github.com/scriptk1d/packvector/pkg/format/pck"
	_ "github.com/scriptk1d/packvector/pkg/format/vpk"
	_ "github.com/scriptk1d/packvector/pkg/format/wad"
	_ "github.com/scriptk1d/packvector/pkg/format/warc"
	_ "github.com/scriptk1d/packvector/pkg/format/xar"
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

	// Shell autocompletion generator
	if !cli.IsSubcommand("completion") {
		t.Fatal("expected completion to be recognized as CLI subcommand")
	}
	for _, tc := range []struct {
		shell string
		want  string
	}{
		{"bash", "_packvector_completions"},
		{"zsh", "#compdef packvector"},
		{"fish", "complete -c packvector"},
		{"powershell", "Register-ArgumentCompleter"},
	} {
		code, out, errOut := run("completion", tc.shell)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Fatalf("completion %s failed (%d): out=%q err=%q", tc.shell, code, out, errOut)
		}
	}
	if code, _, _ := run("completion", "nushell-invalid"); code != 2 {
		t.Fatalf("expected exit 2 on unsupported shell, got %d", code)
	}
}

func TestCLIFilterSmartUpdateAndRecursiveExtract(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, args, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// 1. CLI pack -filter delta -> .7z, convert -filter bcj -> .7z
	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	baseT := time.Now().Add(-time.Hour).Truncate(2 * time.Second)
	writeTimed := func(name, content string, mt time.Time) string {
		p := filepath.Join(ws, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeTimed("keep.txt", "v1-keep", baseT)
	writeTimed("grow.txt", "v1-grow", baseT)
	writeTimed("orphan.txt", "delete-on-sync", baseT)

	delta7z := filepath.Join(tmp, "delta.7z")
	if code, _, errOut := run("pack", "-o", delta7z, "-filter", "delta", ws); code != 0 {
		t.Fatalf("pack -filter delta failed (%d): %s", code, errOut)
	}
	if code, _, errOut := run("test", delta7z); code != 0 {
		t.Fatalf("test delta.7z failed (%d): %s", code, errOut)
	}
	bcj7z := filepath.Join(tmp, "bcj.7z")
	if code, _, errOut := run("convert", "-o", bcj7z, "-filter", "bcj", delta7z); code != 0 {
		t.Fatalf("convert -filter bcj failed (%d): %s", code, errOut)
	}
	if code, _, errOut := run("test", bcj7z); code != 0 {
		t.Fatalf("test bcj.7z failed (%d): %s", code, errOut)
	}

	// 2. CLI add -mode update/freshen/sync with -x exclude filter
	workZip := filepath.Join(tmp, "work.zip")
	if code, _, errOut := run("pack", "-o", workZip, ws); code != 0 {
		t.Fatalf("pack work.zip failed (%d): %s", code, errOut)
	}
	writeTimed("keep.txt", "stale-skip", baseT.Add(-time.Hour))
	writeTimed("grow.txt", "v2-updated", baseT.Add(time.Minute))
	writeTimed("new.txt", "v2-new", baseT.Add(time.Minute))
	writeTimed("skip.tmp", "excluded", baseT.Add(time.Minute))

	code, out, errOut := run("add", "-mode", "update", "-x", "*.tmp", workZip, ws)
	if code != 0 || !strings.Contains(out, "added=1, updated=1, skipped=2, removed=0") {
		t.Fatalf("add -mode update failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := run("add", "-mode", "badmode", workZip, ws); code != 2 {
		t.Fatalf("expected exit 2 for invalid -mode, got %d", code)
	}
	_ = os.Remove(filepath.Join(ws, "orphan.txt"))
	code, out, errOut = run("add", "-mode", "sync", "-x", "*.tmp", workZip, ws)
	if code != 0 || !strings.Contains(out, "removed=1") {
		t.Fatalf("add -mode sync failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, _ := run("ls", workZip); code != 0 || strings.Contains(out, "orphan.txt") || strings.Contains(out, "skip.tmp") {
		t.Fatalf("ls workZip unexpected entries:\n%s", out)
	}

	// 3. CLI extract -recursive across nested outer.tar.zst -> inner (work.zip + delta.7z)
	outerTarZst := filepath.Join(tmp, "outer.tar.zst")
	if code, _, errOut := run("pack", "-o", outerTarZst, workZip, delta7z); code != 0 {
		t.Fatalf("pack outer.tar.zst failed (%d): %s", code, errOut)
	}
	unwrapDir := filepath.Join(tmp, "unwrap_out")
	code, out, errOut = run("extract", "-o", unwrapDir, "-smart-root=false", "-recursive", "-max-depth", "3", outerTarZst)
	if code != 0 || !strings.Contains(out, "unwrapped=2") {
		t.Fatalf("extract -recursive failed (%d): out=%q err=%q", code, out, errOut)
	}
	gotGrow, err := os.ReadFile(filepath.Join(unwrapDir, "ws", "grow.txt"))
	if err != nil || string(gotGrow) != "v2-updated" {
		t.Fatalf("unwrapped ws/grow.txt mismatch: err=%v got=%q", err, string(gotGrow))
	}

	// 4. CLI pack -flat -test, -separate, and -delete-after
	ephemFile := filepath.Join(tmp, "burn.txt")
	_ = os.WriteFile(ephemFile, []byte("verified-and-cleaned"), 0o644)
	verifiedZip := filepath.Join(tmp, "verified_flat.zip")
	code, out, errOut = run("pack", "-o", verifiedZip, "-flat", "-test", "-delete-after", ephemFile)
	if code != 0 || !strings.Contains(out, "verified=true") {
		t.Fatalf("pack -flat -test -delete-after failed (%d): out=%q err=%q", code, out, errOut)
	}
	if _, statErr := os.Stat(ephemFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected burn.txt deleted after verified pack")
	}

	sepDir := filepath.Join(tmp, "cli_sep")
	_ = os.MkdirAll(sepDir, 0o755)
	if code, _, errOut := run("pack", "-separate", "-format", "zip", "-o", sepDir, verifiedZip, workZip); code != 0 {
		t.Fatalf("pack -separate failed (%d): %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(sepDir, "verified_flat.zip")); err != nil {
		t.Fatalf("missing separate verified_flat.zip: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sepDir, "work.zip")); err != nil {
		t.Fatalf("missing separate work.zip: %v", err)
	}

	// 5. CLI pack, mutate (add), test, and convert across newly writable archive & filesystem formats.
	sqfsPath := filepath.Join(tmp, "image.squashfs")
	if code, _, _ := run("pack", "-o", sqfsPath, "-codec", "zstd", "-test", ephemFile+"_missing_ignore", verifiedZip); code == 0 {
		t.Fatalf("expected error on missing input")
	}
	if code, out, errOut := run("pack", "-o", sqfsPath, "-codec", "zstd", "-test", ws); code != 0 || !strings.Contains(out, "verified=true") {
		t.Fatalf("CLI pack squashfs failed (%d): out=%q err=%q", code, out, errOut)
	}
	extraFile := filepath.Join(tmp, "cli_extra.txt")
	_ = os.WriteFile(extraFile, []byte("cli-new-payload"), 0o644)
	if code, _, errOut := run("add", "-prefix", "ws", sqfsPath, extraFile); code != 0 {
		t.Fatalf("CLI add to squashfs failed (%d): %s", code, errOut)
	}
	for _, tc := range []struct {
		outName string
		codec   string
	}{
		{"cli_pkg.deb", "zstd"},
		{"cli_pkg.rpm", "zstd"},
		{"cli_fs.ext4", ""},
		{"cli_disk.ntfs", ""},
		{"cli_arc.xar", "zlib"},
		{"cli_arc.lzh", ""},
		{"cli_disk.udf", ""},
		{"cli_unix.tar.Z", ""},
	} {
		target := filepath.Join(tmp, tc.outName)
		args := []string{"convert", "-o", target}
		if tc.codec != "" {
			args = append(args, "-codec", tc.codec)
		}
		args = append(args, sqfsPath)
		if code, _, errOut := run(args...); code != 0 {
			t.Fatalf("CLI convert squashfs -> %s failed (%d): %s", tc.outName, code, errOut)
		}
		if code, out, errOut := run("test", target); code != 0 || !strings.Contains(out, "OK:") {
			t.Fatalf("CLI test %s failed (%d): out=%q err=%q", tc.outName, code, out, errOut)
		}
		if code, out, errOut := run("ls", target); code != 0 || !strings.Contains(out, "cli_extra.txt") {
			t.Fatalf("CLI ls %s missing cli_extra.txt (%d): out=%q err=%q", tc.outName, code, out, errOut)
		}
	}
}
