// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package packvector_test

import (
	stdtar "archive/tar"
	stdzip "archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

// TestEndToEndMaliciousZipExtractionConfinement builds a real adversarial .zip containing
// ZipSlip traversal, backslash traversal, absolute paths, NTFS ADS, DOS device names,
// BiDi RLO spoofing, and a symlink escape, then extracts it end-to-end and asserts
// zero files escape destDir while legitimate files extract safely.
func TestEndToEndMaliciousZipExtractionConfinement(t *testing.T) {
	outer := t.TempDir()
	dest := filepath.Join(outer, "extract_root")
	arcPath := filepath.Join(outer, "adversarial.zip")

	var buf bytes.Buffer
	zw := stdzip.NewWriter(&buf)

	addFile := func(name string, mode fs.FileMode, content string) {
		fh := &stdzip.FileHeader{Name: name, Method: stdzip.Deflate}
		fh.SetMode(mode)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		_, _ = w.Write([]byte(content))
	}

	addFile("../escaped_parent.txt", 0o644, "ESCAPED")
	addFile(`..\..\escaped_backslash.txt`, 0o644, "ESCAPED")
	addFile("/tmp/packvector_abs_escape.txt", 0o644, "ESCAPED")
	addFile(`C:\Windows\packvector_drive_escape.txt`, 0o644, "ESCAPED")
	addFile("safe.txt:evil_ads", 0o644, "ESCAPED")
	addFile("dir/CON.txt", 0o644, "ESCAPED")
	addFile("invoice_\u202egnp.exe", 0o644, "SPOOFED")
	addFile("trailing_dot.txt.", 0o644, "SPOOFED")
	addFile("escape_sym", fs.ModeSymlink|0o777, "../escaped_symlink_dir")
	addFile("escape_sym/pwned.txt", 0o644, "ESCAPED_VIA_SYMLINK")
	addFile("legit/hello.txt", fs.ModeSetuid|0o755, "SAFE_OK")

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arcPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := engine.ExecuteDirectFileExtract(context.Background(), arcPath, engine.DirectExtractJob{
		BaseDestDir: dest,
		UseSmartDir: false,
		WriterOpts: security.RootWriterOptions{
			StrictThreats: false,
			FastOverwrite: true,
		},
	})
	if err != nil {
		t.Fatalf("non-strict extraction should skip threats and extract safe files, got %v", err)
	}
	if res.SkippedThreats < 8 {
		t.Fatalf("expected >= 8 blocked threats in adversarial zip, got %d", res.SkippedThreats)
	}

	// Verify zero files escaped into outer dir or /tmp!
	for _, forbidden := range []string{
		filepath.Join(outer, "escaped_parent.txt"),
		filepath.Join(outer, "escaped_backslash.txt"),
		filepath.Join(outer, "escaped_symlink_dir", "pwned.txt"),
		"/tmp/packvector_abs_escape.txt",
	} {
		if _, statErr := os.Lstat(forbidden); statErr == nil {
			t.Fatalf("CRITICAL ESCAPE: forbidden file created at %s", forbidden)
		}
	}

	// Verify legitimate file extracted cleanly AND had its setuid bit stripped!
	legitPath := filepath.Join(dest, "legit", "hello.txt")
	got, err := os.ReadFile(legitPath)
	if err != nil || string(got) != "SAFE_OK" {
		t.Fatalf("legit file missing or corrupted: got=%q err=%v", string(got), err)
	}
	st, err := os.Lstat(legitPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
		t.Fatalf("setuid/setgid bit leaked onto extracted ZIP entry: %v", st.Mode())
	}
}

// TestEndToEndMaliciousTarGzExtractionConfinement tests real single-pass streaming .tar.gz extraction
// against symlink-before-write (CVE-2025-55188 / ZipSlip), absolute hardlinks, device nodes,
// and strict-mode immediate abort.
func TestEndToEndMaliciousTarGzExtractionConfinement(t *testing.T) {
	outer := t.TempDir()
	dest := filepath.Join(outer, "extract_tar")
	arcPath := filepath.Join(outer, "adversarial.tar.gz")

	var raw bytes.Buffer
	gw := gzip.NewWriter(&raw)
	tw := stdtar.NewWriter(gw)

	writeHdr := func(h *stdtar.Header, body string) {
		if h.Typeflag == stdtar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("tar WriteHeader %q: %v", h.Name, err)
		}
		if len(body) > 0 {
			_, _ = tw.Write([]byte(body))
		}
	}

	// 1. Symlink escape followed by file write through that symlink!
	writeHdr(&stdtar.Header{Name: "sneaky", Typeflag: stdtar.TypeSymlink, Linkname: outer, Mode: 0o777}, "")
	writeHdr(&stdtar.Header{Name: "sneaky/pwned_via_tar.txt", Typeflag: stdtar.TypeReg, Mode: 0o644}, "PWNED")
	// 2. Relative symlink escape
	writeHdr(&stdtar.Header{Name: "sub/up", Typeflag: stdtar.TypeSymlink, Linkname: "../../pwn_rel", Mode: 0o777}, "")
	// 3. Hardlink escape to /etc/passwd
	writeHdr(&stdtar.Header{Name: "steal_passwd", Typeflag: stdtar.TypeLink, Linkname: "/etc/passwd", Mode: 0o644}, "")
	// 4. Path traversal file
	writeHdr(&stdtar.Header{Name: "../tar_slip.txt", Typeflag: stdtar.TypeReg, Mode: 0o644}, "SLIPPED")
	// 5. Device node & FIFO
	writeHdr(&stdtar.Header{Name: "dev_zero", Typeflag: stdtar.TypeChar, Mode: 0o666, Devmajor: 1, Devminor: 5}, "")
	writeHdr(&stdtar.Header{Name: "evil_fifo", Typeflag: stdtar.TypeFifo, Mode: 0o666}, "")
	// 6. Legitimate file
	writeHdr(&stdtar.Header{Name: "clean/ok.txt", Typeflag: stdtar.TypeReg, Mode: 0o4755}, "CLEAN_TAR")

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arcPath, raw.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// Strict mode MUST abort with an error immediately.
	_, strictErr := engine.ExecuteDirectFileExtract(context.Background(), arcPath, engine.DirectExtractJob{
		BaseDestDir: filepath.Join(outer, "strict_out"),
		UseSmartDir: false,
		WriterOpts:  security.RootWriterOptions{StrictThreats: true, FastOverwrite: true},
	})
	if strictErr == nil {
		t.Fatalf("expected StrictThreats=true to abort on malicious tar.gz")
	}

	// Non-strict mode skips malicious entries safely and extracts clean/ok.txt without escapes.
	res, err := engine.ExecuteDirectFileExtract(context.Background(), arcPath, engine.DirectExtractJob{
		BaseDestDir: dest,
		UseSmartDir: false,
		WriterOpts:  security.RootWriterOptions{StrictThreats: false, FastOverwrite: true},
	})
	if err != nil {
		t.Fatalf("non-strict tar.gz extract failed: %v", err)
	}
	if res.SkippedThreats < 4 {
		t.Fatalf("expected >= 4 skipped threats, got %d", res.SkippedThreats)
	}

	for _, forbidden := range []string{
		filepath.Join(outer, "pwned_via_tar.txt"),
		filepath.Join(outer, "tar_slip.txt"),
		filepath.Join(dest, "steal_passwd"),
		filepath.Join(dest, "dev_zero"),
		filepath.Join(dest, "evil_fifo"),
	} {
		if _, statErr := os.Lstat(forbidden); statErr == nil {
			t.Fatalf("CRITICAL: forbidden artifact exists at %s", forbidden)
		}
	}

	got, err := os.ReadFile(filepath.Join(dest, "clean", "ok.txt"))
	if err != nil || string(got) != "CLEAN_TAR" {
		t.Fatalf("legit tar file missing: got=%q err=%v", string(got), err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Lstat(filepath.Join(dest, "clean", "ok.txt"))
		if st.Mode()&fs.ModeSetuid != 0 {
			t.Fatalf("setuid bit not stripped on tar extraction: %v", st.Mode())
		}
	}
}
