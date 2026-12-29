// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package packvector_test

import (
	stdtar "archive/tar"
	stdzip "archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/format/cab"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/wim"
	_ "github.com/scriptk1d/packvector/pkg/format/xar"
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

// TestEndToEndMaliciousCPIOExtractionConfinement tests real newc CPIO extraction confinement
// against path traversal, absolute paths, and symlink escapes.
func TestEndToEndMaliciousCPIOExtractionConfinement(t *testing.T) {
	outer := t.TempDir()
	dest := filepath.Join(outer, "extract_cpio")
	arcPath := filepath.Join(outer, "adversarial.cpio")

	var raw bytes.Buffer
	writeCPIO := func(name string, mode uint32, body string) {
		nameBytes := append([]byte(name), 0)
		hdr := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			1, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(nameBytes), 0)
		raw.WriteString(hdr)
		raw.Write(nameBytes)
		for raw.Len()%4 != 0 {
			raw.WriteByte(0)
		}
		raw.WriteString(body)
		for raw.Len()%4 != 0 {
			raw.WriteByte(0)
		}
	}
	writeCPIO("../cpio_slip.txt", 0o100644, "ESCAPED")
	writeCPIO("/etc/cpio_abs.txt", 0o100644, "ESCAPED")
	writeCPIO("cpio_sym", 0o120777, "/etc/passwd")
	writeCPIO("safe/ok.txt", 0o100644, "CPIO_SAFE")
	writeCPIO("TRAILER!!!", 0, "")

	if err := os.WriteFile(arcPath, raw.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := engine.ExecuteDirectFileExtract(context.Background(), arcPath, engine.DirectExtractJob{
		BaseDestDir: dest,
		UseSmartDir: false,
		WriterOpts:  security.RootWriterOptions{StrictThreats: false, FastOverwrite: true},
	})
	if err != nil {
		t.Fatalf("cpio extract: %v", err)
	}
	if res.SkippedThreats < 3 {
		t.Fatalf("expected >= 3 blocked threats in CPIO, got %d", res.SkippedThreats)
	}
	if _, err := os.Lstat(filepath.Join(outer, "cpio_slip.txt")); err == nil {
		t.Fatalf("CRITICAL: CPIO traversal escaped extraction root!")
	}
	got, err := os.ReadFile(filepath.Join(dest, "safe", "ok.txt"))
	if err != nil || string(got) != "CPIO_SAFE" {
		t.Fatalf("expected safe/ok.txt, got=%q err=%v", string(got), err)
	}
}

// TestEndToEndMaliciousXARAndCABExtractionConfinement verifies XAR (.pkg) and CAB (.cab)
// containers cannot traverse outside destDir via crafted XML TOC or backslash CFFILE paths.
func TestEndToEndMaliciousXARAndCABExtractionConfinement(t *testing.T) {
	outer := t.TempDir()

	// 1. Adversarial XAR archive
	xarPath := filepath.Join(outer, "evil.xar")
	xarDest := filepath.Join(outer, "out_xar")
	payload := []byte("XAR_SAFE_OK")
	tocStr := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><xar><toc>
		<file id="1"><name>../../xar_slip.txt</name><type>file</type><mode>0644</mode>
			<data><length>%d</length><offset>0</offset><size>%d</size><encoding style="application/octet-stream"/></data></file>
		<file id="2"><name>xar_sym</name><type>symlink</type><link>/etc/passwd</link></file>
		<file id="3"><name>ok.txt</name><type>file</type><mode>0644</mode>
			<data><length>%d</length><offset>0</offset><size>%d</size><encoding style="application/octet-stream"/></data></file>
	</toc></xar>`, len(payload), len(payload), len(payload), len(payload))
	var tocZ bytes.Buffer
	zw := zlib.NewWriter(&tocZ)
	_, _ = zw.Write([]byte(tocStr))
	_ = zw.Close()
	var xHdr [28]byte
	copy(xHdr[0:4], "xar!")
	binary.BigEndian.PutUint16(xHdr[4:6], 28)
	binary.BigEndian.PutUint16(xHdr[6:8], 1)
	binary.BigEndian.PutUint64(xHdr[8:16], uint64(tocZ.Len()))
	binary.BigEndian.PutUint64(xHdr[16:24], uint64(len(tocStr)))
	var xarRaw bytes.Buffer
	xarRaw.Write(xHdr[:])
	xarRaw.Write(tocZ.Bytes())
	xarRaw.Write(payload)
	_ = os.WriteFile(xarPath, xarRaw.Bytes(), 0o644)

	xRes, err := engine.ExecuteDirectFileExtract(context.Background(), xarPath, engine.DirectExtractJob{
		BaseDestDir: xarDest,
		UseSmartDir: false,
		WriterOpts:  security.RootWriterOptions{StrictThreats: false, FastOverwrite: true},
	})
	if err != nil {
		t.Fatalf("xar extract: %v", err)
	}
	if xRes.SkippedThreats < 2 {
		t.Fatalf("expected >= 2 blocked threats in XAR, got %d", xRes.SkippedThreats)
	}
	if _, err := os.Lstat(filepath.Join(outer, "xar_slip.txt")); err == nil {
		t.Fatalf("CRITICAL: XAR traversal escaped!")
	}
	if got, err := os.ReadFile(filepath.Join(xarDest, "ok.txt")); err != nil || string(got) != "XAR_SAFE_OK" {
		t.Fatalf("XAR safe entry missing: got=%q err=%v", string(got), err)
	}

	// 2. Adversarial CAB archive (NONE folder) with backslash traversal, drive prefix, and ADS
	cabPath := filepath.Join(outer, "evil.cab")
	cabDest := filepath.Join(outer, "out_cab")
	body := []byte("CAB_SAFE")
	var filesBuf bytes.Buffer
	addCabEnt := func(name string) {
		var fe [16]byte
		binary.LittleEndian.PutUint32(fe[0:4], uint32(len(body)))
		binary.LittleEndian.PutUint16(fe[14:16], 0x80)
		filesBuf.Write(fe[:])
		filesBuf.WriteString(name)
		filesBuf.WriteByte(0)
	}
	addCabEnt(`..\..\cab_slip.dll`)
	addCabEnt(`C:\Windows\evil.dll`)
	addCabEnt(`safe.txt:ads`)
	addCabEnt(`drivers\ok.inf`)

	coffFiles := uint32(36 + 8)
	coffData := coffFiles + uint32(filesBuf.Len())
	var cabRaw bytes.Buffer
	var cHdr [36]byte
	copy(cHdr[0:4], "MSCF")
	binary.LittleEndian.PutUint32(cHdr[8:12], coffData+8+uint32(len(body)))
	binary.LittleEndian.PutUint32(cHdr[16:20], coffFiles)
	cHdr[24] = 3
	cHdr[25] = 1
	binary.LittleEndian.PutUint16(cHdr[26:28], 1)
	binary.LittleEndian.PutUint16(cHdr[28:30], 4)
	cabRaw.Write(cHdr[:])
	var cFolder [8]byte
	binary.LittleEndian.PutUint32(cFolder[0:4], coffData)
	binary.LittleEndian.PutUint16(cFolder[4:6], 1)
	cabRaw.Write(cFolder[:])
	cabRaw.Write(filesBuf.Bytes())
	var cData [8]byte
	binary.LittleEndian.PutUint16(cData[4:6], uint16(len(body)))
	binary.LittleEndian.PutUint16(cData[6:8], uint16(len(body)))
	cabRaw.Write(cData[:])
	cabRaw.Write(body)
	_ = os.WriteFile(cabPath, cabRaw.Bytes(), 0o644)

	cRes, err := engine.ExecuteDirectFileExtract(context.Background(), cabPath, engine.DirectExtractJob{
		BaseDestDir: cabDest,
		UseSmartDir: false,
		WriterOpts:  security.RootWriterOptions{StrictThreats: false, FastOverwrite: true},
	})
	if err != nil {
		t.Fatalf("cab extract: %v", err)
	}
	if cRes.SkippedThreats < 3 {
		t.Fatalf("expected >= 3 blocked threats in CAB, got %d", cRes.SkippedThreats)
	}
	if _, err := os.Lstat(filepath.Join(outer, "cab_slip.dll")); err == nil {
		t.Fatalf("CRITICAL: CAB traversal escaped!")
	}
	if got, err := os.ReadFile(filepath.Join(cabDest, "drivers", "ok.inf")); err != nil || string(got) != "CAB_SAFE" {
		t.Fatalf("CAB safe entry missing: got=%q err=%v", string(got), err)
	}
}
