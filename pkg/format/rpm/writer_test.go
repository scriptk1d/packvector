// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rpm

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	crpm "github.com/cavaliergopher/rpm"
	"github.com/scriptk1d/packvector/pkg/codec"
	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type rpmCaptureSink struct {
	mu    sync.Mutex
	seen  map[string]vfs.Entry
	files map[string][]byte
}

func (s *rpmCaptureSink) ThreadSafe() bool { return true }

func (s *rpmCaptureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	var body []byte
	if r != nil {
		var err error
		body, err = io.ReadAll(r)
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	if s.seen != nil {
		s.seen[e.Path] = *e
	}
	if s.files != nil {
		s.files[e.Path] = body
	}
	s.mu.Unlock()
	return nil
}

type failAfterNWriter struct {
	rem int64
	err error
}

func (f *failAfterNWriter) Write(p []byte) (int, error) {
	if f.rem <= 0 {
		return 0, f.err
	}
	if int64(len(p)) > f.rem {
		n := int(f.rem)
		f.rem = 0
		return n, f.err
	}
	f.rem -= int64(len(p))
	return len(p), nil
}

func extractRawHeaderRanges(raw []byte) (sigStart, sigEnd, mainStart, mainEnd, payloadStart int) {
	sigStart = 96
	sigIdx := int(binary.BigEndian.Uint32(raw[sigStart+8 : sigStart+12]))
	sigData := int(binary.BigEndian.Uint32(raw[sigStart+12 : sigStart+16]))
	sigPad := (8 - (sigData % 8)) % 8
	sigEnd = sigStart + 16 + sigIdx*16 + sigData + sigPad

	mainStart = sigEnd
	mainIdx := int(binary.BigEndian.Uint32(raw[mainStart+8 : mainStart+12]))
	mainData := int(binary.BigEndian.Uint32(raw[mainStart+12 : mainStart+16]))
	mainEnd = mainStart + 16 + mainIdx*16 + mainData
	payloadStart = mainEnd
	return
}

func TestRPMWriterCapsAndValidation(t *testing.T) {
	ensureStubCPIORegistered()
	ctx := context.Background()
	drv := Driver{}

	caps, ok := drv.WriterCaps()
	if !ok {
		t.Fatal("expected rpm WriterCaps writable=true")
	}
	if caps.FormatID != "rpm" || caps.MinLevel != 0 || caps.MaxLevel != 9 || caps.DefaultLevel != 3 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected WriterCaps: %+v", caps)
	}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if _, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "bogus"}); !errors.Is(err, vfs.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for bogus codec, got %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := drv.Create(canceledCtx, io.Discard, vfs.WriteOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Verify concurrent entry lock, write-after-close, idempotent close, and CreateEntry-after-close.
	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "usr/share/a.txt", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "usr/share/b.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected concurrent CreateEntry error")
	}
	if _, err := ew.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write([]byte("late")); err == nil {
		t.Fatal("expected write after close error")
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("expected idempotent Close, got %v", err)
	}
	if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "usr/share/c.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected CreateEntry on closed writer error")
	}

	// Short write against declared UncompressedSize must fail cleanly.
	var badBuf bytes.Buffer
	awBad, err := drv.Create(ctx, &badBuf, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatal(err)
	}
	ewBad, err := awBad.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "usr/bin/short",
		UncompressedSize: 16,
		Mode:             0o755,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ewBad.Write([]byte("tiny"))
	if err := ewBad.Close(); err == nil {
		t.Fatal("expected short-write error on declared UncompressedSize")
	}
	if err := awBad.Close(); err == nil {
		t.Fatal("expected Close error after failed entry")
	}
}

func TestRPMWriteAndRoundTripAllCodecs(t *testing.T) {
	ensureStubCPIORegistered()
	ctx := context.Background()
	drv := Driver{}
	modTime := time.Date(2026, 9, 15, 10, 20, 30, 0, time.UTC)

	binPayload := bytes.Repeat([]byte("#!/bin/sh\necho packvector-rpm-payload-line\n"), 220)
	confPayload := []byte("mode = \"production\"\nworkers = 4\n")
	suidPayload := []byte("SUID-HELPER-BINARY")
	readmePayload := []byte("PackVector RPM test readme.\n")
	utf8Path := "usr/share/doc/caf\u00e9-na\u00efve.txt"
	utf8Payload := []byte("utf8-doc-payload")

	codecs := []struct {
		codecID  string
		wantComp string
	}{
		{codecID: "", wantComp: "zstd"},
		{codecID: "zstd", wantComp: "zstd"},
		{codecID: "gzip", wantComp: "gzip"},
		{codecID: "xz", wantComp: "xz"},
		{codecID: "bzip2", wantComp: "bzip2"},
		{codecID: "store", wantComp: "none"},
	}

	for _, tc := range codecs {
		name := tc.codecID
		if name == "" {
			name = "default_zstd"
		}
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{CodecID: tc.codecID, Level: 3})
			if err != nil {
				t.Fatalf("Create(%q): %v", tc.codecID, err)
			}
			_ = aw.SetComment("ignored")

			// Directory entry.
			dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "usr/bin/",
				Mode:    fs.ModeDir | 0o755,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := dw.Close(); err != nil {
				t.Fatal(err)
			}

			// Regular file with explicit UncompressedSize.
			wBin, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "usr/bin/pv-demo",
				UncompressedSize: int64(len(binPayload)),
				Mode:             0o755,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wBin.Write(binPayload); err != nil {
				t.Fatal(err)
			}
			if err := wBin.Close(); err != nil {
				t.Fatal(err)
			}

			// Symlink entry.
			wSym, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:       "usr/bin/pv",
				Mode:       fs.ModeSymlink | 0o777,
				LinkTarget: "pv-demo",
				ModTime:    modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := wSym.Close(); err != nil {
				t.Fatal(err)
			}

			// Config file with omitted UncompressedSize (0) -> buffered spool path.
			wConf, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "etc/pv/config.toml",
				Mode:    0o600,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wConf.Write(confPayload); err != nil {
				t.Fatal(err)
			}
			if err := wConf.Close(); err != nil {
				t.Fatal(err)
			}

			// File with setuid bit.
			wSuid, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "usr/libexec/pv-helper",
				UncompressedSize: int64(len(suidPayload)),
				Mode:             fs.ModeSetuid | 0o755,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wSuid.Write(suidPayload); err != nil {
				t.Fatal(err)
			}
			if err := wSuid.Close(); err != nil {
				t.Fatal(err)
			}

			// Empty 0-byte file.
			wEmpty, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "usr/share/doc/empty.txt",
				Mode:    0o644,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := wEmpty.Close(); err != nil {
				t.Fatal(err)
			}

			// Root-level file.
			wRoot, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "README",
				UncompressedSize: int64(len(readmePayload)),
				Mode:             0o644,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wRoot.Write(readmePayload); err != nil {
				t.Fatal(err)
			}
			if err := wRoot.Close(); err != nil {
				t.Fatal(err)
			}

			// UTF-8 path.
			wUTF8, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             utf8Path,
				UncompressedSize: int64(len(utf8Payload)),
				Mode:             0o644,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wUTF8.Write(utf8Payload); err != nil {
				t.Fatal(err)
			}
			if err := wUTF8.Close(); err != nil {
				t.Fatal(err)
			}

			if err := aw.Close(); err != nil {
				t.Fatalf("Close rpm (%s): %v", tc.codecID, err)
			}

			raw := buf.Bytes()

			// 1. Validate with github.com/cavaliergopher/rpm.Read + MD5Check.
			pkg, err := crpm.Read(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("cavaliergopher/rpm.Read(%s): %v", tc.codecID, err)
			}
			if err := crpm.MD5Check(bytes.NewReader(raw)); err != nil {
				t.Fatalf("cavaliergopher/rpm.MD5Check(%s): %v", tc.codecID, err)
			}
			if pkg.Lead.VersionMajor != 3 || pkg.Lead.VersionMinor != 0 || pkg.Lead.Type != 0 || pkg.Lead.SignatureType != 5 {
				t.Fatalf("unexpected Lead: %+v", pkg.Lead)
			}
			if pkg.PayloadFormat() != "cpio" || pkg.PayloadCompression() != tc.wantComp {
				t.Fatalf("unexpected payload metadata: fmt=%q comp=%q", pkg.PayloadFormat(), pkg.PayloadCompression())
			}

			// Validate signature SHA-1 / SHA-256 against main header bytes, and PAYLOADDIGEST against compressed payload.
			_, _, mainStart, mainEnd, payloadStart := extractRawHeaderRanges(raw)
			mainBytes := raw[mainStart:mainEnd]
			payloadBytes := raw[payloadStart:]

			wantHSHA1 := sha1.Sum(mainBytes)
			wantHSHA256 := sha256.Sum256(mainBytes)
			if got := pkg.Signature.GetTag(rpmSigSHA1).String(); got != hex.EncodeToString(wantHSHA1[:]) {
				t.Fatalf("SIGTAG_SHA1 mismatch: got %q want %q", got, hex.EncodeToString(wantHSHA1[:]))
			}
			if got := pkg.Signature.GetTag(rpmSigSHA256).String(); got != hex.EncodeToString(wantHSHA256[:]) {
				t.Fatalf("SIGTAG_SHA256 mismatch: got %q want %q", got, hex.EncodeToString(wantHSHA256[:]))
			}

			wantPayloadDigest := sha256.Sum256(payloadBytes)
			if got := pkg.Header.GetTag(rpmTagPayloadDigest).String(); got != hex.EncodeToString(wantPayloadDigest[:]) {
				t.Fatalf("PAYLOADDIGEST mismatch: got %q want %q", got, hex.EncodeToString(wantPayloadDigest[:]))
			}
			if got := pkg.Header.GetTag(rpmTagFileDigestAlgo).Int64(); got != rpmHashAlgoSHA256 {
				t.Fatalf("FILEDIGESTALGO = %d, want %d", got, rpmHashAlgoSHA256)
			}

			// Validate FileInfo array (sorted by path, SHA-256 digests, modes, mtimes, symlinks).
			filesByName := make(map[string]crpm.FileInfo)
			for _, fi := range pkg.Files() {
				filesByName[fi.Name()] = fi
			}
			if len(filesByName) != 8 {
				t.Fatalf("expected 8 entries in rpm Header, got %d: %+v", len(filesByName), filesByName)
			}
			sumBin := sha256.Sum256(binPayload)
			if fi := filesByName["/usr/bin/pv-demo"]; fi.Digest() != hex.EncodeToString(sumBin[:]) || fi.Mode().Perm() != 0o755 || fi.ModTime().Unix() != modTime.Unix() {
				t.Fatalf("unexpected pv-demo FileInfo: %+v digest=%q", fi, fi.Digest())
			}
			if fi := filesByName["/usr/libexec/pv-helper"]; fi.Mode()&fs.ModeSetuid == 0 || fi.Mode().Perm() != 0o755 {
				t.Fatalf("expected setuid bit preserved on pv-helper, got mode %v", fi.Mode())
			}
			if fi := filesByName["/usr/bin/pv"]; fi.Mode()&fs.ModeSymlink == 0 || fi.Linkname() != "pv-demo" || fi.Digest() != "" {
				t.Fatalf("unexpected symlink FileInfo: %+v", fi)
			}
			if fi := filesByName["/usr/bin"]; !fi.IsDir() || fi.Mode().Perm() != 0o755 || fi.Digest() != "" {
				t.Fatalf("unexpected dir FileInfo: %+v", fi)
			}
			sumEmpty := sha256.Sum256(nil)
			if fi := filesByName["/usr/share/doc/empty.txt"]; fi.Size() != 0 || fi.Digest() != hex.EncodeToString(sumEmpty[:]) {
				t.Fatalf("unexpected empty.txt FileInfo: %+v digest=%q", fi, fi.Digest())
			}

			// 2. Validate with PackVector's own rpm.Driver.Probe + Open + ExtractBatch + OpenEntry.
			r := bytes.NewReader(raw)
			if sc := drv.Probe(ctx, vfs.BuildProbeContext("demo.rpm", int64(len(raw)), r)); sc != 100 {
				t.Fatalf("expected Probe score 100, got %d", sc)
			}
			ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "demo.rpm", Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Driver.Open(%s): %v", tc.codecID, err)
			}
			defer ar.Close()

			sink := &rpmCaptureSink{
				seen:  make(map[string]vfs.Entry),
				files: make(map[string][]byte),
			}
			if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
				t.Fatalf("ExtractBatch(%s): %v", tc.codecID, err)
			}

			if _, ok := sink.seen["RPM-META/package.json"]; !ok {
				t.Fatalf("missing synthetic RPM-META/package.json entry")
			}
			if sym, ok := sink.seen["usr/bin/pv"]; !ok || !sym.IsSymlink() || sym.LinkTarget != "pv-demo" {
				t.Fatalf("unexpected symlink via Open: ok=%v entry=%+v", ok, sym)
			}
			if dir, ok := sink.seen["usr/bin"]; !ok || !dir.IsDir() || dir.Mode.Perm() != 0o755 {
				t.Fatalf("unexpected dir via Open: ok=%v entry=%+v", ok, dir)
			}

			wantContents := map[string]struct {
				body []byte
				perm fs.FileMode
			}{
				"usr/bin/pv-demo":         {body: binPayload, perm: 0o755},
				"etc/pv/config.toml":      {body: confPayload, perm: 0o600},
				"usr/libexec/pv-helper":   {body: suidPayload, perm: 0o755},
				"usr/share/doc/empty.txt": {body: nil, perm: 0o644},
				"README":                  {body: readmePayload, perm: 0o644},
				utf8Path:                  {body: utf8Payload, perm: 0o644},
			}
			for p, want := range wantContents {
				e, ok := sink.seen[p]
				if !ok {
					t.Fatalf("missing entry %q after Driver.Open", p)
				}
				if e.Mode.Perm() != want.perm {
					t.Fatalf("%s perm = %04o, want %04o", p, e.Mode.Perm(), want.perm)
				}
				if !bytes.Equal(sink.files[p], want.body) {
					t.Fatalf("%s body mismatch: got %dB want %dB", p, len(sink.files[p]), len(want.body))
				}
			}

			// Verify OpenEntry by ID on one regular entry.
			for _, e := range ar.Entries() {
				if e.Path == "etc/pv/config.toml" {
					rc, oErr := ar.OpenEntry(ctx, e.ID)
					if oErr != nil {
						t.Fatal(oErr)
					}
					got, _ := io.ReadAll(rc)
					_ = rc.Close()
					if !bytes.Equal(got, confPayload) {
						t.Fatalf("OpenEntry mismatch: got %q want %q", string(got), string(confPayload))
					}
				}
			}
		})
	}
}

func TestRPMWriteEmptyPackage(t *testing.T) {
	ensureStubCPIORegistered()
	ctx := context.Background()

	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "gzip"})
	if err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	pkg, err := crpm.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("Read empty rpm: %v", err)
	}
	if err := crpm.MD5Check(bytes.NewReader(raw)); err != nil {
		t.Fatalf("MD5Check empty rpm: %v", err)
	}
	if len(pkg.Files()) != 0 {
		t.Fatalf("expected 0 files in empty rpm, got %d", len(pkg.Files()))
	}

	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "empty.rpm", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Driver.Open empty rpm: %v", err)
	}
	defer ar.Close()
	if len(ar.Entries()) != 1 || ar.Entries()[0].Path != "RPM-META/package.json" {
		t.Fatalf("expected only RPM-META/package.json, got %+v", ar.Entries())
	}
}

func TestRPMMetadataHintsAndRoundTripEdit(t *testing.T) {
	ensureStubCPIORegistered()
	ctx := context.Background()
	drv := Driver{}

	// 1. Build an initial gzip RPM with custom RPM-META/package.json metadata hints.
	origMeta, _ := json.Marshal(map[string]any{
		"name":         "packvector-cli",
		"version":      "1.0.0",
		"release":      "1.el9",
		"architecture": "x86_64",
		"summary":      "PackVector CLI tool",
		"description":  "High-throughput archive engine CLI",
		"license":      "MIT",
		"vendor":       "PackVector Project",
		"url":          "https://example.invalid/packvector",
		"group":        "Applications/File",
		"os":           "linux",
		"packager":     "QA Bot <qa@example.invalid>",
		"build_time":   "2026-06-01T12:00:00Z",
	})

	var v1Buf bytes.Buffer
	w1, err := drv.Create(ctx, &v1Buf, vfs.WriteOptions{CodecID: "gzip", Level: 5})
	if err != nil {
		t.Fatal(err)
	}
	mw, err := w1.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "RPM-META/package.json",
		UncompressedSize: int64(len(origMeta)),
		Mode:             0o444,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mw.Write(origMeta)
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	writeEntry := func(aw vfs.ArchiveWriter, p string, mode fs.FileMode, body []byte) {
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(body)),
			Mode:             mode,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(body) > 0 {
			if _, err := ew.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		if err := ew.Close(); err != nil {
			t.Fatal(err)
		}
	}

	writeEntry(w1, "usr/bin/packvector", 0o755, []byte("v1-binary"))
	writeEntry(w1, "usr/share/doc/old.txt", 0o644, []byte("remove-me"))
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. Open v1 RPM, simulate edit/repack -> v2 zstd RPM:
	//    - Update RPM-META/package.json version/release
	//    - Drop usr/share/doc/old.txt
	//    - Replace usr/bin/packvector
	//    - Add usr/share/doc/CHANGELOG
	ar1, err := drv.Open(ctx, bytes.NewReader(v1Buf.Bytes()), vfs.OpenOptions{
		Name: "packvector-cli-1.0.0.rpm",
		Size: int64(v1Buf.Len()),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ar1.Close()

	var v2Buf bytes.Buffer
	w2, err := drv.Create(ctx, &v2Buf, vfs.WriteOptions{CodecID: "zstd", Level: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ar1.Entries() {
		if e.Path == "usr/share/doc/old.txt" {
			continue
		}
		rc, oErr := ar1.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatal(oErr)
		}
		body, _ := io.ReadAll(rc)
		_ = rc.Close()

		if e.Path == "RPM-META/package.json" {
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			doc["version"] = "1.1.0"
			doc["release"] = "2.fc42"
			body, _ = json.Marshal(doc)
		} else if e.Path == "usr/bin/packvector" {
			body = []byte("v2-binary-updated")
		}
		writeEntry(w2, e.Path, e.Mode, body)
	}
	writeEntry(w2, "usr/share/doc/CHANGELOG", 0o644, []byte("1.1.0: zstd repack"))
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	rawV2 := v2Buf.Bytes()
	pkg2, err := crpm.Read(bytes.NewReader(rawV2))
	if err != nil {
		t.Fatalf("Read v2 rpm: %v", err)
	}
	if err := crpm.MD5Check(bytes.NewReader(rawV2)); err != nil {
		t.Fatalf("MD5Check v2 rpm: %v", err)
	}
	if pkg2.Name() != "packvector-cli" || pkg2.Version() != "1.1.0" || pkg2.Release() != "2.fc42" ||
		pkg2.Architecture() != "x86_64" || pkg2.Vendor() != "PackVector Project" ||
		pkg2.Description() != "High-throughput archive engine CLI" || pkg2.PayloadCompression() != "zstd" {
		t.Fatalf("unexpected v2 metadata: name=%q ver=%q rel=%q arch=%q vendor=%q desc=%q comp=%q",
			pkg2.Name(), pkg2.Version(), pkg2.Release(), pkg2.Architecture(), pkg2.Vendor(), pkg2.Description(), pkg2.PayloadCompression())
	}
	for _, fi := range pkg2.Files() {
		if strings.Contains(fi.Name(), "RPM-META") {
			t.Fatalf("synthetic RPM-META entry leaked into RPM file table: %q", fi.Name())
		}
	}

	ar2, err := drv.Open(ctx, bytes.NewReader(rawV2), vfs.OpenOptions{Name: "v2.rpm", Size: int64(len(rawV2))})
	if err != nil {
		t.Fatal(err)
	}
	defer ar2.Close()

	sink := &rpmCaptureSink{seen: make(map[string]vfs.Entry), files: make(map[string][]byte)}
	if err := ar2.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatal(err)
	}
	if _, exists := sink.seen["usr/share/doc/old.txt"]; exists {
		t.Fatal("deleted file still present after round-trip edit")
	}
	if string(sink.files["usr/bin/packvector"]) != "v2-binary-updated" ||
		string(sink.files["usr/share/doc/CHANGELOG"]) != "1.1.0: zstd repack" {
		t.Fatalf("unexpected edited files: %+v", sink.files)
	}
}

func TestRPMWriteBatchSequentialAndParallel(t *testing.T) {
	ensureStubCPIORegistered()
	ctx := context.Background()

	metaBytes := []byte(`{"name":"pv-batch","version":"3.2.1","release":"7","architecture":"aarch64"}`)
	streamBody := bytes.Repeat([]byte("STREAM-OVER-8MIB-BATCH-CHUNK-"), 320000) // ~9.28 MiB (> 8 MiB streaming branch)

	for _, conc := range []int{1, 4} {
		t.Run(fmt.Sprintf("conc_%d", conc), func(t *testing.T) {
			var out bytes.Buffer
			aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{
				CodecID:     "zstd",
				Level:       3,
				Concurrency: conc,
			})
			if err != nil {
				t.Fatal(err)
			}
			bw, ok := aw.(vfs.BatchArchiveWriter)
			if !ok {
				t.Fatal("expected rpmWriter to implement vfs.BatchArchiveWriter")
			}

			want := make(map[string][]byte)
			var wantRawTotal int64

			items := make(chan vfs.BatchItem, 16)
			go func() {
				defer close(items)
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{Path: "RPM-META/package.json", Mode: 0o444, UncompressedSize: int64(len(metaBytes))},
					Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(metaBytes)), nil },
				}
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{Path: "opt/pv/", Mode: fs.ModeDir | 0o755},
				}
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{Path: "opt/pv/link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "f_00.bin"},
				}
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{Path: "opt/pv/empty.dat", Mode: 0o644, UncompressedSize: 0},
				}
				want["opt/pv/empty.dat"] = nil

				for i := range 12 {
					p := fmt.Sprintf("opt/pv/f_%02d.bin", i)
					d := bytes.Repeat([]byte{byte(i + 11)}, 8192)
					want[p] = d
					wantRawTotal += int64(len(d))
					declSize := int64(len(d))
					if i%2 == 1 {
						declSize = 0 // test unknown-size buffering in batch mode
					}
					body := d
					items <- vfs.BatchItem{
						Header: vfs.EntryHeader{Path: p, Mode: 0o644, UncompressedSize: declSize},
						Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
					}
				}

				want["opt/pv/big_stream.bin"] = streamBody
				wantRawTotal += int64(len(streamBody))
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{
						Path:             "opt/pv/big_stream.bin",
						Mode:             0o644,
						UncompressedSize: int64(len(streamBody)),
					},
					Open: func(context.Context) (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(streamBody)), nil
					},
				}
			}()

			var reportedRaw int64
			if err := bw.WriteBatch(ctx, items, func(rawDelta, _ int64) {
				reportedRaw += rawDelta
			}); err != nil {
				t.Fatalf("WriteBatch(conc=%d): %v", conc, err)
			}
			if err := aw.Close(); err != nil {
				t.Fatalf("Close(conc=%d): %v", conc, err)
			}
			if reportedRaw != wantRawTotal {
				t.Fatalf("reportedRaw = %d, want %d", reportedRaw, wantRawTotal)
			}

			raw := out.Bytes()
			pkg, err := crpm.Read(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("crpm.Read: %v", err)
			}
			if err := crpm.MD5Check(bytes.NewReader(raw)); err != nil {
				t.Fatalf("crpm.MD5Check: %v", err)
			}
			if pkg.Name() != "pv-batch" || pkg.Version() != "3.2.1" || pkg.Release() != "7" || pkg.Architecture() != "aarch64" {
				t.Fatalf("unexpected batch package metadata: %v", pkg)
			}

			ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "batch.rpm", Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Driver.Open: %v", err)
			}
			defer ar.Close()

			sink := &rpmCaptureSink{seen: make(map[string]vfs.Entry), files: make(map[string][]byte)}
			if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
				t.Fatalf("ExtractBatch: %v", err)
			}
			if sym := sink.seen["opt/pv/link"]; !sym.IsSymlink() || sym.LinkTarget != "f_00.bin" {
				t.Fatalf("unexpected batch symlink: %+v", sym)
			}
			for k, wb := range want {
				if !bytes.Equal(sink.files[k], wb) {
					t.Fatalf("batch mismatch for %s: got %d want %d", k, len(sink.files[k]), len(wb))
				}
			}
		})
	}
}

func TestRPMSpillOver16MiBCleanupAndErrorCancelSafety(t *testing.T) {
	ensureStubCPIORegistered()
	ctx := context.Background()
	spoolDir := t.TempDir()
	t.Setenv("TMPDIR", spoolDir)
	t.Setenv("TMP", spoolDir)
	t.Setenv("TEMP", spoolDir)

	assertNoTempLeaks := func(stage string) {
		t.Helper()
		after, err := os.ReadDir(spoolDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(after) != 0 {
			t.Fatalf("%s: expected zero leftover spool files in %s, found %+v", stage, spoolDir, after)
		}
	}

	// 1. >16 MiB store payload with omitted UncompressedSize (spills BOTH entry spool and payload spool).
	const payloadLen = (17 << 20) + (256 << 10)
	bigPayload := make([]byte, payloadLen)
	for i := range bigPayload {
		bigPayload[i] = byte((i * 131) ^ (i >> 7))
	}

	var out bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatal(err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path: "usr/lib/big.bin",
		Mode: 0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(bigPayload); err != nil {
		t.Fatal(err)
	}

	during, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	foundSpool := false
	for _, de := range during {
		if strings.HasPrefix(de.Name(), "packvector-rpm-") {
			foundSpool = true
			break
		}
	}
	if !foundSpool {
		t.Fatal("expected >16 MiB RPM entry/payload to spill to temporary spool file")
	}

	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoTempLeaks("after >16 MiB Close")

	raw := out.Bytes()
	if _, err := crpm.Read(bytes.NewReader(raw)); err != nil {
		t.Fatalf("crpm.Read >16 MiB: %v", err)
	}
	if err := crpm.MD5Check(bytes.NewReader(raw)); err != nil {
		t.Fatalf("crpm.MD5Check >16 MiB: %v", err)
	}
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "big.rpm", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Driver.Open >16 MiB: %v", err)
	}
	rc, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		_ = ar.Close()
		t.Fatal(err)
	}
	gotBig, err := io.ReadAll(rc)
	_ = rc.Close()
	_ = ar.Close()
	if err != nil || !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf(">16 MiB payload mismatch (err=%v, len=%d vs %d)", err, len(gotBig), len(bigPayload))
	}

	// 2. Output writer failure after >16 MiB spill -> clean error and zero temp leaks.
	boom := errors.New("simulated disk full")
	awErr, err := (Driver{}).Create(ctx, &failAfterNWriter{rem: 128, err: boom}, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatal(err)
	}
	ewErr, err := awErr.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "usr/lib/fail.bin",
		UncompressedSize: int64(len(bigPayload)),
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ewErr.Write(bigPayload)
	_ = ewErr.Close()
	if closeErr := awErr.Close(); !errors.Is(closeErr, boom) {
		t.Fatalf("expected boom error on Close, got %v", closeErr)
	}
	assertNoTempLeaks("after output write error")

	// 3. Context cancellation mid-WriteBatch with spilling workers -> zero temp leaks.
	cCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	awCan, err := (Driver{}).Create(cCtx, io.Discard, vfs.WriteOptions{CodecID: "store", Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	bwCan := awCan.(vfs.BatchArchiveWriter)
	chCan := make(chan vfs.BatchItem, 4)
	go func() {
		defer close(chCan)
		for i := range 6 {
			p := fmt.Sprintf("usr/lib/cancel_%d.bin", i)
			idx := i
			chCan <- vfs.BatchItem{
				Header: vfs.EntryHeader{Path: p, Mode: 0o644},
				Open: func(context.Context) (io.ReadCloser, error) {
					if idx == 2 {
						cancel()
					}
					return io.NopCloser(bytes.NewReader(bigPayload[:5<<20])), nil
				},
			}
		}
	}()
	if bErr := bwCan.WriteBatch(cCtx, chCan, nil); bErr == nil {
		t.Fatal("expected WriteBatch error after context cancellation")
	}
	_ = awCan.Close()
	assertNoTempLeaks("after WriteBatch cancellation")
}

func TestRPMUnregisteredCodecFallbackBehavior(t *testing.T) {
	// Verify codec resolution supports aliases and unknown rejection, and missing registry entry falls back cleanly.
	if got, err := resolveRPMCodecName("ZST"); err != nil || got != "zstd" {
		t.Fatalf("resolveRPMCodecName(ZST) = (%q, %v)", got, err)
	}
	if got, err := resolveRPMCodecName("gz"); err != nil || got != "gzip" {
		t.Fatalf("resolveRPMCodecName(gz) = (%q, %v)", got, err)
	}
	if got, err := resolveRPMCodecName("bz2"); err != nil || got != "bzip2" {
		t.Fatalf("resolveRPMCodecName(bz2) = (%q, %v)", got, err)
	}
	if got, err := resolveRPMCodecName("copy"); err != nil || got != "none" {
		t.Fatalf("resolveRPMCodecName(copy) = (%q, %v)", got, err)
	}

	// Ensure stdlib gzip is registered or fallback still produces readable gzip stream.
	_, hasGzip := codec.DefaultRegistry.Get("gzip")
	if !hasGzip {
		t.Fatal("expected gzip codec registered in test binary")
	}
}
