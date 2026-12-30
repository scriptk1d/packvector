// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package tar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"testing"

	_ "github.com/scriptk1d/packvector/pkg/codec/lzip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestTarLzipCreateOpenAndExtract(t *testing.T) {
	ctx := context.Background()
	d := Driver{}

	if !slices.Contains(d.Extensions(), ".tar.lz") {
		t.Fatalf("expected .tar.lz in Driver.Extensions(), got %v", d.Extensions())
	}

	var buf bytes.Buffer
	aw, err := d.Create(ctx, &buf, vfs.WriteOptions{
		CodecID:     "lzip",
		Level:       3,
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("Create tar.lz: %v", err)
	}

	want := make(map[string][]byte)
	// Directory
	dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "pkg", Mode: fs.ModeDir | 0o755})
	if err != nil {
		t.Fatalf("CreateEntry dir: %v", err)
	}
	_ = dw.Close()

	// Empty file
	ewEmpty, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "pkg/empty.txt", Mode: 0o644, UncompressedSize: 0})
	if err != nil {
		t.Fatalf("CreateEntry empty: %v", err)
	}
	_ = ewEmpty.Close()
	want["pkg/empty.txt"] = nil

	// Small and larger regular files (> 2.5 MiB total to exercise multi-member parallel LZIP in tar.lz!)
	for i := range 20 {
		name := fmt.Sprintf("pkg/part_%02d.bin", i)
		payload := bytes.Repeat([]byte(fmt.Sprintf("tar-lzip-entry-%02d-0123456789abcdef\n", i)), 4000)
		want[name] = payload
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			Mode:             0o644,
			UncompressedSize: int64(len(payload)),
		})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		if _, err := ew.Write(payload); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("Close %s: %v", name, err)
		}
	}

	// Symlink
	sw, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:       "pkg/latest.bin",
		Mode:       fs.ModeSymlink | 0o777,
		LinkTarget: "part_00.bin",
	})
	if err != nil {
		t.Fatalf("CreateEntry symlink: %v", err)
	}
	_ = sw.Close()

	if err := aw.Close(); err != nil {
		t.Fatalf("Close tar.lz: %v", err)
	}

	raw := buf.Bytes()
	if len(raw) < 6 || string(raw[:4]) != "LZIP" {
		t.Fatalf("expected LZIP magic prefix, got %x", raw[:min(len(raw), 6)])
	}

	// Verify Probe scores: name+magic=98, name-only=85, magic-only extensionless=96.
	if sc := d.Probe(ctx, vfs.BuildProbeContext("bundle.tar.lz", int64(len(raw)), bytes.NewReader(raw))); sc != 98 {
		t.Fatalf("Probe(name+magic) = %d, want 98", sc)
	}
	if sc := d.Probe(ctx, vfs.ProbeContext{Name: "bundle.tar.lz"}); sc != 85 {
		t.Fatalf("Probe(name-only) = %d, want 85", sc)
	}
	if sc := d.Probe(ctx, vfs.BuildProbeContext("extensionless.bin", int64(len(raw)), bytes.NewReader(raw))); sc != 96 {
		t.Fatalf("Probe(magic-only) = %d, want 96", sc)
	}

	probe := vfs.BuildProbeContext("bundle.tar.lz", int64(len(raw)), bytes.NewReader(raw))
	if !d.CanDirectExtract(ctx, probe) {
		t.Fatal("expected CanDirectExtract == true for .tar.lz")
	}

	// 1. Open + OpenEntry + ExtractBatch.
	ar, err := d.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name:        "bundle.tar.lz",
		Size:        int64(len(raw)),
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("Open tar.lz: %v", err)
	}
	defer ar.Close()

	if ar.Caps().FormatID != "tar.lzip" {
		t.Fatalf("FormatID = %q, want tar.lzip", ar.Caps().FormatID)
	}

	entries := ar.Entries()
	if len(entries) != 23 {
		t.Fatalf("expected 23 entries, got %d", len(entries))
	}
	if entries[0].Method != "Tar/LZIP" {
		t.Fatalf("Method = %q, want Tar/LZIP", entries[0].Method)
	}

	for _, e := range entries {
		if !e.Mode.IsRegular() {
			continue
		}
		rc, err := ar.OpenEntry(ctx, e.ID)
		if err != nil {
			t.Fatalf("OpenEntry %s: %v", e.Path, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll %s: %v", e.Path, err)
		}
		if !bytes.Equal(got, want[e.Path]) {
			t.Fatalf("OpenEntry %s mismatch: len=%d want=%d", e.Path, len(got), len(want[e.Path]))
		}
	}

	batchSink := &tarTestBufferedSink{payload: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, batchSink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for k, w := range want {
		if !bytes.Equal(batchSink.payload[k], w) {
			t.Fatalf("ExtractBatch mismatch for %s: len=%d want=%d", k, len(batchSink.payload[k]), len(w))
		}
	}

	// 2. DirectExtract.
	directSink := &tarTestBufferedSink{payload: make(map[string][]byte)}
	if err := d.ExtractDirect(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name:        "bundle.tar.lz",
		Size:        int64(len(raw)),
		Concurrency: 4,
	}, directSink); err != nil {
		t.Fatalf("ExtractDirect: %v", err)
	}
	for k, w := range want {
		if !bytes.Equal(directSink.payload[k], w) {
			t.Fatalf("ExtractDirect mismatch for %s: len=%d want=%d", k, len(directSink.payload[k]), len(w))
		}
	}
}
