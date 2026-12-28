// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package tar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"

	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestCompressedTarArenaPreviewCache(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zstd", Level: 3})
	if err != nil {
		t.Fatalf("Create tar.zst: %v", err)
	}
	want := make(map[string]string)
	for i := range 50 {
		name := fmt.Sprintf("pkg/file_%02d.txt", i)
		body := fmt.Sprintf("cached preview payload #%02d for PackVector streaming tar arena", i)
		want[name] = body
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			Mode:             0o644,
			UncompressedSize: int64(len(body)),
		})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		_, _ = ew.Write([]byte(body))
		_ = ew.Close()
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close tar.zst: %v", err)
	}

	raw := buf.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "bundle.tar.zst",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open tar.zst: %v", err)
	}
	defer ar.Close()

	tarR := ar.(*archiveReader)
	if len(tarR.cacheSpans) != 50 {
		t.Fatalf("expected all 50 small entries cached in contiguous arena, got %d", len(tarR.cacheSpans))
	}

	// Verify reverse-order random access hits arena cleanly and matches byte-for-byte.
	entries := ar.Entries()
	for i := len(entries) - 1; i >= 0; i-- {
		rc, err := ar.OpenEntry(ctx, entries[i].ID)
		if err != nil {
			t.Fatalf("OpenEntry %d: %v", i, err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != want[entries[i].Path] {
			t.Fatalf("entry %s mismatch: got %q want %q", entries[i].Path, string(got), want[entries[i].Path])
		}
	}
}
