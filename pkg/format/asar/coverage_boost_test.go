// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package asar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"slices"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestASARMetadataAndBatchRoundTrip(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if exts := drv.Extensions(); !slices.Contains(exts, ".asar") {
		t.Fatalf("expected .asar extension, got %v", exts)
	}
	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := aw.SetComment("ignored"); err != nil {
		t.Fatalf("SetComment failed: %v", err)
	}

	// Build a multi-block payload (> 4 MiB) to exercise computeASARIntegrity multi-block path.
	big := bytes.Repeat([]byte("A1B2C3D4"), (asarIntegrityBlock+512)/8)
	small := []byte("hello-asar-batch")

	items := make(chan vfs.BatchItem, 5)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "dir/", Mode: fs.ModeDir | 0o755}}
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "dir/link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "small.txt"}}
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "dir/small.txt", Mode: 0o644, UncompressedSize: int64(len(small))},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(small)), nil },
	}
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "dir/big.bin", Mode: 0o755, UncompressedSize: int64(len(big))},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(big)), nil },
	}
	// Item with unknown size (-1) to hit io.ReadAll path.
	unknown := []byte("unknown-size-payload")
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "unknown.bin", Mode: 0o644, UncompressedSize: -1},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(unknown)), nil },
	}
	close(items)

	var seenRaw int64
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, func(rawDelta, _ int64) {
		seenRaw += rawDelta
	}); err != nil {
		t.Fatalf("WriteBatch failed: %v", err)
	}
	wantRaw := int64(len(small) + len(big) + len(unknown))
	if seenRaw != wantRaw {
		t.Fatalf("onBytes raw total = %d, want %d", seenRaw, wantRaw)
	}

	// Write a second > 4 MiB file via CreateEntry+Write AFTER WriteBatch (exercises chunk-aware hashBlockFromSpool).
	postPayload := bytes.Repeat([]byte("Z9Y8X7W6"), (asarIntegrityBlock+1024)/8)
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "post.bin", Mode: 0o644})
	if err != nil {
		t.Fatalf("CreateEntry post.bin failed: %v", err)
	}
	// Write in two chunks straddling the 4 MiB boundary.
	split := asarIntegrityBlock - 128
	if _, err := ew.Write(postPayload[:split]); err != nil {
		t.Fatalf("Write part1 failed: %v", err)
	}
	if _, err := ew.Write(postPayload[split:]); err != nil {
		t.Fatalf("Write part2 failed: %v", err)
	}
	if err := ew.Close(); err != nil {
		t.Fatalf("Close post.bin failed: %v", err)
	}
	// Verify post.bin's block 0 hash matches exact SHA-256 of first 4 MiB.
	postNode := aw.(*archiveWriter).root.Files["post.bin"]
	if postNode == nil || postNode.Integrity == nil || len(postNode.Integrity.Blocks) != 2 {
		t.Fatalf("unexpected post.bin integrity: %+v", postNode)
	}
	wantBlock0 := sha256.Sum256(postPayload[:asarIntegrityBlock])
	if postNode.Integrity.Blocks[0] != hex.EncodeToString(wantBlock0[:]) {
		t.Fatalf("post.bin block[0] hash mismatch: got %s, want %s",
			postNode.Integrity.Blocks[0], hex.EncodeToString(wantBlock0[:]))
	}
	wantBlock1 := sha256.Sum256(postPayload[asarIntegrityBlock:])
	if postNode.Integrity.Blocks[1] != hex.EncodeToString(wantBlock1[:]) {
		t.Fatalf("post.bin block[1] hash mismatch: got %s, want %s",
			postNode.Integrity.Blocks[1], hex.EncodeToString(wantBlock1[:]))
	}

	if err := aw.Close(); err != nil {
		t.Fatalf("Close archive failed: %v", err)
	}
	// Double close is a safe no-op.
	if err := aw.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	raw := buf.Bytes()
	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer ar.Close()

	_ = ar.Caps()
	if c := ar.Comment(); c != "" {
		t.Fatalf("expected empty comment, got %q", c)
	}

	sink := &memSink{
		files: make(map[string][]byte),
		dirs:  make(map[string]bool),
		links: make(map[string]string),
	}
	entries := ar.Entries()
	ids := make([]vfs.EntryID, len(entries))
	for i, e := range entries {
		ids[i] = e.ID
	}
	if err := ar.ExtractBatch(ctx, ids, sink); err != nil {
		t.Fatalf("ExtractBatch failed: %v", err)
	}
	if !bytes.Equal(sink.files["dir/small.txt"], small) {
		t.Fatalf("dir/small.txt mismatch")
	}
	if !bytes.Equal(sink.files["dir/big.bin"], big) {
		t.Fatalf("dir/big.bin mismatch")
	}
	if !bytes.Equal(sink.files["unknown.bin"], unknown) {
		t.Fatalf("unknown.bin mismatch")
	}
	if !bytes.Equal(sink.files["post.bin"], postPayload) {
		t.Fatalf("post.bin mismatch")
	}
	if sink.links["dir/link"] != "small.txt" {
		t.Fatalf("dir/link target = %q, want small.txt", sink.links["dir/link"])
	}
}

func TestASARWriteBatchOpenErrorAndSpoolSpill(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	boom := errors.New("boom-open")
	items := make(chan vfs.BatchItem, 1)
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "fail.txt", Mode: 0o644, UncompressedSize: 4},
		Open:   func(context.Context) (io.ReadCloser, error) { return nil, boom },
	}
	close(items)
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, nil); !errors.Is(err, boom) {
		t.Fatalf("expected boom error, got %v", err)
	}
	_ = aw.Close()

	// Exercise spillToTemp and cleanup on a fresh spool.
	var sp asarSpool
	defer sp.cleanup()
	if err := sp.WriteOwned([]byte("chunk-1-")); err != nil {
		t.Fatalf("WriteOwned failed: %v", err)
	}
	if _, err := sp.Write([]byte("mem-1-")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := sp.spillToTemp(); err != nil {
		t.Fatalf("spillToTemp failed: %v", err)
	}
	if err := sp.WriteOwned([]byte("spilled-2")); err != nil {
		t.Fatalf("spilled WriteOwned failed: %v", err)
	}
	var out bytes.Buffer
	if err := sp.copyTo(&out); err != nil {
		t.Fatalf("copyTo failed: %v", err)
	}
	if got := out.String(); got != "chunk-1-mem-1-spilled-2" {
		t.Fatalf("spool round-trip = %q, want chunk-1-mem-1-spilled-2", got)
	}
}
