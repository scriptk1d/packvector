// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package warc

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type warcSink struct {
	files map[string][]byte
}

func (s *warcSink) ThreadSafe() bool { return false }
func (s *warcSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if e.IsDir() {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.files[e.Path] = b
	return nil
}

func TestWARCMetadataBatchAndBufferedEntry(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if exts := drv.Extensions(); !slices.Contains(exts, ".warc") {
		t.Fatalf("expected .warc extension, got %v", exts)
	}
	if _, ok := drv.WriterCaps(); !ok {
		t.Fatal("expected WARC driver to be writable")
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

	// Directory entry (nopWriteCloser)
	dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/", Mode: fs.ModeDir | 0o755})
	if err != nil {
		t.Fatalf("CreateEntry dir failed: %v", err)
	}
	_, _ = dw.Write([]byte("ignored"))
	_ = dw.Close()

	// Buffered entry (unknown size -1)
	bufData := []byte("buffered-warc-payload")
	bw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/buf.txt", Mode: 0o644, UncompressedSize: -1, ModTime: time.Unix(1700000000, 0).UTC()})
	if err != nil {
		t.Fatalf("CreateEntry buffered failed: %v", err)
	}
	if _, err := bw.Write(bufData); err != nil {
		t.Fatalf("buffered Write failed: %v", err)
	}
	if err := bw.Close(); err != nil {
		t.Fatalf("buffered Close failed: %v", err)
	}

	// WriteBatch with empty, known-size, shrunk-size (zero-pad), and unknown-size items.
	known := []byte("known-size-data")
	shrunk := []byte("abc")
	unknown := []byte("unknown-batch-data")
	items := make(chan vfs.BatchItem, 5)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "empty.txt", Mode: 0o644, UncompressedSize: 0}}
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "known.txt", Mode: 0o644, UncompressedSize: int64(len(known))},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(known)), nil },
	}
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "shrunk.bin", Mode: 0o644, UncompressedSize: 8},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(shrunk)), nil },
	}
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "unknown.txt", Mode: 0o644, UncompressedSize: -1},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(unknown)), nil },
	}
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "skipdir/", Mode: fs.ModeDir | 0o755}}
	close(items)

	var seen int64
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, func(rawDelta, _ int64) {
		seen += rawDelta
	}); err != nil {
		t.Fatalf("WriteBatch failed: %v", err)
	}
	if seen == 0 {
		t.Fatal("expected non-zero onBytes delta")
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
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
	if ar.Comment() != "WARC/1.1" {
		t.Fatalf("expected WARC/1.1 comment, got %q", ar.Comment())
	}

	sink := &warcSink{files: make(map[string][]byte)}
	entries := ar.Entries()
	ids := make([]vfs.EntryID, len(entries))
	for i, e := range entries {
		ids[i] = e.ID
	}
	if err := ar.ExtractBatch(ctx, ids, sink); err != nil {
		t.Fatalf("ExtractBatch failed: %v", err)
	}
	if !bytes.Equal(sink.files["dir/buf.txt"], bufData) {
		t.Fatalf("dir/buf.txt mismatch: got %q", sink.files["dir/buf.txt"])
	}
	if !bytes.Equal(sink.files["known.txt"], known) {
		t.Fatalf("known.txt mismatch")
	}
	if !bytes.Equal(sink.files["unknown.txt"], unknown) {
		t.Fatalf("unknown.txt mismatch")
	}
	if !bytes.Equal(sink.files["shrunk.bin"], append(shrunk, make([]byte, 5)...)) {
		t.Fatalf("shrunk.bin mismatch: got %x", sink.files["shrunk.bin"])
	}
}

func TestWARCDirectEntryLengthGuard(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "exact.txt", Mode: 0o644, UncompressedSize: 5})
	if err != nil {
		t.Fatalf("CreateEntry failed: %v", err)
	}
	if _, err := ew.Write([]byte("123456")); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected overflow error, got %v", err)
	}
	if _, err := ew.Write([]byte("123")); err != nil {
		t.Fatalf("partial write failed: %v", err)
	}
	if err := ew.Close(); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated error on Close, got %v", err)
	}
}
