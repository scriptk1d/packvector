// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wad

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"slices"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type wadSink struct {
	files map[string][]byte
}

func (s *wadSink) ThreadSafe() bool { return false }
func (s *wadSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.files[e.Path] = b
	return nil
}

func TestWADMetadataWriteBatchAndExtract(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if !slices.Contains(drv.Extensions(), ".wad") {
		t.Fatalf("expected .wad extension, got %v", drv.Extensions())
	}
	if _, ok := drv.WriterCaps(); !ok {
		t.Fatal("expected WAD writable")
	}
	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error on nil writer")
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := aw.SetComment("ignored"); err != nil {
		t.Fatalf("SetComment failed: %v", err)
	}
	dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "lumps/", Mode: fs.ModeDir | 0o755})
	if err != nil {
		t.Fatalf("CreateEntry dir failed: %v", err)
	}
	_, _ = dw.Write([]byte("skip"))
	_ = dw.Close()

	files := map[string][]byte{
		"PLAYPAL":  []byte("PALETTE-BYTES"),
		"COLORMAP": bytes.Repeat([]byte{0x01, 0x02}, 64),
		"EMPTY":    nil,
	}
	items := make(chan vfs.BatchItem, 4)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "skipdir/", Mode: fs.ModeDir | 0o755}}
	for _, p := range []string{"PLAYPAL", "COLORMAP", "EMPTY"} {
		body := files[p]
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: p, Mode: 0o644, UncompressedSize: int64(len(body))},
			Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
		}
	}
	close(items)

	var seen int64
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, func(rawDelta, _ int64) {
		seen += rawDelta
	}); err != nil {
		t.Fatalf("WriteBatch failed: %v", err)
	}
	if seen == 0 {
		t.Fatal("expected non-zero rawDelta")
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	raw := buf.Bytes()
	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer ar.Close()

	if caps := ar.Caps(); caps.FormatID != "wad" || !caps.SupportsFastIdx {
		t.Fatalf("unexpected Caps: %+v", caps)
	}
	_ = ar.Comment()

	f, err := ar.Open("PLAYPAL")
	if err != nil {
		t.Fatalf("Open(PLAYPAL) failed: %v", err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(got, files["PLAYPAL"]) {
		t.Fatalf("PLAYPAL mismatch")
	}

	sink := &wadSink{files: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch failed: %v", err)
	}
	for k, want := range files {
		if !bytes.Equal(sink.files[k], want) {
			t.Fatalf("%s mismatch", k)
		}
	}
}
