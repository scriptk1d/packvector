// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pak

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"slices"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type pakSink struct {
	files map[string][]byte
}

func (s *pakSink) ThreadSafe() bool { return false }
func (s *pakSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.files[e.Path] = b
	return nil
}

func TestPAKMetadataWriteBatchAndExtract(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if !slices.Contains(drv.Extensions(), ".pak") {
		t.Fatalf("expected .pak extension, got %v", drv.Extensions())
	}
	if _, ok := drv.WriterCaps(); !ok {
		t.Fatal("expected PAK writable")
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
	dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "maps/", Mode: fs.ModeDir | 0o755})
	if err != nil {
		t.Fatalf("CreateEntry dir failed: %v", err)
	}
	_, _ = dw.Write([]byte("skip"))
	_ = dw.Close()

	files := map[string][]byte{
		"maps/e1m1.bsp":   []byte("BSP-DATA-01"),
		"sound/jump.wav":  []byte("WAV-DATA-02"),
		"progs/empty.dat": nil,
	}
	items := make(chan vfs.BatchItem, 4)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "skipdir/", Mode: fs.ModeDir | 0o755}}
	for _, p := range []string{"maps/e1m1.bsp", "sound/jump.wav", "progs/empty.dat"} {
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

	if caps := ar.Caps(); caps.FormatID != "pak" || !caps.SupportsFastIdx {
		t.Fatalf("unexpected Caps: %+v", caps)
	}
	_ = ar.Comment()

	f, err := ar.Open("maps/e1m1.bsp")
	if err != nil {
		t.Fatalf("Open(e1m1.bsp) failed: %v", err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(got, files["maps/e1m1.bsp"]) {
		t.Fatalf("e1m1.bsp mismatch")
	}

	sink := &pakSink{files: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch failed: %v", err)
	}
	for k, want := range files {
		if !bytes.Equal(sink.files[k], want) {
			t.Fatalf("%s mismatch", k)
		}
	}
}
