// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cab

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"slices"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type cabSink struct {
	files map[string][]byte
}

func (s *cabSink) ThreadSafe() bool { return false }
func (s *cabSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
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

func TestCABMetadataWriteBatchAndExtractBatch(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if exts := drv.Extensions(); !slices.Contains(exts, ".cab") {
		t.Fatalf("expected .cab extension, got %v", exts)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: 1})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := aw.SetComment("ignored"); err != nil {
		t.Fatalf("SetComment failed: %v", err)
	}

	files := map[string][]byte{
		"a.txt":     []byte("alpha-cab-content"),
		"sub/b.txt": bytes.Repeat([]byte("beta-cab-"), 200),
		"empty.txt": nil,
	}

	items := make(chan vfs.BatchItem, 5)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "sub/", Mode: fs.ModeDir | 0o755}}
	for _, p := range []string{"a.txt", "sub/b.txt", "empty.txt"} {
		body := files[p]
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: p, Mode: 0o644, UncompressedSize: int64(len(body))},
			Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
		}
	}
	close(items)

	var seenRaw int64
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, func(rawDelta, _ int64) {
		seenRaw += rawDelta
	}); err != nil {
		t.Fatalf("WriteBatch failed: %v", err)
	}
	if seenRaw == 0 {
		t.Fatal("expected non-zero onBytes delta")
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

	caps := ar.Caps()
	if caps.FormatID != "cab" || caps.Topology != vfs.TopologySolidStream || !caps.SupportsFastIdx {
		t.Fatalf("unexpected Caps: %+v", caps)
	}
	if ar.Comment() != "" {
		t.Fatalf("expected empty comment, got %q", ar.Comment())
	}

	f, err := ar.Open("sub/b.txt")
	if err != nil {
		t.Fatalf("Open(sub/b.txt) failed: %v", err)
	}
	gotB, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(gotB, files["sub/b.txt"]) {
		t.Fatalf("sub/b.txt mismatch via fs.FS Open")
	}

	sink := &cabSink{files: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch failed: %v", err)
	}
	for name, want := range files {
		if !bytes.Equal(sink.files[name], want) {
			t.Fatalf("%s mismatch: got len=%d want len=%d", name, len(sink.files[name]), len(want))
		}
	}
}
