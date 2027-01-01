// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package arj

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type arjSink struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (s *arjSink) ThreadSafe() bool { return true }
func (s *arjSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if e.IsDir() {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.files[e.Path] = b
	s.mu.Unlock()
	return nil
}

func TestARJWriteBatchExtractBatchAndOpenFS(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	payloads := map[string][]byte{
		"docs/manual.txt": bytes.Repeat([]byte("PackVector-ARJ-Method1-Compression-"), 150),
		"src/app.go":      bytes.Repeat([]byte("package app\nfunc Run() {}\n"), 80),
		"bin/tiny.dat":    []byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
		"empty.txt":       nil,
		"sub/x.txt":       bytes.Repeat([]byte("XXXXXYYYYYZZZZZ"), 60),
		"sub/y.txt":       bytes.Repeat([]byte("fedcba9876543210"), 70),
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	items := make(chan vfs.BatchItem, 8)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "docs/", Mode: fs.ModeDir | 0o755}}
	for _, p := range []string{"docs/manual.txt", "src/app.go", "bin/tiny.dat", "empty.txt", "sub/x.txt", "sub/y.txt"} {
		body := payloads[p]
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: p, Mode: 0o644, UncompressedSize: int64(len(body))},
			Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
		}
	}
	close(items)

	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, nil); err != nil {
		t.Fatalf("WriteBatch failed: %v", err)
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

	f, err := ar.Open("docs/manual.txt")
	if err != nil {
		t.Fatalf("Open(docs/manual.txt) failed: %v", err)
	}
	gotManual, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(gotManual, payloads["docs/manual.txt"]) {
		t.Fatalf("docs/manual.txt mismatch")
	}

	sink := &arjSink{files: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch failed: %v", err)
	}
	for k, want := range payloads {
		if !bytes.Equal(sink.files[k], want) {
			t.Fatalf("%s mismatch: got len=%d want len=%d", k, len(sink.files[k]), len(want))
		}
	}

	// Direct Method 1 encode/decode verification.
	sample := bytes.Repeat([]byte("ARJ-METHOD1-DIRECT-ROUNDTRIP-"), 200)
	var compBuf bytes.Buffer
	if err := encodeARJMethod1(bytes.NewReader(sample), &compBuf, 5); err != nil {
		t.Fatalf("encodeARJMethod1 failed: %v", err)
	}
	dec := newARJHuffReader(bytes.NewReader(compBuf.Bytes()), int64(len(sample)))
	out := make([]byte, len(sample))
	if err := dec.decodeAll(out); err != nil || !bytes.Equal(out, sample) {
		t.Fatalf("encodeARJMethod1/decodeAll mismatch: err=%v len=%d want=%d", err, len(out), len(sample))
	}
}
