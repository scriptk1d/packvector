// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzh

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type lzhSink struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (s *lzhSink) ThreadSafe() bool { return true }
func (s *lzhSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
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

func TestLZHWriteBatchExtractBatchAndOpenFS(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	payloads := map[string][]byte{
		"docs/readme.txt": bytes.Repeat([]byte("PackVector-LZH-LH5-Compression-Test-"), 150),
		"src/main.go":     bytes.Repeat([]byte("package main\nfunc main() {}\n"), 80),
		"bin/raw.dat":     []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		"empty.txt":       nil,
		"sub/a.txt":       bytes.Repeat([]byte("AAAAABBBBBCCCCC"), 60),
		"sub/b.txt":       bytes.Repeat([]byte("0123456789abcdef"), 70),
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	items := make(chan vfs.BatchItem, 8)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "docs/", Mode: fs.ModeDir | 0o755}}
	for _, p := range []string{"docs/readme.txt", "src/main.go", "bin/raw.dat", "empty.txt", "sub/a.txt", "sub/b.txt"} {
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

	_ = ar.Comment()
	f, err := ar.Open("docs/readme.txt")
	if err != nil {
		t.Fatalf("Open(docs/readme.txt) failed: %v", err)
	}
	gotReadme, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(gotReadme, payloads["docs/readme.txt"]) {
		t.Fatalf("docs/readme.txt mismatch")
	}

	sink := &lzhSink{files: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch failed: %v", err)
	}
	for k, want := range payloads {
		if !bytes.Equal(sink.files[k], want) {
			t.Fatalf("%s mismatch: got len=%d want len=%d", k, len(sink.files[k]), len(want))
		}
	}

	// Exercise direct LH5 encode/decode helpers on non-trivial payload.
	sample := bytes.Repeat([]byte("LZH-DIRECT-LH5-ROUNDTRIP-PAYLOAD-"), 200)
	var compBuf bytes.Buffer
	if err := encodeLH5(bytes.NewReader(sample), &compBuf, 5); err != nil {
		t.Fatalf("encodeLH5 failed: %v", err)
	}
	dec, err := newLhaHuffmanReader(bytes.NewReader(compBuf.Bytes()), int64(len(sample)), 13, 14, 4)
	if err != nil {
		t.Fatalf("newLhaHuffmanReader failed: %v", err)
	}
	out := make([]byte, len(sample))
	if err := dec.decodeAll(out); err != nil || !bytes.Equal(out, sample) {
		t.Fatalf("encodeLH5/decodeAll mismatch: err=%v len=%d want=%d", err, len(out), len(sample))
	}
}
