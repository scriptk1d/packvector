// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package warc

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestWARCRoundTripAndParallelExtract(t *testing.T) {
	drv := Driver{}
	var buf bytes.Buffer
	w, err := drv.Create(context.Background(), &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("create warc: %v", err)
	}

	ts := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	files := map[string][]byte{
		"index.html":         []byte("<html><body>PackVector WARC</body></html>"),
		"assets/app.js":      bytes.Repeat([]byte("console.log('ok');\n"), 200),
		"assets/empty.bin":   {},
		"docs/specs/iso.txt": []byte("ISO 28500 Web ARChive"),
	}

	for name, content := range files {
		ew, err := w.CreateEntry(context.Background(), vfs.EntryHeader{
			Path:             name,
			UncompressedSize: int64(len(content)),
			ModTime:          ts,
			Mode:             0o644,
		})
		if err != nil {
			t.Fatalf("create entry %s: %v", name, err)
		}
		if _, err := ew.Write(content); err != nil {
			t.Fatalf("write entry %s: %v", name, err)
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("close entry %s: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close warc: %v", err)
	}

	raw := buf.Bytes()
	if score := drv.Probe(context.Background(), vfs.ProbeContext{
		Name:   "crawl.warc",
		Header: raw[:min(len(raw), 64)],
		Size:   int64(len(raw)),
	}); score != 100 {
		t.Fatalf("expected probe score 100, got %d", score)
	}

	ar, err := drv.Open(context.Background(), bytes.NewReader(raw), vfs.OpenOptions{
		Size:        int64(len(raw)),
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("open warc: %v", err)
	}
	defer ar.Close()

	var fileIDs []vfs.EntryID
	for _, e := range ar.Entries() {
		if !e.IsDir() {
			fileIDs = append(fileIDs, e.ID)
		}
	}
	if len(fileIDs) != len(files) {
		t.Fatalf("expected %d file entries, got %d", len(files), len(fileIDs))
	}

	sink := &memSink{got: make(map[string][]byte, len(files))}
	if err := ar.ExtractBatch(context.Background(), fileIDs, sink); err != nil {
		t.Fatalf("extract batch: %v", err)
	}
	for name, want := range files {
		if !bytes.Equal(sink.got[name], want) {
			t.Fatalf("content mismatch for %q", name)
		}
	}
}

func TestWARCHttpResponseRecord(t *testing.T) {
	body := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello web"
	warcDoc := "WARC/1.0\r\n" +
		"WARC-Type: response\r\n" +
		"WARC-Target-URI: https://example.com/archive/page.txt\r\n" +
		"WARC-Date: 2026-06-01T00:00:00Z\r\n" +
		"WARC-Record-ID: <urn:uuid:11111111-2222-3333-4444-555555555555>\r\n" +
		"Content-Type: application/http; msgtype=response\r\n" +
		"Content-Length: 54\r\n\r\n" +
		body + "\r\n\r\n"

	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader([]byte(warcDoc)), vfs.OpenOptions{
		Size: int64(len(warcDoc)),
	})
	if err != nil {
		t.Fatalf("open http warc: %v", err)
	}
	defer ar.Close()

	var found *vfs.Entry
	for i := range ar.Entries() {
		if !ar.Entries()[i].IsDir() {
			found = &ar.Entries()[i]
		}
	}
	if found == nil || found.Path != "example.com/archive/page.txt" {
		t.Fatalf("unexpected entry: %+v", found)
	}
	rc, err := ar.OpenEntry(context.Background(), found.ID)
	if err != nil {
		t.Fatalf("open entry: %v", err)
	}
	defer rc.Close()
	got, _ := io.ReadAll(rc)
	if string(got) != body {
		t.Fatalf("body mismatch: got %q", string(got))
	}
}

type memSink struct {
	mu  sync.Mutex
	got map[string][]byte
}

func (s *memSink) ThreadSafe() bool { return true }
func (s *memSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if e.IsDir() {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.got[e.Path] = b
	s.mu.Unlock()
	return nil
}
