// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package asar

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type memSink struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool
	links map[string]string
}

func (s *memSink) ThreadSafe() bool { return true }
func (s *memSink) ConsumeEntry(_ context.Context, entry *vfs.Entry, r io.Reader) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.IsDir() {
		s.dirs[entry.Path] = true
		return nil
	}
	if entry.IsSymlink() {
		s.links[entry.Path] = entry.LinkTarget
		return nil
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.files[entry.Path] = data
	return nil
}

func TestASARRoundTripAndParallelExtract(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	caps, writable := drv.WriterCaps()
	if !writable || caps.FormatID != "asar" {
		t.Fatalf("unexpected WriterCaps: %+v writable=%v", caps, writable)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Write directory, regular files, executable script, empty file, and symlink.
	items := []struct {
		hdr  vfs.EntryHeader
		body []byte
	}{
		{vfs.EntryHeader{Path: "src/", Mode: fs.ModeDir | 0o755}, nil},
		{vfs.EntryHeader{Path: "package.json", Mode: 0o644}, []byte(`{"name":"demo","main":"src/index.js"}`)},
		{vfs.EntryHeader{Path: "src/index.js", Mode: 0o644}, bytes.Repeat([]byte("console.log('packvector');\n"), 200)},
		{vfs.EntryHeader{Path: "bin/run.sh", Mode: 0o755}, []byte("#!/bin/sh\necho ok\n")},
		{vfs.EntryHeader{Path: "empty.txt", Mode: 0o644}, nil},
		{vfs.EntryHeader{Path: "latest.js", Mode: fs.ModeSymlink | 0o777, LinkTarget: "src/index.js"}, nil},
	}

	for _, it := range items {
		ew, err := aw.CreateEntry(ctx, it.hdr)
		if err != nil {
			t.Fatalf("CreateEntry(%s): %v", it.hdr.Path, err)
		}
		if len(it.body) > 0 {
			if _, err := ew.Write(it.body); err != nil {
				t.Fatalf("Write(%s): %v", it.hdr.Path, err)
			}
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("Close(%s): %v", it.hdr.Path, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("archive Close: %v", err)
	}

	raw := buf.Bytes()
	score := drv.Probe(ctx, vfs.ProbeContext{
		Name:   "app.asar",
		Size:   int64(len(raw)),
		Header: raw[:min(len(raw), 512)],
	})
	if score < 90 {
		t.Fatalf("Probe score = %d, want >= 90", score)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name:        "app.asar",
		Size:        int64(len(raw)),
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	// Verify executable bit preservation and fs.FS read.
	var foundExec bool
	for _, e := range ar.Entries() {
		if e.Path == "bin/run.sh" {
			foundExec = e.Mode&0o111 != 0
		}
	}
	if !foundExec {
		t.Fatal("expected bin/run.sh to preserve executable mode")
	}

	f, err := ar.Open("package.json")
	if err != nil {
		t.Fatalf("fs.FS Open(package.json): %v", err)
	}
	gotPkg, _ := io.ReadAll(f)
	_ = f.Close()
	if string(gotPkg) != `{"name":"demo","main":"src/index.js"}` {
		t.Fatalf("package.json mismatch: %q", string(gotPkg))
	}

	// Parallel batch extraction check.
	sink := &memSink{
		files: make(map[string][]byte),
		dirs:  make(map[string]bool),
		links: make(map[string]string),
	}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	if !bytes.Equal(sink.files["src/index.js"], items[2].body) {
		t.Fatal("src/index.js payload mismatch")
	}
	if sink.links["latest.js"] != "src/index.js" {
		t.Fatalf("symlink target = %q, want src/index.js", sink.links["latest.js"])
	}
	if len(sink.files["empty.txt"]) != 0 {
		t.Fatal("expected empty.txt to be empty")
	}
}

func TestASARCorruptHeaderSafety(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	// Out-of-bounds payload offset should fail cleanly.
	badJSON := []byte(`{"files":{"evil.bin":{"size":999999,"offset":"0"}}}`)
	pad := (4 - len(badJSON)%4) % 4
	p2 := uint32(4 + len(badJSON) + pad)
	hdrSize := uint32(4 + p2)
	var raw bytes.Buffer
	var h [16]byte
	binary.LittleEndian.PutUint32(h[0:4], 4)
	binary.LittleEndian.PutUint32(h[4:8], hdrSize)
	binary.LittleEndian.PutUint32(h[8:12], p2)
	binary.LittleEndian.PutUint32(h[12:16], uint32(len(badJSON)))
	raw.Write(h[:])
	raw.Write(badJSON)
	raw.Write(make([]byte, pad))

	if _, err := drv.Open(ctx, bytes.NewReader(raw.Bytes()), vfs.OpenOptions{
		Name: "evil.asar",
		Size: int64(raw.Len()),
	}); err == nil {
		t.Fatal("expected out-of-bounds ASAR entry to fail Open")
	}
}
