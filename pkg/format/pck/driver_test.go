// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pck

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"io"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type memSink struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool
}

func newMemSink() *memSink {
	return &memSink{
		files: make(map[string][]byte),
		dirs:  make(map[string]bool),
	}
}

func (s *memSink) ThreadSafe() bool { return true }

func (s *memSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if e.IsDir() {
		s.mu.Lock()
		s.dirs[e.Path] = true
		s.mu.Unlock()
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

func TestPCKRoundTripV2(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	want := map[string][]byte{
		"scenes/main.tscn":   []byte("[gd_scene load_steps=2 format=3]\n"),
		"scripts/player.gd":  bytes.Repeat([]byte("extends CharacterBody2D\n"), 200),
		"empty.txt":          {},
		"assets/ui/icon.bin": {0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0x42},
	}

	var buf bytes.Buffer
	w, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	for name, data := range want {
		ew, err := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			Mode:             0o644,
			UncompressedSize: int64(len(data)),
		})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		if _, err := ew.Write(data); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("Close %s: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("writer Close: %v", err)
	}

	raw := buf.Bytes()
	if score := drv.Probe(ctx, vfs.ProbeContext{Name: "game.pck", Header: raw[:min(len(raw), 64)]}); score != 100 {
		t.Fatalf("Probe score = %d, want 100", score)
	}

	rd, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw)), Concurrency: 4})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = rd.Close() }()

	sink := newMemSink()
	if err := rd.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for name, data := range want {
		got, ok := sink.files[name]
		if !ok {
			t.Fatalf("missing extracted file %q", name)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("content mismatch for %q: got %d bytes, want %d", name, len(got), len(data))
		}
	}
	if !sink.dirs["scenes"] || !sink.dirs["assets/ui"] {
		t.Fatalf("expected synthesized parent directories, got %v", sink.dirs)
	}
}

func TestPCKWriteBatch(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	files := map[string][]byte{
		"a/one.txt":   []byte("alpha"),
		"a/two.txt":   []byte("beta"),
		"b/three.txt": bytes.Repeat([]byte("gamma"), 512),
		"b/four.txt":  []byte("delta"),
		"c/five.txt":  []byte("epsilon"),
	}

	var buf bytes.Buffer
	w, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	bw := w.(vfs.BatchArchiveWriter)
	ch := make(chan vfs.BatchItem, len(files))
	for name, data := range files {
		d := data
		ch <- vfs.BatchItem{
			Header: vfs.EntryHeader{
				Path:             name,
				Mode:             0o644,
				UncompressedSize: int64(len(d)),
			},
			Open: func(context.Context) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(d)), nil
			},
		}
	}
	close(ch)
	if err := bw.WriteBatch(ctx, ch, nil); err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw := buf.Bytes()
	rd, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = rd.Close() }()

	sink := newMemSink()
	if err := rd.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for name, want := range files {
		if !bytes.Equal(sink.files[name], want) {
			t.Fatalf("mismatch for %q", name)
		}
	}
}

func TestPCKReadLegacyV1(t *testing.T) {
	// Build a minimal Godot 3.x PCK v1 archive.
	payload := []byte("hello godot v1")
	sum := md5.Sum(payload)
	resPath := "res://levels/intro.txt\x00\x00" // 24 bytes (4-byte aligned)

	var out bytes.Buffer
	var hdr [88]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pckMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], 1) // packVersion = 1
	binary.LittleEndian.PutUint32(hdr[8:12], 3)
	binary.LittleEndian.PutUint32(hdr[12:16], 5)
	binary.LittleEndian.PutUint32(hdr[16:20], 2)
	binary.LittleEndian.PutUint32(hdr[84:88], 1) // fileCount = 1
	out.Write(hdr[:])

	dataOffset := uint64(88 + 4 + len(resPath) + 32)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(resPath)))
	out.Write(lenBuf[:])
	out.WriteString(resPath)

	var meta [32]byte
	binary.LittleEndian.PutUint64(meta[0:8], dataOffset)
	binary.LittleEndian.PutUint64(meta[8:16], uint64(len(payload)))
	copy(meta[16:32], sum[:])
	out.Write(meta[:])
	out.Write(payload)

	raw := out.Bytes()
	drv := Driver{}
	rd, err := drv.Open(context.Background(), bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open v1: %v", err)
	}
	defer func() { _ = rd.Close() }()

	if rd.Comment() != "Godot PCK v1 (engine 3.5.2)" {
		t.Fatalf("unexpected comment: %q", rd.Comment())
	}
	var got []byte
	for _, e := range rd.Entries() {
		if e.Path == "levels/intro.txt" {
			rc, err := rd.OpenEntry(context.Background(), e.ID)
			if err != nil {
				t.Fatalf("OpenEntry: %v", err)
			}
			got, _ = io.ReadAll(rc)
			_ = rc.Close()
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("v1 payload = %q, want %q", got, payload)
	}
}

func TestPCKRejectsCorruptAndEncrypted(t *testing.T) {
	drv := Driver{}
	ctx := context.Background()

	if _, err := drv.Open(ctx, bytes.NewReader([]byte("BAD!")), vfs.OpenOptions{Size: 4}); err == nil {
		t.Fatal("expected error for tiny/corrupt archive")
	}

	var encHdr [100]byte
	binary.LittleEndian.PutUint32(encHdr[0:4], pckMagic)
	binary.LittleEndian.PutUint32(encHdr[4:8], 2)
	binary.LittleEndian.PutUint32(encHdr[20:24], pckFlagEncrypted)
	if _, err := drv.Open(ctx, bytes.NewReader(encHdr[:]), vfs.OpenOptions{Size: int64(len(encHdr))}); err == nil {
		t.Fatal("expected error for encrypted PCK directory")
	}
}
