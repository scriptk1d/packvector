// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pak

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestPAKRoundTripAndParallelExtract(t *testing.T) {
	drv := Driver{}
	var buf bytes.Buffer
	w, err := drv.Create(context.Background(), &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("create pak: %v", err)
	}

	files := map[string][]byte{
		"default.cfg":          []byte("bind w +forward\n"),
		"maps/e1m1.bsp":        bytes.Repeat([]byte{0x1D, 0x00, 0x00, 0x00}, 512),
		"sound/misc/empty.wav": {},
		"progs/player.mdl":     []byte("IDPO_MODEL_PAYLOAD"),
	}

	for name, content := range files {
		ew, err := w.CreateEntry(context.Background(), vfs.EntryHeader{
			Path:             name,
			UncompressedSize: int64(len(content)),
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
		t.Fatalf("close pak: %v", err)
	}

	raw := buf.Bytes()
	if score := drv.Probe(context.Background(), vfs.ProbeContext{
		Name:   "pak0.pak",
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
		t.Fatalf("open pak: %v", err)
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

func TestPAKNameLimitAndCorruptRejected(t *testing.T) {
	drv := Driver{}
	var buf bytes.Buffer
	w, err := drv.Create(context.Background(), &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("create pak: %v", err)
	}
	longName := string(bytes.Repeat([]byte("a"), pakNameMax+1))
	if _, err := w.CreateEntry(context.Background(), vfs.EntryHeader{Path: longName, Mode: 0o644}); err == nil {
		t.Fatalf("expected error for >56-byte PACK path")
	}

	corrupt := []byte{'P', 'A', 'C', 'K', 12, 0, 0, 0, 10, 0, 0, 0}
	if _, err := drv.Open(context.Background(), bytes.NewReader(corrupt), vfs.OpenOptions{Size: int64(len(corrupt))}); err == nil {
		t.Fatalf("expected error for misaligned PACK directory size")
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
