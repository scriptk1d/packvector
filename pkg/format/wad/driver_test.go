// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wad

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestWAD3RoundTripAndParallelExtract(t *testing.T) {
	drv := Driver{}
	var buf bytes.Buffer
	w, err := drv.Create(context.Background(), &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("create wad: %v", err)
	}

	lumps := map[string][]byte{
		"PALETTE":      bytes.Repeat([]byte{0x10, 0x20, 0x30}, 256),
		"CONCHARS":     bytes.Repeat([]byte{0xFF, 0x00}, 512),
		"EMPTY_LUMP":   {},
		"WALL_BRICK01": []byte("MIPTEX_DATA_BLOCK"),
	}

	for name, content := range lumps {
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
		t.Fatalf("close wad: %v", err)
	}

	raw := buf.Bytes()
	if score := drv.Probe(context.Background(), vfs.ProbeContext{
		Name:   "halflife.wad",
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
		t.Fatalf("open wad: %v", err)
	}
	defer ar.Close()

	if len(ar.Entries()) != len(lumps) {
		t.Fatalf("expected %d lumps, got %d", len(lumps), len(ar.Entries()))
	}

	sink := &memSink{got: make(map[string][]byte, len(lumps))}
	if err := ar.ExtractBatch(context.Background(), nil, sink); err != nil {
		t.Fatalf("extract batch: %v", err)
	}
	for name, want := range lumps {
		if !bytes.Equal(sink.got[name], want) {
			t.Fatalf("lump mismatch for %q", name)
		}
	}
}

func TestDoomIWADRead(t *testing.T) {
	payload := []byte("DOOM_DEMO_LUMP")
	var img bytes.Buffer
	var hdr [12]byte
	copy(hdr[0:4], "IWAD")
	binary.LittleEndian.PutUint32(hdr[4:8], 1)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(12+len(payload)))
	img.Write(hdr[:])
	img.Write(payload)

	var rec [16]byte
	binary.LittleEndian.PutUint32(rec[0:4], 12)
	binary.LittleEndian.PutUint32(rec[4:8], uint32(len(payload)))
	copy(rec[8:16], "DEMO1")
	img.Write(rec[:])

	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader(img.Bytes()), vfs.OpenOptions{
		Size: int64(img.Len()),
	})
	if err != nil {
		t.Fatalf("open iwad: %v", err)
	}
	defer ar.Close()

	if len(ar.Entries()) != 1 || ar.Entries()[0].Path != "DEMO1" {
		t.Fatalf("unexpected IWAD entries: %+v", ar.Entries())
	}
	rc, err := ar.OpenEntry(context.Background(), ar.Entries()[0].ID)
	if err != nil {
		t.Fatalf("open entry: %v", err)
	}
	defer rc.Close()
	got, _ := io.ReadAll(rc)
	if !bytes.Equal(got, payload) {
		t.Fatalf("IWAD payload mismatch: got %q", string(got))
	}
}

type memSink struct {
	mu  sync.Mutex
	got map[string][]byte
}

func (s *memSink) ThreadSafe() bool { return true }
func (s *memSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.got[e.Path] = b
	s.mu.Unlock()
	return nil
}
