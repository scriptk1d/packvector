// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vpk

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestVPKRoundTripAndParallelExtract(t *testing.T) {
	drv := Driver{}
	var buf bytes.Buffer
	w, err := drv.Create(context.Background(), &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("create vpk: %v", err)
	}

	files := map[string][]byte{
		"README":                     []byte("root file without extension"),
		"config.cfg":                 []byte("sv_cheats 0\n"),
		"materials/models/hero.vmt":  bytes.Repeat([]byte("shader_data_"), 200),
		"materials/models/empty.vtf": {},
		"scripts/weapons/rifle.txt":  []byte("WeaponData { damage 35 }"),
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
		t.Fatalf("close vpk: %v", err)
	}

	raw := buf.Bytes()
	if score := drv.Probe(context.Background(), vfs.ProbeContext{
		Name:   "pak01_dir.vpk",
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
		t.Fatalf("open vpk: %v", err)
	}
	defer ar.Close()

	var fileIDs []vfs.EntryID
	for _, e := range ar.Entries() {
		if !e.IsDir() {
			fileIDs = append(fileIDs, e.ID)
			want := files[e.Path]
			if want == nil {
				t.Fatalf("unexpected entry %q", e.Path)
			}
			if e.CRC32 != crc32.ChecksumIEEE(want) {
				t.Fatalf("crc mismatch for %q: got 0x%08x want 0x%08x", e.Path, e.CRC32, crc32.ChecksumIEEE(want))
			}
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

func TestVPKv1WithPreloadBytes(t *testing.T) {
	preload := []byte("HELLO_")
	body := []byte("WORLD_VPK1")
	full := append(append([]byte(nil), preload...), body...)

	var tree bytes.Buffer
	tree.WriteString("txt\x00")
	tree.WriteString(" \x00")
	tree.WriteString("greet\x00")
	var meta [18]byte
	binary.LittleEndian.PutUint32(meta[0:4], crc32.ChecksumIEEE(full))
	binary.LittleEndian.PutUint16(meta[4:6], uint16(len(preload)))
	binary.LittleEndian.PutUint16(meta[6:8], vpkInlineArchiveIndex)
	binary.LittleEndian.PutUint32(meta[8:12], 0)
	binary.LittleEndian.PutUint32(meta[12:16], uint32(len(body)))
	binary.LittleEndian.PutUint16(meta[16:18], vpkEntryTerminator)
	tree.Write(meta[:])
	tree.Write(preload)
	tree.Write([]byte{0, 0, 0})

	var img bytes.Buffer
	var hdr [12]byte
	binary.LittleEndian.PutUint32(hdr[0:4], vpkMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], 1)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(tree.Len()))
	img.Write(hdr[:])
	img.Write(tree.Bytes())
	img.Write(body)

	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader(img.Bytes()), vfs.OpenOptions{
		Size: int64(img.Len()),
	})
	if err != nil {
		t.Fatalf("open vpk v1: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 1 || entries[0].Path != "greet.txt" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	rc, err := ar.OpenEntry(context.Background(), entries[0].ID)
	if err != nil {
		t.Fatalf("open entry: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read entry: %v", err)
	}
	if !bytes.Equal(got, full) {
		t.Fatalf("preload+body mismatch: got %q want %q", string(got), string(full))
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
