// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cramfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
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

func TestCramFSRoundTripAndCRC(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	caps, writable := drv.WriterCaps()
	if !writable || caps.FormatID != "cramfs" {
		t.Fatalf("unexpected WriterCaps: %+v writable=%v", caps, writable)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: 5, Concurrency: 4})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	_ = aw.SetComment("PackVectorROM")

	bigData := bytes.Repeat([]byte("linux-cramfs-firmware-block-payload-0123456789\n"), 400)
	entries := []struct {
		hdr  vfs.EntryHeader
		body []byte
	}{
		{vfs.EntryHeader{Path: "etc/", Mode: fs.ModeDir | 0o755}, nil},
		{vfs.EntryHeader{Path: "etc/release", Mode: 0o644}, []byte("PackVector Embedded 1.0\n")},
		{vfs.EntryHeader{Path: "bin/init", Mode: 0o755}, bigData},
		{vfs.EntryHeader{Path: "empty", Mode: 0o644}, nil},
		{vfs.EntryHeader{Path: "sbin/init", Mode: fs.ModeSymlink | 0o777, LinkTarget: "../bin/init"}, nil},
	}
	for _, it := range entries {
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
		t.Fatalf("Close: %v", err)
	}

	raw := buf.Bytes()

	// Verify superblock CRC-32 matches Linux kernel CramFS spec (bytes 32..36 zeroed).
	wantCRC := binary.LittleEndian.Uint32(raw[32:36])
	crcCopy := append([]byte(nil), raw...)
	clear(crcCopy[32:36])
	if gotCRC := crc32.ChecksumIEEE(crcCopy); gotCRC != wantCRC {
		t.Fatalf("superblock CRC mismatch: got %#x, want %#x", gotCRC, wantCRC)
	}

	// Probe both offset 0 and 512-byte padded boot sector.
	if sc := drv.Probe(ctx, vfs.ProbeContext{Name: "fw.cramfs", Size: int64(len(raw)), Header: raw[:min(len(raw), 512)]}); sc != 100 {
		t.Fatalf("Probe score = %d, want 100", sc)
	}
	padded := append(make([]byte, 512), raw...)
	if sc := drv.Probe(ctx, vfs.ProbeContext{Name: "boot.cramfs", Size: int64(len(padded)), Header: padded[:min(len(padded), 600)]}); sc != 100 {
		t.Fatalf("Probe padded score = %d, want 100", sc)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "fw.cramfs", Size: int64(len(raw)), Concurrency: 4})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PackVectorROM" {
		t.Fatalf("label = %q, want PackVectorROM", ar.Comment())
	}

	sink := &memSink{
		files: make(map[string][]byte),
		dirs:  make(map[string]bool),
		links: make(map[string]string),
	}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	if !bytes.Equal(sink.files["bin/init"], bigData) {
		t.Fatal("bin/init payload mismatch")
	}
	if string(sink.files["etc/release"]) != "PackVector Embedded 1.0\n" {
		t.Fatalf("etc/release mismatch: %q", string(sink.files["etc/release"]))
	}
	if sink.links["sbin/init"] != "../bin/init" {
		t.Fatalf("symlink target = %q, want ../bin/init", sink.links["sbin/init"])
	}
	if len(sink.files["empty"]) != 0 {
		t.Fatal("expected empty file to have 0 bytes")
	}
}
