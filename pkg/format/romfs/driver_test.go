// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package romfs

import (
	"bytes"
	"context"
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

func TestRomFSRoundTripAndChecksum(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	caps, writable := drv.WriterCaps()
	if !writable || caps.FormatID != "romfs" {
		t.Fatalf("unexpected WriterCaps: %+v writable=%v", caps, writable)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	_ = aw.SetComment("PackVectorBoot")

	payload := bytes.Repeat([]byte("romfs-embedded-boot-image-data\n"), 200)
	items := []struct {
		hdr  vfs.EntryHeader
		body []byte
	}{
		{vfs.EntryHeader{Path: "etc/", Mode: fs.ModeDir | 0o755}, nil},
		{vfs.EntryHeader{Path: "etc/fstab", Mode: 0o644}, []byte("/dev/rom0 / romfs ro 0 0\n")},
		{vfs.EntryHeader{Path: "bin/sh", Mode: 0o755}, payload},
		{vfs.EntryHeader{Path: "empty", Mode: 0o644}, nil},
		{vfs.EntryHeader{Path: "init", Mode: fs.ModeSymlink | 0o777, LinkTarget: "bin/sh"}, nil},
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
		t.Fatalf("Close: %v", err)
	}

	raw := buf.Bytes()
	// Verify superblock checksum over first min(512, len) bytes sums to 0.
	if sum := romfsChecksum(raw[:min(len(raw), 512)]); sum != 0 {
		t.Fatalf("superblock checksum = %#x, want 0", sum)
	}

	if sc := drv.Probe(ctx, vfs.ProbeContext{Name: "initrd.romfs", Size: int64(len(raw)), Header: raw[:min(len(raw), 512)]}); sc != 100 {
		t.Fatalf("Probe score = %d, want 100", sc)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "initrd.romfs", Size: int64(len(raw)), Concurrency: 4})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PackVectorBoot" {
		t.Fatalf("label = %q, want PackVectorBoot", ar.Comment())
	}

	var execOK bool
	for _, e := range ar.Entries() {
		if e.Path == "bin/sh" {
			execOK = e.Mode&0o111 != 0
		}
	}
	if !execOK {
		t.Fatal("expected bin/sh to preserve executable bit")
	}

	sink := &memSink{
		files: make(map[string][]byte),
		dirs:  make(map[string]bool),
		links: make(map[string]string),
	}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	if !bytes.Equal(sink.files["bin/sh"], payload) {
		t.Fatal("bin/sh payload mismatch")
	}
	if string(sink.files["etc/fstab"]) != "/dev/rom0 / romfs ro 0 0\n" {
		t.Fatalf("etc/fstab mismatch: %q", string(sink.files["etc/fstab"]))
	}
	if sink.links["init"] != "bin/sh" {
		t.Fatalf("symlink target = %q, want bin/sh", sink.links["init"])
	}
}
