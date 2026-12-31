// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mar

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
	modes map[string]fs.FileMode
	dirs  map[string]bool
}

func newMemSink() *memSink {
	return &memSink{
		files: make(map[string][]byte),
		modes: make(map[string]fs.FileMode),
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
	s.modes[e.Path] = e.Mode
	s.mu.Unlock()
	return nil
}

func TestMARRoundTripAndPermissions(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	type spec struct {
		data []byte
		mode fs.FileMode
	}
	want := map[string]spec{
		"bin/updater":        {bytes.Repeat([]byte{0x7f, 'E', 'L', 'F'}, 128), 0o755},
		"updatev3.manifest":  {[]byte("type \"complete\"\nadd \"bin/updater\"\n"), 0o644},
		"defaults/empty.ini": {nil, 0o600},
		"res/icons/logo.bin": {[]byte{0x00, 0x01, 0x02, 0xfe, 0xff}, 0o644},
	}

	var buf bytes.Buffer
	w, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	for name, sp := range want {
		ew, err := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			Mode:             sp.mode,
			UncompressedSize: int64(len(sp.data)),
		})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		if _, err := ew.Write(sp.data); err != nil {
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
	if score := drv.Probe(ctx, vfs.ProbeContext{Name: "update.mar", Header: raw[:min(len(raw), 64)]}); score != 100 {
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
	for name, sp := range want {
		got, ok := sink.files[name]
		if !ok {
			t.Fatalf("missing extracted file %q", name)
		}
		if !bytes.Equal(got, sp.data) {
			t.Fatalf("content mismatch for %q", name)
		}
		if sink.modes[name].Perm() != sp.mode {
			t.Fatalf("mode mismatch for %q: got %o, want %o", name, sink.modes[name].Perm(), sp.mode)
		}
	}
	if !sink.dirs["bin"] || !sink.dirs["res/icons"] {
		t.Fatalf("expected synthesized parent directories, got %v", sink.dirs)
	}
}

func TestMARWriteBatchAndV2ExtendedHeader(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	// Verify WriteBatch round-trip.
	var buf bytes.Buffer
	w, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	bw := w.(vfs.BatchArchiveWriter)
	items := []struct {
		name string
		data []byte
	}{
		{"a.txt", []byte("one")},
		{"dir/b.txt", []byte("two")},
		{"dir/c.txt", bytes.Repeat([]byte("three"), 100)},
		{"dir/d.txt", []byte("four")},
	}
	ch := make(chan vfs.BatchItem, len(items))
	for _, it := range items {
		d := it.data
		ch <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: it.name, Mode: 0o644, UncompressedSize: int64(len(d))},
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
	sink := newMemSink()
	if err := rd.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for _, it := range items {
		if !bytes.Equal(sink.files[it.name], it.data) {
			t.Fatalf("mismatch for %q", it.name)
		}
	}

	// Verify MAR v2 style archive with extra signature/header bytes before payload and index.
	var v2 bytes.Buffer
	payload := []byte("signed-mar-payload")
	payloadOff := uint32(24) // 8-byte MAR1 header + 16-byte v2 extended header
	indexOff := payloadOff + uint32(len(payload))
	var hdr [24]byte
	binary.BigEndian.PutUint32(hdr[0:4], marMagic)
	binary.BigEndian.PutUint32(hdr[4:8], indexOff)
	v2.Write(hdr[:])
	v2.Write(payload)

	entryName := "app/manifest.txt"
	indexSize := uint32(12 + len(entryName) + 1)
	var szBuf [4]byte
	binary.BigEndian.PutUint32(szBuf[:], indexSize)
	v2.Write(szBuf[:])
	var ent [12]byte
	binary.BigEndian.PutUint32(ent[0:4], payloadOff)
	binary.BigEndian.PutUint32(ent[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(ent[8:12], 0o644)
	v2.Write(ent[:])
	v2.WriteString(entryName)
	v2.WriteByte(0)

	raw2 := v2.Bytes()
	rd2, err := drv.Open(ctx, bytes.NewReader(raw2), vfs.OpenOptions{Size: int64(len(raw2))})
	if err != nil {
		t.Fatalf("Open v2: %v", err)
	}
	sink2 := newMemSink()
	if err := rd2.ExtractBatch(ctx, nil, sink2); err != nil {
		t.Fatalf("ExtractBatch v2: %v", err)
	}
	if !bytes.Equal(sink2.files[entryName], payload) {
		t.Fatalf("v2 payload = %q, want %q", sink2.files[entryName], payload)
	}
}

func TestMARRejectsCorrupt(t *testing.T) {
	drv := Driver{}
	ctx := context.Background()

	if _, err := drv.Open(ctx, bytes.NewReader([]byte("NOPE")), vfs.OpenOptions{Size: 4}); err == nil {
		t.Fatal("expected error for invalid magic")
	}

	var bad [16]byte
	binary.BigEndian.PutUint32(bad[0:4], marMagic)
	binary.BigEndian.PutUint32(bad[4:8], 9999) // out of bounds indexOffset
	if _, err := drv.Open(ctx, bytes.NewReader(bad[:]), vfs.OpenOptions{Size: int64(len(bad))}); err == nil {
		t.Fatal("expected error for out-of-bounds indexOffset")
	}
}
