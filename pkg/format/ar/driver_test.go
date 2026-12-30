// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ar

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type captureSink struct {
	got map[string][]byte
}

func (s *captureSink) ThreadSafe() bool { return true }
func (s *captureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.got[e.Path] = b
	return nil
}

func TestArRoundTripLongNamesAndDebDeferral(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if caps, ok := drv.WriterCaps(); !ok || caps.FormatID != "ar" {
		t.Fatalf("unexpected WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	want := map[string][]byte{
		"short.txt":                        []byte("odd-len"),
		"very_long_member_filename_v1.bin": []byte("long-member-payload-0123456789"),
	}
	for name, body := range want {
		w, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: name, Mode: 0o644})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close entry %s: %v", name, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close archive writer: %v", err)
	}

	raw := buf.Bytes()
	if s := drv.Probe(ctx, vfs.BuildProbeContext("libfoo.a", int64(len(raw)), bytes.NewReader(raw))); s != 92 {
		t.Fatalf("expected Probe score 92 for libfoo.a, got %d", s)
	}
	if s := drv.Probe(ctx, vfs.BuildProbeContext("pkg.deb", int64(len(raw)), bytes.NewReader(raw))); s != 0 {
		t.Fatalf("expected ar Probe to defer .deb (0), got %d", s)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "libfoo.a", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(ar.Entries()) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(ar.Entries()))
	}

	sink := &captureSink{got: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for k, wv := range want {
		if !bytes.Equal(sink.got[k], wv) {
			t.Fatalf("entry %s mismatch: got %q want %q", k, sink.got[k], wv)
		}
	}
}
