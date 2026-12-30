// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rawstream

import (
	"bytes"
	stdgzip "compress/gzip"
	"context"
	"io"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type localGzipCodec struct{}

func (localGzipCodec) ID() string           { return "gzip" }
func (localGzipCodec) Extensions() []string { return []string{".gz", ".gzip"} }
func (localGzipCodec) MatchMagic(h []byte) bool {
	return len(h) >= 3 && h[0] == 0x1f && h[1] == 0x8b && h[2] == 0x08
}
func (localGzipCodec) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return stdgzip.NewReader(r)
}
func (localGzipCodec) NewWriter(w io.Writer, _ codec.Options) (io.WriteCloser, error) {
	return stdgzip.NewWriter(w), nil
}

type captureSink struct {
	name string
	data []byte
}

func (s *captureSink) ThreadSafe() bool { return false }
func (s *captureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	s.name = e.Path
	b, err := io.ReadAll(r)
	s.data = b
	return err
}

func TestRawStreamGzipMetadataReadExtractAndCreate(t *testing.T) {
	if _, ok := codec.Get("gzip"); !ok {
		codec.Register(localGzipCodec{})
	}
	ctx := context.Background()
	drv := Driver{}

	if !isCompoundContainerName("archive.tar.gz") || !isCompoundContainerName("bundle.tgz") || isCompoundContainerName("notes.txt.gz") {
		t.Fatal("unexpected isCompoundContainerName behavior")
	}

	// Build a gzip stream with RFC 1952 FNAME + ModTime
	payload := []byte("PackVector rawstream payload check\n")
	var gzBuf bytes.Buffer
	gw := stdgzip.NewWriter(&gzBuf)
	gw.Name = "dir/report.csv"
	gw.ModTime = time.Unix(1700001000, 0).UTC()
	if _, err := gw.Write(payload); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	// ISO-8859-1 FNAME parsing test
	latin1Hdr := []byte{0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 255, 'c', 'a', 'f', 0xe9, '.', 't', 'x', 't', 0}
	if fname, _ := parseGzipHeaderMetadata(latin1Hdr); fname != "caf\u00e9.txt" {
		t.Fatalf("expected Latin-1 decoded FNAME 'café.txt', got %q", fname)
	}

	rawBytes := gzBuf.Bytes()
	pCtx := vfs.BuildProbeContext("archive.gz", int64(len(rawBytes)), bytes.NewReader(rawBytes))
	if score := drv.Probe(ctx, pCtx); score != 70 {
		t.Fatalf("expected rawstream probe score 70, got %d", score)
	}
	if tarScore := drv.Probe(ctx, vfs.ProbeContext{Name: "data.tar.gz", Header: rawBytes}); tarScore != 0 {
		t.Fatalf("expected .tar.gz compound container probe 0, got %d", tarScore)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(rawBytes), vfs.OpenOptions{Name: "archive.gz", Size: int64(len(rawBytes))})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	entries := ar.Entries()
	if len(entries) != 1 || entries[0].Path != "report.csv" {
		t.Fatalf("expected stripped report.csv entry, got %+v", entries)
	}

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q want %q", got, payload)
	}

	sink := &captureSink{}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	if !bytes.Equal(sink.data, payload) {
		t.Fatalf("ExtractBatch payload mismatch")
	}

	// Verify writer creates a valid single stream and rejects a second file entry
	var wBuf bytes.Buffer
	aw, err := drv.Create(ctx, &wBuf, vfs.WriteOptions{CodecID: "gzip", Level: 5})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "one.txt", Mode: 0o644})
	if err != nil {
		t.Fatalf("CreateEntry 1: %v", err)
	}
	_, _ = ew.Write(payload)
	_ = ew.Close()
	if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "two.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected second regular file in rawstream CreateEntry to return error")
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("writer Close: %v", err)
	}
}
