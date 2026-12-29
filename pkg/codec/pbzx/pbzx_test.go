// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pbzx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func TestPBZXRoundTripCompressibleAndRawChunks(t *testing.T) {
	d := Driver{}
	if d.ID() != "pbzx" {
		t.Fatalf("ID() = %q, want pbzx", d.ID())
	}

	// Build a multi-chunk payload (~2.5 MiB):
	// Chunk 1: highly compressible data (stored as XZ chunk)
	// Chunk 2: high-entropy incompressible data (stored as raw chunk, compLen == uncompLen)
	// Chunk 3: trailing partial compressible data
	chunk1 := bytes.Repeat([]byte("apple-pbzx-compressible-payload-line\n"), 32000) // ~1.18 MiB
	chunk2 := make([]byte, 1200<<10)
	x := uint64(0x9e3779b97f4a7c15)
	for i := range chunk2 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		chunk2[i] = byte(x)
	}
	chunk3 := bytes.Repeat([]byte("tail-data-0123456789"), 4096)

	var src bytes.Buffer
	src.Write(chunk1)
	src.Write(chunk2)
	src.Write(chunk3)

	var encoded bytes.Buffer
	w, err := d.NewWriter(&encoded, codec.Options{Level: 1})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write(src.Bytes()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data := encoded.Bytes()
	if !d.MatchMagic(data) {
		t.Fatalf("MatchMagic failed on encoded pbzx stream")
	}
	if d.MatchMagic([]byte("pbz")) || d.MatchMagic([]byte("xxxx")) {
		t.Fatalf("MatchMagic accepted invalid magic")
	}

	rc, err := d.NewReader(bytes.NewReader(data), 1)
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, src.Bytes()) {
		t.Fatalf("round-trip mismatch: got %d bytes, want %d bytes", len(got), src.Len())
	}
}

func TestPBZXEmptyAndCorruptStreams(t *testing.T) {
	d := Driver{}

	// Empty stream round-trip.
	var empty bytes.Buffer
	w, err := d.NewWriter(&empty, codec.Options{})
	if err != nil {
		t.Fatalf("NewWriter(empty): %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close(empty): %v", err)
	}
	rc, err := d.NewReader(bytes.NewReader(empty.Bytes()), 1)
	if err != nil {
		t.Fatalf("NewReader(empty): %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || len(got) != 0 {
		t.Fatalf("empty stream decode: got %d bytes, err=%v", len(got), err)
	}

	// Oversized compLen (> 64 MiB) must be rejected cleanly.
	var oversized bytes.Buffer
	oversized.Write(pbzxMagic)
	_ = binary.Write(&oversized, binary.BigEndian, uint64(defaultChunkSize))
	_ = binary.Write(&oversized, binary.BigEndian, uint64(maxPBZXChunkCompLen+1))
	_ = binary.Write(&oversized, binary.BigEndian, uint64(maxPBZXChunkCompLen+1))
	rc, err = d.NewReader(bytes.NewReader(oversized.Bytes()), 1)
	if err != nil {
		t.Fatalf("NewReader(oversized): %v", err)
	}
	_, err = io.ReadAll(rc)
	_ = rc.Close()
	if !errors.Is(err, ErrChunkTooLarge) {
		t.Fatalf("expected ErrChunkTooLarge, got %v", err)
	}

	// Bad magic must fail in NewReader.
	if _, err := d.NewReader(bytes.NewReader([]byte("notpbzx12345")), 1); !errors.Is(err, ErrCorruptPBZX) {
		t.Fatalf("expected ErrCorruptPBZX on bad magic, got %v", err)
	}
}
