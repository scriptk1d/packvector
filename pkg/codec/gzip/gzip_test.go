// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package gzip

import (
	"bytes"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func TestGzipMagicAndParallelRoundTrip(t *testing.T) {
	drv := Driver{}
	if drv.ID() != "gzip" || !drv.MatchMagic([]byte{0x1f, 0x8b, 0x08, 0x00}) || drv.MatchMagic([]byte{0x1f}) {
		t.Fatalf("unexpected MatchMagic behavior")
	}

	raw := bytes.Repeat([]byte("PackVector-Gzip-Parallel-Stream-Block\n"), 512)
	var compressed bytes.Buffer
	w, err := drv.NewWriter(&compressed, codec.Options{Level: 5, Concurrency: 2})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rc, err := drv.NewReader(bytes.NewReader(compressed.Bytes()), 2)
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("roundtrip mismatch: got %d want %d", len(got), len(raw))
	}
}
