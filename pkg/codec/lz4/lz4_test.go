// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lz4

import (
	"bufio"
	"bytes"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func TestLZ4ConcurrentEarlyCloseWithPooledBufioReset(t *testing.T) {
	drv := Driver{}

	// Build a multi-block LZ4 stream (> 256 KiB so concurrent read-ahead spawns goroutines).
	raw := bytes.Repeat([]byte("PackVector-LZ4-Concurrency-Guard-Line\n"), 8000)
	var encoded bytes.Buffer
	w, err := drv.NewWriter(&encoded, codec.Options{Level: 3, Concurrency: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Writer Close: %v", err)
	}
	stream := encoded.Bytes()

	var br *bufio.Reader
	buf := make([]byte, 32)
	for i := 0; i < 64; i++ {
		if br == nil {
			br = bufio.NewReaderSize(bytes.NewReader(stream), 64<<10)
		} else {
			br.Reset(bytes.NewReader(stream))
		}
		rc, err := drv.NewReader(br, 4)
		if err != nil {
			t.Fatalf("iter %d NewReader: %v", i, err)
		}
		if _, err := io.ReadFull(rc, buf); err != nil {
			_ = rc.Close()
			t.Fatalf("iter %d ReadFull: %v", i, err)
		}
		// Immediately close & reset the underlying bufio.Reader to nil (matching tar/cpio pool behavior).
		if err := rc.Close(); err != nil {
			t.Fatalf("iter %d Close: %v", i, err)
		}
		br.Reset(nil)
	}
}
