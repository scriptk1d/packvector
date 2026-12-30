// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package brotli

import (
	"bytes"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func TestBrotliRoundTripAndLevels(t *testing.T) {
	drv := Driver{}
	if drv.ID() != "brotli" || len(drv.Extensions()) == 0 {
		t.Fatalf("unexpected metadata: id=%q exts=%v", drv.ID(), drv.Extensions())
	}

	raw := bytes.Repeat([]byte("PackVector-Brotli-Stream-Verification-Payload\n"), 256)
	for _, lvl := range []int{1, 5, 9, 99} {
		var compressed bytes.Buffer
		w, err := drv.NewWriter(&compressed, codec.Options{Level: lvl})
		if err != nil {
			t.Fatalf("NewWriter level %d: %v", lvl, err)
		}
		if _, err := w.Write(raw); err != nil {
			t.Fatalf("Write level %d: %v", lvl, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close level %d: %v", lvl, err)
		}

		rc, err := drv.NewReader(bytes.NewReader(compressed.Bytes()), 1)
		if err != nil {
			t.Fatalf("NewReader level %d: %v", lvl, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll level %d: %v", lvl, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("roundtrip mismatch at level %d: got %d bytes want %d", lvl, len(got), len(raw))
		}
	}
}
