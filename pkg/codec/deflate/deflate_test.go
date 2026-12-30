// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deflate

import (
	"bytes"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func TestDeflateRoundTripAndCorruptInput(t *testing.T) {
	drv := Driver{}
	if drv.ID() != "deflate" || drv.MatchMagic([]byte{0x1f, 0x8b}) {
		t.Fatalf("unexpected deflate driver properties: id=%q", drv.ID())
	}

	raw := bytes.Repeat([]byte("PackVector-Deflate-RFC1951-Payload\n"), 200)
	var compressed bytes.Buffer
	w, err := drv.NewWriter(&compressed, codec.Options{Level: 6})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rc, err := drv.NewReader(bytes.NewReader(compressed.Bytes()), 1)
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

	badRc, err := drv.NewReader(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), 1)
	if err == nil {
		_, rErr := io.ReadAll(badRc)
		_ = badRc.Close()
		if rErr == nil {
			t.Fatal("expected error reading invalid raw deflate stream")
		}
	}
}
