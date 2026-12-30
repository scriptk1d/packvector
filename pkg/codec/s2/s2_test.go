// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package s2

import (
	"bytes"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func TestS2MagicAndCompressionTiers(t *testing.T) {
	drv := Driver{}
	if !drv.MatchMagic(s2StreamMagic) || !drv.MatchMagic(snappyStreamMagic) {
		t.Fatal("expected MatchMagic to match both S2 and Snappy framing magic")
	}
	if drv.MatchMagic([]byte{1, 2, 3}) {
		t.Fatal("expected short slice not to match magic")
	}

	raw := bytes.Repeat([]byte("PackVector-S2-HighThroughput-Stream\n"), 400)
	for _, lvl := range []int{1, 5, 9} {
		var out bytes.Buffer
		w, err := drv.NewWriter(&out, codec.Options{Level: lvl, Concurrency: 2})
		if err != nil {
			t.Fatalf("NewWriter level %d: %v", lvl, err)
		}
		if _, err := w.Write(raw); err != nil {
			t.Fatalf("Write level %d: %v", lvl, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close level %d: %v", lvl, err)
		}
		if !drv.MatchMagic(out.Bytes()) {
			t.Fatalf("written stream missing S2 magic at level %d", lvl)
		}

		rc, err := drv.NewReader(bytes.NewReader(out.Bytes()), 2)
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("roundtrip mismatch at level %d: got %d want %d", lvl, len(got), len(raw))
		}
	}
}
