// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deflate

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

type failAfterWriter struct {
	rem int
	err error
}

func (f *failAfterWriter) Write(p []byte) (int, error) {
	if f.rem <= 0 {
		return 0, f.err
	}
	if len(p) > f.rem {
		n := f.rem
		f.rem = 0
		return n, f.err
	}
	f.rem -= len(p)
	return len(p), nil
}

func makeTestPayload(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*37 + i/193) ^ (i >> 4))
	}
	return out
}

func TestDeflatePoolErrorExclusionAndPartialRead(t *testing.T) {
	d := Driver{}
	payload := makeTestPayload(192 << 10)
	sentinel := errors.New("boom write")

	fw := &failAfterWriter{rem: 16, err: sentinel}
	w, err := d.NewWriter(fw, codec.Options{Level: 6})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	_, wErr := w.Write(payload)
	cErr := w.Close()
	if wErr == nil && cErr == nil {
		t.Fatal("expected error on failing writer")
	}

	var buf bytes.Buffer
	w2, err := d.NewWriter(&buf, codec.Options{Level: 6})
	if err != nil {
		t.Fatalf("NewWriter clean: %v", err)
	}
	if _, err := w2.Write(payload); err != nil {
		t.Fatalf("Write clean: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatalf("Close clean: %v", err)
	}
	encoded := buf.Bytes()

	for _, bad := range [][]byte{{0x06}, {0x01, 0x01, 0x00, 0x00, 0x00}, encoded[:len(encoded)/2]} {
		rcBad, rErr := d.NewReader(bytes.NewReader(bad), 0)
		if rErr == nil {
			_, readErr := io.ReadAll(rcBad)
			_ = rcBad.Close()
			if readErr == nil {
				t.Fatalf("expected error reading corrupt deflate stream %x", bad[:min(len(bad), 8)])
			}
		}
	}

	rcPart, err := d.NewReader(bytes.NewReader(encoded), 1)
	if err != nil {
		t.Fatalf("NewReader partial: %v", err)
	}
	head := make([]byte, 19)
	if _, err := io.ReadFull(rcPart, head); err != nil {
		t.Fatalf("ReadFull partial: %v", err)
	}
	if !bytes.Equal(head, payload[:19]) {
		t.Fatal("partial mismatch")
	}
	if err := rcPart.Close(); err != nil {
		t.Fatalf("Close partial: %v", err)
	}

	rcGood, err := d.NewReader(bytes.NewReader(encoded), 0)
	if err != nil {
		t.Fatalf("NewReader good: %v", err)
	}
	var out bytes.Buffer
	if _, err := io.Copy(&out, rcGood); err != nil {
		_ = rcGood.Close()
		t.Fatalf("io.Copy good: %v", err)
	}
	_ = rcGood.Close()
	if !bytes.Equal(out.Bytes(), payload) {
		t.Fatalf("round-trip mismatch: got %d, want %d", out.Len(), len(payload))
	}
}

func TestDeflateConcurrentPoolStress(t *testing.T) {
	d := Driver{}
	payloads := [][]byte{
		nil,
		[]byte("small deflate payload"),
		makeTestPayload(128 << 10),
	}
	var wg sync.WaitGroup
	wg.Add(8)
	for g := range 8 {
		go func(id int) {
			defer wg.Done()
			lvl := []int{1, 6, 9}[id%3]
			for i := range 6 {
				src := payloads[(id+i)%len(payloads)]
				var buf bytes.Buffer
				w, err := d.NewWriter(&buf, codec.Options{Level: lvl})
				if err != nil {
					t.Errorf("NewWriter: %v", err)
					return
				}
				if _, err := w.Write(src); err != nil {
					t.Errorf("Write: %v", err)
					return
				}
				if err := w.Close(); err != nil {
					t.Errorf("Close: %v", err)
					return
				}
				rc, err := d.NewReader(bytes.NewReader(buf.Bytes()), 0)
				if err != nil {
					t.Errorf("NewReader: %v", err)
					return
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Errorf("ReadAll: %v", err)
					return
				}
				if !bytes.Equal(got, src) {
					t.Errorf("mismatch len %d vs %d", len(got), len(src))
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
