// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package brotli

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
		out[i] = byte((i*43 + i/211) ^ (i >> 3))
	}
	return out
}

func TestBrotliPoolErrorExclusionAndPartialRead(t *testing.T) {
	d := Driver{}
	payload := makeTestPayload(192 << 10)
	sentinel := errors.New("boom write")

	fw := &failAfterWriter{rem: 12, err: sentinel}
	w, err := d.NewWriter(fw, codec.Options{Level: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	_, wErr := w.Write(payload)
	cErr := w.Close()
	if wErr == nil && cErr == nil {
		t.Fatal("expected error on failing writer")
	}

	var buf bytes.Buffer
	w2, err := d.NewWriter(&buf, codec.Options{Level: 4})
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

	for _, bad := range [][]byte{encoded[:len(encoded)/2], []byte{0xff, 0xff, 0xff}} {
		rcBad, rErr := d.NewReader(bytes.NewReader(bad), 0)
		if rErr == nil {
			_, readErr := io.ReadAll(rcBad)
			_ = rcBad.Close()
			if readErr == nil {
				t.Fatal("expected error reading corrupt brotli stream")
			}
		}
	}

	rcPart, err := d.NewReader(bytes.NewReader(encoded), 1)
	if err != nil {
		t.Fatalf("NewReader partial: %v", err)
	}
	head := make([]byte, 21)
	if _, err := io.ReadFull(rcPart, head); err != nil {
		t.Fatalf("ReadFull partial: %v", err)
	}
	if !bytes.Equal(head, payload[:21]) {
		t.Fatal("partial mismatch")
	}
	if err := rcPart.Close(); err != nil {
		t.Fatalf("Close partial: %v", err)
	}

	rcGood, err := d.NewReader(bytes.NewReader(encoded), 0)
	if err != nil {
		t.Fatalf("NewReader good: %v", err)
	}
	got, err := io.ReadAll(rcGood)
	_ = rcGood.Close()
	if err != nil {
		t.Fatalf("ReadAll good: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch: got %d, want %d", len(got), len(payload))
	}
}

func TestBrotliConcurrentPoolStress(t *testing.T) {
	d := Driver{}
	payloads := [][]byte{
		nil,
		[]byte("small brotli payload"),
		makeTestPayload(96 << 10),
	}
	var wg sync.WaitGroup
	wg.Add(8)
	for g := range 8 {
		go func(id int) {
			defer wg.Done()
			lvl := []int{1, 4, 6}[id%3]
			for i := range 5 {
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
