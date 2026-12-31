// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzo

import (
	"bytes"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func makeLZOMixedPayload(n int) []byte {
	out := make([]byte, n)
	state := uint64(0x9e3779b97f4a7c15)
	pat := []byte("func processStream(ctx context.Context, src io.Reader, dst io.Writer) error { return nil }\n")
	for pos := 0; pos < n; {
		if (pos/4096)%10 < 7 {
			pos += copy(out[pos:], pat)
		} else {
			end := min(pos+1024, n)
			for pos < end {
				state ^= state >> 12
				state ^= state << 25
				state ^= state >> 27
				out[pos] = byte((state * 0x2545F4914F6CDD1D) >> 56)
				pos++
			}
		}
	}
	return out
}

func TestLZOPRoundTripVariants(t *testing.T) {
	drv := Driver{}
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"tiny", []byte("hi")},
		{"short", []byte("hello packvector lzo!")},
		{"zeros", make([]byte, 300<<10)},
		{"mixed_1mb", makeLZOMixedPayload(1 << 20)},
		{"incompressible", func() []byte {
			b := make([]byte, 300<<10)
			s := uint64(0x123456789abcdef)
			for i := range b {
				s ^= s << 13
				s ^= s >> 7
				s ^= s << 17
				b[i] = byte(s)
			}
			return b
		}()},
	}

	for _, tc := range cases {
		for _, conc := range []int{1, 4} {
			var comp bytes.Buffer
			w, err := drv.NewWriter(&comp, codec.Options{Level: 5, Concurrency: conc})
			if err != nil {
				t.Fatalf("%s (conc=%d) NewWriter: %v", tc.name, conc, err)
			}
			if len(tc.data) > 0 {
				if _, err := w.Write(tc.data); err != nil {
					t.Fatalf("%s (conc=%d) Write: %v", tc.name, conc, err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("%s (conc=%d) Close: %v", tc.name, conc, err)
			}
			if !drv.MatchMagic(comp.Bytes()) {
				t.Fatalf("%s (conc=%d) missing LZOP magic", tc.name, conc)
			}

			r, err := drv.NewReader(bytes.NewReader(comp.Bytes()), conc)
			if err != nil {
				t.Fatalf("%s (conc=%d) NewReader: %v", tc.name, conc, err)
			}
			got, err := io.ReadAll(r)
			_ = r.Close()
			if err != nil {
				t.Fatalf("%s (conc=%d) ReadAll: %v", tc.name, conc, err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("%s (conc=%d) mismatch: got %d bytes, want %d bytes", tc.name, conc, len(got), len(tc.data))
			}
		}
	}
}

func TestLZOPCorruptChecksumRejected(t *testing.T) {
	drv := Driver{}
	var comp bytes.Buffer
	w, _ := drv.NewWriter(&comp, codec.Options{Concurrency: 1})
	_, _ = w.Write(bytes.Repeat([]byte("PackVector-LZO-Integrity-Test\n"), 500))
	_ = w.Close()

	bad := append([]byte(nil), comp.Bytes()...)
	bad[len(bad)-10] ^= 0xFF
	r, err := drv.NewReader(bytes.NewReader(bad), 1)
	if err != nil {
		return
	}
	_, err = io.ReadAll(r)
	_ = r.Close()
	if err == nil {
		t.Fatal("expected corrupted LZOP block to fail checksum or decompression")
	}
}
