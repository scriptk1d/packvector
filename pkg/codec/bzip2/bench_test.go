// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bzip2

import (
	"bytes"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func buildBzip2BenchMixed(n int) []byte {
	out := make([]byte, n)
	state := uint64(0x9e3779b97f4a7c15)
	pattern := []byte("func processStream(ctx context.Context, src io.Reader, dst io.Writer) error { return nil }\n")
	pos := 0
	for pos < n {
		if (pos/4096)%10 < 7 {
			pos += copy(out[pos:], pattern)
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

func BenchmarkBzip2Stream(b *testing.B) {
	raw := buildBzip2BenchMixed(4 << 20)
	d := Driver{}

	var compBuf bytes.Buffer
	w, err := d.NewWriter(&compBuf, codec.Options{})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		b.Fatal(err)
	}
	if err := w.Close(); err != nil {
		b.Fatal(err)
	}
	compBytes := append([]byte(nil), compBuf.Bytes()...)

	// Also precompute a single-stream (workers=1) bzip2 payload to test unaligned block scanning.
	var singleBuf bytes.Buffer
	sw, err := d.NewWriter(&singleBuf, codec.Options{Concurrency: 1})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := sw.Write(raw); err != nil {
		b.Fatal(err)
	}
	if err := sw.Close(); err != nil {
		b.Fatal(err)
	}
	singleBytes := append([]byte(nil), singleBuf.Bytes()...)

	b.Run("Compress", func(b *testing.B) {
		var sink bytes.Buffer
		sink.Grow(len(raw))
		b.SetBytes(int64(len(raw)))
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			sink.Reset()
			bw, err := d.NewWriter(&sink, codec.Options{})
			if err != nil {
				b.Fatal(err)
			}
			if _, err := bw.Write(raw); err != nil {
				b.Fatal(err)
			}
			if err := bw.Close(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Decompress", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			rc, err := d.NewReader(bytes.NewReader(compBytes), 0)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, rc); err != nil {
				b.Fatal(err)
			}
			if err := rc.Close(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("DecompressSingleStream", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			rc, err := d.NewReader(bytes.NewReader(singleBytes), 0)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, rc); err != nil {
				b.Fatal(err)
			}
			if err := rc.Close(); err != nil {
				b.Fatal(err)
			}
		}
	})
}
