// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pbzx

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

func TestPBZXExternalChunkFallbackAndEdgeCases(t *testing.T) {
	d := Driver{}

	// Encode a payload with ulikunitz/xz (no CompSize in block header) wrapped in a valid pbzx chunk.
	raw := bytes.Repeat([]byte("external-pbzx-chunk-payload-for-fallback-check\n"), 2000)
	var xzBuf bytes.Buffer
	xw, err := (uxz.WriterConfig{DictCap: 1 << 20, Matcher: lzma.HashTable4}).NewWriter(&xzBuf)
	if err != nil {
		t.Fatalf("uxz NewWriter: %v", err)
	}
	if _, err := xw.Write(raw); err != nil {
		t.Fatalf("uxz Write: %v", err)
	}
	if err := xw.Close(); err != nil {
		t.Fatalf("uxz Close: %v", err)
	}
	xzBytes := xzBuf.Bytes()

	var pbzxStream bytes.Buffer
	var hdr [pbzxHeaderLen]byte
	copy(hdr[:4], pbzxMagic)
	binary.BigEndian.PutUint64(hdr[4:12], 16<<20)
	pbzxStream.Write(hdr[:])
	var chHdr [pbzxChunkHeaderLen]byte
	binary.BigEndian.PutUint64(chHdr[:8], uint64(len(raw)))
	binary.BigEndian.PutUint64(chHdr[8:16], uint64(len(xzBytes)))
	pbzxStream.Write(chHdr[:])
	pbzxStream.Write(xzBytes)

	for _, conc := range []int{1, 0, 4} {
		rc, err := d.NewReader(bytes.NewReader(pbzxStream.Bytes()), conc)
		if err != nil {
			t.Fatalf("NewReader(conc=%d): %v", conc, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("external chunk decode mismatch(conc=%d): err=%v len=%d", conc, err, len(got))
		}
	}

	// Verify corrupt chunk size mismatch fails cleanly in both single & parallel readers.
	bad := append([]byte(nil), pbzxStream.Bytes()...)
	binary.BigEndian.PutUint64(bad[pbzxHeaderLen:pbzxHeaderLen+8], uint64(len(raw)+1))
	for _, conc := range []int{1, 4} {
		rc, err := d.NewReader(bytes.NewReader(bad), conc)
		if err != nil {
			t.Fatalf("NewReader(bad conc=%d): %v", conc, err)
		}
		_, err = io.ReadAll(rc)
		_ = rc.Close()
		if err == nil {
			t.Fatalf("expected chunk size mismatch error(conc=%d)", conc)
		}
	}
}

func BenchmarkPBZXDriver4MiB(b *testing.B) {
	const sz = 4 << 20
	raw := make([]byte, sz)
	textLen := (sz * 70) / 100
	tpl := []byte("packvector-pbzx-benchmark-compressible-line-0123456789abcdef\n")
	for pos := 0; pos < textLen; {
		pos += copy(raw[pos:textLen], tpl)
	}
	copy(raw[textLen:], makeIncompressibleBytes(sz-textLen, 0x9e3779b97f4a7c15))

	d := Driver{}
	var comp bytes.Buffer
	cw, err := d.NewWriter(&comp, codec.Options{Level: 3})
	if err != nil {
		b.Fatal(err)
	}
	_, _ = cw.Write(raw)
	_ = cw.Close()
	compBytes := comp.Bytes()

	b.Run("Compress_L3", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(sz)
		for b.Loop() {
			w, err := d.NewWriter(io.Discard, codec.Options{Level: 3})
			if err != nil {
				b.Fatal(err)
			}
			if _, err := w.Write(raw); err != nil {
				b.Fatal(err)
			}
			if err := w.Close(); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(compBytes))*100/float64(sz), "ratio%")
	})

	b.Run("Decompress_L3", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(sz)
		for b.Loop() {
			rc, err := d.NewReader(bytes.NewReader(compBytes), 0)
			if err != nil {
				b.Fatal(err)
			}
			n, err := io.Copy(io.Discard, rc)
			_ = rc.Close()
			if err != nil || n != sz {
				b.Fatalf("pbzx decompress mismatch: n=%d err=%v", n, err)
			}
		}
	})
}
