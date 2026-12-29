// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xz

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

type plainReader struct {
	r io.Reader
}

func (p plainReader) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

type failAfterNWriter struct {
	limit   int
	written int
	err     error
}

func (f *failAfterNWriter) Write(p []byte) (int, error) {
	if f.written >= f.limit {
		return 0, f.err
	}
	f.written += len(p)
	if f.written > f.limit {
		return 0, f.err
	}
	return len(p), nil
}

func makeLZMAHeader(props byte, dictSize uint32, uncomp uint64, lead byte) []byte {
	hdr := make([]byte, 14)
	hdr[0] = props
	binary.LittleEndian.PutUint32(hdr[1:5], dictSize)
	binary.LittleEndian.PutUint64(hdr[5:13], uncomp)
	hdr[13] = lead
	return hdr
}

func TestLZMADriverMatchMagic(t *testing.T) {
	d := LZMADriver{}

	cases := []struct {
		name string
		hdr  []byte
		want bool
	}{
		{"valid_pow2_unknown_size", makeLZMAHeader(0x5d, 8<<20, ^uint64(0), 0x00), true},
		{"valid_3x_pow2_known_size", makeLZMAHeader(0x5d, 3<<20, 1024, 0x00), true},
		{"valid_min_dict", makeLZMAHeader(0x00, 4096, 1, 0x00), true},
		{"valid_max_dict", makeLZMAHeader(224, 256<<20, 256<<30, 0x00), true},
		{"too_short", makeLZMAHeader(0x5d, 8<<20, ^uint64(0), 0x00)[:13], false},
		{"invalid_props_225", makeLZMAHeader(225, 8<<20, ^uint64(0), 0x00), false},
		{"dict_too_small", makeLZMAHeader(0x5d, 2048, ^uint64(0), 0x00), false},
		{"dict_too_large", makeLZMAHeader(0x5d, 512<<20, ^uint64(0), 0x00), false},
		{"dict_not_pow2_or_3pow2", makeLZMAHeader(0x5d, 5000, ^uint64(0), 0x00), false},
		{"uncomp_zero", makeLZMAHeader(0x5d, 8<<20, 0, 0x00), false},
		{"uncomp_too_large", makeLZMAHeader(0x5d, 8<<20, (256<<30)+1, 0x00), false},
		{"nonzero_range_lead", makeLZMAHeader(0x5d, 8<<20, ^uint64(0), 0x01), false},
		{"xz_magic_rejected", append(append([]byte(nil), xzMagic...), make([]byte, 10)...), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := d.MatchMagic(tc.hdr); got != tc.want {
				t.Fatalf("MatchMagic(%x) = %v, want %v", tc.hdr, got, tc.want)
			}
		})
	}
}

func TestLZMADriverRoundTripLevels(t *testing.T) {
	d := LZMADriver{}
	src := bytes.Repeat([]byte("packvector-lzma-alone-stream-test-0123456789\n"), 2048)

	for _, lvl := range []int{0, 1, 5, 8} {
		var buf bytes.Buffer
		w, err := d.NewWriter(&buf, codec.Options{Level: lvl})
		if err != nil {
			t.Fatalf("level %d NewWriter: %v", lvl, err)
		}
		if _, err := w.Write(src); err != nil {
			t.Fatalf("level %d Write: %v", lvl, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("level %d Close: %v", lvl, err)
		}

		encoded := buf.Bytes()
		if !d.MatchMagic(encoded) {
			t.Fatalf("level %d MatchMagic failed on encoded LZMA stream (header %x)", lvl, encoded[:min(len(encoded), 14)])
		}

		// Wrap in plainReader (non-io.ByteReader) to exercise bufio wrapping.
		rc, err := d.NewReader(plainReader{r: bytes.NewReader(encoded)}, 1)
		if err != nil {
			t.Fatalf("level %d NewReader: %v", lvl, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("level %d ReadAll: %v", lvl, err)
		}
		if !bytes.Equal(got, src) {
			t.Fatalf("level %d round-trip mismatch: got %d bytes, want %d bytes", lvl, len(got), len(src))
		}
	}
}

func TestXZDriverParallelRoundTripAndEarlyWriteError(t *testing.T) {
	d := XZDriver{}
	// 5 MiB payload at level 1 (2 MiB block size) guarantees >= 3 independent XZ streams/blocks.
	src := make([]byte, 5<<20)
	for i := range src {
		src[i] = byte((i*31 + i/257) & 0xff)
	}

	var buf bytes.Buffer
	w, err := d.NewWriter(&buf, codec.Options{Level: 1, Concurrency: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write(src); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	encoded := buf.Bytes()
	if !d.MatchMagic(encoded) {
		t.Fatalf("XZ MatchMagic failed")
	}

	rc, err := d.NewReaderAt(bytes.NewReader(encoded), int64(len(encoded)), 4)
	if err != nil {
		t.Fatalf("NewReaderAt: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, src) {
		t.Fatalf("parallel XZ round-trip mismatch: got %d bytes, want %d bytes", len(got), len(src))
	}

	// Verify early error propagation from dst.Write in parallelXZWriter.
	sentinel := errors.New("disk full")
	fw := &failAfterNWriter{limit: 16, err: sentinel}
	pw, err := d.NewWriter(fw, codec.Options{Level: 1, Concurrency: 2})
	if err != nil {
		t.Fatalf("NewWriter(fail): %v", err)
	}
	var writeErr error
	chunk := bytes.Repeat([]byte("A"), 2<<20)
	for range 6 {
		if _, err := pw.Write(chunk); err != nil {
			writeErr = err
			break
		}
	}
	closeErr := pw.Close()
	if !errors.Is(writeErr, sentinel) && !errors.Is(closeErr, sentinel) {
		t.Fatalf("expected sentinel error from Write or Close; got writeErr=%v, closeErr=%v", writeErr, closeErr)
	}
}
