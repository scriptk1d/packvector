// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pbzx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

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

func makeIncompressibleBytes(n int, seed uint64) []byte {
	out := make([]byte, n)
	x := seed
	for i := range out {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		out[i] = byte(x)
	}
	return out
}

func inspectPBZXChunkHeaders(t *testing.T, stream []byte) (flags uint64, chunks [][2]uint64) {
	t.Helper()
	if len(stream) < pbzxHeaderLen || !bytes.Equal(stream[:4], pbzxMagic) {
		t.Fatalf("invalid pbzx header: len=%d", len(stream))
	}
	flags = binary.BigEndian.Uint64(stream[4:12])
	off := pbzxHeaderLen
	for off < len(stream) {
		if off+pbzxChunkHeaderLen > len(stream) {
			t.Fatalf("truncated chunk header at %d", off)
		}
		uncomp := binary.BigEndian.Uint64(stream[off : off+8])
		comp := binary.BigEndian.Uint64(stream[off+8 : off+16])
		off += pbzxChunkHeaderLen
		if off+int(comp) > len(stream) {
			t.Fatalf("truncated chunk payload at %d: comp=%d len=%d", off, comp, len(stream))
		}
		chunks = append(chunks, [2]uint64{uncomp, comp})
		off += int(comp)
	}
	return flags, chunks
}

func TestPBZXRoundTripCompressibleAndRawChunks(t *testing.T) {
	d := Driver{}
	if d.ID() != "pbzx" {
		t.Fatalf("ID() = %q, want pbzx", d.ID())
	}

	// Build a multi-chunk payload (~2.5 MiB):
	// Chunk 1: highly compressible data (stored as XZ chunk)
	// Chunk 2: high-entropy incompressible data (stored as raw chunk, compLen == uncompLen)
	// Chunk 3: trailing partial compressible data
	chunk1 := bytes.Repeat([]byte("apple-pbzx-compressible-payload-line\n"), 32000) // ~1.18 MiB
	chunk2 := makeIncompressibleBytes(1200<<10, 0x9e3779b97f4a7c15)
	chunk3 := bytes.Repeat([]byte("tail-data-0123456789"), 4096)

	var src bytes.Buffer
	src.Write(chunk1)
	src.Write(chunk2)
	src.Write(chunk3)

	var encoded bytes.Buffer
	w, err := d.NewWriter(&encoded, codec.Options{Level: 1})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write(src.Bytes()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data := encoded.Bytes()
	if !d.MatchMagic(data) {
		t.Fatalf("MatchMagic failed on encoded pbzx stream")
	}
	if d.MatchMagic([]byte("pbz")) || d.MatchMagic([]byte("xxxx")) {
		t.Fatalf("MatchMagic accepted invalid magic")
	}

	rc, err := d.NewReader(bytes.NewReader(data), 1)
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, src.Bytes()) {
		t.Fatalf("round-trip mismatch: got %d bytes, want %d bytes", len(got), src.Len())
	}
}

func TestPBZXParallelMatchesSequential(t *testing.T) {
	d := Driver{}

	// 1. Verify exact byte parity across real defaultChunkSize (512 KiB) chunks:
	// Chunk 0 (512 KiB): highly compressible
	// Chunk 1 (512 KiB): incompressible random (raw-on-expansion fallback)
	// Chunk 2 (~500 KiB): trailing partial compressible chunk
	chunk0 := bytes.Repeat([]byte("apple-pbzx-512kib-compressible-chunk-line-0123456789abcdef\n"), defaultChunkSize/59+1)[:defaultChunkSize]
	chunk1 := makeIncompressibleBytes(defaultChunkSize, 0x9e3779b97f4a7c15)
	chunk2 := bytes.Repeat([]byte("trailing-pbzx-chunk-payload\n"), 12000)

	payload := make([]byte, 0, len(chunk0)+len(chunk1)+len(chunk2))
	payload = append(payload, chunk0...)
	payload = append(payload, chunk1...)
	payload = append(payload, chunk2...)

	encodeWith := func(data []byte, concurrency int, writeStep int) []byte {
		var buf bytes.Buffer
		w, err := d.NewWriter(&buf, codec.Options{Level: 1, Concurrency: concurrency})
		if err != nil {
			t.Fatalf("NewWriter(concurrency=%d): %v", concurrency, err)
		}
		if writeStep <= 0 {
			if _, err := w.Write(data); err != nil {
				t.Fatalf("Write(concurrency=%d): %v", concurrency, err)
			}
		} else {
			for off := 0; off < len(data); off += writeStep {
				end := min(off+writeStep, len(data))
				if _, err := w.Write(data[off:end]); err != nil {
					t.Fatalf("Write chunk(concurrency=%d): %v", concurrency, err)
				}
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close(concurrency=%d): %v", concurrency, err)
		}
		// Idempotent second Close().
		if err := w.Close(); err != nil {
			t.Fatalf("second Close(concurrency=%d): %v", concurrency, err)
		}
		if _, err := w.Write([]byte("after-close")); err == nil {
			t.Fatalf("expected error on Write after Close")
		}
		return buf.Bytes()
	}

	seq := encodeWith(payload, 1, 0)
	parIrregular := encodeWith(payload, 4, 300000) // irregular ~293 KiB writes crossing 512 KiB chunk boundaries
	if !bytes.Equal(parIrregular, seq) {
		t.Fatalf("parallel (conc=4) output differs from sequential: len(par)=%d len(seq)=%d", len(parIrregular), len(seq))
	}

	// Verify default concurrency (0) also matches sequential across multiple default chunks.
	compMulti := make([]byte, 0, (defaultChunkSize*4)+len(chunk2))
	for range 4 {
		compMulti = append(compMulti, chunk0...)
	}
	compMulti = append(compMulti, chunk2...)
	seqComp := encodeWith(compMulti, 1, 0)
	defComp := encodeWith(compMulti, 0, 0)
	if !bytes.Equal(defComp, seqComp) {
		t.Fatalf("default parallel output differs from sequential: len(def)=%d len(seq)=%d", len(defComp), len(seqComp))
	}

	flags, chunks := inspectPBZXChunkHeaders(t, parIrregular)
	if flags != uint64(defaultChunkSize) {
		t.Fatalf("header flags = %d, want %d", flags, defaultChunkSize)
	}
	if len(chunks) != 3 {
		t.Fatalf("chunk count = %d, want 3", len(chunks))
	}
	if chunks[0][0] != uint64(defaultChunkSize) || chunks[0][1] >= chunks[0][0] {
		t.Fatalf("chunk 0 expected compressed chunk, got uncomp=%d comp=%d", chunks[0][0], chunks[0][1])
	}
	if chunks[1][0] != uint64(defaultChunkSize) || chunks[1][1] != uint64(defaultChunkSize) {
		t.Fatalf("chunk 1 expected raw fallback (comp == uncomp == %d), got uncomp=%d comp=%d", defaultChunkSize, chunks[1][0], chunks[1][1])
	}
	if chunks[2][0] != uint64(len(chunk2)) || chunks[2][1] >= chunks[2][0] {
		t.Fatalf("chunk 2 expected compressed tail chunk, got uncomp=%d comp=%d", chunks[2][0], chunks[2][1])
	}

	for _, rConc := range []int{1, 0, 4} {
		rc, err := d.NewReader(bytes.NewReader(parIrregular), rConc)
		if err != nil {
			t.Fatalf("NewReader(conc=%d): %v", rConc, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(conc=%d): %v", rConc, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("decoded mismatch(conc=%d): got %d bytes, want %d bytes", rConc, len(got), len(payload))
		}
	}

	// 2. High-chunk-count (10 interleaved compressible + raw chunks) parity test for worker scheduling order.
	var multiSrc bytes.Buffer
	for i := range 10 {
		if i%2 == 0 {
			multiSrc.Write(bytes.Repeat([]byte{byte('A' + i), 'p', 'b', 'z', 'x', '\n'}, (128<<10)/6))
		} else {
			multiSrc.Write(makeIncompressibleBytes(128<<10, uint64(0x12345678+i)))
		}
	}
	var seq10, par10 bytes.Buffer
	sw := newPBZXWriterWithChunkSize(&seq10, codec.Options{Level: 1, Concurrency: 1}, 128<<10)
	pw := newPBZXWriterWithChunkSize(&par10, codec.Options{Level: 1, Concurrency: 4}, 128<<10)
	_, _ = sw.Write(multiSrc.Bytes())
	_, _ = pw.Write(multiSrc.Bytes())
	if err := sw.Close(); err != nil {
		t.Fatalf("sw.Close: %v", err)
	}
	if err := pw.Close(); err != nil {
		t.Fatalf("pw.Close: %v", err)
	}
	if !bytes.Equal(par10.Bytes(), seq10.Bytes()) {
		t.Fatalf("10-chunk parallel output differs from sequential")
	}
}

func TestPBZXParallelEmptyAndWriteError(t *testing.T) {
	d := Driver{}

	// Empty stream parity between sequential and parallel.
	for _, conc := range []int{1, 4} {
		var buf bytes.Buffer
		w, err := d.NewWriter(&buf, codec.Options{Concurrency: conc})
		if err != nil {
			t.Fatalf("NewWriter(conc=%d): %v", conc, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close(conc=%d): %v", conc, err)
		}
		if buf.Len() != pbzxHeaderLen {
			t.Fatalf("empty stream len(conc=%d) = %d, want %d", conc, buf.Len(), pbzxHeaderLen)
		}
	}

	// Early write error propagation in parallel mode with small synthetic chunks.
	wantErr := errors.New("pbzx disk full")
	fw := &failAfterNWriter{limit: 32, err: wantErr}
	pw := newPBZXWriterWithChunkSize(fw, codec.Options{Level: 1, Concurrency: 4}, 64<<10)
	chunk := bytes.Repeat([]byte("compressible-error-propagation-chunk\n"), 4000)
	var gotErr error
	for range 12 {
		if _, err := pw.Write(chunk); err != nil {
			gotErr = err
			break
		}
	}
	if cErr := pw.Close(); cErr != nil && gotErr == nil {
		gotErr = cErr
	}
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("expected error %v, got %v", wantErr, gotErr)
	}
}

func TestPBZXEmptyAndCorruptStreams(t *testing.T) {
	d := Driver{}

	// Empty stream round-trip.
	var empty bytes.Buffer
	w, err := d.NewWriter(&empty, codec.Options{})
	if err != nil {
		t.Fatalf("NewWriter(empty): %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close(empty): %v", err)
	}
	rc, err := d.NewReader(bytes.NewReader(empty.Bytes()), 1)
	if err != nil {
		t.Fatalf("NewReader(empty): %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || len(got) != 0 {
		t.Fatalf("empty stream decode: got %d bytes, err=%v", len(got), err)
	}

	// Oversized compLen (> 64 MiB) must be rejected cleanly.
	var oversized bytes.Buffer
	oversized.Write(pbzxMagic)
	_ = binary.Write(&oversized, binary.BigEndian, uint64(defaultChunkSize))
	_ = binary.Write(&oversized, binary.BigEndian, uint64(maxPBZXChunkCompLen+1))
	_ = binary.Write(&oversized, binary.BigEndian, uint64(maxPBZXChunkCompLen+1))
	rc, err = d.NewReader(bytes.NewReader(oversized.Bytes()), 1)
	if err != nil {
		t.Fatalf("NewReader(oversized): %v", err)
	}
	_, err = io.ReadAll(rc)
	_ = rc.Close()
	if !errors.Is(err, ErrChunkTooLarge) {
		t.Fatalf("expected ErrChunkTooLarge, got %v", err)
	}

	// Bad magic must fail in NewReader.
	if _, err := d.NewReader(bytes.NewReader([]byte("notpbzx12345")), 1); !errors.Is(err, ErrCorruptPBZX) {
		t.Fatalf("expected ErrCorruptPBZX on bad magic, got %v", err)
	}
}
