// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bzip2

import (
	"bytes"
	stdbz2 "compress/bzip2"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

type errWriter struct {
	limit   int
	written int
	err     error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.written >= e.limit {
		return 0, e.err
	}
	e.written += len(p)
	if e.written > e.limit {
		return 0, e.err
	}
	return len(p), nil
}

func TestBzip2ParallelPbzip2RoundTrip(t *testing.T) {
	d := Driver{}
	// 2.5 MiB payload spans 3 independent 900KB BZh streams in parallel mode.
	src := make([]byte, 2500*1024)
	for i := range src {
		src[i] = byte((i*17 + i/513) & 0xff)
	}

	for _, workers := range []int{1, 4} {
		var buf bytes.Buffer
		w, err := d.NewWriter(&buf, codec.Options{Level: 6, Concurrency: workers})
		if err != nil {
			t.Fatalf("workers=%d NewWriter: %v", workers, err)
		}
		if _, err := w.Write(src); err != nil {
			t.Fatalf("workers=%d Write: %v", workers, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("workers=%d Close: %v", workers, err)
		}

		encoded := buf.Bytes()
		if !d.MatchMagic(encoded) {
			t.Fatalf("workers=%d MatchMagic failed", workers)
		}
		if workers > 1 {
			if cnt := bytes.Count(encoded, []byte("BZh")); cnt < 3 {
				t.Fatalf("expected >= 3 concatenated BZh streams in pbzip2 output, got %d", cnt)
			}
		}

		// Verify compatibility directly with Go stdlib compress/bzip2.
		got, err := io.ReadAll(stdbz2.NewReader(bytes.NewReader(encoded)))
		if err != nil {
			t.Fatalf("workers=%d stdlib bzip2 ReadAll: %v", workers, err)
		}
		if !bytes.Equal(got, src) {
			t.Fatalf("workers=%d round-trip mismatch: got %d bytes, want %d bytes", workers, len(got), len(src))
		}
	}
}

func TestBzip2ParallelEmptyAndEarlyError(t *testing.T) {
	d := Driver{}

	var emptyBuf bytes.Buffer
	w, err := d.NewWriter(&emptyBuf, codec.Options{Concurrency: 4})
	if err != nil {
		t.Fatalf("NewWriter(empty): %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close(empty): %v", err)
	}
	got, err := io.ReadAll(stdbz2.NewReader(bytes.NewReader(emptyBuf.Bytes())))
	if err != nil {
		t.Fatalf("ReadAll(empty): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected 0 bytes, got %d", len(got))
	}

	sentinel := errors.New("write failed")
	ew := &errWriter{limit: 8, err: sentinel}
	pw, err := d.NewWriter(ew, codec.Options{Level: 1, Concurrency: 2})
	if err != nil {
		t.Fatalf("NewWriter(err): %v", err)
	}
	chunk := bytes.Repeat([]byte("B"), pbzip2BlockSize)
	var writeErr error
	for range 4 {
		if _, err := pw.Write(chunk); err != nil {
			writeErr = err
			break
		}
	}
	closeErr := pw.Close()
	if !errors.Is(writeErr, sentinel) && !errors.Is(closeErr, sentinel) {
		t.Fatalf("expected sentinel error; got writeErr=%v, closeErr=%v", writeErr, closeErr)
	}
}

func makeBZ2TestMixed(n int) []byte {
	out := make([]byte, n)
	state := uint64(0x9e3779b97f4a7c15)
	pattern := []byte("PackVector fast parallel bzip2 block decoder test payload! 0123456789ABCDEF ")
	pos := 0
	for pos < n {
		if (pos/4096)%10 < 7 {
			take := copy(out[pos:], pattern)
			pos += take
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

func compressBZ2WithOpts(t *testing.T, src []byte, level, workers int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := (Driver{}).NewWriter(&buf, codec.Options{Level: level, Concurrency: workers})
	if err != nil {
		t.Fatalf("NewWriter(level=%d, workers=%d): %v", level, workers, err)
	}
	if _, err := w.Write(src); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return buf.Bytes()
}

func TestBzip2FastDecoderCoverage(t *testing.T) {
	d := Driver{}
	mixed := makeBZ2TestMixed(3 << 20)
	rleBomb := bytes.Repeat([]byte("Z"), 6<<20)

	concatA := makeBZ2TestMixed(250 << 10)
	concatB := makeBZ2TestMixed(350 << 10)
	concatRaw := append(append([]byte(nil), concatA...), concatB...)
	concatEnc := append(compressBZ2WithOpts(t, concatA, 1, 1), compressBZ2WithOpts(t, concatB, 9, 1)...)

	cases := []struct {
		name string
		raw  []byte
		enc  []byte
	}{
		{
			name: "empty",
			raw:  nil,
			enc:  compressBZ2WithOpts(t, nil, 6, 1),
		},
		{
			name: "single_stream_level1_multiblock",
			raw:  mixed[:1200<<10],
			enc:  compressBZ2WithOpts(t, mixed[:1200<<10], 1, 1),
		},
		{
			name: "single_stream_level6_multiblock",
			raw:  mixed,
			enc:  compressBZ2WithOpts(t, mixed, 6, 1),
		},
		{
			name: "pbzip2_multistream",
			raw:  mixed,
			enc:  compressBZ2WithOpts(t, mixed, 6, 4),
		},
		{
			name: "concatenated_mixed_levels",
			raw:  concatRaw,
			enc:  concatEnc,
		},
		{
			name: "rle_bomb_streaming_fallback",
			raw:  rleBomb,
			enc:  compressBZ2WithOpts(t, rleBomb, 9, 1),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdGot, stdErr := io.ReadAll(stdbz2.NewReader(bytes.NewReader(tc.enc)))
			if stdErr != nil {
				t.Fatalf("stdlib ReadAll failed: %v", stdErr)
			}
			if !bytes.Equal(stdGot, tc.raw) {
				t.Fatalf("stdlib mismatch: got %d, want %d", len(stdGot), len(tc.raw))
			}

			for _, conc := range []int{1, 4} {
				// Copy path (exercises WriteTo when reading into bytes.Buffer).
				rc, err := d.NewReader(bytes.NewReader(tc.enc), conc)
				if err != nil {
					t.Fatalf("NewReader(conc=%d): %v", conc, err)
				}
				var out bytes.Buffer
				if _, err := io.Copy(&out, rc); err != nil {
					_ = rc.Close()
					t.Fatalf("io.Copy(conc=%d): %v", conc, err)
				}
				if err := rc.Close(); err != nil {
					t.Fatalf("Close(conc=%d): %v", conc, err)
				}
				if !bytes.Equal(out.Bytes(), tc.raw) {
					t.Fatalf("WriteTo mismatch(conc=%d): got %d bytes, want %d", conc, out.Len(), len(tc.raw))
				}

				// Small Read loop path via NewReaderAt.
				raRC, err := d.NewReaderAt(bytes.NewReader(tc.enc), int64(len(tc.enc)), conc)
				if err != nil {
					t.Fatalf("NewReaderAt(conc=%d): %v", conc, err)
				}
				buf := make([]byte, 4093)
				var readGot []byte
				for {
					n, rErr := raRC.Read(buf)
					if n > 0 {
						readGot = append(readGot, buf[:n]...)
					}
					if errors.Is(rErr, io.EOF) {
						break
					}
					if rErr != nil {
						_ = raRC.Close()
						t.Fatalf("Read(conc=%d): %v", conc, rErr)
					}
				}
				if err := raRC.Close(); err != nil {
					t.Fatalf("ReaderAt Close(conc=%d): %v", conc, err)
				}
				if !bytes.Equal(readGot, tc.raw) {
					t.Fatalf("Read mismatch(conc=%d): got %d bytes, want %d", conc, len(readGot), len(tc.raw))
				}
			}
		})
	}

	// Partial read + early Close (verifies clean goroutine shutdown).
	pbz := compressBZ2WithOpts(t, mixed, 6, 4)
	partialRC, err := d.NewReader(bytes.NewReader(pbz), 4)
	if err != nil {
		t.Fatalf("partial NewReader: %v", err)
	}
	head := make([]byte, 128)
	if _, err := io.ReadFull(partialRC, head); err != nil {
		t.Fatalf("partial ReadFull: %v", err)
	}
	if err := partialRC.Close(); err != nil {
		t.Fatalf("partial Close: %v", err)
	}

	// Corrupt and truncated stream checks.
	if _, err := io.ReadAll(stdbz2.NewReader(bytes.NewReader([]byte("BAD!")))); err == nil {
		t.Fatal("expected stdlib error on bad header")
	}
	badHeaderRC, err := d.NewReader(bytes.NewReader([]byte("BAD!")), 4)
	if err == nil {
		if _, rErr := io.ReadAll(badHeaderRC); rErr == nil {
			t.Fatal("expected fast reader error on bad header")
		}
		_ = badHeaderRC.Close()
	}

	truncRC, err := d.NewReader(bytes.NewReader(pbz[:len(pbz)/2]), 4)
	if err != nil {
		t.Fatalf("trunc NewReader: %v", err)
	}
	if _, err := io.ReadAll(truncRC); err == nil {
		t.Fatal("expected error on truncated pbzip2 stream")
	}
	_ = truncRC.Close()

	corrupt := append([]byte(nil), pbz...)
	corrupt[len(corrupt)-12] ^= 0xff
	corruptRC, err := d.NewReader(bytes.NewReader(corrupt), 4)
	if err != nil {
		t.Fatalf("corrupt NewReader: %v", err)
	}
	if _, err := io.ReadAll(corruptRC); err == nil {
		t.Fatal("expected checksum/structural error on corrupted pbzip2 stream")
	}
	_ = corruptRC.Close()
}

func TestBzip2ConcurrentPoolSafety(t *testing.T) {
	d := Driver{}
	payload := makeBZ2TestMixed(200 << 10)
	const goroutines = 8
	const iters = 4

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := range goroutines {
		go func(id int) {
			defer wg.Done()
			conc := 1
			if id%2 == 0 {
				conc = 4
			}
			for range iters {
				enc := compressBZ2WithOpts(t, payload, 6, conc)
				rc, err := d.NewReader(bytes.NewReader(enc), conc)
				if err != nil {
					t.Errorf("g=%d NewReader: %v", id, err)
					return
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Errorf("g=%d ReadAll: %v", id, err)
					return
				}
				if !bytes.Equal(got, payload) {
					t.Errorf("g=%d payload mismatch: got %d, want %d", id, len(got), len(payload))
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
