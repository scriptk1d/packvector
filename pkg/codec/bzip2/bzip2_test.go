// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bzip2

import (
	"bytes"
	stdbz2 "compress/bzip2"
	"errors"
	"io"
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
