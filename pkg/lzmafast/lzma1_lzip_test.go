// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestLZMA1RawEOSRemainderReader(t *testing.T) {
	payloads := [][]byte{
		{},
		{0x42},
		bytes.Repeat([]byte("raw-lzma1-lzip-remainder-test-0123456789\n"), 256),
		makeTestCorpus()[7].data,
	}

	for _, raw := range payloads {
		var comp bytes.Buffer
		var props [5]byte
		w, err := NewLZMA1Writer(&comp, LZMA1WriteOptions{
			DictCap:     1 << 20,
			Level:       3,
			WriteHeader: false,
			EOSMarker:   true,
			PropsOut:    &props,
		})
		if err != nil {
			t.Fatalf("NewLZMA1Writer: %v", err)
		}
		if len(raw) > 0 {
			if _, err := w.Write(raw); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		// Append synthetic 20-byte trailer + extra trailing stream > 64 KiB to test both buffered tail and underlying reader.
		trailer := []byte("0123456789TRAILEREND")
		extra := bytes.Repeat([]byte("NEXT_MEMBER_BYTES"), 6000)
		var wire bytes.Buffer
		wire.Write(comp.Bytes())
		wire.Write(trailer)
		wire.Write(extra)

		lr, err := NewLZMA1ReaderRaw(bytes.NewReader(wire.Bytes()), props, -1)
		if err != nil {
			t.Fatalf("NewLZMA1ReaderRaw: %v", err)
		}
		got, err := io.ReadAll(lr)
		if err != nil {
			_ = lr.Close()
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(got, raw) {
			_ = lr.Close()
			t.Fatalf("payload mismatch: got %d bytes want %d", len(got), len(raw))
		}
		if !lr.EOSMarker() {
			_ = lr.Close()
			t.Fatalf("expected EOSMarker() == true")
		}

		rem := lr.RemainderReader()
		if err := lr.Close(); err != nil {
			t.Fatalf("Close reader: %v", err)
		}
		// Ensure RemainderReader stays valid even after lr.Close() returns pooled buffers.
		gotRem, err := io.ReadAll(rem)
		if err != nil {
			t.Fatalf("ReadAll remainder: %v", err)
		}
		wantRem := append(append([]byte(nil), trailer...), extra...)
		if !bytes.Equal(gotRem, wantRem) {
			t.Fatalf("remainder mismatch: got %d want %d", len(gotRem), len(wantRem))
		}
	}

	// Verify props encoding works with arbitrary LZIP-style dict size (e.g. 4096 and 16 MiB).
	var p4k [5]byte
	p4k[0] = DefaultPropsByte
	binary.LittleEndian.PutUint32(p4k[1:5], 4096)
	var emptyComp bytes.Buffer
	w, err := NewLZMA1Writer(&emptyComp, LZMA1WriteOptions{
		DictCap:     4096,
		Level:       1,
		WriteHeader: false,
		EOSMarker:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	lr, err := NewLZMA1ReaderRaw(bytes.NewReader(emptyComp.Bytes()), p4k, -1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(lr)
	if err != nil || len(got) != 0 || !lr.EOSMarker() {
		t.Fatalf("4K empty raw decode failed: got=%d err=%v eos=%v", len(got), err, lr.EOSMarker())
	}
	_ = lr.Close()
}
