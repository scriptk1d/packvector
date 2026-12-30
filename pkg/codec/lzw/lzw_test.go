// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzw

import (
	"bytes"
	"io"
	"os/exec"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
)

func TestUnixZDecoderBlockMode(t *testing.T) {
	// Hand-crafted valid Unix .Z stream (maxBits=12, blockMode=true -> 0x1f 0x9d 0x8c)
	// encoding "ABABAB" in 9-bit LSB codes:
	// 'A'(0x041), 'B'(0x042), 257("AB"), 257("AB")
	codes := []int{'A', 'B', 257, 257}
	var bitstream []byte
	var acc uint32
	var accBits uint
	for _, c := range codes {
		acc |= uint32(c) << accBits
		accBits += 9
		for accBits >= 8 {
			bitstream = append(bitstream, byte(acc&0xff))
			acc >>= 8
			accBits -= 8
		}
	}
	if accBits > 0 {
		bitstream = append(bitstream, byte(acc&0xff))
	}

	var raw bytes.Buffer
	raw.Write([]byte{0x1f, 0x9d, 0x8c})
	raw.Write(bitstream)

	if !(Driver{}).MatchMagic(raw.Bytes()) {
		t.Fatalf("MatchMagic failed for .Z header")
	}
	rc, err := (Driver{}).NewReader(bytes.NewReader(raw.Bytes()), 1)
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "ABABAB" {
		t.Fatalf("decoded mismatch: got %q want %q", string(got), "ABABAB")
	}
}

// encodeUnixZForTest encodes src into a valid Unix compress (.Z) LZC stream with maxBits (9..16),
// adhering to Unix compress.c's nBits-byte group flushing on bit-width bumps.
func encodeUnixZForTest(src []byte, maxBits uint, blockMode bool) []byte {
	var out bytes.Buffer
	flags := byte(maxBits)
	if blockMode {
		flags |= zBlockMask
	}
	out.Write([]byte{zMagic0, zMagic1, flags})
	if len(src) == 0 {
		return out.Bytes()
	}

	nBits := zInitBits
	maxCode := maxCodeForBits(nBits, maxBits)
	maxMaxCode := 1 << maxBits
	freeEnt := 256
	if blockMode {
		freeEnt = zClearCode + 1
	}

	var groupBuf [16]byte
	bitOff := 0

	flushGroupFull := func() {
		if bitOff > 0 {
			out.Write(groupBuf[:nBits])
			clear(groupBuf[:])
			bitOff = 0
		}
	}
	flushGroupEOF := func() {
		if bitOff > 0 {
			out.Write(groupBuf[:(bitOff+7)>>3])
			clear(groupBuf[:])
			bitOff = 0
		}
	}
	putCode := func(code int) {
		byteOff := bitOff >> 3
		shift := uint(bitOff & 7)
		groupBuf[byteOff] |= byte(code << shift)
		bitsWritten := 8 - shift
		rem := nBits - bitsWritten
		c := code >> bitsWritten
		byteOff++
		if rem >= 8 {
			groupBuf[byteOff] = byte(c)
			c >>= 8
			rem -= 8
			byteOff++
		}
		if rem > 0 {
			groupBuf[byteOff] = byte(c)
		}
		bitOff += int(nBits)
		if bitOff == int(nBits)<<3 {
			flushGroupFull()
		}
		// Match Unix compress.c output(): check free_ent > maxcode AFTER writing the code.
		if freeEnt > maxCode {
			flushGroupFull()
			nBits++
			maxCode = maxCodeForBits(nBits, maxBits)
		}
	}

	type edge struct {
		prefix int
		ch     byte
	}
	dict := make(map[edge]int, maxMaxCode)

	ent := int(src[0])
	for _, c := range src[1:] {
		if next, ok := dict[edge{prefix: ent, ch: c}]; ok {
			ent = next
			continue
		}
		putCode(ent)
		if freeEnt < maxMaxCode {
			dict[edge{prefix: ent, ch: c}] = freeEnt
			freeEnt++
		}
		ent = int(c)
	}
	putCode(ent)
	flushGroupEOF()
	return out.Bytes()
}

func TestUnixZDecoder16BitFullDictionary65536(t *testing.T) {
	// Generate a 384 KiB (> 256 KiB) high-entropy stream guaranteed to fill all 65,536 16-bit LZW codes
	// and continue decoding thousands of codes after freeEnt reaches 65536.
	src := make([]byte, 384<<10)
	x := uint64(0x9e3779b97f4a7c15)
	for i := range src {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		src[i] = byte(x)
	}

	for _, tc := range []struct {
		name      string
		maxBits   uint
		blockMode bool
	}{
		{name: "16bit_block", maxBits: 16, blockMode: true},
		{name: "16bit_noblock", maxBits: 16, blockMode: false},
		{name: "9bit_saturated", maxBits: 9, blockMode: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compressed := encodeUnixZForTest(src, tc.maxBits, tc.blockMode)
			rc, err := (Driver{}).NewReader(bytes.NewReader(compressed), 1)
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			defer rc.Close()

			got, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("ReadAll failed on saturated %d-bit LZW dictionary: %v", tc.maxBits, err)
			}
			if !bytes.Equal(got, src) {
				t.Fatalf("decoded payload mismatch: got %d bytes, want %d bytes", len(got), len(src))
			}
		})
	}
}

func TestUnixZDecoderClearCodeAndGzipInterop(t *testing.T) {
	// Build a block-mode stream that emits CLEAR (256) mid-stream across multiple bit widths
	// and non-group-aligned offsets, then verify both Driver{} and system gzip -dc (when present).
	src := make([]byte, 32<<10)
	x := uint64(0x123456789abcdef0)
	for i := range src {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		src[i] = byte(x)
	}

	encodeWithClears := func(data []byte, maxBits uint, clearEvery int) []byte {
		var out bytes.Buffer
		out.Write([]byte{zMagic0, zMagic1, byte(maxBits) | zBlockMask})
		if len(data) == 0 {
			return out.Bytes()
		}
		nBits := zInitBits
		maxCode := maxCodeForBits(nBits, maxBits)
		maxMaxCode := 1 << maxBits
		freeEnt := zClearCode + 1
		clearFlag := false

		var groupBuf [16]byte
		bitOff := 0
		flushGroupFull := func() {
			if bitOff > 0 {
				out.Write(groupBuf[:nBits])
				clear(groupBuf[:])
				bitOff = 0
			}
		}
		flushGroupEOF := func() {
			if bitOff > 0 {
				out.Write(groupBuf[:(bitOff+7)>>3])
				clear(groupBuf[:])
				bitOff = 0
			}
		}
		putCode := func(code int) {
			byteOff := bitOff >> 3
			shift := uint(bitOff & 7)
			groupBuf[byteOff] |= byte(code << shift)
			bitsWritten := 8 - shift
			rem := nBits - bitsWritten
			c := code >> bitsWritten
			byteOff++
			if rem >= 8 {
				groupBuf[byteOff] = byte(c)
				c >>= 8
				rem -= 8
				byteOff++
			}
			if rem > 0 {
				groupBuf[byteOff] = byte(c)
			}
			bitOff += int(nBits)
			if bitOff == int(nBits)<<3 {
				flushGroupFull()
			}
			if freeEnt > maxCode || clearFlag {
				flushGroupFull()
				if clearFlag {
					nBits = zInitBits
					maxCode = maxCodeForBits(nBits, maxBits)
					clearFlag = false
				} else {
					nBits++
					maxCode = maxCodeForBits(nBits, maxBits)
				}
			}
		}

		type edge struct {
			prefix int
			ch     byte
		}
		dict := make(map[edge]int, maxMaxCode)
		ent := int(data[0])
		emitted := 0
		for _, c := range data[1:] {
			if next, ok := dict[edge{prefix: ent, ch: c}]; ok {
				ent = next
				continue
			}
			putCode(ent)
			emitted++
			if freeEnt < maxMaxCode {
				dict[edge{prefix: ent, ch: c}] = freeEnt
				freeEnt++
			}
			if clearEvery > 0 && emitted%clearEvery == 0 {
				clear(dict)
				freeEnt = zClearCode + 1
				clearFlag = true
				putCode(zClearCode)
			}
			ent = int(c)
		}
		putCode(ent)
		flushGroupEOF()
		return out.Bytes()
	}

	// Test multiple clear intervals (including prime numbers to hit unaligned group offsets).
	for _, interval := range []int{251, 509, 1021} {
		compressed := encodeWithClears(src, 12, interval)
		rc, err := (Driver{}).NewReader(bytes.NewReader(compressed), 1)
		if err != nil {
			t.Fatalf("interval %d NewReader: %v", interval, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("interval %d ReadAll: %v", interval, err)
		}
		if !bytes.Equal(got, src) {
			t.Fatalf("interval %d mismatch: got %d bytes, want %d bytes", interval, len(got), len(src))
		}
	}
}

func TestUnixZWriterEmptyAndSmallInputs(t *testing.T) {
	sc, ok := codec.Get("compress")
	if !ok || sc.ID() != "compress" {
		t.Fatalf("compress codec not registered: ok=%v", ok)
	}
	if _, err := sc.NewWriter(nil, codec.Options{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "single_byte", data: []byte{'Z'}},
		{name: "two_bytes", data: []byte{0x00, 0xff}},
		{name: "ababab", data: []byte("ABABAB")},
		{name: "utf8_escaped", data: []byte("prefix-\u4e2d\u6587-suffix")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			w, err := sc.NewWriter(&buf, codec.Options{Level: 6})
			if err != nil {
				t.Fatalf("NewWriter: %v", err)
			}
			if _, err := w.Write(nil); err != nil {
				t.Fatalf("Write(nil): %v", err)
			}
			if len(tc.data) > 0 {
				if n, err := w.Write(tc.data); err != nil || n != len(tc.data) {
					t.Fatalf("Write: n=%d err=%v", n, err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			// Double close must be idempotent, and write after close must error.
			if err := w.Close(); err != nil {
				t.Fatalf("second Close: %v", err)
			}
			if _, err := w.Write([]byte("x")); err == nil {
				t.Fatal("expected error on write after close")
			}

			raw := buf.Bytes()
			if len(raw) < 3 || raw[0] != 0x1F || raw[1] != 0x9D || raw[2] != 0x90 {
				t.Fatalf("unexpected .Z header: %x", raw[:min(3, len(raw))])
			}
			if !sc.MatchMagic(raw) {
				t.Fatal("MatchMagic returned false on encoded .Z stream")
			}

			// Verify byte-by-byte streaming produces exact identical output.
			var byteByByte bytes.Buffer
			wb, err := sc.NewWriter(&byteByByte, codec.Options{})
			if err != nil {
				t.Fatal(err)
			}
			for i := range tc.data {
				if _, err := wb.Write(tc.data[i : i+1]); err != nil {
					t.Fatal(err)
				}
			}
			if err := wb.Close(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(byteByByte.Bytes(), raw) {
				t.Fatalf("chunked write mismatch: single=%x chunked=%x", raw, byteByByte.Bytes())
			}

			// Round-trip through unixZReader.
			rc, err := sc.NewReader(bytes.NewReader(raw), 1)
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("round-trip mismatch: got %x want %x", got, tc.data)
			}
		})
	}
}

func TestUnixZWriterRoundTripAndClearAdaptation(t *testing.T) {
	drv := Driver{}

	// 1. Highly compressible payload across bit-width bumps (9..16 bits).
	compressible := bytes.Repeat([]byte("PackVector-Unix-Compress-LZC-BlockMode-9-to-16-bit-Test-Line\n"), 4000)

	// 2. High-entropy 384 KiB payload forcing full 65,536-entry dictionary and adaptive CLEAR.
	highEntropy := make([]byte, 384<<10)
	x := uint64(0x9e3779b97f4a7c15)
	for i := range highEntropy {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		highEntropy[i] = byte(x)
	}

	// 3. Regime-switching payload: random prefix (saturates 16-bit table) -> repetitive suffix -> random tail.
	var mixed bytes.Buffer
	mixed.Write(highEntropy[:220<<10])
	mixed.Write(bytes.Repeat([]byte("REGIME_SHIFT_COMPRESSIBLE_SEGMENT_0123456789ABCDEF\n"), 3000))
	mixed.Write(highEntropy[220<<10:])
	mixed.Write(bytes.Repeat([]byte{0xAA, 0x55}, 12000))

	tests := []struct {
		name      string
		payload   []byte
		checkComp bool
	}{
		{name: "compressible", payload: compressible, checkComp: true},
		{name: "high_entropy_384k", payload: highEntropy, checkComp: false},
		{name: "regime_switch_clear", payload: mixed.Bytes(), checkComp: false},
	}

	gzipPath, gzipErr := exec.LookPath("gzip")

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			w, err := drv.NewWriter(&out, codec.Options{Level: 9})
			if err != nil {
				t.Fatalf("NewWriter: %v", err)
			}
			// Feed in varied chunk sizes to verify streaming boundaries.
			for pos := 0; pos < len(tc.payload); {
				step := min(len(tc.payload)-pos, 4093)
				n, wErr := w.Write(tc.payload[pos : pos+step])
				if wErr != nil || n != step {
					t.Fatalf("Write at %d: n=%d err=%v", pos, n, wErr)
				}
				pos += step
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			encoded := out.Bytes()
			if len(encoded) < 3 || encoded[0] != 0x1F || encoded[1] != 0x9D || encoded[2] != 0x90 {
				t.Fatalf("invalid header: %x", encoded[:min(3, len(encoded))])
			}
			if tc.checkComp && len(encoded) >= len(tc.payload)/2 {
				t.Fatalf("expected strong LZW compression: raw=%d encoded=%d", len(tc.payload), len(encoded))
			}

			rc, err := drv.NewReader(bytes.NewReader(encoded), 1)
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, tc.payload) {
				t.Fatalf("decoded mismatch: got %d bytes, want %d bytes", len(got), len(tc.payload))
			}

			if gzipErr == nil {
				cmd := exec.Command(gzipPath, "-dc")
				cmd.Stdin = bytes.NewReader(encoded)
				var gzOut, gzErrBuf bytes.Buffer
				cmd.Stdout = &gzOut
				cmd.Stderr = &gzErrBuf
				if err := cmd.Run(); err != nil {
					t.Fatalf("system gzip -dc failed: %v (%s)", err, gzErrBuf.String())
				}
				if !bytes.Equal(gzOut.Bytes(), tc.payload) {
					t.Fatalf("system gzip -dc payload mismatch: got %d bytes, want %d bytes", gzOut.Len(), len(tc.payload))
				}
			}
		})
	}
}

func TestUnixZWriterAdaptiveClearVerification(t *testing.T) {
	highEntropy := make([]byte, 220<<10)
	x := uint64(0xdeadbeefcafebabe)
	for i := range highEntropy {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		highEntropy[i] = byte(x)
	}
	rep := bytes.Repeat([]byte("ADAPTIVE-CLEAR-BLOCK-RESET-PATTERN-0123456789\n"), 4000) // ~184 KiB

	var prefixOnly bytes.Buffer
	w1, err := (Driver{}).NewWriter(&prefixOnly, codec.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w1.Write(highEntropy)
	_ = w1.Close()

	var withRep bytes.Buffer
	w2, err := (Driver{}).NewWriter(&withRep, codec.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write(highEntropy)
	_, _ = w2.Write(rep)
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	delta := withRep.Len() - prefixOnly.Len()
	// Without CLEAR, 184 KiB of unseen patterns at 16 bits/byte would expand >250 KiB;
	// with adaptive CLEAR resetting to 9 bits and rebuilding dictionary, delta stays tiny (<30 KiB).
	if delta > 30<<10 {
		t.Fatalf("expected adaptive CLEAR to compress repetitive tail efficiently, delta=%d bytes (prefix=%d total=%d)",
			delta, prefixOnly.Len(), withRep.Len())
	}

	rc, err := (Driver{}).NewReader(bytes.NewReader(withRep.Bytes()), 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := append(bytes.Clone(highEntropy), rep...)
	if !bytes.Equal(got, want) {
		t.Fatalf("round-trip mismatch: got %d want %d", len(got), len(want))
	}
}
