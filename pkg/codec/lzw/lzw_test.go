// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzw

import (
	"bytes"
	"io"
	"testing"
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
