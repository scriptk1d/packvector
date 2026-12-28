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
