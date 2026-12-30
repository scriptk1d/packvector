// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

func TestLitBurst0MatchesScalarBitExact(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	corpora := [][]byte{
		bytes.Repeat([]byte{0x00}, 4096),
		bytes.Repeat([]byte{0xff}, 4096),
		bytes.Repeat([]byte("PackVector LZMA1 literal burst parity check 0123456789!\n"), 90),
		func() []byte {
			b := make([]byte, 8192)
			for i := range b {
				b[i] = byte(rng.Uint32())
			}
			return b
		}(),
	}

	for ci, src := range corpora {
		for _, pb := range []int{0, 2, 4} {
			var sFast, sScalar lzmaState
			sFast.reset(Properties{LC: 3, LP: 0, PB: pb})
			sScalar.reset(Properties{LC: 3, LP: 0, PB: pb})

			var reFast, reScalar rangeEncoder
			// Start with intentionally small capacity to test mid-burst buffer growth.
			reFast.reset(make([]byte, 0, 64))
			reScalar.reset(make([]byte, 0, 64))

			encodeLitBurst0(&reFast, &sFast, src, 1, len(src), 7)
			encodeLitBurst0Scalar(&reScalar, &sScalar, src, 1, len(src), 7)

			outFast := reFast.flush()
			outScalar := reScalar.flush()
			if !bytes.Equal(outFast, outScalar) {
				t.Fatalf("corpus %d pb=%d: encoded bytes differ (fast=%d scalar=%d)", ci, pb, len(outFast), len(outScalar))
			}
			if sFast.isMatch != sScalar.isMatch || sFast.litFast != sScalar.litFast {
				t.Fatalf("corpus %d pb=%d: encoder probability tables diverged", ci, pb)
			}

			// Verify decodeLitBurst0 matches decodeLZMA1LitBurst0Scalar bit-for-bit.
			var dFast, dScalar lzmaState
			dFast.reset(Properties{LC: 3, LP: 0, PB: pb})
			dScalar.reset(Properties{LC: 3, LP: 0, PB: pb})

			dstFast := make([]byte, len(src))
			dstScalar := make([]byte, len(src))
			dstFast[0] = src[0]
			dstScalar[0] = src[0]

			// Initialize range decoder (first 5 bytes).
			initCD := uint32(outFast[1])<<24 | uint32(outFast[2])<<16 | uint32(outFast[3])<<8 | uint32(outFast[4])
			// Pad tail with 64 bytes so both fast (>=16) and scalar (>=64) decode the same prefix.
			padded := append(append([]byte(nil), outFast...), make([]byte, 64)...)

			opF, bpF, nrF, cdF := decodeLZMA1LitBurst0(&dFast, dstFast, 1, len(src), 7, padded, 5, len(padded), 0xffffffff, initCD)
			opS, bpS, nrS, cdS := decodeLZMA1LitBurst0Scalar(&dScalar, dstScalar, 1, len(src), 7, padded, 5, len(padded), 0xffffffff, initCD)

			if opF != opS || bpF != bpS || nrF != nrS || cdF != cdS {
				t.Fatalf("corpus %d pb=%d: decode state mismatch fast=(%d,%d,%x,%x) scalar=(%d,%d,%x,%x)",
					ci, pb, opF, bpF, nrF, cdF, opS, bpS, nrS, cdS)
			}
			if !bytes.Equal(dstFast[:opF], dstScalar[:opS]) {
				t.Fatalf("corpus %d pb=%d: decoded output differs", ci, pb)
			}
			if !bytes.Equal(dstFast[1:opF], src[1:opF]) {
				t.Fatalf("corpus %d pb=%d: decoded output does not match original source", ci, pb)
			}
			if dFast.isMatch != dScalar.isMatch || dFast.litFast != dScalar.litFast {
				t.Fatalf("corpus %d pb=%d: decoder probability tables diverged", ci, pb)
			}
		}
	}
}
