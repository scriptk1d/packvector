// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

package lzmafast

import (
	"encoding/binary"
	"math/bits"

	"golang.org/x/sys/cpu"
)

var hasAVX2MatchLen = cpu.X86.HasAVX2

//go:noescape
func matchLenAVX2Asm(a, b *byte, maxLen int) int

func matchLen(a, b []byte, maxLen int) int {
	if maxLen <= 0 {
		return 0
	}
	if maxLen >= 8 {
		va := binary.LittleEndian.Uint64(a[:8])
		vb := binary.LittleEndian.Uint64(b[:8])
		if va != vb {
			return bits.TrailingZeros64(va^vb) >> 3
		}
		if hasAVX2MatchLen && maxLen >= 32 {
			return 8 + matchLenAVX2Asm(&a[8], &b[8], maxLen-8)
		}
	}
	return matchLenScalar(a, b, maxLen)
}
