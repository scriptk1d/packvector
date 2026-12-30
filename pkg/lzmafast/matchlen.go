// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"encoding/binary"
	"math/bits"
)

func matchLenScalar(a, b []byte, maxLen int) int {
	i := 0
	for i+8 <= maxLen {
		va := binary.LittleEndian.Uint64(a[i:])
		vb := binary.LittleEndian.Uint64(b[i:])
		if va != vb {
			return i + (bits.TrailingZeros64(va^vb) >> 3)
		}
		i += 8
	}
	for i < maxLen && a[i] == b[i] {
		i++
	}
	return i
}
