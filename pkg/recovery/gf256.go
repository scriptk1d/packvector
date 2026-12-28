// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package recovery

import (
	"errors"

	"github.com/scriptk1d/packvector/pkg/simd"
)

// GF(2^8) field arithmetic with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp     [512]byte
	gfLog     [256]byte
	gfLowTab  [256][16]byte
	gfHighTab [256][16]byte
)

func init() {
	x := 1
	for i := range 255 {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	for c := range 256 {
		gfLowTab[c], gfHighTab[c] = simd.BuildGF256Tables(byte(c))
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfInv(a byte) byte {
	if a == 0 {
		panic("recovery: division by zero in GF(2^8)")
	}
	return gfExp[255-int(gfLog[a])]
}

// buildCauchyMatrix returns a (K+M) x K systematic matrix where rows [0..K-1] are the
// identity matrix and rows [K..K+M-1] are Cauchy parity rows: C[r][c] = 1 / ((K+r) ^ c).
// Every K x K submatrix of this systematic Cauchy matrix is guaranteed invertible in GF(2^8).
func buildCauchyMatrix(k, m int) [][]byte {
	rows := k + m
	mat := make([][]byte, rows)
	for r := range k {
		row := make([]byte, k)
		row[r] = 1
		mat[r] = row
	}
	for r := range m {
		row := make([]byte, k)
		xr := byte(k + r)
		for c := range k {
			row[c] = gfInv(xr ^ byte(c))
		}
		mat[k+r] = row
	}
	return mat
}

// invertMatrix computes the inverse of an n x n matrix over GF(2^8) via Gauss-Jordan elimination.
func invertMatrix(src [][]byte) ([][]byte, error) {
	n := len(src)
	aug := make([][]byte, n)
	for i := range n {
		row := make([]byte, 2*n)
		copy(row[:n], src[i])
		row[n+i] = 1
		aug[i] = row
	}

	for col := range n {
		pivot := -1
		for r := col; r < n; r++ {
			if aug[r][col] != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			return nil, errors.New("recovery: singular GF(2^8) decode matrix")
		}
		if pivot != col {
			aug[col], aug[pivot] = aug[pivot], aug[col]
		}
		invP := gfInv(aug[col][col])
		if invP != 1 {
			for j := col; j < 2*n; j++ {
				aug[col][j] = gfMul(aug[col][j], invP)
			}
		}
		for r := range n {
			if r == col {
				continue
			}
			factor := aug[r][col]
			if factor == 0 {
				continue
			}
			for j := col; j < 2*n; j++ {
				aug[r][j] ^= gfMul(factor, aug[col][j])
			}
		}
	}

	inv := make([][]byte, n)
	for i := range n {
		inv[i] = make([]byte, n)
		copy(inv[i], aug[i][n:])
	}
	return inv, nil
}

// gfMulAddSlice computes dst[i] ^= coeff * src[i] using PackVector's AVX2/NEON SIMD kernel.
func gfMulAddSlice(dst, src []byte, coeff byte) {
	switch coeff {
	case 0:
		return
	case 1:
		simd.XorInPlace(dst, src)
	default:
		simd.MulAddGF256(dst, src, &gfLowTab[coeff], &gfHighTab[coeff])
	}
}
