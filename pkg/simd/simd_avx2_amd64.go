// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

package simd

import (
	"bytes"
	"runtime"

	"golang.org/x/sys/cpu"
)

var (
	hasAVX512  bool
	hasAVX2    bool
	activeCaps CapabilityInfo
)

func init() {
	hasAVX2 = cpu.X86.HasAVX2 && cpu.X86.HasSSSE3
	hasAVX512 = hasAVX2 && cpu.X86.HasAVX512 && cpu.X86.HasAVX512F && cpu.X86.HasAVX512BW && cpu.X86.HasPOPCNT

	var feats []string
	primary := "Scalar"
	vecBits := 64

	switch {
	case hasAVX512:
		primary = "AVX-512 (Goasm)"
		vecBits = 512
	case hasAVX2:
		primary = "AVX2 (Goasm)"
		vecBits = 256
	}

	if hasAVX512 {
		feats = append(feats, "AVX-512F", "AVX-512BW")
	} else if cpu.X86.HasAVX512 {
		feats = append(feats, "AVX-512")
	}
	if hasAVX2 {
		feats = append(feats, "AVX2", "SSSE3")
	} else if cpu.X86.HasAVX {
		feats = append(feats, "AVX")
	}
	if cpu.X86.HasAVXVNNI {
		feats = append(feats, "AVX-VNNI")
	}
	if cpu.X86.HasAES {
		feats = append(feats, "AES-NI")
	}
	if cpu.X86.HasPCLMULQDQ {
		feats = append(feats, "PCLMULQDQ")
	}
	if cpu.X86.HasBMI2 {
		feats = append(feats, "BMI2")
	}

	activeCaps = CapabilityInfo{
		Arch:        runtime.GOARCH,
		PrimarySIMD: primary,
		VectorBits:  vecBits,
		Features:    feats,
	}
}

//go:noescape
func mulAddGF256AVX512Asm(dst, src, low, high *byte, n int)

//go:noescape
func mulGF256AVX512Asm(dst, src, low, high *byte, n int)

//go:noescape
func xorBytesAVX512Asm(dst, a, b *byte, n int)

//go:noescape
func toLowerASCIIAVX512Asm(dst, src *byte, n int)

//go:noescape
func hasZeroByteAVX512Asm(data *byte, n int) bool

//go:noescape
func isAllZeroAVX512Asm(data *byte, n int) bool

//go:noescape
func equalPrefixLenAVX512Asm(a, b *byte, n int) int

//go:noescape
func isValidASCIIAVX512Asm(data *byte, n int) bool

//go:noescape
func hasControlOrNonASCIIAVX512Asm(data *byte, n int) bool

//go:noescape
func countByteAVX512Asm(data *byte, n int, c byte) int

//go:noescape
func indexFoldPairAVX512Asm(hFirst, hLast *byte, n int, packed uint64) int

//go:noescape
func mulAddGF256AVX2Asm(dst, src, low, high *byte, n int)

//go:noescape
func mulGF256AVX2Asm(dst, src, low, high *byte, n int)

//go:noescape
func xorBytesAVX2Asm(dst, a, b *byte, n int)

//go:noescape
func toLowerASCIIAVX2Asm(dst, src *byte, n int)

//go:noescape
func hasZeroByteAVX2Asm(data *byte, n int) bool

//go:noescape
func isAllZeroAVX2Asm(data *byte, n int) bool

//go:noescape
func equalPrefixLenAVX2Asm(a, b *byte, n int) int

//go:noescape
func isValidASCIIAVX2Asm(data *byte, n int) bool

//go:noescape
func hasControlOrNonASCIIAVX2Asm(data *byte, n int) bool

//go:noescape
func countByteAVX2Asm(data *byte, n int, c byte) int

//go:noescape
func indexFoldPairAVX2Asm(hFirst, hLast *byte, n int, packed uint64) int

//go:noescape
func byteHistogram256Asm(data *byte, n int, counts *uint64)

func mulAddGF256Arch(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if hasAVX512 && n >= 64 {
		mulAddGF256AVX512Asm(&dst[0], &src[0], &low[0], &high[0], n)
		return
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		mulAddGF256AVX2Asm(&dst[0], &src[0], &low[0], &high[0], vecLen)
		if vecLen < n {
			mulAddGF256Scalar(dst[vecLen:], src[vecLen:], low, high)
		}
		return
	}
	mulAddGF256Scalar(dst, src, low, high)
}

func mulGF256Arch(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if hasAVX512 && n >= 64 {
		mulGF256AVX512Asm(&dst[0], &src[0], &low[0], &high[0], n)
		return
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		mulGF256AVX2Asm(&dst[0], &src[0], &low[0], &high[0], vecLen)
		if vecLen < n {
			mulGF256Scalar(dst[vecLen:], src[vecLen:], low, high)
		}
		return
	}
	mulGF256Scalar(dst, src, low, high)
}

func xorBytesArch(dst, a, b []byte) {
	n := len(dst)
	if hasAVX512 && n >= 64 {
		xorBytesAVX512Asm(&dst[0], &a[0], &b[0], n)
		return
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		xorBytesAVX2Asm(&dst[0], &a[0], &b[0], vecLen)
		if vecLen < n {
			xorBytesScalar(dst[vecLen:], a[vecLen:], b[vecLen:])
		}
		return
	}
	xorBytesScalar(dst, a, b)
}

func toLowerASCIIArch(dst, src []byte) {
	n := len(dst)
	if hasAVX512 && n >= 64 {
		toLowerASCIIAVX512Asm(&dst[0], &src[0], n)
		return
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		toLowerASCIIAVX2Asm(&dst[0], &src[0], vecLen)
		if vecLen < n {
			toLowerASCIIScalar(dst[vecLen:], src[vecLen:])
		}
		return
	}
	toLowerASCIIScalar(dst, src)
}

func hasZeroByteArch(data []byte) bool {
	n := len(data)
	if hasAVX512 && n >= 64 {
		return hasZeroByteAVX512Asm(&data[0], n)
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		if hasZeroByteAVX2Asm(&data[0], vecLen) {
			return true
		}
		if vecLen < n {
			return hasZeroByteScalar(data[vecLen:])
		}
		return false
	}
	return hasZeroByteScalar(data)
}

func isAllZeroArch(data []byte) bool {
	n := len(data)
	if hasAVX512 && n >= 64 {
		return isAllZeroAVX512Asm(&data[0], n)
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		if !isAllZeroAVX2Asm(&data[0], vecLen) {
			return false
		}
		if vecLen < n {
			return isAllZeroScalar(data[vecLen:])
		}
		return true
	}
	return isAllZeroScalar(data)
}

func indexByteArch(data []byte, c byte) int {
	if !hasAVX2 {
		return indexByteScalar(data, c)
	}
	return bytes.IndexByte(data, c)
}

func indexNewlinesArch(data []byte, dst []int, baseOffset int) []int {
	if !hasAVX2 {
		return indexNewlinesScalar(data, dst, baseOffset)
	}
	i := 0
	for i < len(data) {
		idx := bytes.IndexByte(data[i:], '\n')
		if idx < 0 {
			break
		}
		dst = append(dst, baseOffset+i+idx)
		i += idx + 1
	}
	return dst
}

func containsFoldASCIIArch(haystack, needle []byte) bool {
	if !hasAVX2 {
		return containsFoldASCIIScalar(haystack, needle)
	}
	m := len(needle)
	firstLo, firstHi, firstIsLetter := asciiCasePair(needle[0])
	if m == 1 {
		if !firstIsLetter {
			return bytes.IndexByte(haystack, firstLo) >= 0
		}
		n := len(haystack)
		packed := uint64(firstLo) | uint64(firstHi)<<8 | uint64(firstLo)<<16 | uint64(firstHi)<<24
		if hasAVX512 && n >= 64 {
			return indexFoldPairAVX512Asm(&haystack[0], &haystack[0], n, packed) >= 0
		}
		i := 0
		if n >= 32 {
			vecLen := n &^ 31
			if indexFoldPairAVX2Asm(&haystack[0], &haystack[0], vecLen, packed) >= 0 {
				return true
			}
			i = vecLen
		}
		if i < n {
			return containsFoldASCIIScalar(haystack[i:], needle)
		}
		return false
	}

	limit := len(haystack) - m + 1
	lastLo, lastHi, _ := asciiCasePair(needle[m-1])
	midNeedle := needle[1 : m-1]
	packed := uint64(firstLo) | uint64(firstHi)<<8 | uint64(lastLo)<<16 | uint64(lastHi)<<24

	i := 0
	if hasAVX512 {
		for i+64 <= limit {
			rel := indexFoldPairAVX512Asm(&haystack[i], &haystack[i+m-1], limit-i, packed)
			if rel < 0 {
				return false
			}
			pos := i + rel
			if m == 2 || equalFoldASCIIScalar(haystack[pos+1:pos+m-1], midNeedle) {
				return true
			}
			i = pos + 1
		}
	}
	for i+32 <= limit {
		vecLen := (limit - i) &^ 31
		rel := indexFoldPairAVX2Asm(&haystack[i], &haystack[i+m-1], vecLen, packed)
		if rel < 0 {
			i += vecLen
			break
		}
		pos := i + rel
		if m == 2 || equalFoldASCIIScalar(haystack[pos+1:pos+m-1], midNeedle) {
			return true
		}
		i = pos + 1
	}
	if i < limit {
		return containsFoldASCIIScalar(haystack[i:], needle)
	}
	return false
}

func countByteArch(data []byte, c byte) int {
	n := len(data)
	if hasAVX512 && n >= 64 {
		return countByteAVX512Asm(&data[0], n, c)
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		total := countByteAVX2Asm(&data[0], vecLen, c)
		if vecLen < n {
			total += countByteScalar(data[vecLen:], c)
		}
		return total
	}
	return countByteScalar(data, c)
}

func equalPrefixLenArch(a, b []byte) int {
	n := len(a)
	if hasAVX512 && n >= 64 {
		return equalPrefixLenAVX512Asm(&a[0], &b[0], n)
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		matched := equalPrefixLenAVX2Asm(&a[0], &b[0], vecLen)
		if matched < vecLen {
			return matched
		}
		if vecLen < n {
			return vecLen + equalPrefixLenScalar(a[vecLen:], b[vecLen:])
		}
		return vecLen
	}
	return equalPrefixLenScalar(a, b)
}

func isValidASCIIArch(data []byte) bool {
	n := len(data)
	if hasAVX512 && n >= 64 {
		return isValidASCIIAVX512Asm(&data[0], n)
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		if !isValidASCIIAVX2Asm(&data[0], vecLen) {
			return false
		}
		if vecLen < n {
			return isValidASCIIScalar(data[vecLen:])
		}
		return true
	}
	return isValidASCIIScalar(data)
}

func hasControlOrNonASCIIArch(data []byte) bool {
	n := len(data)
	if hasAVX512 && n >= 64 {
		return hasControlOrNonASCIIAVX512Asm(&data[0], n)
	}
	if hasAVX2 && n >= 32 {
		vecLen := n &^ 31
		if hasControlOrNonASCIIAVX2Asm(&data[0], vecLen) {
			return true
		}
		if vecLen < n {
			return hasControlOrNonASCIIScalar(data[vecLen:])
		}
		return false
	}
	return hasControlOrNonASCIIScalar(data)
}

func byteHistogram256Arch(data []byte, counts *[256]uint64) {
	n := len(data)
	if hasAVX2 && n >= 64 {
		byteHistogram256Asm(&data[0], n, &counts[0])
		return
	}
	byteHistogram256Scalar(data, counts)
}
