// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package simd provides pure-Go, zero-assembly multi-architecture SIMD kernels
// powered by Go's standard library simd/archsimd (amd64 AVX-512/AVX2/SSE and arm64 NEON)
// with bit-exact scalar fallbacks when built without GOEXPERIMENT=simd.
package simd

import (
	"math"
	"math/bits"
	"runtime"
	"strings"
)

// CapabilityInfo describes the active SIMD vector backend and detected CPU extensions.
type CapabilityInfo struct {
	Arch        string
	PrimarySIMD string
	VectorBits  int
	Features    []string
}

// Summary returns a concise single-line human description of active SIMD capabilities.
func (c CapabilityInfo) Summary() string {
	if len(c.Features) == 0 {
		return c.Arch + " (" + c.PrimarySIMD + ")"
	}
	return c.Arch + " · " + c.PrimarySIMD + " [" + strings.Join(c.Features, ", ") + "]"
}

// Capabilities reports the hardware SIMD acceleration detected at process startup.
func Capabilities() CapabilityInfo {
	return activeCaps
}

// BuildGF256Tables precomputes the split 4-bit nibble lookup tables (low and high)
// for multiplying every byte value by coeff in GF(2^8) with primitive polynomial 0x11d.
// These 16-byte tables are consumed directly by AVX2 VPSHUFB and ARM64 VTBL instructions.
func BuildGF256Tables(coeff byte) (low [16]byte, high [16]byte) {
	for i := range 16 {
		low[i] = gfMulScalar(byte(i), coeff)
		high[i] = gfMulScalar(byte(i<<4), coeff)
	}
	return low, high
}

func gfMulScalar(a, b byte) byte {
	var p byte
	for range 8 {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1d // x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
		}
		b >>= 1
	}
	return p
}

// MulAddGF256 computes dst[i] ^= GF256(src[i] * coeff) using precomputed nibble tables.
// Both slices are processed up to min(len(dst), len(src)).
func MulAddGF256(dst, src []byte, low, high *[16]byte) {
	n := min(len(dst), len(src))
	if n == 0 {
		return
	}
	mulAddGF256Arch(dst[:n], src[:n], low, high)
}

// MulGF256 computes dst[i] = GF256(src[i] * coeff) using precomputed nibble tables.
func MulGF256(dst, src []byte, low, high *[16]byte) {
	n := min(len(dst), len(src))
	if n == 0 {
		return
	}
	mulGF256Arch(dst[:n], src[:n], low, high)
}

// XorBytes computes dst[i] = a[i] ^ b[i] for i < min(len(dst), len(a), len(b)) and returns n.
func XorBytes(dst, a, b []byte) int {
	n := min(len(dst), min(len(a), len(b)))
	if n == 0 {
		return 0
	}
	xorBytesArch(dst[:n], a[:n], b[:n])
	return n
}

// XorInPlace computes dst[i] ^= src[i] for i < min(len(dst), len(src)) and returns n.
func XorInPlace(dst, src []byte) int {
	return XorBytes(dst, dst, src)
}

// ToLowerASCII writes an ASCII-lowercased copy of src into dst (len(dst) >= len(src)),
// leaving non-ASCII bytes unchanged. Safe for dst aliasing src.
func ToLowerASCII(dst, src []byte) int {
	n := min(len(dst), len(src))
	if n == 0 {
		return 0
	}
	toLowerASCIIArch(dst[:n], src[:n])
	return n
}

// HasZeroByte reports whether data contains at least one NUL (0x00) byte.
func HasZeroByte(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	return hasZeroByteArch(data)
}

// IsAllZero reports whether every byte in data is 0x00 using hardware SIMD vectors.
func IsAllZero(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	return isAllZeroArch(data)
}

// IndexByte returns the index of the first instance of c in data, or -1 if c is not present.
func IndexByte(data []byte, c byte) int {
	if len(data) == 0 {
		return -1
	}
	return indexByteArch(data, c)
}

// CountByte counts the number of non-overlapping occurrences of c in data using SIMD vectors.
func CountByte(data []byte, c byte) int {
	if len(data) == 0 {
		return 0
	}
	return countByteArch(data, c)
}

// EqualPrefixLen returns the length of the longest common prefix of a and b using SIMD vectors.
func EqualPrefixLen(a, b []byte) int {
	n := min(len(a), len(b))
	if n == 0 {
		return 0
	}
	return equalPrefixLenArch(a[:n], b[:n])
}

// IsValidASCII reports whether every byte in data is in [0x00, 0x7F] using hardware SIMD vectors.
func IsValidASCII(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	return isValidASCIIArch(data)
}

// HasControlOrNonASCII reports whether any byte in data is outside printable ASCII [0x20, 0x7E]
// (i.e. control characters < 0x20, DEL 0x7F, or high bytes >= 0x80) using hardware SIMD vectors.
func HasControlOrNonASCII(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	return hasControlOrNonASCIIArch(data)
}

// ContainsFoldASCII reports whether haystack contains lowerNeedle using ASCII case-insensitive
// matching with zero heap allocations. lowerNeedle must already be ASCII-lowercased.
func ContainsFoldASCII(haystack, lowerNeedle []byte) bool {
	m := len(lowerNeedle)
	if m == 0 {
		return true
	}
	n := len(haystack)
	if m > n {
		return false
	}
	return containsFoldASCIIArch(haystack, lowerNeedle)
}

func equalFoldASCIIScalar(a, lowerB []byte) bool {
	for i, want := range lowerB {
		c := a[i]
		if c >= 'A' && c <= 'Z' {
			c += 0x20
		}
		if c != want {
			return false
		}
	}
	return true
}

func indexByteScalar(data []byte, c byte) int {
	for i, b := range data {
		if b == c {
			return i
		}
	}
	return -1
}

func countByteScalar(data []byte, c byte) int {
	n := 0
	for _, b := range data {
		if b == c {
			n++
		}
	}
	return n
}

func equalPrefixLenScalar(a, b []byte) int {
	for i := range a {
		if a[i] != b[i] {
			return i
		}
	}
	return len(a)
}

func isValidASCIIScalar(data []byte) bool {
	for _, b := range data {
		if b >= 0x80 {
			return false
		}
	}
	return true
}

func hasControlOrNonASCIIScalar(data []byte) bool {
	for _, b := range data {
		if b-0x20 > 0x5e {
			return true
		}
	}
	return false
}

func containsFoldASCIIScalar(haystack, lowerNeedle []byte) bool {
	m := len(lowerNeedle)
	limit := len(haystack) - m
	firstLo := lowerNeedle[0]
	firstHi := firstLo
	if firstLo >= 'a' && firstLo <= 'z' {
		firstHi = firstLo - 0x20
	}
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c == firstLo || c == firstHi {
			if m == 1 || equalFoldASCIIScalar(haystack[i+1:i+m], lowerNeedle[1:]) {
				return true
			}
		}
	}
	return false
}

var _ = bits.TrailingZeros32

// IsLikelyBinary inspects up to 8 KiB of data using SIMD printable-ASCII & NUL detection.
func IsLikelyBinary(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if !HasControlOrNonASCII(sample) {
		return false
	}
	if HasZeroByte(sample) {
		return true
	}
	ctrl := 0
	for _, b := range sample {
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' && b != '\f' && b != '\b' {
			ctrl++
		}
	}
	return ctrl*100 > len(sample)*15
}

// ByteHistogram256 accumulates byte frequency counts using 4 independent counter banks
// to eliminate store-to-load forwarding pipeline stalls on superscalar CPUs.
func ByteHistogram256(data []byte, counts *[256]uint64) {
	n := len(data)
	if n == 0 {
		return
	}
	if n < 32 {
		for _, b := range data {
			counts[b]++
		}
		return
	}

	var b0, b1, b2, b3 [256]uint64
	i := 0
	limit := n - 7
	for ; i < limit; i += 8 {
		b0[data[i]]++
		b1[data[i+1]]++
		b2[data[i+2]]++
		b3[data[i+3]]++
		b0[data[i+4]]++
		b1[data[i+5]]++
		b2[data[i+6]]++
		b3[data[i+7]]++
	}
	for ; i < n; i++ {
		b0[data[i]]++
	}
	for k := range 256 {
		counts[k] += b0[k] + b1[k] + b2[k] + b3[k]
	}
}

// ShannonEntropy computes the 0.0..8.0 bits/byte Shannon entropy of data using
// bank-unrolled byte histogram accumulation.
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]uint64
	ByteHistogram256(data, &counts)

	invN := 1.0 / float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * invN
		ent -= p * math.Log2(p)
	}
	return ent
}

// --- Portable scalar reference implementations (used as tails, fallbacks, and differential test oracles) ---

func mulAddGF256Scalar(dst, src []byte, low, high *[16]byte) {
	for i, v := range src {
		dst[i] ^= low[v&0x0f] ^ high[v>>4]
	}
}

func mulGF256Scalar(dst, src []byte, low, high *[16]byte) {
	for i, v := range src {
		dst[i] = low[v&0x0f] ^ high[v>>4]
	}
}

func xorBytesScalar(dst, a, b []byte) {
	for i := range dst {
		dst[i] = a[i] ^ b[i]
	}
}

func toLowerASCIIScalar(dst, src []byte) {
	for i, c := range src {
		if c >= 'A' && c <= 'Z' {
			c += 0x20
		}
		dst[i] = c
	}
}

func hasZeroByteScalar(data []byte) bool {
	for _, b := range data {
		if b == 0 {
			return true
		}
	}
	return false
}

func isAllZeroScalar(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

func defaultScalarCaps() CapabilityInfo {
	return CapabilityInfo{
		Arch:        runtime.GOARCH,
		PrimarySIMD: "Scalar",
		VectorBits:  64,
	}
}
