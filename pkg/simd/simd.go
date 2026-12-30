// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package simd provides multi-architecture SIMD kernels powered by Go's standard
// library simd/archsimd (amd64 AVX-512/AVX2/SSE and arm64 NEON under GOEXPERIMENT=simd),
// Plan 9 AVX2 Goasm on amd64 by default, and bit-exact pure-Go scalar fallbacks
// under -tags purego or non-SIMD targets.
package simd

import (
	"encoding/binary"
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

// ContainsFoldASCII reports whether haystack contains needle using symmetric ASCII
// case-insensitive matching with zero heap allocations. needle may contain arbitrary case.
func ContainsFoldASCII(haystack, needle []byte) bool {
	m := len(needle)
	if m == 0 {
		return true
	}
	n := len(haystack)
	if m > n {
		return false
	}
	return containsFoldASCIIArch(haystack, needle)
}

// IndexNewlines appends the byte offset (baseOffset + i) of every '\n' byte in data
// to dst using hardware SIMD vector bitmasks and returns the extended slice.
func IndexNewlines(data []byte, dst []int, baseOffset int) []int {
	if len(data) == 0 {
		return dst
	}
	return indexNewlinesArch(data, dst, baseOffset)
}

func asciiCasePair(b byte) (lo, hi byte, isLetter bool) {
	folded := b | 0x20
	if folded >= 'a' && folded <= 'z' {
		return folded, folded - 0x20, true
	}
	return b, b, false
}

func equalFoldASCIIScalar(a, b []byte) bool {
	for i := range b {
		d := a[i] ^ b[i]
		if d != 0 && (d != 0x20 || (a[i]|0x20)-'a' >= 26) {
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

func indexNewlinesScalar(data []byte, dst []int, baseOffset int) []int {
	for i, b := range data {
		if b == '\n' {
			dst = append(dst, baseOffset+i)
		}
	}
	return dst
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

func containsFoldASCIIScalar(haystack, needle []byte) bool {
	m := len(needle)
	limit := len(haystack) - m
	firstLo, firstHi, _ := asciiCasePair(needle[0])
	if m == 1 {
		for i := 0; i <= limit; i++ {
			c := haystack[i]
			if c == firstLo || c == firstHi {
				return true
			}
		}
		return false
	}
	lastLo, lastHi, _ := asciiCasePair(needle[m-1])
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c == firstLo || c == firstHi {
			cl := haystack[i+m-1]
			if cl == lastLo || cl == lastHi {
				if m == 2 || equalFoldASCIIScalar(haystack[i+1:i+m-1], needle[1:m-1]) {
					return true
				}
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

//go:noinline
func isUniform64(b *[64]byte, c byte) bool {
	if c == 0 {
		return isAllZeroArch(b[:])
	}
	w := uint64(c) * 0x0101010101010101
	return binary.LittleEndian.Uint64(b[0:8]) == w &&
		binary.LittleEndian.Uint64(b[8:16]) == w &&
		binary.LittleEndian.Uint64(b[16:24]) == w &&
		binary.LittleEndian.Uint64(b[24:32]) == w &&
		binary.LittleEndian.Uint64(b[32:40]) == w &&
		binary.LittleEndian.Uint64(b[40:48]) == w &&
		binary.LittleEndian.Uint64(b[48:56]) == w &&
		binary.LittleEndian.Uint64(b[56:64]) == w
}

// ByteHistogram256 accumulates byte frequency counts using 8-way bank-unrolled
// Goasm on amd64 or 4-bank scalar fallback with uniform-run acceleration.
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
	byteHistogram256Arch(data, counts)
}

func byteHistogram256Scalar(data []byte, counts *[256]uint64) {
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
	for i+256 <= n {
		c := data[i]
		if c == data[i+7] && c == data[i+63] && isUniform64((*[64]byte)(data[i:i+64]), c) {
			b0[c] += 64
			i += 64
			for i+64 <= n && data[i] == c && isUniform64((*[64]byte)(data[i:i+64]), c) {
				b0[c] += 64
				i += 64
			}
			continue
		}
		blk := (*[256]byte)(data[i : i+256])
		for j := 0; j < 256; j += 4 {
			b0[blk[j]]++
			b1[blk[j+1]]++
			b2[blk[j+2]]++
			b3[blk[j+3]]++
		}
		i += 256
	}

	for ; i+4 <= n; i += 4 {
		w := (*[4]byte)(data[i : i+4])
		b0[w[0]]++
		b1[w[1]]++
		b2[w[2]]++
		b3[w[3]]++
	}
	for ; i < n; i++ {
		b0[data[i]]++
	}
	for k := range 256 {
		counts[k] += b0[k] + b1[k] + b2[k] + b3[k]
	}
}

func entropyFromCounts(counts *[256]uint64, n int) float64 {
	if n <= 0 {
		return 0
	}
	const invLn2 = 1.0 / math.Ln2
	invN := 1.0 / float64(n)
	nu := uint64(n)

	var ent float64
	var prevC uint64
	var prevTerm float64
	var smallCache [64]float64

	for i := 0; i < 256; i += 4 {
		c0, c1, c2, c3 := counts[i], counts[i+1], counts[i+2], counts[i+3]
		if (c0 | c1 | c2 | c3) == 0 {
			continue
		}
		var grp [4]uint64
		grp[0], grp[1], grp[2], grp[3] = c0, c1, c2, c3
		for _, c := range grp {
			if c == 0 {
				continue
			}
			if c == nu {
				return 0
			}
			if c == prevC {
				ent -= prevTerm
				continue
			}
			if c < 64 {
				if cached := smallCache[c]; cached != 0 {
					ent -= cached
					prevC = c
					prevTerm = cached
					continue
				}
			}
			p := float64(c) * invN
			xb := math.Float64bits(p)
			exp := int((xb>>52)&0x7ff) - 1022
			var l2 float64
			if xb&((uint64(1)<<52)-1) == 0 {
				l2 = float64(exp - 1)
			} else {
				frac := math.Float64frombits((xb &^ (uint64(0x7ff) << 52)) | (uint64(0x3fe) << 52))
				l2 = math.Log(frac)*invLn2 + float64(exp)
			}
			term := p * l2
			if c < 64 {
				smallCache[c] = term
			}
			prevC = c
			prevTerm = term
			ent -= term
		}
	}
	return ent
}

// ShannonEntropy computes the 0.0..8.0 bits/byte Shannon entropy of data using
// bank-unrolled byte histogram accumulation.
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]uint64
	ByteHistogram256(data, &counts)
	return entropyFromCounts(&counts, len(data))
}

// PeakWindowEntropy computes the maximum 0.0..8.0 bits/byte Shannon entropy across
// sliding windowSize chunks of data (defaulting to 4096 bytes when windowSize <= 0),
// catching high-entropy packed or encrypted payloads regardless of alignment or padding.
func PeakWindowEntropy(data []byte, windowSize int) float64 {
	if len(data) == 0 {
		return 0
	}
	if windowSize <= 0 {
		windowSize = 4096
	}
	if len(data) <= windowSize {
		return ShannonEntropy(data)
	}

	// For huge window sizes (> 64 KiB), evaluate quarter-overlapping windows via ByteHistogram256.
	if windowSize > 65536 {
		step := max(windowSize/4, 1)
		var peak float64
		var counts [256]uint64
		lastStart := 0
		for off := 0; off+windowSize <= len(data); off += step {
			lastStart = off
			win := data[off : off+windowSize]
			if IsAllZero(win) {
				continue
			}
			clear(counts[:])
			ByteHistogram256(win, &counts)
			if ent := entropyFromCounts(&counts, windowSize); ent > peak {
				peak = ent
			}
		}
		if tailStart := len(data) - windowSize; tailStart > lastStart {
			win := data[tailStart:]
			if !IsAllZero(win) {
				clear(counts[:])
				ByteHistogram256(win, &counts)
				if ent := entropyFromCounts(&counts, windowSize); ent > peak {
					peak = ent
				}
			}
		}
		return peak
	}

	// Precompute c * log2(c) for 0..windowSize so each sliding step uses zero math.Log2 calls
	// and zero incremental floating-point drift.
	cLogC := make([]float64, windowSize+1)
	for c := 2; c <= windowSize; c++ {
		fc := float64(c)
		cLogC[c] = fc * math.Log2(fc)
	}
	logW := math.Log2(float64(windowSize))
	invW := 1.0 / float64(windowSize)

	var counts [256]uint64
	ByteHistogram256(data[:windowSize], &counts)

	evalCurrent := func() float64 {
		if counts[0] == uint64(windowSize) {
			return 0
		}
		var sum float64
		for _, c := range counts {
			sum += cLogC[c]
		}
		ent := logW - sum*invW
		if ent < 0 {
			return 0
		}
		return ent
	}

	peak := evalCurrent()
	stride := max(min(windowSize/64, 64), 1)
	off := 0
	for off+stride+windowSize <= len(data) {
		// Fast-skip zero runs where both leaving and entering slices are all zero.
		if stride >= 16 && counts[0] == uint64(windowSize) && isAllZeroArch(data[off+windowSize:off+windowSize+stride]) {
			off += stride
			continue
		}
		leaving := data[off : off+stride]
		entering := data[off+windowSize : off+windowSize+stride]
		for k := range stride {
			counts[leaving[k]]--
			counts[entering[k]]++
		}
		off += stride
		if ent := evalCurrent(); ent > peak {
			peak = ent
		}
	}
	if off < len(data)-windowSize {
		rem := (len(data) - windowSize) - off
		leaving := data[off : off+rem]
		entering := data[off+windowSize : off+windowSize+rem]
		for k := range rem {
			counts[leaving[k]]--
			counts[entering[k]]++
		}
		if ent := evalCurrent(); ent > peak {
			peak = ent
		}
	}
	return peak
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
