// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && goexperiment.simd && purego

package simd

import (
	"math/bits"
	"runtime"
	"simd/archsimd"

	"golang.org/x/sys/cpu"
)

var (
	hasAVX512  bool
	hasAVX2    bool
	hasAVX     bool
	activeCaps CapabilityInfo
)

func init() {
	hasAVX512 = archsimd.X86.AVX512()
	hasAVX2 = archsimd.X86.AVX2()
	hasAVX = archsimd.X86.AVX()

	var feats []string
	primary := "Scalar"
	vecBits := 64

	switch {
	case hasAVX512:
		primary = "AVX-512 (archsimd)"
		vecBits = 512
	case hasAVX2:
		primary = "AVX2 (archsimd)"
		vecBits = 256
	case hasAVX:
		primary = "AVX (archsimd)"
		vecBits = 128
	}

	if hasAVX512 {
		feats = append(feats, "AVX-512")
	}
	if hasAVX2 {
		feats = append(feats, "AVX2")
	}
	if hasAVX {
		feats = append(feats, "AVX")
	}
	if archsimd.X86.AVXVNNI() {
		feats = append(feats, "AVX-VNNI")
	}
	if archsimd.X86.VAES() || cpu.X86.HasAES {
		feats = append(feats, "AES-NI")
	}
	if archsimd.X86.SHA() {
		feats = append(feats, "SHA-NI")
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

// splat16 constructs a 128-bit vector filled with c using pure AVX1 VMOVDQU (LoadUint8x16Array),
// avoiding BroadcastUint8x16 which emits AVX2 VPBROADCASTB.
func splat16(c byte) archsimd.Uint8x16 {
	arr := [16]byte{c, c, c, c, c, c, c, c, c, c, c, c, c, c, c, c}
	return archsimd.LoadUint8x16Array(&arr)
}

func mulAddGF256Arch(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if hasAVX512 && n >= 64 {
		var lo64, hi64 [64]byte
		for lane := 0; lane < 64; lane += 16 {
			copy(lo64[lane:lane+16], low[:])
			copy(hi64[lane:lane+16], high[:])
		}
		vLow := archsimd.LoadUint8x64Array(&lo64)
		vHigh := archsimd.LoadUint8x64Array(&hi64)
		mask0F := archsimd.BroadcastUint8x64(0x0f)

		i := 0
		for ; i+64 <= n; i += 64 {
			vSrc := archsimd.LoadUint8x64(src[i:])
			loIdx := vSrc.And(mask0F).AsInt8x64()
			hiIdx := vSrc.AsUint16x32().ShiftAllRight(4).AsUint8x64().And(mask0F).AsInt8x64()
			prod := vLow.PermuteOrZeroGrouped(loIdx).Xor(vHigh.PermuteOrZeroGrouped(hiIdx))
			archsimd.LoadUint8x64(dst[i:]).Xor(prod).Store(dst[i:])
		}
		if i < n {
			mulAddGF256AVX2OrTail(dst[i:], src[i:], low, high)
		}
		return
	}
	mulAddGF256AVX2OrTail(dst, src, low, high)
}

func mulAddGF256AVX2OrTail(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if hasAVX2 && n >= 32 {
		var lo32, hi32 [32]byte
		copy(lo32[0:16], low[:])
		copy(lo32[16:32], low[:])
		copy(hi32[0:16], high[:])
		copy(hi32[16:32], high[:])
		vLow := archsimd.LoadUint8x32Array(&lo32)
		vHigh := archsimd.LoadUint8x32Array(&hi32)
		mask0F := archsimd.BroadcastUint8x32(0x0f)

		i := 0
		for ; i+64 <= n; i += 64 {
			s0 := archsimd.LoadUint8x32(src[i:])
			s1 := archsimd.LoadUint8x32(src[i+32:])

			lo0 := s0.And(mask0F).AsInt8x32()
			hi0 := s0.AsUint16x16().ShiftAllRight(4).AsUint8x32().And(mask0F).AsInt8x32()
			p0 := vLow.PermuteOrZeroGrouped(lo0).Xor(vHigh.PermuteOrZeroGrouped(hi0))
			archsimd.LoadUint8x32(dst[i:]).Xor(p0).Store(dst[i:])

			lo1 := s1.And(mask0F).AsInt8x32()
			hi1 := s1.AsUint16x16().ShiftAllRight(4).AsUint8x32().And(mask0F).AsInt8x32()
			p1 := vLow.PermuteOrZeroGrouped(lo1).Xor(vHigh.PermuteOrZeroGrouped(hi1))
			archsimd.LoadUint8x32(dst[i+32:]).Xor(p1).Store(dst[i+32:])
		}
		for ; i+32 <= n; i += 32 {
			s0 := archsimd.LoadUint8x32(src[i:])
			lo0 := s0.And(mask0F).AsInt8x32()
			hi0 := s0.AsUint16x16().ShiftAllRight(4).AsUint8x32().And(mask0F).AsInt8x32()
			p0 := vLow.PermuteOrZeroGrouped(lo0).Xor(vHigh.PermuteOrZeroGrouped(hi0))
			archsimd.LoadUint8x32(dst[i:]).Xor(p0).Store(dst[i:])
		}
		if i < n {
			mulAddGF256Scalar(dst[i:], src[i:], low, high)
		}
		return
	}
	if hasAVX && n >= 16 {
		vLow := archsimd.LoadUint8x16Array(low)
		vHigh := archsimd.LoadUint8x16Array(high)
		mask0F := splat16(0x0f)
		i := 0
		for ; i+16 <= n; i += 16 {
			s0 := archsimd.LoadUint8x16(src[i:])
			lo0 := s0.And(mask0F).AsInt8x16()
			hi0 := s0.AsUint16x8().ShiftAllRight(4).AsUint8x16().And(mask0F).AsInt8x16()
			p0 := vLow.PermuteOrZero(lo0).Xor(vHigh.PermuteOrZero(hi0))
			archsimd.LoadUint8x16(dst[i:]).Xor(p0).Store(dst[i:])
		}
		if i < n {
			mulAddGF256Scalar(dst[i:], src[i:], low, high)
		}
		return
	}
	mulAddGF256Scalar(dst, src, low, high)
}

func mulGF256Arch(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if hasAVX512 && n >= 64 {
		var lo64, hi64 [64]byte
		for lane := 0; lane < 64; lane += 16 {
			copy(lo64[lane:lane+16], low[:])
			copy(hi64[lane:lane+16], high[:])
		}
		vLow := archsimd.LoadUint8x64Array(&lo64)
		vHigh := archsimd.LoadUint8x64Array(&hi64)
		mask0F := archsimd.BroadcastUint8x64(0x0f)
		i := 0
		for ; i+64 <= n; i += 64 {
			vSrc := archsimd.LoadUint8x64(src[i:])
			loIdx := vSrc.And(mask0F).AsInt8x64()
			hiIdx := vSrc.AsUint16x32().ShiftAllRight(4).AsUint8x64().And(mask0F).AsInt8x64()
			vLow.PermuteOrZeroGrouped(loIdx).Xor(vHigh.PermuteOrZeroGrouped(hiIdx)).Store(dst[i:])
		}
		if i < n {
			mulGF256AVX2OrTail(dst[i:], src[i:], low, high)
		}
		return
	}
	mulGF256AVX2OrTail(dst, src, low, high)
}

func mulGF256AVX2OrTail(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if hasAVX2 && n >= 32 {
		var lo32, hi32 [32]byte
		copy(lo32[0:16], low[:])
		copy(lo32[16:32], low[:])
		copy(hi32[0:16], high[:])
		copy(hi32[16:32], high[:])
		vLow := archsimd.LoadUint8x32Array(&lo32)
		vHigh := archsimd.LoadUint8x32Array(&hi32)
		mask0F := archsimd.BroadcastUint8x32(0x0f)
		i := 0
		for ; i+32 <= n; i += 32 {
			s0 := archsimd.LoadUint8x32(src[i:])
			lo0 := s0.And(mask0F).AsInt8x32()
			hi0 := s0.AsUint16x16().ShiftAllRight(4).AsUint8x32().And(mask0F).AsInt8x32()
			vLow.PermuteOrZeroGrouped(lo0).Xor(vHigh.PermuteOrZeroGrouped(hi0)).Store(dst[i:])
		}
		if i < n {
			mulGF256Scalar(dst[i:], src[i:], low, high)
		}
		return
	}
	if hasAVX && n >= 16 {
		vLow := archsimd.LoadUint8x16Array(low)
		vHigh := archsimd.LoadUint8x16Array(high)
		mask0F := splat16(0x0f)
		i := 0
		for ; i+16 <= n; i += 16 {
			s0 := archsimd.LoadUint8x16(src[i:])
			lo0 := s0.And(mask0F).AsInt8x16()
			hi0 := s0.AsUint16x8().ShiftAllRight(4).AsUint8x16().And(mask0F).AsInt8x16()
			vLow.PermuteOrZero(lo0).Xor(vHigh.PermuteOrZero(hi0)).Store(dst[i:])
		}
		if i < n {
			mulGF256Scalar(dst[i:], src[i:], low, high)
		}
		return
	}
	mulGF256Scalar(dst, src, low, high)
}

func xorBytesArch(dst, a, b []byte) {
	n := len(dst)
	i := 0
	if hasAVX512 && n >= 64 {
		for ; i+64 <= n; i += 64 {
			archsimd.LoadUint8x64(a[i:]).Xor(archsimd.LoadUint8x64(b[i:])).Store(dst[i:])
		}
	}
	if hasAVX2 {
		for ; i+64 <= n; i += 64 {
			archsimd.LoadUint8x32(a[i:]).Xor(archsimd.LoadUint8x32(b[i:])).Store(dst[i:])
			archsimd.LoadUint8x32(a[i+32:]).Xor(archsimd.LoadUint8x32(b[i+32:])).Store(dst[i+32:])
		}
		for ; i+32 <= n; i += 32 {
			archsimd.LoadUint8x32(a[i:]).Xor(archsimd.LoadUint8x32(b[i:])).Store(dst[i:])
		}
	}
	if hasAVX {
		for ; i+16 <= n; i += 16 {
			archsimd.LoadUint8x16(a[i:]).Xor(archsimd.LoadUint8x16(b[i:])).Store(dst[i:])
		}
	}
	if i < n {
		xorBytesScalar(dst[i:], a[i:], b[i:])
	}
}

func toLowerASCIIArch(dst, src []byte) {
	n := len(dst)
	i := 0
	if hasAVX512 && n >= 64 {
		vA := archsimd.BroadcastUint8x64('A')
		v26 := archsimd.BroadcastUint8x64(26)
		v20 := archsimd.BroadcastUint8x64(0x20)
		for ; i+64 <= n; i += 64 {
			v := archsimd.LoadUint8x64(src[i:])
			mask := v.Sub(vA).Less(v26)
			v.Or(v20.Masked(mask)).Store(dst[i:])
		}
	}
	if hasAVX2 && n-i >= 32 {
		vA := archsimd.BroadcastUint8x32('A')
		v26 := archsimd.BroadcastUint8x32(26)
		v20 := archsimd.BroadcastUint8x32(0x20)
		for ; i+64 <= n; i += 64 {
			v0 := archsimd.LoadUint8x32(src[i:])
			m0 := v0.Sub(vA).Less(v26)
			v0.Or(v20.Masked(m0)).Store(dst[i:])

			v1 := archsimd.LoadUint8x32(src[i+32:])
			m1 := v1.Sub(vA).Less(v26)
			v1.Or(v20.Masked(m1)).Store(dst[i+32:])
		}
		for ; i+32 <= n; i += 32 {
			v0 := archsimd.LoadUint8x32(src[i:])
			m0 := v0.Sub(vA).Less(v26)
			v0.Or(v20.Masked(m0)).Store(dst[i:])
		}
	}
	if i < n {
		toLowerASCIIScalar(dst[i:], src[i:])
	}
}

func hasZeroByteArch(data []byte) bool {
	n := len(data)
	i := 0
	if hasAVX512 && n >= 64 {
		zero := archsimd.BroadcastUint8x64(0)
		for ; i+64 <= n; i += 64 {
			if archsimd.LoadUint8x64(data[i:]).Equal(zero).ToBits() != 0 {
				return true
			}
		}
	}
	if hasAVX2 && n-i >= 32 {
		zero := archsimd.BroadcastUint8x32(0)
		for ; i+64 <= n; i += 64 {
			m0 := archsimd.LoadUint8x32(data[i:]).Equal(zero)
			m1 := archsimd.LoadUint8x32(data[i+32:]).Equal(zero)
			if m0.Or(m1).ToBits() != 0 {
				return true
			}
		}
		for ; i+32 <= n; i += 32 {
			if archsimd.LoadUint8x32(data[i:]).Equal(zero).ToBits() != 0 {
				return true
			}
		}
	}
	if hasAVX && n-i >= 16 {
		zero := splat16(0)
		for ; i+16 <= n; i += 16 {
			if archsimd.LoadUint8x16(data[i:]).Equal(zero).ToBits() != 0 {
				return true
			}
		}
	}
	return hasZeroByteScalar(data[i:])
}

func isAllZeroArch(data []byte) bool {
	n := len(data)
	i := 0
	if hasAVX512 && n >= 64 {
		zero := archsimd.BroadcastUint8x64(0)
		for ; i+64 <= n; i += 64 {
			if archsimd.LoadUint8x64(data[i:]).Equal(zero).ToBits() != ^uint64(0) {
				return false
			}
		}
	}
	if hasAVX2 && n-i >= 32 {
		for ; i+64 <= n; i += 64 {
			v0 := archsimd.LoadUint8x32(data[i:])
			v1 := archsimd.LoadUint8x32(data[i+32:])
			if !v0.Or(v1).IsZero() {
				return false
			}
		}
		for ; i+32 <= n; i += 32 {
			if !archsimd.LoadUint8x32(data[i:]).IsZero() {
				return false
			}
		}
	}
	if hasAVX && n-i >= 16 {
		for ; i+16 <= n; i += 16 {
			if !archsimd.LoadUint8x16(data[i:]).IsZero() {
				return false
			}
		}
	}
	return isAllZeroScalar(data[i:])
}

func indexByteArch(data []byte, c byte) int {
	n := len(data)
	i := 0
	if hasAVX512 && n >= 64 {
		needle := archsimd.BroadcastUint8x64(c)
		for ; i+64 <= n; i += 64 {
			if mask := archsimd.LoadUint8x64(data[i:]).Equal(needle).ToBits(); mask != 0 {
				return i + bits.TrailingZeros64(mask)
			}
		}
	}
	if hasAVX2 && n-i >= 32 {
		needle := archsimd.BroadcastUint8x32(c)
		for ; i+32 <= n; i += 32 {
			if mask := archsimd.LoadUint8x32(data[i:]).Equal(needle).ToBits(); mask != 0 {
				return i + bits.TrailingZeros32(mask)
			}
		}
	}
	if hasAVX && n-i >= 16 {
		needle := splat16(c)
		for ; i+16 <= n; i += 16 {
			if mask := archsimd.LoadUint8x16(data[i:]).Equal(needle).ToBits(); mask != 0 {
				return i + bits.TrailingZeros16(mask)
			}
		}
	}
	if idx := indexByteScalar(data[i:], c); idx >= 0 {
		return i + idx
	}
	return -1
}

func indexNewlinesArch(data []byte, dst []int, baseOffset int) []int {
	n := len(data)
	i := 0
	if hasAVX512 && n >= 64 {
		nl := archsimd.BroadcastUint8x64('\n')
		for ; i+64 <= n; i += 64 {
			mask := archsimd.LoadUint8x64(data[i:]).Equal(nl).ToBits()
			for mask != 0 {
				dst = append(dst, baseOffset+i+bits.TrailingZeros64(mask))
				mask &= mask - 1
			}
		}
	}
	if hasAVX2 && n-i >= 32 {
		nl := archsimd.BroadcastUint8x32('\n')
		for ; i+32 <= n; i += 32 {
			mask := archsimd.LoadUint8x32(data[i:]).Equal(nl).ToBits()
			for mask != 0 {
				dst = append(dst, baseOffset+i+bits.TrailingZeros32(mask))
				mask &= mask - 1
			}
		}
	}
	if hasAVX && n-i >= 16 {
		nl := splat16('\n')
		for ; i+16 <= n; i += 16 {
			mask := archsimd.LoadUint8x16(data[i:]).Equal(nl).ToBits()
			for mask != 0 {
				dst = append(dst, baseOffset+i+bits.TrailingZeros16(mask))
				mask &= mask - 1
			}
		}
	}
	if i < n {
		dst = indexNewlinesScalar(data[i:], dst, baseOffset+i)
	}
	return dst
}

func containsFoldASCIIArch(haystack, needle []byte) bool {
	m := len(needle)
	firstLo, firstHi, firstIsLetter := asciiCasePair(needle[0])
	if m == 1 {
		if !firstIsLetter {
			return indexByteArch(haystack, firstLo) >= 0
		}
		n := len(haystack)
		i := 0
		if hasAVX512 && n >= 64 {
			vLo := archsimd.BroadcastUint8x64(firstLo)
			vHi := archsimd.BroadcastUint8x64(firstHi)
			for ; i+64 <= n; i += 64 {
				v := archsimd.LoadUint8x64(haystack[i:])
				if v.Equal(vLo).Or(v.Equal(vHi)).ToBits() != 0 {
					return true
				}
			}
		}
		if hasAVX2 && n-i >= 32 {
			vLo := archsimd.BroadcastUint8x32(firstLo)
			vHi := archsimd.BroadcastUint8x32(firstHi)
			for ; i+32 <= n; i += 32 {
				v := archsimd.LoadUint8x32(haystack[i:])
				if v.Equal(vLo).Or(v.Equal(vHi)).ToBits() != 0 {
					return true
				}
			}
		}
		if hasAVX && n-i >= 16 {
			vLo := splat16(firstLo)
			vHi := splat16(firstHi)
			for ; i+16 <= n; i += 16 {
				v := archsimd.LoadUint8x16(haystack[i:])
				if v.Equal(vLo).Or(v.Equal(vHi)).ToBits() != 0 {
					return true
				}
			}
		}
		if i < n {
			return containsFoldASCIIScalar(haystack[i:], needle)
		}
		return false
	}

	limit := len(haystack) - m + 1
	lastLo, lastHi, lastIsLetter := asciiCasePair(needle[m-1])
	midNeedle := needle[1 : m-1]

	i := 0
	if hasAVX512 && limit >= 64 {
		vFirstLo := archsimd.BroadcastUint8x64(firstLo)
		vFirstHi := archsimd.BroadcastUint8x64(firstHi)
		vLastLo := archsimd.BroadcastUint8x64(lastLo)
		vLastHi := archsimd.BroadcastUint8x64(lastHi)
		for ; i+64 <= limit; i += 64 {
			vf := archsimd.LoadUint8x64(haystack[i:])
			eqF := vf.Equal(vFirstLo)
			if firstIsLetter {
				eqF = eqF.Or(vf.Equal(vFirstHi))
			}
			vl := archsimd.LoadUint8x64(haystack[i+m-1:])
			eqL := vl.Equal(vLastLo)
			if lastIsLetter {
				eqL = eqL.Or(vl.Equal(vLastHi))
			}
			mask := eqF.And(eqL).ToBits()
			if mask != 0 {
				if m == 2 {
					return true
				}
				for mask != 0 {
					pos := i + bits.TrailingZeros64(mask)
					if equalFoldASCIIScalar(haystack[pos+1:pos+m-1], midNeedle) {
						return true
					}
					mask &= mask - 1
				}
			}
		}
	}
	if hasAVX2 && limit-i >= 32 {
		vFirstLo := archsimd.BroadcastUint8x32(firstLo)
		vFirstHi := archsimd.BroadcastUint8x32(firstHi)
		vLastLo := archsimd.BroadcastUint8x32(lastLo)
		vLastHi := archsimd.BroadcastUint8x32(lastHi)
		for ; i+32 <= limit; i += 32 {
			vf := archsimd.LoadUint8x32(haystack[i:])
			eqF := vf.Equal(vFirstLo)
			if firstIsLetter {
				eqF = eqF.Or(vf.Equal(vFirstHi))
			}
			vl := archsimd.LoadUint8x32(haystack[i+m-1:])
			eqL := vl.Equal(vLastLo)
			if lastIsLetter {
				eqL = eqL.Or(vl.Equal(vLastHi))
			}
			mask := eqF.And(eqL).ToBits()
			if mask != 0 {
				if m == 2 {
					return true
				}
				for mask != 0 {
					pos := i + bits.TrailingZeros32(mask)
					if equalFoldASCIIScalar(haystack[pos+1:pos+m-1], midNeedle) {
						return true
					}
					mask &= mask - 1
				}
			}
		}
	}
	if hasAVX && limit-i >= 16 {
		vFirstLo := splat16(firstLo)
		vFirstHi := splat16(firstHi)
		vLastLo := splat16(lastLo)
		vLastHi := splat16(lastHi)
		for ; i+16 <= limit; i += 16 {
			vf := archsimd.LoadUint8x16(haystack[i:])
			eqF := vf.Equal(vFirstLo)
			if firstIsLetter {
				eqF = eqF.Or(vf.Equal(vFirstHi))
			}
			vl := archsimd.LoadUint8x16(haystack[i+m-1:])
			eqL := vl.Equal(vLastLo)
			if lastIsLetter {
				eqL = eqL.Or(vl.Equal(vLastHi))
			}
			mask := eqF.And(eqL).ToBits()
			if mask != 0 {
				if m == 2 {
					return true
				}
				for mask != 0 {
					pos := i + bits.TrailingZeros16(mask)
					if equalFoldASCIIScalar(haystack[pos+1:pos+m-1], midNeedle) {
						return true
					}
					mask &= mask - 1
				}
			}
		}
	}
	if i < limit {
		return containsFoldASCIIScalar(haystack[i:], needle)
	}
	return false
}

func countByteArch(data []byte, c byte) int {
	n := len(data)
	i := 0
	total := 0
	if hasAVX512 && n >= 64 {
		needle := archsimd.BroadcastUint8x64(c)
		for ; i+64 <= n; i += 64 {
			total += bits.OnesCount64(archsimd.LoadUint8x64(data[i:]).Equal(needle).ToBits())
		}
	}
	if hasAVX2 && n-i >= 32 {
		needle := archsimd.BroadcastUint8x32(c)
		for ; i+64 <= n; i += 64 {
			m0 := archsimd.LoadUint8x32(data[i:]).Equal(needle).ToBits()
			m1 := archsimd.LoadUint8x32(data[i+32:]).Equal(needle).ToBits()
			total += bits.OnesCount32(m0) + bits.OnesCount32(m1)
		}
		for ; i+32 <= n; i += 32 {
			total += bits.OnesCount32(archsimd.LoadUint8x32(data[i:]).Equal(needle).ToBits())
		}
	}
	if hasAVX && n-i >= 16 {
		needle := splat16(c)
		for ; i+16 <= n; i += 16 {
			total += bits.OnesCount16(archsimd.LoadUint8x16(data[i:]).Equal(needle).ToBits())
		}
	}
	if i < n {
		total += countByteScalar(data[i:], c)
	}
	return total
}

func equalPrefixLenArch(a, b []byte) int {
	n := len(a)
	i := 0
	if hasAVX512 && n >= 64 {
		for ; i+64 <= n; i += 64 {
			mask := archsimd.LoadUint8x64(a[i:]).NotEqual(archsimd.LoadUint8x64(b[i:])).ToBits()
			if mask != 0 {
				return i + bits.TrailingZeros64(mask)
			}
		}
	}
	if hasAVX2 && n-i >= 32 {
		for ; i+32 <= n; i += 32 {
			mask := archsimd.LoadUint8x32(a[i:]).NotEqual(archsimd.LoadUint8x32(b[i:])).ToBits()
			if mask != 0 {
				return i + bits.TrailingZeros32(mask)
			}
		}
	}
	if hasAVX && n-i >= 16 {
		for ; i+16 <= n; i += 16 {
			mask := archsimd.LoadUint8x16(a[i:]).NotEqual(archsimd.LoadUint8x16(b[i:])).ToBits()
			if mask != 0 {
				return i + bits.TrailingZeros16(mask)
			}
		}
	}
	return i + equalPrefixLenScalar(a[i:], b[i:])
}

func isValidASCIIArch(data []byte) bool {
	n := len(data)
	i := 0
	if hasAVX512 && n >= 64 {
		maxASCII := archsimd.BroadcastUint8x64(0x7f)
		for ; i+64 <= n; i += 64 {
			if archsimd.LoadUint8x64(data[i:]).Greater(maxASCII).ToBits() != 0 {
				return false
			}
		}
	}
	if hasAVX2 && n-i >= 32 {
		msb := archsimd.BroadcastUint8x32(0x80)
		for ; i+64 <= n; i += 64 {
			v0 := archsimd.LoadUint8x32(data[i:])
			v1 := archsimd.LoadUint8x32(data[i+32:])
			if !v0.Or(v1).And(msb).IsZero() {
				return false
			}
		}
		for ; i+32 <= n; i += 32 {
			if !archsimd.LoadUint8x32(data[i:]).And(msb).IsZero() {
				return false
			}
		}
	}
	if hasAVX && n-i >= 16 {
		msb := splat16(0x80)
		for ; i+16 <= n; i += 16 {
			if !archsimd.LoadUint8x16(data[i:]).And(msb).IsZero() {
				return false
			}
		}
	}
	return isValidASCIIScalar(data[i:])
}

func hasControlOrNonASCIIArch(data []byte) bool {
	n := len(data)
	i := 0
	if hasAVX512 && n >= 64 {
		v20 := archsimd.BroadcastUint8x64(0x20)
		v5E := archsimd.BroadcastUint8x64(0x5e)
		for ; i+64 <= n; i += 64 {
			if archsimd.LoadUint8x64(data[i:]).Sub(v20).Greater(v5E).ToBits() != 0 {
				return true
			}
		}
	}
	if hasAVX2 && n-i >= 32 {
		v20 := archsimd.BroadcastUint8x32(0x20)
		v5E := archsimd.BroadcastUint8x32(0x5e)
		for ; i+64 <= n; i += 64 {
			d0 := archsimd.LoadUint8x32(data[i:]).Sub(v20)
			d1 := archsimd.LoadUint8x32(data[i+32:]).Sub(v20)
			if d0.Max(d1).Greater(v5E).ToBits() != 0 {
				return true
			}
		}
		for ; i+32 <= n; i += 32 {
			if archsimd.LoadUint8x32(data[i:]).Sub(v20).Greater(v5E).ToBits() != 0 {
				return true
			}
		}
	}
	if hasAVX && n-i >= 16 {
		v20 := splat16(0x20)
		v5E := splat16(0x5e)
		for ; i+16 <= n; i += 16 {
			if !archsimd.LoadUint8x16(data[i:]).Sub(v20).SubSaturated(v5E).IsZero() {
				return true
			}
		}
	}
	return hasControlOrNonASCIIScalar(data[i:])
}

func byteHistogram256Arch(data []byte, counts *[256]uint64) {
	byteHistogram256Scalar(data, counts)
}
