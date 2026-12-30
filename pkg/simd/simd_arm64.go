// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build arm64 && goexperiment.simd

package simd

import (
	"runtime"
	"simd/archsimd"

	"golang.org/x/sys/cpu"
)

var activeCaps CapabilityInfo

func init() {
	feats := []string{"NEON"}
	if archsimd.ARM64.PMULL() || cpu.ARM64.HasPMULL {
		feats = append(feats, "PMULL")
	}
	if cpu.ARM64.HasCRC32 {
		feats = append(feats, "CRC32")
	}
	if cpu.ARM64.HasAES {
		feats = append(feats, "AES")
	}
	if cpu.ARM64.HasSHA2 {
		feats = append(feats, "SHA2")
	}
	if cpu.ARM64.HasSVE {
		feats = append(feats, "SVE")
	}
	activeCaps = CapabilityInfo{
		Arch:        runtime.GOARCH,
		PrimarySIMD: "NEON (archsimd)",
		VectorBits:  128,
		Features:    feats,
	}
}

func mulAddGF256Arch(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if n < 16 {
		mulAddGF256Scalar(dst, src, low, high)
		return
	}
	vLow := archsimd.LoadUint8x16Array(low)
	vHigh := archsimd.LoadUint8x16Array(high)
	mask0F := archsimd.BroadcastUint8x16(0x0f)

	i := 0
	for ; i+32 <= n; i += 32 {
		s0 := archsimd.LoadUint8x16(src[i:])
		s1 := archsimd.LoadUint8x16(src[i+16:])

		p0 := vLow.LookupOrZero(s0.And(mask0F)).Xor(vHigh.LookupOrZero(s0.ShiftAllRight(4)))
		archsimd.LoadUint8x16(dst[i:]).Xor(p0).Store(dst[i:])

		p1 := vLow.LookupOrZero(s1.And(mask0F)).Xor(vHigh.LookupOrZero(s1.ShiftAllRight(4)))
		archsimd.LoadUint8x16(dst[i+16:]).Xor(p1).Store(dst[i+16:])
	}
	for ; i+16 <= n; i += 16 {
		s0 := archsimd.LoadUint8x16(src[i:])
		p0 := vLow.LookupOrZero(s0.And(mask0F)).Xor(vHigh.LookupOrZero(s0.ShiftAllRight(4)))
		archsimd.LoadUint8x16(dst[i:]).Xor(p0).Store(dst[i:])
	}
	if i < n {
		mulAddGF256Scalar(dst[i:], src[i:], low, high)
	}
}

func mulGF256Arch(dst, src []byte, low, high *[16]byte) {
	n := len(dst)
	if n < 16 {
		mulGF256Scalar(dst, src, low, high)
		return
	}
	vLow := archsimd.LoadUint8x16Array(low)
	vHigh := archsimd.LoadUint8x16Array(high)
	mask0F := archsimd.BroadcastUint8x16(0x0f)

	i := 0
	for ; i+16 <= n; i += 16 {
		s0 := archsimd.LoadUint8x16(src[i:])
		vLow.LookupOrZero(s0.And(mask0F)).Xor(vHigh.LookupOrZero(s0.ShiftAllRight(4))).Store(dst[i:])
	}
	if i < n {
		mulGF256Scalar(dst[i:], src[i:], low, high)
	}
}

func xorBytesArch(dst, a, b []byte) {
	n := len(dst)
	i := 0
	for ; i+32 <= n; i += 32 {
		archsimd.LoadUint8x16(a[i:]).Xor(archsimd.LoadUint8x16(b[i:])).Store(dst[i:])
		archsimd.LoadUint8x16(a[i+16:]).Xor(archsimd.LoadUint8x16(b[i+16:])).Store(dst[i+16:])
	}
	for ; i+16 <= n; i += 16 {
		archsimd.LoadUint8x16(a[i:]).Xor(archsimd.LoadUint8x16(b[i:])).Store(dst[i:])
	}
	if i < n {
		xorBytesScalar(dst[i:], a[i:], b[i:])
	}
}

func toLowerASCIIArch(dst, src []byte) {
	n := len(dst)
	i := 0
	if n >= 16 {
		vA := archsimd.BroadcastUint8x16('A')
		v26 := archsimd.BroadcastUint8x16(26)
		v20 := archsimd.BroadcastUint8x16(0x20)
		for ; i+16 <= n; i += 16 {
			v := archsimd.LoadUint8x16(src[i:])
			mask := v.Sub(vA).Less(v26)
			v.Or(v20.Masked(mask)).Store(dst[i:])
		}
	}
	if i < n {
		toLowerASCIIScalar(dst[i:], src[i:])
	}
}

func hasZeroByteArch(data []byte) bool {
	n := len(data)
	i := 0
	for ; i+32 <= n; i += 32 {
		v0 := archsimd.LoadUint8x16(data[i:])
		v1 := archsimd.LoadUint8x16(data[i+16:])
		if v0.Min(v1).ReduceMin() == 0 {
			return true
		}
	}
	for ; i+16 <= n; i += 16 {
		if archsimd.LoadUint8x16(data[i:]).ReduceMin() == 0 {
			return true
		}
	}
	return hasZeroByteScalar(data[i:])
}

func isAllZeroArch(data []byte) bool {
	n := len(data)
	i := 0
	for ; i+32 <= n; i += 32 {
		v0 := archsimd.LoadUint8x16(data[i:])
		v1 := archsimd.LoadUint8x16(data[i+16:])
		if v0.Or(v1).ReduceMax() != 0 {
			return false
		}
	}
	for ; i+16 <= n; i += 16 {
		if archsimd.LoadUint8x16(data[i:]).ReduceMax() != 0 {
			return false
		}
	}
	return isAllZeroScalar(data[i:])
}

func indexByteArch(data []byte, c byte) int {
	n := len(data)
	i := 0
	if n >= 16 {
		needle := archsimd.BroadcastUint8x16(c)
		for ; i+16 <= n; i += 16 {
			if archsimd.LoadUint8x16(data[i:]).Xor(needle).ReduceMin() == 0 {
				return i + indexByteScalar(data[i:i+16], c)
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
	if n >= 16 {
		nl := archsimd.BroadcastUint8x16('\n')
		for ; i+16 <= n; i += 16 {
			if archsimd.LoadUint8x16(data[i:]).Xor(nl).ReduceMin() == 0 {
				for j := range 16 {
					if data[i+j] == '\n' {
						dst = append(dst, baseOffset+i+j)
					}
				}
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
		if n >= 16 {
			vLo := archsimd.BroadcastUint8x16(firstLo)
			vHi := archsimd.BroadcastUint8x16(firstHi)
			for ; i+16 <= n; i += 16 {
				v := archsimd.LoadUint8x16(haystack[i:])
				if v.Xor(vLo).Min(v.Xor(vHi)).ReduceMin() == 0 {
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
	if limit >= 16 {
		vFirstLo := archsimd.BroadcastUint8x16(firstLo)
		vFirstHi := archsimd.BroadcastUint8x16(firstHi)
		vLastLo := archsimd.BroadcastUint8x16(lastLo)
		vLastHi := archsimd.BroadcastUint8x16(lastHi)
		for ; i+16 <= limit; i += 16 {
			vf := archsimd.LoadUint8x16(haystack[i:])
			df := vf.Xor(vFirstLo)
			if firstIsLetter {
				df = df.Min(vf.Xor(vFirstHi))
			}
			vl := archsimd.LoadUint8x16(haystack[i+m-1:])
			dl := vl.Xor(vLastLo)
			if lastIsLetter {
				dl = dl.Min(vl.Xor(vLastHi))
			}
			if df.Or(dl).ReduceMin() == 0 {
				if m == 2 {
					return true
				}
				for j := range 16 {
					pos := i + j
					cf := haystack[pos]
					if cf == firstLo || cf == firstHi {
						cl := haystack[pos+m-1]
						if cl == lastLo || cl == lastHi {
							if equalFoldASCIIScalar(haystack[pos+1:pos+m-1], midNeedle) {
								return true
							}
						}
					}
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
	if n >= 16 {
		needle := archsimd.BroadcastUint8x16(c)
		ones := archsimd.BroadcastUint8x16(1)
		for i+16 <= n {
			acc := archsimd.BroadcastUint8x16(0)
			batchEnd := min(i+255*16, n)
			for ; i+16 <= batchEnd; i += 16 {
				mask := archsimd.LoadUint8x16(data[i:]).Equal(needle)
				acc = acc.Add(ones.Masked(mask))
			}
			sum16 := acc.ExtendLo8ToUint16().Add(acc.HiToLo().ExtendLo8ToUint16())
			total += int(sum16.ReduceSum())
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
	for ; i+16 <= n; i += 16 {
		if archsimd.LoadUint8x16(a[i:]).Xor(archsimd.LoadUint8x16(b[i:])).ReduceMax() != 0 {
			return i + equalPrefixLenScalar(a[i:i+16], b[i:i+16])
		}
	}
	return i + equalPrefixLenScalar(a[i:], b[i:])
}

func isValidASCIIArch(data []byte) bool {
	n := len(data)
	i := 0
	for ; i+32 <= n; i += 32 {
		v0 := archsimd.LoadUint8x16(data[i:])
		v1 := archsimd.LoadUint8x16(data[i+16:])
		if v0.Or(v1).ReduceMax() >= 0x80 {
			return false
		}
	}
	for ; i+16 <= n; i += 16 {
		if archsimd.LoadUint8x16(data[i:]).ReduceMax() >= 0x80 {
			return false
		}
	}
	return isValidASCIIScalar(data[i:])
}

func hasControlOrNonASCIIArch(data []byte) bool {
	n := len(data)
	i := 0
	if n >= 16 {
		v20 := archsimd.BroadcastUint8x16(0x20)
		for ; i+32 <= n; i += 32 {
			d0 := archsimd.LoadUint8x16(data[i:]).Sub(v20)
			d1 := archsimd.LoadUint8x16(data[i+16:]).Sub(v20)
			if d0.Max(d1).ReduceMax() > 0x5e {
				return true
			}
		}
		for ; i+16 <= n; i += 16 {
			if archsimd.LoadUint8x16(data[i:]).Sub(v20).ReduceMax() > 0x5e {
				return true
			}
		}
	}
	return hasControlOrNonASCIIScalar(data[i:])
}

func byteHistogram256Arch(data []byte, counts *[256]uint64) {
	byteHistogram256Scalar(data, counts)
}
