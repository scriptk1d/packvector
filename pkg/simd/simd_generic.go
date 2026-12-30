// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build (!amd64 && !arm64) || (!goexperiment.simd && (!amd64 || purego))

package simd

var activeCaps = defaultScalarCaps()

func mulAddGF256Arch(dst, src []byte, low, high *[16]byte) {
	mulAddGF256Scalar(dst, src, low, high)
}

func mulGF256Arch(dst, src []byte, low, high *[16]byte) {
	mulGF256Scalar(dst, src, low, high)
}

func xorBytesArch(dst, a, b []byte) {
	xorBytesScalar(dst, a, b)
}

func toLowerASCIIArch(dst, src []byte) {
	toLowerASCIIScalar(dst, src)
}

func hasZeroByteArch(data []byte) bool {
	return hasZeroByteScalar(data)
}

func isAllZeroArch(data []byte) bool {
	return isAllZeroScalar(data)
}

func indexByteArch(data []byte, c byte) int {
	return indexByteScalar(data, c)
}

func indexNewlinesArch(data []byte, dst []int, baseOffset int) []int {
	return indexNewlinesScalar(data, dst, baseOffset)
}

func containsFoldASCIIArch(haystack, needle []byte) bool {
	return containsFoldASCIIScalar(haystack, needle)
}

func countByteArch(data []byte, c byte) int {
	return countByteScalar(data, c)
}

func equalPrefixLenArch(a, b []byte) int {
	return equalPrefixLenScalar(a, b)
}

func isValidASCIIArch(data []byte) bool {
	return isValidASCIIScalar(data)
}

func hasControlOrNonASCIIArch(data []byte) bool {
	return hasControlOrNonASCIIScalar(data)
}

func byteHistogram256Arch(data []byte, counts *[256]uint64) {
	byteHistogram256Scalar(data, counts)
}
