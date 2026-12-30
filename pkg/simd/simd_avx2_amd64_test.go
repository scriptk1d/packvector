// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

package simd

import (
	"bytes"
	"testing"
)

func TestAVX512AndAVX2GoasmRuntimeCPUIDFallback(t *testing.T) {
	origAVX512, origAVX2 := hasAVX512, hasAVX2
	defer func() {
		hasAVX512, hasAVX2 = origAVX512, origAVX2
	}()

	tiers := []struct {
		name         string
		avx512, avx2 bool
	}{
		{name: "AVX2_Fallback", avx512: false, avx2: origAVX2},
		{name: "Scalar_Fallback", avx512: false, avx2: false},
	}

	for _, tier := range tiers {
		t.Run(tier.name, func(t *testing.T) {
			hasAVX512, hasAVX2 = tier.avx512, tier.avx2
			TestMulAndMulAddGF256Differential(t)
			TestXorBytesDifferential(t)
			TestToLowerASCIIDifferential(t)
			TestHasZeroByteDifferential(t)
			TestIsAllZeroDifferential(t)
			TestIndexByteAndContainsFoldASCIIDifferential(t)
			TestCountByteAndEqualPrefixLenDifferential(t)
			TestIsValidASCIIDifferential(t)
			TestHasControlOrNonASCIIDifferential(t)
			TestContainsFoldASCIIUppercaseAndBoundaryLengths(t)
			TestBoundaryLengths0To257AllKernels(t)
			TestByteHistogram256UniformRunsAndPeakWindowEntropy(t)
			TestShannonEntropyBitExactScalarOracle(t)
			TestAllKernelsLengthsUpTo65539AndUnalignedOffsets(t)
		})
	}
}

func TestAVX2GoasmDirectAsmEntryPointsAndUnalignedTails(t *testing.T) {
	if !hasAVX2 {
		t.Skip("CPU lacks AVX2+SSSE3")
	}

	low, high := BuildGF256Tables(0xa7)
	lengths := []int{1, 7, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 513, 1025, 4099, 65537, 65539}
	offsets := []int{0, 1, 7}

	for _, off := range offsets {
		for _, n := range lengths {
			rawA := make([]byte, off+n+32)
			rawB := make([]byte, off+n+32)
			rawDst := make([]byte, off+n+32)
			for i := range rawA {
				rawA[i] = byte((i*37 + 13) & 0xff)
				rawB[i] = byte((i*71 + 5) & 0xff)
				if rawA[i] == 0 {
					rawA[i] = 0x55
				}
			}
			a := rawA[off : off+n]
			b := rawB[off : off+n]

			// mulAddGF256AVX2Asm
			copy(rawDst, rawB)
			gotAdd := rawDst[off : off+n]
			wantAdd := bytes.Clone(b)
			mulAddGF256AVX2Asm(&gotAdd[0], &a[0], &low[0], &high[0], n)
			mulAddGF256Scalar(wantAdd, a, &low, &high)
			if !bytes.Equal(gotAdd, wantAdd) {
				t.Fatalf("mulAddGF256AVX2Asm mismatch off=%d len=%d", off, n)
			}

			// mulGF256AVX2Asm
			copy(rawDst, rawB)
			gotMul := rawDst[off : off+n]
			wantMul := make([]byte, n)
			mulGF256AVX2Asm(&gotMul[0], &a[0], &low[0], &high[0], n)
			mulGF256Scalar(wantMul, a, &low, &high)
			if !bytes.Equal(gotMul, wantMul) {
				t.Fatalf("mulGF256AVX2Asm mismatch off=%d len=%d", off, n)
			}

			// xorBytesAVX2Asm
			gotXor := make([]byte, off+n+32)[off : off+n]
			wantXor := make([]byte, n)
			xorBytesAVX2Asm(&gotXor[0], &a[0], &b[0], n)
			xorBytesScalar(wantXor, a, b)
			if !bytes.Equal(gotXor, wantXor) {
				t.Fatalf("xorBytesAVX2Asm mismatch off=%d len=%d", off, n)
			}

			// toLowerASCIIAVX2Asm
			gotLower := make([]byte, off+n+32)[off : off+n]
			wantLower := make([]byte, n)
			toLowerASCIIAVX2Asm(&gotLower[0], &a[0], n)
			toLowerASCIIScalar(wantLower, a)
			if !bytes.Equal(gotLower, wantLower) {
				t.Fatalf("toLowerASCIIAVX2Asm mismatch off=%d len=%d", off, n)
			}

			// hasZeroByteAVX2Asm
			if hasZeroByteAVX2Asm(&a[0], n) {
				t.Fatalf("hasZeroByteAVX2Asm false positive off=%d len=%d", off, n)
			}
			a[n-1] = 0
			if !hasZeroByteAVX2Asm(&a[0], n) {
				t.Fatalf("hasZeroByteAVX2Asm false negative at tail off=%d len=%d", off, n)
			}
			a[n-1] = 0x55

			// isAllZeroAVX2Asm
			zeros := make([]byte, off+n+32)[off : off+n]
			if !isAllZeroAVX2Asm(&zeros[0], n) {
				t.Fatalf("isAllZeroAVX2Asm false negative off=%d len=%d", off, n)
			}
			zeros[n-1] = 1
			if isAllZeroAVX2Asm(&zeros[0], n) {
				t.Fatalf("isAllZeroAVX2Asm false positive at tail off=%d len=%d", off, n)
			}

			// byteHistogram256Asm
			var gotHist, wantHist [256]uint64
			gotHist[42] = 7
			wantHist[42] = 7
			byteHistogram256Asm(&a[0], n, &gotHist[0])
			byteHistogram256Scalar(a, &wantHist)
			if gotHist != wantHist {
				t.Fatalf("byteHistogram256Asm mismatch off=%d len=%d", off, n)
			}
		}
	}
}

func TestAVX512GoasmDirectAsmEntryPointsAndUnalignedTails(t *testing.T) {
	if !hasAVX512 {
		t.Skip("CPU lacks AVX-512F+BW")
	}

	low, high := BuildGF256Tables(0xa7)
	lengths := make([]int, 0, 1060)
	for n := 1; n <= 1025; n++ {
		lengths = append(lengths, n)
	}
	lengths = append(lengths, 4099, 65537, 65539)
	offsets := []int{0, 1, 7}

	const canary = 0xA5
	for _, off := range offsets {
		for _, n := range lengths {
			if n > 1025 && off != 1 {
				// Test huge lengths at unaligned offset 1; all 1..1025 at offsets 0, 1, 7.
			}
			rawA := make([]byte, off+n+64)
			rawB := make([]byte, off+n+64)
			rawDst := make([]byte, off+n+64)
			rawASCII := make([]byte, off+n+64)
			for i := range rawA {
				rawA[i] = byte((i*37 + 13) & 0xff)
				if rawA[i] == 0 {
					rawA[i] = 0x55
				}
				rawB[i] = byte((i*71 + 5) & 0xff)
				rawASCII[i] = ' ' + byte(i%95)
			}
			a := rawA[off : off+n]
			b := rawB[off : off+n]
			ascii := rawASCII[off : off+n]

			// mulAddGF256AVX512Asm
			copy(rawDst, rawB)
			if off > 0 {
				rawDst[off-1] = canary
			}
			rawDst[off+n] = canary
			gotAdd := rawDst[off : off+n]
			wantAdd := bytes.Clone(b)
			mulAddGF256AVX512Asm(&gotAdd[0], &a[0], &low[0], &high[0], n)
			mulAddGF256Scalar(wantAdd, a, &low, &high)
			if !bytes.Equal(gotAdd, wantAdd) {
				t.Fatalf("mulAddGF256AVX512Asm mismatch off=%d len=%d", off, n)
			}
			if (off > 0 && rawDst[off-1] != canary) || rawDst[off+n] != canary {
				t.Fatalf("mulAddGF256AVX512Asm canary overwrite off=%d len=%d", off, n)
			}

			// mulGF256AVX512Asm
			if off > 0 {
				rawDst[off-1] = canary
			}
			rawDst[off+n] = canary
			gotMul := rawDst[off : off+n]
			wantMul := make([]byte, n)
			mulGF256AVX512Asm(&gotMul[0], &a[0], &low[0], &high[0], n)
			mulGF256Scalar(wantMul, a, &low, &high)
			if !bytes.Equal(gotMul, wantMul) {
				t.Fatalf("mulGF256AVX512Asm mismatch off=%d len=%d", off, n)
			}
			if (off > 0 && rawDst[off-1] != canary) || rawDst[off+n] != canary {
				t.Fatalf("mulGF256AVX512Asm canary overwrite off=%d len=%d", off, n)
			}

			// xorBytesAVX512Asm
			gotXor := rawDst[off : off+n]
			wantXor := make([]byte, n)
			xorBytesAVX512Asm(&gotXor[0], &a[0], &b[0], n)
			xorBytesScalar(wantXor, a, b)
			if !bytes.Equal(gotXor, wantXor) {
				t.Fatalf("xorBytesAVX512Asm mismatch off=%d len=%d", off, n)
			}

			// toLowerASCIIAVX512Asm
			gotLower := rawDst[off : off+n]
			wantLower := make([]byte, n)
			toLowerASCIIAVX512Asm(&gotLower[0], &a[0], n)
			toLowerASCIIScalar(wantLower, a)
			if !bytes.Equal(gotLower, wantLower) {
				t.Fatalf("toLowerASCIIAVX512Asm mismatch off=%d len=%d", off, n)
			}

			// hasZeroByteAVX512Asm
			if hasZeroByteAVX512Asm(&a[0], n) {
				t.Fatalf("hasZeroByteAVX512Asm false positive off=%d len=%d", off, n)
			}
			saved := a[n-1]
			a[n-1] = 0
			if !hasZeroByteAVX512Asm(&a[0], n) {
				t.Fatalf("hasZeroByteAVX512Asm false negative at tail off=%d len=%d", off, n)
			}
			a[n-1] = saved

			// isAllZeroAVX512Asm
			zeros := rawDst[off : off+n]
			clear(zeros)
			if !isAllZeroAVX512Asm(&zeros[0], n) {
				t.Fatalf("isAllZeroAVX512Asm false negative off=%d len=%d", off, n)
			}
			zeros[n-1] = 1
			if isAllZeroAVX512Asm(&zeros[0], n) {
				t.Fatalf("isAllZeroAVX512Asm false positive at tail off=%d len=%d", off, n)
			}

			// isValidASCIIAVX512Asm & hasControlOrNonASCIIAVX512Asm
			if !isValidASCIIAVX512Asm(&ascii[0], n) {
				t.Fatalf("isValidASCIIAVX512Asm false negative off=%d len=%d", off, n)
			}
			if hasControlOrNonASCIIAVX512Asm(&ascii[0], n) {
				t.Fatalf("hasControlOrNonASCIIAVX512Asm false positive off=%d len=%d", off, n)
			}
			savedA := ascii[n-1]
			ascii[n-1] = 0x80
			if isValidASCIIAVX512Asm(&ascii[0], n) {
				t.Fatalf("isValidASCIIAVX512Asm false positive at tail off=%d len=%d", off, n)
			}
			if !hasControlOrNonASCIIAVX512Asm(&ascii[0], n) {
				t.Fatalf("hasControlOrNonASCIIAVX512Asm false negative at tail off=%d len=%d", off, n)
			}
			ascii[n-1] = savedA

			// countByteAVX512Asm
			if got, want := countByteAVX512Asm(&a[0], n, 0x2a), countByteScalar(a, 0x2a); got != want {
				t.Fatalf("countByteAVX512Asm mismatch off=%d len=%d: got %d want %d", off, n, got, want)
			}

			// equalPrefixLenAVX512Asm
			copy(rawDst[off:off+n], a)
			if got := equalPrefixLenAVX512Asm(&a[0], &rawDst[off], n); got != n {
				t.Fatalf("equalPrefixLenAVX512Asm equal mismatch off=%d len=%d: got %d", off, n, got)
			}
			rawDst[off+n-1] ^= 0x01
			if got := equalPrefixLenAVX512Asm(&a[0], &rawDst[off], n); got != n-1 {
				t.Fatalf("equalPrefixLenAVX512Asm diff mismatch off=%d len=%d: got %d want %d", off, n, got, n-1)
			}

			// indexFoldPairAVX512Asm
			clear(rawDst[off : off+n])
			packedSingle := uint64('p') | uint64('P')<<8 | uint64('p')<<16 | uint64('P')<<24
			if got := indexFoldPairAVX512Asm(&rawDst[off], &rawDst[off], n, packedSingle); got != -1 {
				t.Fatalf("indexFoldPairAVX512Asm expected -1 off=%d len=%d got %d", off, n, got)
			}
			rawDst[off+n-1] = 'P'
			if got := indexFoldPairAVX512Asm(&rawDst[off], &rawDst[off], n, packedSingle); got != n-1 {
				t.Fatalf("indexFoldPairAVX512Asm match mismatch off=%d len=%d: got %d want %d", off, n, got, n-1)
			}
			if n >= 2 {
				clear(rawDst[off : off+n])
				packedPair := uint64('p') | uint64('P')<<8 | uint64('l')<<16 | uint64('L')<<24
				rawDst[off+n-2] = 'P'
				rawDst[off+n-1] = 'l'
				if got := indexFoldPairAVX512Asm(&rawDst[off], &rawDst[off+1], n-1, packedPair); got != n-2 {
					t.Fatalf("indexFoldPairAVX512Asm pair mismatch off=%d len=%d: got %d want %d", off, n, got, n-2)
				}
			}
		}
	}
}
