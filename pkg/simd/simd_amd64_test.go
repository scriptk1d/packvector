// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && goexperiment.simd && purego

package simd

import "testing"

func TestAMD64DispatchTiersAVX1AndPreAVX(t *testing.T) {
	origAVX512, origAVX2, origAVX := hasAVX512, hasAVX2, hasAVX
	defer func() {
		hasAVX512, hasAVX2, hasAVX = origAVX512, origAVX2, origAVX
	}()

	tiers := []struct {
		name              string
		avx512, avx2, avx bool
	}{
		{name: "PreAVX_Scalar", avx512: false, avx2: false, avx: false},
		{name: "AVX1_128BitOnly", avx512: false, avx2: false, avx: true},
	}

	for _, tier := range tiers {
		if tier.avx && !origAVX {
			continue
		}
		t.Run(tier.name, func(t *testing.T) {
			hasAVX512, hasAVX2, hasAVX = tier.avx512, tier.avx2, tier.avx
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
		})
	}
}
