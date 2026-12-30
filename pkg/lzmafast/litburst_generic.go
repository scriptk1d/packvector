// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !amd64 || purego

package lzmafast

func encodeLitBurst0(re *rangeEncoder, s *lzmaState, src []byte, pos, burstEnd, posBias int) {
	encodeLitBurst0Scalar(re, s, src, pos, burstEnd, posBias)
}

func decodeLZMA1LitBurst0(
	s *lzmaState,
	dst []byte,
	outPos, endPos int,
	posBias int64,
	buf []byte,
	bpos, bend int,
	nr, cd uint32,
) (int, int, uint32, uint32) {
	return decodeLZMA1LitBurst0Scalar(s, dst, outPos, endPos, posBias, buf, bpos, bend, nr, cd)
}
