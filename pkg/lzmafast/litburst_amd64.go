// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

package lzmafast

type litBurstDecodeArgs struct {
	isMatch0   *uint16 // 0
	litFast    *uint16 // 8
	dstPtr     *byte   // 16
	bufPtr     *byte   // 24
	dstLen     uint64  // 32
	bufSafeLen uint64  // 40
	pos        uint64  // 48
	pbMask     uint32  // 56
	nr         uint32  // 60
	cd         uint32  // 64
	prev       uint32  // 68
	outCount   uint64  // 72
	bufCons    uint64  // 80
}

type litBurstEncodeArgs struct {
	isMatch0 *uint16 // 0
	litFast  *uint16 // 8
	srcPtr   *byte   // 16
	outPtr   *byte   // 24
	srcLen   uint64  // 32
	outLimit uint64  // 40
	pos      uint64  // 48
	low      uint64  // 56
	cacheLen uint64  // 64
	pbMask   uint32  // 72
	nr       uint32  // 76
	prev     uint32  // 80
	cache    uint32  // 84
	srcCons  uint64  // 88
	outCount uint64  // 96
}

//go:noescape
func decodeLZMA1LitBurst0Asm(args *litBurstDecodeArgs)

//go:noescape
func encodeLitBurst0Asm(args *litBurstEncodeArgs)

func encodeLitBurst0(re *rangeEncoder, s *lzmaState, src []byte, pos, burstEnd, posBias int) {
	if pos <= 0 || pos >= burstEnd || burstEnd > len(src) {
		return
	}
	for pos < burstEnd {
		rem := burstEnd - pos
		avail := cap(re.buf) - len(re.buf)
		needMin := re.cacheLen + 32
		if avail < needMin+16 {
			grow := max(rem+needMin+64, 4096)
			nb := make([]byte, len(re.buf), cap(re.buf)+grow)
			copy(nb, re.buf)
			re.buf = nb
			avail = cap(re.buf) - len(re.buf)
		}
		curLen := len(re.buf)
		fullBuf := re.buf[:cap(re.buf)]
		args := litBurstEncodeArgs{
			isMatch0: &s.isMatch[0],
			litFast:  &s.litFast[0],
			srcPtr:   &src[pos],
			outPtr:   &fullBuf[curLen],
			srcLen:   uint64(rem),
			outLimit: uint64(avail),
			pos:      uint64(pos + posBias),
			low:      re.low,
			cacheLen: uint64(re.cacheLen),
			pbMask:   s.pbMask & 15,
			nr:       re.nrange,
			prev:     uint32(src[pos-1]),
			cache:    uint32(re.cache),
		}
		encodeLitBurst0Asm(&args)
		re.nrange = args.nr
		re.low = args.low
		re.cacheLen = int(args.cacheLen)
		re.cache = byte(args.cache)
		re.buf = fullBuf[:curLen+int(args.outCount)]
		if args.srcCons == 0 {
			// Fallback to scalar if a single byte needs extraordinary carry expansion.
			encodeLitBurst0Scalar(re, s, src, pos, pos+1, posBias)
			pos++
			continue
		}
		pos += int(args.srcCons)
	}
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
	if outPos <= 0 || outPos >= endPos || endPos > len(dst) || bend > len(buf) || bpos+16 > bend {
		return outPos, bpos, nr, cd
	}
	args := litBurstDecodeArgs{
		isMatch0:   &s.isMatch[0],
		litFast:    &s.litFast[0],
		dstPtr:     &dst[outPos],
		bufPtr:     &buf[bpos],
		dstLen:     uint64(endPos - outPos),
		bufSafeLen: uint64(bend - bpos - 16),
		pos:        uint64(posBias + int64(outPos)),
		pbMask:     s.pbMask & 15,
		nr:         nr,
		cd:         cd,
		prev:       uint32(dst[outPos-1]),
	}
	decodeLZMA1LitBurst0Asm(&args)
	return outPos + int(args.outCount), bpos + int(args.bufCons), args.nr, args.cd
}
