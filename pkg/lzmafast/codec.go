// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"encoding/binary"
	"io"
	"math/bits"
)

func encodeLen(re *rangeEncoder, lp *lenProbs, n uint32, posState uint32) {
	ps := posState & 15
	if n < 8 {
		re.encodeBit(&lp.choice[0], 0)
		re.encodeTree(lp.low[ps][:], 3, n)
		return
	}
	re.encodeBit(&lp.choice[0], 1)
	if n < 16 {
		re.encodeBit(&lp.choice[1], 0)
		re.encodeTree(lp.mid[ps][:], 3, n-8)
		return
	}
	re.encodeBit(&lp.choice[1], 1)
	re.encodeTree(lp.high[:], 8, n-16)
}

func decodeLen(rd *rangeDecoder, lp *lenProbs, posState uint32) (uint32, error) {
	ps := posState & 15
	b, err := rd.decodeBit(&lp.choice[0])
	if err != nil {
		return 0, err
	}
	if b == 0 {
		return rd.decodeTree(lp.low[ps][:], 3)
	}
	b, err = rd.decodeBit(&lp.choice[1])
	if err != nil {
		return 0, err
	}
	if b == 0 {
		v, err := rd.decodeTree(lp.mid[ps][:], 3)
		return v + 8, err
	}
	v, err := rd.decodeTree(lp.high[:], 8)
	return v + 16, err
}

func encodeDist(re *rangeEncoder, s *lzmaState, distOffset uint32, lenOffset uint32) {
	ls := lenOffset
	if ls > 3 {
		ls = 3
	}
	var posSlot uint32
	var b uint32
	if distOffset < 4 {
		posSlot = distOffset
	} else {
		b = uint32(30 - bits.LeadingZeros32(distOffset))
		posSlot = 2 + (b << 1) + ((distOffset >> b) & 1)
	}
	re.encodeTree(s.posSlot[ls][:], 6, posSlot)
	if posSlot >= 4 {
		if posSlot < 14 {
			re.encodeReverseTree(s.posModel[posSlot-4][:], int(b), distOffset)
		} else {
			re.encodeDirectBits(distOffset>>4, int(b-4))
			re.encodeReverseTree(s.align[:], 4, distOffset)
		}
	}
}

func decodeDist(rd *rangeDecoder, s *lzmaState, lenOffset uint32) (uint32, error) {
	ls := lenOffset
	if ls > 3 {
		ls = 3
	}
	posSlot, err := rd.decodeTree(s.posSlot[ls][:], 6)
	if err != nil {
		return 0, err
	}
	if posSlot < 4 {
		return posSlot, nil
	}
	b := (posSlot >> 1) - 1
	dist := (2 | (posSlot & 1)) << b
	if posSlot < 14 {
		u, err := rd.decodeReverseTree(s.posModel[posSlot-4][:], int(b))
		if err != nil {
			return 0, err
		}
		return dist + u, nil
	}
	u, err := rd.decodeDirectBits(int(b - 4))
	if err != nil {
		return 0, err
	}
	dist += u << 4
	u, err = rd.decodeReverseTree(s.align[:], 4)
	if err != nil {
		return 0, err
	}
	return dist + u, nil
}

//go:noinline
func encodeLiteralMatched(re *rangeEncoder, probs *[litProbsPerState]uint16, b, matchByte byte, nr uint32) {
	lw := re.low
	sym := uint32(1)
	v := uint32(b)
	mb := uint32(matchByte)
	for {
		matchBit := (mb >> 7) & 1
		mb <<= 1
		bit := (v >> 7) & 1
		v <<= 1
		p := &probs[((1+(matchBit&1))<<8)|(sym&0xff)]
		pr := uint32(*p)
		bound := (nr >> probBits) * pr
		negBit := uint32(0) - bit
		nrb := nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		p0 := probUpdateTable[((pr<<1)|bit)&4095]
		*p = p0
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit
		if matchBit != bit || sym >= 0x100 {
			break
		}
	}
	for sym < 0x100 {
		bit := (v >> 7) & 1
		v <<= 1
		p := &probs[sym&0xff]
		pr := uint32(*p)
		bound := (nr >> probBits) * pr
		negBit := uint32(0) - bit
		nrb := nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		p0 := probUpdateTable[((pr<<1)|bit)&4095]
		*p = p0
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit
	}
	re.nrange = nr
	re.low = lw
}

func encodeLiteral(re *rangeEncoder, s *lzmaState, b, prevByte, matchByte byte, pos int) {
	state := s.state & 0xf
	posState := uint32(pos) & s.pbMask & 15
	isMatchP := &s.isMatch[(state<<4)|posState]
	pr0 := uint32(*isMatchP)
	nr := (re.nrange >> probBits) * pr0
	*isMatchP = uint16(pr0 + ((2048 - pr0) >> moveBits))
	if nr < rangeTop {
		re.nrange = nr << 8
		re.shiftLow()
		nr = re.nrange
	}

	var probs *[litProbsPerState]uint16
	if s.lc == 3 && s.lpMask == 0 && s.litExtra == nil {
		off := int(prevByte>>5) * litProbsPerState
		probs = (*[litProbsPerState]uint16)(s.litFast[off : off+litProbsPerState])
	} else {
		litState := ((uint32(pos) & s.lpMask) << s.lc) | (uint32(prevByte) >> (8 - s.lc))
		probs = s.litArray(litState)
	}
	if state >= 7 {
		encodeLiteralMatched(re, probs, b, matchByte, nr)
		s.state = litUpdateState[state]
		return
	}

	nr, lw := encodeLit8Fast(re, probs, uint32(b), nr, re.low)
	re.nrange = nr
	re.low = lw
	s.state = litUpdateState[state]
}

//go:noinline
func encodeLit8Fast(re *rangeEncoder, probs *[litProbsPerState]uint16, cur, nr uint32, lw uint64) (uint32, uint64) {
	pt := &probUpdateTable

	bit := (cur >> 7) & 1
	p := &probs[1]
	pr := uint32(*p)
	bound := (nr >> probBits) * pr
	negBit := uint32(0) - bit
	nrb := nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	sym := 2 | bit

	bit = (cur >> 6) & 1
	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	negBit = uint32(0) - bit
	nrb = nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	sym = (sym << 1) | bit

	bit = (cur >> 5) & 1
	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	negBit = uint32(0) - bit
	nrb = nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	sym = (sym << 1) | bit

	bit = (cur >> 4) & 1
	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	negBit = uint32(0) - bit
	nrb = nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	sym = (sym << 1) | bit

	bit = (cur >> 3) & 1
	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	negBit = uint32(0) - bit
	nrb = nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	sym = (sym << 1) | bit

	bit = (cur >> 2) & 1
	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	negBit = uint32(0) - bit
	nrb = nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	sym = (sym << 1) | bit

	bit = (cur >> 1) & 1
	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	negBit = uint32(0) - bit
	nrb = nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	sym = (sym << 1) | bit

	bit = cur & 1
	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	negBit = uint32(0) - bit
	nrb = nr - bound
	lw += uint64(bound & negBit)
	nr = bound ^ ((nrb ^ bound) & negBit)
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		re.nrange = nr << 8
		re.low = lw
		re.shiftLow()
		nr = re.nrange
		lw = re.low
	}
	return nr, lw
}

// encodeLitBurst0 encodes src[pos:burstEnd] assuming s.state == 0, s.lc == 3, s.lpMask == 0, s.litExtra == nil, and pos > 0.
//
//go:noinline
func encodeLitBurst0Scalar(re *rangeEncoder, s *lzmaState, src []byte, pos, burstEnd, posBias int) {
	src = src[:burstEnd]
	nr := re.nrange
	lw := re.low
	isMatch0 := (*[16]uint16)(s.isMatch[:16])
	litFast := &s.litFast
	pbMask := s.pbMask & 15
	pt := &probUpdateTable
	prev := src[pos-1]
	for pIdx := pos; pIdx < burstEnd; pIdx++ {
		posState := uint32(pIdx+posBias) & pbMask
		isMatchP := &isMatch0[posState]
		pr0 := uint32(*isMatchP)
		nr = (nr >> probBits) * pr0
		*isMatchP = uint16(pr0 + ((2048 - pr0) >> moveBits))
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		cur := uint32(src[pIdx])
		off := int(prev>>5) * litProbsPerState
		probs := (*[litProbsPerState]uint16)(litFast[off : off+litProbsPerState])
		prev = byte(cur)

		bit := (cur >> 7) & 1
		p := &probs[1]
		pr := uint32(*p)
		bound := (nr >> probBits) * pr
		negBit := uint32(0) - bit
		nrb := nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym := 2 | bit

		bit = (cur >> 6) & 1
		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		negBit = uint32(0) - bit
		nrb = nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit

		bit = (cur >> 5) & 1
		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		negBit = uint32(0) - bit
		nrb = nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit

		bit = (cur >> 4) & 1
		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		negBit = uint32(0) - bit
		nrb = nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit

		bit = (cur >> 3) & 1
		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		negBit = uint32(0) - bit
		nrb = nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit

		bit = (cur >> 2) & 1
		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		negBit = uint32(0) - bit
		nrb = nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit

		bit = (cur >> 1) & 1
		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		negBit = uint32(0) - bit
		nrb = nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
		sym = (sym << 1) | bit

		bit = cur & 1
		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		negBit = uint32(0) - bit
		nrb = nr - bound
		lw += uint64(bound & negBit)
		nr = bound ^ ((nrb ^ bound) & negBit)
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			re.nrange = nr << 8
			re.low = lw
			re.shiftLow()
			nr = re.nrange
			lw = re.low
		}
	}
	re.nrange = nr
	re.low = lw
}

func decodeLiteral(rd *rangeDecoder, s *lzmaState, prevByte, matchByte byte, pos int) (byte, error) {
	litState := ((uint32(pos) & s.lpMask) << s.lc) | (uint32(prevByte) >> (8 - s.lc))
	probs := s.litArray(litState)
	state := s.state & 0xf
	sym := uint32(1)
	if rd.pos+8 <= rd.end && rd.pos+8 <= len(rd.buf) {
		b8 := (*[8]byte)(rd.buf[rd.pos : rd.pos+8])
		off := 0
		nr := rd.nrange
		cd := rd.code
		if state < 7 {
			for range 8 {
				p := &probs[sym&0xff]
				pr := uint32(*p)
				bound := (nr >> probBits) * pr
				d := int64(cd) - int64(bound)
				m := uint32(d >> 63)
				nrb := nr - bound
				cd = uint32(d) + (bound & m)
				nr = nrb ^ ((nrb ^ bound) & m)
				bit := (^m) & 1
				*p = probUpdateTable[((pr<<1)|bit)&4095]
				if nr < rangeTop {
					nr <<= 8
					cd = (cd << 8) | uint32(b8[off&7])
					off++
				}
				sym = (sym << 1) | bit
			}
		} else {
			mb := uint32(matchByte)
			for {
				matchBit := (mb >> 7) & 1
				mb <<= 1
				p := &probs[((1+(matchBit&1))<<8)|(sym&0xff)]
				pr := uint32(*p)
				bound := (nr >> probBits) * pr
				d := int64(cd) - int64(bound)
				m := uint32(d >> 63)
				nrb := nr - bound
				cd = uint32(d) + (bound & m)
				nr = nrb ^ ((nrb ^ bound) & m)
				bit := (^m) & 1
				*p = probUpdateTable[((pr<<1)|bit)&4095]
				if nr < rangeTop {
					nr <<= 8
					cd = (cd << 8) | uint32(b8[off&7])
					off++
				}
				sym = (sym << 1) | bit
				if matchBit != bit || sym >= 0x100 {
					break
				}
			}
			for sym < 0x100 {
				p := &probs[sym&0xff]
				pr := uint32(*p)
				bound := (nr >> probBits) * pr
				d := int64(cd) - int64(bound)
				m := uint32(d >> 63)
				nrb := nr - bound
				cd = uint32(d) + (bound & m)
				nr = nrb ^ ((nrb ^ bound) & m)
				bit := (^m) & 1
				*p = probUpdateTable[((pr<<1)|bit)&4095]
				if nr < rangeTop {
					nr <<= 8
					cd = (cd << 8) | uint32(b8[off&7])
					off++
				}
				sym = (sym << 1) | bit
			}
		}
		rd.nrange = nr
		rd.code = cd
		rd.pos += off
		s.state = litUpdateState[state]
		return byte(sym), nil
	}

	if state >= 7 {
		mb := uint32(matchByte)
		for {
			matchBit := (mb >> 7) & 1
			mb <<= 1
			bit, err := rd.decodeBit(&probs[((1+(matchBit&1))<<8)|(sym&0xff)])
			if err != nil {
				return 0, err
			}
			sym = (sym << 1) | bit
			if matchBit != bit || sym >= 0x100 {
				break
			}
		}
	}
	for sym < 0x100 {
		bit, err := rd.decodeBit(&probs[sym&0xff])
		if err != nil {
			return 0, err
		}
		sym = (sym << 1) | bit
	}
	s.state = litUpdateState[state]
	return byte(sym), nil
}

func encodeSimpleMatch(re *rangeEncoder, s *lzmaState, distOffset uint32, length int, pos int) {
	state := s.state & 0xf
	posState := uint32(pos) & s.pbMask & 15
	re.encodeBit(&s.isMatch[(state<<4)|posState], 1)
	re.encodeBit(&s.isRep[state], 0)
	s.rep[3], s.rep[2], s.rep[1], s.rep[0] = s.rep[2], s.rep[1], s.rep[0], distOffset
	s.state = matchUpdateState[state]
	n := uint32(length - minMatchLen)
	encodeLen(re, &s.lenProb, n, posState)
	encodeDist(re, s, distOffset, n)
}

func encodeEOSMarker(re *rangeEncoder, s *lzmaState, pos int) {
	encodeSimpleMatch(re, s, 0xffffffff, minMatchLen, pos)
}

func encodeRepMatch(re *rangeEncoder, s *lzmaState, repIdx int, length int, pos int) {
	state := s.state & 0xf
	posState := uint32(pos) & s.pbMask & 15
	re.encodeBit(&s.isMatch[(state<<4)|posState], 1)
	re.encodeBit(&s.isRep[state], 1)
	if repIdx == 0 {
		re.encodeBit(&s.isRepG0[state], 0)
		if length == 1 {
			re.encodeBit(&s.isRepG0Long[(state<<4)|posState], 0)
			s.state = shortRepUpdateState[state]
			return
		}
		re.encodeBit(&s.isRepG0Long[(state<<4)|posState], 1)
	} else {
		re.encodeBit(&s.isRepG0[state], 1)
		dist := s.rep[repIdx]
		if repIdx == 1 {
			re.encodeBit(&s.isRepG1[state], 0)
			s.rep[1] = s.rep[0]
			s.rep[0] = dist
		} else {
			re.encodeBit(&s.isRepG1[state], 1)
			if repIdx == 2 {
				re.encodeBit(&s.isRepG2[state], 0)
			} else {
				re.encodeBit(&s.isRepG2[state], 1)
				s.rep[3] = s.rep[2]
			}
			s.rep[2] = s.rep[1]
			s.rep[1] = s.rep[0]
			s.rep[0] = dist
		}
	}
	s.state = repUpdateState[state]
	encodeLen(re, &s.repLenProb, uint32(length-minMatchLen), posState)
}

func decodeBitFast(p *uint16, nr, cd uint32, b64 *[64]byte, off int) (bit, rnr, rcd uint32, roff int) {
	pr := uint32(*p)
	bound := (nr >> probBits) * pr
	if cd < bound {
		nr = bound
		*p += uint16((2048 - pr) >> moveBits)
	} else {
		cd -= bound
		nr -= bound
		*p -= uint16(pr >> moveBits)
		bit = 1
	}
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	return bit, nr, cd, off
}

func decodeTree3Fast(probs *[8]uint16, nr, cd uint32, b64 *[64]byte, off int) (uint32, uint32, uint32, int) {
	m := uint32(1)
	var b uint32
	b, nr, cd, off = decodeBitFast(&probs[1], nr, cd, b64, off)
	m = (m << 1) | b
	b, nr, cd, off = decodeBitFast(&probs[m&7], nr, cd, b64, off)
	m = (m << 1) | b
	b, nr, cd, off = decodeBitFast(&probs[m&7], nr, cd, b64, off)
	m = (m << 1) | b
	return m - 8, nr, cd, off
}

func decodeTree6Fast(probs *[64]uint16, nr, cd uint32, b64 *[64]byte, off int) (uint32, uint32, uint32, int) {
	m := uint32(1)
	for range 6 {
		var b uint32
		b, nr, cd, off = decodeBitFast(&probs[m&63], nr, cd, b64, off)
		m = (m << 1) | b
	}
	return m - 64, nr, cd, off
}

func decodeTree8Fast(probs *[256]uint16, nr, cd uint32, b64 *[64]byte, off int) (uint32, uint32, uint32, int) {
	m := uint32(1)
	for range 8 {
		var b uint32
		b, nr, cd, off = decodeBitFast(&probs[m&255], nr, cd, b64, off)
		m = (m << 1) | b
	}
	return m - 256, nr, cd, off
}

func decodeLenFast(lp *lenProbs, posState uint32, nr, cd uint32, b64 *[64]byte, off int) (uint32, uint32, uint32, int) {
	var b uint32
	b, nr, cd, off = decodeBitFast(&lp.choice[0], nr, cd, b64, off)
	if b == 0 {
		return decodeTree3Fast(&lp.low[posState&15], nr, cd, b64, off)
	}
	b, nr, cd, off = decodeBitFast(&lp.choice[1], nr, cd, b64, off)
	if b == 0 {
		var v uint32
		v, nr, cd, off = decodeTree3Fast(&lp.mid[posState&15], nr, cd, b64, off)
		return v + 8, nr, cd, off
	}
	var v uint32
	v, nr, cd, off = decodeTree8Fast(&lp.high, nr, cd, b64, off)
	return v + 16, nr, cd, off
}

func decodeDistFast(s *lzmaState, lenOffset uint32, nr, cd uint32, b64 *[64]byte, off int) (uint32, uint32, uint32, int) {
	ls := lenOffset
	if ls > 3 {
		ls = 3
	}
	var posSlot uint32
	posSlot, nr, cd, off = decodeTree6Fast(&s.posSlot[ls&3], nr, cd, b64, off)
	if posSlot < 4 {
		return posSlot, nr, cd, off
	}
	b := (posSlot >> 1) - 1
	dist := (2 | (posSlot & 1)) << b
	if posSlot < 14 {
		probs := &s.posModel[posSlot-4]
		m := uint32(1)
		var u uint32
		for i := uint(0); i < uint(b); i++ {
			var bit uint32
			bit, nr, cd, off = decodeBitFast(&probs[m&31], nr, cd, b64, off)
			m = (m << 1) | bit
			u |= bit << i
		}
		return dist + u, nr, cd, off
	}
	var u uint32
	for range int(b - 4) {
		nr >>= 1
		cd -= nr
		t := 0 - (cd >> 31)
		cd += nr & t
		u = (u << 1) | ((t + 1) & 1)
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
	}
	dist += u << 4
	probs := &s.align
	m := uint32(1)
	var au uint32
	for i := uint(0); i < 4; i++ {
		var bit uint32
		bit, nr, cd, off = decodeBitFast(&probs[m&15], nr, cd, b64, off)
		m = (m << 1) | bit
		au |= bit << i
	}
	return dist + au, nr, cd, off
}

//go:noinline
func decodeLitMatchedFast(probs *[litProbsPerState]uint16, matchByte byte, nr, cd uint32, b64 *[64]byte, off int) (byte, uint32, uint32, int) {
	sym := uint32(1)
	mb := uint32(matchByte)
	for {
		matchBit := (mb >> 7) & 1
		mb <<= 1
		p := &probs[((1+(matchBit&1))<<8)|(sym&0xff)]
		pr := uint32(*p)
		bound := (nr >> probBits) * pr
		d := int64(cd) - int64(bound)
		m := uint32(d >> 63)
		nrb := nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit := (^m) & 1
		*p = probUpdateTable[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit
		if matchBit != bit || sym >= 0x100 {
			break
		}
	}
	for sym < 0x100 {
		p := &probs[sym&0xff]
		pr := uint32(*p)
		bound := (nr >> probBits) * pr
		d := int64(cd) - int64(bound)
		m := uint32(d >> 63)
		nrb := nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit := (^m) & 1
		*p = probUpdateTable[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit
	}
	return byte(sym), nr, cd, off
}

//go:noinline
func decodeLitUnmatchedFast(probs *[litProbsPerState]uint16, nr, cd uint32, b64 *[64]byte, off int) (byte, uint32, uint32, int) {
	pt := &probUpdateTable

	p := &probs[1]
	pr := uint32(*p)
	bound := (nr >> probBits) * pr
	d := int64(cd) - int64(bound)
	m := uint32(d >> 63)
	nrb := nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit := (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	sym := 2 | bit

	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	d = int64(cd) - int64(bound)
	m = uint32(d >> 63)
	nrb = nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit = (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	sym = (sym << 1) | bit

	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	d = int64(cd) - int64(bound)
	m = uint32(d >> 63)
	nrb = nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit = (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	sym = (sym << 1) | bit

	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	d = int64(cd) - int64(bound)
	m = uint32(d >> 63)
	nrb = nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit = (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	sym = (sym << 1) | bit

	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	d = int64(cd) - int64(bound)
	m = uint32(d >> 63)
	nrb = nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit = (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	sym = (sym << 1) | bit

	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	d = int64(cd) - int64(bound)
	m = uint32(d >> 63)
	nrb = nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit = (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	sym = (sym << 1) | bit

	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	d = int64(cd) - int64(bound)
	m = uint32(d >> 63)
	nrb = nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit = (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	sym = (sym << 1) | bit

	p = &probs[sym&0xff]
	pr = uint32(*p)
	bound = (nr >> probBits) * pr
	d = int64(cd) - int64(bound)
	m = uint32(d >> 63)
	nrb = nr - bound
	cd = uint32(d) + (bound & m)
	nr = nrb ^ ((nrb ^ bound) & m)
	bit = (^m) & 1
	*p = pt[((pr<<1)|bit)&4095]
	if nr < rangeTop {
		nr <<= 8
		cd = (cd << 8) | uint32(b64[off&63])
		off++
	}
	return byte((sym << 1) | bit), nr, cd, off
}

//go:noinline
func decodeLZMA1LitBurst0Scalar(
	s *lzmaState,
	dst []byte,
	outPos, endPos int,
	posBias int64,
	buf []byte,
	bpos, bend int,
	nr, cd uint32,
) (int, int, uint32, uint32) {
	if outPos <= 0 || outPos >= endPos || endPos > len(dst) || bend > len(buf) || bpos+64 > bend {
		return outPos, bpos, nr, cd
	}
	dst = dst[:endPos]
	buf = buf[:bend]
	isMatch0 := (*[16]uint16)(s.isMatch[:16])
	litFast := &s.litFast
	pbMask := s.pbMask & 15
	pt := &probUpdateTable
	prev := dst[outPos-1]
	b64 := (*[64]byte)(buf[bpos : bpos+64])
	off := 0

	for outPos < endPos {
		if off > 48 {
			bpos += off
			off = 0
			if bpos+64 > bend {
				break
			}
			b64 = (*[64]byte)(buf[bpos : bpos+64])
		}
		isMatchP := &isMatch0[uint32(posBias+int64(outPos))&pbMask]
		pr0 := uint32(*isMatchP)
		bound0 := (nr >> probBits) * pr0
		if cd >= bound0 {
			break
		}
		nr = bound0
		*isMatchP = uint16(pr0 + ((2048 - pr0) >> moveBits))
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}

		litOff := int(prev>>5) * litProbsPerState
		probs := (*[litProbsPerState]uint16)(litFast[litOff : litOff+litProbsPerState])

		p := &probs[1]
		pr := uint32(*p)
		bound := (nr >> probBits) * pr
		d := int64(cd) - int64(bound)
		m := uint32(d >> 63)
		nrb := nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit := (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym := 2 | bit

		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		d = int64(cd) - int64(bound)
		m = uint32(d >> 63)
		nrb = nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit = (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit

		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		d = int64(cd) - int64(bound)
		m = uint32(d >> 63)
		nrb = nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit = (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit

		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		d = int64(cd) - int64(bound)
		m = uint32(d >> 63)
		nrb = nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit = (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit

		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		d = int64(cd) - int64(bound)
		m = uint32(d >> 63)
		nrb = nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit = (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit

		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		d = int64(cd) - int64(bound)
		m = uint32(d >> 63)
		nrb = nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit = (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit

		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		d = int64(cd) - int64(bound)
		m = uint32(d >> 63)
		nrb = nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit = (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		sym = (sym << 1) | bit

		p = &probs[sym&0xff]
		pr = uint32(*p)
		bound = (nr >> probBits) * pr
		d = int64(cd) - int64(bound)
		m = uint32(d >> 63)
		nrb = nr - bound
		cd = uint32(d) + (bound & m)
		nr = nrb ^ ((nrb ^ bound) & m)
		bit = (^m) & 1
		*p = pt[((pr<<1)|bit)&4095]
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		prev = byte((sym << 1) | bit)
		dst[outPos] = prev
		outPos++
	}
	return outPos, bpos + off, nr, cd
}

//go:noinline
func decodeLZMA1MatchStep(
	s *lzmaState,
	dst []byte,
	outPos int,
	dictCap int,
	posBias int64,
	state uint32,
	posState uint32,
	nr uint32,
	cd uint32,
	b64 *[64]byte,
	off int,
) (newOut int, rnr, rcd uint32, roff int, eos bool, err error) {
	streamPos := posBias + int64(outPos)
	var b uint32
	b, nr, cd, off = decodeBitFast(&s.isRep[state&0xf], nr, cd, b64, off)
	var dist, ml int
	if b == 0 {
		var n, dOff uint32
		n, nr, cd, off = decodeLenFast(&s.lenProb, posState, nr, cd, b64, off)
		dOff, nr, cd, off = decodeDistFast(s, n, nr, cd, b64, off)
		if dOff == 0xffffffff {
			return outPos, nr, cd, off, true, nil
		}
		s.rep[3], s.rep[2], s.rep[1], s.rep[0] = s.rep[2], s.rep[1], s.rep[0], dOff
		s.state = matchUpdateState[state&0xf]
		dist = int(dOff) + 1
		ml = int(n) + minMatchLen
	} else {
		b, nr, cd, off = decodeBitFast(&s.isRepG0[state&0xf], nr, cd, b64, off)
		dOff := s.rep[0]
		if b == 0 {
			b, nr, cd, off = decodeBitFast(&s.isRepG0Long[((state&0xf)<<4)|(posState&15)], nr, cd, b64, off)
			if b == 0 {
				dist = int(dOff) + 1
				if dist <= 0 || int64(dist) > streamPos || dist > dictCap {
					return outPos, nr, cd, off, false, ErrCorruptStream
				}
				if dist <= outPos {
					dst[outPos] = dst[outPos-dist]
				} else {
					dst[outPos] = dst[outPos-dist+dictCap]
				}
				s.state = shortRepUpdateState[state&0xf]
				return outPos + 1, nr, cd, off, false, nil
			}
		} else {
			b, nr, cd, off = decodeBitFast(&s.isRepG1[state&0xf], nr, cd, b64, off)
			if b == 0 {
				dOff = s.rep[1]
			} else {
				b, nr, cd, off = decodeBitFast(&s.isRepG2[state&0xf], nr, cd, b64, off)
				if b == 0 {
					dOff = s.rep[2]
				} else {
					dOff = s.rep[3]
					s.rep[3] = s.rep[2]
				}
				s.rep[2] = s.rep[1]
			}
			s.rep[1] = s.rep[0]
			s.rep[0] = dOff
		}
		var n uint32
		n, nr, cd, off = decodeLenFast(&s.repLenProb, posState, nr, cd, b64, off)
		s.state = repUpdateState[state&0xf]
		dist = int(dOff) + 1
		ml = int(n) + minMatchLen
	}

	if dist <= 0 || int64(dist) > streamPos || dist > dictCap || outPos+ml > len(dst) {
		return outPos, nr, cd, off, false, ErrCorruptStream
	}
	if dist <= outPos {
		if dist >= ml {
			copy(dst[outPos:outPos+ml], dst[outPos-dist:outPos-dist+ml])
		} else if dist == 1 {
			v := dst[outPos-1]
			for k := range ml {
				dst[outPos+k] = v
			}
		} else {
			srcIdx := outPos - dist
			for k := range ml {
				dst[outPos+k] = dst[srcIdx+k]
			}
		}
	} else {
		srcIdx := outPos - dist + dictCap
		if srcIdx+ml <= dictCap && dist >= ml {
			copy(dst[outPos:outPos+ml], dst[srcIdx:srcIdx+ml])
		} else if dist == 1 {
			v := dst[dictCap-1]
			for k := range ml {
				dst[outPos+k] = v
			}
		} else {
			for k := range ml {
				dst[outPos+k] = dst[srcIdx]
				srcIdx++
				if srcIdx == dictCap {
					srcIdx = 0
				}
			}
		}
	}
	return outPos + ml, nr, cd, off, false, nil
}

//go:noinline
func decodeChunkMatchStep(
	s *lzmaState,
	dst []byte,
	dictStart int,
	outPos int,
	endPos int,
	state uint32,
	posState uint32,
	nr uint32,
	cd uint32,
	b64 *[64]byte,
	off int,
) (newOut int, rnr, rcd uint32, roff int, err error) {
	dictLen := outPos - dictStart
	var b uint32
	b, nr, cd, off = decodeBitFast(&s.isRep[state&0xf], nr, cd, b64, off)
	var dist, ml int
	if b == 0 {
		var n, dOff uint32
		n, nr, cd, off = decodeLenFast(&s.lenProb, posState, nr, cd, b64, off)
		dOff, nr, cd, off = decodeDistFast(s, n, nr, cd, b64, off)
		if dOff == 0xffffffff {
			return outPos, nr, cd, off, ErrCorruptStream
		}
		s.rep[3], s.rep[2], s.rep[1], s.rep[0] = s.rep[2], s.rep[1], s.rep[0], dOff
		s.state = matchUpdateState[state&0xf]
		dist = int(dOff) + 1
		ml = int(n) + minMatchLen
	} else {
		b, nr, cd, off = decodeBitFast(&s.isRepG0[state&0xf], nr, cd, b64, off)
		dOff := s.rep[0]
		if b == 0 {
			b, nr, cd, off = decodeBitFast(&s.isRepG0Long[((state&0xf)<<4)|(posState&15)], nr, cd, b64, off)
			if b == 0 {
				s.state = shortRepUpdateState[state&0xf]
				dist = int(dOff) + 1
				if dist <= 0 || dist > dictLen {
					return outPos, nr, cd, off, ErrCorruptStream
				}
				dst[outPos] = dst[outPos-dist]
				return outPos + 1, nr, cd, off, nil
			}
		} else {
			b, nr, cd, off = decodeBitFast(&s.isRepG1[state&0xf], nr, cd, b64, off)
			if b == 0 {
				dOff = s.rep[1]
			} else {
				b, nr, cd, off = decodeBitFast(&s.isRepG2[state&0xf], nr, cd, b64, off)
				if b == 0 {
					dOff = s.rep[2]
				} else {
					dOff = s.rep[3]
					s.rep[3] = s.rep[2]
				}
				s.rep[2] = s.rep[1]
			}
			s.rep[1] = s.rep[0]
			s.rep[0] = dOff
		}
		var n uint32
		n, nr, cd, off = decodeLenFast(&s.repLenProb, posState, nr, cd, b64, off)
		s.state = repUpdateState[state&0xf]
		dist = int(dOff) + 1
		ml = int(n) + minMatchLen
	}

	if dist <= 0 || dist > dictLen || outPos+ml > endPos {
		return outPos, nr, cd, off, ErrCorruptStream
	}
	if dist >= ml {
		copy(dst[outPos:outPos+ml], dst[outPos-dist:outPos-dist+ml])
	} else if dist == 1 {
		v := dst[outPos-1]
		fill := dst[outPos : outPos+ml]
		if ml >= 8 {
			v64 := uint64(v) * 0x0101010101010101
			k := 0
			for ; k+8 <= ml; k += 8 {
				binary.LittleEndian.PutUint64(fill[k:], v64)
			}
			for ; k < ml; k++ {
				fill[k] = v
			}
		} else {
			for k := range fill {
				fill[k] = v
			}
		}
	} else if dist == 4 && ml >= 8 {
		v64 := uint64(binary.LittleEndian.Uint32(dst[outPos-4:])) * 0x0000000100000001
		fill := dst[outPos : outPos+ml]
		k := 0
		for ; k+8 <= ml; k += 8 {
			binary.LittleEndian.PutUint64(fill[k:], v64)
		}
		for ; k < ml; k++ {
			fill[k] = dst[outPos-4+k]
		}
	} else if dist == 2 && ml >= 8 {
		v64 := uint64(binary.LittleEndian.Uint16(dst[outPos-2:])) * 0x0001000100010001
		fill := dst[outPos : outPos+ml]
		k := 0
		for ; k+8 <= ml; k += 8 {
			binary.LittleEndian.PutUint64(fill[k:], v64)
		}
		for ; k < ml; k++ {
			fill[k] = dst[outPos-2+k]
		}
	} else {
		// Exponential doubling copy: O(log(ml/dist)) non-overlapping AVX2 copy() calls.
		copied := dist
		copy(dst[outPos:outPos+copied], dst[outPos-dist:outPos])
		for copied < ml {
			n := min(copied, ml-copied)
			copy(dst[outPos+copied:outPos+copied+n], dst[outPos:outPos+n])
			copied += n
		}
	}
	return outPos + ml, nr, cd, off, nil
}

func decodeLZMA1FastLoop(
	rd *rangeDecoder,
	s *lzmaState,
	dst []byte,
	outPos int,
	endPos int,
	posBias int64,
	dictCap int,
) (int, bool, error) {
	if len(dst) <= maxMatchLen || outPos < 0 {
		return outPos, false, nil
	}
	if maxEnd := len(dst) - maxMatchLen; endPos > maxEnd {
		endPos = maxEnd
	}
	if outPos >= endPos {
		return outPos, false, nil
	}
	dst = dst[:len(dst)]
	buf := rd.buf
	bend := rd.end
	if bend > len(buf) {
		bend = len(buf)
	}
	nr := rd.nrange
	cd := rd.code
	bpos := rd.pos
	state := s.state & 0xf
	pbMask := s.pbMask & 15
	lc := s.lc
	lpMask := s.lpMask
	fastLC3 := lc == 3 && lpMask == 0 && s.litExtra == nil

	for outPos < endPos && bpos+64 <= bend {
		b64 := (*[64]byte)(buf[bpos : bpos+64])
		off := 0
		streamPos := posBias + int64(outPos)
		posState := uint32(streamPos) & pbMask

		isMatchP := &s.isMatch[(state<<4)|posState]
		pr0 := uint32(*isMatchP)
		bound0 := (nr >> probBits) * pr0
		if cd < bound0 {
			nr = bound0
			*isMatchP = uint16(pr0 + ((2048 - pr0) >> moveBits))
			if nr < rangeTop {
				nr <<= 8
				cd = (cd << 8) | uint32(b64[off&63])
				off++
			}
			var prevByte byte
			if outPos > 0 {
				prevByte = dst[outPos-1]
			} else if streamPos > 0 {
				prevByte = dst[dictCap-1]
			}
			var probs *[litProbsPerState]uint16
			if fastLC3 {
				litOff := int(prevByte>>5) * litProbsPerState
				probs = (*[litProbsPerState]uint16)(s.litFast[litOff : litOff+litProbsPerState])
			} else {
				litState := ((uint32(streamPos) & lpMask) << lc) | (uint32(prevByte) >> (8 - lc))
				probs = s.litArray(litState)
			}
			var lit byte
			if state < 7 {
				lit, nr, cd, off = decodeLitUnmatchedFast(probs, nr, cd, b64, off)
			} else {
				var matchByte byte
				d0 := int(s.rep[0]) + 1
				if d0 <= outPos {
					matchByte = dst[outPos-d0]
				} else if int64(d0) <= streamPos && d0 <= dictCap {
					matchByte = dst[outPos-d0+dictCap]
				}
				lit, nr, cd, off = decodeLitMatchedFast(probs, matchByte, nr, cd, b64, off)
			}
			dst[outPos] = lit
			outPos++
			state = litUpdateState[state&0xf]
			bpos += off
			if state == 0 && fastLC3 && outPos < endPos && bpos+64 <= bend {
				outPos, bpos, nr, cd = decodeLZMA1LitBurst0(s, dst, outPos, endPos, posBias, buf, bpos, bend, nr, cd)
			}
			continue
		}

		cd -= bound0
		nr -= bound0
		*isMatchP = uint16(pr0 - (pr0 >> moveBits))
		if nr < rangeTop {
			nr <<= 8
			cd = (cd << 8) | uint32(b64[off&63])
			off++
		}
		var eos bool
		var err error
		outPos, nr, cd, off, eos, err = decodeLZMA1MatchStep(s, dst, outPos, dictCap, posBias, state, posState, nr, cd, b64, off)
		state = s.state & 0xf
		bpos += off
		if err != nil || eos {
			rd.nrange = nr
			rd.code = cd
			rd.pos = bpos
			return outPos, eos, err
		}
	}
	s.state = state
	rd.nrange = nr
	rd.code = cd
	rd.pos = bpos
	return outPos, false, nil
}

// decodeChunkLinear decodes an LZMA compressed chunk of exact uncompressed size into dst[outPos:outPos+chunkSize].
// dst[:outPos] contains the preceding dictionary history (from dictStart).
func decodeChunkLinear(rd *rangeDecoder, s *lzmaState, dst []byte, dictStart, outPos, chunkSize int) error {
	endPos := outPos + chunkSize
	safeEndPos := min(endPos, len(dst)-maxMatchLen)
	if outPos >= 0 && outPos < safeEndPos && rd.pos+64 <= rd.end {
		dst = dst[:len(dst)]
		buf := rd.buf
		bend := min(rd.end, len(buf))
		nr := rd.nrange
		cd := rd.code
		bpos := rd.pos
		state := s.state & 0xf
		pbMask := s.pbMask & 15
		lc := s.lc
		lpMask := s.lpMask
		fastLC3 := lc == 3 && lpMask == 0 && s.litExtra == nil

		for outPos < safeEndPos && bpos+64 <= bend {
			b64 := (*[64]byte)(buf[bpos : bpos+64])
			off := 0
			posState := uint32(outPos) & pbMask

			isMatchP := &s.isMatch[(state<<4)|posState]
			pr0 := uint32(*isMatchP)
			bound0 := (nr >> probBits) * pr0
			if cd < bound0 {
				nr = bound0
				*isMatchP = uint16(pr0 + ((2048 - pr0) >> moveBits))
				if nr < rangeTop {
					nr <<= 8
					cd = (cd << 8) | uint32(b64[off&63])
					off++
				}
				var prevByte byte
				if outPos > 0 {
					prevByte = dst[outPos-1]
				}
				var probs *[litProbsPerState]uint16
				if fastLC3 {
					litOff := int(prevByte>>5) * litProbsPerState
					probs = (*[litProbsPerState]uint16)(s.litFast[litOff : litOff+litProbsPerState])
				} else {
					litState := ((uint32(outPos) & lpMask) << lc) | (uint32(prevByte) >> (8 - lc))
					probs = s.litArray(litState)
				}
				var lit byte
				if state < 7 {
					lit, nr, cd, off = decodeLitUnmatchedFast(probs, nr, cd, b64, off)
				} else {
					var matchByte byte
					if d0 := int(s.rep[0]) + 1; d0 <= outPos-dictStart {
						matchByte = dst[outPos-d0]
					}
					lit, nr, cd, off = decodeLitMatchedFast(probs, matchByte, nr, cd, b64, off)
				}
				dst[outPos] = lit
				outPos++
				state = litUpdateState[state&0xf]
				bpos += off
				if state == 0 && fastLC3 && outPos < safeEndPos && bpos+64 <= bend {
					outPos, bpos, nr, cd = decodeLZMA1LitBurst0(s, dst, outPos, safeEndPos, 0, buf, bpos, bend, nr, cd)
				}
				continue
			}

			cd -= bound0
			nr -= bound0
			*isMatchP = uint16(pr0 - (pr0 >> moveBits))
			if nr < rangeTop {
				nr <<= 8
				cd = (cd << 8) | uint32(b64[off&63])
				off++
			}
			var err error
			outPos, nr, cd, off, err = decodeChunkMatchStep(s, dst, dictStart, outPos, endPos, state, posState, nr, cd, b64, off)
			state = s.state & 0xf
			bpos += off
			if err != nil {
				rd.nrange = nr
				rd.code = cd
				rd.pos = bpos
				return err
			}
		}
		s.state = state
		rd.nrange = nr
		rd.code = cd
		rd.pos = bpos
	}

	for outPos < endPos {
		dictLen := outPos - dictStart
		posState := uint32(outPos) & s.pbMask
		state := s.state & 0xf
		b, err := rd.decodeBit(&s.isMatch[(state<<4)|posState])
		if err != nil {
			return err
		}
		if b == 0 {
			var prevByte, matchByte byte
			if outPos > 0 {
				prevByte = dst[outPos-1]
			}
			if state >= 7 {
				if d0 := int(s.rep[0]) + 1; d0 <= dictLen {
					matchByte = dst[outPos-d0]
				}
			}
			lit, err := decodeLiteral(rd, s, prevByte, matchByte, outPos)
			if err != nil {
				return err
			}
			dst[outPos] = lit
			outPos++
			continue
		}

		b, err = rd.decodeBit(&s.isRep[state])
		if err != nil {
			return err
		}
		var dist int
		var ml int
		if b == 0 {
			s.rep[3], s.rep[2], s.rep[1] = s.rep[2], s.rep[1], s.rep[0]
			s.state = matchUpdateState[state]
			n, err := decodeLen(rd, &s.lenProb, posState)
			if err != nil {
				return err
			}
			dOff, err := decodeDist(rd, s, n)
			if err != nil {
				return err
			}
			if dOff == 0xffffffff {
				return ErrCorruptStream
			}
			s.rep[0] = dOff
			dist = int(dOff) + 1
			ml = int(n) + minMatchLen
		} else {
			b, err = rd.decodeBit(&s.isRepG0[state])
			if err != nil {
				return err
			}
			dOff := s.rep[0]
			if b == 0 {
				b, err = rd.decodeBit(&s.isRepG0Long[(state<<4)|posState])
				if err != nil {
					return err
				}
				if b == 0 {
					s.state = shortRepUpdateState[state]
					dist = int(dOff) + 1
					if dist <= 0 || dist > dictLen {
						return ErrCorruptStream
					}
					dst[outPos] = dst[outPos-dist]
					outPos++
					continue
				}
			} else {
				b, err = rd.decodeBit(&s.isRepG1[state])
				if err != nil {
					return err
				}
				if b == 0 {
					dOff = s.rep[1]
				} else {
					b, err = rd.decodeBit(&s.isRepG2[state])
					if err != nil {
						return err
					}
					if b == 0 {
						dOff = s.rep[2]
					} else {
						dOff = s.rep[3]
						s.rep[3] = s.rep[2]
					}
					s.rep[2] = s.rep[1]
				}
				s.rep[1] = s.rep[0]
				s.rep[0] = dOff
			}
			n, err := decodeLen(rd, &s.repLenProb, posState)
			if err != nil {
				return err
			}
			s.state = repUpdateState[state]
			dist = int(dOff) + 1
			ml = int(n) + minMatchLen
		}

		if dist <= 0 || dist > dictLen || outPos+ml > endPos {
			return ErrCorruptStream
		}
		if dist >= ml {
			copy(dst[outPos:outPos+ml], dst[outPos-dist:outPos-dist+ml])
		} else if dist == 1 {
			v := dst[outPos-1]
			for k := range ml {
				dst[outPos+k] = v
			}
		} else {
			srcIdx := outPos - dist
			for k := range ml {
				dst[outPos+k] = dst[srcIdx+k]
			}
		}
		outPos += ml
	}
	if !rd.possiblyAtEnd() {
		return ErrCorruptStream
	}
	return nil
}

// Fast flat hash table with generation base to avoid zeroing 512 KiB/1 MiB between blocks.
type hashTableWithBase struct {
	ht   hashTable
	base uint32
}

type hashTable2WithBase struct {
	ht   hashTable2
	base uint32
}

var (
	htBasePool  = syncPoolHT()
	ht2BasePool = syncPoolHT2()
)

func getHT(needSpan int) *hashTableWithBase {
	h := htBasePool.Get().(*hashTableWithBase)
	if uint64(h.base)+uint64(needSpan)+16 >= 0xffffffff {
		clear(h.ht.t[:])
		h.base = 0
	}
	return h
}

func putHT(h *hashTableWithBase, usedSpan int) {
	if h != nil {
		h.base += uint32(usedSpan) + 1
		htBasePool.Put(h)
	}
}

func getHT2(needSpan int) *hashTable2WithBase {
	h := ht2BasePool.Get().(*hashTable2WithBase)
	if uint64(h.base)+uint64(needSpan)+16 >= 0xffffffff {
		clear(h.ht.t[:])
		h.base = 0
	}
	return h
}

func putHT2(h *hashTable2WithBase, usedSpan int) {
	if h != nil {
		h.base += uint32(usedSpan) + 1
		ht2BasePool.Put(h)
	}
}

// isLikelyIncompressible checks a sample after an expanding chunk to avoid wasting CPU on high-entropy blobs.
func isLikelyIncompressible(b []byte) bool {
	if len(b) < 2048 {
		return false
	}
	// Branchless 4x-unrolled 256-bit presence mask + hardware POPCNT.
	var seen [4]uint64
	s := b[:1024]
	for i := 0; i < 1024; i += 4 {
		v0, v1, v2, v3 := s[i], s[i+1], s[i+2], s[i+3]
		seen[v0>>6] |= uint64(1) << (v0 & 63)
		seen[v1>>6] |= uint64(1) << (v1 & 63)
		seen[v2>>6] |= uint64(1) << (v2 & 63)
		seen[v3>>6] |= uint64(1) << (v3 & 63)
	}
	distinct := bits.OnesCount64(seen[0]) + bits.OnesCount64(seen[1]) +
		bits.OnesCount64(seen[2]) + bits.OnesCount64(seen[3])
	if distinct < 236 {
		return false
	}
	// Check consecutive repeats or simple 4-byte periodicity across bounded sparse probes.
	limit := min(len(b), 4096)
	for i := 0; i+8 <= limit; i += 64 {
		v := binary.LittleEndian.Uint32(b[i:])
		if v == binary.LittleEndian.Uint32(b[i+4:]) {
			return false
		}
	}
	return true
}

// encodeFastRange runs fast LZMA symbol encoding on src[pos:end] until end, rangeLimit, or expandBail.
// posBias maps slice index pos to logical stream position (pos + posBias) for posState/litState.
// It returns the updated pos.
func encodeFastRange(
	re *rangeEncoder,
	s *lzmaState,
	ht *hashTableWithBase,
	src []byte,
	dictStart int,
	pos int,
	end int,
	posBias int,
	dictCap int,
	rangeLimit int,
	checkExpand bool,
	isFast bool,
) int {
	if end > len(src) {
		end = len(src)
	}
	src = src[:end]
	base := int(ht.base)
	table := &ht.ht.t
	chunkStart := pos
	litStreak := 0

	for pos < end {
		if re.upperBoundBytes() >= rangeLimit {
			break
		}
		if checkExpand {
			u := pos - chunkStart
			if u >= 8192 && u <= 65536 && len(re.buf)+16 > u {
				break
			}
		}

		dictLen := pos - dictStart
		if dictLen > dictCap {
			dictLen = dictCap
		}
		rem := end - pos
		maxML := maxMatchLen
		if rem < maxML {
			maxML = rem
		}
		streamPos := pos + posBias

		var prevByte byte
		if pos > dictStart {
			prevByte = src[pos-1]
		}
		var matchByte byte
		state := s.state & 0xf
		if state >= 7 {
			if d0 := int(s.rep[0]) + 1; d0 <= dictLen {
				matchByte = src[pos-d0]
			}
		}

		if litStreak >= 32 {
			stepMask := 3
			if litStreak >= 1024 {
				stepMask = 63
			} else if litStreak >= 384 {
				stepMask = 31
			} else if litStreak >= 192 {
				stepMask = 15
			} else if litStreak >= 96 {
				stepMask = 7
			}
			if (pos & stepMask) != 0 {
				if state == 0 && s.lc == 3 && s.lpMask == 0 && s.litExtra == nil && pos > dictStart &&
					re.upperBoundBytes()+160 < rangeLimit &&
					(!checkExpand || pos-chunkStart+64 < 8192 || pos-chunkStart > 65536) {
					burstEnd := min(end, (pos|stepMask)+1)
					if burstEnd > pos {
						encodeLitBurst0(re, s, src, pos, burstEnd, posBias)
						litStreak += burstEnd - pos
						pos = burstEnd
						continue
					}
				}
				encodeLiteral(re, s, src[pos], prevByte, matchByte, streamPos)
				pos++
				litStreak++
				continue
			}
		}

		// 1. Check rep[0..3] matches (highest bit savings per match length).
		bestRepIdx := -1
		bestRepLen := 0
		if dictLen > 0 && maxML >= 2 {
			cur0 := src[pos]
			cur1 := src[pos+1]
			repCount := 4
			if litStreak >= 32 {
				repCount = 1
			}
			for rIdx := range repCount {
				d := int(s.rep[rIdx]) + 1
				if d > dictLen {
					continue
				}
				ref := pos - d
				if src[ref] == cur0 && src[ref+1] == cur1 {
					ml := 2 + matchLen(src[ref+2:], src[pos+2:], maxML-2)
					if ml > bestRepLen {
						bestRepLen = ml
						bestRepIdx = rIdx
						if ml == maxML {
							break
						}
					}
				}
			}
		}

		// Immediate accept on very strong rep0/rep match.
		if bestRepLen >= 32 {
			if rem >= 4 && bestRepLen < 64 {
				v := binary.LittleEndian.Uint32(src[pos : pos+4])
				h := (v * hashMul) >> (32 - hashBits)
				table[h] = uint32(base + pos + 1)
			}
			encodeRepMatch(re, s, bestRepIdx, bestRepLen, streamPos)
			if rem >= 4 && !isFast {
				insEnd := min(pos+bestRepLen, min(pos+8, end-3))
				for p := pos + 1; p < insEnd; p++ {
					v := binary.LittleEndian.Uint32(src[p : p+4])
					h := (v * hashMul) >> (32 - hashBits)
					table[h] = uint32(base + p + 1)
				}
			}
			pos += bestRepLen
			litStreak = 0
			continue
		}

		// 2. Hash table lookup for new 4+ byte match.
		bestDist := 0
		bestLen := 0
		if rem >= 4 {
			v := binary.LittleEndian.Uint32(src[pos : pos+4])
			h := (v * hashMul) >> (32 - hashBits)
			cand := int(table[h]) - base - 1
			table[h] = uint32(base + pos + 1)
			if cand >= dictStart && cand < pos && pos-cand <= dictCap {
				if binary.LittleEndian.Uint32(src[cand:cand+4]) == v {
					bestLen = 4 + matchLen(src[cand+4:], src[pos+4:], maxML-4)
					bestDist = pos - cand
				}
			}
		}

		// Choose between repMatch and new distance match.
		useRep := false
		if bestRepLen >= 2 {
			if bestLen == 0 || bestRepLen+1 >= bestLen || (bestRepIdx == 0 && bestRepLen+2 >= bestLen) {
				useRep = true
			}
		}

		if useRep {
			encodeRepMatch(re, s, bestRepIdx, bestRepLen, streamPos)
			if rem >= 4 {
				if pos+1 < end-3 {
					v1 := binary.LittleEndian.Uint32(src[pos+1 : pos+5])
					table[(v1*hashMul)>>(32-hashBits)] = uint32(base + pos + 2)
				}
				if bestRepLen > 2 && pos+bestRepLen-1 < end-3 {
					v2 := binary.LittleEndian.Uint32(src[pos+bestRepLen-1 : pos+bestRepLen+3])
					table[(v2*hashMul)>>(32-hashBits)] = uint32(base + pos + bestRepLen)
				}
			}
			pos += bestRepLen
			litStreak = 0
			continue
		}

		if bestLen >= 4 {
			// For balanced mode (levels 4..6), do 1-step lazy matching when match is short.
			if !isFast && bestLen < 24 && pos+5 < end {
				vNext := binary.LittleEndian.Uint32(src[pos+1 : pos+5])
				hNext := (vNext * hashMul) >> (32 - hashBits)
				candNext := int(table[hNext]) - base - 1
				if candNext >= dictStart && candNext < pos+1 && (pos+1)-candNext <= dictCap {
					if binary.LittleEndian.Uint32(src[candNext:candNext+4]) == vNext {
						maxNext := min(maxMatchLen, end-(pos+1))
						nextML := 4 + matchLen(src[candNext+4:], src[pos+5:], maxNext-4)
						if nextML >= bestLen+2 {
							// Emit literal at pos and take better match at pos+1.
							encodeLiteral(re, s, src[pos], prevByte, matchByte, streamPos)
							pos++
							litStreak++
							continue
						}
					}
				}
			}

			encodeSimpleMatch(re, s, uint32(bestDist-1), bestLen, streamPos)
			if pos+1 < end-3 {
				v1 := binary.LittleEndian.Uint32(src[pos+1 : pos+5])
				table[(v1*hashMul)>>(32-hashBits)] = uint32(base + pos + 2)
			}
			if !isFast && bestLen > 2 {
				insEnd := min(pos+bestLen, min(pos+12, end-3))
				for p := pos + 2; p < insEnd; p++ {
					vp := binary.LittleEndian.Uint32(src[p : p+4])
					table[(vp*hashMul)>>(32-hashBits)] = uint32(base + p + 1)
				}
			}
			if bestLen > 2 && pos+bestLen-1 < end-3 {
				v2 := binary.LittleEndian.Uint32(src[pos+bestLen-1 : pos+bestLen+3])
				table[(v2*hashMul)>>(32-hashBits)] = uint32(base + pos + bestLen)
			}
			pos += bestLen
			litStreak = 0
			continue
		}

		// 3. No >= 4 match and no >= 2 rep: check 1-byte shortRep if rep[0] matches.
		if dictLen > 0 && litStreak < 32 {
			d0 := int(s.rep[0]) + 1
			if d0 <= dictLen && src[pos] == src[pos-d0] {
				encodeRepMatch(re, s, 0, 1, streamPos)
				pos++
				litStreak = 0
				continue
			}
		}

		// 4. Literal.
		encodeLiteral(re, s, src[pos], prevByte, matchByte, streamPos)
		pos++
		litStreak++
	}
	return pos
}

// Keep unused error import satisfied if needed in split files.
var _ = io.EOF
