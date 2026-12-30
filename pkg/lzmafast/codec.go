// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"encoding/binary"
	"io"
	"math/bits"
)

func encodeLen(re *rangeEncoder, lp *lenProbs, n uint32, posState uint32) {
	if n < 8 {
		re.encodeBit(&lp.choice[0], 0)
		re.encodeTree(lp.low[posState][:], 3, n)
		return
	}
	re.encodeBit(&lp.choice[0], 1)
	if n < 16 {
		re.encodeBit(&lp.choice[1], 0)
		re.encodeTree(lp.mid[posState][:], 3, n-8)
		return
	}
	re.encodeBit(&lp.choice[1], 1)
	re.encodeTree(lp.high[:], 8, n-16)
}

func decodeLen(rd *rangeDecoder, lp *lenProbs, posState uint32) (uint32, error) {
	b, err := rd.decodeBit(&lp.choice[0])
	if err != nil {
		return 0, err
	}
	if b == 0 {
		return rd.decodeTree(lp.low[posState][:], 3)
	}
	b, err = rd.decodeBit(&lp.choice[1])
	if err != nil {
		return 0, err
	}
	if b == 0 {
		v, err := rd.decodeTree(lp.mid[posState][:], 3)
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

func encodeLiteral(re *rangeEncoder, s *lzmaState, b, prevByte, matchByte byte, pos int) {
	state := s.state
	posState := uint32(pos) & s.pbMask
	isMatchP := &s.isMatch[(state<<4)|posState]
	pr0 := uint32(*isMatchP)
	nr := re.nrange
	bound0 := (nr >> probBits) * pr0
	nr = bound0
	*isMatchP = uint16(pr0 + ((2048 - pr0) >> moveBits))
	if nr < rangeTop {
		re.nrange = nr << 8
		re.shiftLow()
		nr = re.nrange
	}

	litState := ((uint32(pos) & s.lpMask) << s.lc) | (uint32(prevByte) >> (8 - s.lc))
	probs := s.litSlice(litState)[:0x300]
	_ = probs[0x2ff]
	lw := re.low
	sym := uint32(1)
	v := uint32(b)
	if state >= 7 {
		m := uint32(matchByte)
		for {
			matchBit := (m >> 7) & 1
			m <<= 1
			bit := (v >> 7) & 1
			v <<= 1
			p := &probs[((1+matchBit)<<8)|sym]
			pr := uint32(*p)
			bound := (nr >> probBits) * pr
			if bit == 0 {
				nr = bound
				*p = uint16(pr + ((2048 - pr) >> moveBits))
			} else {
				lw += uint64(bound)
				nr -= bound
				*p = uint16(pr - (pr >> moveBits))
			}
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
	}
	for sym < 0x100 {
		bit := (v >> 7) & 1
		v <<= 1
		p := &probs[sym]
		pr := uint32(*p)
		bound := (nr >> probBits) * pr
		if bit == 0 {
			nr = bound
			*p = uint16(pr + ((2048 - pr) >> moveBits))
		} else {
			lw += uint64(bound)
			nr -= bound
			*p = uint16(pr - (pr >> moveBits))
		}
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
	s.state = litUpdateState[state]
}

func decodeLiteral(rd *rangeDecoder, s *lzmaState, prevByte, matchByte byte, pos int) (byte, error) {
	litState := ((uint32(pos) & s.lpMask) << s.lc) | (uint32(prevByte) >> (8 - s.lc))
	probs := s.litSlice(litState)[:0x300]
	_ = probs[0x2ff]
	sym := uint32(1)
	if rd.pos+8 <= rd.end && rd.pos+8 <= len(rd.buf) {
		buf := rd.buf
		bpos := rd.pos
		_ = buf[bpos+7]
		nr := rd.nrange
		cd := rd.code
		if s.state >= 7 {
			m := uint32(matchByte)
			for {
				matchBit := (m >> 7) & 1
				m <<= 1
				p := &probs[((1+matchBit)<<8)|sym]
				pr := uint32(*p)
				bound := (nr >> probBits) * pr
				var bit uint32
				if cd < bound {
					nr = bound
					*p = uint16(pr + ((2048 - pr) >> moveBits))
				} else {
					cd -= bound
					nr -= bound
					*p = uint16(pr - (pr >> moveBits))
					bit = 1
				}
				if nr < rangeTop {
					nr <<= 8
					cd = (cd << 8) | uint32(buf[bpos])
					bpos++
				}
				sym = (sym << 1) | bit
				if matchBit != bit || sym >= 0x100 {
					break
				}
			}
		}
		for sym < 0x100 {
			p := &probs[sym]
			pr := uint32(*p)
			bound := (nr >> probBits) * pr
			if cd < bound {
				nr = bound
				*p = uint16(pr + ((2048 - pr) >> moveBits))
				sym <<= 1
			} else {
				cd -= bound
				nr -= bound
				*p = uint16(pr - (pr >> moveBits))
				sym = (sym << 1) | 1
			}
			if nr < rangeTop {
				nr <<= 8
				cd = (cd << 8) | uint32(buf[bpos])
				bpos++
			}
		}
		rd.nrange = nr
		rd.code = cd
		rd.pos = bpos
		s.state = litUpdateState[s.state]
		return byte(sym - 0x100), nil
	}

	if s.state >= 7 {
		m := uint32(matchByte)
		for {
			matchBit := (m >> 7) & 1
			m <<= 1
			bit, err := rd.decodeBit(&probs[((1+matchBit)<<8)|sym])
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
		bit, err := rd.decodeBit(&probs[sym])
		if err != nil {
			return 0, err
		}
		sym = (sym << 1) | bit
	}
	s.state = litUpdateState[s.state]
	return byte(sym - 0x100), nil
}

func encodeSimpleMatch(re *rangeEncoder, s *lzmaState, distOffset uint32, length int, pos int) {
	state := s.state
	posState := uint32(pos) & s.pbMask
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
	state := s.state
	posState := uint32(pos) & s.pbMask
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

// decodeChunkLinear decodes an LZMA compressed chunk of exact uncompressed size into dst[outPos:outPos+chunkSize].
// dst[:outPos] contains the preceding dictionary history (from dictStart).
func decodeChunkLinear(rd *rangeDecoder, s *lzmaState, dst []byte, dictStart, outPos, chunkSize int) error {
	endPos := outPos + chunkSize
	for outPos < endPos {
		dictLen := outPos - dictStart
		posState := uint32(outPos) & s.pbMask
		state := s.state
		b, err := rd.decodeBit(&s.isMatch[(state<<4)|posState])
		if err != nil {
			return err
		}
		if b == 0 {
			var prevByte, matchByte byte
			if outPos > 0 {
				prevByte = dst[outPos-1]
			}
			d0 := int(s.rep[0]) + 1
			if d0 <= dictLen {
				matchByte = dst[outPos-d0]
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
	var seen [4]uint64
	distinct := 0
	for i := range 1024 {
		v := b[i]
		w := v >> 6
		bit := uint64(1) << (v & 63)
		if seen[w]&bit == 0 {
			seen[w] |= bit
			distinct++
		}
	}
	if distinct < 236 {
		return false
	}
	// Check consecutive repeats or simple 4-byte periodicity across sparse probes.
	for i := 0; i+8 <= len(b); i += 64 {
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
	base := int(ht.base)
	table := &ht.ht.t
	chunkStart := pos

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
		if d0 := int(s.rep[0]) + 1; d0 <= dictLen {
			matchByte = src[pos-d0]
		}

		// 1. Check rep[0..3] matches (highest bit savings per match length).
		bestRepIdx := -1
		bestRepLen := 0
		if dictLen > 0 && maxML >= 2 {
			for rIdx := range 4 {
				d := int(s.rep[rIdx]) + 1
				if d > dictLen {
					continue
				}
				ref := pos - d
				if src[ref] == src[pos] && src[ref+1] == src[pos+1] {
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
				v := binary.LittleEndian.Uint32(src[pos:])
				h := (v * hashMul) >> (32 - hashBits)
				table[h] = uint32(base + pos + 1)
			}
			encodeRepMatch(re, s, bestRepIdx, bestRepLen, streamPos)
			if rem >= 4 && !isFast {
				insEnd := min(pos+bestRepLen, min(pos+8, end-3))
				for p := pos + 1; p < insEnd; p++ {
					v := binary.LittleEndian.Uint32(src[p:])
					h := (v * hashMul) >> (32 - hashBits)
					table[h] = uint32(base + p + 1)
				}
			}
			pos += bestRepLen
			continue
		}

		// 2. Hash table lookup for new 4+ byte match.
		bestDist := 0
		bestLen := 0
		if rem >= 4 {
			v := binary.LittleEndian.Uint32(src[pos:])
			h := (v * hashMul) >> (32 - hashBits)
			cand := int(table[h]) - base - 1
			table[h] = uint32(base + pos + 1)
			if cand >= dictStart && cand < pos && pos-cand <= dictCap {
				if binary.LittleEndian.Uint32(src[cand:]) == v {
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
					v1 := binary.LittleEndian.Uint32(src[pos+1:])
					table[(v1*hashMul)>>(32-hashBits)] = uint32(base + pos + 2)
				}
				if bestRepLen > 2 && pos+bestRepLen-1 < end-3 {
					v2 := binary.LittleEndian.Uint32(src[pos+bestRepLen-1:])
					table[(v2*hashMul)>>(32-hashBits)] = uint32(base + pos + bestRepLen)
				}
			}
			pos += bestRepLen
			continue
		}

		if bestLen >= 4 {
			// For balanced mode (levels 4..6), do 1-step lazy matching when match is short.
			if !isFast && bestLen < 24 && pos+5 < end {
				vNext := binary.LittleEndian.Uint32(src[pos+1:])
				hNext := (vNext * hashMul) >> (32 - hashBits)
				candNext := int(table[hNext]) - base - 1
				if candNext >= dictStart && candNext < pos+1 && (pos+1)-candNext <= dictCap {
					if binary.LittleEndian.Uint32(src[candNext:]) == vNext {
						maxNext := min(maxMatchLen, end-(pos+1))
						nextML := 4 + matchLen(src[candNext+4:], src[pos+5:], maxNext-4)
						if nextML >= bestLen+2 {
							// Emit literal at pos and take better match at pos+1.
							encodeLiteral(re, s, src[pos], prevByte, matchByte, streamPos)
							pos++
							continue
						}
					}
				}
			}

			encodeSimpleMatch(re, s, uint32(bestDist-1), bestLen, streamPos)
			if pos+1 < end-3 {
				v1 := binary.LittleEndian.Uint32(src[pos+1:])
				table[(v1*hashMul)>>(32-hashBits)] = uint32(base + pos + 2)
			}
			if !isFast && bestLen > 2 {
				insEnd := min(pos+bestLen, min(pos+12, end-3))
				for p := pos + 2; p < insEnd; p++ {
					vp := binary.LittleEndian.Uint32(src[p:])
					table[(vp*hashMul)>>(32-hashBits)] = uint32(base + p + 1)
				}
			}
			if bestLen > 2 && pos+bestLen-1 < end-3 {
				v2 := binary.LittleEndian.Uint32(src[pos+bestLen-1:])
				table[(v2*hashMul)>>(32-hashBits)] = uint32(base + pos + bestLen)
			}
			pos += bestLen
			continue
		}

		// 3. No >= 4 match and no >= 2 rep: check 1-byte shortRep if rep[0] matches.
		if dictLen > 0 {
			d0 := int(s.rep[0]) + 1
			if d0 <= dictLen && src[pos] == src[pos-d0] {
				encodeRepMatch(re, s, 0, 1, streamPos)
				pos++
				continue
			}
		}

		// 4. Literal.
		encodeLiteral(re, s, src[pos], prevByte, matchByte, streamPos)
		pos++
	}
	return pos
}

// Keep unused error import satisfied if needed in split files.
var _ = io.EOF
