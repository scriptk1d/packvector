// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bzip2

import (
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"sync"
	"sync/atomic"
)

const (
	bz2FileMagic      = 0x425a // "BZ"
	bz2BlockMagic     = uint64(0x314159265359)
	bz2EndMagic       = uint64(0x177245385090)
	bz2MaxBlock       = 900 * 1000
	bz2MaxSyms        = 258
	bz2MaxTrees       = 6
	bz2MaxCodeLen     = 20
	bz2MaxSelectors   = 32768
	bz2LutBits        = 10
	bz2LutSize        = 1 << bz2LutBits
	bz2MaxExpandBytes = 4 << 20
	bz2WindowSize     = 4 << 20
	bz2OutInitCap     = bz2MaxBlock + (64 << 10)
)

// StructuralError matches Go standard library compress/bzip2.StructuralError semantics.
type StructuralError string

func (s StructuralError) Error() string {
	return "bzip2 data invalid: " + string(s)
}

var (
	errNeedMoreInput = errors.New("bzip2: need more input")

	bz2MagicMask1 [256]uint8
	bz2MagicMask2 [256]uint8
	bz2MagicMask3 [256]uint8

	bz2CRCTab [8][256]uint32
)

func init() {
	const m = bz2BlockMagic
	for s := range uint(8) {
		bit := uint8(1 << s)
		bz2MagicMask1[byte(m>>(32+s))] |= bit
		bz2MagicMask2[byte(m>>(24+s))] |= bit
		bz2MagicMask3[byte(m>>(16+s))] |= bit
	}

	const poly = 0x04C11DB7
	for i := range 256 {
		crc := uint32(i) << 24
		for range 8 {
			if crc&0x80000000 != 0 {
				crc = (crc << 1) ^ poly
			} else {
				crc <<= 1
			}
		}
		bz2CRCTab[0][i] = crc
	}
	for k := 1; k < 8; k++ {
		for i := range 256 {
			t := bz2CRCTab[k-1][i]
			bz2CRCTab[k][i] = bz2CRCTab[0][byte(t>>24)] ^ (t << 8)
		}
	}
}

func updateBZ2CRC(val uint32, b []byte) uint32 {
	crc := ^val
	for len(b) >= 8 {
		one := crc ^ binary.BigEndian.Uint32(b[0:4])
		two := binary.BigEndian.Uint32(b[4:8])
		crc = bz2CRCTab[7][byte(one>>24)] ^
			bz2CRCTab[6][byte(one>>16)] ^
			bz2CRCTab[5][byte(one>>8)] ^
			bz2CRCTab[4][byte(one)] ^
			bz2CRCTab[3][byte(two>>24)] ^
			bz2CRCTab[2][byte(two>>16)] ^
			bz2CRCTab[1][byte(two>>8)] ^
			bz2CRCTab[0][byte(two)]
		b = b[8:]
	}
	for _, v := range b {
		crc = bz2CRCTab[0][byte(crc>>24)^v] ^ (crc << 8)
	}
	return ^crc
}

type bz2BitReader struct {
	data    []byte
	bytePos int
	bitBuf  uint64
	bitCnt  uint
	over    bool
}

func newBZ2BitReaderAt(data []byte, bitPos int64) bz2BitReader {
	bytePos := int(bitPos >> 3)
	bitOff := uint(bitPos & 7)
	br := bz2BitReader{
		data:    data,
		bytePos: bytePos,
	}
	if bitOff > 0 && bytePos < len(data) {
		br.bitBuf = uint64(data[bytePos]) << (56 + bitOff)
		br.bitCnt = 8 - bitOff
		br.bytePos++
	}
	return br
}

func (br *bz2BitReader) bitPos() int64 {
	return int64(br.bytePos)*8 - int64(br.bitCnt)
}

func (br *bz2BitReader) refill() {
	if br.bytePos+4 <= len(br.data) {
		if br.bitCnt <= 32 {
			br.bitBuf |= uint64(binary.BigEndian.Uint32(br.data[br.bytePos:])) << (32 - br.bitCnt)
			br.bytePos += 4
			br.bitCnt += 32
		}
		return
	}
	for br.bitCnt <= 56 && br.bytePos < len(br.data) {
		br.bitBuf |= uint64(br.data[br.bytePos]) << (56 - br.bitCnt)
		br.bytePos++
		br.bitCnt += 8
	}
}

func (br *bz2BitReader) readBits(n uint) uint32 {
	if br.bitCnt < n {
		br.refill()
		if br.bitCnt < n {
			br.over = true
			return 0
		}
	}
	v := uint32(br.bitBuf >> (64 - n))
	br.bitBuf <<= n
	br.bitCnt -= n
	return v
}

func (br *bz2BitReader) readBits64(n uint) uint64 {
	if n <= 32 {
		return uint64(br.readBits(n))
	}
	hi := uint64(br.readBits(32))
	lo := uint64(br.readBits(n - 32))
	return (hi << (n - 32)) | lo
}

func (br *bz2BitReader) readBit() bool {
	if br.bitCnt == 0 {
		br.refill()
		if br.bitCnt == 0 {
			br.over = true
			return false
		}
	}
	b := (br.bitBuf >> 63) != 0
	br.bitBuf <<= 1
	br.bitCnt--
	return b
}

type bz2HuffTree struct {
	lut    [bz2LutSize]uint32
	limit  [bz2MaxCodeLen + 2]int32
	base   [bz2MaxCodeLen + 2]int32
	perm   [bz2MaxSyms]uint16
	minLen uint8
	maxLen uint8
}

func (ht *bz2HuffTree) build(lengths []uint8) error {
	clear(ht.lut[:])
	clear(ht.limit[:])
	clear(ht.base[:])
	minLen := uint8(bz2MaxCodeLen)
	maxLen := uint8(0)
	for _, l := range lengths {
		if l > maxLen {
			maxLen = l
		}
		if l < minLen {
			minLen = l
		}
	}
	if minLen < 1 || maxLen > bz2MaxCodeLen || minLen > maxLen {
		return StructuralError("Huffman length out of range")
	}
	ht.minLen = minLen
	ht.maxLen = maxLen

	pp := 0
	for l := minLen; l <= maxLen; l++ {
		for sym, sl := range lengths {
			if sl == l {
				ht.perm[pp] = uint16(sym)
				pp++
			}
		}
	}

	for _, l := range lengths {
		ht.base[l+1]++
	}
	for i := 1; i < len(ht.base); i++ {
		ht.base[i] += ht.base[i-1]
	}

	var vec int32
	for l := minLen; l <= maxLen; l++ {
		count := ht.base[l+1] - ht.base[l]
		startVec := vec
		vec += count
		ht.limit[l] = vec - 1

		if l <= bz2LutBits && count > 0 {
			permIdx := ht.base[l]
			shift := bz2LutBits - l
			span := int32(1) << shift
			for k := int32(0); k < count; k++ {
				sym := ht.perm[permIdx+k]
				prefix := (startVec + k) << shift
				if prefix >= 0 && prefix+span <= bz2LutSize {
					entry := (uint32(sym) << 8) | uint32(l)
					for p := prefix; p < prefix+span; p++ {
						ht.lut[p] = entry
					}
				}
			}
		}
		vec <<= 1
	}
	for l := minLen + 1; l <= maxLen; l++ {
		ht.base[l] = ((ht.limit[l-1] + 1) << 1) - ht.base[l]
	}
	return nil
}

func (ht *bz2HuffTree) decodeSlow(br *bz2BitReader, numSyms int) (uint16, error) {
	if br.bitCnt < uint(ht.maxLen) {
		br.refill()
	}
	zn := ht.minLen
	if uint(zn) > br.bitCnt {
		br.over = true
		return 0, io.ErrUnexpectedEOF
	}
	zvec := int32(br.bitBuf >> (64 - uint(zn)))
	br.bitBuf <<= uint(zn)
	br.bitCnt -= uint(zn)
	for {
		if zn > ht.maxLen {
			return 0, StructuralError("invalid Huffman code")
		}
		if zvec <= ht.limit[zn] {
			break
		}
		zn++
		if br.bitCnt == 0 {
			br.refill()
			if br.bitCnt == 0 {
				br.over = true
				return 0, io.ErrUnexpectedEOF
			}
		}
		zvec = (zvec << 1) | int32(br.bitBuf>>63)
		br.bitBuf <<= 1
		br.bitCnt--
	}
	idx := zvec - ht.base[zn]
	if idx < 0 || int(idx) >= numSyms {
		return 0, StructuralError("Huffman symbol out of range")
	}
	return ht.perm[idx], nil
}

func (ht *bz2HuffTree) decode(br *bz2BitReader, numSyms int) (uint16, error) {
	if br.bitCnt < bz2LutBits {
		br.refill()
	}
	if br.bitCnt >= bz2LutBits {
		entry := ht.lut[br.bitBuf>>(64-bz2LutBits)]
		if entry != 0 {
			l := uint(entry & 0xff)
			br.bitBuf <<= l
			br.bitCnt -= l
			return uint16(entry >> 8), nil
		}
	}
	return ht.decodeSlow(br, numSyms)
}

var mtfWordMask = [8]uint64{
	0x00000000000000ff,
	0x000000000000ffff,
	0x0000000000ffffff,
	0x00000000ffffffff,
	0x000000ffffffffff,
	0x0000ffffffffffff,
	0x00ffffffffffffff,
	0xffffffffffffffff,
}

type bz2BlockDecoder struct {
	tt        [bz2MaxBlock]uint32
	c         [256]uint32
	trees     [bz2MaxTrees]bz2HuffTree
	selectors [bz2MaxSelectors]uint8
	lengths   [bz2MaxSyms]uint8
	symbols   [256]byte
	mtfWords  [32]uint64
}

var bz2BlockDecPool = sync.Pool{
	New: func() any {
		return &bz2BlockDecoder{}
	},
}

var bz2OutBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, bz2OutInitCap)
		return &b
	},
}

func getBZ2OutBuf() *[]byte {
	return bz2OutBufPool.Get().(*[]byte)
}

func putBZ2OutBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	if cap(*bp) > 4<<20 {
		return
	}
	*bp = (*bp)[:0]
	bz2OutBufPool.Put(bp)
}

type bz2RLEStream struct {
	tt          []uint32
	tPos        uint32
	used        int
	lastByte    int
	byteRepeats uint
	repeats     uint
	blockCRC    uint32
	wantCRC     uint32
}

func (s *bz2RLEStream) read(dst []byte) (int, bool) {
	n := 0
	for (s.repeats > 0 || s.used < len(s.tt)) && n < len(dst) {
		if s.repeats > 0 {
			dst[n] = byte(s.lastByte)
			n++
			s.repeats--
			if s.repeats == 0 {
				s.lastByte = -1
			}
			continue
		}
		entry := s.tt[s.tPos]
		b := byte(entry)
		s.tPos = entry >> 8
		s.used++
		if s.byteRepeats == 3 {
			s.repeats = uint(b)
			s.byteRepeats = 0
			continue
		}
		if s.lastByte == int(b) {
			s.byteRepeats++
		} else {
			s.byteRepeats = 0
		}
		s.lastByte = int(b)
		dst[n] = b
		n++
	}
	s.blockCRC = updateBZ2CRC(s.blockCRC, dst[:n])
	done := s.repeats == 0 && s.used >= len(s.tt)
	return n, done
}

type bz2DecodedBlock struct {
	startBitPos  int64
	endBitPos    int64
	preRLELen    int
	wantBlockCRC uint32
	outPtr       *[]byte
	data         []byte
	rleStream    *bz2RLEStream
	err          error
}

// decodeBlockAfterMagic decodes one bzip2 block starting immediately after the 48-bit blkMagic.
func decodeBlockAfterMagic(src []byte, bodyBitPos int64, maxBlock int, dec *bz2BlockDecoder, srcEOF bool) bz2DecodedBlock {
	res := bz2DecodedBlock{startBitPos: bodyBitPos - 48}
	br := newBZ2BitReaderAt(src, bodyBitPos)

	truncErr := func() error {
		if !srcEOF {
			return errNeedMoreInput
		}
		return io.ErrUnexpectedEOF
	}

	wantCRC := br.readBits(32)
	if br.over {
		res.err = truncErr()
		return res
	}
	res.wantBlockCRC = wantCRC

	if br.readBits(1) != 0 {
		res.err = StructuralError("deprecated randomized files")
		return res
	}
	origPtr := br.readBits(24)
	if br.over {
		res.err = truncErr()
		return res
	}

	symRangeBitmap := br.readBits(16)
	numSymbols := 0
	for sr := range uint(16) {
		if symRangeBitmap&(1<<(15-sr)) != 0 {
			bits16 := br.readBits(16)
			for s := range uint(16) {
				if bits16&(1<<(15-s)) != 0 {
					dec.symbols[numSymbols] = byte(sr*16 + s)
					numSymbols++
				}
			}
		}
	}
	if br.over {
		res.err = truncErr()
		return res
	}
	if numSymbols == 0 {
		res.err = StructuralError("no symbols in input")
		return res
	}

	numTrees := int(br.readBits(3))
	if br.over {
		res.err = truncErr()
		return res
	}
	if numTrees < 2 || numTrees > bz2MaxTrees {
		res.err = StructuralError("invalid number of Huffman trees")
		return res
	}

	numSelectors := int(br.readBits(15))
	if br.over {
		res.err = truncErr()
		return res
	}
	if numSelectors == 0 {
		res.err = StructuralError("no tree selectors given")
		return res
	}

	var mtfSel [bz2MaxTrees]uint8
	for i := range numTrees {
		mtfSel[i] = uint8(i)
	}
	for i := range numSelectors {
		c := 0
		for br.readBit() {
			c++
			if c >= numTrees {
				if br.over {
					res.err = truncErr()
					return res
				}
				res.err = StructuralError("tree index too large")
				return res
			}
		}
		if br.over {
			res.err = truncErr()
			return res
		}
		v := mtfSel[c]
		for j := c; j > 0; j-- {
			mtfSel[j] = mtfSel[j-1]
		}
		mtfSel[0] = v
		dec.selectors[i] = v
	}

	mtfWords := &dec.mtfWords
	clear(mtfWords[:])
	for i := range numSymbols {
		mtfWords[i>>3] |= uint64(dec.symbols[i]) << (uint(i&7) * 8)
	}
	totalSyms := numSymbols + 2
	eofSym := uint16(totalSyms - 1)

	for i := range numTrees {
		length := int(br.readBits(5))
		for j := range totalSyms {
			for {
				if br.over {
					res.err = truncErr()
					return res
				}
				if length < 1 || length > bz2MaxCodeLen {
					res.err = StructuralError("Huffman length out of range")
					return res
				}
				if !br.readBit() {
					break
				}
				if br.readBit() {
					length--
				} else {
					length++
				}
			}
			dec.lengths[j] = uint8(length)
		}
		if err := dec.trees[i].build(dec.lengths[:totalSyms]); err != nil {
			res.err = err
			return res
		}
	}

	clear(dec.c[:])
	bufIndex := 0
	repeat := 0
	repeatPower := 0
	m0 := mtfWords[0]

	selIdx := 0
	doneBlock := false
	for !doneBlock {
		if selIdx >= numSelectors {
			res.err = StructuralError("insufficient selector indices for number of symbols")
			return res
		}
		sel := int(dec.selectors[selIdx])
		if sel >= numTrees {
			res.err = StructuralError("tree selector out of range")
			return res
		}
		tree := &dec.trees[sel]
		selIdx++

		for range 50 {
			if br.bitCnt < bz2LutBits {
				br.refill()
			}
			var v uint16
			if br.bitCnt >= bz2LutBits {
				entry := tree.lut[br.bitBuf>>(64-bz2LutBits)]
				if entry != 0 {
					l := uint(entry & 0xff)
					br.bitBuf <<= l
					br.bitCnt -= l
					v = uint16(entry >> 8)
				} else {
					var err error
					v, err = tree.decodeSlow(&br, totalSyms)
					if err != nil {
						if br.over || errors.Is(err, io.ErrUnexpectedEOF) {
							res.err = truncErr()
						} else {
							res.err = err
						}
						return res
					}
				}
			} else {
				var err error
				v, err = tree.decodeSlow(&br, totalSyms)
				if err != nil {
					if br.over || errors.Is(err, io.ErrUnexpectedEOF) {
						res.err = truncErr()
					} else {
						res.err = err
					}
					return res
				}
			}

			if v < 2 {
				if repeat == 0 {
					repeatPower = 1
				}
				repeat += repeatPower << v
				repeatPower <<= 1
				if repeat > 2*1024*1024 {
					res.err = StructuralError("repeat count too large")
					return res
				}
				continue
			}

			if repeat > 0 {
				if repeat > maxBlock-bufIndex {
					res.err = StructuralError("repeats past end of block")
					return res
				}
				b := byte(m0)
				dec.c[b] += uint32(repeat)
				bv := uint32(b)
				dstTT := dec.tt[bufIndex : bufIndex+repeat]
				for k := range dstTT {
					dstTT[k] = bv
				}
				bufIndex += repeat
				repeat = 0
			}

			if v == eofSym {
				doneBlock = true
				break
			}

			idx := int(v - 1)
			var b byte
			if idx == 1 {
				b = byte(m0 >> 8)
				m0 = (m0 &^ 0xffff) | ((m0 & 0xff) << 8) | uint64(b)
			} else if idx < 8 {
				b = byte(m0 >> (uint(idx) * 8))
				mask := mtfWordMask[idx]
				m0 = (m0 &^ mask) | ((m0 << 8) & mask) | uint64(b)
			} else {
				w := idx >> 3
				s := uint(idx&7) * 8
				word := mtfWords[w]
				b = byte(word >> s)
				mask := mtfWordMask[idx&7]
				carry := byte(m0 >> 56)
				for k := 1; k < w; k++ {
					wk := mtfWords[k]
					nextCarry := byte(wk >> 56)
					mtfWords[k] = (wk << 8) | uint64(carry)
					carry = nextCarry
				}
				mtfWords[w] = (word &^ mask) | ((word << 8) & mask) | uint64(carry)
				m0 = (m0 << 8) | uint64(b)
			}

			if bufIndex >= maxBlock {
				res.err = StructuralError("data exceeds block size")
				return res
			}
			dec.tt[bufIndex] = uint32(b)
			dec.c[b]++
			bufIndex++
		}
	}

	if br.over {
		res.err = truncErr()
		return res
	}
	if int(origPtr) >= bufIndex {
		res.err = StructuralError("origPtr out of bounds")
		return res
	}

	res.endBitPos = br.bitPos()
	res.preRLELen = bufIndex

	// Inverse Burrows-Wheeler Transform.
	var sum uint32
	for i := range 256 {
		cnt := dec.c[i]
		dec.c[i] = sum
		sum += cnt
	}
	tt := dec.tt[:bufIndex]
	for i, v := range tt {
		b := v & 0xff
		pos := dec.c[b]
		dec.c[b] = pos + 1
		tt[pos] |= uint32(i) << 8
	}
	tPos := tt[origPtr] >> 8

	// RLE1 decode into pooled output slice, falling back to lazy RLE stream on huge expansions (> 4 MiB).
	outPtr := getBZ2OutBuf()
	out := (*outPtr)[:0]
	if cap(out) < bufIndex {
		out = make([]byte, 0, bufIndex+(64<<10))
	}
	fastCap := min(cap(out), bz2MaxExpandBytes)
	fastBuf := out[:fastCap]
	outPos := 0

	lastByte := -1
	byteRepeats := uint(0)
	used := 0
	for used < bufIndex {
		entry := tt[tPos]
		b := byte(entry)
		tPos = entry >> 8
		used++

		if byteRepeats == 3 {
			rep := int(b)
			byteRepeats = 0
			if rep > 0 {
				if outPos+rep > bz2MaxExpandBytes {
					out = fastBuf[:outPos]
					ttCopy := make([]uint32, bufIndex)
					copy(ttCopy, tt)
					res.rleStream = &bz2RLEStream{
						tt:          ttCopy,
						tPos:        tPos,
						used:        used,
						lastByte:    lastByte,
						byteRepeats: 0,
						repeats:     uint(rep),
						blockCRC:    updateBZ2CRC(0, out),
						wantCRC:     wantCRC,
					}
					*outPtr = out
					res.outPtr = outPtr
					res.data = out
					return res
				}
				lb := byte(lastByte)
				need := outPos + rep
				if need > fastCap {
					out = fastBuf[:outPos]
					newCap := min(max(cap(out)*2, need), bz2MaxExpandBytes)
					grown := make([]byte, outPos, newCap)
					copy(grown, out)
					fastCap = newCap
					fastBuf = grown[:fastCap]
				}
				fill := fastBuf[outPos:need]
				for k := range fill {
					fill[k] = lb
				}
				outPos = need
				lastByte = -1
			}
			continue
		}

		if lastByte == int(b) {
			byteRepeats++
		} else {
			byteRepeats = 0
		}
		lastByte = int(b)

		if outPos < fastCap {
			fastBuf[outPos] = b
			outPos++
			continue
		}
		if outPos+1 > bz2MaxExpandBytes {
			out = fastBuf[:outPos]
			ttCopy := make([]uint32, bufIndex)
			copy(ttCopy, tt)
			res.rleStream = &bz2RLEStream{
				tt:          ttCopy,
				tPos:        tPos,
				used:        used,
				lastByte:    lastByte,
				byteRepeats: byteRepeats,
				repeats:     0,
				blockCRC:    updateBZ2CRC(0, out),
				wantCRC:     wantCRC,
			}
			*outPtr = out
			res.outPtr = outPtr
			res.data = out
			return res
		}
		out = fastBuf[:outPos]
		newCap := min(max(cap(out)*2, outPos+1), bz2MaxExpandBytes)
		grown := make([]byte, outPos, newCap)
		copy(grown, out)
		fastCap = newCap
		fastBuf = grown[:fastCap]
		fastBuf[outPos] = b
		outPos++
	}
	out = fastBuf[:outPos]

	gotCRC := updateBZ2CRC(0, out)
	if gotCRC != wantCRC {
		*outPtr = out
		putBZ2OutBuf(outPtr)
		res.err = StructuralError("block checksum mismatch")
		return res
	}

	*outPtr = out
	res.outPtr = outPtr
	res.data = out
	return res
}

func scanBZ2BlockMagics(buf []byte, startBitPos int64) []int64 {
	return scanBZ2BlockMagicsInto(buf, startBitPos, nil)
}

func scanBZ2BlockMagicsInto(buf []byte, startBitPos int64, cands []int64) []int64 {
	if len(buf) < 6 {
		return cands[:0]
	}
	startByte := max(int(startBitPos>>3), 0)
	cands = cands[:0]

	limit := len(buf) - 8
	for i := startByte; i <= limit; i++ {
		m := bz2MagicMask1[buf[i+1]] & bz2MagicMask2[buf[i+2]]
		if m == 0 {
			continue
		}
		m &= bz2MagicMask3[buf[i+3]]
		if m == 0 {
			continue
		}
		w := binary.BigEndian.Uint64(buf[i : i+8])
		for m != 0 {
			s := bits.TrailingZeros8(m)
			m &= m - 1
			if (w<<uint(s))>>16 == bz2BlockMagic {
				bp := int64(i)*8 + int64(s)
				if bp >= startBitPos {
					cands = append(cands, bp)
				}
			}
		}
	}

	// Tail check for final 6..7 bytes at bit shifts where the 48-bit magic still fits inside buf.
	tailStart := max(startByte, len(buf)-7)
	for i := tailStart; i <= len(buf)-6; i++ {
		remBits := (len(buf) - i) * 8
		maxShift := min(7, remBits-48)
		for s := 0; s <= maxShift; s++ {
			bp := int64(i)*8 + int64(s)
			if bp < startBitPos {
				continue
			}
			var w uint64
			for k := range 7 {
				if i+k < len(buf) {
					w = (w << 8) | uint64(buf[i+k])
				} else {
					w <<= 8
				}
			}
			if ((w << (8 + uint(s))) >> 16) == bz2BlockMagic {
				cands = append(cands, bp)
			}
		}
	}

	return cands
}

type bz2WindowBuf struct {
	buf []byte
}

var bz2WindowPool = sync.Pool{
	New: func() any {
		return &bz2WindowBuf{buf: make([]byte, 2<<20)}
	},
}

type bz2Slot struct {
	bitPos int64
	res    bz2DecodedBlock
	done   chan struct{}
}

type bz2Batch struct {
	cands   []int64
	slots   []bz2Slot
	nextIdx atomic.Int32
	cursor  int
}

func (b *bz2Batch) ensureSlots(n int) {
	if cap(b.slots) < n {
		oldLen := len(b.slots)
		grown := make([]bz2Slot, n)
		copy(grown, b.slots[:oldLen])
		b.slots = grown
	} else if len(b.slots) < n {
		b.slots = b.slots[:n]
	}
	for i := range n {
		if b.slots[i].done == nil {
			b.slots[i].done = make(chan struct{}, 1)
		}
	}
}

var bz2BatchPool = sync.Pool{
	New: func() any {
		b := &bz2Batch{
			cands: make([]int64, 0, 16),
			slots: make([]bz2Slot, 16),
		}
		for i := range b.slots {
			b.slots[i].done = make(chan struct{}, 1)
		}
		return b
	},
}

func getBZ2Batch() *bz2Batch {
	return bz2BatchPool.Get().(*bz2Batch)
}

func putBZ2Batch(b *bz2Batch) {
	if b == nil {
		return
	}
	b.cands = b.cands[:0]
	for i := range b.slots {
		b.slots[i].res = bz2DecodedBlock{}
	}
	b.cursor = 0
	bz2BatchPool.Put(b)
}

type fastBzip2Reader struct {
	src     io.Reader
	ra      io.ReaderAt
	raSize  int64
	raOff   int64
	workers int

	winHolder *bz2WindowBuf
	win       []byte
	winLen    int
	srcEOF    bool
	readErr   error

	inited         bool
	streamBlockMax int
	fileCRC        uint32
	bitPos         int64

	seqDec *bz2BlockDecoder

	curOutPtr *[]byte
	curData   []byte
	curPos    int
	curRLE    *bz2RLEStream

	// Parallel batch state for current window.
	batch      *bz2Batch
	batchCount int
	batchWG    sync.WaitGroup
	batchStop  atomic.Bool

	eof    bool
	err    error
	closed bool
}

func newFastBzip2Reader(r io.Reader, concurrency int) *fastBzip2Reader {
	return &fastBzip2Reader{
		src:     r,
		workers: max(concurrency, 1),
	}
}

func newFastBzip2ReaderAt(ra io.ReaderAt, size int64, concurrency int) *fastBzip2Reader {
	return &fastBzip2Reader{
		ra:      ra,
		raSize:  size,
		workers: max(concurrency, 1),
	}
}

func (r *fastBzip2Reader) releaseCurOut() {
	if r.curOutPtr != nil {
		putBZ2OutBuf(r.curOutPtr)
		r.curOutPtr = nil
	}
	r.curData = nil
	r.curPos = 0
}

func (r *fastBzip2Reader) drainBatch() {
	if r.batch == nil {
		return
	}
	r.batchStop.Store(true)
	r.batchWG.Wait()
	for i := r.batch.cursor; i < r.batchCount; i++ {
		slot := &r.batch.slots[i]
		select {
		case <-slot.done:
			if slot.res.outPtr != nil {
				putBZ2OutBuf(slot.res.outPtr)
			}
			slot.res = bz2DecodedBlock{}
		default:
		}
	}
	putBZ2Batch(r.batch)
	r.batch = nil
	r.batchCount = 0
	r.batchStop.Store(false)
}

func (r *fastBzip2Reader) readIntoWindow() error {
	if r.ra != nil {
		avail := len(r.win) - r.winLen
		want := int(min(int64(avail), r.raSize-r.raOff))
		if want > 0 {
			n, err := io.ReadFull(io.NewSectionReader(r.ra, r.raOff, int64(want)), r.win[r.winLen:r.winLen+want])
			r.raOff += int64(n)
			r.winLen += n
			if r.raOff >= r.raSize {
				r.srcEOF = true
			}
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				r.readErr = err
				return err
			}
		} else if r.raOff >= r.raSize {
			r.srcEOF = true
		}
		return nil
	}
	for r.winLen < len(r.win) && !r.srcEOF {
		n, err := r.src.Read(r.win[r.winLen:])
		r.winLen += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.srcEOF = true
				break
			}
			r.readErr = err
			if r.winLen == 0 {
				return err
			}
			break
		}
		if n == 0 {
			r.srcEOF = true
			break
		}
	}
	return nil
}

func (r *fastBzip2Reader) shiftAndRefill() error {
	r.drainBatch()
	consumedByte := int(r.bitPos >> 3)
	if consumedByte > 0 && consumedByte <= r.winLen {
		rem := r.winLen - consumedByte
		if rem > 0 {
			copy(r.win[:rem], r.win[consumedByte:r.winLen])
		}
		r.winLen = rem
		r.bitPos -= int64(consumedByte) * 8
	}
	if r.srcEOF {
		return nil
	}
	if r.winLen == len(r.win) {
		if len(r.win) >= 16<<20 {
			return StructuralError("block exceeds maximum buffered size")
		}
		grown := make([]byte, len(r.win)*2)
		copy(grown, r.win[:r.winLen])
		r.win = grown
		if r.winHolder != nil {
			bz2WindowPool.Put(r.winHolder)
			r.winHolder = nil
		}
	}
	if err := r.readIntoWindow(); err != nil {
		return err
	}
	if r.workers > 1 {
		r.scheduleBatch()
	}
	return nil
}

func (r *fastBzip2Reader) scheduleBatch() {
	if r.workers <= 1 || r.winLen < 64 {
		return
	}
	b := getBZ2Batch()
	b.cands = scanBZ2BlockMagicsInto(r.win[:r.winLen], r.bitPos, b.cands[:0])
	count := len(b.cands)
	if count < 2 {
		putBZ2Batch(b)
		return
	}

	b.ensureSlots(count)
	for i, bp := range b.cands {
		slot := &b.slots[i]
		select {
		case <-slot.done:
		default:
		}
		slot.bitPos = bp
		slot.res = bz2DecodedBlock{}
	}
	b.nextIdx.Store(0)
	b.cursor = 0
	r.batch = b
	r.batchCount = count

	numWorkers := min(r.workers, count)
	snapshot := r.win[:r.winLen]
	eofFlag := r.srcEOF

	r.batchWG.Add(numWorkers)
	for range numWorkers {
		go func() {
			defer r.batchWG.Done()
			dec := bz2BlockDecPool.Get().(*bz2BlockDecoder)
			for {
				if r.batchStop.Load() {
					break
				}
				idx := int(b.nextIdx.Add(1) - 1)
				if idx >= count {
					break
				}
				slot := &b.slots[idx]
				slot.res = decodeBlockAfterMagic(snapshot, slot.bitPos+48, bz2MaxBlock, dec, eofFlag)
				slot.done <- struct{}{}
			}
			bz2BlockDecPool.Put(dec)
		}()
	}
}

func (r *fastBzip2Reader) initStream() error {
	r.inited = true
	if r.winHolder == nil {
		r.winHolder = bz2WindowPool.Get().(*bz2WindowBuf)
		r.win = r.winHolder.buf
	}
	if err := r.readIntoWindow(); err != nil {
		return err
	}
	if r.winLen < 4 {
		if r.readErr != nil {
			return r.readErr
		}
		if r.winLen >= 2 && (r.win[0] != 'B' || r.win[1] != 'Z') {
			return StructuralError("bad magic value")
		}
		if r.winLen >= 3 && r.win[2] != 'h' {
			return StructuralError("non-Huffman entropy encoding")
		}
		return io.ErrUnexpectedEOF
	}
	if r.win[0] != 'B' || r.win[1] != 'Z' {
		return StructuralError("bad magic value")
	}
	if r.win[2] != 'h' {
		return StructuralError("non-Huffman entropy encoding")
	}
	lvl := r.win[3]
	if lvl < '1' || lvl > '9' {
		return StructuralError("invalid compression level")
	}
	r.streamBlockMax = int(lvl-'0') * 100000
	r.fileCRC = 0
	r.bitPos = 32
	if r.workers > 1 {
		r.scheduleBatch()
	}
	return nil
}

func (r *fastBzip2Reader) nextBlock() error {
	for {
		availBits := int64(r.winLen)*8 - r.bitPos
		if availBits < 48 {
			if !r.srcEOF {
				if err := r.shiftAndRefill(); err != nil {
					return err
				}
				continue
			}
			if r.readErr != nil {
				return r.readErr
			}
			return io.ErrUnexpectedEOF
		}

		br := newBZ2BitReaderAt(r.win[:r.winLen], r.bitPos)
		magic := br.readBits64(48)

		switch magic {
		case bz2BlockMagic:
			var res bz2DecodedBlock
			gotBatch := false
			if b := r.batch; b != nil {
				for b.cursor < r.batchCount && b.slots[b.cursor].bitPos < r.bitPos {
					slot := &b.slots[b.cursor]
					<-slot.done
					if slot.res.outPtr != nil {
						putBZ2OutBuf(slot.res.outPtr)
					}
					slot.res = bz2DecodedBlock{}
					b.cursor++
				}
				if b.cursor < r.batchCount && b.slots[b.cursor].bitPos == r.bitPos {
					slot := &b.slots[b.cursor]
					<-slot.done
					res = slot.res
					slot.res = bz2DecodedBlock{}
					b.cursor++
					gotBatch = true
				}
			}
			if !gotBatch {
				if r.seqDec == nil {
					r.seqDec = bz2BlockDecPool.Get().(*bz2BlockDecoder)
				}
				res = decodeBlockAfterMagic(r.win[:r.winLen], r.bitPos+48, r.streamBlockMax, r.seqDec, r.srcEOF)
			}

			if errors.Is(res.err, errNeedMoreInput) {
				if res.outPtr != nil {
					putBZ2OutBuf(res.outPtr)
				}
				if !r.srcEOF {
					if err := r.shiftAndRefill(); err != nil {
						return err
					}
					continue
				}
				if r.readErr != nil {
					return r.readErr
				}
				return io.ErrUnexpectedEOF
			}
			if res.err != nil {
				if res.outPtr != nil {
					putBZ2OutBuf(res.outPtr)
				}
				return res.err
			}
			if res.preRLELen > r.streamBlockMax {
				if res.outPtr != nil {
					putBZ2OutBuf(res.outPtr)
				}
				return StructuralError("data exceeds block size")
			}

			r.fileCRC = (r.fileCRC<<1 | r.fileCRC>>31) ^ res.wantBlockCRC
			r.bitPos = res.endBitPos
			r.curOutPtr = res.outPtr
			r.curData = res.data
			r.curPos = 0
			r.curRLE = res.rleStream
			return nil

		case bz2EndMagic:
			if availBits < 80 {
				if !r.srcEOF {
					if err := r.shiftAndRefill(); err != nil {
						return err
					}
					continue
				}
				if r.readErr != nil {
					return r.readErr
				}
				return io.ErrUnexpectedEOF
			}
			wantFileCRC := br.readBits(32)
			if r.fileCRC != wantFileCRC {
				return StructuralError("file checksum mismatch")
			}

			nextByte := int((r.bitPos + 80 + 7) >> 3)
			r.bitPos = int64(nextByte) * 8
			if r.winLen-nextByte < 4 && !r.srcEOF {
				if err := r.shiftAndRefill(); err != nil {
					return err
				}
				nextByte = int(r.bitPos >> 3)
			}
			remBytes := r.winLen - nextByte
			if remBytes == 0 {
				if r.readErr != nil {
					return r.readErr
				}
				r.eof = true
				return io.EOF
			}
			if r.win[nextByte] != 'B' {
				return StructuralError("bad magic value in continuation file")
			}
			if remBytes < 2 {
				return io.ErrUnexpectedEOF
			}
			if r.win[nextByte+1] != 'Z' {
				return StructuralError("bad magic value in continuation file")
			}
			if remBytes < 3 {
				return io.ErrUnexpectedEOF
			}
			if r.win[nextByte+2] != 'h' {
				return StructuralError("non-Huffman entropy encoding")
			}
			if remBytes < 4 {
				return io.ErrUnexpectedEOF
			}
			lvl := r.win[nextByte+3]
			if lvl < '1' || lvl > '9' {
				return StructuralError("invalid compression level")
			}
			r.streamBlockMax = int(lvl-'0') * 100000
			r.fileCRC = 0
			r.bitPos = int64(nextByte+4) * 8

		default:
			return StructuralError("bad magic value found")
		}
	}
}

func (r *fastBzip2Reader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.eof {
		return 0, io.EOF
	}
	if !r.inited {
		if err := r.initStream(); err != nil {
			r.err = err
			return 0, err
		}
	}
	if len(p) == 0 {
		return 0, nil
	}

	total := 0
	for len(p) > 0 {
		if r.curPos < len(r.curData) {
			n := copy(p, r.curData[r.curPos:])
			r.curPos += n
			p = p[n:]
			total += n
			if r.curPos >= len(r.curData) {
				r.releaseCurOut()
			}
			continue
		}
		if r.curRLE != nil {
			n, done := r.curRLE.read(p)
			p = p[n:]
			total += n
			if done {
				if r.curRLE.blockCRC != r.curRLE.wantCRC {
					r.err = StructuralError("block checksum mismatch")
					return total, r.err
				}
				r.curRLE = nil
			}
			continue
		}
		if total > 0 {
			return total, nil
		}
		if err := r.nextBlock(); err != nil {
			if errors.Is(err, io.EOF) {
				r.eof = true
			} else {
				r.err = err
			}
			return total, err
		}
	}
	return total, nil
}

func (r *fastBzip2Reader) WriteTo(w io.Writer) (int64, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.eof {
		return 0, nil
	}
	if !r.inited {
		if err := r.initStream(); err != nil {
			r.err = err
			return 0, err
		}
	}

	var total int64
	var scratch []byte
	for {
		if r.curPos < len(r.curData) {
			rem := r.curData[r.curPos:]
			n, err := w.Write(rem)
			total += int64(n)
			r.curPos += n
			if err != nil {
				r.err = err
				return total, err
			}
			if n != len(rem) {
				r.err = io.ErrShortWrite
				return total, r.err
			}
			r.releaseCurOut()
			continue
		}
		if r.curRLE != nil {
			if scratch == nil {
				scratch = make([]byte, 64<<10)
			}
			n, done := r.curRLE.read(scratch)
			if n > 0 {
				wn, err := w.Write(scratch[:n])
				total += int64(wn)
				if err != nil {
					r.err = err
					return total, err
				}
				if wn != n {
					r.err = io.ErrShortWrite
					return total, r.err
				}
			}
			if done {
				if r.curRLE.blockCRC != r.curRLE.wantCRC {
					r.err = StructuralError("block checksum mismatch")
					return total, r.err
				}
				r.curRLE = nil
			}
			continue
		}
		if err := r.nextBlock(); err != nil {
			if errors.Is(err, io.EOF) {
				r.eof = true
				return total, nil
			}
			r.err = err
			return total, err
		}
	}
}

func (r *fastBzip2Reader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	r.drainBatch()
	r.releaseCurOut()
	r.curRLE = nil
	if r.seqDec != nil {
		bz2BlockDecPool.Put(r.seqDec)
		r.seqDec = nil
	}
	if r.winHolder != nil {
		bz2WindowPool.Put(r.winHolder)
		r.winHolder = nil
	}
	r.win = nil
	r.src = nil
	r.ra = nil
	return nil
}
