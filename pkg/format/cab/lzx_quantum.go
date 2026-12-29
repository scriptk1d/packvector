// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cab

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

var (
	errInvalidCABLZX     = errors.New("cab/lzx: corrupt compressed stream")
	errInvalidCABQuantum = errors.New("cab/quantum: corrupt compressed stream")
)

// ---------------------------------------------------------------------------
// Microsoft CAB LZX Decompressor (windowBits 15..21, E8 Intel Translation)
// ---------------------------------------------------------------------------

var cabLZXPositionBase [52]uint32
var cabLZXExtraBits [52]uint8

func init() {
	var base uint32
	for i := range 52 {
		cabLZXPositionBase[i] = base
		var eb uint8
		if i >= 4 && i < 36 {
			eb = uint8((i / 2) - 1)
		} else if i >= 36 {
			eb = 17
		}
		cabLZXExtraBits[i] = eb
		base += 1 << eb
	}
}

func cabLZXNumSlots(windowBits int) int {
	switch windowBits {
	case 15:
		return 30
	case 16:
		return 32
	case 17:
		return 34
	case 18:
		return 36
	case 19:
		return 38
	case 20:
		return 42
	case 21:
		return 50
	default:
		if windowBits < 15 {
			return 30
		}
		return 50
	}
}

type cabHuffDecoder struct {
	maxBits  int
	tableSym []uint16
	tableLen []uint8
}

func buildCABCanonicalHuffman(lengths []uint8, maxBits int) (*cabHuffDecoder, error) {
	var counts [17]int
	maxSeen := 0
	for _, l := range lengths {
		if int(l) > maxBits || int(l) >= len(counts) {
			return nil, fmt.Errorf("cab: code length %d exceeds %d", l, maxBits)
		}
		if l > 0 {
			counts[l]++
			if int(l) > maxSeen {
				maxSeen = int(l)
			}
		}
	}
	if maxSeen == 0 {
		maxSeen = 1
	}

	tblSize := 1 << uint(maxSeen)
	tableSym := make([]uint16, tblSize)
	tableLen := make([]uint8, tblSize)

	code := 0
	nextCode := make([]int, maxSeen+1)
	for bits := 1; bits <= maxSeen; bits++ {
		code = (code + counts[bits-1]) << 1
		if code+counts[bits] > (1 << uint(bits)) {
			return nil, errors.New("cab: over-subscribed huffman code lengths")
		}
		nextCode[bits] = code
	}

	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		c := nextCode[l]
		nextCode[l]++
		shift := maxSeen - int(l)
		start := c << uint(shift)
		fill := 1 << uint(shift)
		if start+fill > tblSize {
			return nil, errors.New("cab: invalid huffman code range")
		}
		for k := range fill {
			tableSym[start+k] = uint16(sym)
			tableLen[start+k] = l
		}
	}

	return &cabHuffDecoder{
		maxBits:  maxSeen,
		tableSym: tableSym,
		tableLen: tableLen,
	}, nil
}

type cabLZXBitReader struct {
	src    []byte
	pos    int
	bitBuf uint32
	bits   int
}

func newCABLZXBitReader(src []byte) *cabLZXBitReader {
	br := &cabLZXBitReader{src: src}
	br.loadWord()
	br.loadWord()
	return br
}

func (r *cabLZXBitReader) loadWord() bool {
	if r.pos+1 < len(r.src) {
		w := uint32(binary.LittleEndian.Uint16(r.src[r.pos : r.pos+2]))
		r.pos += 2
		r.bitBuf |= w << uint(16-r.bits)
		r.bits += 16
		return true
	}
	if r.pos < len(r.src) {
		w := uint32(r.src[r.pos])
		r.pos++
		r.bitBuf |= w << uint(16-r.bits)
		r.bits += 16
		return true
	}
	return false
}

func (r *cabLZXBitReader) ensure(n int) bool {
	for r.bits < n {
		if !r.loadWord() {
			return r.bits >= n
		}
	}
	return true
}

func (r *cabLZXBitReader) peek(n int) uint32 {
	if n == 0 {
		return 0
	}
	return r.bitBuf >> uint(32-n)
}

func (r *cabLZXBitReader) skip(n int) {
	r.bitBuf <<= uint(n)
	r.bits -= n
	for r.bits < 16 {
		if !r.loadWord() {
			break
		}
	}
}

func (r *cabLZXBitReader) readBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if !r.ensure(n) {
		return 0, errInvalidCABLZX
	}
	v := r.bitBuf >> uint(32-n)
	r.skip(n)
	return v, nil
}

func (r *cabLZXBitReader) alignForUncompressed() {
	rem := r.bits & 15
	if rem > 0 {
		r.bitBuf <<= uint(rem)
		r.bits -= rem
	}
	// Rewind any whole buffered 16-bit lookahead words back into raw src offset.
	unreadBytes := (r.bits / 8)
	if unreadBytes > 0 && r.pos >= unreadBytes {
		r.pos -= unreadBytes
	}
	r.bits = 0
	r.bitBuf = 0
}

func (r *cabLZXBitReader) refillAfterRaw() {
	r.bits = 0
	r.bitBuf = 0
	r.loadWord()
	r.loadWord()
}

func (r *cabLZXBitReader) readRawByte() (byte, error) {
	if r.pos >= len(r.src) {
		return 0, errInvalidCABLZX
	}
	b := r.src[r.pos]
	r.pos++
	return b, nil
}

func (r *cabLZXBitReader) readRawUint32() (uint32, error) {
	if r.pos+4 > len(r.src) {
		return 0, errInvalidCABLZX
	}
	v := binary.LittleEndian.Uint32(r.src[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (h *cabHuffDecoder) decode(br *cabLZXBitReader) (int, error) {
	if !br.ensure(1) {
		return 0, errInvalidCABLZX
	}
	idx := br.peek(h.maxBits)
	l := int(h.tableLen[idx])
	if l == 0 || br.bits < l {
		return 0, errInvalidCABLZX
	}
	sym := int(h.tableSym[idx])
	br.skip(l)
	return sym, nil
}

func readCABLZXLengthTable(br *cabLZXBitReader, lengths []uint8, start, end int) error {
	var preLens [20]uint8
	for i := range 20 {
		v, err := br.readBits(4)
		if err != nil {
			return err
		}
		preLens[i] = uint8(v)
	}
	preDec, err := buildCABCanonicalHuffman(preLens[:], 15)
	if err != nil {
		return errInvalidCABLZX
	}
	for i := start; i < end; {
		sym, err := preDec.decode(br)
		if err != nil {
			return err
		}
		switch {
		case sym <= 16:
			lengths[i] = uint8((int(lengths[i]) - sym + 17) % 17)
			i++
		case sym == 17:
			cnt, err := br.readBits(4)
			if err != nil {
				return err
			}
			run := min(int(cnt)+4, end-i)
			for range run {
				lengths[i] = 0
				i++
			}
		case sym == 18:
			cnt, err := br.readBits(5)
			if err != nil {
				return err
			}
			run := min(int(cnt)+20, end-i)
			for range run {
				lengths[i] = 0
				i++
			}
		case sym == 19:
			same, err := br.readBits(1)
			if err != nil {
				return err
			}
			repSym, err := preDec.decode(br)
			if err != nil || repSym > 16 {
				return errInvalidCABLZX
			}
			val := uint8((int(lengths[i]) - repSym + 17) % 17)
			run := min(int(same)+4, end-i)
			for range run {
				lengths[i] = val
				i++
			}
		default:
			return errInvalidCABLZX
		}
	}
	return nil
}

// decompressCABLZXFolder decodes a concatenated MS-CAB LZX folder bitstream.
func decompressCABLZXFolder(src []byte, uncompSize, windowBits int) ([]byte, error) {
	if uncompSize == 0 {
		return nil, nil
	}
	if windowBits < 15 || windowBits > 21 {
		windowBits = 15
	}
	numSlots := cabLZXNumSlots(windowBits)
	mainTreeSize := 256 + 8*numSlots
	windowSize := 1 << uint(windowBits)
	window := make([]byte, windowSize)
	winPos := 0

	mainLens := make([]uint8, mainTreeSize)
	lenLens := make([]uint8, 249)
	alignedLens := make([]uint8, 8)
	r0, r1, r2 := uint32(1), uint32(1), uint32(1)

	br := newCABLZXBitReader(src)
	intelFlag, err := br.readBits(1)
	if err != nil {
		return nil, err
	}
	var intelFileSize uint32
	if intelFlag == 1 {
		hi, err := br.readBits(16)
		if err != nil {
			return nil, err
		}
		lo, err := br.readBits(16)
		if err != nil {
			return nil, err
		}
		intelFileSize = (hi << 16) | lo
	}

	out := make([]byte, 0, uncompSize)
	frameSize := 32768
	framePos := 0
	var frameBuf [32768]byte
	intelCurPos := uint32(0)

	flushFrame := func() {
		if framePos == 0 {
			return
		}
		if intelFileSize > 0 && intelCurPos < intelFileSize && framePos > 10 && intelCurPos < 0x40000000 {
			limit := framePos - 10
			for p := 0; p <= limit; {
				if frameBuf[p] != 0xE8 {
					p++
					continue
				}
				absOff := int32(binary.LittleEndian.Uint32(frameBuf[p+1 : p+5]))
				cur := int32(intelCurPos) + int32(p)
				if absOff >= -cur && absOff < int32(intelFileSize) {
					var rel int32
					if absOff >= 0 {
						rel = absOff - cur
					} else {
						rel = absOff + int32(intelFileSize)
					}
					binary.LittleEndian.PutUint32(frameBuf[p+1:p+5], uint32(rel))
				}
				p += 5
			}
		}
		take := min(framePos, uncompSize-len(out))
		out = append(out, frameBuf[:take]...)
		intelCurPos += uint32(framePos)
		framePos = 0
	}

	emitByte := func(b byte) {
		window[winPos] = b
		winPos = (winPos + 1) & (windowSize - 1)
		frameBuf[framePos] = b
		framePos++
		if framePos == frameSize {
			flushFrame()
		}
	}

	for len(out)+framePos < uncompSize {
		blkType, err := br.readBits(3)
		if err != nil {
			return nil, err
		}
		hi, err := br.readBits(16)
		if err != nil {
			return nil, err
		}
		lo, err := br.readBits(8)
		if err != nil {
			return nil, err
		}
		blkSize := int((hi << 8) | lo)
		if blkSize == 0 {
			break
		}

		if blkType == 3 {
			br.alignForUncompressed()
			r0, err = br.readRawUint32()
			if err != nil {
				return nil, err
			}
			r1, err = br.readRawUint32()
			if err != nil {
				return nil, err
			}
			r2, err = br.readRawUint32()
			if err != nil {
				return nil, err
			}
			for range blkSize {
				b, rErr := br.readRawByte()
				if rErr != nil {
					return nil, rErr
				}
				if len(out)+framePos < uncompSize {
					emitByte(b)
				}
			}
			if blkSize&1 != 0 {
				_, _ = br.readRawByte()
			}
			br.refillAfterRaw()
			continue
		}

		if blkType != 1 && blkType != 2 {
			return nil, errInvalidCABLZX
		}

		var alignedDec *cabHuffDecoder
		if blkType == 2 {
			for i := range 8 {
				v, rErr := br.readBits(3)
				if rErr != nil {
					return nil, rErr
				}
				alignedLens[i] = uint8(v)
			}
			alignedDec, err = buildCABCanonicalHuffman(alignedLens, 7)
			if err != nil {
				return nil, errInvalidCABLZX
			}
		}

		if err := readCABLZXLengthTable(br, mainLens, 0, 256); err != nil {
			return nil, err
		}
		if err := readCABLZXLengthTable(br, mainLens, 256, mainTreeSize); err != nil {
			return nil, err
		}
		mainDec, err := buildCABCanonicalHuffman(mainLens, 16)
		if err != nil {
			return nil, errInvalidCABLZX
		}

		if err := readCABLZXLengthTable(br, lenLens, 0, 249); err != nil {
			return nil, err
		}
		lenDec, err := buildCABCanonicalHuffman(lenLens, 16)
		if err != nil {
			return nil, errInvalidCABLZX
		}

		rem := blkSize
		for rem > 0 && len(out)+framePos < uncompSize {
			sym, err := mainDec.decode(br)
			if err != nil {
				return nil, err
			}
			if sym < 256 {
				emitByte(byte(sym))
				rem--
				continue
			}

			sym -= 256
			posSlot := sym >> 3
			lenHdr := sym & 7
			matchLen := lenHdr
			if lenHdr == 7 {
				extraLen, err := lenDec.decode(br)
				if err != nil {
					return nil, err
				}
				matchLen += extraLen
			}
			matchLen += 2

			var matchOff uint32
			switch posSlot {
			case 0:
				matchOff = r0
			case 1:
				matchOff = r1
				r1 = r0
				r0 = matchOff
			case 2:
				matchOff = r2
				r2 = r0
				r0 = matchOff
			default:
				if posSlot >= len(cabLZXExtraBits) {
					return nil, errInvalidCABLZX
				}
				eb := int(cabLZXExtraBits[posSlot])
				baseOff := cabLZXPositionBase[posSlot]
				var extra uint32
				if blkType == 2 && eb >= 3 {
					verbatimBits := eb - 3
					if verbatimBits > 0 {
						v, err := br.readBits(verbatimBits)
						if err != nil {
							return nil, err
						}
						extra = v << 3
					}
					alignedSym, err := alignedDec.decode(br)
					if err != nil {
						return nil, err
					}
					extra += uint32(alignedSym)
				} else if eb > 0 {
					v, err := br.readBits(eb)
					if err != nil {
						return nil, err
					}
					extra = v
				}
				matchOff = baseOff + extra - 2
				r2 = r1
				r1 = r0
				r0 = matchOff
			}

			if matchOff == 0 || int(matchOff) > windowSize {
				return nil, errInvalidCABLZX
			}
			for range matchLen {
				srcIdx := (winPos - int(matchOff)) & (windowSize - 1)
				b := window[srcIdx]
				if len(out)+framePos < uncompSize {
					emitByte(b)
				} else {
					window[winPos] = b
					winPos = (winPos + 1) & (windowSize - 1)
				}
			}
			rem -= matchLen
		}
	}

	flushFrame()
	if len(out) < uncompSize {
		return nil, errInvalidCABLZX
	}
	return out[:uncompSize], nil
}

// ---------------------------------------------------------------------------
// Microsoft CAB Quantum Decompressor ([MS-CAB] / libmspack qtmd)
// ---------------------------------------------------------------------------

var qPosExtra = [42]uint8{
	0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
	7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
	14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19, 19,
}

var qPosBase [42]uint32

var qLenExtra = [27]uint8{
	0, 0, 0, 0, 0, 0, 1, 1, 1, 1,
	2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4,
	5, 5, 5, 5, 0,
}

var qLenBase = [27]uint16{
	0, 1, 2, 3, 4, 5, 6, 8, 10, 12,
	14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110,
	126, 158, 190, 222, 254,
}

func init() {
	var pos uint32
	for i := range qPosBase {
		qPosBase[i] = pos
		pos += 1 << qPosExtra[i]
	}
}

type qModelSym struct {
	sym     uint16
	cumFreq uint16
}

type qModel struct {
	shiftsLeft int
	entries    int
	syms       []qModelSym
}

func newQModel(start, count int) *qModel {
	syms := make([]qModelSym, count+1)
	for i := range count {
		syms[i] = qModelSym{
			sym:     uint16(start + i),
			cumFreq: uint16((count - i) * 1),
		}
	}
	syms[count] = qModelSym{sym: 0, cumFreq: 0}
	return &qModel{
		shiftsLeft: 4,
		entries:    count,
		syms:       syms,
	}
}

func (m *qModel) update(idx int) {
	for i := 0; i <= idx; i++ {
		m.syms[i].cumFreq += 8
	}
	if m.syms[0].cumFreq <= 3800 {
		return
	}
	m.shiftsLeft--
	if m.shiftsLeft > 0 {
		for i := m.entries - 1; i >= 0; i-- {
			f := m.syms[i].cumFreq >> 1
			if f <= m.syms[i+1].cumFreq {
				f = m.syms[i+1].cumFreq + 1
			}
			m.syms[i].cumFreq = f
		}
		return
	}
	m.shiftsLeft = 50
	for i := range m.entries {
		m.syms[i].cumFreq -= m.syms[i+1].cumFreq
		m.syms[i].cumFreq = (m.syms[i].cumFreq >> 1) | 1
	}
	// Insertion sort descending by frequency (cumFreq currently stores single-symbol freq).
	for i := 0; i < m.entries-1; i++ {
		for j := i + 1; j < m.entries; j++ {
			if m.syms[i].cumFreq < m.syms[j].cumFreq {
				m.syms[i], m.syms[j] = m.syms[j], m.syms[i]
			}
		}
	}
	for i := m.entries - 1; i >= 0; i-- {
		m.syms[i].cumFreq += m.syms[i+1].cumFreq
	}
}

type qBitReader struct {
	src    []byte
	pos    int
	bitBuf uint32
	bits   int
}

func newQBitReader(src []byte) *qBitReader {
	return &qBitReader{src: src}
}

func (r *qBitReader) readBit() (uint32, error) {
	if r.bits == 0 {
		if r.pos >= len(r.src) {
			return 0, nil
		}
		r.bitBuf = uint32(r.src[r.pos])
		r.pos++
		r.bits = 8
	}
	r.bits--
	return (r.bitBuf >> uint(r.bits)) & 1, nil
}

func (r *qBitReader) readBits(n int) (uint32, error) {
	var v uint32
	for range n {
		b, err := r.readBit()
		if err != nil {
			return 0, err
		}
		v = (v << 1) | b
	}
	return v, nil
}

// decompressCABQuantumFolder decodes a concatenated MS-CAB Quantum folder bitstream.
func decompressCABQuantumFolder(src []byte, uncompSize, windowBits int) ([]byte, error) {
	if uncompSize == 0 {
		return nil, nil
	}
	if windowBits < 10 || windowBits > 21 {
		windowBits = 16
	}
	windowSize := 1 << uint(windowBits)
	window := make([]byte, windowSize)
	winPos := 0

	maxPosSyms := min(windowBits*2, 42)
	m7 := newQModel(0, 7)
	m0 := newQModel(0, 64)
	m1 := newQModel(64, 64)
	m2 := newQModel(128, 64)
	m3 := newQModel(192, 64)
	m4 := newQModel(0, min(windowBits*2, 24))
	m5 := newQModel(0, min(windowBits*2, 36))
	m6pos := newQModel(0, maxPosSyms)
	m6len := newQModel(0, 27)

	br := newQBitReader(src)
	var L uint16 = 0x0000
	var H uint16 = 0xFFFF
	cInit, err := br.readBits(16)
	if err != nil {
		return nil, err
	}
	C := uint16(cInit)

	getSym := func(m *qModel) (int, error) {
		rng := uint32(H-L) + 1
		tot := uint32(m.syms[0].cumFreq)
		symf := uint16((((uint32(C-L) + 1) * tot) - 1) / rng)

		idx := 0
		for idx+1 < len(m.syms) && m.syms[idx+1].cumFreq > symf {
			idx++
		}
		if idx >= m.entries {
			return 0, errInvalidCABQuantum
		}
		sym := int(m.syms[idx].sym)
		H = L + uint16((rng*uint32(m.syms[idx].cumFreq))/tot) - 1
		L = L + uint16((rng*uint32(m.syms[idx+1].cumFreq))/tot)
		m.update(idx)

		for {
			if (L & 0x8000) != (H & 0x8000) {
				if (L&0x4000) != 0 && (H&0x4000) == 0 {
					C ^= 0x4000
					L &= 0x3FFF
					H |= 0x4000
				} else {
					break
				}
			}
			L <<= 1
			H = (H << 1) | 1
			b, bErr := br.readBit()
			if bErr != nil {
				return 0, bErr
			}
			C = (C << 1) | uint16(b)
		}
		return sym, nil
	}

	out := make([]byte, 0, uncompSize)
	for len(out) < uncompSize {
		selector, err := getSym(m7)
		if err != nil {
			return nil, err
		}
		if selector < 4 {
			var lm *qModel
			switch selector {
			case 0:
				lm = m0
			case 1:
				lm = m1
			case 2:
				lm = m2
			default:
				lm = m3
			}
			bVal, err := getSym(lm)
			if err != nil {
				return nil, err
			}
			b := byte(bVal)
			window[winPos] = b
			winPos = (winPos + 1) & (windowSize - 1)
			out = append(out, b)
			continue
		}

		var matchLen int
		var matchOff uint32
		switch selector {
		case 4:
			slot, err := getSym(m4)
			if err != nil || slot >= len(qPosBase) {
				return nil, errInvalidCABQuantum
			}
			extra, err := br.readBits(int(qPosExtra[slot]))
			if err != nil {
				return nil, err
			}
			matchLen = 3
			matchOff = qPosBase[slot] + extra + 1
		case 5:
			slot, err := getSym(m5)
			if err != nil || slot >= len(qPosBase) {
				return nil, errInvalidCABQuantum
			}
			extra, err := br.readBits(int(qPosExtra[slot]))
			if err != nil {
				return nil, err
			}
			matchLen = 4
			matchOff = qPosBase[slot] + extra + 1
		case 6:
			lenSlot, err := getSym(m6len)
			if err != nil || lenSlot >= len(qLenBase) {
				return nil, errInvalidCABQuantum
			}
			lenExtra, err := br.readBits(int(qLenExtra[lenSlot]))
			if err != nil {
				return nil, err
			}
			posSlot, err := getSym(m6pos)
			if err != nil || posSlot >= len(qPosBase) {
				return nil, errInvalidCABQuantum
			}
			posExtra, err := br.readBits(int(qPosExtra[posSlot]))
			if err != nil {
				return nil, err
			}
			matchLen = int(qLenBase[lenSlot]) + int(lenExtra) + 5
			matchOff = qPosBase[posSlot] + posExtra + 1
		default:
			return nil, errInvalidCABQuantum
		}

		if matchOff == 0 || int(matchOff) > windowSize {
			return nil, errInvalidCABQuantum
		}
		for range matchLen {
			srcIdx := (winPos - int(matchOff)) & (windowSize - 1)
			b := window[srcIdx]
			window[winPos] = b
			winPos = (winPos + 1) & (windowSize - 1)
			if len(out) < uncompSize {
				out = append(out, b)
			}
		}
	}

	if len(out) < uncompSize {
		return nil, errInvalidCABQuantum
	}
	return out[:uncompSize], nil
}

// Unused helper reference guard for deterministic slice utilities.
var _ = slices.Equal[[]byte]
