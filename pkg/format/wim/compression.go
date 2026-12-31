// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"sync"
)

// ---------------------------------------------------------------------------
// Microsoft WIM Chunk Reader/Writer & Pure-Go XPRESS Huffman Codec
// ---------------------------------------------------------------------------

const (
	xpressNumSymbols = 512
	xpressTableBytes = 256
	xpressLUTBits    = 11
	xpressLUTSize    = 1 << xpressLUTBits // 2048
)

var (
	errInvalidXPRESS = errors.New("wim/xpress: corrupt compressed chunk")
	errInvalidLZX    = errors.New("wim/lzx: corrupt compressed chunk")
)

type xpressDecodeState struct {
	lengths   [xpressNumSymbols]uint8
	prefixMax [xpressLUTSize]uint8
	primary   [xpressLUTSize]uint32 // 0 = invalid; bits 16..20 = len (1..11) or pMax (12..15), low 16 = sym or subOff
	sub       []uint32
}

var xpressDecPool = sync.Pool{
	New: func() any {
		return new(xpressDecodeState)
	},
}

func getXpressDecodeState() *xpressDecodeState {
	return xpressDecPool.Get().(*xpressDecodeState)
}

func putXpressDecodeState(st *xpressDecodeState) {
	if st == nil {
		return
	}
	if cap(st.sub) > 16384 {
		st.sub = nil
	}
	xpressDecPool.Put(st)
}

type xpressLongSym struct {
	sym  uint16
	len  uint8
	code uint32
}

func (st *xpressDecodeState) buildTable() error {
	var counts [16]int
	maxSeen := 0
	for _, l := range st.lengths {
		if l > 15 {
			return errInvalidXPRESS
		}
		if l > 0 {
			counts[l]++
			if int(l) > maxSeen {
				maxSeen = int(l)
			}
		}
	}
	clear(st.primary[:])
	if maxSeen == 0 {
		return nil
	}

	var nextCode [16]uint32
	var code uint32
	for bits := 1; bits <= maxSeen; bits++ {
		code = (code + uint32(counts[bits-1])) << 1
		if int(code)+counts[bits] > (1 << uint(bits)) {
			return errInvalidXPRESS
		}
		nextCode[bits] = code
	}

	if maxSeen <= xpressLUTBits {
		for sym, l := range st.lengths {
			if l == 0 {
				continue
			}
			c := nextCode[l]
			nextCode[l]++
			shift := xpressLUTBits - int(l)
			start := int(c << shift)
			fill := 1 << shift
			if start+fill > xpressLUTSize {
				return errInvalidXPRESS
			}
			entry := (uint32(l) << 16) | uint32(sym)
			for k := range fill {
				st.primary[start+k] = entry
			}
		}
		return nil
	}

	var longBuf [xpressNumSymbols]xpressLongSym
	nLong := 0
	for sym, l := range st.lengths {
		if l == 0 {
			continue
		}
		c := nextCode[l]
		nextCode[l]++
		if l <= xpressLUTBits {
			shift := xpressLUTBits - int(l)
			start := int(c << shift)
			fill := 1 << shift
			if start+fill > xpressLUTSize {
				return errInvalidXPRESS
			}
			entry := (uint32(l) << 16) | uint32(sym)
			for k := range fill {
				st.primary[start+k] = entry
			}
			continue
		}
		p := int(c >> (l - xpressLUTBits))
		if p >= xpressLUTSize {
			return errInvalidXPRESS
		}
		if l > st.prefixMax[p] {
			st.prefixMax[p] = l
		}
		longBuf[nLong] = xpressLongSym{sym: uint16(sym), len: l, code: c}
		nLong++
	}

	st.sub = st.sub[:0]
	for i := range nLong {
		ls := longBuf[i]
		p := int(ls.code >> (ls.len - xpressLUTBits))
		var pMax uint8
		var subOff int
		if st.primary[p] == 0 {
			pMax = st.prefixMax[p]
			st.prefixMax[p] = 0
			subBits := pMax - xpressLUTBits
			subSize := 1 << subBits
			subOff = len(st.sub)
			if subOff > 0xffff {
				clear(st.prefixMax[:])
				return errInvalidXPRESS
			}
			need := subOff + subSize
			if cap(st.sub) < need {
				grown := make([]uint32, need, max(need, cap(st.sub)*2))
				copy(grown, st.sub)
				st.sub = grown
			} else {
				st.sub = st.sub[:need]
				clear(st.sub[subOff:need])
			}
			st.primary[p] = (uint32(pMax) << 16) | uint32(subOff)
		} else {
			prim := st.primary[p]
			pMax = uint8(prim >> 16)
			subOff = int(uint16(prim))
		}
		remBits := ls.len - xpressLUTBits
		subSuffix := ls.code & ((uint32(1) << remBits) - 1)
		fillBits := pMax - ls.len
		subStart := subOff + int(subSuffix<<fillBits)
		subCount := 1 << fillBits
		if subStart+subCount > len(st.sub) {
			clear(st.prefixMax[:])
			return errInvalidXPRESS
		}
		entry := (uint32(ls.len) << 16) | uint32(ls.sym)
		for k := range subCount {
			st.sub[subStart+k] = entry
		}
	}
	return nil
}

type huffDecoder struct {
	maxBits  int
	lengths  []uint8
	tableSym []uint16
	tableLen []uint8
}

func buildCanonicalHuffman(lengths []uint8, maxBits int) (*huffDecoder, error) {
	var counts [17]int
	maxSeen := 0
	for _, l := range lengths {
		if int(l) > maxBits || int(l) >= len(counts) {
			return nil, fmt.Errorf("huffman code length %d exceeds %d", l, maxBits)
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
			return nil, errors.New("huffman: over-subscribed code lengths")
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
			return nil, errors.New("huffman: invalid code range")
		}
		for k := range fill {
			tableSym[start+k] = uint16(sym)
			tableLen[start+k] = l
		}
	}

	return &huffDecoder{
		maxBits:  maxSeen,
		lengths:  lengths,
		tableSym: tableSym,
		tableLen: tableLen,
	}, nil
}

// decompressXPRESS decodes a WIM XPRESS-Huffman compressed chunk into an exact uncompSize slice.
func decompressXPRESS(src []byte, uncompSize int) ([]byte, error) {
	if uncompSize == 0 {
		return nil, nil
	}
	if len(src) == uncompSize {
		return slices.Clone(src), nil
	}
	out := make([]byte, uncompSize)
	st := getXpressDecodeState()
	err := decompressXPRESSInto(out, src, st)
	putXpressDecodeState(st)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// decompressXPRESSInto decodes a WIM XPRESS-Huffman compressed chunk into dst (len(dst) == uncompSize).
func decompressXPRESSInto(dst, src []byte, st *xpressDecodeState) error {
	uncompSize := len(dst)
	if uncompSize == 0 {
		return nil
	}
	if len(src) == uncompSize {
		copy(dst, src)
		return nil
	}
	if len(src) < xpressTableBytes+2 {
		return errInvalidXPRESS
	}

	for i := range xpressTableBytes {
		b := src[i]
		st.lengths[2*i] = b & 0x0f
		st.lengths[2*i+1] = b >> 4
	}
	if err := st.buildTable(); err != nil {
		return err
	}

	bs := src[xpressTableBytes:]
	bsLen := len(bs)
	if bsLen < 2 {
		return errInvalidXPRESS
	}
	var bitBuf uint32
	bits := 0
	pos := 0

	// Prime up to two 16-bit LE words matching MS-XPRESS reader state (16 <= bits <= 32).
	if pos+1 < bsLen {
		bitBuf |= uint32(binary.LittleEndian.Uint16(bs[pos:pos+2])) << uint(16-bits)
		pos += 2
		bits += 16
	}
	if pos+1 < bsLen {
		bitBuf |= uint32(binary.LittleEndian.Uint16(bs[pos:pos+2])) << uint(16-bits)
		pos += 2
		bits += 16
	}
	if bits < 16 {
		return errInvalidXPRESS
	}

	primary := &st.primary
	sub := st.sub
	outPos := 0

	for outPos < uncompSize {
		if bits < 15 && pos+1 < bsLen {
			bitBuf |= uint32(binary.LittleEndian.Uint16(bs[pos:pos+2])) << uint(16-bits)
			pos += 2
			bits += 16
		}
		entry := primary[bitBuf>>(32-xpressLUTBits)]
		l := int(entry >> 16)
		var sym int
		if l <= xpressLUTBits {
			if l == 0 || bits < l {
				return errInvalidXPRESS
			}
			sym = int(uint16(entry))
		} else {
			subBits := l - xpressLUTBits
			subOff := int(uint16(entry))
			subIdx := int((bitBuf << xpressLUTBits) >> uint(32-subBits))
			subEntry := sub[subOff+subIdx]
			l = int(subEntry >> 16)
			if l == 0 || bits < l {
				return errInvalidXPRESS
			}
			sym = int(uint16(subEntry))
		}
		bitBuf <<= uint(l)
		bits -= l
		if bits < 16 && pos+1 < bsLen {
			bitBuf |= uint32(binary.LittleEndian.Uint16(bs[pos:pos+2])) << uint(16-bits)
			pos += 2
			bits += 16
		}

		if sym < 256 {
			dst[outPos] = byte(sym)
			outPos++
			continue
		}

		sym -= 256
		length := sym & 0x0f
		offBits := sym >> 4
		if length == 0x0f {
			if pos >= bsLen {
				return errInvalidXPRESS
			}
			b := bs[pos]
			pos++
			if b != 0xff {
				length = int(b) + 15
			} else {
				if pos+2 > bsLen {
					return errInvalidXPRESS
				}
				u16 := binary.LittleEndian.Uint16(bs[pos : pos+2])
				pos += 2
				if u16 != 0 {
					length = int(u16)
				} else {
					if pos+4 > bsLen {
						return errInvalidXPRESS
					}
					u32 := binary.LittleEndian.Uint32(bs[pos : pos+4])
					pos += 4
					length = int(u32)
				}
			}
		}
		length += 3

		var offLow uint32
		if offBits > 0 {
			if bits < offBits {
				if pos+1 >= bsLen {
					return errInvalidXPRESS
				}
				bitBuf |= uint32(binary.LittleEndian.Uint16(bs[pos:pos+2])) << uint(16-bits)
				pos += 2
				bits += 16
				if bits < offBits {
					return errInvalidXPRESS
				}
			}
			offLow = bitBuf >> uint(32-offBits)
			bitBuf <<= uint(offBits)
			bits -= offBits
			if bits < 16 && pos+1 < bsLen {
				bitBuf |= uint32(binary.LittleEndian.Uint16(bs[pos:pos+2])) << uint(16-bits)
				pos += 2
				bits += 16
			}
		}

		offset := (1 << uint(offBits)) + int(offLow)
		if offset <= 0 || offset > outPos || outPos+length > uncompSize {
			return errInvalidXPRESS
		}

		if offset == 1 {
			v := dst[outPos-1]
			fill := dst[outPos : outPos+length]
			for i := range fill {
				fill[i] = v
			}
		} else if offset >= length {
			copy(dst[outPos:outPos+length], dst[outPos-offset:outPos-offset+length])
		} else {
			for i := range length {
				dst[outPos+i] = dst[outPos-offset+i]
			}
		}
		outPos += length
	}
	return nil
}

type xpressToken struct {
	sym     uint16
	length  uint16
	offset  uint16
	offBits uint8
	isMatch bool
}

type xpressLeaf struct {
	sym  uint16
	freq uint32
}

type xpressHuffNode struct {
	freq  uint64
	left  int16 // >= 0: internal node index; < 0: -(leafIdx + 1)
	right int16
	depth uint16
}

type xpressEncodeState struct {
	head    [65536]int32
	base    int
	tokens  []xpressToken
	freq    [xpressNumSymbols]uint32
	lengths [xpressNumSymbols]uint8
	codes   [xpressNumSymbols]uint32
	bw      xpressBitWriter
}

var xpressStatePool = sync.Pool{
	New: func() any {
		return &xpressEncodeState{
			base:   1,
			tokens: make([]xpressToken, 0, 8192),
			bw: xpressBitWriter{
				out: make([]byte, 0, 36<<10),
			},
		}
	},
}

func getXpressEncodeState() *xpressEncodeState {
	return xpressStatePool.Get().(*xpressEncodeState)
}

func putXpressEncodeState(st *xpressEncodeState) {
	if st == nil {
		return
	}
	if cap(st.tokens) > 131072 {
		st.tokens = make([]xpressToken, 0, 8192)
	}
	if cap(st.bw.out) > (256 << 10) {
		st.bw.out = make([]byte, 0, 36<<10)
	}
	xpressStatePool.Put(st)
}

func xpressHash3(b []byte) uint32 {
	tag := uint32(b[0]) | (uint32(b[1]) << 8) | (uint32(b[2]) << 16)
	return ((tag * 0x1e35a7bd) >> 16) & 0xffff
}

// compressXPRESS encodes a raw WIM chunk (<= 32 KiB) using MS-XPRESS Huffman + LZ77,
// returning the input verbatim if compression does not reduce size.
func compressXPRESS(src []byte) []byte {
	if len(src) < 16 {
		return src
	}
	st := getXpressEncodeState()
	encoded := compressXPRESSWithState(st, src)
	if encoded == nil || len(encoded) >= len(src) {
		putXpressEncodeState(st)
		return src
	}
	out := make([]byte, len(encoded))
	copy(out, encoded)
	putXpressEncodeState(st)
	return out
}

// compressXPRESSWithState encodes src into st.bw.out and returns the slice,
// or returns nil if compression did not shrink src.
// The returned slice aliases st.bw.out and remains valid until st is reused or returned.
func compressXPRESSWithState(st *xpressEncodeState, src []byte) []byte {
	n := len(src)
	if n <= xpressTableBytes+4 {
		return nil
	}

	if cap(st.tokens) < n {
		st.tokens = make([]xpressToken, n)
	}
	tokBuf := st.tokens[:n]
	tokIdx := 0
	clear(st.freq[:])
	freq := &st.freq

	if st.base <= 0 || st.base > (1<<30) || int64(st.base)+int64(n) >= math.MaxInt32 {
		clear(st.head[:])
		st.base = 1
	}
	base := st.base
	st.base += n
	head := &st.head

	hashLimit := n - 4
	pos := 0
	miss := 0
	for pos <= hashLimit {
		tag := binary.LittleEndian.Uint32(src[pos:]) & 0xffffff
		h := ((tag * 0x1e35a7bd) >> 16) & 0xffff
		prev := int(head[h]) - base
		head[h] = int32(base + pos)

		if prev >= 0 && pos-prev <= 65535 && (binary.LittleEndian.Uint32(src[prev:])&0xffffff) == tag {
			maxM := min(n-pos, 260)
			cSlice := src[prev : prev+maxM]
			pSlice := src[pos : pos+maxM]
			m := 3
			for m+8 <= maxM {
				diff := binary.LittleEndian.Uint64(cSlice[m:]) ^ binary.LittleEndian.Uint64(pSlice[m:])
				if diff != 0 {
					m += bits.TrailingZeros64(diff) >> 3
					goto matchLenDone
				}
				m += 8
			}
			for m < maxM && cSlice[m] == pSlice[m] {
				m++
			}
		matchLenDone:
			bestOff := pos - prev
			offBits := bitsFloorLog2(bestOff)
			lenCode := min(m-3, 15)
			sym := 256 + (offBits << 4) + lenCode
			tokBuf[tokIdx] = xpressToken{
				sym:     uint16(sym),
				length:  uint16(m),
				offset:  uint16(bestOff),
				offBits: uint8(offBits),
				isMatch: true,
			}
			tokIdx++
			freq[sym]++

			// Sparse hash update: index immediate next byte and match tail rather than every covered byte.
			if m >= 4 && pos+1 <= hashLimit {
				t1 := binary.LittleEndian.Uint32(src[pos+1:]) & 0xffffff
				head[((t1*0x1e35a7bd)>>16)&0xffff] = int32(base + pos + 1)
			}
			if m >= 6 {
				p2 := pos + m - 2
				if p2 <= hashLimit {
					t2 := binary.LittleEndian.Uint32(src[p2:]) & 0xffffff
					head[((t2*0x1e35a7bd)>>16)&0xffff] = int32(base + p2)
				}
			}
			pos += m
			miss = 0
			continue
		}

		// Adaptive literal stride accelerates incompressible runs without hurting repetitive data.
		step := 1 + (miss >> 5)
		if step > 16 {
			step = 16
		}
		end := min(pos+step, n)
		for pos < end {
			b := src[pos]
			tokBuf[tokIdx] = xpressToken{sym: uint16(b)}
			tokIdx++
			freq[b]++
			pos++
		}
		miss += step
	}
	for pos < n {
		b := src[pos]
		tokBuf[tokIdx] = xpressToken{sym: uint16(b)}
		tokIdx++
		freq[b]++
		pos++
	}
	tokens := tokBuf[:tokIdx]
	st.tokens = tokens

	// Build bounded canonical Huffman lengths (<= 15 bits) from symbol frequencies.
	buildBoundedHuffmanLengthsInto(freq, &st.lengths, 15)
	assignCanonicalCodesInto(&st.lengths, &st.codes)

	bw := &st.bw
	needCap := max(n+xpressTableBytes+64, 36<<10)
	if cap(bw.out) < needCap {
		bw.out = make([]byte, 0, needCap)
	}
	bw.writeHeaderTable(st.lengths[:])
	outBuf := bw.out[:needCap]
	outPos := len(bw.out)
	word0 := bw.word0
	word1 := bw.word1
	var bitBuf uint32
	bitCnt := 0
	codes := &st.codes
	lengths := &st.lengths

	for _, tk := range tokens {
		sym := tk.sym
		l := int(lengths[sym])
		bitBuf |= codes[sym] << uint(32-bitCnt-l)
		bitCnt += l
		if bitCnt > 16 {
			binary.LittleEndian.PutUint16(outBuf[word0:], uint16(bitBuf>>16))
			word0 = word1
			word1 = outPos
			outPos += 2
			bitBuf <<= 16
			bitCnt -= 16
		}
		if tk.isMatch {
			lenVal := int(tk.length) - 3
			if lenVal >= 15 {
				extra := lenVal - 15
				if extra < 0xff {
					outBuf[outPos] = byte(extra)
					outPos++
				} else if lenVal < 0x10000 {
					outBuf[outPos] = 0xff
					binary.LittleEndian.PutUint16(outBuf[outPos+1:], uint16(lenVal))
					outPos += 3
				} else {
					outBuf[outPos] = 0xff
					outBuf[outPos+1] = 0
					outBuf[outPos+2] = 0
					binary.LittleEndian.PutUint32(outBuf[outPos+3:], uint32(lenVal))
					outPos += 7
				}
			}
			if tk.offBits > 0 {
				ob := int(tk.offBits)
				low := uint32(tk.offset) - (uint32(1) << uint(ob))
				bitBuf |= low << uint(32-bitCnt-ob)
				bitCnt += ob
				if bitCnt > 16 {
					binary.LittleEndian.PutUint16(outBuf[word0:], uint16(bitBuf>>16))
					word0 = word1
					word1 = outPos
					outPos += 2
					bitBuf <<= 16
					bitCnt -= 16
				}
			}
		}
		if outPos >= n {
			bw.out = outBuf[:outPos]
			return nil
		}
	}

	binary.LittleEndian.PutUint16(outBuf[word0:], uint16(bitBuf>>16))
	binary.LittleEndian.PutUint16(outBuf[word1:], uint16(bitBuf&0xffff))
	out := outBuf[:outPos]
	bw.out = out
	if outPos >= n {
		return nil
	}
	return out
}

func assignCanonicalCodesInto(lengths *[xpressNumSymbols]uint8, out *[xpressNumSymbols]uint32) {
	maxL := 0
	var counts [16]int
	for _, l := range lengths {
		if l > 0 {
			counts[l]++
			if int(l) > maxL {
				maxL = int(l)
			}
		}
	}
	var nextCode [16]uint32
	var c uint32
	for bits := 1; bits <= maxL; bits++ {
		c = (c + uint32(counts[bits-1])) << 1
		nextCode[bits] = c
	}
	clear(out[:])
	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		out[sym] = nextCode[l]
		nextCode[l]++
	}
}

func buildBoundedHuffmanLengthsInto(freqs *[xpressNumSymbols]uint32, lengths *[xpressNumSymbols]uint8, maxBits int) {
	clear(lengths[:])
	var keys [xpressNumSymbols]uint64
	m := 0
	for sym, f := range freqs {
		if f > 0 {
			keys[m] = (uint64(f) << 16) | uint64(sym)
			m++
		}
	}
	if m == 0 {
		return
	}
	if m == 1 {
		lengths[uint16(keys[0])] = 1
		return
	}

	slices.Sort(keys[:m])

	// Two-queue Huffman tree construction on stack-allocated flat arrays.
	var nodes [xpressNumSymbols]xpressHuffNode
	q1 := 0
	q2Head := 0
	q2Tail := 0

	for range m - 1 {
		var leftIdx int16
		var leftFreq uint64
		if q1 < m && (q2Head >= q2Tail || (keys[q1]>>16) < nodes[q2Head].freq) {
			leftIdx = -int16(q1 + 1)
			leftFreq = keys[q1] >> 16
			q1++
		} else {
			leftIdx = int16(q2Head)
			leftFreq = nodes[q2Head].freq
			q2Head++
		}

		var rightIdx int16
		var rightFreq uint64
		if q1 < m && (q2Head >= q2Tail || (keys[q1]>>16) < nodes[q2Head].freq) {
			rightIdx = -int16(q1 + 1)
			rightFreq = keys[q1] >> 16
			q1++
		} else {
			rightIdx = int16(q2Head)
			rightFreq = nodes[q2Head].freq
			q2Head++
		}

		nodes[q2Tail] = xpressHuffNode{
			freq:  leftFreq + rightFreq,
			left:  leftIdx,
			right: rightIdx,
		}
		q2Tail++
	}

	var leafDepth [xpressNumSymbols]uint16
	nodes[q2Tail-1].depth = 0
	needClamp := false
	for idx := q2Tail - 1; idx >= 0; idx-- {
		d := nodes[idx].depth + 1
		l := nodes[idx].left
		if l < 0 {
			li := -int(l) - 1
			leafDepth[li] = d
			if int(d) > maxBits {
				needClamp = true
			}
		} else {
			nodes[l].depth = d
		}
		r := nodes[idx].right
		if r < 0 {
			ri := -int(r) - 1
			leafDepth[ri] = d
			if int(d) > maxBits {
				needClamp = true
			}
		} else {
			nodes[r].depth = d
		}
	}

	if needClamp {
		target := 1 << uint(maxBits)
		kraftSum := 0
		for i := range m {
			if int(leafDepth[i]) > maxBits {
				leafDepth[i] = uint16(maxBits)
			}
			kraftSum += 1 << uint(maxBits-int(leafDepth[i]))
		}
		for kraftSum > target {
			changed := false
			for i := range m {
				d := int(leafDepth[i])
				if d < maxBits {
					leafDepth[i] = uint16(d + 1)
					kraftSum -= 1 << uint(maxBits-d-1)
					changed = true
					break
				}
			}
			if !changed {
				break
			}
		}
	}

	for i := range m {
		lengths[uint16(keys[i])] = uint8(leafDepth[i])
	}
}

func bitsFloorLog2(n int) int {
	if n <= 1 {
		return 0
	}
	return bits.Len(uint(n)) - 1
}

// xpressBitWriter encodes bits interleaved with literal/length bytes strictly matching MS-XPRESS reader order:
// each 16-bit bitword is allocated in output at the exact moment the active bit buffer needs a slot!
type xpressBitWriter struct {
	out    []byte
	word0  int
	word1  int
	bitBuf uint32
	bits   int
}

func (w *xpressBitWriter) writeHeaderTable(lengths []uint8) {
	needed := xpressTableBytes + 4
	if cap(w.out) < needed {
		w.out = make([]byte, needed, 36<<10)
	} else {
		w.out = w.out[:needed]
	}
	for i := range xpressTableBytes {
		w.out[i] = (lengths[2*i] & 0x0f) | ((lengths[2*i+1] & 0x0f) << 4)
	}
	w.out[xpressTableBytes] = 0
	w.out[xpressTableBytes+1] = 0
	w.out[xpressTableBytes+2] = 0
	w.out[xpressTableBytes+3] = 0
	w.word0 = xpressTableBytes
	w.word1 = xpressTableBytes + 2
	w.bitBuf = 0
	w.bits = 0
}

func (w *xpressBitWriter) flushWord() {
	hi := uint16(w.bitBuf >> 16)
	binary.LittleEndian.PutUint16(w.out[w.word0:w.word0+2], hi)
	w.word0 = w.word1
	w.word1 = len(w.out)
	w.out = append(w.out, 0, 0)
	w.bitBuf <<= 16
	w.bits -= 16
}

func (w *xpressBitWriter) writeBits(val uint32, n int) {
	if n == 0 {
		return
	}
	w.bitBuf |= val << uint(32-w.bits-n)
	w.bits += n
	for w.bits > 16 {
		w.flushWord()
	}
}

func (w *xpressBitWriter) writeByte(b byte) {
	w.out = append(w.out, b)
}

func (w *xpressBitWriter) writeUint16(v uint16) {
	w.out = binary.LittleEndian.AppendUint16(w.out, v)
}

func (w *xpressBitWriter) writeUint32(v uint32) {
	w.out = binary.LittleEndian.AppendUint32(w.out, v)
}

func (w *xpressBitWriter) finish() []byte {
	// Flush final buffered bits into reserved word slots.
	hi := uint16(w.bitBuf >> 16)
	binary.LittleEndian.PutUint16(w.out[w.word0:w.word0+2], hi)
	lo := uint16(w.bitBuf & 0xffff)
	binary.LittleEndian.PutUint16(w.out[w.word1:w.word1+2], lo)
	return w.out
}

// ---------------------------------------------------------------------------
// Microsoft WIM MS-LZX Decompressor (32 KiB chunks / windowBits = 15)
// ---------------------------------------------------------------------------

var lzxPositionBase [52]uint32
var lzxExtraBits [52]uint8

func init() {
	var base uint32
	for i := range 52 {
		lzxPositionBase[i] = base
		var eb uint8
		if i >= 4 && i < 36 {
			eb = uint8((i / 2) - 1)
		} else if i >= 36 {
			eb = 17
		}
		lzxExtraBits[i] = eb
		base += 1 << eb
	}
}

func decompressLZXChunk(src []byte, uncompSize int) ([]byte, error) {
	if uncompSize == 0 {
		return nil, nil
	}
	br := &lzxBitReader{src: src}
	if err := br.init(); err != nil {
		return nil, err
	}

	windowBits := 15
	numSlots := 30
	mainTreeSize := 256 + 8*numSlots
	windowSize := 1 << uint(windowBits)
	window := make([]byte, windowSize)
	winPos := 0

	mainLens := make([]uint8, mainTreeSize)
	lenLens := make([]uint8, 249)
	alignedLens := make([]uint8, 8)
	r0, r1, r2 := uint32(1), uint32(1), uint32(1)

	var out []byte
	out = make([]byte, 0, uncompSize)

	for len(out) < uncompSize {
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
			// Uncompressed LZX block
			br.alignTo16()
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
			for i := range blkSize {
				b, err := br.readRawByte()
				if err != nil {
					return nil, err
				}
				window[winPos] = b
				winPos = (winPos + 1) & (windowSize - 1)
				if len(out) < uncompSize {
					out = append(out, b)
				}
				_ = i
			}
			if blkSize&1 != 0 {
				_, _ = br.readRawByte()
			}
			continue
		}

		if blkType != 1 && blkType != 2 {
			return nil, errInvalidLZX
		}

		var alignedDec *huffDecoder
		if blkType == 2 {
			for i := range 8 {
				v, err := br.readBits(3)
				if err != nil {
					return nil, err
				}
				alignedLens[i] = uint8(v)
			}
			alignedDec, err = buildCanonicalHuffman(alignedLens, 7)
			if err != nil {
				return nil, errInvalidLZX
			}
		}

		if err := readLZXLengthTable(br, mainLens, 0, 256); err != nil {
			return nil, err
		}
		if err := readLZXLengthTable(br, mainLens, 256, mainTreeSize); err != nil {
			return nil, err
		}
		mainDec, err := buildCanonicalHuffman(mainLens, 16)
		if err != nil {
			return nil, errInvalidLZX
		}

		if err := readLZXLengthTable(br, lenLens, 0, 249); err != nil {
			return nil, err
		}
		lenDec, err := buildCanonicalHuffman(lenLens, 16)
		if err != nil {
			return nil, errInvalidLZX
		}

		rem := blkSize
		for rem > 0 && len(out) < uncompSize {
			sym, err := mainDec.decodeLZX(br)
			if err != nil {
				return nil, err
			}
			if sym < 256 {
				b := byte(sym)
				window[winPos] = b
				winPos = (winPos + 1) & (windowSize - 1)
				out = append(out, b)
				rem--
				continue
			}

			sym -= 256
			posSlot := sym >> 3
			lenHdr := sym & 7
			matchLen := lenHdr
			if lenHdr == 7 {
				extraLen, err := lenDec.decodeLZX(br)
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
				eb := int(lzxExtraBits[posSlot])
				baseOff := lzxPositionBase[posSlot]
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
					alignedSym, err := alignedDec.decodeLZX(br)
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
				return nil, errInvalidLZX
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
			rem -= matchLen
		}
	}

	return out, nil
}

func readLZXLengthTable(br *lzxBitReader, lengths []uint8, start, end int) error {
	var preLens [20]uint8
	for i := range 20 {
		v, err := br.readBits(4)
		if err != nil {
			return err
		}
		preLens[i] = uint8(v)
	}
	preDec, err := buildCanonicalHuffman(preLens[:], 15)
	if err != nil {
		return errInvalidLZX
	}

	for i := start; i < end; {
		sym, err := preDec.decodeLZX(br)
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
			repSym, err := preDec.decodeLZX(br)
			if err != nil || repSym > 16 {
				return errInvalidLZX
			}
			val := uint8((int(lengths[i]) - repSym + 17) % 17)
			run := min(int(same)+4, end-i)
			for range run {
				lengths[i] = val
				i++
			}
		default:
			return errInvalidLZX
		}
	}
	return nil
}

type lzxBitReader struct {
	src    []byte
	pos    int
	bitBuf uint32
	bits   int
}

func (r *lzxBitReader) init() error {
	r.loadWord()
	r.loadWord()
	return nil
}

func (r *lzxBitReader) loadWord() bool {
	if r.pos+1 >= len(r.src) {
		return false
	}
	w := uint32(binary.LittleEndian.Uint16(r.src[r.pos : r.pos+2]))
	r.pos += 2
	r.bitBuf |= w << uint(16-r.bits)
	r.bits += 16
	return true
}

func (r *lzxBitReader) readBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	for r.bits < n {
		if !r.loadWord() {
			return 0, errInvalidLZX
		}
	}
	v := r.bitBuf >> uint(32-n)
	r.bitBuf <<= uint(n)
	r.bits -= n
	for r.bits < 16 {
		if !r.loadWord() {
			break
		}
	}
	return v, nil
}

func (r *lzxBitReader) peek(n int) uint32 {
	if n == 0 {
		return 0
	}
	return r.bitBuf >> uint(32-n)
}

func (r *lzxBitReader) skip(n int) {
	r.bitBuf <<= uint(n)
	r.bits -= n
	for r.bits < 16 {
		if !r.loadWord() {
			break
		}
	}
}

func (r *lzxBitReader) alignTo16() {
	rem := r.bits & 15
	if rem > 0 {
		r.skip(rem)
	}
}

func (r *lzxBitReader) readRawByte() (byte, error) {
	if r.pos >= len(r.src) {
		return 0, errInvalidLZX
	}
	b := r.src[r.pos]
	r.pos++
	return b, nil
}

func (r *lzxBitReader) readRawUint32() (uint32, error) {
	if r.pos+4 > len(r.src) {
		return 0, errInvalidLZX
	}
	v := binary.LittleEndian.Uint32(r.src[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (h *huffDecoder) decodeLZX(br *lzxBitReader) (int, error) {
	if br.bits == 0 && !br.loadWord() {
		return 0, errInvalidLZX
	}
	idx := br.peek(h.maxBits)
	l := int(h.tableLen[idx])
	if l == 0 || br.bits < l {
		return 0, errInvalidLZX
	}
	sym := int(h.tableSym[idx])
	br.skip(l)
	return sym, nil
}
