// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// ---------------------------------------------------------------------------
// Microsoft WIM Chunk Reader/Writer & Pure-Go XPRESS Huffman Codec
// ---------------------------------------------------------------------------

const (
	xpressNumSymbols = 512
	xpressTableBytes = 256
)

var (
	errInvalidXPRESS = errors.New("wim/xpress: corrupt compressed chunk")
	errInvalidLZX    = errors.New("wim/lzx: corrupt compressed chunk")
)

// xpressBitReader reads 16-bit little-endian words MSB-first as specified by [MS-XCA] / WIM XPRESS.
type xpressBitReader struct {
	src    []byte
	pos    int
	bitBuf uint32
	bits   int
}

func newXpressBitReader(src []byte) (*xpressBitReader, error) {
	r := &xpressBitReader{src: src}
	if err := r.ensure(32); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *xpressBitReader) loadWord() bool {
	if r.pos+1 >= len(r.src) {
		return false
	}
	w := uint32(binary.LittleEndian.Uint16(r.src[r.pos : r.pos+2]))
	r.pos += 2
	r.bitBuf |= w << uint(16-r.bits)
	r.bits += 16
	return true
}

func (r *xpressBitReader) ensure(n int) error {
	for r.bits < n {
		if !r.loadWord() {
			// Allow tail drain if remaining buffered bits suffice for final symbols,
			// otherwise signal EOF/corruption when reading beyond stream end.
			return ioEOFOrCorrupt()
		}
	}
	return nil
}

func ioEOFOrCorrupt() error { return errInvalidXPRESS }

func (r *xpressBitReader) peek(n int) uint32 {
	if r.bits < n {
		r.loadWord()
	}
	if n == 0 {
		return 0
	}
	return r.bitBuf >> uint(32-n)
}

func (r *xpressBitReader) skip(n int) {
	r.bitBuf <<= uint(n)
	r.bits -= n
	if r.bits < 16 {
		r.loadWord()
	}
}

func (r *xpressBitReader) readBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if r.bits < n {
		if !r.loadWord() && r.bits < n {
			return 0, errInvalidXPRESS
		}
	}
	v := r.bitBuf >> uint(32-n)
	r.skip(n)
	return v, nil
}

func (r *xpressBitReader) readByte() (byte, error) {
	if r.pos >= len(r.src) {
		return 0, errInvalidXPRESS
	}
	b := r.src[r.pos]
	r.pos++
	return b, nil
}

func (r *xpressBitReader) readUint16() (uint16, error) {
	if r.pos+2 > len(r.src) {
		return 0, errInvalidXPRESS
	}
	v := binary.LittleEndian.Uint16(r.src[r.pos : r.pos+2])
	r.pos += 2
	return v, nil
}

func (r *xpressBitReader) readUint32() (uint32, error) {
	if r.pos+4 > len(r.src) {
		return 0, errInvalidXPRESS
	}
	v := binary.LittleEndian.Uint32(r.src[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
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
		// All-zero lengths -> empty tree (handled gracefully)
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

func (h *huffDecoder) decodeXpress(br *xpressBitReader) (int, error) {
	idx := br.peek(h.maxBits)
	l := int(h.tableLen[idx])
	if l == 0 || br.bits < l {
		return 0, errInvalidXPRESS
	}
	sym := int(h.tableSym[idx])
	br.skip(l)
	return sym, nil
}

// decompressXPRESS decodes a WIM XPRESS-Huffman compressed chunk into an exact uncompSize slice.
func decompressXPRESS(src []byte, uncompSize int) ([]byte, error) {
	if uncompSize == 0 {
		return nil, nil
	}
	if len(src) == uncompSize {
		return slices.Clone(src), nil
	}
	if len(src) < xpressTableBytes+2 {
		return nil, errInvalidXPRESS
	}

	lengths := make([]uint8, xpressNumSymbols)
	for i := range xpressTableBytes {
		lengths[2*i] = src[i] & 0x0f
		lengths[2*i+1] = src[i] >> 4
	}
	huff, err := buildCanonicalHuffman(lengths, 15)
	if err != nil {
		return nil, errInvalidXPRESS
	}

	br, err := newXpressBitReader(src[xpressTableBytes:])
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, uncompSize)
	for len(out) < uncompSize {
		sym, err := huff.decodeXpress(br)
		if err != nil {
			return nil, err
		}
		if sym < 256 {
			out = append(out, byte(sym))
			continue
		}
		sym -= 256
		length := sym & 0x0f
		offBits := sym >> 4
		if length == 0x0f {
			b, err := br.readByte()
			if err != nil {
				return nil, err
			}
			if b != 0xff {
				length = int(b) + 15
			} else {
				u16, err := br.readUint16()
				if err != nil {
					return nil, err
				}
				if u16 != 0 {
					length = int(u16)
				} else {
					u32, err := br.readUint32()
					if err != nil {
						return nil, err
					}
					length = int(u32)
				}
			}
		}
		length += 3

		var offLow uint32
		if offBits > 0 {
			var rErr error
			offLow, rErr = br.readBits(offBits)
			if rErr != nil {
				return nil, rErr
			}
		}
		offset := (1 << uint(offBits)) + int(offLow)
		if offset <= 0 || offset > len(out) {
			return nil, errInvalidXPRESS
		}
		if len(out)+length > uncompSize {
			return nil, errInvalidXPRESS
		}
		for range length {
			out = append(out, out[len(out)-offset])
		}
	}
	return out, nil
}

// compressXPRESS encodes a raw WIM chunk (<= 32 KiB) using MS-XPRESS Huffman + LZ77,
// returning the input verbatim if compression does not reduce size.
func compressXPRESS(src []byte) []byte {
	if len(src) < 16 {
		return src
	}

	type token struct {
		isMatch bool
		lit     byte
		length  int
		offset  int
		offBits int
		sym     int
	}

	var tokens []token
	var freq [xpressNumSymbols]int
	head := make(map[uint32]int, min(len(src), 4096))

	pos := 0
	for pos < len(src) {
		bestLen := 0
		bestOff := 0
		if pos+3 <= len(src) {
			tag := uint32(src[pos]) | (uint32(src[pos+1]) << 8) | (uint32(src[pos+2]) << 16)
			if prev, ok := head[tag]; ok && pos-prev <= 65535 && prev < pos {
				maxM := min(len(src)-pos, 260)
				m := 0
				for m < maxM && src[prev+m] == src[pos+m] {
					m++
				}
				if m >= 3 {
					bestLen = m
					bestOff = pos - prev
				}
			}
			head[tag] = pos
		}

		if bestLen >= 3 {
			offBits := bitsFloorLog2(bestOff)
			lenCode := min(bestLen-3, 15)
			sym := 256 + (offBits << 4) + lenCode
			tokens = append(tokens, token{
				isMatch: true,
				length:  bestLen,
				offset:  bestOff,
				offBits: offBits,
				sym:     sym,
			})
			freq[sym]++
			for k := 1; k < bestLen && pos+k+3 <= len(src); k++ {
				t2 := uint32(src[pos+k]) | (uint32(src[pos+k+1]) << 8) | (uint32(src[pos+k+2]) << 16)
				head[t2] = pos + k
			}
			pos += bestLen
		} else {
			b := src[pos]
			tokens = append(tokens, token{lit: b, sym: int(b)})
			freq[b]++
			pos++
		}
	}

	// Build bounded canonical Huffman lengths (<= 15 bits) from symbol frequencies.
	lengths := buildBoundedHuffmanLengths(freq[:], 15)
	codes := assignCanonicalCodes(lengths)

	var bw xpressBitWriter
	bw.writeHeaderTable(lengths)
	for _, tk := range tokens {
		c := codes[tk.sym]
		bw.writeBits(c.code, int(lengths[tk.sym]))
		if tk.isMatch {
			lenVal := tk.length - 3
			if lenVal >= 15 {
				extra := lenVal - 15
				if extra < 0xff {
					bw.writeByte(byte(extra))
				} else if tk.length-3 < 0x10000 {
					bw.writeByte(0xff)
					bw.writeUint16(uint16(tk.length - 3))
				} else {
					bw.writeByte(0xff)
					bw.writeUint16(0)
					bw.writeUint32(uint32(tk.length - 3))
				}
			}
			if tk.offBits > 0 {
				low := tk.offset - (1 << uint(tk.offBits))
				bw.writeBits(uint32(low), tk.offBits)
			}
		}
	}
	encoded := bw.finish()
	if len(encoded) >= len(src) {
		return src
	}
	return encoded
}

type huffCodeEntry struct {
	code uint32
}

func assignCanonicalCodes(lengths []uint8) []huffCodeEntry {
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
	nextCode := make([]uint32, maxL+1)
	var c uint32
	for bits := 1; bits <= maxL; bits++ {
		c = (c + uint32(counts[bits-1])) << 1
		nextCode[bits] = c
	}
	out := make([]huffCodeEntry, len(lengths))
	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		out[sym] = huffCodeEntry{code: nextCode[l]}
		nextCode[l]++
	}
	return out
}

func buildBoundedHuffmanLengths(freqs []int, maxBits int) []uint8 {
	type node struct {
		sym   int
		freq  int
		depth int
		left  *node
		right *node
	}
	var leaves []*node
	for sym, f := range freqs {
		if f > 0 {
			leaves = append(leaves, &node{sym: sym, freq: f})
		}
	}
	out := make([]uint8, len(freqs))
	if len(leaves) == 0 {
		return out
	}
	if len(leaves) == 1 {
		out[leaves[0].sym] = 1
		return out
	}

	// Build optimal prefix tree via two-pass package-merge / Kraft-safe scaling:
	// start with standard Huffman tree, clamp > maxBits and redistribute Kraft mass cleanly.
	queue := slices.Clone(leaves)
	for len(queue) > 1 {
		slices.SortStableFunc(queue, func(a, b *node) int {
			if a.freq != b.freq {
				return a.freq - b.freq
			}
			return a.sym - b.sym
		})
		l := queue[0]
		r := queue[1]
		parent := &node{
			sym:   -1,
			freq:  l.freq + r.freq,
			left:  l,
			right: r,
		}
		queue = append(queue[2:], parent)
	}

	var assignDepth func(n *node, d int)
	assignDepth = func(n *node, d int) {
		if n.sym >= 0 {
			n.depth = d
			return
		}
		assignDepth(n.left, d+1)
		assignDepth(n.right, d+1)
	}
	assignDepth(queue[0], 0)

	needClamp := false
	for _, lf := range leaves {
		if lf.depth > maxBits {
			needClamp = true
			break
		}
	}
	if !needClamp {
		for _, lf := range leaves {
			out[lf.sym] = uint8(lf.depth)
		}
		return out
	}

	// Length-limited fallback (Package-Merge style Kraft adjustment): bump shortest codes down to accommodate capped tails.
	for _, lf := range leaves {
		if lf.depth > maxBits {
			lf.depth = maxBits
		}
	}
	// Ensure exact Kraft sum <= 2^maxBits.
	target := 1 << uint(maxBits)
	kraftSum := func() int {
		s := 0
		for _, lf := range leaves {
			s += 1 << uint(maxBits-lf.depth)
		}
		return s
	}
	slices.SortFunc(leaves, func(a, b *node) int {
		if a.freq != b.freq {
			return b.freq - a.freq
		}
		return a.sym - b.sym
	})
	for kraftSum() > target {
		changed := false
		for i := len(leaves) - 1; i >= 0; i-- {
			if leaves[i].depth < maxBits {
				leaves[i].depth++
				changed = true
				break
			}
		}
		if !changed {
			break
		}
	}
	for _, lf := range leaves {
		out[lf.sym] = uint8(lf.depth)
	}
	return out
}

func bitsFloorLog2(n int) int {
	b := 0
	for (1 << uint(b+1)) <= n {
		b++
	}
	return b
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
	w.out = make([]byte, xpressTableBytes+4)
	for i := range xpressTableBytes {
		w.out[i] = (lengths[2*i] & 0x0f) | ((lengths[2*i+1] & 0x0f) << 4)
	}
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
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	w.out = append(w.out, b[:]...)
}

func (w *xpressBitWriter) writeUint32(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.out = append(w.out, b[:]...)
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
