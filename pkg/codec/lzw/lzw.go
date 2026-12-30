// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package lzw implements a pure-Go Unix compress (.Z / .tar.Z) LZW stream codec
// supporting both standard and block-mode (CLEAR code 256) bitstreams (9..16 bits).
package lzw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
)

const (
	zMagic0     byte = 0x1f
	zMagic1     byte = 0x9d
	zBlockMask  byte = 0x80
	zBitsMask   byte = 0x1f
	zInitBits   uint = 9
	zMaxBitsCap uint = 16
	zClearCode  int  = 256
	zMaxMaxCode int  = 1 << zMaxBitsCap
	zHashSize   int  = 1 << 17
	zHashMask        = uint32(zHashSize - 1)
	zCheckGap        = int64(10000)
	zInBufSize       = 64 << 10
	zOutBufSize      = 64 << 10
	zReadOutCap      = 128 << 10
)

var (
	ErrCorruptZStream = errors.New("codec/lzw: invalid or corrupt Unix .Z stream")

	errZReaderClosed = errors.New("codec/lzw: reader closed")
	errZWriterClosed = errors.New("codec/lzw: write after close")
)

func init() {
	codec.Register(Driver{})
}

// Driver implements Unix compress (.Z) compression and decompression for raw .Z and .tar.Z containers.
type Driver struct{}

func (Driver) ID() string           { return "compress" }
func (Driver) Extensions() []string { return []string{".z"} }

func (Driver) MatchMagic(header []byte) bool {
	if len(header) < 3 {
		return false
	}
	if header[0] != zMagic0 || header[1] != zMagic1 {
		return false
	}
	maxBits := header[2] & zBitsMask
	return maxBits >= 9 && maxBits <= 16
}

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	zr, err := newUnixZReader(r)
	if err != nil {
		return nil, err
	}
	return &pooledUnixZReader{zr: zr}, nil
}

func (Driver) NewWriter(w io.Writer, _ codec.Options) (io.WriteCloser, error) {
	return newUnixZWriter(w)
}

func maxCodeForBits(nBits, maxBits uint) int {
	if nBits >= maxBits {
		return 1 << maxBits
	}
	return (1 << nBits) - 1
}

var lzwReaderPool = sync.Pool{
	New: func() any {
		zr := &unixZReader{}
		for i := range 256 {
			zr.suffix[i] = byte(i)
			zr.strLen[i] = 1
		}
		return zr
	},
}

// unixZReader implements classic Unix compress (LZC) decoding with LSB-first variable-width codes
// and block-mode CLEAR (code 256) group alignment.
type unixZReader struct {
	src        io.Reader
	maxBits    uint
	maxMaxCode int
	blockMode  bool

	nBits     uint
	maxCode   int
	freeEnt   int
	clearFlag bool
	firstCode bool
	oldCode   int
	finChar   byte

	inBuf   [zInBufSize + 16]byte
	inPos   int
	inEnd   int
	srcEOF  bool
	readErr error

	group    [8]uint16
	groupPos int
	groupLen int

	prefix [zMaxMaxCode]uint16
	suffix [zMaxMaxCode]byte
	strLen [zMaxMaxCode]uint16

	outBuf [zReadOutCap]byte
	outPos int
	outEnd int
	err    error
}

func (z *unixZReader) reset(r io.Reader, maxBits uint, blockMode bool) {
	z.src = r
	z.maxBits = maxBits
	z.maxMaxCode = 1 << maxBits
	z.blockMode = blockMode
	z.nBits = zInitBits
	z.maxCode = maxCodeForBits(zInitBits, maxBits)
	if blockMode {
		z.freeEnt = zClearCode + 1
	} else {
		z.freeEnt = 256
	}
	z.clearFlag = false
	z.firstCode = true
	z.oldCode = 0
	z.finChar = 0
	z.inPos = 0
	z.inEnd = 0
	z.srcEOF = false
	z.readErr = nil
	z.groupPos = 0
	z.groupLen = 0
	z.outPos = 0
	z.outEnd = 0
	z.err = nil
}

func newUnixZReader(r io.Reader) (*unixZReader, error) {
	if r == nil {
		return nil, ErrCorruptZStream
	}
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptZStream, err)
	}
	if hdr[0] != zMagic0 || hdr[1] != zMagic1 {
		return nil, ErrCorruptZStream
	}
	maxBits := uint(hdr[2] & zBitsMask)
	if maxBits < zInitBits || maxBits > zMaxBitsCap {
		return nil, fmt.Errorf("%w: unsupported max bits %d", ErrCorruptZStream, maxBits)
	}
	blockMode := (hdr[2] & zBlockMask) != 0

	zr := lzwReaderPool.Get().(*unixZReader)
	zr.reset(r, maxBits, blockMode)
	return zr, nil
}

func (z *unixZReader) fillGroupInput(want int) error {
	rem := z.inEnd - z.inPos
	if rem >= want {
		return nil
	}
	if z.srcEOF {
		return nil
	}
	if rem > 0 {
		copy(z.inBuf[:rem], z.inBuf[z.inPos:z.inEnd])
	}
	z.inPos = 0
	z.inEnd = rem
	for z.inEnd < want {
		n, err := z.src.Read(z.inBuf[z.inEnd:zInBufSize])
		z.inEnd += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				z.srcEOF = true
				break
			}
			z.readErr = err
			if z.inEnd < want {
				return err
			}
			break
		}
		if n == 0 {
			z.srcEOF = true
			break
		}
	}
	return nil
}

func unpackGroup(g []byte, nBits uint, dst *[8]uint16) {
	if nBits == 16 {
		_ = g[15]
		dst[0] = binary.LittleEndian.Uint16(g[0:])
		dst[1] = binary.LittleEndian.Uint16(g[2:])
		dst[2] = binary.LittleEndian.Uint16(g[4:])
		dst[3] = binary.LittleEndian.Uint16(g[6:])
		dst[4] = binary.LittleEndian.Uint16(g[8:])
		dst[5] = binary.LittleEndian.Uint16(g[10:])
		dst[6] = binary.LittleEndian.Uint16(g[12:])
		dst[7] = binary.LittleEndian.Uint16(g[14:])
		return
	}
	_ = g[15]
	lo := binary.LittleEndian.Uint64(g[0:8])
	hi := binary.LittleEndian.Uint64(g[8:16])
	mask := (uint64(1) << nBits) - 1
	var bit uint
	for k := range 8 {
		if bit+nBits <= 64 {
			dst[k] = uint16((lo >> bit) & mask)
		} else if bit >= 64 {
			dst[k] = uint16((hi >> (bit - 64)) & mask)
		} else {
			dst[k] = uint16(((lo >> bit) | (hi << (64 - bit))) & mask)
		}
		bit += nBits
	}
}

func (z *unixZReader) refillGroup() error {
	if z.freeEnt > z.maxCode {
		z.nBits++
		if z.nBits == z.maxBits {
			z.maxCode = 1 << z.maxBits
		} else {
			z.maxCode = (1 << z.nBits) - 1
		}
	}
	if z.clearFlag {
		z.nBits = zInitBits
		z.maxCode = maxCodeForBits(zInitBits, z.maxBits)
		z.clearFlag = false
	}

	want := int(z.nBits)
	if z.inEnd-z.inPos < want {
		if err := z.fillGroupInput(want); err != nil {
			return err
		}
	}
	avail := z.inEnd - z.inPos
	if avail <= 0 {
		if z.readErr != nil {
			return z.readErr
		}
		return io.EOF
	}
	if avail >= want {
		if z.inEnd-z.inPos < 16 {
			// Ensure g[15] is safe to read in unpackGroup without reading stale bytes.
			clear(z.inBuf[z.inEnd : z.inPos+16])
		}
		unpackGroup(z.inBuf[z.inPos:], z.nBits, &z.group)
		z.inPos += want
		z.groupPos = 0
		z.groupLen = 8
		return nil
	}

	// Partial final group at EOF.
	nCodes := (avail << 3) / want
	if nCodes <= 0 {
		if z.readErr != nil {
			return z.readErr
		}
		return io.EOF
	}
	clear(z.inBuf[z.inEnd : z.inPos+16])
	unpackGroup(z.inBuf[z.inPos:], z.nBits, &z.group)
	z.inPos = z.inEnd
	z.groupPos = 0
	z.groupLen = nCodes
	return nil
}

func (z *unixZReader) decodeStep() error {
	z.outPos = 0
	z.outEnd = 0

	// Leave >= 65536 bytes of room so any valid LZW string (max length 65281) fits without inner bounds checks.
	const flushThreshold = zReadOutCap - zMaxMaxCode

	for z.outEnd <= flushThreshold {
		if z.clearFlag || z.groupPos >= z.groupLen || z.freeEnt > z.maxCode {
			if err := z.refillGroup(); err != nil {
				return err
			}
		}

		// Fast path inside an already-unpacked 8-code group when width won't change mid-loop.
		if !z.firstCode && z.nBits == z.maxBits && z.freeEnt == z.maxMaxCode {
			for z.groupPos < z.groupLen && z.outEnd <= flushThreshold {
				code := int(z.group[z.groupPos])
				z.groupPos++
				if code == zClearCode && z.blockMode {
					z.clearFlag = true
					z.freeEnt = zClearCode + 1
					z.firstCode = true
					break
				}
				if code >= z.freeEnt {
					return ErrCorruptZStream
				}
				if code < 256 {
					z.finChar = byte(code)
					z.outBuf[z.outEnd] = z.finChar
					z.outEnd++
					z.oldCode = code
					continue
				}
				slen := int(z.strLen[code])
				dst := z.outBuf[z.outEnd : z.outEnd+slen]
				c := code
				for i := slen - 1; i > 0; i-- {
					dst[i] = z.suffix[c]
					c = int(z.prefix[c])
				}
				z.finChar = z.suffix[c]
				dst[0] = z.finChar
				z.outEnd += slen
				z.oldCode = code
			}
			continue
		}

		code := int(z.group[z.groupPos])
		z.groupPos++

		if z.firstCode {
			if code >= 256 {
				return ErrCorruptZStream
			}
			z.firstCode = false
			z.oldCode = code
			z.finChar = byte(code)
			z.outBuf[z.outEnd] = z.finChar
			z.outEnd++
			continue
		}
		if code == zClearCode && z.blockMode {
			z.clearFlag = true
			z.freeEnt = zClearCode + 1
			z.firstCode = true
			continue
		}

		inCode := code
		if code >= z.freeEnt {
			if code > z.freeEnt {
				return ErrCorruptZStream
			}
			slen := int(z.strLen[z.oldCode]) + 1
			dst := z.outBuf[z.outEnd : z.outEnd+slen]
			dst[slen-1] = z.finChar
			c := z.oldCode
			for i := slen - 2; i > 0; i-- {
				dst[i] = z.suffix[c]
				c = int(z.prefix[c])
			}
			if slen > 1 {
				z.finChar = z.suffix[c]
				dst[0] = z.finChar
			}
			z.outEnd += slen
		} else if code < 256 {
			z.finChar = byte(code)
			z.outBuf[z.outEnd] = z.finChar
			z.outEnd++
		} else {
			slen := int(z.strLen[code])
			dst := z.outBuf[z.outEnd : z.outEnd+slen]
			c := code
			for i := slen - 1; i > 0; i-- {
				dst[i] = z.suffix[c]
				c = int(z.prefix[c])
			}
			z.finChar = z.suffix[c]
			dst[0] = z.finChar
			z.outEnd += slen
		}

		if z.freeEnt < z.maxMaxCode {
			z.prefix[z.freeEnt] = uint16(z.oldCode)
			z.suffix[z.freeEnt] = z.finChar
			z.strLen[z.freeEnt] = z.strLen[z.oldCode] + 1
			z.freeEnt++
		}
		z.oldCode = inCode
	}
	return nil
}

func (z *unixZReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for z.outPos >= z.outEnd {
		if z.err != nil {
			return 0, z.err
		}
		if err := z.decodeStep(); err != nil {
			z.err = err
			if z.outPos >= z.outEnd {
				return 0, err
			}
			break
		}
	}
	n := copy(p, z.outBuf[z.outPos:z.outEnd])
	z.outPos += n
	return n, nil
}

func (z *unixZReader) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for {
		if z.outPos < z.outEnd {
			rem := z.outBuf[z.outPos:z.outEnd]
			n, err := w.Write(rem)
			total += int64(n)
			z.outPos += n
			if err != nil {
				return total, err
			}
			if n != len(rem) {
				return total, io.ErrShortWrite
			}
		}
		if z.err != nil {
			if errors.Is(z.err, io.EOF) {
				return total, nil
			}
			return total, z.err
		}
		if err := z.decodeStep(); err != nil {
			z.err = err
		}
	}
}

type pooledUnixZReader struct {
	mu     sync.Mutex
	zr     *unixZReader
	failed bool
}

func (p *pooledUnixZReader) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.zr == nil {
		return 0, errZReaderClosed
	}
	n, err := p.zr.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		p.failed = true
	}
	return n, err
}

func (p *pooledUnixZReader) WriteTo(w io.Writer) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.zr == nil {
		return 0, errZReaderClosed
	}
	n, err := p.zr.WriteTo(w)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledUnixZReader) Close() error {
	p.mu.Lock()
	zr := p.zr
	failed := p.failed
	p.zr = nil
	p.mu.Unlock()
	if zr == nil {
		return nil
	}
	zr.src = nil
	if !failed && (zr.err == nil || errors.Is(zr.err, io.EOF)) {
		lzwReaderPool.Put(zr)
	}
	return nil
}

var lzwWriterPool = sync.Pool{
	New: func() any {
		return &unixZWriter{}
	},
}

// unixZWriter implements classic Unix compress (LZC) encoding with LSB-first variable-width
// codes (9..16 bits), nBits-byte group alignment, and adaptive block-mode CLEAR (code 256).
type unixZWriter struct {
	dst          io.Writer
	htab         [zHashSize]uint32
	overflow     map[uint32]uint16
	nBits        uint
	maxCode      int
	freeEnt      int
	clearFlag    bool
	hasEnt       bool
	ent          int
	bitBuf       uint64
	bitCnt       uint
	bytesInWidth int
	inCount      int64
	bytesOut     int64
	checkpoint   int64
	winInBase    int64
	winOutBase   int64
	bestRatio    int64
	outBuf       [zOutBufSize]byte
	outLen       int
	hdrWritten   bool
	closed       bool
	err          error
}

func newUnixZWriter(w io.Writer) (*unixZWriter, error) {
	if w == nil {
		return nil, errors.New("codec/lzw: output writer is nil")
	}
	zw := lzwWriterPool.Get().(*unixZWriter)
	zw.reset(w)
	return zw, nil
}

func (w *unixZWriter) reset(dst io.Writer) {
	clear(w.htab[:])
	if len(w.overflow) > 0 {
		clear(w.overflow)
	}
	w.dst = dst
	w.nBits = zInitBits
	w.maxCode = maxCodeForBits(zInitBits, zMaxBitsCap)
	w.freeEnt = zClearCode + 1
	w.clearFlag = false
	w.hasEnt = false
	w.ent = 0
	w.bitBuf = 0
	w.bitCnt = 0
	w.bytesInWidth = 0
	w.inCount = 0
	w.bytesOut = 0
	w.checkpoint = zCheckGap
	w.winInBase = 0
	w.winOutBase = 0
	w.bestRatio = 0
	w.outLen = 0
	w.hdrWritten = false
	w.closed = false
	w.err = nil
}

func (w *unixZWriter) flushOut() error {
	if w.outLen == 0 {
		return nil
	}
	written := 0
	for written < w.outLen {
		n, err := w.dst.Write(w.outBuf[written:w.outLen])
		written += n
		if err != nil {
			copy(w.outBuf[:w.outLen-written], w.outBuf[written:w.outLen])
			w.outLen -= written
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	w.outLen = 0
	return nil
}

func (w *unixZWriter) writeHeader() error {
	if w.hdrWritten {
		return nil
	}
	w.hdrWritten = true
	if w.outLen+3 > len(w.outBuf) {
		if err := w.flushOut(); err != nil {
			return err
		}
	}
	w.outBuf[w.outLen] = zMagic0
	w.outBuf[w.outLen+1] = zMagic1
	w.outBuf[w.outLen+2] = zBlockMask | byte(zMaxBitsCap)
	w.outLen += 3
	return nil
}

func (w *unixZWriter) flushGroupFull() error {
	for w.bitCnt > 0 {
		if w.outLen >= len(w.outBuf) {
			if err := w.flushOut(); err != nil {
				return err
			}
		}
		w.outBuf[w.outLen] = byte(w.bitBuf)
		w.outLen++
		w.bitBuf >>= 8
		if w.bitCnt >= 8 {
			w.bitCnt -= 8
		} else {
			w.bitCnt = 0
		}
		w.bytesInWidth++
		w.bytesOut++
	}
	if rem := w.bytesInWidth % int(w.nBits); rem != 0 {
		pad := int(w.nBits) - rem
		if w.outLen+pad > len(w.outBuf) {
			if err := w.flushOut(); err != nil {
				return err
			}
		}
		clear(w.outBuf[w.outLen : w.outLen+pad])
		w.outLen += pad
		w.bytesOut += int64(pad)
	}
	w.bytesInWidth = 0
	w.bitBuf = 0
	w.bitCnt = 0
	return nil
}

func (w *unixZWriter) flushGroupEOF() error {
	for w.bitCnt > 0 {
		if w.outLen >= len(w.outBuf) {
			if err := w.flushOut(); err != nil {
				return err
			}
		}
		w.outBuf[w.outLen] = byte(w.bitBuf)
		w.outLen++
		w.bitBuf >>= 8
		if w.bitCnt >= 8 {
			w.bitCnt -= 8
		} else {
			w.bitCnt = 0
		}
		w.bytesInWidth++
		w.bytesOut++
	}
	w.bitBuf = 0
	w.bitCnt = 0
	return nil
}

func (w *unixZWriter) putCode(code int) error {
	w.bitBuf |= uint64(code) << w.bitCnt
	w.bitCnt += w.nBits
	for w.bitCnt >= 32 {
		if w.outLen+4 > len(w.outBuf) {
			if err := w.flushOut(); err != nil {
				return err
			}
		}
		binary.LittleEndian.PutUint32(w.outBuf[w.outLen:], uint32(w.bitBuf))
		w.outLen += 4
		w.bitBuf >>= 32
		w.bitCnt -= 32
		w.bytesInWidth += 4
		w.bytesOut += 4
	}
	// Match Unix compress.c output(): check freeEnt > maxCode or clearFlag AFTER emitting code.
	if w.freeEnt > w.maxCode || w.clearFlag {
		if err := w.flushGroupFull(); err != nil {
			return err
		}
		if w.clearFlag {
			w.nBits = zInitBits
			w.maxCode = maxCodeForBits(w.nBits, zMaxBitsCap)
			w.clearFlag = false
		} else {
			w.nBits++
			w.maxCode = maxCodeForBits(w.nBits, zMaxBitsCap)
		}
	}
	return nil
}

func (w *unixZWriter) clBlock() error {
	w.checkpoint = w.inCount + zCheckGap
	dIn := w.inCount - w.winInBase
	dOut := w.bytesOut - w.winOutBase
	if dOut <= 0 {
		dOut = 1
	}
	var rat int64
	if dIn > 0x007fffff {
		rOut := dOut >> 8
		if rOut == 0 {
			rat = 0x7fffffff
		} else {
			rat = dIn / rOut
		}
	} else {
		rat = (dIn << 8) / dOut
	}
	w.winInBase = w.inCount
	w.winOutBase = w.bytesOut

	if rat >= w.bestRatio || rat*8 >= w.bestRatio*7 {
		if rat > w.bestRatio {
			w.bestRatio = rat
		}
		return nil
	}

	w.bestRatio = 0
	clear(w.htab[:])
	if len(w.overflow) > 0 {
		clear(w.overflow)
	}
	w.freeEnt = zClearCode + 1
	w.clearFlag = true
	if err := w.putCode(zClearCode); err != nil {
		return err
	}
	w.winInBase = w.inCount
	w.winOutBase = w.bytesOut
	return nil
}

func (w *unixZWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errZWriterClosed
	}
	if w.err != nil {
		return 0, w.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !w.hdrWritten {
		if err := w.writeHeader(); err != nil {
			w.err = err
			return 0, err
		}
	}

	total := len(p)
	consumed := 0
	if !w.hasEnt {
		w.ent = int(p[0])
		w.hasEnt = true
		w.inCount++
		p = p[1:]
		consumed = 1
	}

	htab := &w.htab
	ent := w.ent
	nBits := w.nBits
	maxCode := w.maxCode
	freeEnt := w.freeEnt
	bitBuf := w.bitBuf
	bitCnt := w.bitCnt
	outLen := w.outLen
	bytesInWidth := w.bytesInWidth
	bytesOut := w.bytesOut
	checkpoint := w.checkpoint
	inBase := w.inCount

	for idx, c := range p {
		key := (uint32(ent) << 8) | uint32(c)
		x := ((key ^ (key >> 8)) * 0x9e3779b1) & 0xFFFFFF
		h := x & zHashMask
		tagBits := (x & 0xFE0000) << 8
		var disp uint32

		entry := htab[h]
		if entry != 0 {
			if (entry ^ tagBits) < 0x10000 {
				ent = int(uint16(entry))
				continue
			}
			disp = 1
			found := false
			for disp < 511 {
				h = (h + 1) & zHashMask
				entry = htab[h]
				if entry == 0 {
					break
				}
				want := tagBits | (disp << 16)
				if (entry ^ want) < 0x10000 {
					ent = int(uint16(entry))
					found = true
					break
				}
				disp++
			}
			if found {
				continue
			}
			if disp == 511 {
				if code, ok := w.overflow[key]; ok {
					ent = int(code)
					continue
				}
			}
		}

		// Emit ent using local 64-bit bit-buffer.
		bitBuf |= uint64(ent) << bitCnt
		bitCnt += nBits
		if bitCnt >= 32 {
			if outLen+4 > zOutBufSize {
				w.outLen = outLen
				if err := w.flushOut(); err != nil {
					w.inCount = inBase + int64(idx)
					w.ent = ent
					w.freeEnt = freeEnt
					w.bitBuf = bitBuf
					w.bitCnt = bitCnt
					w.bytesInWidth = bytesInWidth
					w.bytesOut = bytesOut
					w.err = err
					return consumed + idx, err
				}
				outLen = w.outLen
			}
			binary.LittleEndian.PutUint32(w.outBuf[outLen:], uint32(bitBuf))
			outLen += 4
			bitBuf >>= 32
			bitCnt -= 32
			bytesInWidth += 4
			bytesOut += 4
		}

		if freeEnt > maxCode {
			w.outLen = outLen
			w.bitBuf = bitBuf
			w.bitCnt = bitCnt
			w.bytesInWidth = bytesInWidth
			w.bytesOut = bytesOut
			if err := w.flushGroupFull(); err != nil {
				w.inCount = inBase + int64(idx)
				w.ent = ent
				w.freeEnt = freeEnt
				w.err = err
				return consumed + idx, err
			}
			outLen = w.outLen
			bitBuf = w.bitBuf
			bitCnt = w.bitCnt
			bytesInWidth = w.bytesInWidth
			bytesOut = w.bytesOut
			nBits++
			maxCode = maxCodeForBits(nBits, zMaxBitsCap)
			w.nBits = nBits
			w.maxCode = maxCode
		}

		if freeEnt < zMaxMaxCode {
			if disp < 511 {
				htab[h&zHashMask] = tagBits | (disp << 16) | uint32(freeEnt)
			} else {
				if w.overflow == nil {
					w.overflow = make(map[uint32]uint16)
				}
				w.overflow[key] = uint16(freeEnt)
			}
			freeEnt++
		} else if inBase+int64(idx)+1 >= checkpoint {
			w.inCount = inBase + int64(idx) + 1
			w.ent = ent
			w.freeEnt = freeEnt
			w.nBits = nBits
			w.maxCode = maxCode
			w.bitBuf = bitBuf
			w.bitCnt = bitCnt
			w.outLen = outLen
			w.bytesInWidth = bytesInWidth
			w.bytesOut = bytesOut
			if err := w.clBlock(); err != nil {
				w.err = err
				return consumed + idx, err
			}
			freeEnt = w.freeEnt
			nBits = w.nBits
			maxCode = w.maxCode
			bitBuf = w.bitBuf
			bitCnt = w.bitCnt
			outLen = w.outLen
			bytesInWidth = w.bytesInWidth
			bytesOut = w.bytesOut
			checkpoint = w.checkpoint
		}
		ent = int(c)
	}

	w.inCount = inBase + int64(len(p))
	w.ent = ent
	w.freeEnt = freeEnt
	w.nBits = nBits
	w.maxCode = maxCode
	w.bitBuf = bitBuf
	w.bitCnt = bitCnt
	w.outLen = outLen
	w.bytesInWidth = bytesInWidth
	w.bytesOut = bytesOut
	return total, nil
}

func (w *unixZWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.err != nil {
		return w.err
	}
	if !w.hdrWritten {
		if err := w.writeHeader(); err != nil {
			w.err = err
			return err
		}
	}
	if w.hasEnt {
		if err := w.putCode(w.ent); err != nil {
			w.err = err
			return err
		}
		if err := w.flushGroupEOF(); err != nil {
			w.err = err
			return err
		}
	}
	if err := w.flushOut(); err != nil {
		w.err = err
		return err
	}
	w.dst = nil
	lzwWriterPool.Put(w)
	return nil
}
