// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	kpzip "github.com/klauspost/compress/zip"
	"github.com/klauspost/compress/zstd"
	"github.com/stangelandcl/ppmd"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	MethodDeflate64  uint16 = 9
	MethodBZip2      uint16 = 12
	MethodLZMA       uint16 = 14
	MethodZstdLegacy uint16 = 20
	MethodXZ         uint16 = 95
	MethodPPMd       uint16 = 98
)

func registerExtraDecompressors(zr *kpzip.Reader) {
	zr.RegisterDecompressor(MethodDeflate64, newDeflate64Reader)
	zr.RegisterDecompressor(MethodBZip2, newZipBZip2Reader)
	zr.RegisterDecompressor(MethodLZMA, newZipLZMAReader)
	zr.RegisterDecompressor(MethodZstdLegacy, newZipZstdReader)
	zr.RegisterDecompressor(MethodZstd, newZipZstdReader)
	zr.RegisterDecompressor(MethodXZ, newZipXZReader)
	zr.RegisterDecompressor(MethodPPMd, func(r io.Reader) io.ReadCloser {
		return newZipPPMdReader(r, -1)
	})
}

func newZipZstdReader(r io.Reader) io.ReadCloser {
	if pooled, _ := zstdDecPool.Get().(*zstd.Decoder); pooled != nil {
		if err := pooled.Reset(r); err == nil {
			return &pooledZstdReader{dec: pooled}
		}
		pooled.Close()
	}
	dec, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return errReadCloser{err: err}
	}
	return dec.IOReadCloser()
}

func newZipBZip2Reader(r io.Reader) io.ReadCloser {
	return io.NopCloser(bzip2.NewReader(r))
}

// newZipLZMAReader decodes APPNOTE 5.8.8 ZIP Method 14 (4B header + 5B LZMA props -> 13B LZMA-Alone).
func newZipLZMAReader(r io.Reader) io.ReadCloser {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return errReadCloser{err: fmt.Errorf("zip/lzma: read header: %w", err)}
	}
	propSize := binary.LittleEndian.Uint16(hdr[2:4])
	if propSize != 5 {
		return errReadCloser{err: fmt.Errorf("zip/lzma: unexpected properties size %d", propSize)}
	}
	var props [5]byte
	if _, err := io.ReadFull(r, props[:]); err != nil {
		return errReadCloser{err: fmt.Errorf("zip/lzma: read properties: %w", err)}
	}
	var aloneHdr [13]byte
	copy(aloneHdr[0:5], props[:])
	binary.LittleEndian.PutUint64(aloneHdr[5:13], math.MaxUint64)
	lr, err := lzma.NewReader(io.MultiReader(bytes.NewReader(aloneHdr[:]), r))
	if err != nil {
		return errReadCloser{err: fmt.Errorf("zip/lzma: init decoder: %w", err)}
	}
	return io.NopCloser(lr)
}

func newZipXZReader(r io.Reader) io.ReadCloser {
	xr, err := uxz.NewReader(r)
	if err != nil {
		return errReadCloser{err: fmt.Errorf("zip/xz: init decoder: %w", err)}
	}
	return io.NopCloser(xr)
}

// newZipPPMdReader decodes ZIP Method 98 (PPMd) using the 2-byte parameter header (APPNOTE 5.8.9).
func newZipPPMdReader(r io.Reader, uncompressedSize int64) io.ReadCloser {
	var infoBuf [2]byte
	if _, err := io.ReadFull(r, infoBuf[:]); err != nil {
		return errReadCloser{err: fmt.Errorf("zip/ppmd: read header: %w", err)}
	}
	info := binary.LittleEndian.Uint16(infoBuf[:])
	order := int(info&0x0F) + 1
	memMB := int((info>>4)&0xFF) + 1
	memSize := memMB << 20
	if order < 2 || order > 64 || memMB < 1 || memMB > 256 {
		return errReadCloser{err: fmt.Errorf("zip/ppmd: invalid parameters order=%d memMB=%d", order, memMB)}
	}
	outSize := math.MaxInt
	if uncompressedSize >= 0 && uncompressedSize <= int64(math.MaxInt) {
		outSize = int(uncompressedSize)
	}
	pr, err := ppmd.NewH7zReader(r, order, memSize, outSize)
	if err != nil {
		return errReadCloser{err: fmt.Errorf("zip/ppmd: init decoder: %w", err)}
	}
	return io.NopCloser(&pr)
}

// ---------------------------------------------------------------------------
// Pure-Go Deflate64 (ZIP Method 9 / Enhanced Deflate) Inflater
// ---------------------------------------------------------------------------

const d64WinSize = 65536

var (
	d64LenBase = [29]uint32{
		3, 4, 5, 6, 7, 8, 9, 10,
		11, 13, 15, 17, 19, 23, 27, 31,
		35, 43, 51, 59, 67, 83, 99, 115,
		131, 163, 195, 227, 3, // code 285: base 3 + 16 extra bits
	}
	d64LenExtra = [29]uint8{
		0, 0, 0, 0, 0, 0, 0, 0,
		1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4,
		5, 5, 5, 5, 16, // code 285: 16 extra bits
	}
	d64DistBase = [32]uint32{
		1, 2, 3, 4, 5, 7, 9, 13,
		17, 25, 33, 49, 65, 97, 129, 193,
		257, 385, 513, 769, 1025, 1537, 2049, 3073,
		4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
	}
	d64DistExtra = [32]uint8{
		0, 0, 0, 0, 1, 1, 2, 2,
		3, 3, 4, 4, 5, 5, 6, 6,
		7, 7, 8, 8, 9, 9, 10, 10,
		11, 11, 12, 12, 13, 13, 14, 14,
	}
	d64CodeLenOrder = [19]int{
		16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
	}

	d64FixedLitHuff  = mustBuildD64FixedLit()
	d64FixedDistHuff = mustBuildD64FixedDist()
)

type d64Huff struct {
	maxBits   int
	count     [16]int
	firstCode [16]int
	firstSym  [16]int
	symbols   []uint16
}

func buildD64Huff(lengths []int) (d64Huff, error) {
	var h d64Huff
	for _, l := range lengths {
		if l < 0 || l > 15 {
			return h, errors.New("zip/deflate64: invalid huffman code length")
		}
		if l > 0 {
			h.count[l]++
			if l > h.maxBits {
				h.maxBits = l
			}
		}
	}
	if h.maxBits == 0 {
		return h, nil
	}
	code := 0
	total := 0
	var offs [16]int
	for bits := 1; bits <= h.maxBits; bits++ {
		code = (code + h.count[bits-1]) << 1
		h.firstCode[bits] = code
		h.firstSym[bits] = total
		offs[bits] = total
		total += h.count[bits]
	}
	h.symbols = make([]uint16, total)
	for sym, l := range lengths {
		if l > 0 {
			h.symbols[offs[l]] = uint16(sym)
			offs[l]++
		}
	}
	return h, nil
}

func mustBuildD64FixedLit() d64Huff {
	var lens [288]int
	for i := 0; i <= 143; i++ {
		lens[i] = 8
	}
	for i := 144; i <= 255; i++ {
		lens[i] = 9
	}
	for i := 256; i <= 279; i++ {
		lens[i] = 7
	}
	for i := 280; i <= 287; i++ {
		lens[i] = 8
	}
	h, _ := buildD64Huff(lens[:])
	return h
}

func mustBuildD64FixedDist() d64Huff {
	var lens [32]int
	for i := range lens {
		lens[i] = 5
	}
	h, _ := buildD64Huff(lens[:])
	return h
}

type d64BitReader struct {
	br      *bufio.Reader
	bitBuf  uint64
	numBits uint
}

func (r *d64BitReader) readBit() (uint32, error) {
	if r.numBits == 0 {
		b, err := r.br.ReadByte()
		if err != nil {
			return 0, err
		}
		r.bitBuf = uint64(b)
		r.numBits = 8
	}
	bit := uint32(r.bitBuf & 1)
	r.bitBuf >>= 1
	r.numBits--
	return bit, nil
}

func (r *d64BitReader) readBits(n uint) (uint32, error) {
	for r.numBits < n {
		b, err := r.br.ReadByte()
		if err != nil {
			return 0, err
		}
		r.bitBuf |= uint64(b) << r.numBits
		r.numBits += 8
	}
	val := uint32(r.bitBuf & ((uint64(1) << n) - 1))
	r.bitBuf >>= n
	r.numBits -= n
	return val, nil
}

func (r *d64BitReader) alignByte() {
	drop := r.numBits & 7
	r.bitBuf >>= drop
	r.numBits -= drop
}

func (r *d64BitReader) readByteAligned() (byte, error) {
	if r.numBits >= 8 {
		b := byte(r.bitBuf & 0xff)
		r.bitBuf >>= 8
		r.numBits -= 8
		return b, nil
	}
	return r.br.ReadByte()
}

func (r *d64BitReader) decodeHuff(h *d64Huff) (uint16, error) {
	if h.maxBits == 0 {
		return 0, errors.New("zip/deflate64: empty huffman table")
	}
	code := 0
	for bits := 1; bits <= h.maxBits; bits++ {
		b, err := r.readBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | int(b)
		if code < h.firstCode[bits]+h.count[bits] {
			return h.symbols[h.firstSym[bits]+(code-h.firstCode[bits])], nil
		}
	}
	return 0, errors.New("zip/deflate64: invalid huffman code")
}

type deflate64Reader struct {
	br      d64BitReader
	win     [d64WinSize]byte
	winPos  int
	winFull bool

	// Active block state
	inBlock    bool
	finalBlock bool
	storedRem  int
	litHuff    d64Huff
	distHuff   d64Huff

	// Pending match copy state
	copyDist int
	copyRem  int

	err error
}

func newDeflate64Reader(r io.Reader) io.ReadCloser {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 4096)
	}
	return &deflate64Reader{
		br: d64BitReader{br: br},
	}
}

func (d *deflate64Reader) Close() error { return nil }

func (d *deflate64Reader) emitByte(dst []byte, pos int, b byte) int {
	d.win[d.winPos] = b
	d.winPos++
	if d.winPos == d64WinSize {
		d.winPos = 0
		d.winFull = true
	}
	dst[pos] = b
	return pos + 1
}

func (d *deflate64Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if d.err != nil {
		return 0, d.err
	}

	written := 0
	for written < len(p) {
		// 1. Drain any pending LZ77 match copy.
		if d.copyRem > 0 {
			for d.copyRem > 0 && written < len(p) {
				srcIdx := (d.winPos - d.copyDist) & (d64WinSize - 1)
				written = d.emitByte(p, written, d.win[srcIdx])
				d.copyRem--
			}
			continue
		}

		// 2. Drain any pending stored block bytes.
		if d.storedRem > 0 {
			for d.storedRem > 0 && written < len(p) {
				b, err := d.br.readByteAligned()
				if err != nil {
					if errors.Is(err, io.EOF) {
						err = io.ErrUnexpectedEOF
					}
					d.err = err
					return written, err
				}
				written = d.emitByte(p, written, b)
				d.storedRem--
			}
			if d.storedRem == 0 {
				d.inBlock = false
				if d.finalBlock {
					d.err = io.EOF
					return written, io.EOF
				}
			}
			continue
		}

		// 3. Start next block if not inside one.
		if !d.inBlock {
			bfinal, err := d.br.readBit()
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				d.err = err
				return written, err
			}
			btype, err := d.br.readBits(2)
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				d.err = err
				return written, err
			}
			d.finalBlock = bfinal != 0
			switch btype {
			case 0: // Stored block
				d.br.alignByte()
				var hdr [4]byte
				for i := range 4 {
					b, bErr := d.br.readByteAligned()
					if bErr != nil {
						if errors.Is(bErr, io.EOF) {
							bErr = io.ErrUnexpectedEOF
						}
						d.err = bErr
						return written, bErr
					}
					hdr[i] = b
				}
				blen := binary.LittleEndian.Uint16(hdr[0:2])
				nlen := binary.LittleEndian.Uint16(hdr[2:4])
				if blen != ^nlen {
					d.err = errors.New("zip/deflate64: stored block length mismatch")
					return written, d.err
				}
				d.storedRem = int(blen)
				d.inBlock = d.storedRem > 0
				if d.storedRem == 0 && d.finalBlock {
					d.err = io.EOF
					return written, io.EOF
				}
				continue
			case 1: // Fixed Huffman
				d.litHuff = d64FixedLitHuff
				d.distHuff = d64FixedDistHuff
				d.inBlock = true
			case 2: // Dynamic Huffman
				if err := d.readDynamicTables(); err != nil {
					d.err = err
					return written, err
				}
				d.inBlock = true
			default:
				d.err = errors.New("zip/deflate64: reserved block type 3")
				return written, d.err
			}
		}

		// 4. Decode Huffman symbol.
		sym, err := d.br.decodeHuff(&d.litHuff)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			d.err = err
			return written, err
		}
		if sym < 256 {
			written = d.emitByte(p, written, byte(sym))
			continue
		}
		if sym == 256 {
			d.inBlock = false
			if d.finalBlock {
				d.err = io.EOF
				return written, io.EOF
			}
			continue
		}
		lenIdx := int(sym) - 257
		if lenIdx < 0 || lenIdx >= len(d64LenBase) {
			d.err = fmt.Errorf("zip/deflate64: invalid length symbol %d", sym)
			return written, d.err
		}
		length := int(d64LenBase[lenIdx])
		if eb := d64LenExtra[lenIdx]; eb > 0 {
			extra, err := d.br.readBits(uint(eb))
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				d.err = err
				return written, err
			}
			length += int(extra)
		}

		distSym, err := d.br.decodeHuff(&d.distHuff)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			d.err = err
			return written, err
		}
		if int(distSym) >= len(d64DistBase) {
			d.err = fmt.Errorf("zip/deflate64: invalid distance symbol %d", distSym)
			return written, d.err
		}
		dist := int(d64DistBase[distSym])
		if eb := d64DistExtra[distSym]; eb > 0 {
			extra, err := d.br.readBits(uint(eb))
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				d.err = err
				return written, err
			}
			dist += int(extra)
		}
		if dist < 1 || dist > d64WinSize || (!d.winFull && dist > d.winPos) {
			d.err = fmt.Errorf("zip/deflate64: invalid back-reference distance %d", dist)
			return written, d.err
		}
		d.copyDist = dist
		d.copyRem = length
	}
	return written, nil
}

func (d *deflate64Reader) readDynamicTables() error {
	hlitBits, err := d.br.readBits(5)
	if err != nil {
		return err
	}
	hdistBits, err := d.br.readBits(5)
	if err != nil {
		return err
	}
	hclenBits, err := d.br.readBits(4)
	if err != nil {
		return err
	}
	hlit := int(hlitBits) + 257
	hdist := int(hdistBits) + 1
	hclen := int(hclenBits) + 4
	if hlit > 286 || hdist > 32 {
		return errors.New("zip/deflate64: invalid dynamic header counts")
	}

	var clLens [19]int
	for i := range hclen {
		v, err := d.br.readBits(3)
		if err != nil {
			return err
		}
		clLens[d64CodeLenOrder[i]] = int(v)
	}
	clHuff, err := buildD64Huff(clLens[:])
	if err != nil {
		return err
	}

	total := hlit + hdist
	lens := make([]int, total)
	for i := 0; i < total; {
		sym, err := d.br.decodeHuff(&clHuff)
		if err != nil {
			return err
		}
		switch {
		case sym < 16:
			lens[i] = int(sym)
			i++
		case sym == 16:
			if i == 0 {
				return errors.New("zip/deflate64: repeat with no previous length")
			}
			rep, err := d.br.readBits(2)
			if err != nil {
				return err
			}
			cnt := int(rep) + 3
			if i+cnt > total {
				return errors.New("zip/deflate64: code length overflow")
			}
			prev := lens[i-1]
			for range cnt {
				lens[i] = prev
				i++
			}
		case sym == 17:
			rep, err := d.br.readBits(3)
			if err != nil {
				return err
			}
			cnt := int(rep) + 3
			if i+cnt > total {
				return errors.New("zip/deflate64: code length overflow")
			}
			i += cnt
		case sym == 18:
			rep, err := d.br.readBits(7)
			if err != nil {
				return err
			}
			cnt := int(rep) + 11
			if i+cnt > total {
				return errors.New("zip/deflate64: code length overflow")
			}
			i += cnt
		default:
			return errors.New("zip/deflate64: invalid code length symbol")
		}
	}

	d.litHuff, err = buildD64Huff(lens[:hlit])
	if err != nil {
		return err
	}
	d.distHuff, err = buildD64Huff(lens[hlit:])
	return err
}
