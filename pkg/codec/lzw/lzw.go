// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package lzw implements a pure-Go Unix compress (.Z / .tar.Z) LZW stream codec
// supporting both standard and block-mode (CLEAR code 256) bitstreams (9..16 bits).
package lzw

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"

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
)

var ErrCorruptZStream = errors.New("codec/lzw: invalid or corrupt Unix .Z stream")

func init() {
	codec.Register(Driver{})
}

// Driver implements Unix compress (.Z) decompression for raw .Z and .tar.Z containers.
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
	return io.NopCloser(zr), nil
}

func (Driver) NewWriter(_ io.Writer, _ codec.Options) (io.WriteCloser, error) {
	return nil, errors.New("codec/lzw: Unix .Z encoding is read-only")
}

// unixZReader implements classic Unix compress (LZC) decoding with LSB-first variable-width codes
// and block-mode CLEAR (code 256) group alignment.
type unixZReader struct {
	br        *bufio.Reader
	maxBits   uint
	blockMode bool

	nBits     uint
	maxCode   int
	freeEnt   int
	clearFlag bool
	firstCode bool
	oldCode   int
	finChar   byte
	inBuf     []byte
	inPos     int
	inSize    int
	bitPos    int
	eof       bool
	prefix    []int
	suffix    []byte
	stack     []byte
	outBuf    bytes.Buffer
	err       error
}

func maxCodeForBits(nBits, maxBits uint) int {
	if nBits >= maxBits {
		return 1 << maxBits
	}
	return (1 << nBits) - 1
}

func newUnixZReader(r io.Reader) (*unixZReader, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 64<<10)
	}
	var hdr [3]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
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
	tableSize := 1 << maxBits

	zr := &unixZReader{
		br:        br,
		maxBits:   maxBits,
		blockMode: blockMode,
		nBits:     zInitBits,
		maxCode:   maxCodeForBits(zInitBits, maxBits),
		freeEnt:   256,
		firstCode: true,
		inBuf:     make([]byte, zMaxBitsCap),
		prefix:    make([]int, tableSize),
		suffix:    make([]byte, tableSize),
		stack:     make([]byte, 0, tableSize),
	}
	if blockMode {
		zr.freeEnt = zClearCode + 1
	}
	for i := range 256 {
		zr.suffix[i] = byte(i)
	}
	return zr, nil
}

func (z *unixZReader) readCode() (int, error) {
	if z.clearFlag || z.bitPos >= z.inSize || z.freeEnt > z.maxCode {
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
		// Read a group of nBits bytes (8 codes).
		want := int(z.nBits)
		n, err := io.ReadFull(z.br, z.inBuf[:want])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return -1, err
		}
		if n == 0 {
			z.eof = true
			return -1, io.EOF
		}
		z.bitPos = 0
		z.inSize = (n << 3) - (int(z.nBits) - 1)
		if z.inSize <= 0 {
			z.eof = true
			return -1, io.EOF
		}
	}

	rOff := z.bitPos
	bitsLeft := z.nBits
	byteOff := rOff >> 3
	bitOff := uint(rOff & 7)

	code := int(z.inBuf[byteOff]) >> bitOff
	bitsGot := 8 - bitOff
	byteOff++
	bitsLeft -= bitsGot

	if bitsLeft >= 8 {
		code |= int(z.inBuf[byteOff]) << bitsGot
		byteOff++
		bitsGot += 8
		bitsLeft -= 8
	}
	if bitsLeft > 0 {
		mask := (1 << bitsLeft) - 1
		code |= (int(z.inBuf[byteOff]) & mask) << bitsGot
	}

	z.bitPos += int(z.nBits)
	return code, nil
}

func (z *unixZReader) Read(p []byte) (int, error) {
	for z.outBuf.Len() == 0 {
		if z.err != nil {
			return 0, z.err
		}
		if err := z.decodeStep(); err != nil {
			z.err = err
			if z.outBuf.Len() == 0 {
				return 0, err
			}
			break
		}
	}
	return z.outBuf.Read(p)
}

func (z *unixZReader) decodeStep() error {
	for z.outBuf.Len() < 4096 {
		code, err := z.readCode()
		if err != nil {
			return err
		}
		if z.firstCode {
			if code >= 256 {
				return ErrCorruptZStream
			}
			z.firstCode = false
			z.oldCode = code
			z.finChar = byte(code)
			z.outBuf.WriteByte(z.finChar)
			continue
		}
		if code == zClearCode && z.blockMode {
			clear(z.prefix[:256])
			z.clearFlag = true
			z.freeEnt = zClearCode + 1
			z.firstCode = true
			continue
		}

		inCode := code
		z.stack = z.stack[:0]
		if code >= z.freeEnt {
			if code > z.freeEnt {
				return ErrCorruptZStream
			}
			z.stack = append(z.stack, z.finChar)
			code = z.oldCode
		}
		steps := 0
		for code >= 256 {
			if code >= len(z.suffix) || steps > len(z.suffix) {
				return ErrCorruptZStream
			}
			z.stack = append(z.stack, z.suffix[code])
			code = z.prefix[code]
			steps++
		}
		z.finChar = z.suffix[code]
		z.stack = append(z.stack, z.finChar)

		for i := len(z.stack) - 1; i >= 0; i-- {
			z.outBuf.WriteByte(z.stack[i])
		}

		if z.freeEnt < (1 << z.maxBits) {
			z.prefix[z.freeEnt] = z.oldCode
			z.suffix[z.freeEnt] = z.finChar
			z.freeEnt++
		}
		z.oldCode = inCode
	}
	return nil
}
