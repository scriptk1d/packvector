// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"errors"
	"io"
)

const rangeTop = uint32(1 << 24)

// rangeEncoder encodes LZMA probability bits directly into a growable byte slice.
type rangeEncoder struct {
	buf      []byte
	nrange   uint32
	low      uint64
	cacheLen int
	cache    byte
}

func (e *rangeEncoder) reset(dst []byte) {
	e.buf = dst[:0]
	e.nrange = 0xffffffff
	e.low = 0
	e.cacheLen = 1
	e.cache = 0
}

func (e *rangeEncoder) upperBoundBytes() int {
	return len(e.buf) + e.cacheLen + 4
}

//go:noinline
func (e *rangeEncoder) shiftLowSlow(hi byte, low32 uint32) {
	if low32 < 0xff000000 || hi != 0 {
		tmp := e.cache
		for n := e.cacheLen; n > 0; n-- {
			e.buf = append(e.buf, tmp+hi)
			tmp = 0xff
		}
		e.cacheLen = 1
		e.cache = byte(low32 >> 24)
		e.low = uint64(low32 << 8)
		return
	}
	e.cacheLen++
	e.low = uint64(low32 << 8)
}

func (e *rangeEncoder) shiftLow() {
	low32 := uint32(e.low)
	hi := byte(e.low >> 32)
	n := len(e.buf)
	if (low32 < 0xff000000 || hi != 0) && e.cacheLen == 1 && n < cap(e.buf) {
		b := e.buf[:n+1]
		b[n] = e.cache + hi
		e.buf = b
		e.cache = byte(low32 >> 24)
		e.low = uint64(low32 << 8)
		return
	}
	e.shiftLowSlow(hi, low32)
}

func (e *rangeEncoder) encodeBit(p *uint16, bit uint32) {
	pr := uint32(*p)
	bound := (e.nrange >> probBits) * pr
	if bit == 0 {
		e.nrange = bound
		*p = uint16(pr + ((2048 - pr) >> moveBits))
	} else {
		e.low += uint64(bound)
		e.nrange -= bound
		*p = uint16(pr - (pr >> moveBits))
	}
	if e.nrange < rangeTop {
		e.nrange <<= 8
		e.shiftLow()
	}
}

func (e *rangeEncoder) encodeDirectBits(v uint32, nBits int) {
	for i := nBits - 1; i >= 0; i-- {
		e.nrange >>= 1
		e.low += uint64(e.nrange) & (0 - (uint64(v>>uint(i)) & 1))
		if e.nrange < rangeTop {
			e.nrange <<= 8
			e.shiftLow()
		}
	}
}

func (e *rangeEncoder) encodeTree(probs []uint16, nBits int, v uint32) {
	m := uint32(1)
	for i := nBits - 1; i >= 0; i-- {
		b := (v >> uint(i)) & 1
		e.encodeBit(&probs[m], b)
		m = (m << 1) | b
	}
}

func (e *rangeEncoder) encodeReverseTree(probs []uint16, nBits int, v uint32) {
	m := uint32(1)
	for i := 0; i < nBits; i++ {
		b := v & 1
		v >>= 1
		e.encodeBit(&probs[m], b)
		m = (m << 1) | b
	}
}

func (e *rangeEncoder) flush() []byte {
	for range 5 {
		e.shiftLow()
	}
	return e.buf
}

// rangeDecoder decodes LZMA probability bits from an in-memory buffer with optional streaming refill.
type rangeDecoder struct {
	nrange uint32
	code   uint32
	buf    []byte
	pos    int
	end    int
	r      io.Reader
	eof    bool
	err    error
}

func (d *rangeDecoder) initSlice(src []byte) error {
	d.nrange = 0xffffffff
	d.code = 0
	d.buf = src
	d.pos = 0
	d.end = len(src)
	d.r = nil
	d.eof = true
	d.err = nil
	if len(src) < 5 {
		return io.ErrUnexpectedEOF
	}
	if src[0] != 0 {
		return errors.New("lzmafast: range stream leading byte must be zero")
	}
	d.code = uint32(src[1])<<24 | uint32(src[2])<<16 | uint32(src[3])<<8 | uint32(src[4])
	d.pos = 5
	if d.code >= d.nrange {
		return ErrCorruptStream
	}
	return nil
}

func (d *rangeDecoder) initReader(r io.Reader, scratch []byte) error {
	d.nrange = 0xffffffff
	d.code = 0
	d.buf = scratch
	d.pos = 0
	d.end = 0
	d.r = r
	d.eof = false
	d.err = nil

	var head [5]byte
	for i := range 5 {
		b, err := d.readByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		head[i] = b
	}
	if head[0] != 0 {
		return errors.New("lzmafast: range stream leading byte must be zero")
	}
	d.code = uint32(head[1])<<24 | uint32(head[2])<<16 | uint32(head[3])<<8 | uint32(head[4])
	if d.code >= d.nrange {
		return ErrCorruptStream
	}
	return nil
}

func (d *rangeDecoder) ensureFast(need int) bool {
	if d.end-d.pos >= need {
		return true
	}
	if d.r == nil || d.eof || d.err != nil {
		return false
	}
	rem := d.end - d.pos
	if rem > 0 {
		copy(d.buf[:rem], d.buf[d.pos:d.end])
	}
	d.pos = 0
	d.end = rem
	for d.end < need {
		n, err := d.r.Read(d.buf[d.end:])
		if n > 0 {
			d.end += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				d.eof = true
			} else {
				d.err = err
			}
			break
		}
		if n == 0 {
			break
		}
	}
	return d.end-d.pos >= need
}

func (d *rangeDecoder) refill() error {
	if d.err != nil {
		return d.err
	}
	if d.r == nil || d.eof {
		d.err = io.ErrUnexpectedEOF
		return d.err
	}
	for {
		n, err := d.r.Read(d.buf)
		if n > 0 {
			d.pos = 0
			d.end = n
			if errors.Is(err, io.EOF) {
				d.eof = true
			} else if err != nil {
				d.err = err
			}
			return nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				d.eof = true
				d.err = io.ErrUnexpectedEOF
			} else {
				d.err = err
			}
			return d.err
		}
	}
}

func (d *rangeDecoder) readByte() (byte, error) {
	if d.pos >= d.end {
		if err := d.refill(); err != nil {
			return 0, err
		}
	}
	b := d.buf[d.pos]
	d.pos++
	return b, nil
}

//go:noinline
func (d *rangeDecoder) normalizeSlow() error {
	b, err := d.readByte()
	if err != nil {
		return err
	}
	d.code = (d.code << 8) | uint32(b)
	return nil
}

func (d *rangeDecoder) decodeBit(p *uint16) (uint32, error) {
	pr := uint32(*p)
	bound := (d.nrange >> probBits) * pr
	diff := int64(bound) - 1 - int64(d.code)
	negBit := uint32(diff >> 63)
	m := ^negBit
	d.code -= bound & negBit
	d.nrange = (bound & m) | ((d.nrange - bound) & negBit)
	*p = uint16(pr + (64 & m) - ((pr + (31 & m)) >> moveBits))
	if d.nrange < rangeTop {
		d.nrange <<= 8
		if d.pos < d.end {
			d.code = (d.code << 8) | uint32(d.buf[d.pos])
			d.pos++
		} else {
			if err := d.normalizeSlow(); err != nil {
				return 0, err
			}
		}
	}
	return negBit & 1, nil
}

func (d *rangeDecoder) decodeDirectBits(nBits int) (uint32, error) {
	var v uint32
	for range nBits {
		d.nrange >>= 1
		d.code -= d.nrange
		t := 0 - (d.code >> 31)
		d.code += d.nrange & t
		v = (v << 1) | ((t + 1) & 1)
		if d.nrange < rangeTop {
			d.nrange <<= 8
			if d.pos < d.end {
				d.code = (d.code << 8) | uint32(d.buf[d.pos])
				d.pos++
			} else {
				if err := d.normalizeSlow(); err != nil {
					return 0, err
				}
			}
		}
	}
	return v, nil
}

func (d *rangeDecoder) decodeTree(probs []uint16, nBits int) (uint32, error) {
	m := uint32(1)
	for range nBits {
		b, err := d.decodeBit(&probs[m])
		if err != nil {
			return 0, err
		}
		m = (m << 1) | b
	}
	return m - (uint32(1) << uint(nBits)), nil
}

func (d *rangeDecoder) decodeReverseTree(probs []uint16, nBits int) (uint32, error) {
	m := uint32(1)
	var v uint32
	for i := 0; i < nBits; i++ {
		b, err := d.decodeBit(&probs[m])
		if err != nil {
			return 0, err
		}
		m = (m << 1) | b
		v |= b << uint(i)
	}
	return v, nil
}

func (d *rangeDecoder) possiblyAtEnd() bool {
	return d.code == 0
}
