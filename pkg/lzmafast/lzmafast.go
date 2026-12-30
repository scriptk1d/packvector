// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package lzmafast provides zero-allocation, multi-core fast LZMA1, LZMA2, and XZ
// block encoding and decoding primitives in pure Go (with optional amd64 AVX2 match-length acceleration).
package lzmafast

import (
	"errors"
	"sync"
)

const (
	// DefaultPropsByte is the standard LZMA properties byte for LC=3, LP=0, PB=2.
	DefaultPropsByte = byte(0x5d)

	MinDictCap     = 1 << 12
	MaxDictCap     = int64(1<<32 - 1)
	MaxFastDictCap = 16 << 20

	minMatchLen = 2
	maxMatchLen = 273

	probBits  = 11
	probInit  = uint16(1 << (probBits - 1)) // 1024
	moveBits  = 5
	numStates = 12
	maxPosCnt = 1 << 4 // 16 (supports PB <= 4)

	litProbsPerState = 0x300
	fastLitStates    = 1 << 4 // supports LC + LP <= 4 (standard LZMA2 & LC=3,LP=0)

	hashBits = 17
	hashSize = 1 << hashBits
	hashMul  = uint32(0x9E3779B1)
)

var (
	ErrInvalidProps   = errors.New("lzmafast: invalid LZMA properties")
	ErrInvalidDictCap = errors.New("lzmafast: invalid dictionary capacity")
	ErrCorruptStream  = errors.New("lzmafast: corrupt compressed stream")
	ErrSizeMismatch   = errors.New("lzmafast: uncompressed size mismatch")
)

// Properties holds LZMA coding context parameters (LC, LP, PB).
type Properties struct {
	LC int
	LP int
	PB int
}

// DecodeProps parses an LZMA property byte (< 225) into (LC, LP, PB).
func DecodeProps(code byte) (Properties, error) {
	if code >= 225 {
		return Properties{}, ErrInvalidProps
	}
	lc := int(code % 9)
	v := int(code / 9)
	lp := v % 5
	pb := v / 5
	return Properties{LC: lc, LP: lp, PB: pb}, nil
}

// Encode converts valid Properties to the canonical single-byte encoding.
func (p Properties) Encode() byte {
	return byte((p.PB*5+p.LP)*9 + p.LC)
}

// DecodeDictCap decodes an LZMA2 dictionary size code (0..40).
func DecodeDictCap(c byte) (int64, error) {
	if c > 40 {
		return 0, ErrInvalidDictCap
	}
	if c == 40 {
		return MaxDictCap, nil
	}
	return (2 | int64(c)&1) << (11 + uint((c>>1)&0x1f)), nil
}

// EncodeDictCap returns the smallest LZMA2 dictionary size code whose capacity >= n.
func EncodeDictCap(n int64) byte {
	if n <= MinDictCap {
		return 0
	}
	var a, b byte = 0, 40
	for a < b {
		mid := a + (b-a)>>1
		m, _ := DecodeDictCap(mid)
		if n <= m {
			if n == m {
				return mid
			}
			b = mid
		} else {
			a = mid + 1
		}
	}
	return a
}

// IsValidLZMA1DictSize validates a classic LZMA-Alone header dictionary size.
func IsValidLZMA1DictSize(d uint32) bool {
	if d < MinDictCap || d > 256<<20 {
		return false
	}
	if d&(d-1) == 0 {
		return true
	}
	if d%3 == 0 {
		q := d / 3
		return q&(q-1) == 0
	}
	return false
}

// lenProbs stores flat probability tables for LZMA match/rep length coding.
type lenProbs struct {
	choice [2]uint16
	low    [maxPosCnt][8]uint16
	mid    [maxPosCnt][8]uint16
	high   [256]uint16
}

// lzmaState holds the complete LZMA probability tables and coding state in a single flat struct.
// For LC+LP <= 4 (all LZMA2 and standard LC=3,LP=0 LZMA1), litFast requires zero heap allocations.
type lzmaState struct {
	rep         [4]uint32
	state       uint32
	lc          uint32
	lpMask      uint32
	pbMask      uint32
	isMatch     [16 << 4]uint16
	isRep       [16]uint16
	isRepG0     [16]uint16
	isRepG1     [16]uint16
	isRepG2     [16]uint16
	isRepG0Long [16 << 4]uint16
	lenProb     lenProbs
	repLenProb  lenProbs
	posSlot     [4][64]uint16
	posModel    [10][32]uint16 // posSlots 4..13 use 2,2,4,4,8,8,16,16,32,32 entries
	align       [16]uint16
	litFast     [fastLitStates * litProbsPerState]uint16
	litExtra    []uint16 // non-nil only when LC+LP > 4 in unusual LZMA1 streams
}

var (
	litUpdateState      = [16]uint32{0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5}
	matchUpdateState    = [16]uint32{7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10}
	repUpdateState      = [16]uint32{8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11}
	shortRepUpdateState = [16]uint32{9, 9, 9, 9, 9, 9, 9, 11, 11, 11, 11, 11}

	probUpdateTable = func() (t [4096]uint16) {
		for pr := range 2048 {
			t[pr<<1] = uint16(pr + ((2048 - pr) >> moveBits))
			t[(pr<<1)|1] = uint16(pr - (pr >> moveBits))
		}
		return t
	}()

	initStateTemplate = buildInitStateTemplate()
)

func buildInitStateTemplate() lzmaState {
	var s lzmaState
	for i := range s.isMatch {
		s.isMatch[i] = probInit
	}
	for i := range s.isRep {
		s.isRep[i] = probInit
		s.isRepG0[i] = probInit
		s.isRepG1[i] = probInit
		s.isRepG2[i] = probInit
	}
	for i := range s.isRepG0Long {
		s.isRepG0Long[i] = probInit
	}
	s.lenProb.choice = [2]uint16{probInit, probInit}
	s.repLenProb.choice = [2]uint16{probInit, probInit}
	for i := range s.lenProb.low {
		for j := range s.lenProb.low[i] {
			s.lenProb.low[i][j] = probInit
			s.lenProb.mid[i][j] = probInit
			s.repLenProb.low[i][j] = probInit
			s.repLenProb.mid[i][j] = probInit
		}
	}
	for i := range s.lenProb.high {
		s.lenProb.high[i] = probInit
		s.repLenProb.high[i] = probInit
	}
	for i := range s.posSlot {
		for j := range s.posSlot[i] {
			s.posSlot[i][j] = probInit
		}
	}
	for i := range s.posModel {
		for j := range s.posModel[i] {
			s.posModel[i][j] = probInit
		}
	}
	for i := range s.align {
		s.align[i] = probInit
	}
	for i := range s.litFast {
		s.litFast[i] = probInit
	}
	return s
}

func (s *lzmaState) reset(p Properties) {
	extra := s.litExtra
	*s = initStateTemplate
	s.lc = uint32(p.LC)
	s.lpMask = (uint32(1) << uint(p.LP)) - 1
	s.pbMask = (uint32(1) << uint(p.PB)) - 1
	needLit := litProbsPerState << uint(p.LC+p.LP)
	if needLit <= len(s.litFast) {
		s.litExtra = extra
	} else {
		if cap(extra) < needLit {
			extra = make([]uint16, needLit)
		} else {
			extra = extra[:needLit]
		}
		for i := range extra {
			extra[i] = probInit
		}
		s.litExtra = extra
	}
}

func (s *lzmaState) litSlice(litState uint32) []uint16 {
	off := int(litState) * litProbsPerState
	if s.litExtra != nil {
		return s.litExtra[off : off+litProbsPerState]
	}
	return s.litFast[off : off+litProbsPerState]
}

func (s *lzmaState) litArray(litState uint32) *[litProbsPerState]uint16 {
	if s.litExtra == nil {
		off := int(litState&0xf) * litProbsPerState
		return (*[litProbsPerState]uint16)(s.litFast[off : off+litProbsPerState])
	}
	off := int(litState) * litProbsPerState
	return (*[litProbsPerState]uint16)(s.litExtra[off : off+litProbsPerState])
}

// Fast-path pools to eliminate per-block/per-stream heap allocations.
type hashTable struct {
	t [hashSize]uint32
}

type hashTable2 struct {
	t [hashSize][2]uint32
}

var (
	statePool = sync.Pool{
		New: func() any { return new(lzmaState) },
	}
	buf64KPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64<<10)
			return &b
		},
	}
	buf512KPool = sync.Pool{
		New: func() any {
			b := make([]byte, (512<<10)+4096)
			return &b
		},
	}
	buf1MPool = sync.Pool{
		New: func() any {
			b := make([]byte, 1<<20)
			return &b
		},
	}
	buf4MPool = sync.Pool{
		New: func() any {
			b := make([]byte, 4<<20)
			return &b
		},
	}
)

func syncPoolHT() *sync.Pool {
	return &sync.Pool{
		New: func() any { return new(hashTableWithBase) },
	}
}

func syncPoolHT2() *sync.Pool {
	return &sync.Pool{
		New: func() any { return new(hashTable2WithBase) },
	}
}

func getState() *lzmaState {
	return statePool.Get().(*lzmaState)
}

func putState(s *lzmaState) {
	if s != nil {
		s.litExtra = nil
		statePool.Put(s)
	}
}

func getBufTiered(need int) ([]byte, *[]byte, int) {
	switch {
	case need <= 64<<10:
		p := buf64KPool.Get().(*[]byte)
		return (*p)[:need], p, 64 << 10
	case need <= 512<<10:
		p := buf512KPool.Get().(*[]byte)
		return (*p)[:need], p, 512 << 10
	case need <= 1<<20:
		p := buf1MPool.Get().(*[]byte)
		return (*p)[:need], p, 1 << 20
	case need <= 4<<20:
		p := buf4MPool.Get().(*[]byte)
		return (*p)[:need], p, 4 << 20
	default:
		b := make([]byte, need)
		return b, nil, 0
	}
}

func putBufTiered(p *[]byte, tier int) {
	if p == nil {
		return
	}
	switch tier {
	case 64 << 10:
		*p = (*p)[:64<<10]
		buf64KPool.Put(p)
	case 512 << 10:
		*p = (*p)[:512<<10]
		buf512KPool.Put(p)
	case 1 << 20:
		*p = (*p)[:1<<20]
		buf1MPool.Put(p)
	case 4 << 20:
		*p = (*p)[:4<<20]
		buf4MPool.Put(p)
	}
}

func getChunk64K() *[]byte {
	return buf64KPool.Get().(*[]byte)
}

func putChunk64K(p *[]byte) {
	if p != nil && cap(*p) >= 64<<10 {
		*p = (*p)[:64<<10]
		buf64KPool.Put(p)
	}
}

func getBuf512K() *[]byte {
	return buf512KPool.Get().(*[]byte)
}

func putBuf512K(p *[]byte) {
	if p != nil && cap(*p) >= 512<<10 {
		*p = (*p)[:512<<10]
		buf512KPool.Put(p)
	}
}
