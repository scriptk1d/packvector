// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
)

const (
	lzma2MaxCompressedChunk   = 1 << 16 // 64 KiB
	lzma2MaxUncompressedChunk = 1 << 21 // 2 MiB
	lzma2MaxRawChunk          = 1 << 16 // 64 KiB

	lzma2DefaultBlockSize = 256 << 10
	lzma2MidBlockSize     = 512 << 10
)

const (
	lzma2ChunkStateStart  = 0
	lzma2ChunkStateLZMA   = 1
	lzma2ChunkStateReset  = 2
	lzma2ChunkStateUncomp = 3
)

// EncodeLZMA2Block encodes src as a self-contained sequence of LZMA2 chunks (starting with dict+state reset),
// automatically falling back to uncompressed 0x01/0x02 chunks on incompressible spans.
// When writeEOS is true, a terminating 0x00 EOS byte is appended.
func EncodeLZMA2Block(dst, src []byte, dictCap int, level int, writeEOS bool) []byte {
	if len(src) == 0 {
		if writeEOS {
			dst = append(dst, 0x00)
		}
		return dst
	}
	if dictCap < MinDictCap {
		dictCap = MinDictCap
	}
	isFast := level > 0 && level <= 3

	s := getState()
	saved := getState()
	ht := getHT(len(src))
	reBufPtr := getChunk64K()
	var re rangeEncoder

	defer func() {
		putState(s)
		putState(saved)
		putHT(ht, len(src))
		putChunk64K(reBufPtr)
	}()

	cstate := lzma2ChunkStateStart
	pos := 0
	n := len(src)
	const propsByte = DefaultPropsByte
	props := Properties{LC: 3, LP: 0, PB: 2}

	for pos < n {
		if n-pos >= 4096 && isLikelyIncompressible(src[pos:pos+4096]) {
			endRaw := min(n, pos+4096)
			for endRaw < min(n, pos+lzma2MaxRawChunk) && n-endRaw >= 4096 && isLikelyIncompressible(src[endRaw:endRaw+4096]) {
				endRaw = min(min(n, pos+lzma2MaxRawChunk), endRaw+4096)
			}
			rawLen := endRaw - pos
			var uHdr [3]byte
			if cstate == lzma2ChunkStateStart {
				uHdr[0] = 0x01
				cstate = lzma2ChunkStateReset
			} else {
				uHdr[0] = 0x02
				if cstate != lzma2ChunkStateReset {
					cstate = lzma2ChunkStateUncomp
				}
			}
			binary.BigEndian.PutUint16(uHdr[1:3], uint16(rawLen-1))
			dst = append(dst, uHdr[:]...)
			dst = append(dst, src[pos:pos+rawLen]...)
			pos += rawLen
			continue
		}

		chunkStart := pos
		var ctrlBase byte
		hdrLen := 5
		needStateReset := false

		switch cstate {
		case lzma2ChunkStateStart:
			ctrlBase = 0xe0 // cLRND: reset state + props + dict
			hdrLen = 6
			needStateReset = true
		case lzma2ChunkStateReset:
			ctrlBase = 0xc0 // cLRN: reset state + props
			hdrLen = 6
			needStateReset = true
		default:
			ctrlBase = 0x80 // cL: keep state + props + dict
			hdrLen = 5
			*saved = *s
		}
		if needStateReset {
			s.reset(props)
		}

		re.reset(*reBufPtr)
		chunkEnd := min(n, chunkStart+lzma2MaxUncompressedChunk)
		pos = encodeFastRange(
			&re, s, ht, src,
			0, chunkStart, chunkEnd, 0, dictCap,
			lzma2MaxCompressedChunk-28, true, isFast,
		)
		compData := re.flush()
		u := pos - chunkStart
		c := len(compData)

		if u <= lzma2MaxRawChunk && c+hdrLen >= u+3 {
			// Uncompressed chunk is smaller or equal: emit 0x01 (at Start) or 0x02 (preserving dict).
			var uHdr [3]byte
			if cstate == lzma2ChunkStateStart {
				uHdr[0] = 0x01
				cstate = lzma2ChunkStateReset
			} else {
				uHdr[0] = 0x02
				if cstate != lzma2ChunkStateReset {
					*s = *saved
					cstate = lzma2ChunkStateUncomp
				}
			}
			binary.BigEndian.PutUint16(uHdr[1:3], uint16(u-1))
			dst = append(dst, uHdr[:]...)
			dst = append(dst, src[chunkStart:pos]...)
			continue
		}

		// Emit compressed chunk header + payload.
		uEnc := uint32(u - 1)
		cEnc := uint16(c - 1)
		var cHdr [6]byte
		cHdr[0] = ctrlBase | byte((uEnc>>16)&0x1f)
		binary.BigEndian.PutUint16(cHdr[1:3], uint16(uEnc))
		binary.BigEndian.PutUint16(cHdr[3:5], cEnc)
		if hdrLen == 6 {
			cHdr[5] = propsByte
		}
		dst = append(dst, cHdr[:hdrLen]...)
		dst = append(dst, compData...)
		cstate = lzma2ChunkStateLZMA
	}

	if writeEOS {
		dst = append(dst, 0x00)
	}
	return dst
}

// DecodeLZMA2Block decodes an entire LZMA2 stream (optionally terminated with 0x00)
// whose uncompressed length is at most cap(dst) or expectedLen (if > 0).
// If dst has enough capacity for the output, zero heap allocations occur.
func DecodeLZMA2Block(dst []byte, src []byte, expectedLen int) ([]byte, error) {
	if expectedLen >= 0 && cap(dst) >= expectedLen {
		dst = dst[:expectedLen]
	} else if expectedLen > 0 {
		dst = make([]byte, expectedLen)
	} else {
		dst = dst[:0]
	}

	s := getState()
	defer putState(s)

	var rd rangeDecoder
	pos := 0
	outPos := 0
	dictStart := 0
	cstate := lzma2ChunkStateStart

	for pos < len(src) {
		ctrl := src[pos]
		pos++
		if ctrl == 0x00 {
			if expectedLen >= 0 && outPos != expectedLen {
				return nil, ErrSizeMismatch
			}
			return dst[:outPos], nil
		}

		if ctrl < 0x80 {
			if ctrl != 0x01 && ctrl != 0x02 {
				return nil, ErrCorruptStream
			}
			if ctrl == 0x01 {
				if cstate != lzma2ChunkStateStart && cstate != lzma2ChunkStateLZMA &&
					cstate != lzma2ChunkStateReset && cstate != lzma2ChunkStateUncomp {
					return nil, ErrCorruptStream
				}
				dictStart = outPos
				cstate = lzma2ChunkStateReset
			} else {
				if cstate == lzma2ChunkStateStart {
					return nil, ErrCorruptStream
				}
				if cstate != lzma2ChunkStateReset {
					cstate = lzma2ChunkStateUncomp
				}
			}
			if pos+2 > len(src) {
				return nil, io.ErrUnexpectedEOF
			}
			uSize := int(binary.BigEndian.Uint16(src[pos:pos+2])) + 1
			pos += 2
			if pos+uSize > len(src) {
				return nil, io.ErrUnexpectedEOF
			}
			if expectedLen < 0 {
				if outPos+uSize > cap(dst) {
					grown := make([]byte, outPos, max(outPos+uSize, cap(dst)*2))
					copy(grown, dst[:outPos])
					dst = grown
				}
				dst = dst[:outPos+uSize]
			} else if outPos+uSize > len(dst) {
				return nil, ErrSizeMismatch
			}
			copy(dst[outPos:outPos+uSize], src[pos:pos+uSize])
			pos += uSize
			outPos += uSize
			continue
		}

		resetMode := (ctrl >> 5) & 3
		switch cstate {
		case lzma2ChunkStateStart:
			if resetMode != 3 {
				return nil, ErrCorruptStream
			}
		case lzma2ChunkStateReset:
			if resetMode < 2 {
				return nil, ErrCorruptStream
			}
		}

		needProps := resetMode >= 2
		hdrTail := 4
		if needProps {
			hdrTail = 5
		}
		if pos+hdrTail > len(src) {
			return nil, io.ErrUnexpectedEOF
		}
		uSize := ((int(ctrl&0x1f) << 16) | int(binary.BigEndian.Uint16(src[pos:pos+2]))) + 1
		cSize := int(binary.BigEndian.Uint16(src[pos+2:pos+4])) + 1
		pos += 4

		var props Properties
		if needProps {
			var err error
			props, err = DecodeProps(src[pos])
			if err != nil {
				return nil, err
			}
			if props.LC+props.LP > 4 {
				return nil, ErrInvalidProps
			}
			pos++
		}
		if pos+cSize > len(src) {
			return nil, io.ErrUnexpectedEOF
		}

		switch resetMode {
		case 1:
			p := Properties{LC: int(s.lc), LP: int(0), PB: int(0)}
			// Restore exact lc/lp/pb by counting bits in masks.
			for m := s.lpMask; m != 0; m >>= 1 {
				p.LP++
			}
			for m := s.pbMask; m != 0; m >>= 1 {
				p.PB++
			}
			s.reset(p)
		case 2:
			s.reset(props)
		case 3:
			dictStart = outPos
			s.reset(props)
		}

		if expectedLen < 0 {
			if outPos+uSize > cap(dst) {
				grown := make([]byte, outPos, max(outPos+uSize, cap(dst)*2))
				copy(grown, dst[:outPos])
				dst = grown
			}
			dst = dst[:outPos+uSize]
		} else if outPos+uSize > len(dst) {
			return nil, ErrSizeMismatch
		}

		if err := rd.initSlice(src[pos : pos+cSize]); err != nil {
			return nil, err
		}
		if err := decodeChunkLinear(&rd, s, dst, dictStart, outPos, uSize); err != nil {
			return nil, err
		}
		pos += cSize
		outPos += uSize
		cstate = lzma2ChunkStateLZMA
	}

	return nil, io.ErrUnexpectedEOF
}

// LZMA2WriteOptions configures a fast streaming (and optionally multi-core) LZMA2 writer.
type LZMA2WriteOptions struct {
	DictCap     int
	Level       int
	Concurrency int
	BlockSize   int
}

type lzma2ChunkRes struct {
	inPtr   *[]byte
	inTier  int
	outPtr  *[]byte
	outTier int
	data    []byte
	err     error
}

type lzma2Task struct {
	inPtr  *[]byte
	inTier int
	raw    []byte
	resCh  chan lzma2ChunkRes
}

// LZMA2Writer encodes an LZMA2 stream, scaling across CPU cores via independent cLRND blocks.
type LZMA2Writer struct {
	dst        io.Writer
	dictCap    int
	level      int
	blockSize  int
	workers    int
	curPtr     *[]byte
	curTier    int
	curBuf     []byte
	tasks      chan lzma2Task
	results    chan (<-chan lzma2ChunkRes)
	workerWG   sync.WaitGroup
	writerDone chan error
	errMu      sync.Mutex
	firstErr   error
	closed     bool
}

// NewLZMA2Writer creates a fast streaming LZMA2 writer (multi-core when Concurrency != 1).
func NewLZMA2Writer(w io.Writer, opts LZMA2WriteOptions) (*LZMA2Writer, error) {
	if w == nil {
		return nil, errors.New("lzmafast: nil writer")
	}
	dictCap := opts.DictCap
	if dictCap <= 0 {
		dictCap = 1 << 20
	}
	if dictCap < MinDictCap {
		dictCap = MinDictCap
	}
	blockSize := opts.BlockSize
	if blockSize <= 0 {
		if opts.Level > 0 && opts.Level <= 3 {
			blockSize = lzma2DefaultBlockSize
		} else {
			blockSize = lzma2MidBlockSize
		}
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	lw := &LZMA2Writer{
		dst:       w,
		dictCap:   dictCap,
		level:     opts.Level,
		blockSize: blockSize,
		workers:   workers,
	}
	inBuf, inPtr, inTier := getBufTiered(blockSize)
	lw.curPtr = inPtr
	lw.curTier = inTier
	lw.curBuf = inBuf[:0]

	if workers <= 1 {
		return lw, nil
	}

	window := min(max(workers*2, 4), 16)
	lw.tasks = make(chan lzma2Task, window)
	lw.results = make(chan (<-chan lzma2ChunkRes), window)
	lw.writerDone = make(chan error, 1)

	lw.workerWG.Add(workers)
	for range workers {
		go func() {
			defer lw.workerWG.Done()
			for t := range lw.tasks {
				if prev := lw.getErr(); prev != nil {
					t.resCh <- lzma2ChunkRes{inPtr: t.inPtr, inTier: t.inTier, err: prev}
					continue
				}
				outSeed, outPtr, outTier := getBufTiered(max(lw.blockSize/2+1024, 64<<10))
				enc := EncodeLZMA2Block(outSeed[:0], t.raw, lw.dictCap, lw.level, false)
				if outPtr != nil && cap(enc) > cap(*outPtr) {
					putBufTiered(outPtr, outTier)
					outPtr = nil
					outTier = 0
				}
				t.resCh <- lzma2ChunkRes{
					inPtr:   t.inPtr,
					inTier:  t.inTier,
					outPtr:  outPtr,
					outTier: outTier,
					data:    enc,
				}
			}
		}()
	}

	go func() {
		var firstErr error
		for resCh := range lw.results {
			res := <-resCh
			if firstErr == nil {
				if res.err != nil {
					firstErr = res.err
					lw.setErr(firstErr)
				} else if len(res.data) > 0 {
					if _, wErr := lw.dst.Write(res.data); wErr != nil {
						firstErr = wErr
						lw.setErr(firstErr)
					}
				}
			}
			putBufTiered(res.inPtr, res.inTier)
			putBufTiered(res.outPtr, res.outTier)
		}
		lw.writerDone <- firstErr
	}()

	return lw, nil
}

func (w *LZMA2Writer) setErr(err error) {
	if err == nil {
		return
	}
	w.errMu.Lock()
	if w.firstErr == nil {
		w.firstErr = err
	}
	w.errMu.Unlock()
}

func (w *LZMA2Writer) getErr() error {
	w.errMu.Lock()
	err := w.firstErr
	w.errMu.Unlock()
	return err
}

func (w *LZMA2Writer) submitChunk(ptr *[]byte, tier int, raw []byte) {
	resCh := make(chan lzma2ChunkRes, 1)
	w.results <- resCh
	w.tasks <- lzma2Task{inPtr: ptr, inTier: tier, raw: raw, resCh: resCh}
}

func (w *LZMA2Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("lzmafast: write to closed LZMA2 writer")
	}
	if w.workers > 1 {
		if err := w.getErr(); err != nil {
			return 0, err
		}
	}
	written := 0
	for len(p) > 0 {
		if w.workers <= 1 {
			if len(w.curBuf) == 0 && len(p) >= w.blockSize {
				outSeed, outPtr, outTier := getBufTiered(max(w.blockSize/2+1024, 64<<10))
				enc := EncodeLZMA2Block(outSeed[:0], p[:w.blockSize], w.dictCap, w.level, false)
				_, err := w.dst.Write(enc)
				putBufTiered(outPtr, outTier)
				if err != nil {
					return written, err
				}
				p = p[w.blockSize:]
				written += w.blockSize
				continue
			}
			space := w.blockSize - len(w.curBuf)
			take := min(space, len(p))
			w.curBuf = append(w.curBuf, p[:take]...)
			p = p[take:]
			written += take
			if len(w.curBuf) == w.blockSize {
				outSeed, outPtr, outTier := getBufTiered(max(w.blockSize/2+1024, 64<<10))
				enc := EncodeLZMA2Block(outSeed[:0], w.curBuf, w.dictCap, w.level, false)
				_, err := w.dst.Write(enc)
				putBufTiered(outPtr, outTier)
				w.curBuf = w.curBuf[:0]
				if err != nil {
					return written, err
				}
			}
			continue
		}

		if err := w.getErr(); err != nil {
			return written, err
		}
		space := w.blockSize - len(w.curBuf)
		take := min(space, len(p))
		w.curBuf = append(w.curBuf, p[:take]...)
		p = p[take:]
		written += take
		if len(w.curBuf) == w.blockSize {
			ptr := w.curPtr
			tier := w.curTier
			raw := w.curBuf
			inBuf, newPtr, newTier := getBufTiered(w.blockSize)
			w.curPtr = newPtr
			w.curTier = newTier
			w.curBuf = inBuf[:0]
			w.submitChunk(ptr, tier, raw)
		}
	}
	if w.workers > 1 {
		return written, w.getErr()
	}
	return written, nil
}

func (w *LZMA2Writer) Close() error {
	if w.closed {
		return w.firstErr
	}
	w.closed = true
	if w.workers <= 1 {
		var err error
		if len(w.curBuf) > 0 {
			outSeed, outPtr, outTier := getBufTiered(max(w.blockSize/2+1024, 64<<10))
			enc := EncodeLZMA2Block(outSeed[:0], w.curBuf, w.dictCap, w.level, true)
			_, err = w.dst.Write(enc)
			putBufTiered(outPtr, outTier)
		} else {
			_, err = w.dst.Write([]byte{0x00})
		}
		putBufTiered(w.curPtr, w.curTier)
		w.curPtr = nil
		w.curTier = 0
		w.curBuf = nil
		w.firstErr = err
		return err
	}

	if w.getErr() == nil && len(w.curBuf) > 0 {
		ptr := w.curPtr
		tier := w.curTier
		raw := w.curBuf
		w.curPtr = nil
		w.curTier = 0
		w.curBuf = nil
		w.submitChunk(ptr, tier, raw)
	} else {
		putBufTiered(w.curPtr, w.curTier)
		w.curPtr = nil
		w.curTier = 0
		w.curBuf = nil
	}
	close(w.tasks)
	w.workerWG.Wait()
	close(w.results)
	err := <-w.writerDone
	if err == nil {
		_, err = w.dst.Write([]byte{0x00})
		w.setErr(err)
	}
	return w.getErr()
}

// LZMA2Reader implements a fast, zero-alloc streaming LZMA2 decoder.
type LZMA2Reader struct {
	r         io.Reader
	s         *lzmaState
	props     Properties
	haveProps bool
	dict      *ringDict
	chunkPtr  *[]byte
	rd        rangeDecoder
	cstate    int
	inChunk   bool
	chunkRaw  bool
	chunkRem  int
	eos       bool
	err       error
	closed    bool
}

// NewLZMA2Reader creates a streaming LZMA2 decoder with pooled state, ring dictionary, and 64 KiB chunk buffer.
func NewLZMA2Reader(r io.Reader, dictCap int) (*LZMA2Reader, error) {
	if r == nil {
		return nil, errors.New("lzmafast: nil reader")
	}
	if dictCap <= 0 {
		dictCap = 8 << 20
	}
	if dictCap < MinDictCap {
		dictCap = MinDictCap
	}
	if int64(dictCap) > MaxDictCap {
		return nil, ErrInvalidDictCap
	}
	return &LZMA2Reader{
		r:        r,
		s:        getState(),
		dict:     newRingDict(dictCap),
		chunkPtr: getChunk64K(),
		cstate:   lzma2ChunkStateStart,
	}, nil
}

func (r *LZMA2Reader) release() {
	if r.s != nil {
		putState(r.s)
		r.s = nil
	}
	if r.dict != nil {
		r.dict.release()
		r.dict = nil
	}
	if r.chunkPtr != nil {
		putChunk64K(r.chunkPtr)
		r.chunkPtr = nil
	}
}

func (r *LZMA2Reader) Close() error {
	if !r.closed {
		r.closed = true
		r.release()
	}
	return nil
}

func (r *LZMA2Reader) startNextChunk() error {
	var hdr [6]byte
	if _, err := io.ReadFull(r.r, hdr[:1]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	ctrl := hdr[0]
	if ctrl == 0x00 {
		r.eos = true
		return io.EOF
	}
	if ctrl < 0x80 {
		if ctrl != 0x01 && ctrl != 0x02 {
			return ErrCorruptStream
		}
		if ctrl == 0x01 {
			r.dict.resetHistory()
			r.cstate = lzma2ChunkStateReset
		} else {
			if r.cstate == lzma2ChunkStateStart {
				return ErrCorruptStream
			}
			if r.cstate != lzma2ChunkStateReset {
				r.cstate = lzma2ChunkStateUncomp
			}
		}
		if _, err := io.ReadFull(r.r, hdr[1:3]); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		r.chunkRem = int(binary.BigEndian.Uint16(hdr[1:3])) + 1
		r.chunkRaw = true
		r.inChunk = true
		return nil
	}

	resetMode := (ctrl >> 5) & 3
	switch r.cstate {
	case lzma2ChunkStateStart:
		if resetMode != 3 {
			return ErrCorruptStream
		}
	case lzma2ChunkStateReset:
		if resetMode < 2 {
			return ErrCorruptStream
		}
	}
	needProps := resetMode >= 2
	tailLen := 4
	if needProps {
		tailLen = 5
	}
	if _, err := io.ReadFull(r.r, hdr[1:1+tailLen]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	uSize := ((int(ctrl&0x1f) << 16) | int(binary.BigEndian.Uint16(hdr[1:3]))) + 1
	cSize := int(binary.BigEndian.Uint16(hdr[3:5])) + 1
	if needProps {
		p, err := DecodeProps(hdr[5])
		if err != nil {
			return err
		}
		if p.LC+p.LP > 4 {
			return ErrInvalidProps
		}
		r.props = p
		r.haveProps = true
	} else if !r.haveProps {
		return ErrCorruptStream
	}

	switch resetMode {
	case 1:
		r.s.reset(r.props)
	case 2:
		r.s.reset(r.props)
	case 3:
		r.dict.resetHistory()
		r.s.reset(r.props)
	}

	buf := (*r.chunkPtr)[:cSize]
	if _, err := io.ReadFull(r.r, buf); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if err := r.rd.initSlice(buf); err != nil {
		return err
	}
	r.chunkRem = uSize
	r.chunkRaw = false
	r.inChunk = true
	r.cstate = lzma2ChunkStateLZMA
	return nil
}

func (r *LZMA2Reader) decodeLZMAByteOrMatch() error {
	s := r.s
	d := r.dict
	rd := &r.rd

	pos := int(d.total)
	posState := uint32(pos) & s.pbMask
	state := s.state
	b, err := rd.decodeBit(&s.isMatch[(state<<4)|posState])
	if err != nil {
		return err
	}
	if b == 0 {
		prev := d.prevByte()
		var matchByte byte
		if s.state >= 7 {
			matchByte = d.byteAt(int(s.rep[0]) + 1)
		}
		lit, err := decodeLiteral(rd, s, prev, matchByte, pos)
		if err != nil {
			return err
		}
		d.writeByte(lit)
		r.chunkRem--
		return nil
	}

	b, err = rd.decodeBit(&s.isRep[state])
	if err != nil {
		return err
	}
	var dist, ml int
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
				if r.chunkRem < 1 {
					return ErrSizeMismatch
				}
				if err := d.writeMatch(int(dOff)+1, 1); err != nil {
					return err
				}
				r.chunkRem--
				return nil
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

	if ml > r.chunkRem {
		return ErrSizeMismatch
	}
	if err := d.writeMatch(dist, ml); err != nil {
		return err
	}
	r.chunkRem -= ml
	return nil
}

func (r *LZMA2Reader) fill() error {
	for r.dict.freeSpace() >= maxMatchLen {
		if !r.inChunk {
			if r.eos {
				return io.EOF
			}
			if err := r.startNextChunk(); err != nil {
				return err
			}
		}
		if r.chunkRaw {
			space := min(r.dict.freeSpace(), r.chunkRem)
			buf := (*r.chunkPtr)[:min(space, 65536)]
			n, err := io.ReadFull(r.r, buf)
			if err != nil {
				if errors.Is(err, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			r.dict.writeBytes(buf[:n])
			r.chunkRem -= n
			if r.chunkRem == 0 {
				r.inChunk = false
			}
			continue
		}

		for r.chunkRem > 0 && r.dict.freeSpace() >= maxMatchLen {
			if r.rd.pos+64 <= len(r.rd.buf) {
				d := r.dict
				avail := min(min(d.freeSpace(), d.cap-d.wpos), r.chunkRem) - maxMatchLen
				if avail > 0 {
					startWPos := d.wpos
					posBias := d.total - int64(startWPos)
					newOut, eos, err := decodeLZMA1FastLoop(&r.rd, r.s, d.buf, startWPos, startWPos+avail, posBias, d.cap)
					written := newOut - startWPos
					if written > 0 {
						d.wpos += written
						if d.wpos >= d.cap {
							d.wpos -= d.cap
						}
						d.avail += written
						d.total += int64(written)
						r.chunkRem -= written
					}
					if err != nil {
						return err
					}
					if eos {
						return ErrCorruptStream
					}
					continue
				}
			}
			if err := r.decodeLZMAByteOrMatch(); err != nil {
				return err
			}
		}
		if r.chunkRem == 0 {
			if !r.rd.possiblyAtEnd() {
				return ErrCorruptStream
			}
			r.inChunk = false
		}
	}
	return nil
}

func (r *LZMA2Reader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	totalRead := 0
	for totalRead < len(p) {
		k := r.dict.readOut(p[totalRead:])
		totalRead += k
		if totalRead == len(p) {
			return totalRead, nil
		}
		if r.eos && r.dict.avail == 0 {
			return totalRead, io.EOF
		}
		if err := r.fill(); err != nil && !errors.Is(err, io.EOF) {
			r.err = err
			return totalRead, err
		}
		if r.eos && r.dict.avail == 0 {
			return totalRead, io.EOF
		}
	}
	return totalRead, nil
}
