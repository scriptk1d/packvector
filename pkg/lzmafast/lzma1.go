// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
)

const maxLZMA1StreamSize = int64(1) << 50

// LZMA1WriteOptions configures a streaming classic LZMA1 encoder.
type LZMA1WriteOptions struct {
	DictCap     int
	Level       int
	WriteHeader bool
	EOSMarker   bool
	PropsOut    *[5]byte
}

const lzma1MaxBatchStep = 4 << 20

var (
	lzma1WinPool1M = sync.Pool{New: func() any { b := make([]byte, (1<<20)+lzma1MaxBatchStep+maxMatchLen); return &b }}
	lzma1WinPool4M = sync.Pool{New: func() any { b := make([]byte, (4<<20)+lzma1MaxBatchStep+maxMatchLen); return &b }}
)

func getLZMA1Win(need int) ([]byte, *[]byte, int) {
	switch {
	case need <= (1<<20)+lzma1MaxBatchStep+maxMatchLen:
		p := lzma1WinPool1M.Get().(*[]byte)
		return (*p)[:need], p, 1
	case need <= (4<<20)+lzma1MaxBatchStep+maxMatchLen:
		p := lzma1WinPool4M.Get().(*[]byte)
		return (*p)[:need], p, 2
	default:
		return make([]byte, need), nil, 0
	}
}

func putLZMA1Win(p *[]byte, tier int) {
	if p == nil || tier == 0 {
		return
	}
	switch tier {
	case 1:
		lzma1WinPool1M.Put(p)
	case 2:
		lzma1WinPool4M.Put(p)
	}
}

// LZMA1Writer encodes a classic LZMA1 stream with pooled flat hash tables and sliding dictionary.
type LZMA1Writer struct {
	dst        io.Writer
	dictCap    int
	step       int
	isFast     bool
	eosMarker  bool
	win        []byte
	winPtr     *[]byte
	winTier    int
	winCap     int
	encPos     int
	fillPos    int
	streamBias int
	s          *lzmaState
	ht         *hashTableWithBase
	re         rangeEncoder
	outPtr     *[]byte
	closed     bool
	err        error
}

// NewLZMA1Writer creates a pooled fast LZMA1 stream writer.
func NewLZMA1Writer(w io.Writer, opts LZMA1WriteOptions) (*LZMA1Writer, error) {
	if w == nil {
		return nil, errors.New("lzmafast: nil writer")
	}
	dictCap := opts.DictCap
	if dictCap <= 0 {
		if opts.Level > 0 && opts.Level <= 3 {
			dictCap = 1 << 20
		} else {
			dictCap = 4 << 20
		}
	}
	if dictCap < MinDictCap {
		dictCap = MinDictCap
	}
	if int64(dictCap) > MaxFastDictCap {
		dictCap = MaxFastDictCap
	}

	var props [5]byte
	props[0] = DefaultPropsByte
	binary.LittleEndian.PutUint32(props[1:5], uint32(dictCap))
	if opts.PropsOut != nil {
		*opts.PropsOut = props
	}
	if opts.WriteHeader {
		var hdr [13]byte
		copy(hdr[:5], props[:])
		binary.LittleEndian.PutUint64(hdr[5:13], ^uint64(0))
		if _, err := w.Write(hdr[:]); err != nil {
			return nil, err
		}
	}

	step := min(max(dictCap*4, 256<<10), lzma1MaxBatchStep)
	winCap := dictCap + step + maxMatchLen
	win, winPtr, winTier := getLZMA1Win(winCap)

	s := getState()
	s.reset(Properties{LC: 3, LP: 0, PB: 2})
	ht := getHT(winCap)
	outPtr := getChunk64K()

	lw := &LZMA1Writer{
		dst:       w,
		dictCap:   dictCap,
		step:      step,
		isFast:    opts.Level > 0 && opts.Level <= 3,
		eosMarker: opts.EOSMarker || opts.WriteHeader,
		win:       win,
		winPtr:    winPtr,
		winTier:   winTier,
		winCap:    winCap,
		s:         s,
		ht:        ht,
		outPtr:    outPtr,
	}
	lw.re.reset(*outPtr)
	return lw, nil
}

func (w *LZMA1Writer) flushOut() error {
	if len(w.re.buf) == 0 {
		return nil
	}
	if _, err := w.dst.Write(w.re.buf); err != nil {
		w.err = err
		return err
	}
	w.re.buf = w.re.buf[:0]
	return nil
}

func (w *LZMA1Writer) encodeWindow(flushAll bool) error {
	limit := w.fillPos
	if !flushAll {
		limit -= maxMatchLen
	}
	if limit <= w.encPos {
		return nil
	}
	for w.encPos < limit {
		rangeLim := 48 << 10
		if len(w.re.buf) == 0 && w.re.upperBoundBytes() >= rangeLim {
			rangeLim = w.re.upperBoundBytes() + (16 << 10)
		}
		w.encPos = encodeFastRange(
			&w.re, w.s, w.ht, w.win,
			0, w.encPos, limit, w.streamBias, w.dictCap,
			rangeLim, false, w.isFast,
		)
		if len(w.re.buf) >= 32<<10 {
			if err := w.flushOut(); err != nil {
				return err
			}
		}
	}
	if !flushAll && w.encPos > w.dictCap {
		shift := w.encPos - w.dictCap
		rem := w.fillPos - shift
		copy(w.win[0:rem], w.win[shift:w.fillPos])
		w.encPos -= shift
		w.fillPos -= shift
		w.streamBias += shift
		if uint64(w.ht.base)+uint64(shift)+uint64(w.winCap)+16 >= 0xffffffff {
			clear(w.ht.ht.t[:])
			w.ht.base = 0
		} else {
			w.ht.base += uint32(shift)
		}
	}
	return nil
}

func (w *LZMA1Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("lzmafast: write to closed writer")
	}
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(p) > 0 {
		space := w.winCap - w.fillPos
		if space <= maxMatchLen {
			if err := w.encodeWindow(false); err != nil {
				return written, err
			}
			space = w.winCap - w.fillPos
		}
		take := min(space, len(p))
		copy(w.win[w.fillPos:w.fillPos+take], p[:take])
		w.fillPos += take
		p = p[take:]
		written += take
		if w.fillPos-w.encPos >= w.step+maxMatchLen {
			if err := w.encodeWindow(false); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (w *LZMA1Writer) release() {
	if w.s != nil {
		putState(w.s)
		w.s = nil
	}
	if w.ht != nil {
		putHT(w.ht, w.fillPos)
		w.ht = nil
	}
	if w.outPtr != nil {
		putChunk64K(w.outPtr)
		w.outPtr = nil
	}
	if w.winPtr != nil {
		putLZMA1Win(w.winPtr, w.winTier)
		w.winPtr = nil
		w.winTier = 0
	}
	w.win = nil
}

func (w *LZMA1Writer) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if w.err != nil {
		w.release()
		return w.err
	}
	if err := w.encodeWindow(true); err != nil {
		w.release()
		return err
	}
	if w.eosMarker {
		encodeEOSMarker(&w.re, w.s, w.encPos+w.streamBias)
	}
	w.re.flush()
	err := w.flushOut()
	w.release()
	return err
}

// LZMA1Reader decodes classic LZMA1 or raw 7z LZMA1 streams with pooled flat state and ring dictionary.
type LZMA1Reader struct {
	s         *lzmaState
	dict      *ringDict
	rd        rangeDecoder
	inBufPtr  *[]byte
	remSize   int64
	eos       bool
	eosMarker bool
	err       error
	closed    bool
}

// NewLZMA1Reader reads a 13-byte classic LZMA-Alone header and returns a fast streaming decoder.
func NewLZMA1Reader(r io.Reader, maxDictCap int) (*LZMA1Reader, error) {
	if maxDictCap <= 0 {
		maxDictCap = (1 << 31) - 1
	}
	var hdr [13]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("lzma: unexpected EOF")
		}
		return nil, err
	}
	props, err := DecodeProps(hdr[0])
	if err != nil {
		return nil, err
	}
	dictSize := binary.LittleEndian.Uint32(hdr[1:5])
	if int(dictSize) < 0 || int64(dictSize) > int64(maxDictCap) {
		return nil, ErrInvalidDictCap
	}
	rawSize := binary.LittleEndian.Uint64(hdr[5:13])
	var size int64 = -1
	if rawSize != ^uint64(0) {
		if rawSize > uint64(maxLZMA1StreamSize) {
			return nil, ErrSizeMismatch
		}
		size = int64(rawSize)
	}

	effDict := max(int(dictSize), MinDictCap)
	if size >= 0 && size < int64(effDict) {
		effDict = max(int(size), MinDictCap)
	}
	return newLZMA1ReaderCore(r, props, effDict, size)
}

// NewLZMA1ReaderRaw decodes a raw LZMA1 stream (without the 13-byte header), such as 7z method 0x030101.
func NewLZMA1ReaderRaw(r io.Reader, props [5]byte, uncompSize int64) (*LZMA1Reader, error) {
	p, err := DecodeProps(props[0])
	if err != nil {
		return nil, err
	}
	dictSize := binary.LittleEndian.Uint32(props[1:5])
	if int64(dictSize) > MaxDictCap {
		return nil, ErrInvalidDictCap
	}
	effDict64 := max(int64(dictSize), int64(MinDictCap))
	if uncompSize >= 0 && uncompSize < effDict64 {
		effDict64 = max(uncompSize, int64(MinDictCap))
	}
	if effDict64 > int64(math.MaxInt) {
		return nil, ErrInvalidDictCap
	}
	return newLZMA1ReaderCore(r, p, int(effDict64), uncompSize)
}

func newLZMA1ReaderCore(r io.Reader, p Properties, dictCap int, size int64) (*LZMA1Reader, error) {
	inPtr := getChunk64K()
	s := getState()
	s.reset(p)
	dict := newRingDict(dictCap)

	lr := &LZMA1Reader{
		s:        s,
		dict:     dict,
		inBufPtr: inPtr,
		remSize:  size,
	}
	if err := lr.rd.initReader(r, *inPtr); err != nil {
		lr.release()
		return nil, err
	}
	return lr, nil
}

func (r *LZMA1Reader) release() {
	if r.s != nil {
		putState(r.s)
		r.s = nil
	}
	if r.dict != nil {
		r.dict.release()
		r.dict = nil
	}
	if r.inBufPtr != nil {
		putChunk64K(r.inBufPtr)
		r.inBufPtr = nil
	}
	r.rd.buf = nil
	r.rd.r = nil
	r.rd.pos = 0
	r.rd.end = 0
}

// EOSMarker reports whether the decoder observed an explicit LZMA end-of-stream marker.
func (r *LZMA1Reader) EOSMarker() bool {
	return r != nil && r.eosMarker
}

// DrainBuffered snapshots and consumes any unread lookahead bytes buffered in the
// range decoder after decoding completes and before Close is called.
func (r *LZMA1Reader) DrainBuffered() ([]byte, error) {
	if r == nil || r.closed {
		return nil, nil
	}
	var tail []byte
	if r.rd.pos < r.rd.end && r.rd.end <= len(r.rd.buf) {
		tail = slices.Clone(r.rd.buf[r.rd.pos:r.rd.end])
		r.rd.pos = r.rd.end
	}
	return tail, r.rd.err
}

type lzmaErrReader struct {
	err error
}

func (e lzmaErrReader) Read([]byte) (int, error) {
	return 0, e.err
}

// RemainderReader returns an io.Reader yielding any unread bytes buffered in the
// range decoder followed by the underlying reader. It should be called after
// Read returns io.EOF and before Close.
func (r *LZMA1Reader) RemainderReader() io.Reader {
	if r == nil || r.closed {
		return bytes.NewReader(nil)
	}
	tail, rdErr := r.DrainBuffered()
	if rdErr != nil {
		if len(tail) == 0 {
			return lzmaErrReader{err: rdErr}
		}
		return io.MultiReader(bytes.NewReader(tail), lzmaErrReader{err: rdErr})
	}
	if r.rd.r == nil || r.rd.eof {
		return bytes.NewReader(tail)
	}
	if len(tail) == 0 {
		return r.rd.r
	}
	return io.MultiReader(bytes.NewReader(tail), r.rd.r)
}

func (r *LZMA1Reader) Close() error {
	if !r.closed {
		r.closed = true
		r.release()
	}
	return nil
}

var errEOSFound = errors.New("eos")

func (r *LZMA1Reader) decodeStep() error {
	s := r.s
	d := r.dict
	rd := &r.rd

	pos := int(d.total)
	posState := uint32(pos) & s.pbMask
	state := s.state & 0xf
	b, err := rd.decodeBit(&s.isMatch[(state<<4)|posState])
	if err != nil {
		return err
	}
	if b == 0 {
		prev := d.prevByte()
		var matchByte byte
		if state >= 7 {
			matchByte = d.byteAt(int(s.rep[0]) + 1)
		}
		lit, err := decodeLiteral(rd, s, prev, matchByte, pos)
		if err != nil {
			return err
		}
		d.writeByte(lit)
		if r.remSize > 0 {
			r.remSize--
		}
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
			r.eosMarker = true
			return errEOSFound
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
				if err := d.writeMatch(int(dOff)+1, 1); err != nil {
					return err
				}
				if r.remSize > 0 {
					r.remSize--
				}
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

	if r.remSize >= 0 && int64(ml) > r.remSize {
		return ErrSizeMismatch
	}
	if err := d.writeMatch(dist, ml); err != nil {
		return err
	}
	if r.remSize > 0 {
		r.remSize -= int64(ml)
	}
	return nil
}

func (r *LZMA1Reader) fill() error {
	if r.eos {
		return io.EOF
	}
	d := r.dict
	for d.freeSpace() >= maxMatchLen {
		if r.remSize == 0 {
			r.eos = true
			if !r.rd.possiblyAtEnd() {
				err := r.decodeStep()
				if err == errEOSFound {
					if !r.rd.possiblyAtEnd() {
						return ErrCorruptStream
					}
					return io.EOF
				}
				if err == nil {
					return ErrSizeMismatch
				}
				return err
			}
			return io.EOF
		}

		if r.rd.ensureFast(64) {
			avail := min(d.freeSpace(), d.cap-d.wpos) - maxMatchLen
			if r.remSize >= 0 {
				remCap := int(min(r.remSize, 1<<30)) - maxMatchLen
				if remCap < avail {
					avail = remCap
				}
			}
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
					if r.remSize > 0 {
						r.remSize -= int64(written)
					}
				}
				if err != nil {
					return err
				}
				if eos {
					r.eosMarker = true
					r.eos = true
					if !r.rd.possiblyAtEnd() {
						return ErrCorruptStream
					}
					if r.remSize > 0 {
						return ErrSizeMismatch
					}
					return io.EOF
				}
				continue
			}
		}

		err := r.decodeStep()
		if err == errEOSFound {
			r.eos = true
			if !r.rd.possiblyAtEnd() {
				return ErrCorruptStream
			}
			if r.remSize > 0 {
				return ErrSizeMismatch
			}
			return io.EOF
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *LZMA1Reader) Read(p []byte) (int, error) {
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
