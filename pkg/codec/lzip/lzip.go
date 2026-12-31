// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package lzip implements pure-Go GNU LZIP (.lz) single- and multi-member
// compression and decompression with multi-core parallel member support.
package lzip

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"runtime"
	"slices"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/lzmafast"
)

const (
	lzipHeaderSize           = 6
	lzipTrailerSize          = 20
	lzipMinMemberSize        = lzipHeaderSize + 7 + lzipTrailerSize // 6 header + >=7 compressed + 20 trailer
	lzipVersion              = byte(1)
	lzipMinDictSize          = uint32(4096)
	lzipMaxDictSize          = uint32(512 << 20)
	maxLzipMembersScan       = 1 << 20
	maxLzipPaddingDiscard    = 1 << 20
	maxParallelLzipMemberOut = 32 << 20
	maxParallelLzipInFlight  = 192 << 20
	maxParallelLzipWriteWin  = 12
)

var (
	lzipMagic = []byte{'L', 'Z', 'I', 'P'}

	errLzipNilReader          = errors.New("codec/lzip: nil reader")
	errLzipNilWriter          = errors.New("codec/lzip: nil writer")
	errLzipNegativeSize       = errors.New("codec/lzip: negative size")
	errLzipReaderClosed       = errors.New("codec/lzip: reader closed")
	errLzipWriterClosed       = errors.New("codec/lzip: writer closed")
	errLzipInvalidHeader      = errors.New("codec/lzip: invalid member header")
	errLzipInvalidDictSize    = errors.New("codec/lzip: invalid dictionary size")
	errLzipCorruptStream      = errors.New("codec/lzip: corrupt LZMA stream or missing EOS")
	errLzipCRCMismatch        = errors.New("codec/lzip: CRC32 mismatch")
	errLzipSizeMismatch       = errors.New("codec/lzip: uncompressed size mismatch")
	errLzipMemberSizeMismatch = errors.New("codec/lzip: member size mismatch")
	errLzipTrailingData       = errors.New("codec/lzip: trailing garbage after member")
)

func init() {
	codec.Register(Driver{})
}

// Driver implements GNU LZIP (.lz) stream and random-access parallel member codecs.
type Driver struct{}

var (
	_ codec.StreamCodec             = Driver{}
	_ codec.RandomAccessStreamCodec = Driver{}
)

func (Driver) ID() string           { return "lzip" }
func (Driver) Extensions() []string { return []string{".lz"} }

// MatchMagic validates the 6-byte GNU LZIP v1 header (magic, version 1, coded dictionary size).
func (Driver) MatchMagic(header []byte) bool {
	if len(header) < lzipHeaderSize || !bytes.Equal(header[:4], lzipMagic) || header[4] != lzipVersion {
		return false
	}
	_, err := decodeLzipDictByte(header[5])
	return err == nil
}

func decodeLzipDictByte(ds byte) (uint32, error) {
	base := ds & 0x1F
	sub := (ds >> 5) & 0x07
	if base < 12 || base > 29 {
		return 0, errLzipInvalidDictSize
	}
	d := (uint32(1) << base) - uint32(sub)*(uint32(1)<<(base-4))
	if d < lzipMinDictSize || d > lzipMaxDictSize {
		return 0, errLzipInvalidDictSize
	}
	return d, nil
}

func encodeLzipDictByte(dictCap int) (byte, uint32) {
	if dictCap <= int(lzipMinDictSize) {
		return 12, lzipMinDictSize
	}
	if int64(dictCap) >= int64(lzipMaxDictSize) {
		return 29, lzipMaxDictSize
	}
	want := uint32(dictCap)
	for base := uint32(12); base <= 29; base++ {
		unit := uint32(1) << (base - 4)
		maxSub := 7
		if base == 12 {
			maxSub = 0
		}
		for sub := maxSub; sub >= 0; sub-- {
			d := (uint32(1) << base) - uint32(sub)*unit
			if d >= want && d >= lzipMinDictSize && d <= lzipMaxDictSize {
				return byte((uint32(sub) << 5) | base), d
			}
		}
	}
	return 29, lzipMaxDictSize
}

func normalizeConcurrency(c int) int {
	if c <= 0 {
		c = max(runtime.GOMAXPROCS(0), 1)
	}
	return min(c, 32)
}

func lzipLevelParams(opts codec.Options) (level int, dictCap int, chunkSize int) {
	level = opts.Level
	switch {
	case level <= 0:
		level = 5
	case level > 9:
		level = 9
	}

	switch {
	case level <= 3:
		dictCap = 1 << 20
		chunkSize = 2 << 20
	case level <= 6:
		dictCap = 4 << 20
		chunkSize = 4 << 20
	default:
		dictCap = 8 << 20
		chunkSize = 8 << 20
	}

	workers := normalizeConcurrency(opts.Concurrency)
	if workers > 1 && opts.SizeHint > 0 {
		targetMembers := int64(min(workers, 8))
		if int64(chunkSize)*targetMembers > opts.SizeHint {
			want := int((opts.SizeHint + targetMembers - 1) / targetMembers)
			want = ((want + (64 << 10) - 1) / (64 << 10)) * (64 << 10)
			chunkSize = min(max(want, 128<<10), chunkSize)
		}
	}
	if dictCap > chunkSize {
		dictCap = max(chunkSize, int(lzipMinDictSize))
	}
	if opts.SizeHint > 0 && opts.SizeHint < int64(dictCap) {
		dictCap = max(int(opts.SizeHint), int(lzipMinDictSize))
	}
	return level, dictCap, chunkSize
}

type bytesSizedReaderAt interface {
	io.ReaderAt
	Size() int64
	Len() int
}

// NewReader creates a streaming GNU LZIP decoder supporting single and concatenated members.
// When r exposes io.ReaderAt with Size/Len and contains multiple members, parallel decoding is used.
func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errLzipNilReader
	}
	workers := normalizeConcurrency(concurrency)
	if workers > 1 {
		if br, ok := r.(bytesSizedReaderAt); ok {
			rem := int64(br.Len())
			off := br.Size() - rem
			if off >= 0 && rem >= lzipMinMemberSize {
				sec := io.NewSectionReader(br, off, rem)
				if spans, ok := parseLzipMembers(sec, rem); ok && len(spans) >= 2 {
					return newParallelLzipReader(sec, spans, workers), nil
				}
			}
		}
	}
	return newLzipStreamReader(r, -1)
}

// NewReaderAt scans LZIP member trailers backwards from EOF to decode multi-member
// archives in parallel across CPU cores, falling back seamlessly to streaming.
func (Driver) NewReaderAt(r io.ReaderAt, size int64, concurrency int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errLzipNilReader
	}
	if size < 0 {
		return nil, errLzipNegativeSize
	}
	workers := normalizeConcurrency(concurrency)
	if size >= lzipMinMemberSize {
		spans, ok := parseLzipMembers(r, size)
		if ok && len(spans) >= 2 && workers > 1 {
			return newParallelLzipReader(r, spans, workers), nil
		}
		if ok && len(spans) == 1 && spans[0].wantDataSize <= maxParallelLzipMemberOut {
			return newLzipStreamReader(io.NewSectionReader(r, 0, size), int64(spans[0].wantDataSize))
		}
	}
	return newLzipStreamReader(io.NewSectionReader(r, 0, size), -1)
}

// NewWriter creates a GNU LZIP encoder. Large streams with concurrency > 1 split
// cleanly into parallel multi-member LZIP chunks.
func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errLzipNilWriter
	}
	lvl, dictCap, chunkSize := lzipLevelParams(opts)
	workers := normalizeConcurrency(opts.Concurrency)
	if workers <= 1 || (opts.SizeHint > 0 && opts.SizeHint <= int64(chunkSize)) {
		return newDirectLzipWriter(w, dictCap, lvl)
	}
	return newParallelLzipWriter(w, workers, chunkSize, dictCap, lvl), nil
}

// --- Pooled buffers for parallel LZIP encoding/decoding ---

var (
	lzipPool64K  = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}
	lzipPool256K = sync.Pool{New: func() any { b := make([]byte, 256<<10); return &b }}
	lzipPool1M   = sync.Pool{New: func() any { b := make([]byte, 1<<20); return &b }}
	lzipPool2M   = sync.Pool{New: func() any { b := make([]byte, 2<<20); return &b }}
	lzipPool4M   = sync.Pool{New: func() any { b := make([]byte, 4<<20); return &b }}
)

func getLzipPoolBuf(need int) (*[]byte, int) {
	switch {
	case need <= 64<<10:
		return lzipPool64K.Get().(*[]byte), 64 << 10
	case need <= 256<<10:
		return lzipPool256K.Get().(*[]byte), 256 << 10
	case need <= 1<<20:
		return lzipPool1M.Get().(*[]byte), 1 << 20
	case need <= 2<<20:
		return lzipPool2M.Get().(*[]byte), 2 << 20
	case need <= 4<<20:
		return lzipPool4M.Get().(*[]byte), 4 << 20
	default:
		b := make([]byte, need)
		return &b, 0
	}
}

func putLzipPoolBuf(p *[]byte, class int) {
	if p == nil || class <= 0 {
		return
	}
	*p = (*p)[:cap(*p)]
	switch class {
	case 64 << 10:
		lzipPool64K.Put(p)
	case 256 << 10:
		lzipPool256K.Put(p)
	case 1 << 20:
		lzipPool1M.Put(p)
	case 2 << 20:
		lzipPool2M.Put(p)
	case 4 << 20:
		lzipPool4M.Put(p)
	}
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readFullAt(r io.ReaderAt, p []byte, off int64) error {
	for len(p) > 0 {
		n, err := r.ReadAt(p, off)
		p = p[n:]
		off += int64(n)
		if err != nil {
			if errors.Is(err, io.EOF) && len(p) == 0 {
				return nil
			}
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

// --- Writers ---

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type directLzipWriter struct {
	cw       *countingWriter
	lw       *lzmafast.LZMA1Writer
	crc      hash.Hash32
	dataSize uint64
	err      error
	closed   bool
	closeErr error
}

func newDirectLzipWriter(w io.Writer, dictCap, lvl int) (*directLzipWriter, error) {
	dsByte, dictSize := encodeLzipDictByte(dictCap)
	cw := &countingWriter{w: w}
	hdr := [lzipHeaderSize]byte{'L', 'Z', 'I', 'P', lzipVersion, dsByte}
	if err := writeFull(cw, hdr[:]); err != nil {
		return nil, err
	}
	lw, err := lzmafast.NewLZMA1Writer(cw, lzmafast.LZMA1WriteOptions{
		DictCap:     int(dictSize),
		Level:       lvl,
		WriteHeader: false,
		EOSMarker:   true,
	})
	if err != nil {
		return nil, err
	}
	return &directLzipWriter{
		cw:  cw,
		lw:  lw,
		crc: crc32.NewIEEE(),
	}, nil
}

func (w *directLzipWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errLzipWriterClosed
	}
	if w.err != nil {
		return 0, w.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := w.lw.Write(p)
	if n > 0 {
		_, _ = w.crc.Write(p[:n])
		w.dataSize += uint64(n)
	}
	if err != nil {
		w.err = err
	}
	return n, err
}

func (w *directLzipWriter) Close() error {
	if w.closed {
		return w.closeErr
	}
	w.closed = true
	lwErr := w.lw.Close()
	if w.err != nil {
		w.closeErr = w.err
		return w.err
	}
	if lwErr != nil {
		w.closeErr = lwErr
		return lwErr
	}
	memberSize := uint64(w.cw.n) + lzipTrailerSize
	var trailer [lzipTrailerSize]byte
	binary.LittleEndian.PutUint32(trailer[0:4], w.crc.Sum32())
	binary.LittleEndian.PutUint64(trailer[4:12], w.dataSize)
	binary.LittleEndian.PutUint64(trailer[12:20], memberSize)
	err := writeFull(w.cw.w, trailer[:])
	w.closeErr = err
	return err
}

type lzipChunkResult struct {
	inPtr   *[]byte
	inClass int
	data    []byte
	err     error
}

type lzipWorkTask struct {
	inPtr   *[]byte
	inClass int
	raw     []byte
	resCh   chan lzipChunkResult
}

type parallelLzipWriter struct {
	dst        io.Writer
	workers    int
	chunkSize  int
	dictCap    int
	lvl        int
	curPtr     *[]byte
	curClass   int
	curBuf     []byte
	started    bool
	wroteAny   bool
	tasks      chan lzipWorkTask
	results    chan (<-chan lzipChunkResult)
	workerWG   sync.WaitGroup
	writerDone chan error
	errMu      sync.Mutex
	firstErr   error
	closed     bool
	closeErr   error
}

func newParallelLzipWriter(dst io.Writer, workers, chunkSize, dictCap, lvl int) *parallelLzipWriter {
	return &parallelLzipWriter{
		dst:       dst,
		workers:   workers,
		chunkSize: chunkSize,
		dictCap:   dictCap,
		lvl:       lvl,
	}
}

func (p *parallelLzipWriter) setErr(err error) {
	if err == nil {
		return
	}
	p.errMu.Lock()
	if p.firstErr == nil {
		p.firstErr = err
	}
	p.errMu.Unlock()
}

func (p *parallelLzipWriter) getErr() error {
	p.errMu.Lock()
	err := p.firstErr
	p.errMu.Unlock()
	return err
}

func encodeLzipMember(raw []byte, dictCap, lvl int) ([]byte, error) {
	memberDict := dictCap
	if len(raw) < memberDict {
		memberDict = max(len(raw), int(lzipMinDictSize))
	}
	dsByte, dictSize := encodeLzipDictByte(memberDict)

	var out bytes.Buffer
	out.Grow(max(len(raw)/2+1024, 1024))
	hdr := [lzipHeaderSize]byte{'L', 'Z', 'I', 'P', lzipVersion, dsByte}
	out.Write(hdr[:])

	lw, err := lzmafast.NewLZMA1Writer(&out, lzmafast.LZMA1WriteOptions{
		DictCap:     int(dictSize),
		Level:       lvl,
		WriteHeader: false,
		EOSMarker:   true,
	})
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		if _, err := lw.Write(raw); err != nil {
			_ = lw.Close()
			return nil, err
		}
	}
	if err := lw.Close(); err != nil {
		return nil, err
	}

	crc := crc32.ChecksumIEEE(raw)
	memberSize := uint64(out.Len() + lzipTrailerSize)
	var trailer [lzipTrailerSize]byte
	binary.LittleEndian.PutUint32(trailer[0:4], crc)
	binary.LittleEndian.PutUint64(trailer[4:12], uint64(len(raw)))
	binary.LittleEndian.PutUint64(trailer[12:20], memberSize)
	out.Write(trailer[:])
	return out.Bytes(), nil
}

func (p *parallelLzipWriter) startWorkers() {
	if p.started {
		return
	}
	p.started = true
	window := min(max(p.workers*2, 4), maxParallelLzipWriteWin)
	p.tasks = make(chan lzipWorkTask, window)
	p.results = make(chan (<-chan lzipChunkResult), window)
	p.writerDone = make(chan error, 1)

	p.workerWG.Add(p.workers)
	for range p.workers {
		go func() {
			defer p.workerWG.Done()
			for t := range p.tasks {
				if prev := p.getErr(); prev != nil {
					t.resCh <- lzipChunkResult{inPtr: t.inPtr, inClass: t.inClass, err: prev}
					continue
				}
				enc, err := encodeLzipMember(t.raw, p.dictCap, p.lvl)
				if err != nil {
					p.setErr(err)
				}
				t.resCh <- lzipChunkResult{inPtr: t.inPtr, inClass: t.inClass, data: enc, err: err}
			}
		}()
	}

	go func() {
		var firstErr error
		for resCh := range p.results {
			res := <-resCh
			if firstErr == nil {
				if res.err != nil {
					firstErr = res.err
					p.setErr(firstErr)
				} else if wErr := writeFull(p.dst, res.data); wErr != nil {
					firstErr = wErr
					p.setErr(firstErr)
				}
			}
			putLzipPoolBuf(res.inPtr, res.inClass)
		}
		p.writerDone <- firstErr
	}()
}

func (p *parallelLzipWriter) submitChunk(inPtr *[]byte, inClass int, raw []byte) {
	p.wroteAny = true
	resCh := make(chan lzipChunkResult, 1)
	p.results <- resCh
	p.tasks <- lzipWorkTask{inPtr: inPtr, inClass: inClass, raw: raw, resCh: resCh}
}

func (p *parallelLzipWriter) Write(b []byte) (int, error) {
	if p.closed {
		return 0, errLzipWriterClosed
	}
	if err := p.getErr(); err != nil {
		return 0, err
	}
	written := 0
	for len(b) > 0 {
		if err := p.getErr(); err != nil {
			return written, err
		}
		if len(p.curBuf) == 0 && len(b) >= p.chunkSize {
			p.startWorkers()
			ptr, cls := getLzipPoolBuf(p.chunkSize)
			chunk := (*ptr)[:p.chunkSize]
			copy(chunk, b[:p.chunkSize])
			p.submitChunk(ptr, cls, chunk)
			b = b[p.chunkSize:]
			written += p.chunkSize
			continue
		}

		space := p.chunkSize - len(p.curBuf)
		take := min(space, len(b))
		if p.curBuf == nil {
			if len(b) >= p.chunkSize/2 {
				ptr, cls := getLzipPoolBuf(p.chunkSize)
				p.curPtr = ptr
				p.curClass = cls
				p.curBuf = (*ptr)[:0]
			} else {
				initCap := min(max(len(b), 4096), p.chunkSize)
				p.curBuf = make([]byte, 0, initCap)
			}
		} else if len(p.curBuf)+take > cap(p.curBuf) {
			nextCap := min(max(cap(p.curBuf)*2, len(p.curBuf)+take), p.chunkSize)
			if nextCap == p.chunkSize {
				ptr, cls := getLzipPoolBuf(p.chunkSize)
				grown := (*ptr)[:len(p.curBuf)]
				copy(grown, p.curBuf)
				p.curPtr = ptr
				p.curClass = cls
				p.curBuf = grown
			} else {
				grown := make([]byte, len(p.curBuf), nextCap)
				copy(grown, p.curBuf)
				p.curBuf = grown
			}
		}
		p.curBuf = append(p.curBuf, b[:take]...)
		b = b[take:]
		written += take

		if len(p.curBuf) == p.chunkSize {
			p.startWorkers()
			ptr := p.curPtr
			cls := p.curClass
			raw := p.curBuf
			p.curPtr = nil
			p.curClass = 0
			p.curBuf = nil
			p.submitChunk(ptr, cls, raw)
		}
	}
	return written, p.getErr()
}

func (p *parallelLzipWriter) Close() error {
	if p.closed {
		return p.closeErr
	}
	p.closed = true

	if !p.started {
		raw := p.curBuf
		ptr := p.curPtr
		cls := p.curClass
		p.curBuf = nil
		p.curPtr = nil
		p.curClass = 0
		enc, err := encodeLzipMember(raw, p.dictCap, p.lvl)
		putLzipPoolBuf(ptr, cls)
		if err != nil {
			p.closeErr = err
			return err
		}
		err = writeFull(p.dst, enc)
		p.closeErr = err
		return err
	}

	if p.getErr() == nil && (len(p.curBuf) > 0 || !p.wroteAny) {
		ptr := p.curPtr
		cls := p.curClass
		raw := p.curBuf
		p.curPtr = nil
		p.curClass = 0
		p.curBuf = nil
		p.submitChunk(ptr, cls, raw)
	} else {
		putLzipPoolBuf(p.curPtr, p.curClass)
		p.curPtr = nil
		p.curClass = 0
		p.curBuf = nil
	}
	close(p.tasks)
	p.workerWG.Wait()
	close(p.results)
	p.closeErr = <-p.writerDone
	return p.closeErr
}

// --- Streaming Multi-Member Reader ---

type lzipByteStream struct {
	r          io.Reader
	prefix     []byte
	pos        int
	eof        bool
	err        error
	memberRead int64
}

func (s *lzipByteStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.pos < len(s.prefix) {
		n := copy(p, s.prefix[s.pos:])
		s.pos += n
		s.memberRead += int64(n)
		if s.pos >= len(s.prefix) {
			s.prefix = nil
			s.pos = 0
		}
		return n, nil
	}
	if s.err != nil {
		return 0, s.err
	}
	if s.eof {
		return 0, io.EOF
	}
	n, err := s.r.Read(p)
	if n > 0 {
		s.memberRead += int64(n)
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			s.eof = true
			if n > 0 {
				return n, nil
			}
			return 0, io.EOF
		}
		s.err = err
		if n > 0 {
			return n, nil
		}
		return 0, err
	}
	return n, nil
}

func (s *lzipByteStream) prependBuffered(tail []byte, err error) {
	if len(tail) > 0 {
		if s.pos < len(s.prefix) {
			merged := make([]byte, len(tail)+len(s.prefix)-s.pos)
			copy(merged, tail)
			copy(merged[len(tail):], s.prefix[s.pos:])
			s.prefix = merged
			s.pos = 0
		} else {
			s.prefix = tail
			s.pos = 0
		}
	}
	if err != nil && s.err == nil {
		s.err = err
	}
}

type lzipStreamReader struct {
	stream   *lzipByteStream
	lr       *lzmafast.LZMA1Reader
	crc      hash.Hash32
	dataSize uint64
	dictHint int64
	eof      bool
	err      error
	closed   bool
}

func newLzipStreamReader(r io.Reader, dictHint int64) (*lzipStreamReader, error) {
	if r == nil {
		return nil, errLzipNilReader
	}
	sr := &lzipStreamReader{
		stream:   &lzipByteStream{r: r},
		crc:      crc32.NewIEEE(),
		dictHint: dictHint,
	}
	var hdr [lzipHeaderSize]byte
	if _, err := io.ReadFull(sr.stream, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if err := sr.openMember(hdr); err != nil {
		return nil, err
	}
	return sr, nil
}

func (sr *lzipStreamReader) openMember(hdr [lzipHeaderSize]byte) error {
	if !bytes.Equal(hdr[:4], lzipMagic) || hdr[4] != lzipVersion {
		return errLzipInvalidHeader
	}
	dictSize, err := decodeLzipDictByte(hdr[5])
	if err != nil {
		return err
	}
	if sr.dictHint >= 0 && int64(dictSize) > sr.dictHint {
		dictSize = uint32(max(sr.dictHint, int64(lzipMinDictSize)))
		sr.dictHint = -1
	}
	var props [5]byte
	props[0] = lzmafast.DefaultPropsByte
	binary.LittleEndian.PutUint32(props[1:5], dictSize)

	sr.stream.memberRead = 0
	lr, err := lzmafast.NewLZMA1ReaderRaw(sr.stream, props, -1)
	if err != nil {
		return err
	}
	sr.lr = lr
	sr.crc.Reset()
	sr.dataSize = 0
	return nil
}

func (sr *lzipStreamReader) finishMember() (hasNext bool, err error) {
	lr := sr.lr
	sr.lr = nil
	if lr == nil {
		return false, errLzipCorruptStream
	}
	if !lr.EOSMarker() {
		_ = lr.Close()
		return false, errLzipCorruptStream
	}
	tail, rdErr := lr.DrainBuffered()
	_ = lr.Close()

	compBytes := sr.stream.memberRead - int64(len(tail))
	sr.stream.prependBuffered(tail, rdErr)

	var trailer [lzipTrailerSize]byte
	if _, err := io.ReadFull(sr.stream, trailer[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return false, io.ErrUnexpectedEOF
		}
		return false, err
	}

	wantCRC := binary.LittleEndian.Uint32(trailer[0:4])
	wantData := binary.LittleEndian.Uint64(trailer[4:12])
	wantMember := binary.LittleEndian.Uint64(trailer[12:20])

	if wantCRC != sr.crc.Sum32() {
		return false, errLzipCRCMismatch
	}
	if wantData != sr.dataSize {
		return false, errLzipSizeMismatch
	}
	if compBytes < 0 || wantMember != uint64(lzipHeaderSize)+uint64(compBytes)+lzipTrailerSize {
		return false, errLzipMemberSizeMismatch
	}

	var first [1]byte
	if _, err := io.ReadFull(sr.stream, first[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}

	if first[0] == 0x00 {
		var pad [256]byte
		skipped := int64(1)
		for skipped <= maxLzipPaddingDiscard {
			n, rErr := sr.stream.Read(pad[:])
			for i := range n {
				if pad[i] != 0x00 {
					return false, errLzipTrailingData
				}
			}
			skipped += int64(n)
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					return false, nil
				}
				return false, rErr
			}
		}
		return false, errLzipTrailingData
	}

	if first[0] != lzipMagic[0] {
		return false, errLzipTrailingData
	}
	var hdr [lzipHeaderSize]byte
	hdr[0] = first[0]
	if _, err := io.ReadFull(sr.stream, hdr[1:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, errLzipInvalidHeader
		}
		return false, err
	}
	if err := sr.openMember(hdr); err != nil {
		return false, err
	}
	return true, nil
}

func (sr *lzipStreamReader) Read(p []byte) (int, error) {
	if sr.closed {
		return 0, errLzipReaderClosed
	}
	if sr.err != nil {
		return 0, sr.err
	}
	if sr.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	for {
		n, err := sr.lr.Read(p)
		if n > 0 {
			_, _ = sr.crc.Write(p[:n])
			sr.dataSize += uint64(n)
		}
		if err == nil {
			return n, nil
		}
		if !errors.Is(err, io.EOF) {
			_ = sr.lr.Close()
			sr.lr = nil
			sr.err = err
			return n, err
		}

		hasNext, fErr := sr.finishMember()
		if fErr != nil {
			sr.err = fErr
			return n, fErr
		}
		if !hasNext {
			sr.eof = true
			return n, io.EOF
		}
		if n > 0 {
			return n, nil
		}
	}
}

func (sr *lzipStreamReader) Close() error {
	if !sr.closed {
		sr.closed = true
		if sr.lr != nil {
			_ = sr.lr.Close()
			sr.lr = nil
		}
	}
	return nil
}

// --- Backward Member Scanner & Multi-Core Parallel Reader ---

type lzipMemberSpan struct {
	memberOffset int64
	memberSize   int64
	compOffset   int64
	compSize     int64
	dictSize     uint32
	wantCRC      uint32
	wantDataSize uint64
}

func parseLzipMembers(r io.ReaderAt, size int64) ([]lzipMemberSpan, bool) {
	if size < lzipMinMemberSize {
		return nil, false
	}
	var (
		spansRev []lzipMemberSpan
		trailer  [lzipTrailerSize]byte
		hdr      [lzipHeaderSize]byte
	)
	pos := size
	for pos > 0 {
		if len(spansRev) >= maxLzipMembersScan || pos < lzipMinMemberSize {
			return nil, false
		}
		if err := readFullAt(r, trailer[:], pos-lzipTrailerSize); err != nil {
			return nil, false
		}
		wantCRC := binary.LittleEndian.Uint32(trailer[0:4])
		wantData := binary.LittleEndian.Uint64(trailer[4:12])
		memberSizeU := binary.LittleEndian.Uint64(trailer[12:20])
		if memberSizeU < lzipMinMemberSize || memberSizeU > uint64(pos) || memberSizeU > math.MaxInt64 {
			return nil, false
		}
		if wantData == 0 && wantCRC != 0 {
			return nil, false
		}

		memberSize := int64(memberSizeU)
		memberOffset := pos - memberSize
		if err := readFullAt(r, hdr[:], memberOffset); err != nil {
			return nil, false
		}
		if !bytes.Equal(hdr[:4], lzipMagic) || hdr[4] != lzipVersion {
			return nil, false
		}
		dictSize, err := decodeLzipDictByte(hdr[5])
		if err != nil {
			return nil, false
		}

		spansRev = append(spansRev, lzipMemberSpan{
			memberOffset: memberOffset,
			memberSize:   memberSize,
			compOffset:   memberOffset + lzipHeaderSize,
			compSize:     memberSize - lzipHeaderSize - lzipTrailerSize,
			dictSize:     dictSize,
			wantCRC:      wantCRC,
			wantDataSize: wantData,
		})
		pos = memberOffset
	}
	if len(spansRev) == 0 {
		return nil, false
	}
	slices.Reverse(spansRev)
	return spansRev, true
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func decodeLzipMemberSlice(r io.ReaderAt, span lzipMemberSpan, outSeed []byte) ([]byte, error) {
	var (
		compPtr   *[]byte
		compClass int
		srcReader io.Reader
	)
	if span.compSize <= maxParallelLzipMemberOut {
		compPtr, compClass = getLzipPoolBuf(int(span.compSize))
		compBuf := (*compPtr)[:span.compSize]
		if err := readFullAt(r, compBuf, span.compOffset); err != nil {
			putLzipPoolBuf(compPtr, compClass)
			return nil, err
		}
		srcReader = bytes.NewReader(compBuf)
	} else {
		srcReader = io.NewSectionReader(r, span.compOffset, span.compSize)
	}
	defer putLzipPoolBuf(compPtr, compClass)

	effDict := span.dictSize
	if span.wantDataSize < uint64(effDict) {
		effDict = uint32(max(int64(span.wantDataSize), int64(lzipMinDictSize)))
	}
	var props [5]byte
	props[0] = lzmafast.DefaultPropsByte
	binary.LittleEndian.PutUint32(props[1:5], effDict)

	cr := &countingReader{r: srcReader}
	lr, err := lzmafast.NewLZMA1ReaderRaw(cr, props, int64(span.wantDataSize))
	if err != nil {
		return nil, err
	}

	var out []byte
	if span.wantDataSize > 0 {
		wantLen := int(span.wantDataSize)
		if cap(outSeed) >= wantLen {
			out = outSeed[:wantLen]
		} else {
			out = make([]byte, wantLen)
		}
	}

	off := 0
	for off < len(out) {
		n, rErr := lr.Read(out[off:])
		off += n
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			_ = lr.Close()
			return nil, rErr
		}
	}

	var probe [1]byte
	extra, eErr := lr.Read(probe[:])
	if extra > 0 || (eErr != nil && !errors.Is(eErr, io.EOF)) {
		_ = lr.Close()
		if eErr == nil {
			eErr = errLzipSizeMismatch
		}
		return nil, eErr
	}
	if uint64(off) != span.wantDataSize {
		_ = lr.Close()
		return nil, errLzipSizeMismatch
	}
	if !lr.EOSMarker() {
		_ = lr.Close()
		return nil, errLzipCorruptStream
	}
	tail, dErr := lr.DrainBuffered()
	_ = lr.Close()
	if dErr != nil {
		return nil, dErr
	}
	consumed := cr.n - int64(len(tail))
	if consumed != span.compSize {
		return nil, errLzipMemberSizeMismatch
	}
	if crc32.ChecksumIEEE(out) != span.wantCRC {
		return nil, errLzipCRCMismatch
	}
	return out, nil
}

type decodedLzipMember struct {
	data       []byte
	outPtr     *[]byte
	outClass   int
	budget     int64
	streamSpan *lzipMemberSpan
	err        error
}

type parallelLzipReader struct {
	src          io.ReaderAt
	ctx          context.Context
	cancel       context.CancelFunc
	results      chan (<-chan decodedLzipMember)
	producerDone chan struct{}
	wg           sync.WaitGroup
	memCond      *sync.Cond
	memUsed      int64
	curData      []byte
	curOutPtr    *[]byte
	curOutClass  int
	curBudget    int64
	curStream    io.ReadCloser
	eof          bool
	err          error
	closeOnce    sync.Once
}

func newParallelLzipReader(r io.ReaderAt, spans []lzipMemberSpan, workers int) *parallelLzipReader {
	ctx, cancel := context.WithCancel(context.Background())
	workerCount := min(workers, len(spans))
	window := max(workerCount*2, 4)

	type decodeTask struct {
		span   lzipMemberSpan
		budget int64
		resCh  chan decodedLzipMember
	}

	pr := &parallelLzipReader{
		src:          r,
		ctx:          ctx,
		cancel:       cancel,
		results:      make(chan (<-chan decodedLzipMember), window),
		producerDone: make(chan struct{}),
		memCond:      sync.NewCond(&sync.Mutex{}),
	}
	context.AfterFunc(ctx, func() {
		pr.memCond.L.Lock()
		pr.memCond.Broadcast()
		pr.memCond.L.Unlock()
	})

	tasks := make(chan decodeTask, window)

	go func() {
		defer close(pr.producerDone)
		defer close(tasks)
		defer close(pr.results)
		for _, sp := range spans {
			if ctx.Err() != nil {
				return
			}
			resCh := make(chan decodedLzipMember, 1)
			if sp.wantDataSize > maxParallelLzipMemberOut {
				spanCopy := sp
				resCh <- decodedLzipMember{streamSpan: &spanCopy}
				select {
				case <-ctx.Done():
					return
				case pr.results <- resCh:
				}
				continue
			}

			budget := max(int64(sp.wantDataSize), 64<<10)
			if !pr.acquireMem(budget) {
				return
			}
			select {
			case <-ctx.Done():
				pr.releaseMem(budget)
				return
			case tasks <- decodeTask{span: sp, budget: budget, resCh: resCh}:
			}
			select {
			case <-ctx.Done():
				return
			case pr.results <- resCh:
			}
		}
	}()

	pr.wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer pr.wg.Done()
			for t := range tasks {
				if ctx.Err() != nil {
					pr.releaseMem(t.budget)
					close(t.resCh)
					continue
				}
				var outPtr *[]byte
				var outClass int
				var outSeed []byte
				if t.span.wantDataSize > 0 {
					outPtr, outClass = getLzipPoolBuf(int(t.span.wantDataSize))
					outSeed = (*outPtr)[:0]
				}
				out, dErr := decodeLzipMemberSlice(r, t.span, outSeed)
				if dErr != nil {
					putLzipPoolBuf(outPtr, outClass)
					t.resCh <- decodedLzipMember{budget: t.budget, err: dErr}
					continue
				}
				if outPtr != nil && cap(out) > cap(*outPtr) {
					putLzipPoolBuf(outPtr, outClass)
					outPtr = nil
					outClass = 0
				}
				t.resCh <- decodedLzipMember{
					data:     out,
					outPtr:   outPtr,
					outClass: outClass,
					budget:   t.budget,
				}
			}
		}()
	}

	return pr
}

func (p *parallelLzipReader) acquireMem(need int64) bool {
	p.memCond.L.Lock()
	defer p.memCond.L.Unlock()
	for p.memUsed > 0 && p.memUsed+need > maxParallelLzipInFlight {
		if p.ctx.Err() != nil {
			return false
		}
		p.memCond.Wait()
	}
	if p.ctx.Err() != nil {
		return false
	}
	p.memUsed += need
	return true
}

func (p *parallelLzipReader) releaseMem(n int64) {
	if n <= 0 {
		return
	}
	p.memCond.L.Lock()
	p.memUsed = max(p.memUsed-n, 0)
	p.memCond.Broadcast()
	p.memCond.L.Unlock()
}

func (p *parallelLzipReader) abortWith(err error) {
	p.err = err
	p.cancel()
	p.memCond.L.Lock()
	p.memCond.Broadcast()
	p.memCond.L.Unlock()
}

func (p *parallelLzipReader) Read(dst []byte) (int, error) {
	for {
		if len(p.curData) > 0 {
			n := copy(dst, p.curData)
			p.curData = p.curData[n:]
			if len(p.curData) == 0 {
				if p.curOutPtr != nil {
					putLzipPoolBuf(p.curOutPtr, p.curOutClass)
					p.curOutPtr = nil
					p.curOutClass = 0
				}
				if p.curBudget > 0 {
					p.releaseMem(p.curBudget)
					p.curBudget = 0
				}
			}
			return n, nil
		}
		if p.curStream != nil {
			n, err := p.curStream.Read(dst)
			if errors.Is(err, io.EOF) {
				_ = p.curStream.Close()
				p.curStream = nil
				if n > 0 {
					return n, nil
				}
				continue
			}
			if err != nil {
				_ = p.curStream.Close()
				p.curStream = nil
				p.abortWith(err)
			}
			return n, err
		}
		if p.err != nil {
			return 0, p.err
		}
		if p.eof {
			return 0, io.EOF
		}

		resCh, ok := <-p.results
		if !ok {
			p.eof = true
			return 0, io.EOF
		}
		blk, got := <-resCh
		if !got {
			p.eof = true
			return 0, context.Canceled
		}
		if blk.err != nil {
			putLzipPoolBuf(blk.outPtr, blk.outClass)
			p.releaseMem(blk.budget)
			p.abortWith(blk.err)
			return 0, blk.err
		}
		if blk.streamSpan != nil {
			sr, err := newLzipStreamReader(io.NewSectionReader(p.src, blk.streamSpan.memberOffset, blk.streamSpan.memberSize), -1)
			if err != nil {
				p.abortWith(err)
				return 0, err
			}
			p.curStream = sr
			continue
		}
		if len(blk.data) == 0 {
			putLzipPoolBuf(blk.outPtr, blk.outClass)
			p.releaseMem(blk.budget)
			continue
		}
		p.curData = blk.data
		p.curOutPtr = blk.outPtr
		p.curOutClass = blk.outClass
		p.curBudget = blk.budget
	}
}

func (p *parallelLzipReader) Close() error {
	p.closeOnce.Do(func() {
		p.cancel()
		p.memCond.L.Lock()
		p.memCond.Broadcast()
		p.memCond.L.Unlock()
		if p.curOutPtr != nil {
			putLzipPoolBuf(p.curOutPtr, p.curOutClass)
			p.curOutPtr = nil
			p.curOutClass = 0
		}
		if p.curBudget > 0 {
			p.releaseMem(p.curBudget)
			p.curBudget = 0
		}
		p.curData = nil
		if p.curStream != nil {
			_ = p.curStream.Close()
			p.curStream = nil
		}
		<-p.producerDone
		p.wg.Wait()
		for resCh := range p.results {
			if blk, ok := <-resCh; ok && blk.outPtr != nil {
				putLzipPoolBuf(blk.outPtr, blk.outClass)
			}
		}
	})
	return nil
}
