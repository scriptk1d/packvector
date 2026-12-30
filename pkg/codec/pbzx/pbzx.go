// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package pbzx implements a pure-Go Apple pbzx (.pbzx) chunked XZ/raw stream codec.
package pbzx

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/lzmafast"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	pbzxHeaderLen       = 12
	pbzxChunkHeaderLen  = 16
	maxPBZXChunkCompLen = 64 << 20
	defaultChunkSize    = 512 << 10
	maxPBZXWorkers      = 8
)

var (
	pbzxMagic        = []byte{'p', 'b', 'z', 'x'}
	ErrCorruptPBZX   = errors.New("codec/pbzx: invalid or corrupt pbzx stream")
	ErrChunkTooLarge = errors.New("codec/pbzx: chunk compressed length exceeds 64 MiB limit")
)

var (
	pbzxPool64K  = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}
	pbzxPool256K = sync.Pool{New: func() any { b := make([]byte, 256<<10); return &b }}
	pbzxPool512K = sync.Pool{New: func() any { b := make([]byte, 512<<10); return &b }}
	pbzxPool1M   = sync.Pool{New: func() any { b := make([]byte, 1<<20); return &b }}
)

func getPBZXPoolBuf(need int) (*[]byte, int) {
	switch {
	case need <= 64<<10:
		return pbzxPool64K.Get().(*[]byte), 64 << 10
	case need <= 256<<10:
		return pbzxPool256K.Get().(*[]byte), 256 << 10
	case need <= 512<<10:
		return pbzxPool512K.Get().(*[]byte), 512 << 10
	case need <= 1<<20:
		return pbzxPool1M.Get().(*[]byte), 1 << 20
	default:
		b := make([]byte, need)
		return &b, 0
	}
}

func putPBZXPoolBuf(p *[]byte, class int) {
	if p == nil || class <= 0 {
		return
	}
	*p = (*p)[:cap(*p)]
	switch class {
	case 64 << 10:
		pbzxPool64K.Put(p)
	case 256 << 10:
		pbzxPool256K.Put(p)
	case 512 << 10:
		pbzxPool512K.Put(p)
	case 1 << 20:
		pbzxPool1M.Put(p)
	}
}

func init() {
	codec.Register(Driver{})
}

// Driver implements pure-Go Apple pbzx stream decompression and compression.
type Driver struct{}

func (Driver) ID() string           { return "pbzx" }
func (Driver) Extensions() []string { return []string{".pbzx"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= len(pbzxMagic) && bytes.Equal(header[:len(pbzxMagic)], pbzxMagic)
}

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	return newPBZXReader(r, concurrency)
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errors.New("codec/pbzx: nil writer")
	}
	return newPBZXWriter(w, opts), nil
}

type pbzxDecodedChunk struct {
	data     []byte
	outPtr   *[]byte
	outClass int
	err      error
}

type pbzxDecodeTask struct {
	uncompLen uint64
	rawOnly   bool
	compPtr   *[]byte
	compClass int
	compLen   int
	resCh     chan pbzxDecodedChunk
}

type pbzxReader struct {
	br       *bufio.Reader
	workers  int
	curData  []byte
	curPtr   *[]byte
	curClass int
	eof      bool
	err      error
	closed   bool

	// Parallel pipeline fields (active when workers > 1).
	ctx          context.Context
	cancel       context.CancelFunc
	results      chan (<-chan pbzxDecodedChunk)
	producerDone chan struct{}
	wg           sync.WaitGroup
	closeOnce    sync.Once
}

func newPBZXReader(r io.Reader, concurrency int) (*pbzxReader, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 256<<10)
	}
	var hdr [pbzxHeaderLen]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptPBZX, err)
	}
	if !bytes.Equal(hdr[:4], pbzxMagic) {
		return nil, ErrCorruptPBZX
	}

	workers := resolvePBZXWorkers(concurrency)
	pr := &pbzxReader{
		br:      br,
		workers: workers,
	}
	if workers <= 1 {
		return pr, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	window := min(max(workers*2, 4), 16)
	pr.ctx = ctx
	pr.cancel = cancel
	pr.results = make(chan (<-chan pbzxDecodedChunk), window)
	pr.producerDone = make(chan struct{})
	tasks := make(chan pbzxDecodeTask, window)

	pr.wg.Add(workers)
	for range workers {
		go func() {
			defer pr.wg.Done()
			for t := range tasks {
				if ctx.Err() != nil {
					putPBZXPoolBuf(t.compPtr, t.compClass)
					close(t.resCh)
					continue
				}
				t.resCh <- decodePBZXChunkPayload(t)
			}
		}()
	}

	go func() {
		defer close(pr.producerDone)
		defer close(tasks)
		defer close(pr.results)
		var chHdr [pbzxChunkHeaderLen]byte
		for {
			if ctx.Err() != nil {
				return
			}
			_, err := io.ReadFull(br, chHdr[:])
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				resCh := make(chan pbzxDecodedChunk, 1)
				resCh <- pbzxDecodedChunk{err: fmt.Errorf("%w: truncated chunk header: %v", ErrCorruptPBZX, err)}
				select {
				case <-ctx.Done():
				case pr.results <- resCh:
				}
				return
			}
			uncompLen := binary.BigEndian.Uint64(chHdr[0:8])
			compLen := binary.BigEndian.Uint64(chHdr[8:16])
			if compLen > maxPBZXChunkCompLen {
				resCh := make(chan pbzxDecodedChunk, 1)
				resCh <- pbzxDecodedChunk{err: fmt.Errorf("%w: %d bytes", ErrChunkTooLarge, compLen)}
				select {
				case <-ctx.Done():
				case pr.results <- resCh:
				}
				return
			}
			if compLen == 0 {
				if uncompLen != 0 {
					resCh := make(chan pbzxDecodedChunk, 1)
					resCh <- pbzxDecodedChunk{err: fmt.Errorf("%w: zero compressed length for %d uncompressed bytes", ErrCorruptPBZX, uncompLen)}
					select {
					case <-ctx.Done():
					case pr.results <- resCh:
					}
					return
				}
				continue
			}

			compPtr, compClass := getPBZXPoolBuf(int(compLen))
			payload := (*compPtr)[:compLen]
			if _, err := io.ReadFull(br, payload); err != nil {
				putPBZXPoolBuf(compPtr, compClass)
				resCh := make(chan pbzxDecodedChunk, 1)
				resCh <- pbzxDecodedChunk{err: fmt.Errorf("%w: truncated chunk payload: %v", ErrCorruptPBZX, err)}
				select {
				case <-ctx.Done():
				case pr.results <- resCh:
				}
				return
			}

			resCh := make(chan pbzxDecodedChunk, 1)
			if compLen == uncompLen {
				resCh <- pbzxDecodedChunk{
					data:     payload,
					outPtr:   compPtr,
					outClass: compClass,
				}
				select {
				case <-ctx.Done():
					putPBZXPoolBuf(compPtr, compClass)
					return
				case pr.results <- resCh:
				}
				continue
			}

			task := pbzxDecodeTask{
				uncompLen: uncompLen,
				compPtr:   compPtr,
				compClass: compClass,
				compLen:   int(compLen),
				resCh:     resCh,
			}
			select {
			case <-ctx.Done():
				putPBZXPoolBuf(compPtr, compClass)
				return
			case tasks <- task:
			}
			select {
			case <-ctx.Done():
				return
			case pr.results <- resCh:
			}
		}
	}()

	return pr, nil
}

func decodePBZXChunkPayload(t pbzxDecodeTask) pbzxDecodedChunk {
	payload := (*t.compPtr)[:t.compLen]
	var outPtr *[]byte
	var outClass int
	var outSeed []byte
	if t.uncompLen > 0 && t.uncompLen <= (1<<20) {
		outPtr, outClass = getPBZXPoolBuf(int(t.uncompLen))
		outSeed = (*outPtr)[:0]
	}

	out, err := lzmafast.DecodeXZSingleBlockStream(outSeed, payload)
	if err == nil {
		putPBZXPoolBuf(t.compPtr, t.compClass)
		if uint64(len(out)) != t.uncompLen {
			putPBZXPoolBuf(outPtr, outClass)
			return pbzxDecodedChunk{err: fmt.Errorf("%w: chunk size mismatch: got %d want %d", ErrCorruptPBZX, len(out), t.uncompLen)}
		}
		if outPtr != nil && cap(out) > cap(*outPtr) {
			putPBZXPoolBuf(outPtr, outClass)
			outPtr = nil
			outClass = 0
		}
		return pbzxDecodedChunk{data: out, outPtr: outPtr, outClass: outClass}
	}
	putPBZXPoolBuf(outPtr, outClass)

	if !errors.Is(err, lzmafast.ErrUnsupportedXZ) {
		putPBZXPoolBuf(t.compPtr, t.compClass)
		return pbzxDecodedChunk{err: fmt.Errorf("%w: xz chunk decode failed: %v", ErrCorruptPBZX, err)}
	}

	// Fallback to ulikunitz/xz for multi-block external pbzx chunks or exotic filters.
	xr, xErr := uxz.NewReader(bytes.NewReader(payload))
	if xErr != nil {
		putPBZXPoolBuf(t.compPtr, t.compClass)
		return pbzxDecodedChunk{err: fmt.Errorf("%w: xz chunk init failed: %v", ErrCorruptPBZX, xErr)}
	}
	var fbOut []byte
	var fbPtr *[]byte
	var fbClass int
	if t.uncompLen > 0 && t.uncompLen <= (1<<20) {
		fbPtr, fbClass = getPBZXPoolBuf(int(t.uncompLen))
		buf := bytes.NewBuffer((*fbPtr)[:0])
		_, rErr := io.Copy(buf, xr)
		fbOut = buf.Bytes()
		if rErr != nil {
			putPBZXPoolBuf(fbPtr, fbClass)
			putPBZXPoolBuf(t.compPtr, t.compClass)
			return pbzxDecodedChunk{err: fmt.Errorf("%w: xz chunk decode failed: %v", ErrCorruptPBZX, rErr)}
		}
		if cap(fbOut) > cap(*fbPtr) {
			putPBZXPoolBuf(fbPtr, fbClass)
			fbPtr = nil
			fbClass = 0
		}
	} else {
		var rErr error
		fbOut, rErr = io.ReadAll(xr)
		if rErr != nil {
			putPBZXPoolBuf(t.compPtr, t.compClass)
			return pbzxDecodedChunk{err: fmt.Errorf("%w: xz chunk decode failed: %v", ErrCorruptPBZX, rErr)}
		}
	}
	putPBZXPoolBuf(t.compPtr, t.compClass)
	if uint64(len(fbOut)) != t.uncompLen {
		putPBZXPoolBuf(fbPtr, fbClass)
		return pbzxDecodedChunk{err: fmt.Errorf("%w: chunk size mismatch: got %d want %d", ErrCorruptPBZX, len(fbOut), t.uncompLen)}
	}
	return pbzxDecodedChunk{data: fbOut, outPtr: fbPtr, outClass: fbClass}
}

func (p *pbzxReader) nextChunkSingle() error {
	for {
		var hdr [pbzxChunkHeaderLen]byte
		_, err := io.ReadFull(p.br, hdr[:])
		if errors.Is(err, io.EOF) {
			p.eof = true
			return io.EOF
		}
		if err != nil {
			return fmt.Errorf("%w: truncated chunk header: %v", ErrCorruptPBZX, err)
		}

		uncompLen := binary.BigEndian.Uint64(hdr[0:8])
		compLen := binary.BigEndian.Uint64(hdr[8:16])
		if compLen > maxPBZXChunkCompLen {
			return fmt.Errorf("%w: %d bytes", ErrChunkTooLarge, compLen)
		}
		if compLen == 0 {
			if uncompLen != 0 {
				return fmt.Errorf("%w: zero compressed length for %d uncompressed bytes", ErrCorruptPBZX, uncompLen)
			}
			continue
		}

		compPtr, compClass := getPBZXPoolBuf(int(compLen))
		payload := (*compPtr)[:compLen]
		if _, err := io.ReadFull(p.br, payload); err != nil {
			putPBZXPoolBuf(compPtr, compClass)
			return fmt.Errorf("%w: truncated chunk payload: %v", ErrCorruptPBZX, err)
		}
		if compLen == uncompLen {
			p.curData = payload
			p.curPtr = compPtr
			p.curClass = compClass
			return nil
		}
		res := decodePBZXChunkPayload(pbzxDecodeTask{
			uncompLen: uncompLen,
			compPtr:   compPtr,
			compClass: compClass,
			compLen:   int(compLen),
		})
		if res.err != nil {
			return res.err
		}
		p.curData = res.data
		p.curPtr = res.outPtr
		p.curClass = res.outClass
		return nil
	}
}

func (p *pbzxReader) Read(dst []byte) (int, error) {
	for {
		if len(p.curData) > 0 {
			n := copy(dst, p.curData)
			p.curData = p.curData[n:]
			if len(p.curData) == 0 && p.curPtr != nil {
				putPBZXPoolBuf(p.curPtr, p.curClass)
				p.curPtr = nil
				p.curClass = 0
			}
			return n, nil
		}
		if p.err != nil {
			return 0, p.err
		}
		if p.eof {
			return 0, io.EOF
		}

		if p.workers <= 1 {
			if err := p.nextChunkSingle(); err != nil {
				if !errors.Is(err, io.EOF) {
					p.err = err
				}
				return 0, err
			}
			continue
		}

		resCh, ok := <-p.results
		if !ok {
			p.eof = true
			return 0, io.EOF
		}
		res, got := <-resCh
		if !got {
			p.eof = true
			return 0, context.Canceled
		}
		if res.err != nil {
			putPBZXPoolBuf(res.outPtr, res.outClass)
			p.err = res.err
			p.cancel()
			return 0, res.err
		}
		if len(res.data) == 0 {
			putPBZXPoolBuf(res.outPtr, res.outClass)
			continue
		}
		p.curData = res.data
		p.curPtr = res.outPtr
		p.curClass = res.outClass
	}
}

func (p *pbzxReader) Close() error {
	p.closeOnce.Do(func() {
		if p.curPtr != nil {
			putPBZXPoolBuf(p.curPtr, p.curClass)
			p.curPtr = nil
			p.curClass = 0
		}
		p.curData = nil
		if p.workers > 1 && p.cancel != nil {
			p.cancel()
			<-p.producerDone
			p.wg.Wait()
			for resCh := range p.results {
				if res, ok := <-resCh; ok && res.outPtr != nil {
					putPBZXPoolBuf(res.outPtr, res.outClass)
				}
			}
		}
		p.closed = true
	})
	return nil
}

type pbzxChunkResult struct {
	inPtr     *[]byte
	inClass   int
	raw       []byte
	uncompLen uint64
	payload   []byte
	outPtr    *[]byte
	outClass  int
	err       error
}

type pbzxTask struct {
	inPtr   *[]byte
	inClass int
	raw     []byte
	resCh   chan pbzxChunkResult
}

type pbzxWriter struct {
	dst       io.Writer
	chunkSize int
	level     int
	dictCap   int
	xzCfg     uxz.WriterConfig
	workers   int

	bufPtr   *[]byte
	bufClass int
	buf      []byte
	hdrWrote bool
	closed   bool
	closeErr error

	// Bounded parallel compression pipeline (active when workers > 1).
	tasks      chan pbzxTask
	results    chan (<-chan pbzxChunkResult)
	workerWG   sync.WaitGroup
	writerDone chan error
	errMu      sync.Mutex
	firstErr   error
}

func pbzxXZConfig(level int) uxz.WriterConfig {
	switch {
	case level > 0 && level <= 3:
		return uxz.WriterConfig{DictCap: 1 << 20, Matcher: lzma.HashTable4}
	case level >= 7:
		return uxz.WriterConfig{DictCap: 8 << 20, Matcher: lzma.HashTable4}
	default:
		return uxz.WriterConfig{DictCap: 4 << 20, Matcher: lzma.HashTable4}
	}
}

func resolvePBZXWorkers(concurrency int) int {
	capWorkers := min(max(runtime.GOMAXPROCS(0), 1), maxPBZXWorkers)
	if concurrency <= 0 {
		return capWorkers
	}
	return min(concurrency, capWorkers)
}

func newPBZXWriter(dst io.Writer, opts codec.Options) *pbzxWriter {
	return newPBZXWriterWithChunkSize(dst, opts, defaultChunkSize)
}

func newPBZXWriterWithChunkSize(dst io.Writer, opts codec.Options, chunkSize int) *pbzxWriter {
	if chunkSize <= 0 {
		chunkSize = defaultChunkSize
	}
	dictCap := min(max(chunkSize, lzmafast.MinDictCap), 1<<20)
	if opts.Level > 3 && opts.Level < 7 {
		dictCap = min(max(chunkSize, lzmafast.MinDictCap), 4<<20)
	}
	workers := resolvePBZXWorkers(opts.Concurrency)
	w := &pbzxWriter{
		dst:       dst,
		chunkSize: chunkSize,
		level:     opts.Level,
		dictCap:   dictCap,
		xzCfg:     pbzxXZConfig(opts.Level),
		workers:   workers,
	}
	if workers <= 1 {
		return w
	}

	window := min(max(workers*2, 4), 16)
	w.tasks = make(chan pbzxTask, window)
	w.results = make(chan (<-chan pbzxChunkResult), window)
	w.writerDone = make(chan error, 1)

	w.workerWG.Add(workers)
	for range workers {
		go func() {
			defer w.workerWG.Done()
			cfg := w.xzCfg
			level := w.level
			dict := w.dictCap
			for t := range w.tasks {
				if prevErr := w.getErr(); prevErr != nil {
					t.resCh <- pbzxChunkResult{inPtr: t.inPtr, inClass: t.inClass, raw: t.raw, err: prevErr}
					continue
				}
				payload, outPtr, outClass, err := compressPBZXChunk(level, dict, cfg, t.raw)
				if err != nil {
					w.setErr(err)
				}
				t.resCh <- pbzxChunkResult{
					inPtr:     t.inPtr,
					inClass:   t.inClass,
					raw:       t.raw,
					uncompLen: uint64(len(t.raw)),
					payload:   payload,
					outPtr:    outPtr,
					outClass:  outClass,
					err:       err,
				}
			}
		}()
	}

	go func() {
		var firstErr error
		var chHdr [pbzxChunkHeaderLen]byte
		for resCh := range w.results {
			res := <-resCh
			if firstErr != nil {
				putPBZXPoolBuf(res.outPtr, res.outClass)
				putPBZXPoolBuf(res.inPtr, res.inClass)
				continue
			}
			if res.err != nil {
				firstErr = res.err
				w.setErr(firstErr)
				putPBZXPoolBuf(res.outPtr, res.outClass)
				putPBZXPoolBuf(res.inPtr, res.inClass)
				continue
			}
			if err := w.ensureHeader(); err != nil {
				firstErr = err
				w.setErr(firstErr)
				putPBZXPoolBuf(res.outPtr, res.outClass)
				putPBZXPoolBuf(res.inPtr, res.inClass)
				continue
			}
			if res.uncompLen > 0 {
				binary.BigEndian.PutUint64(chHdr[0:8], res.uncompLen)
				binary.BigEndian.PutUint64(chHdr[8:16], uint64(len(res.payload)))
				if _, wErr := w.dst.Write(chHdr[:]); wErr != nil {
					firstErr = wErr
					w.setErr(firstErr)
					putPBZXPoolBuf(res.outPtr, res.outClass)
					putPBZXPoolBuf(res.inPtr, res.inClass)
					continue
				}
				if _, wErr := w.dst.Write(res.payload); wErr != nil {
					firstErr = wErr
					w.setErr(firstErr)
					putPBZXPoolBuf(res.outPtr, res.outClass)
					putPBZXPoolBuf(res.inPtr, res.inClass)
					continue
				}
			}
			putPBZXPoolBuf(res.outPtr, res.outClass)
			putPBZXPoolBuf(res.inPtr, res.inClass)
		}
		if firstErr == nil {
			if err := w.ensureHeader(); err != nil {
				firstErr = err
				w.setErr(firstErr)
			}
		}
		w.writerDone <- firstErr
	}()

	return w
}

func (w *pbzxWriter) setErr(err error) {
	if err == nil {
		return
	}
	w.errMu.Lock()
	if w.firstErr == nil {
		w.firstErr = err
	}
	w.errMu.Unlock()
}

func (w *pbzxWriter) getErr() error {
	w.errMu.Lock()
	err := w.firstErr
	w.errMu.Unlock()
	return err
}

func (w *pbzxWriter) acquireBuf() {
	w.bufPtr, w.bufClass = getPBZXPoolBuf(w.chunkSize)
	w.buf = (*w.bufPtr)[:0]
}

func compressPBZXChunk(level, dictCap int, cfg uxz.WriterConfig, raw []byte) ([]byte, *[]byte, int, error) {
	if level < 7 {
		outPtr, outClass := getPBZXPoolBuf(min(max(len(raw)+4096, 64<<10), 1<<20))
		payload := lzmafast.EncodeXZSingleBlockStream((*outPtr)[:0], raw, dictCap, level)
		if cap(payload) > cap(*outPtr) {
			putPBZXPoolBuf(outPtr, outClass)
			outPtr = nil
			outClass = 0
		}
		if len(payload) >= len(raw) {
			putPBZXPoolBuf(outPtr, outClass)
			return raw, nil, 0, nil
		}
		return payload, outPtr, outClass, nil
	}
	var compBuf bytes.Buffer
	compBuf.Grow(max(len(raw)/2, 256))
	xw, err := cfg.NewWriter(&compBuf)
	if err != nil {
		return nil, nil, 0, err
	}
	if _, err := xw.Write(raw); err != nil {
		_ = xw.Close()
		return nil, nil, 0, err
	}
	if err := xw.Close(); err != nil {
		return nil, nil, 0, err
	}
	payload := compBuf.Bytes()
	if len(payload) >= len(raw) {
		// Incompressible chunk: store raw with compLen == uncompLen.
		payload = raw
	}
	return payload, nil, 0, nil
}

func (w *pbzxWriter) ensureHeader() error {
	if w.hdrWrote {
		return nil
	}
	var hdr [pbzxHeaderLen]byte
	copy(hdr[0:4], pbzxMagic)
	binary.BigEndian.PutUint64(hdr[4:12], uint64(w.chunkSize))
	if _, err := w.dst.Write(hdr[:]); err != nil {
		return err
	}
	w.hdrWrote = true
	return nil
}

func (w *pbzxWriter) flushChunk(raw []byte) error {
	if err := w.ensureHeader(); err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}

	payload, outPtr, outClass, err := compressPBZXChunk(w.level, w.dictCap, w.xzCfg, raw)
	if err != nil {
		putPBZXPoolBuf(outPtr, outClass)
		return err
	}

	var chHdr [pbzxChunkHeaderLen]byte
	binary.BigEndian.PutUint64(chHdr[0:8], uint64(len(raw)))
	binary.BigEndian.PutUint64(chHdr[8:16], uint64(len(payload)))
	if _, err := w.dst.Write(chHdr[:]); err != nil {
		putPBZXPoolBuf(outPtr, outClass)
		return err
	}
	_, err = w.dst.Write(payload)
	putPBZXPoolBuf(outPtr, outClass)
	return err
}

func (w *pbzxWriter) submitChunk(inPtr *[]byte, inClass int, raw []byte) {
	resCh := make(chan pbzxChunkResult, 1)
	w.results <- resCh
	w.tasks <- pbzxTask{inPtr: inPtr, inClass: inClass, raw: raw, resCh: resCh}
}

func (w *pbzxWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("codec/pbzx: write to closed writer")
	}
	if w.workers > 1 {
		if err := w.getErr(); err != nil {
			return 0, err
		}
	}
	written := 0
	for len(p) > 0 {
		if w.workers <= 1 {
			if len(w.buf) == 0 && len(p) >= w.chunkSize {
				if err := w.flushChunk(p[:w.chunkSize]); err != nil {
					return written, err
				}
				p = p[w.chunkSize:]
				written += w.chunkSize
				continue
			}
			if w.bufPtr == nil {
				w.acquireBuf()
			}
			space := w.chunkSize - len(w.buf)
			take := min(space, len(p))
			w.buf = append(w.buf, p[:take]...)
			p = p[take:]
			written += take
			if len(w.buf) == w.chunkSize {
				if err := w.flushChunk(w.buf); err != nil {
					return written, err
				}
				w.buf = w.buf[:0]
			}
			continue
		}

		if err := w.getErr(); err != nil {
			return written, err
		}
		if len(w.buf) == 0 && len(p) >= w.chunkSize {
			ptr, cls := getPBZXPoolBuf(w.chunkSize)
			chunk := (*ptr)[:w.chunkSize]
			copy(chunk, p[:w.chunkSize])
			w.submitChunk(ptr, cls, chunk)
			p = p[w.chunkSize:]
			written += w.chunkSize
			continue
		}
		if w.bufPtr == nil {
			w.acquireBuf()
		}
		space := w.chunkSize - len(w.buf)
		take := min(space, len(p))
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		written += take
		if len(w.buf) == w.chunkSize {
			ptr := w.bufPtr
			cls := w.bufClass
			chunk := w.buf
			w.bufPtr = nil
			w.bufClass = 0
			w.buf = nil
			w.submitChunk(ptr, cls, chunk)
		}
	}
	if w.workers > 1 {
		return written, w.getErr()
	}
	return written, nil
}

func (w *pbzxWriter) Close() error {
	if w.closed {
		return w.closeErr
	}
	w.closed = true
	if w.workers <= 1 {
		if err := w.ensureHeader(); err != nil {
			putPBZXPoolBuf(w.bufPtr, w.bufClass)
			w.bufPtr, w.bufClass, w.buf = nil, 0, nil
			w.closeErr = err
			return err
		}
		if len(w.buf) > 0 {
			if err := w.flushChunk(w.buf); err != nil {
				putPBZXPoolBuf(w.bufPtr, w.bufClass)
				w.bufPtr, w.bufClass, w.buf = nil, 0, nil
				w.closeErr = err
				return err
			}
		}
		putPBZXPoolBuf(w.bufPtr, w.bufClass)
		w.bufPtr, w.bufClass, w.buf = nil, 0, nil
		return nil
	}

	if w.getErr() == nil && len(w.buf) > 0 {
		ptr := w.bufPtr
		cls := w.bufClass
		chunk := w.buf
		w.bufPtr = nil
		w.bufClass = 0
		w.buf = nil
		w.submitChunk(ptr, cls, chunk)
	} else {
		putPBZXPoolBuf(w.bufPtr, w.bufClass)
		w.bufPtr, w.bufClass, w.buf = nil, 0, nil
	}
	close(w.tasks)
	w.workerWG.Wait()
	close(w.results)
	w.closeErr = <-w.writerDone
	return w.closeErr
}
