// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xz

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"runtime"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/lzmafast"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	xzStreamHeaderLen         = 12
	xzStreamFooterLen         = 12
	maxParallelXZBlockOut     = 48 << 20
	maxParallelXZInFlightMem  = 192 << 20
	maxXZIndexBytes           = 16 << 20
	maxXZStreamPaddingDiscard = 1 << 20
)

var (
	xzMagic       = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}
	xzFooterMagic = []byte{'Y', 'Z'}
)

func init() {
	codec.Register(XZDriver{})
	codec.Register(LZMADriver{})
}

// XZDriver implements pure-Go multi-core XZ compression (XZ 1.0.4 multi-stream/block)
// and true multi-core parallel XZ decompression over io.ReaderAt via XZ Index parsing.
type XZDriver struct{}

func (XZDriver) ID() string           { return "xz" }
func (XZDriver) Extensions() []string { return []string{".xz"} }

func (XZDriver) MatchMagic(header []byte) bool {
	return len(header) >= 6 && bytes.Equal(header[:6], xzMagic)
}

// Pooled block buffers for parallel XZ encoding & decoding (avoiding multi-MB GC churn).
var (
	xzPool64K  = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}
	xzPool256K = sync.Pool{New: func() any { b := make([]byte, 256<<10); return &b }}
	xzPool512K = sync.Pool{New: func() any { b := make([]byte, 512<<10); return &b }}
	xzPool1M   = sync.Pool{New: func() any { b := make([]byte, 1<<20); return &b }}
	xzPool2M   = sync.Pool{New: func() any { b := make([]byte, 2<<20); return &b }}
	xzPool4M   = sync.Pool{New: func() any { b := make([]byte, 4<<20); return &b }}
)

func getXZPoolBuf(need int) (*[]byte, int) {
	switch {
	case need <= 64<<10:
		return xzPool64K.Get().(*[]byte), 64 << 10
	case need <= 256<<10:
		return xzPool256K.Get().(*[]byte), 256 << 10
	case need <= 512<<10:
		return xzPool512K.Get().(*[]byte), 512 << 10
	case need <= 1<<20:
		return xzPool1M.Get().(*[]byte), 1 << 20
	case need <= 2<<20:
		return xzPool2M.Get().(*[]byte), 2 << 20
	case need <= 4<<20:
		return xzPool4M.Get().(*[]byte), 4 << 20
	default:
		b := make([]byte, need)
		return &b, 0
	}
}

func putXZPoolBuf(p *[]byte, class int) {
	if p == nil || class <= 0 {
		return
	}
	*p = (*p)[:cap(*p)]
	switch class {
	case 64 << 10:
		xzPool64K.Put(p)
	case 256 << 10:
		xzPool256K.Put(p)
	case 512 << 10:
		xzPool512K.Put(p)
	case 1 << 20:
		xzPool1M.Put(p)
	case 2 << 20:
		xzPool2M.Put(p)
	case 4 << 20:
		xzPool4M.Put(p)
	}
}

type bytesSizedReaderAt interface {
	io.ReaderAt
	Size() int64
	Len() int
}

func (XZDriver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	if br, ok := r.(bytesSizedReaderAt); ok {
		rem := int64(br.Len())
		off := br.Size() - rem
		if off >= 0 && rem >= xzStreamHeaderLen+xzStreamFooterLen {
			sec := io.NewSectionReader(br, off, rem)
			if blocks, ok := parseXZBlockIndex(sec, rem); ok && len(blocks) >= 1 {
				workers := concurrency
				if workers <= 0 {
					workers = max(runtime.GOMAXPROCS(0), 1)
				}
				return newParallelXZReader(sec, blocks, workers), nil
			}
		}
	}
	return newFastXZStreamReader(r)
}

// NewReaderAt parses XZ 1.0.4 Stream Footers and Indexes from the end of r in O(streams) time
// and decodes independent blocks/streams concurrently across CPU cores.
// Non-standard streams fall back seamlessly to buffered sequential decoding.
func (XZDriver) NewReaderAt(r io.ReaderAt, size int64, concurrency int) (io.ReadCloser, error) {
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if size >= xzStreamHeaderLen+xzStreamFooterLen {
		blocks, ok := parseXZBlockIndex(r, size)
		if ok && len(blocks) >= 1 {
			return newParallelXZReader(r, blocks, workers), nil
		}
	}
	return newFastXZStreamReader(io.NewSectionReader(r, 0, size))
}

func xzLevelParams(level int) (blockSize int, cfg uxz.WriterConfig) {
	// Always use O(1) HashTable4 (ulikunitz/xz's BinaryTree is unbalanced and degrades to O(N^2) on zero/repeated runs).
	switch {
	case level > 0 && level <= 3:
		return 2 << 20, uxz.WriterConfig{
			DictCap: 2 << 20,
			Matcher: lzma.HashTable4,
		}
	case level >= 7:
		return 8 << 20, uxz.WriterConfig{
			DictCap: 8 << 20,
			Matcher: lzma.HashTable4,
		}
	default:
		// Balanced default (levels 0, 4..6): 4 MiB dictionary & 4 MiB parallel blocks.
		return 4 << 20, uxz.WriterConfig{
			DictCap: 4 << 20,
			Matcher: lzma.HashTable4,
		}
	}
}

func (XZDriver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if opts.Level >= 7 {
		blockSize, cfg := xzLevelParams(opts.Level)
		if workers <= 1 {
			return cfg.NewWriter(w)
		}
		return newParallelXZWriter(w, workers, blockSize, cfg), nil
	}
	blockSize := 512 << 10
	if opts.Level > 0 && opts.Level <= 3 {
		blockSize = 256 << 10
	}
	if workers > 1 && opts.SizeHint > 0 {
		targetBlocks := int64(min(workers, 8))
		if int64(blockSize)*targetBlocks > opts.SizeHint {
			want := int((opts.SizeHint + targetBlocks - 1) / targetBlocks)
			want = ((want + (64 << 10) - 1) / (64 << 10)) * (64 << 10)
			blockSize = min(max(want, 128<<10), blockSize)
		}
	}
	return newFastXZWriter(w, workers, blockSize, blockSize, opts.Level), nil
}

type replayPrefixReader struct {
	r         io.Reader
	buf       []byte
	recording bool
}

func (p *replayPrefixReader) Read(dst []byte) (int, error) {
	n, err := p.r.Read(dst)
	if p.recording && n > 0 {
		if len(p.buf)+n <= 64<<10 {
			p.buf = append(p.buf, dst[:n]...)
		} else {
			p.recording = false
			p.buf = nil
		}
	}
	return n, err
}

type fastXZStreamReader struct {
	rawR     io.Reader
	pr       *replayPrefixReader
	fastR    *lzmafast.XZReader
	fallback io.Reader
	emitted  int64
	closed   bool
}

func newFastXZStreamReader(r io.Reader) (io.ReadCloser, error) {
	pr := &replayPrefixReader{
		r:         r,
		recording: true,
	}
	fr, err := lzmafast.NewXZReader(pr, 128<<20)
	if err != nil {
		if errors.Is(err, lzmafast.ErrUnsupportedXZ) {
			replay := io.MultiReader(bytes.NewReader(pr.buf), r)
			pr.recording = false
			pr.buf = nil
			xr, uErr := uxz.NewReader(bufio.NewReaderSize(replay, 256<<10))
			if uErr != nil {
				return nil, uErr
			}
			return io.NopCloser(xr), nil
		}
		return nil, err
	}
	return &fastXZStreamReader{
		rawR:  r,
		pr:    pr,
		fastR: fr,
	}, nil
}

func (f *fastXZStreamReader) Read(p []byte) (int, error) {
	if f.fallback != nil {
		return f.fallback.Read(p)
	}
	n, err := f.fastR.Read(p)
	if n > 0 {
		f.emitted += int64(n)
		if f.pr.recording {
			f.pr.recording = false
			f.pr.buf = nil
		}
	}
	if err != nil && errors.Is(err, lzmafast.ErrUnsupportedXZ) && f.emitted == 0 && f.pr.recording {
		replay := io.MultiReader(bytes.NewReader(f.pr.buf), f.rawR)
		f.pr.recording = false
		f.pr.buf = nil
		_ = f.fastR.Close()
		f.fastR = nil
		xr, uErr := uxz.NewReader(bufio.NewReaderSize(replay, 256<<10))
		if uErr != nil {
			return 0, uErr
		}
		f.fallback = xr
		return xr.Read(p)
	}
	return n, err
}

func (f *fastXZStreamReader) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	if f.fastR != nil {
		return f.fastR.Close()
	}
	return nil
}

type fastXZBlockRes struct {
	inPtr    *[]byte
	inClass  int
	outPtr   *[]byte
	outClass int
	data     []byte
	rec      lzmafast.XZIndexRecord
	err      error
}

type fastXZBlockTask struct {
	inPtr   *[]byte
	inClass int
	raw     []byte
	resCh   chan fastXZBlockRes
}

type fastXZWriter struct {
	dst        io.Writer
	blockSize  int
	dictCap    int
	level      int
	workers    int
	curPtr     *[]byte
	curClass   int
	curBuf     []byte
	tasks      chan fastXZBlockTask
	results    chan (<-chan fastXZBlockRes)
	workerWG   sync.WaitGroup
	writerDone chan error
	errMu      sync.Mutex
	firstErr   error
	recs       []lzmafast.XZIndexRecord
	hdrWritten bool
	closed     bool
	closeErr   error
}

func newFastXZWriter(dst io.Writer, workers, blockSize, dictCap, level int) *fastXZWriter {
	fw := &fastXZWriter{
		dst:       dst,
		blockSize: blockSize,
		dictCap:   dictCap,
		level:     level,
		workers:   workers,
	}
	fw.curPtr, fw.curClass = getXZPoolBuf(blockSize)
	fw.curBuf = (*fw.curPtr)[:0]

	if workers <= 1 {
		return fw
	}

	window := min(max(workers*2, 4), maxParallelXZWriteWindow)
	fw.tasks = make(chan fastXZBlockTask, window)
	fw.results = make(chan (<-chan fastXZBlockRes), window)
	fw.writerDone = make(chan error, 1)

	fw.workerWG.Add(workers)
	for range workers {
		go func() {
			defer fw.workerWG.Done()
			for t := range fw.tasks {
				if prev := fw.getErr(); prev != nil {
					t.resCh <- fastXZBlockRes{inPtr: t.inPtr, inClass: t.inClass, err: prev}
					continue
				}
				outPtr, outClass := getXZPoolBuf(max(fw.blockSize/2+4096, 64<<10))
				enc, rec := lzmafast.EncodeXZBlock((*outPtr)[:0], t.raw, fw.dictCap, fw.level, lzmafast.XZCheckCRC32)
				if cap(enc) > cap(*outPtr) {
					putXZPoolBuf(outPtr, outClass)
					outPtr = nil
					outClass = 0
				}
				t.resCh <- fastXZBlockRes{
					inPtr:    t.inPtr,
					inClass:  t.inClass,
					outPtr:   outPtr,
					outClass: outClass,
					data:     enc,
					rec:      rec,
				}
			}
		}()
	}

	go func() {
		var firstErr error
		hdrWritten := false
		recs := make([]lzmafast.XZIndexRecord, 0, 16)
		for resCh := range fw.results {
			res := <-resCh
			if firstErr == nil {
				if res.err != nil {
					firstErr = res.err
					fw.setErr(firstErr)
				} else {
					if !hdrWritten {
						hdr := lzmafast.BuildXZStreamHeader(lzmafast.XZCheckCRC32)
						if _, wErr := fw.dst.Write(hdr[:]); wErr != nil {
							firstErr = wErr
							fw.setErr(firstErr)
						} else {
							hdrWritten = true
						}
					}
					if firstErr == nil && len(res.data) > 0 {
						if _, wErr := fw.dst.Write(res.data); wErr != nil {
							firstErr = wErr
							fw.setErr(firstErr)
						} else {
							recs = append(recs, res.rec)
						}
					}
				}
			}
			putXZPoolBuf(res.inPtr, res.inClass)
			putXZPoolBuf(res.outPtr, res.outClass)
		}
		if firstErr == nil {
			if !hdrWritten {
				hdr := lzmafast.BuildXZStreamHeader(lzmafast.XZCheckCRC32)
				_, firstErr = fw.dst.Write(hdr[:])
			}
			if firstErr == nil {
				tail := lzmafast.AppendXZIndexAndFooter(nil, recs, lzmafast.XZCheckCRC32)
				_, firstErr = fw.dst.Write(tail)
			}
		}
		fw.writerDone <- firstErr
	}()

	return fw
}

func (f *fastXZWriter) setErr(err error) {
	if err == nil {
		return
	}
	f.errMu.Lock()
	if f.firstErr == nil {
		f.firstErr = err
	}
	f.errMu.Unlock()
}

func (f *fastXZWriter) getErr() error {
	f.errMu.Lock()
	err := f.firstErr
	f.errMu.Unlock()
	return err
}

func (f *fastXZWriter) flushSingleBlock(raw []byte) error {
	if !f.hdrWritten {
		hdr := lzmafast.BuildXZStreamHeader(lzmafast.XZCheckCRC32)
		if _, err := f.dst.Write(hdr[:]); err != nil {
			return err
		}
		f.hdrWritten = true
	}
	outPtr, outClass := getXZPoolBuf(max(f.blockSize/2+4096, 64<<10))
	enc, rec := lzmafast.EncodeXZBlock((*outPtr)[:0], raw, f.dictCap, f.level, lzmafast.XZCheckCRC32)
	_, err := f.dst.Write(enc)
	putXZPoolBuf(outPtr, outClass)
	if err != nil {
		return err
	}
	f.recs = append(f.recs, rec)
	return nil
}

func (f *fastXZWriter) submitBlock(inPtr *[]byte, inClass int, raw []byte) {
	resCh := make(chan fastXZBlockRes, 1)
	f.results <- resCh
	f.tasks <- fastXZBlockTask{inPtr: inPtr, inClass: inClass, raw: raw, resCh: resCh}
}

func (f *fastXZWriter) Write(p []byte) (int, error) {
	if f.closed {
		return 0, errors.New("xz: write after close")
	}
	if f.workers > 1 {
		if err := f.getErr(); err != nil {
			return 0, err
		}
	}
	written := 0
	for len(p) > 0 {
		if f.workers <= 1 {
			if len(f.curBuf) == 0 && len(p) >= f.blockSize {
				if err := f.flushSingleBlock(p[:f.blockSize]); err != nil {
					f.firstErr = err
					return written, err
				}
				p = p[f.blockSize:]
				written += f.blockSize
				continue
			}
			space := f.blockSize - len(f.curBuf)
			take := min(space, len(p))
			f.curBuf = append(f.curBuf, p[:take]...)
			p = p[take:]
			written += take
			if len(f.curBuf) == f.blockSize {
				if err := f.flushSingleBlock(f.curBuf); err != nil {
					f.firstErr = err
					return written, err
				}
				f.curBuf = f.curBuf[:0]
			}
			continue
		}

		if err := f.getErr(); err != nil {
			return written, err
		}
		space := f.blockSize - len(f.curBuf)
		take := min(space, len(p))
		f.curBuf = append(f.curBuf, p[:take]...)
		p = p[take:]
		written += take
		if len(f.curBuf) == f.blockSize {
			ptr := f.curPtr
			cls := f.curClass
			raw := f.curBuf
			f.curPtr, f.curClass = getXZPoolBuf(f.blockSize)
			f.curBuf = (*f.curPtr)[:0]
			f.submitBlock(ptr, cls, raw)
		}
	}
	if f.workers > 1 {
		return written, f.getErr()
	}
	return written, nil
}

func (f *fastXZWriter) Close() error {
	if f.closed {
		return f.closeErr
	}
	f.closed = true
	if f.workers <= 1 {
		err := f.firstErr
		if err == nil && len(f.curBuf) > 0 {
			err = f.flushSingleBlock(f.curBuf)
		}
		if err == nil && !f.hdrWritten {
			hdr := lzmafast.BuildXZStreamHeader(lzmafast.XZCheckCRC32)
			_, err = f.dst.Write(hdr[:])
			f.hdrWritten = true
		}
		if err == nil {
			tail := lzmafast.AppendXZIndexAndFooter(nil, f.recs, lzmafast.XZCheckCRC32)
			_, err = f.dst.Write(tail)
		}
		putXZPoolBuf(f.curPtr, f.curClass)
		f.curPtr = nil
		f.curClass = 0
		f.curBuf = nil
		f.closeErr = err
		return err
	}

	if f.getErr() == nil && len(f.curBuf) > 0 {
		ptr := f.curPtr
		cls := f.curClass
		raw := f.curBuf
		f.curPtr = nil
		f.curClass = 0
		f.curBuf = nil
		f.submitBlock(ptr, cls, raw)
	} else {
		putXZPoolBuf(f.curPtr, f.curClass)
		f.curPtr = nil
		f.curClass = 0
		f.curBuf = nil
	}
	close(f.tasks)
	f.workerWG.Wait()
	close(f.results)
	f.closeErr = <-f.writerDone
	return f.closeErr
}

type xzChunkResult struct {
	data []byte
	err  error
}

type xzWorkTask struct {
	raw   []byte
	resCh chan xzChunkResult
}

const maxParallelXZWriteWindow = 16

type parallelXZWriter struct {
	dst        io.Writer
	blockSize  int
	curBuf     []byte
	tasks      chan xzWorkTask
	results    chan (<-chan xzChunkResult)
	workerWG   sync.WaitGroup
	writerDone chan error
	errMu      sync.Mutex
	firstErr   error
	wroteAny   bool
	closed     bool
}

func (p *parallelXZWriter) setErr(err error) {
	if err == nil {
		return
	}
	p.errMu.Lock()
	if p.firstErr == nil {
		p.firstErr = err
	}
	p.errMu.Unlock()
}

func (p *parallelXZWriter) getErr() error {
	p.errMu.Lock()
	err := p.firstErr
	p.errMu.Unlock()
	return err
}

func newParallelXZWriter(dst io.Writer, workers, blockSize int, cfg uxz.WriterConfig) *parallelXZWriter {
	window := min(max(workers*2, 4), maxParallelXZWriteWindow)
	pw := &parallelXZWriter{
		dst:        dst,
		blockSize:  blockSize,
		curBuf:     make([]byte, 0, blockSize),
		tasks:      make(chan xzWorkTask, window),
		results:    make(chan (<-chan xzChunkResult), window),
		writerDone: make(chan error, 1),
	}

	pw.workerWG.Add(workers)
	for range workers {
		go func() {
			defer pw.workerWG.Done()
			localCfg := cfg
			for t := range pw.tasks {
				if prevErr := pw.getErr(); prevErr != nil {
					t.resCh <- xzChunkResult{err: prevErr}
					continue
				}
				var out bytes.Buffer
				out.Grow(max(len(t.raw)/3, 256))
				xw, err := localCfg.NewWriter(&out)
				if err == nil {
					_, err = xw.Write(t.raw)
					if cErr := xw.Close(); err == nil {
						err = cErr
					}
				}
				if err != nil {
					pw.setErr(err)
				}
				t.resCh <- xzChunkResult{data: out.Bytes(), err: err}
			}
		}()
	}

	go func() {
		var firstErr error
		for resCh := range pw.results {
			res := <-resCh
			if firstErr != nil {
				continue
			}
			if res.err != nil {
				firstErr = res.err
				pw.setErr(firstErr)
				continue
			}
			if _, wErr := pw.dst.Write(res.data); wErr != nil {
				firstErr = wErr
				pw.setErr(firstErr)
			}
		}
		pw.writerDone <- firstErr
	}()

	return pw
}

func (p *parallelXZWriter) submitChunk(chunk []byte) {
	p.wroteAny = true
	resCh := make(chan xzChunkResult, 1)
	p.results <- resCh
	p.tasks <- xzWorkTask{raw: chunk, resCh: resCh}
}

func (p *parallelXZWriter) Write(b []byte) (int, error) {
	if err := p.getErr(); err != nil {
		return 0, err
	}
	written := 0
	for len(b) > 0 {
		if err := p.getErr(); err != nil {
			return written, err
		}
		space := p.blockSize - len(p.curBuf)
		take := min(space, len(b))
		p.curBuf = append(p.curBuf, b[:take]...)
		b = b[take:]
		written += take
		if len(p.curBuf) == p.blockSize {
			chunk := p.curBuf
			p.curBuf = make([]byte, 0, p.blockSize)
			p.submitChunk(chunk)
		}
	}
	return written, p.getErr()
}

func (p *parallelXZWriter) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	if p.getErr() == nil && (len(p.curBuf) > 0 || !p.wroteAny) {
		chunk := p.curBuf
		p.curBuf = nil
		p.submitChunk(chunk)
	}
	close(p.tasks)
	p.workerWG.Wait()
	close(p.results)
	return <-p.writerDone
}

// --- XZ 1.0.4 Backward Index Parser & Multi-Core Parallel Block Decoder ---

type xzBlockSpan struct {
	streamHeader [xzStreamHeaderLen]byte
	streamFlags  [2]byte
	blockOffset  int64
	paddedSize   int64
	unpaddedSize uint64
	uncompSize   uint64
	// When wholeStream is true, the single-block stream is already self-contained at [streamOffset, streamLen).
	wholeStream  bool
	streamOffset int64
	streamLen    int64
}

func decodeXZVarint(b []byte) (val uint64, n int, ok bool) {
	for i := 0; i < len(b) && i < 9; i++ {
		c := b[i]
		val |= uint64(c&0x7F) << (uint(i) * 7)
		if c&0x80 == 0 {
			return val, i + 1, true
		}
	}
	return 0, 0, false
}

func appendXZVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func parseXZBlockIndex(r io.ReaderAt, size int64) ([]xzBlockSpan, bool) {
	if size < xzStreamHeaderLen+xzStreamFooterLen || size%4 != 0 {
		return nil, false
	}

	type streamBlocks struct {
		blocks []xzBlockSpan
	}
	var streamsRev []streamBlocks

	pos := size
	var footer [xzStreamFooterLen]byte
	var header [xzStreamHeaderLen]byte
	var padWord [4]byte

	for pos > 0 {
		// Skip optional 4-byte NUL stream padding words.
		padSkipped := int64(0)
		for pos >= 4 && padSkipped <= maxXZStreamPaddingDiscard {
			if _, err := r.ReadAt(padWord[:], pos-4); err != nil {
				return nil, false
			}
			if padWord != [4]byte{} {
				break
			}
			pos -= 4
			padSkipped += 4
		}
		if pos == 0 {
			break
		}
		if pos < xzStreamHeaderLen+xzStreamFooterLen {
			return nil, false
		}

		footerOff := pos - xzStreamFooterLen
		if _, err := r.ReadAt(footer[:], footerOff); err != nil {
			return nil, false
		}
		if footer[10] != xzFooterMagic[0] || footer[11] != xzFooterMagic[1] {
			return nil, false
		}
		storedCRC := binary.LittleEndian.Uint32(footer[0:4])
		if crc32.ChecksumIEEE(footer[4:10]) != storedCRC {
			return nil, false
		}
		if footer[8] != 0x00 || footer[9]&0xF0 != 0x00 {
			return nil, false
		}
		backSize := (int64(binary.LittleEndian.Uint32(footer[4:8])) + 1) * 4
		if backSize < 8 || backSize > maxXZIndexBytes || backSize > footerOff-xzStreamHeaderLen {
			return nil, false
		}

		indexOff := footerOff - backSize
		indexBuf := make([]byte, backSize)
		if _, err := r.ReadAt(indexBuf, indexOff); err != nil {
			return nil, false
		}
		if indexBuf[0] != 0x00 {
			return nil, false
		}
		idxCRC := binary.LittleEndian.Uint32(indexBuf[len(indexBuf)-4:])
		if crc32.ChecksumIEEE(indexBuf[:len(indexBuf)-4]) != idxCRC {
			return nil, false
		}

		body := indexBuf[1 : len(indexBuf)-4]
		numRecs, consumed, ok := decodeXZVarint(body)
		if !ok || numRecs > 1<<20 {
			return nil, false
		}
		body = body[consumed:]

		type rec struct {
			unpadded uint64
			uncomp   uint64
			padded   int64
		}
		recs := make([]rec, 0, numRecs)
		var totalBlocksBytes int64
		for range numRecs {
			up, n1, ok1 := decodeXZVarint(body)
			if !ok1 || up < 5 {
				return nil, false
			}
			body = body[n1:]
			uc, n2, ok2 := decodeXZVarint(body)
			if !ok2 {
				return nil, false
			}
			body = body[n2:]
			padded := int64((up + 3) &^ 3)
			if padded < 0 || totalBlocksBytes > indexOff-xzStreamHeaderLen-padded {
				return nil, false
			}
			totalBlocksBytes += padded
			recs = append(recs, rec{unpadded: up, uncomp: uc, padded: padded})
		}
		// Remaining bytes in body must be 0..3 NUL index padding bytes.
		if len(body) > 3 {
			return nil, false
		}
		for _, b := range body {
			if b != 0 {
				return nil, false
			}
		}

		headerOff := indexOff - totalBlocksBytes - xzStreamHeaderLen
		if headerOff < 0 {
			return nil, false
		}
		if _, err := r.ReadAt(header[:], headerOff); err != nil {
			return nil, false
		}
		if !bytes.Equal(header[:6], xzMagic) {
			return nil, false
		}
		if header[6] != footer[8] || header[7] != footer[9] {
			return nil, false
		}
		hdrCRC := binary.LittleEndian.Uint32(header[8:12])
		if crc32.ChecksumIEEE(header[6:8]) != hdrCRC {
			return nil, false
		}

		streamLen := pos - headerOff
		sb := make([]xzBlockSpan, 0, len(recs))
		curOff := headerOff + xzStreamHeaderLen
		for _, rc := range recs {
			span := xzBlockSpan{
				streamHeader: header,
				streamFlags:  [2]byte{header[6], header[7]},
				blockOffset:  curOff,
				paddedSize:   rc.padded,
				unpaddedSize: rc.unpadded,
				uncompSize:   rc.uncomp,
			}
			if len(recs) == 1 {
				span.wholeStream = true
				span.streamOffset = headerOff
				span.streamLen = streamLen
			}
			sb = append(sb, span)
			curOff += rc.padded
		}
		if curOff != indexOff {
			return nil, false
		}

		streamsRev = append(streamsRev, streamBlocks{blocks: sb})
		pos = headerOff
	}

	if len(streamsRev) == 0 {
		return nil, false
	}

	totalBlocks := 0
	for i := range streamsRev {
		totalBlocks += len(streamsRev[i].blocks)
	}
	ordered := make([]xzBlockSpan, 0, totalBlocks)
	for i := len(streamsRev) - 1; i >= 0; i-- {
		ordered = append(ordered, streamsRev[i].blocks...)
	}
	return ordered, true
}

func buildSingleBlockXZReader(r io.ReaderAt, span xzBlockSpan, bufferWhole bool) (io.Reader, error) {
	if span.wholeStream {
		if bufferWhole && span.streamLen > 0 && span.streamLen <= maxParallelXZBlockOut {
			buf := make([]byte, span.streamLen)
			if _, err := io.ReadFull(io.NewSectionReader(r, span.streamOffset, span.streamLen), buf); err != nil {
				return nil, err
			}
			return bytes.NewReader(buf), nil
		}
		return bufio.NewReaderSize(io.NewSectionReader(r, span.streamOffset, span.streamLen), 256<<10), nil
	}

	// Build a minimal XZ-1.0.4 valid Index + Footer for this single self-contained block.
	idx := make([]byte, 0, 32)
	idx = append(idx, 0x00) // Index Indicator
	idx = appendXZVarint(idx, 1)
	idx = appendXZVarint(idx, span.unpaddedSize)
	idx = appendXZVarint(idx, span.uncompSize)
	for len(idx)%4 != 0 {
		idx = append(idx, 0x00)
	}
	idxCRC := crc32.ChecksumIEEE(idx)
	idx = binary.LittleEndian.AppendUint32(idx, idxCRC)

	backSize := uint32(len(idx)/4 - 1)
	var footBody [6]byte
	binary.LittleEndian.PutUint32(footBody[0:4], backSize)
	footBody[4] = span.streamFlags[0]
	footBody[5] = span.streamFlags[1]
	footCRC := crc32.ChecksumIEEE(footBody[:])

	trailer := make([]byte, 0, len(idx)+xzStreamFooterLen)
	trailer = append(trailer, idx...)
	trailer = binary.LittleEndian.AppendUint32(trailer, footCRC)
	trailer = append(trailer, footBody[:]...)
	trailer = append(trailer, xzFooterMagic[0], xzFooterMagic[1])

	if bufferWhole && span.paddedSize > 0 && span.paddedSize <= maxParallelXZBlockOut {
		// Assemble header + compressed block + synthetic trailer in one contiguous bytes.Reader
		// so ulikunitz/xz's ByteReader range decoder runs at pure RAM speed with a single ReadAt syscall.
		buf := make([]byte, xzStreamHeaderLen+span.paddedSize+int64(len(trailer)))
		copy(buf[:xzStreamHeaderLen], span.streamHeader[:])
		if _, err := io.ReadFull(io.NewSectionReader(r, span.blockOffset, span.paddedSize), buf[xzStreamHeaderLen:xzStreamHeaderLen+span.paddedSize]); err != nil {
			return nil, err
		}
		copy(buf[xzStreamHeaderLen+span.paddedSize:], trailer)
		return bytes.NewReader(buf), nil
	}

	hdrCopy := span.streamHeader
	return bufio.NewReaderSize(io.MultiReader(
		bytes.NewReader(hdrCopy[:]),
		io.NewSectionReader(r, span.blockOffset, span.paddedSize),
		bytes.NewReader(trailer),
	), 256<<10), nil
}

type decodedXZBlock struct {
	data     []byte
	outPtr   *[]byte
	outClass int
	budget   int64
	streamRC io.Reader // non-nil for oversized blocks (> maxParallelXZBlockOut) streamed lazily
	err      error
}

type parallelXZReader struct {
	ctx          context.Context
	cancel       context.CancelFunc
	results      chan (<-chan decodedXZBlock)
	producerDone chan struct{}
	wg           sync.WaitGroup
	memCond      *sync.Cond
	memUsed      int64
	curData      []byte
	curOutPtr    *[]byte
	curOutClass  int
	curBudget    int64
	curStream    io.Reader
	eof          bool
	err          error
	closeOnce    sync.Once
}

func newParallelXZReader(r io.ReaderAt, blocks []xzBlockSpan, workers int) *parallelXZReader {
	ctx, cancel := context.WithCancel(context.Background())
	workerCount := min(workers, len(blocks))
	window := max(workerCount*2, 4)

	type decodeTask struct {
		span   xzBlockSpan
		budget int64
		resCh  chan decodedXZBlock
	}

	pr := &parallelXZReader{
		ctx:          ctx,
		cancel:       cancel,
		results:      make(chan (<-chan decodedXZBlock), window),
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
		for _, sp := range blocks {
			if ctx.Err() != nil {
				return
			}
			resCh := make(chan decodedXZBlock, 1)
			if sp.uncompSize > maxParallelXZBlockOut {
				// Oversized block: avoid buffering whole payload in memory; stream on demand in Read().
				streamR, sErr := buildSingleBlockXZReader(r, sp, false)
				resCh <- decodedXZBlock{streamRC: streamR, err: sErr}
				select {
				case <-ctx.Done():
					return
				case pr.results <- resCh:
				}
				continue
			}

			budget := max(int64(sp.uncompSize), 64<<10)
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
				if t.span.paddedSize > 0 && t.span.paddedSize <= maxParallelXZBlockOut {
					compPtr, compClass := getXZPoolBuf(int(t.span.paddedSize))
					compBuf := (*compPtr)[:t.span.paddedSize]
					if _, rErr := io.ReadFull(io.NewSectionReader(r, t.span.blockOffset, t.span.paddedSize), compBuf); rErr != nil {
						putXZPoolBuf(compPtr, compClass)
						t.resCh <- decodedXZBlock{budget: t.budget, err: rErr}
						continue
					}
					var outPtr *[]byte
					var outClass int
					var outSeed []byte
					if t.span.uncompSize > 0 {
						outPtr, outClass = getXZPoolBuf(int(t.span.uncompSize))
						outSeed = (*outPtr)[:0]
					}
					out, gotUp, gotUc, dErr := lzmafast.DecodeXZBlockWithSizes(
						outSeed,
						compBuf,
						t.span.streamFlags[1],
						int64(t.span.unpaddedSize),
						int64(t.span.uncompSize),
					)
					putXZPoolBuf(compPtr, compClass)
					if dErr == nil {
						if gotUp != int64(t.span.unpaddedSize) || gotUc != int64(t.span.uncompSize) {
							putXZPoolBuf(outPtr, outClass)
							t.resCh <- decodedXZBlock{budget: t.budget, err: errors.New("xz: block uncompressed size mismatch")}
							continue
						}
						if outPtr != nil && cap(out) > cap(*outPtr) {
							putXZPoolBuf(outPtr, outClass)
							outPtr = nil
							outClass = 0
						}
						t.resCh <- decodedXZBlock{data: out, outPtr: outPtr, outClass: outClass, budget: t.budget}
						continue
					}
					putXZPoolBuf(outPtr, outClass)
					if !errors.Is(dErr, lzmafast.ErrUnsupportedXZ) {
						t.resCh <- decodedXZBlock{budget: t.budget, err: dErr}
						continue
					}
				}

				blkReader, bErr := buildSingleBlockXZReader(r, t.span, true)
				if bErr != nil {
					t.resCh <- decodedXZBlock{budget: t.budget, err: bErr}
					continue
				}
				xr, err := uxz.NewReader(blkReader)
				if err != nil {
					t.resCh <- decodedXZBlock{budget: t.budget, err: err}
					continue
				}
				outPtr, outClass := getXZPoolBuf(max(int(t.span.uncompSize), 1))
				out := (*outPtr)[:t.span.uncompSize]
				n, rErr := io.ReadFull(xr, out)
				if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
					rErr = nil
				}
				if rErr != nil {
					putXZPoolBuf(outPtr, outClass)
					t.resCh <- decodedXZBlock{budget: t.budget, err: rErr}
					continue
				}
				// Verify exact EOF and trailing XZ stream CRC checksum.
				var probe [1]byte
				if extra, eErr := xr.Read(probe[:]); extra > 0 || (eErr != nil && !errors.Is(eErr, io.EOF)) {
					if eErr == nil {
						eErr = errors.New("xz: block uncompressed size mismatch")
					}
					putXZPoolBuf(outPtr, outClass)
					t.resCh <- decodedXZBlock{budget: t.budget, err: eErr}
					continue
				}
				t.resCh <- decodedXZBlock{data: out[:n], outPtr: outPtr, outClass: outClass, budget: t.budget}
			}
		}()
	}

	return pr
}

func (p *parallelXZReader) acquireMem(need int64) bool {
	p.memCond.L.Lock()
	defer p.memCond.L.Unlock()
	for p.memUsed > 0 && p.memUsed+need > maxParallelXZInFlightMem {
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

func (p *parallelXZReader) releaseMem(n int64) {
	if n <= 0 {
		return
	}
	p.memCond.L.Lock()
	p.memUsed = max(p.memUsed-n, 0)
	p.memCond.Broadcast()
	p.memCond.L.Unlock()
}

func (p *parallelXZReader) Read(dst []byte) (int, error) {
	for {
		if len(p.curData) > 0 {
			n := copy(dst, p.curData)
			p.curData = p.curData[n:]
			if len(p.curData) == 0 {
				if p.curOutPtr != nil {
					putXZPoolBuf(p.curOutPtr, p.curOutClass)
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
				p.curStream = nil
				if n > 0 {
					return n, nil
				}
				continue
			}
			if err != nil {
				p.curStream = nil
				p.err = err
				p.cancel()
				p.memCond.L.Lock()
				p.memCond.Broadcast()
				p.memCond.L.Unlock()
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
			putXZPoolBuf(blk.outPtr, blk.outClass)
			p.releaseMem(blk.budget)
			p.err = blk.err
			p.cancel()
			p.memCond.L.Lock()
			p.memCond.Broadcast()
			p.memCond.L.Unlock()
			return 0, blk.err
		}
		if blk.streamRC != nil {
			xr, err := uxz.NewReader(blk.streamRC)
			if err != nil {
				p.err = err
				p.cancel()
				p.memCond.L.Lock()
				p.memCond.Broadcast()
				p.memCond.L.Unlock()
				return 0, err
			}
			p.curStream = xr
			continue
		}
		if len(blk.data) == 0 {
			putXZPoolBuf(blk.outPtr, blk.outClass)
			p.releaseMem(blk.budget)
			continue
		}
		p.curData = blk.data
		p.curOutPtr = blk.outPtr
		p.curOutClass = blk.outClass
		p.curBudget = blk.budget
	}
}

func (p *parallelXZReader) Close() error {
	p.closeOnce.Do(func() {
		p.cancel()
		p.memCond.L.Lock()
		p.memCond.Broadcast()
		p.memCond.L.Unlock()
		if p.curOutPtr != nil {
			putXZPoolBuf(p.curOutPtr, p.curOutClass)
			p.curOutPtr = nil
			p.curOutClass = 0
		}
		if p.curBudget > 0 {
			p.releaseMem(p.curBudget)
			p.curBudget = 0
		}
		p.curData = nil
		p.curStream = nil
		<-p.producerDone
		p.wg.Wait()
		for resCh := range p.results {
			if blk, ok := <-resCh; ok && blk.outPtr != nil {
				putXZPoolBuf(blk.outPtr, blk.outClass)
			}
		}
	})
	return nil
}

// LZMADriver implements classic standalone .lzma stream compression and decompression.
type LZMADriver struct{}

func (LZMADriver) ID() string           { return "lzma" }
func (LZMADriver) Extensions() []string { return []string{".lzma"} }

func isValidLZMADictSize(d uint32) bool {
	if d < 4096 || d > 256<<20 {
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

// MatchMagic validates the 13-byte classic LZMA-Alone header plus the leading 0x00 range-coder byte.
func (LZMADriver) MatchMagic(header []byte) bool {
	if len(header) < 14 {
		return false
	}
	if header[0] >= 225 {
		return false
	}
	dictSize := binary.LittleEndian.Uint32(header[1:5])
	if !isValidLZMADictSize(dictSize) {
		return false
	}
	uncomp := binary.LittleEndian.Uint64(header[5:13])
	if uncomp != ^uint64(0) && (uncomp == 0 || uncomp > 256<<30) {
		return false
	}
	return header[13] == 0x00
}

func (LZMADriver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return lzmafast.NewLZMA1Reader(r, 128<<20)
}

func (LZMADriver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if opts.Level >= 7 {
		return lzma.WriterConfig{
			DictCap: 16 << 20,
			Matcher: lzma.HashTable4,
		}.NewWriter(w)
	}
	dictCap := 4 << 20
	if opts.Level > 0 && opts.Level <= 3 {
		dictCap = 1 << 20
	}
	return lzmafast.NewLZMA1Writer(w, lzmafast.LZMA1WriteOptions{
		DictCap:     dictCap,
		Level:       opts.Level,
		WriteHeader: true,
		EOSMarker:   true,
	})
}
