// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bzip2

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"sync"

	dsbz2 "github.com/dsnet/compress/bzip2"
	"github.com/scriptk1d/packvector/pkg/codec"
)

const (
	pbzip2BlockSize        = 900 * 1000
	maxParallelBzip2Window = 16
	maxParallelBzip2Dec    = 8
)

var (
	_ codec.StreamCodec             = Driver{}
	_ codec.RandomAccessStreamCodec = Driver{}
)

func init() {
	codec.Register(Driver{})
}

// Driver pairs PackVector's parallel block-scanning bzip2 reader with a pooled
// dsnet/compress pure-Go bzip2 writer, supporting pbzip2-compatible multi-core
// parallel compression and decompression when workers > 1.
type Driver struct{}

func (Driver) ID() string           { return "bzip2" }
func (Driver) Extensions() []string { return []string{".bz2", ".bzip2"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= 3 && header[0] == 'B' && header[1] == 'Z' && header[2] == 'h'
}

func resolveDecWorkers(concurrency int) int {
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	return min(max(workers, 1), maxParallelBzip2Dec)
}

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errors.New("bzip2: nil reader")
	}
	return newFastBzip2Reader(r, resolveDecWorkers(concurrency)), nil
}

func (Driver) NewReaderAt(ra io.ReaderAt, size int64, concurrency int) (io.ReadCloser, error) {
	if ra == nil {
		return nil, errors.New("bzip2: nil readerAt")
	}
	if size < 0 {
		return nil, errors.New("bzip2: negative stream size")
	}
	return newFastBzip2ReaderAt(ra, size, resolveDecWorkers(concurrency)), nil
}

var (
	dsbz2WriterPools [10]sync.Pool

	bz2RawChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, pbzip2BlockSize)
			return &b
		},
	}

	bz2CompChunkPool = sync.Pool{
		New: func() any {
			return &bytes.Buffer{}
		},
	}
)

func getDSBzip2Writer(w io.Writer, level int) (*dsbz2.Writer, error) {
	if p := dsbz2WriterPools[level].Get(); p != nil {
		bw := p.(*dsbz2.Writer)
		if err := bw.Reset(w); err != nil {
			return nil, err
		}
		return bw, nil
	}
	return dsbz2.NewWriter(w, &dsbz2.WriterConfig{Level: level})
}

func putDSBzip2Writer(bw *dsbz2.Writer, level int) {
	if bw == nil || level < dsbz2.BestSpeed || level > dsbz2.BestCompression {
		return
	}
	_ = bw.Reset(io.Discard)
	dsbz2WriterPools[level].Put(bw)
}

func getBZ2RawChunk() *[]byte {
	p := bz2RawChunkPool.Get().(*[]byte)
	*p = (*p)[:0]
	return p
}

func putBZ2RawChunk(p *[]byte) {
	if p == nil || cap(*p) < pbzip2BlockSize || cap(*p) > pbzip2BlockSize*2 {
		return
	}
	*p = (*p)[:0]
	bz2RawChunkPool.Put(p)
}

func getBZ2CompBuf(rawLen int) *bytes.Buffer {
	buf := bz2CompChunkPool.Get().(*bytes.Buffer)
	buf.Reset()
	if want := max(rawLen/3, 128); buf.Cap() < want {
		buf.Grow(want)
	}
	return buf
}

func putBZ2CompBuf(buf *bytes.Buffer) {
	if buf == nil || buf.Cap() > 2<<20 {
		return
	}
	buf.Reset()
	bz2CompChunkPool.Put(buf)
}

type pooledBzip2Writer struct {
	bw     *dsbz2.Writer
	level  int
	closed bool
	failed bool
}

func (w *pooledBzip2Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := w.bw.Write(p)
	if err != nil {
		w.failed = true
	}
	return n, err
}

func (w *pooledBzip2Writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	bw := w.bw
	w.bw = nil
	if bw == nil {
		return nil
	}
	err := bw.Close()
	if err != nil || w.failed {
		return err
	}
	putDSBzip2Writer(bw, w.level)
	return nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errors.New("bzip2: nil writer")
	}
	lvl := opts.Level
	if lvl < dsbz2.BestSpeed || lvl > dsbz2.BestCompression {
		lvl = dsbz2.DefaultCompression
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if workers <= 1 {
		bw, err := getDSBzip2Writer(w, lvl)
		if err != nil {
			return nil, err
		}
		return &pooledBzip2Writer{bw: bw, level: lvl}, nil
	}
	return newParallelBzip2Writer(w, workers, lvl), nil
}

type bz2ChunkResult struct {
	buf *bytes.Buffer
	err error
}

type bz2WorkTask struct {
	rawPtr *[]byte
	resCh  chan bz2ChunkResult
}

type parallelBzip2Writer struct {
	dst        io.Writer
	blockSize  int
	curPtr     *[]byte
	tasks      chan bz2WorkTask
	results    chan (<-chan bz2ChunkResult)
	workerWG   sync.WaitGroup
	writerDone chan error
	errMu      sync.Mutex
	firstErr   error
	wroteAny   bool
	closed     bool
}

func (p *parallelBzip2Writer) setErr(err error) {
	if err == nil {
		return
	}
	p.errMu.Lock()
	if p.firstErr == nil {
		p.firstErr = err
	}
	p.errMu.Unlock()
}

func (p *parallelBzip2Writer) getErr() error {
	p.errMu.Lock()
	err := p.firstErr
	p.errMu.Unlock()
	return err
}

func newParallelBzip2Writer(dst io.Writer, workers, level int) *parallelBzip2Writer {
	window := min(max(workers*2, 4), maxParallelBzip2Window)
	pw := &parallelBzip2Writer{
		dst:        dst,
		blockSize:  pbzip2BlockSize,
		curPtr:     getBZ2RawChunk(),
		tasks:      make(chan bz2WorkTask, window),
		results:    make(chan (<-chan bz2ChunkResult), window),
		writerDone: make(chan error, 1),
	}

	pw.workerWG.Add(workers)
	for range workers {
		go func() {
			defer pw.workerWG.Done()
			for t := range pw.tasks {
				if prevErr := pw.getErr(); prevErr != nil {
					putBZ2RawChunk(t.rawPtr)
					t.resCh <- bz2ChunkResult{err: prevErr}
					continue
				}
				raw := *t.rawPtr
				out := getBZ2CompBuf(len(raw))
				bw, err := getDSBzip2Writer(out, level)
				if err == nil {
					_, err = bw.Write(raw)
					if cErr := bw.Close(); err == nil {
						err = cErr
					}
					if err == nil {
						putDSBzip2Writer(bw, level)
					}
				}
				putBZ2RawChunk(t.rawPtr)
				if err != nil {
					pw.setErr(err)
					putBZ2CompBuf(out)
					out = nil
				}
				t.resCh <- bz2ChunkResult{buf: out, err: err}
			}
		}()
	}

	go func() {
		var firstErr error
		for resCh := range pw.results {
			res := <-resCh
			if firstErr != nil {
				putBZ2CompBuf(res.buf)
				continue
			}
			if res.err != nil {
				firstErr = res.err
				pw.setErr(firstErr)
				putBZ2CompBuf(res.buf)
				continue
			}
			if _, wErr := pw.dst.Write(res.buf.Bytes()); wErr != nil {
				firstErr = wErr
				pw.setErr(firstErr)
			}
			putBZ2CompBuf(res.buf)
		}
		pw.writerDone <- firstErr
	}()

	return pw
}

func (p *parallelBzip2Writer) submitChunk(rawPtr *[]byte) {
	p.wroteAny = true
	resCh := make(chan bz2ChunkResult, 1)
	p.results <- resCh
	p.tasks <- bz2WorkTask{rawPtr: rawPtr, resCh: resCh}
}

func (p *parallelBzip2Writer) Write(b []byte) (int, error) {
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	if err := p.getErr(); err != nil {
		return 0, err
	}
	written := 0
	for len(b) > 0 {
		if err := p.getErr(); err != nil {
			return written, err
		}
		cur := *p.curPtr
		space := p.blockSize - len(cur)
		take := min(space, len(b))
		cur = append(cur, b[:take]...)
		*p.curPtr = cur
		b = b[take:]
		written += take
		if len(cur) == p.blockSize {
			chunkPtr := p.curPtr
			p.curPtr = getBZ2RawChunk()
			p.submitChunk(chunkPtr)
		}
	}
	return written, p.getErr()
}

func (p *parallelBzip2Writer) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	if p.curPtr != nil {
		if p.getErr() == nil && (len(*p.curPtr) > 0 || !p.wroteAny) {
			chunkPtr := p.curPtr
			p.curPtr = nil
			p.submitChunk(chunkPtr)
		} else {
			putBZ2RawChunk(p.curPtr)
			p.curPtr = nil
		}
	}
	close(p.tasks)
	p.workerWG.Wait()
	close(p.results)
	return <-p.writerDone
}
