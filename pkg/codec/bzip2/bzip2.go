// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bzip2

import (
	"bytes"
	stdbz2 "compress/bzip2"
	"io"
	"runtime"
	"sync"

	dsbz2 "github.com/dsnet/compress/bzip2"
	"github.com/scriptk1d/packvector/pkg/codec"
)

const (
	pbzip2BlockSize        = 900 * 1000
	maxParallelBzip2Window = 16
)

func init() {
	codec.Register(Driver{})
}

// Driver pairs Go's standard library bzip2 reader with dsnet/compress pure-Go bzip2 writer,
// supporting pbzip2-compatible multi-core parallel stream compression when workers > 1.
type Driver struct{}

func (Driver) ID() string           { return "bzip2" }
func (Driver) Extensions() []string { return []string{".bz2", ".bzip2"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= 3 && header[0] == 'B' && header[1] == 'Z' && header[2] == 'h'
}

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return io.NopCloser(stdbz2.NewReader(r)), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	lvl := opts.Level
	if lvl < dsbz2.BestSpeed || lvl > dsbz2.BestCompression {
		lvl = dsbz2.DefaultCompression
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if workers <= 1 {
		return dsbz2.NewWriter(w, &dsbz2.WriterConfig{Level: lvl})
	}
	return newParallelBzip2Writer(w, workers, lvl), nil
}

type bz2ChunkResult struct {
	data []byte
	err  error
}

type bz2WorkTask struct {
	raw   []byte
	resCh chan bz2ChunkResult
}

type parallelBzip2Writer struct {
	dst        io.Writer
	blockSize  int
	curBuf     []byte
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
		curBuf:     make([]byte, 0, pbzip2BlockSize),
		tasks:      make(chan bz2WorkTask, window),
		results:    make(chan (<-chan bz2ChunkResult), window),
		writerDone: make(chan error, 1),
	}

	pw.workerWG.Add(workers)
	for range workers {
		go func() {
			defer pw.workerWG.Done()
			cfg := &dsbz2.WriterConfig{Level: level}
			for t := range pw.tasks {
				if prevErr := pw.getErr(); prevErr != nil {
					t.resCh <- bz2ChunkResult{err: prevErr}
					continue
				}
				var out bytes.Buffer
				out.Grow(max(len(t.raw)/3, 128))
				bw, err := dsbz2.NewWriter(&out, cfg)
				if err == nil {
					_, err = bw.Write(t.raw)
					if cErr := bw.Close(); err == nil {
						err = cErr
					}
				}
				if err != nil {
					pw.setErr(err)
				}
				t.resCh <- bz2ChunkResult{data: out.Bytes(), err: err}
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

func (p *parallelBzip2Writer) submitChunk(chunk []byte) {
	p.wroteAny = true
	resCh := make(chan bz2ChunkResult, 1)
	p.results <- resCh
	p.tasks <- bz2WorkTask{raw: chunk, resCh: resCh}
}

func (p *parallelBzip2Writer) Write(b []byte) (int, error) {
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

func (p *parallelBzip2Writer) Close() error {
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
