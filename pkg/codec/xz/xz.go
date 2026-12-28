// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xz

import (
	"bytes"
	"io"
	"runtime"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const parallelXZBlockSize = 2 << 20

var xzMagic = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}

func init() {
	codec.Register(XZDriver{})
	codec.Register(LZMADriver{})
}

// XZDriver implements pure-Go multi-core XZ (concatenated LZMA2 streams per XZ 1.0.4 spec,
// compatible with xz -T0, GNU tar, 7-Zip, and WinRAR).
type XZDriver struct{}

func (XZDriver) ID() string           { return "xz" }
func (XZDriver) Extensions() []string { return []string{".xz"} }

func (XZDriver) MatchMagic(header []byte) bool {
	return len(header) >= 6 && bytes.Equal(header[:6], xzMagic)
}

func (XZDriver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	xr, err := uxz.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(xr), nil
}

func (XZDriver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if workers <= 1 {
		return uxz.NewWriter(w)
	}
	return newParallelXZWriter(w, workers), nil
}

type xzChunkResult struct {
	data []byte
	err  error
}

type xzWorkTask struct {
	raw   []byte
	resCh chan xzChunkResult
}

type parallelXZWriter struct {
	dst        io.Writer
	curBuf     []byte
	tasks      chan xzWorkTask
	results    chan (<-chan xzChunkResult)
	workerWG   sync.WaitGroup
	writerDone chan error
	wroteAny   bool
	closed     bool
}

func newParallelXZWriter(dst io.Writer, workers int) *parallelXZWriter {
	window := max(workers*2, 4)
	pw := &parallelXZWriter{
		dst:        dst,
		curBuf:     make([]byte, 0, parallelXZBlockSize),
		tasks:      make(chan xzWorkTask, window),
		results:    make(chan (<-chan xzChunkResult), window),
		writerDone: make(chan error, 1),
	}

	pw.workerWG.Add(workers)
	for range workers {
		go func() {
			defer pw.workerWG.Done()
			cfg := uxz.WriterConfig{DictCap: 2 << 20}
			for t := range pw.tasks {
				var out bytes.Buffer
				out.Grow(len(t.raw) / 2)
				xw, err := cfg.NewWriter(&out)
				if err == nil {
					_, err = xw.Write(t.raw)
					if cErr := xw.Close(); err == nil {
						err = cErr
					}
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
				continue
			}
			if _, wErr := pw.dst.Write(res.data); wErr != nil {
				firstErr = wErr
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
	total := len(b)
	for len(b) > 0 {
		space := parallelXZBlockSize - len(p.curBuf)
		take := min(space, len(b))
		p.curBuf = append(p.curBuf, b[:take]...)
		b = b[take:]
		if len(p.curBuf) == parallelXZBlockSize {
			chunk := p.curBuf
			p.curBuf = make([]byte, 0, parallelXZBlockSize)
			p.submitChunk(chunk)
		}
	}
	return total, nil
}

func (p *parallelXZWriter) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	if len(p.curBuf) > 0 || !p.wroteAny {
		chunk := p.curBuf
		p.curBuf = nil
		p.submitChunk(chunk)
	}
	close(p.tasks)
	p.workerWG.Wait()
	close(p.results)
	return <-p.writerDone
}

// LZMADriver implements classic standalone .lzma stream compression and decompression.
type LZMADriver struct{}

func (LZMADriver) ID() string           { return "lzma" }
func (LZMADriver) Extensions() []string { return []string{".lzma"} }
func (LZMADriver) MatchMagic(_ []byte) bool {
	return false
}

func (LZMADriver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	lr, err := lzma.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(lr), nil
}

func (LZMADriver) NewWriter(w io.Writer, _ codec.Options) (io.WriteCloser, error) {
	return lzma.NewWriter(w)
}
