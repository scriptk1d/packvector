// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package brotli

import (
	"errors"
	"io"
	"sync"

	abrotli "github.com/andybalholm/brotli"
	"github.com/scriptk1d/packvector/pkg/codec"
)

var (
	errBrotliNilReader    = errors.New("codec/brotli: nil reader")
	errBrotliNilWriter    = errors.New("codec/brotli: nil writer")
	errBrotliReaderClosed = errors.New("codec/brotli: reader closed")
	errBrotliWriterClosed = errors.New("codec/brotli: writer closed")

	brotliDecPool  sync.Pool
	brotliEncPools [abrotli.BestCompression + 1]sync.Pool
)

func init() {
	codec.Register(Driver{})
}

// Driver implements RFC 7932 Brotli (.br) stream compression and decompression in pure Go.
type Driver struct{}

func (Driver) ID() string               { return "brotli" }
func (Driver) Extensions() []string     { return []string{".br"} }
func (Driver) MatchMagic(_ []byte) bool { return false }

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errBrotliNilReader
	}
	if pooled, _ := brotliDecPool.Get().(*abrotli.Reader); pooled != nil {
		if err := pooled.Reset(r); err == nil {
			return &pooledBrotliReader{r: pooled}, nil
		}
	}
	return &pooledBrotliReader{r: abrotli.NewReader(r)}, nil
}

func brotliLevel(level int) int {
	switch {
	case level <= 0:
		return abrotli.DefaultCompression
	case level <= 9:
		return 1 + ((level-1)*10+4)/8
	case level > abrotli.BestCompression:
		return abrotli.BestCompression
	default:
		return level
	}
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errBrotliNilWriter
	}
	lvl := brotliLevel(opts.Level)
	pool := &brotliEncPools[lvl]
	if pooled, _ := pool.Get().(*abrotli.Writer); pooled != nil {
		pooled.Reset(w)
		return &pooledBrotliWriter{w: pooled, pool: pool}, nil
	}
	return &pooledBrotliWriter{w: abrotli.NewWriterLevel(w, lvl), pool: pool}, nil
}

type pooledBrotliReader struct {
	mu     sync.Mutex
	r      *abrotli.Reader
	failed bool
}

func (p *pooledBrotliReader) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.r == nil {
		return 0, errBrotliReaderClosed
	}
	n, err := p.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		p.failed = true
	}
	return n, err
}

func (p *pooledBrotliReader) Close() error {
	p.mu.Lock()
	r := p.r
	failed := p.failed
	p.r = nil
	p.mu.Unlock()
	if r == nil {
		return nil
	}
	_ = r.Reset(nil)
	if !failed {
		brotliDecPool.Put(r)
	}
	return nil
}

type pooledBrotliWriter struct {
	mu     sync.Mutex
	w      *abrotli.Writer
	pool   *sync.Pool
	failed bool
}

func (p *pooledBrotliWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w == nil {
		return 0, errBrotliWriterClosed
	}
	n, err := p.w.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledBrotliWriter) Close() error {
	p.mu.Lock()
	w := p.w
	pool := p.pool
	failed := p.failed
	p.w = nil
	p.pool = nil
	p.mu.Unlock()
	if w == nil {
		return nil
	}
	err := w.Close()
	if err == nil && !failed && pool != nil {
		w.Reset(io.Discard)
		pool.Put(w)
	}
	return err
}
