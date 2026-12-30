// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package gzip

import (
	"errors"
	"io"
	"runtime"
	"sync"

	kpgzip "github.com/klauspost/compress/gzip"
	"github.com/klauspost/pgzip"
	"github.com/scriptk1d/packvector/pkg/codec"
)

const parallelThresholdBytes = 1 << 20

var (
	errGzipNilReader    = errors.New("codec/gzip: nil reader")
	errGzipNilWriter    = errors.New("codec/gzip: nil writer")
	errGzipReaderClosed = errors.New("codec/gzip: reader closed")
	errGzipWriterClosed = errors.New("codec/gzip: writer closed")

	pgzipDecPools  sync.Map // map[int]*sync.Pool (keyed by blocks)
	pgzipEncPools  sync.Map // map[gzipEncKey]*sync.Pool
	kpgzipDecPool  sync.Pool
	kpgzipEncPools sync.Map // map[int]*sync.Pool (keyed by level)
)

type gzipEncKey struct {
	level   int
	workers int
}

func getPgzipDecPool(blocks int) *sync.Pool {
	if p, ok := pgzipDecPools.Load(blocks); ok {
		return p.(*sync.Pool)
	}
	p, _ := pgzipDecPools.LoadOrStore(blocks, &sync.Pool{})
	return p.(*sync.Pool)
}

func getPgzipEncPool(key gzipEncKey) *sync.Pool {
	if p, ok := pgzipEncPools.Load(key); ok {
		return p.(*sync.Pool)
	}
	p, _ := pgzipEncPools.LoadOrStore(key, &sync.Pool{})
	return p.(*sync.Pool)
}

func getKpgzipEncPool(level int) *sync.Pool {
	if p, ok := kpgzipEncPools.Load(level); ok {
		return p.(*sync.Pool)
	}
	p, _ := kpgzipEncPools.LoadOrStore(level, &sync.Pool{})
	return p.(*sync.Pool)
}

func init() {
	codec.Register(Driver{})
}

// Driver implements RFC 1952 Gzip (.gz) compression switching automatically to parallel pgzip on large streams.
type Driver struct{}

func (Driver) ID() string           { return "gzip" }
func (Driver) Extensions() []string { return []string{".gz", ".gzip"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= 2 && header[0] == 0x1F && header[1] == 0x8B
}

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errGzipNilReader
	}
	if concurrency <= 0 {
		concurrency = max(runtime.GOMAXPROCS(0), 1)
	}
	if concurrency > 1 {
		blocks := min(concurrency, 8)
		pool := getPgzipDecPool(blocks)
		if pooled, _ := pool.Get().(*pgzip.Reader); pooled != nil {
			if err := pooled.Reset(r); err == nil {
				return &pooledPgzipReader{r: pooled, pool: pool}, nil
			}
			_ = pooled.Close()
		}
		pr, err := pgzip.NewReaderN(r, 256<<10, blocks)
		if err != nil {
			return nil, err
		}
		return &pooledPgzipReader{r: pr, pool: pool}, nil
	}

	if pooled, _ := kpgzipDecPool.Get().(*kpgzip.Reader); pooled != nil {
		if err := pooled.Reset(r); err == nil {
			return &pooledKpgzipReader{r: pooled}, nil
		}
		_ = pooled.Close()
	}
	kr, err := kpgzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	return &pooledKpgzipReader{r: kr}, nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errGzipNilWriter
	}
	lvl := opts.Level
	if lvl < kpgzip.HuffmanOnly || lvl > kpgzip.BestCompression {
		lvl = kpgzip.DefaultCompression
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	workers = min(workers, 32)
	if workers > 1 && (opts.SizeHint <= 0 || opts.SizeHint >= parallelThresholdBytes) {
		pool := getPgzipEncPool(gzipEncKey{level: lvl, workers: workers})
		if pooled, _ := pool.Get().(*pgzip.Writer); pooled != nil {
			pooled.Reset(w)
			if err := pooled.SetConcurrency(1<<20, workers); err == nil {
				return &pooledPgzipWriter{w: pooled, pool: pool}, nil
			}
		}
		pw, err := pgzip.NewWriterLevel(w, lvl)
		if err != nil {
			return nil, err
		}
		if err := pw.SetConcurrency(1<<20, workers); err != nil {
			return nil, err
		}
		return &pooledPgzipWriter{w: pw, pool: pool}, nil
	}

	pool := getKpgzipEncPool(lvl)
	if pooled, _ := pool.Get().(*kpgzip.Writer); pooled != nil {
		pooled.Reset(w)
		return &pooledKpgzipWriter{w: pooled, pool: pool}, nil
	}
	kw, err := kpgzip.NewWriterLevel(w, lvl)
	if err != nil {
		return nil, err
	}
	return &pooledKpgzipWriter{w: kw, pool: pool}, nil
}

type pooledPgzipReader struct {
	mu     sync.Mutex
	r      *pgzip.Reader
	pool   *sync.Pool
	failed bool
}

func (p *pooledPgzipReader) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.r == nil {
		return 0, errGzipReaderClosed
	}
	n, err := p.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		p.failed = true
	}
	return n, err
}

func (p *pooledPgzipReader) WriteTo(w io.Writer) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.r == nil {
		return 0, errGzipReaderClosed
	}
	n, err := p.r.WriteTo(w)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledPgzipReader) Close() error {
	p.mu.Lock()
	r := p.r
	pool := p.pool
	failed := p.failed
	p.r = nil
	p.pool = nil
	p.mu.Unlock()
	if r == nil {
		return nil
	}
	err := r.Close()
	if err == nil && !failed && pool != nil {
		pool.Put(r)
	}
	return err
}

type pooledKpgzipReader struct {
	mu     sync.Mutex
	r      *kpgzip.Reader
	failed bool
}

func (p *pooledKpgzipReader) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.r == nil {
		return 0, errGzipReaderClosed
	}
	n, err := p.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		p.failed = true
	}
	return n, err
}

func (p *pooledKpgzipReader) WriteTo(w io.Writer) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.r == nil {
		return 0, errGzipReaderClosed
	}
	n, err := p.r.WriteTo(w)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledKpgzipReader) Close() error {
	p.mu.Lock()
	r := p.r
	failed := p.failed
	p.r = nil
	p.mu.Unlock()
	if r == nil {
		return nil
	}
	err := r.Close()
	if err == nil && !failed {
		_ = r.Reset(nil)
		kpgzipDecPool.Put(r)
	}
	return err
}

type pooledPgzipWriter struct {
	mu     sync.Mutex
	w      *pgzip.Writer
	pool   *sync.Pool
	failed bool
}

func (p *pooledPgzipWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w == nil {
		return 0, errGzipWriterClosed
	}
	n, err := p.w.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledPgzipWriter) Close() error {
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
		w.Reset(nil)
		pool.Put(w)
	}
	return err
}

type pooledKpgzipWriter struct {
	mu     sync.Mutex
	w      *kpgzip.Writer
	pool   *sync.Pool
	failed bool
}

func (p *pooledKpgzipWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w == nil {
		return 0, errGzipWriterClosed
	}
	n, err := p.w.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledKpgzipWriter) Close() error {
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
		w.Reset(nil)
		pool.Put(w)
	}
	return err
}
