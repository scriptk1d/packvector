// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package s2

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"sync"

	kps2 "github.com/klauspost/compress/s2"
	"github.com/scriptk1d/packvector/pkg/codec"
)

// Snappy/S2 stream identifier chunk magic: 0xff 0x06 0x00 0x00 "sNaPpY" or "S2sTwO".
var (
	snappyStreamMagic = []byte{0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'}
	s2StreamMagic     = []byte{0xff, 0x06, 0x00, 0x00, 'S', '2', 's', 'T', 'w', 'O'}

	errS2NilReader    = errors.New("codec/s2: nil reader")
	errS2NilWriter    = errors.New("codec/s2: nil writer")
	errS2ReaderClosed = errors.New("codec/s2: reader closed")
	errS2WriterClosed = errors.New("codec/s2: writer closed")

	s2DecPool  sync.Pool
	s2EncPools sync.Map // map[s2EncKey]*sync.Pool
)

type s2EncKey struct {
	tier    uint8
	workers int
}

func getS2EncPool(key s2EncKey) *sync.Pool {
	if p, ok := s2EncPools.Load(key); ok {
		return p.(*sync.Pool)
	}
	p, _ := s2EncPools.LoadOrStore(key, &sync.Pool{})
	return p.(*sync.Pool)
}

func init() {
	codec.Register(Driver{})
}

// Driver implements high-throughput S2 and framed Snappy stream compression and decompression.
type Driver struct{}

func (Driver) ID() string           { return "s2" }
func (Driver) Extensions() []string { return []string{".s2", ".sz", ".snappy"} }

func (Driver) MatchMagic(header []byte) bool {
	if len(header) < 10 {
		return false
	}
	return bytes.Equal(header[:10], snappyStreamMagic) || bytes.Equal(header[:10], s2StreamMagic)
}

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errS2NilReader
	}
	if pooled, _ := s2DecPool.Get().(*kps2.Reader); pooled != nil {
		pooled.Reset(r)
		return &pooledS2Reader{r: pooled}, nil
	}
	return &pooledS2Reader{r: kps2.NewReader(r)}, nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errS2NilWriter
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	workers = min(workers, 32)
	var tier uint8
	if opts.Level >= 7 {
		tier = 2
	} else if opts.Level >= 4 {
		tier = 1
	}
	pool := getS2EncPool(s2EncKey{tier: tier, workers: workers})
	if pooled, _ := pool.Get().(*kps2.Writer); pooled != nil {
		pooled.Reset(w)
		return &pooledS2Writer{w: pooled, pool: pool}, nil
	}

	var wOpts [2]kps2.WriterOption
	nOpts := 1
	wOpts[0] = kps2.WriterConcurrency(workers)
	if tier == 2 {
		wOpts[1] = kps2.WriterBestCompression()
		nOpts = 2
	} else if tier == 1 {
		wOpts[1] = kps2.WriterBetterCompression()
		nOpts = 2
	}
	return &pooledS2Writer{w: kps2.NewWriter(w, wOpts[:nOpts]...), pool: pool}, nil
}

type pooledS2Reader struct {
	mu     sync.Mutex
	r      *kps2.Reader
	failed bool
}

func (p *pooledS2Reader) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.r == nil {
		return 0, errS2ReaderClosed
	}
	n, err := p.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		p.failed = true
	}
	return n, err
}

func (p *pooledS2Reader) Close() error {
	p.mu.Lock()
	r := p.r
	failed := p.failed
	p.r = nil
	p.mu.Unlock()
	if r == nil {
		return nil
	}
	r.Reset(nil)
	if !failed {
		s2DecPool.Put(r)
	}
	return nil
}

type pooledS2Writer struct {
	mu     sync.Mutex
	w      *kps2.Writer
	pool   *sync.Pool
	failed bool
}

func (p *pooledS2Writer) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w == nil {
		return 0, errS2WriterClosed
	}
	n, err := p.w.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledS2Writer) ReadFrom(r io.Reader) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w == nil {
		return 0, errS2WriterClosed
	}
	n, err := p.w.ReadFrom(r)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledS2Writer) Close() error {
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
	w.Reset(nil)
	if err == nil && !failed && pool != nil {
		pool.Put(w)
	}
	return err
}
