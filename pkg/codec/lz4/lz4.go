// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lz4

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"

	plz4 "github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/codec"
)

var (
	lz4FrameMagic = []byte{0x04, 0x22, 0x4D, 0x18}

	errLZ4NilReader    = errors.New("codec/lz4: nil reader")
	errLZ4NilWriter    = errors.New("codec/lz4: nil writer")
	errLZ4WriterClosed = errors.New("codec/lz4: writer closed")

	lz4DecPools sync.Map // map[int]*lz4DecPoolEntry
	lz4EncPools sync.Map // map[lz4EncKey]*lz4EncPoolEntry
)

type lz4DecPoolEntry struct {
	pool    sync.Pool
	concOpt plz4.Option
}

type lz4EncKey struct {
	level   plz4.CompressionLevel
	workers int
	blkSize plz4.BlockSize
}

type lz4EncPoolEntry struct {
	pool    sync.Pool
	concOpt plz4.Option
	lvlOpt  plz4.Option
	blkOpt  plz4.Option
}

func getLZ4DecPool(workers int) *lz4DecPoolEntry {
	if p, ok := lz4DecPools.Load(workers); ok {
		return p.(*lz4DecPoolEntry)
	}
	entry := &lz4DecPoolEntry{
		concOpt: plz4.ConcurrencyOption(workers),
	}
	p, _ := lz4DecPools.LoadOrStore(workers, entry)
	return p.(*lz4DecPoolEntry)
}

func getLZ4EncPool(key lz4EncKey) *lz4EncPoolEntry {
	if p, ok := lz4EncPools.Load(key); ok {
		return p.(*lz4EncPoolEntry)
	}
	entry := &lz4EncPoolEntry{
		concOpt: plz4.ConcurrencyOption(key.workers),
		lvlOpt:  plz4.CompressionLevelOption(key.level),
		blkOpt:  plz4.BlockSizeOption(key.blkSize),
	}
	p, _ := lz4EncPools.LoadOrStore(key, entry)
	return p.(*lz4EncPoolEntry)
}

func init() {
	codec.Register(Driver{})
}

// Driver implements pure-Go LZ4 frame compression and decompression.
type Driver struct{}

func (Driver) ID() string           { return "lz4" }
func (Driver) Extensions() []string { return []string{".lz4"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= 4 && bytes.Equal(header[:4], lz4FrameMagic)
}

type lz4ReadCloser struct {
	mu        sync.Mutex
	lr        *plz4.Reader
	entry     *lz4DecPoolEntry
	failed    atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
}

func (c *lz4ReadCloser) Read(p []byte) (int, error) {
	if c.closed.Load() || c.lr == nil {
		return 0, io.EOF
	}
	n, err := c.lr.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		c.failed.Store(true)
	}
	return n, err
}

func (c *lz4ReadCloser) WriteTo(w io.Writer) (int64, error) {
	if c.closed.Load() || c.lr == nil {
		return 0, io.EOF
	}
	n, err := c.lr.WriteTo(w)
	if err != nil {
		c.failed.Store(true)
	}
	return n, err
}

func (c *lz4ReadCloser) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.mu.Lock()
		lr := c.lr
		entry := c.entry
		c.lr = nil
		c.entry = nil
		c.mu.Unlock()
		if lr != nil {
			// Reset(nil) calls frame.Blocks.StopR() and waits until pierrec/lz4's
			// background read-ahead goroutines stop reading from the underlying Reader.
			lr.Reset(nil)
			if !c.failed.Load() && entry != nil {
				entry.pool.Put(lr)
			}
		}
	})
	return nil
}

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errLZ4NilReader
	}
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	workers = min(workers, 32)
	entry := getLZ4DecPool(workers)

	if pooled, _ := entry.pool.Get().(*plz4.Reader); pooled != nil {
		pooled.Reset(r)
		if err := pooled.Apply(entry.concOpt); err == nil {
			return &lz4ReadCloser{lr: pooled, entry: entry}, nil
		}
	}

	lr := plz4.NewReader(r)
	if workers > 1 {
		if err := lr.Apply(entry.concOpt); err != nil {
			return nil, err
		}
	}
	return &lz4ReadCloser{lr: lr, entry: entry}, nil
}

func lz4Level(level int) plz4.CompressionLevel {
	switch {
	case level <= 0:
		return plz4.Fast
	case level == 1:
		return plz4.Level1
	case level == 2:
		return plz4.Level2
	case level == 3:
		return plz4.Level3
	case level == 4:
		return plz4.Level4
	case level == 5:
		return plz4.Level5
	case level == 6:
		return plz4.Level6
	case level == 7:
		return plz4.Level7
	case level == 8:
		return plz4.Level8
	default:
		return plz4.Level9
	}
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errLZ4NilWriter
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	workers = min(workers, 32)
	lvl := lz4Level(opts.Level)
	blkSize := plz4.Block256Kb
	if opts.SizeHint > 16<<20 {
		blkSize = plz4.Block1Mb
	}
	entry := getLZ4EncPool(lz4EncKey{level: lvl, workers: workers, blkSize: blkSize})

	if pooled, _ := entry.pool.Get().(*plz4.Writer); pooled != nil {
		pooled.Reset(w)
		return &pooledLZ4Writer{lw: pooled, entry: entry}, nil
	}

	lw := plz4.NewWriter(w)
	if err := lw.Apply(entry.concOpt, entry.lvlOpt, entry.blkOpt); err != nil {
		return nil, err
	}
	return &pooledLZ4Writer{lw: lw, entry: entry}, nil
}

type pooledLZ4Writer struct {
	mu     sync.Mutex
	lw     *plz4.Writer
	entry  *lz4EncPoolEntry
	failed bool
}

func (p *pooledLZ4Writer) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lw == nil {
		return 0, errLZ4WriterClosed
	}
	n, err := p.lw.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledLZ4Writer) ReadFrom(r io.Reader) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lw == nil {
		return 0, errLZ4WriterClosed
	}
	n, err := p.lw.ReadFrom(r)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledLZ4Writer) Close() error {
	p.mu.Lock()
	lw := p.lw
	entry := p.entry
	failed := p.failed
	p.lw = nil
	p.entry = nil
	p.mu.Unlock()
	if lw == nil {
		return nil
	}
	err := lw.Close()
	lw.Reset(nil)
	if err == nil && !failed && entry != nil {
		entry.pool.Put(lw)
	}
	return err
}
