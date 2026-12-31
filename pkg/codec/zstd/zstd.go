// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zstd

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"sync"

	kpzstd "github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/codec"
)

var (
	zstdMagic = []byte{0x28, 0xB5, 0x2F, 0xFD}

	zstdEncPools sync.Map // map[zstdEncPoolKey]*sync.Pool
	zstdDecPools sync.Map // map[int]*sync.Pool
)

type zstdEncPoolKey struct {
	level            kpzstd.EncoderLevel
	concurrency      int
	concurrentBlocks bool
	winSize          int
}

func init() {
	codec.Register(Driver{})
}

// Driver implements Zstandard (.zst) stream compression and decompression.
type Driver struct{}

func (Driver) ID() string           { return "zstd" }
func (Driver) Extensions() []string { return []string{".zst", ".zstd"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= 4 && bytes.Equal(header[:4], zstdMagic)
}

func zstdPoolWorkersCap() int {
	return min(max(runtime.GOMAXPROCS(0), 8), 32)
}

func normalizeZstdWorkers(concurrency int) int {
	if concurrency <= 0 {
		return min(max(runtime.GOMAXPROCS(0), 1), 32)
	}
	return min(concurrency, zstdPoolWorkersCap())
}

func normalizeZstdLevel(level int) kpzstd.EncoderLevel {
	switch {
	case level <= 0:
		return kpzstd.SpeedDefault
	case level <= 2:
		return kpzstd.SpeedFastest
	case level <= 5:
		return kpzstd.SpeedDefault
	case level <= 8:
		return kpzstd.SpeedBetterCompression
	default:
		return kpzstd.SpeedBestCompression
	}
}

func getZstdEncPool(key zstdEncPoolKey) *sync.Pool {
	if p, ok := zstdEncPools.Load(key); ok {
		return p.(*sync.Pool)
	}
	p, _ := zstdEncPools.LoadOrStore(key, &sync.Pool{})
	return p.(*sync.Pool)
}

func getZstdDecPool(workers int) *sync.Pool {
	if p, ok := zstdDecPools.Load(workers); ok {
		return p.(*sync.Pool)
	}
	p, _ := zstdDecPools.LoadOrStore(workers, &sync.Pool{})
	return p.(*sync.Pool)
}

const (
	zstdFastMemMaxIn  = 16 << 20
	zstdFastMemMaxOut = 16 << 20
)

type zstdFastBufs struct {
	in  []byte
	out []byte
}

var zstdFastBufPool = sync.Pool{
	New: func() any {
		return &zstdFastBufs{}
	},
}

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	// Single-frame Zstandard decompression is inherently sequential per stream;
	// WithDecoderConcurrency(1) avoids multi-goroutine channel & 27MB frame-ring churn.
	_ = concurrency
	const workers = 1
	pool := getZstdDecPool(workers)

	pooled, _ := pool.Get().(*kpzstd.Decoder)
	if pooled != nil {
		if err := pooled.Reset(nil); err != nil {
			pooled.Close()
			pooled = nil
		}
	}
	if pooled == nil {
		var err error
		pooled, err = kpzstd.NewReader(nil,
			kpzstd.WithDecoderConcurrency(1),
			kpzstd.WithDecoderLowmem(false),
			kpzstd.WithDecodeAllCapLimit(true),
		)
		if err != nil {
			return nil, err
		}
	}

	if r != nil {
		switch src := r.(type) {
		case *bytes.Buffer:
			if n := src.Len(); n > 0 && n <= zstdFastMemMaxIn {
				return &pooledZstdReader{
					dec:    pooled,
					pool:   pool,
					memSrc: r,
					memBuf: src,
				}, nil
			}
		case *bytes.Reader:
			if n := src.Len(); n > 0 && n <= zstdFastMemMaxIn {
				return &pooledZstdReader{
					dec:    pooled,
					pool:   pool,
					memSrc: r,
					memRdr: src,
				}, nil
			}
		}
	}

	if err := pooled.Reset(r); err != nil {
		pooled.Close()
		return nil, err
	}
	return &pooledZstdReader{dec: pooled, pool: pool}, nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errors.New("codec/zstd: nil writer")
	}
	workers := normalizeZstdWorkers(opts.Concurrency)
	lvl := normalizeZstdLevel(opts.Level)
	concurrentBlocks := workers > 1 && opts.SizeHint >= 64<<20
	winSize := 0
	if opts.SizeHint > 0 && opts.SizeHint <= 256<<10 {
		winSize = 256 << 10
	} else if opts.SizeHint > 256<<10 && opts.SizeHint <= 4<<20 {
		winSize = 2 << 20
	}
	key := zstdEncPoolKey{level: lvl, concurrency: workers, concurrentBlocks: concurrentBlocks, winSize: winSize}
	pool := getZstdEncPool(key)

	if pooled, _ := pool.Get().(*kpzstd.Encoder); pooled != nil {
		pooled.Reset(w)
		return &pooledZstdWriter{enc: pooled, pool: pool}, nil
	}

	encOpts := []kpzstd.EOption{
		kpzstd.WithEncoderLevel(lvl),
		kpzstd.WithEncoderConcurrency(workers),
	}
	if winSize > 0 {
		encOpts = append(encOpts, kpzstd.WithWindowSize(winSize), kpzstd.WithLowerEncoderMem(true))
	}
	// WithConcurrentBlocks allocates a multi-megabyte ring buffer per streaming Reset;
	// keep standard concurrent window encoding unless the caller hints a very large stream.
	if concurrentBlocks {
		encOpts = append(encOpts, kpzstd.WithConcurrentBlocks(true))
	}
	enc, err := kpzstd.NewWriter(w, encOpts...)
	if err != nil {
		return nil, err
	}
	return &pooledZstdWriter{enc: enc, pool: pool}, nil
}

type pooledZstdReader struct {
	mu      sync.Mutex
	dec     *kpzstd.Decoder
	pool    *sync.Pool
	memSrc  io.Reader
	memBuf  *bytes.Buffer
	memRdr  *bytes.Reader
	fastOut []byte
	fastPos int
	fastSet bool
	bufs    *zstdFastBufs
	failed  bool
}

func (p *pooledZstdReader) initFastMem() bool {
	if p.fastSet {
		return p.memSrc == nil
	}
	p.fastSet = true

	var in []byte
	var bufs *zstdFastBufs
	if p.memBuf != nil {
		in = p.memBuf.Bytes()
	} else if p.memRdr != nil {
		n := p.memRdr.Len()
		if n <= 0 || n > zstdFastMemMaxIn {
			return false
		}
		bufs = zstdFastBufPool.Get().(*zstdFastBufs)
		if cap(bufs.in) < n {
			bufs.in = make([]byte, n)
		} else {
			bufs.in = bufs.in[:n]
		}
		readN, err := io.ReadFull(p.memRdr, bufs.in)
		if err != nil {
			// Restore reader cursor and stream normally.
			_, _ = p.memRdr.Seek(-int64(readN), io.SeekCurrent)
			zstdFastBufPool.Put(bufs)
			return false
		}
		in = bufs.in
	} else {
		return false
	}

	var hdr kpzstd.Header
	if err := hdr.Decode(in[:min(len(in), kpzstd.HeaderMaxSize)]); err != nil || hdr.Skippable ||
		(hdr.HasFCS && hdr.FrameContentSize > zstdFastMemMaxOut) {
		if p.memRdr != nil {
			_, _ = p.memRdr.Seek(-int64(len(in)), io.SeekCurrent)
		}
		if bufs != nil {
			zstdFastBufPool.Put(bufs)
		}
		return false
	}

	if bufs == nil {
		bufs = zstdFastBufPool.Get().(*zstdFastBufs)
	}
	wantCap := zstdFastMemMaxOut
	if hdr.HasFCS && hdr.FrameContentSize > 0 {
		// Only allocate exact FCS when single frame; extra headroom for safety/multi-frame.
		wantCap = min(max(int(hdr.FrameContentSize)+1024, len(in)*4), zstdFastMemMaxOut)
	}
	if cap(bufs.out) < wantCap {
		bufs.out = make([]byte, 0, wantCap)
	}
	out, err := p.dec.DecodeAll(in, bufs.out[:0])
	if err != nil {
		if errors.Is(err, kpzstd.ErrDecoderSizeExceeded) {
			// Larger than zstdFastMemMaxOut or multi-frame exceeding wantCap: fall back to streaming.
			if p.memRdr != nil {
				_, _ = p.memRdr.Seek(-int64(len(in)), io.SeekCurrent)
			}
			zstdFastBufPool.Put(bufs)
			return false
		}
		// Keep error path through normal streaming Reset so error types/partial behavior match exactly.
		if p.memRdr != nil {
			_, _ = p.memRdr.Seek(-int64(len(in)), io.SeekCurrent)
		}
		zstdFastBufPool.Put(bufs)
		return false
	}
	if p.memBuf != nil {
		p.memBuf.Next(len(in))
	}
	bufs.out = out[:0]
	p.bufs = bufs
	p.fastOut = out
	p.fastPos = 0
	p.memSrc = nil
	p.memBuf = nil
	p.memRdr = nil
	return true
}

func (p *pooledZstdReader) ensureStream() error {
	if p.memSrc == nil {
		return nil
	}
	if p.initFastMem() {
		return nil
	}
	src := p.memSrc
	p.memSrc = nil
	p.memBuf = nil
	p.memRdr = nil
	err := p.dec.Reset(src)
	if err != nil {
		p.failed = true
	}
	return err
}

func (p *pooledZstdReader) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dec == nil {
		return 0, kpzstd.ErrDecoderClosed
	}
	if p.memSrc != nil {
		if err := p.ensureStream(); err != nil {
			return 0, err
		}
	}
	if p.fastSet && p.bufs != nil {
		if p.fastPos >= len(p.fastOut) {
			return 0, io.EOF
		}
		n := copy(b, p.fastOut[p.fastPos:])
		p.fastPos += n
		return n, nil
	}
	n, err := p.dec.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		p.failed = true
	}
	return n, err
}

func (p *pooledZstdReader) WriteTo(w io.Writer) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dec == nil {
		return 0, kpzstd.ErrDecoderClosed
	}
	if p.memSrc != nil {
		if err := p.ensureStream(); err != nil {
			return 0, err
		}
	}
	if p.fastSet && p.bufs != nil {
		if p.fastPos >= len(p.fastOut) {
			return 0, nil
		}
		rem := p.fastOut[p.fastPos:]
		n, err := w.Write(rem)
		p.fastPos += n
		if err == nil && n != len(rem) {
			err = io.ErrShortWrite
		}
		if err != nil {
			p.failed = true
		}
		return int64(n), err
	}
	n, err := p.dec.WriteTo(w)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledZstdReader) Close() error {
	p.mu.Lock()
	dec := p.dec
	pool := p.pool
	bufs := p.bufs
	failed := p.failed
	p.dec = nil
	p.pool = nil
	p.memSrc = nil
	p.memBuf = nil
	p.memRdr = nil
	p.fastOut = nil
	p.bufs = nil
	p.mu.Unlock()
	if bufs != nil {
		zstdFastBufPool.Put(bufs)
	}
	if dec == nil {
		return nil
	}
	if err := dec.Reset(nil); err != nil {
		dec.Close()
		return err
	}
	if !failed && pool != nil {
		pool.Put(dec)
	} else {
		dec.Close()
	}
	return nil
}

type pooledZstdWriter struct {
	mu     sync.Mutex
	enc    *kpzstd.Encoder
	pool   *sync.Pool
	failed bool
}

func (p *pooledZstdWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.enc == nil {
		return 0, kpzstd.ErrEncoderClosed
	}
	n, err := p.enc.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledZstdWriter) ReadFrom(r io.Reader) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.enc == nil {
		return 0, kpzstd.ErrEncoderClosed
	}
	n, err := p.enc.ReadFrom(r)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledZstdWriter) Close() error {
	p.mu.Lock()
	enc := p.enc
	pool := p.pool
	failed := p.failed
	p.enc = nil
	p.pool = nil
	p.mu.Unlock()
	if enc == nil {
		return nil
	}
	err := enc.Close()
	enc.Reset(io.Discard)
	if err == nil && !failed && pool != nil {
		pool.Put(enc)
	}
	return err
}
