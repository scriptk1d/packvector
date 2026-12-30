// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deflate

import (
	"errors"
	"io"
	"sync"

	"github.com/klauspost/compress/flate"
	"github.com/scriptk1d/packvector/pkg/codec"
)

var (
	errDeflateNilReader    = errors.New("codec/deflate: nil reader")
	errDeflateNilWriter    = errors.New("codec/deflate: nil writer")
	errDeflateReaderClosed = errors.New("codec/deflate: reader closed")
	errDeflateWriterClosed = errors.New("codec/deflate: writer closed")

	flateDecPool  sync.Pool
	flateEncPools [flate.BestCompression - flate.HuffmanOnly + 1]sync.Pool
)

type emptyFlateReader struct{}

func (emptyFlateReader) Read([]byte) (int, error) { return 0, io.EOF }
func (emptyFlateReader) ReadByte() (byte, error)  { return 0, io.EOF }

func init() {
	codec.Register(Driver{})
}

// Driver implements raw RFC 1951 DEFLATE stream compression and decompression.
type Driver struct{}

func (Driver) ID() string               { return "deflate" }
func (Driver) Extensions() []string     { return []string{".deflate"} }
func (Driver) MatchMagic(_ []byte) bool { return false }

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errDeflateNilReader
	}
	if pooled, _ := flateDecPool.Get().(io.ReadCloser); pooled != nil {
		if rst, ok := pooled.(flate.Resetter); ok && rst.Reset(r, nil) == nil {
			return &pooledDeflateReader{rc: pooled}, nil
		}
		_ = pooled.Close()
	}
	return &pooledDeflateReader{rc: flate.NewReader(r)}, nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errDeflateNilWriter
	}
	lvl := opts.Level
	if lvl < flate.HuffmanOnly || lvl > flate.BestCompression {
		lvl = flate.DefaultCompression
	}
	pool := &flateEncPools[lvl-flate.HuffmanOnly]
	if pooled, _ := pool.Get().(*flate.Writer); pooled != nil {
		pooled.Reset(w)
		return &pooledDeflateWriter{fw: pooled, pool: pool}, nil
	}
	fw, err := flate.NewWriter(w, lvl)
	if err != nil {
		return nil, err
	}
	return &pooledDeflateWriter{fw: fw, pool: pool}, nil
}

type pooledDeflateReader struct {
	mu     sync.Mutex
	rc     io.ReadCloser
	failed bool
}

func (p *pooledDeflateReader) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rc == nil {
		return 0, errDeflateReaderClosed
	}
	n, err := p.rc.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		p.failed = true
	}
	return n, err
}

func (p *pooledDeflateReader) WriteTo(w io.Writer) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rc == nil {
		return 0, errDeflateReaderClosed
	}
	if wt, ok := p.rc.(io.WriterTo); ok {
		n, err := wt.WriteTo(w)
		if err != nil {
			p.failed = true
		}
		return n, err
	}
	n, err := io.Copy(w, p.rc)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledDeflateReader) Close() error {
	p.mu.Lock()
	rc := p.rc
	failed := p.failed
	p.rc = nil
	p.mu.Unlock()
	if rc == nil {
		return nil
	}
	err := rc.Close()
	if err == nil && !failed {
		if rst, ok := rc.(flate.Resetter); ok && rst.Reset(emptyFlateReader{}, nil) == nil {
			flateDecPool.Put(rc)
		}
	}
	return err
}

type pooledDeflateWriter struct {
	mu     sync.Mutex
	fw     *flate.Writer
	pool   *sync.Pool
	failed bool
}

func (p *pooledDeflateWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fw == nil {
		return 0, errDeflateWriterClosed
	}
	n, err := p.fw.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledDeflateWriter) Close() error {
	p.mu.Lock()
	fw := p.fw
	pool := p.pool
	failed := p.failed
	p.fw = nil
	p.pool = nil
	p.mu.Unlock()
	if fw == nil {
		return nil
	}
	err := fw.Close()
	if err == nil && !failed && pool != nil {
		fw.Reset(nil)
		pool.Put(fw)
	}
	return err
}
