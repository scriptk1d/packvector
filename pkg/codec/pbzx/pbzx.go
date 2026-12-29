// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package pbzx implements a pure-Go Apple pbzx (.pbzx) chunked XZ/raw stream codec.
package pbzx

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/scriptk1d/packvector/pkg/codec"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	pbzxHeaderLen       = 12
	pbzxChunkHeaderLen  = 16
	maxPBZXChunkCompLen = 64 << 20
	defaultChunkSize    = 1 << 20
)

var (
	pbzxMagic        = []byte{'p', 'b', 'z', 'x'}
	ErrCorruptPBZX   = errors.New("codec/pbzx: invalid or corrupt pbzx stream")
	ErrChunkTooLarge = errors.New("codec/pbzx: chunk compressed length exceeds 64 MiB limit")
)

func init() {
	codec.Register(Driver{})
}

// Driver implements pure-Go Apple pbzx stream decompression and compression.
type Driver struct{}

func (Driver) ID() string           { return "pbzx" }
func (Driver) Extensions() []string { return []string{".pbzx"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= len(pbzxMagic) && bytes.Equal(header[:len(pbzxMagic)], pbzxMagic)
}

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	pr, err := newPBZXReader(r)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(pr), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	return newPBZXWriter(w, opts), nil
}

type pbzxReader struct {
	br       *bufio.Reader
	curChunk io.Reader
	eof      bool
	err      error
}

func newPBZXReader(r io.Reader) (*pbzxReader, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 256<<10)
	}
	var hdr [pbzxHeaderLen]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptPBZX, err)
	}
	if !bytes.Equal(hdr[:4], pbzxMagic) {
		return nil, ErrCorruptPBZX
	}
	// hdr[4:12] holds big-endian uint64 flags (typically default chunk size).
	return &pbzxReader{br: br}, nil
}

func (p *pbzxReader) nextChunk() error {
	for {
		var hdr [pbzxChunkHeaderLen]byte
		_, err := io.ReadFull(p.br, hdr[:])
		if errors.Is(err, io.EOF) {
			p.eof = true
			return io.EOF
		}
		if err != nil {
			return fmt.Errorf("%w: truncated chunk header: %v", ErrCorruptPBZX, err)
		}

		uncompLen := binary.BigEndian.Uint64(hdr[0:8])
		compLen := binary.BigEndian.Uint64(hdr[8:16])
		if compLen > maxPBZXChunkCompLen {
			return fmt.Errorf("%w: %d bytes", ErrChunkTooLarge, compLen)
		}
		if compLen == 0 {
			if uncompLen != 0 {
				return fmt.Errorf("%w: zero compressed length for %d uncompressed bytes", ErrCorruptPBZX, uncompLen)
			}
			continue
		}

		payload := make([]byte, compLen)
		if _, err := io.ReadFull(p.br, payload); err != nil {
			return fmt.Errorf("%w: truncated chunk payload: %v", ErrCorruptPBZX, err)
		}

		if compLen == uncompLen {
			p.curChunk = bytes.NewReader(payload)
			return nil
		}

		xr, err := uxz.NewReader(bytes.NewReader(payload))
		if err != nil {
			return fmt.Errorf("%w: xz chunk init failed: %v", ErrCorruptPBZX, err)
		}
		p.curChunk = xr
		return nil
	}
}

func (p *pbzxReader) Read(dst []byte) (int, error) {
	for {
		if p.curChunk != nil {
			n, err := p.curChunk.Read(dst)
			if errors.Is(err, io.EOF) {
				p.curChunk = nil
				if n > 0 {
					return n, nil
				}
				continue
			}
			if err != nil {
				p.curChunk = nil
				p.err = err
			}
			return n, err
		}
		if p.err != nil {
			return 0, p.err
		}
		if p.eof {
			return 0, io.EOF
		}
		if err := p.nextChunk(); err != nil {
			if !errors.Is(err, io.EOF) {
				p.err = err
			}
			return 0, err
		}
	}
}

type pbzxWriter struct {
	dst       io.Writer
	chunkSize int
	xzCfg     uxz.WriterConfig
	buf       []byte
	hdrWrote  bool
	closed    bool
}

func pbzxXZConfig(level int) uxz.WriterConfig {
	switch {
	case level > 0 && level <= 3:
		return uxz.WriterConfig{DictCap: 1 << 20, Matcher: lzma.HashTable4}
	case level >= 7:
		return uxz.WriterConfig{DictCap: 8 << 20, Matcher: lzma.HashTable4}
	default:
		return uxz.WriterConfig{DictCap: 4 << 20, Matcher: lzma.HashTable4}
	}
}

func newPBZXWriter(dst io.Writer, opts codec.Options) *pbzxWriter {
	return &pbzxWriter{
		dst:       dst,
		chunkSize: defaultChunkSize,
		xzCfg:     pbzxXZConfig(opts.Level),
		buf:       make([]byte, 0, defaultChunkSize),
	}
}

func (w *pbzxWriter) ensureHeader() error {
	if w.hdrWrote {
		return nil
	}
	var hdr [pbzxHeaderLen]byte
	copy(hdr[0:4], pbzxMagic)
	binary.BigEndian.PutUint64(hdr[4:12], uint64(w.chunkSize))
	if _, err := w.dst.Write(hdr[:]); err != nil {
		return err
	}
	w.hdrWrote = true
	return nil
}

func (w *pbzxWriter) flushChunk(raw []byte) error {
	if err := w.ensureHeader(); err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}

	var compBuf bytes.Buffer
	compBuf.Grow(max(len(raw)/2, 256))
	xw, err := w.xzCfg.NewWriter(&compBuf)
	if err != nil {
		return err
	}
	if _, err := xw.Write(raw); err != nil {
		return err
	}
	if err := xw.Close(); err != nil {
		return err
	}

	payload := compBuf.Bytes()
	if len(payload) >= len(raw) {
		// Incompressible chunk: store raw with compLen == uncompLen.
		payload = raw
	}

	var chHdr [pbzxChunkHeaderLen]byte
	binary.BigEndian.PutUint64(chHdr[0:8], uint64(len(raw)))
	binary.BigEndian.PutUint64(chHdr[8:16], uint64(len(payload)))
	if _, err := w.dst.Write(chHdr[:]); err != nil {
		return err
	}
	_, err = w.dst.Write(payload)
	return err
}

func (w *pbzxWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("codec/pbzx: write to closed writer")
	}
	written := 0
	for len(p) > 0 {
		space := w.chunkSize - len(w.buf)
		take := min(space, len(p))
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		written += take
		if len(w.buf) == w.chunkSize {
			if err := w.flushChunk(w.buf); err != nil {
				return written, err
			}
			w.buf = w.buf[:0]
		}
	}
	return written, nil
}

func (w *pbzxWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.ensureHeader(); err != nil {
		return err
	}
	if len(w.buf) > 0 {
		if err := w.flushChunk(w.buf); err != nil {
			return err
		}
		w.buf = nil
	}
	return nil
}
