// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lz4

import (
	"bytes"
	"io"
	"runtime"
	"sync"
	"sync/atomic"

	plz4 "github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/codec"
)

var lz4FrameMagic = []byte{0x04, 0x22, 0x4D, 0x18}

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
	lr        *plz4.Reader
	closed    atomic.Bool
	closeOnce sync.Once
}

func (c *lz4ReadCloser) Read(p []byte) (int, error) {
	if c.closed.Load() || c.lr == nil {
		return 0, io.EOF
	}
	return c.lr.Read(p)
}

func (c *lz4ReadCloser) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.lr != nil {
			// Reset(nil) calls frame.Blocks.StopR() and waits until pierrec/lz4's
			// background read-ahead goroutines stop reading from the underlying Reader.
			c.lr.Reset(nil)
		}
	})
	return nil
}

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	lr := plz4.NewReader(r)
	if workers > 1 {
		if err := lr.Apply(plz4.ConcurrencyOption(workers)); err != nil {
			return nil, err
		}
	}
	return &lz4ReadCloser{lr: lr}, nil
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
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	lw := plz4.NewWriter(w)
	if err := lw.Apply(
		plz4.ConcurrencyOption(workers),
		plz4.CompressionLevelOption(lz4Level(opts.Level)),
	); err != nil {
		return nil, err
	}
	return lw, nil
}
