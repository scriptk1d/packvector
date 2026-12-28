// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lz4

import (
	"bytes"
	"io"
	"runtime"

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

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	lr := plz4.NewReader(r)
	if concurrency > 1 {
		_ = lr.Apply(plz4.ConcurrencyOption(concurrency))
	}
	return io.NopCloser(lr), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	lvl := plz4.Fast
	if opts.Level >= 4 {
		lvl = plz4.Level4
	}
	if opts.Level >= 9 {
		lvl = plz4.Level9
	}
	lw := plz4.NewWriter(w)
	if err := lw.Apply(
		plz4.ConcurrencyOption(workers),
		plz4.CompressionLevelOption(lvl),
	); err != nil {
		return nil, err
	}
	return lw, nil
}
