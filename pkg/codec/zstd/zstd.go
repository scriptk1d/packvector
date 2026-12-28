// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zstd

import (
	"bytes"
	"io"
	"runtime"

	kpzstd "github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/codec"
)

var zstdMagic = []byte{0x28, 0xB5, 0x2F, 0xFD}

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

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	if concurrency <= 0 {
		concurrency = max(runtime.GOMAXPROCS(0), 1)
	}
	opts := []kpzstd.DOption{
		kpzstd.WithDecoderConcurrency(concurrency),
	}
	if concurrency > 1 {
		opts = append(opts, kpzstd.WithDecodeFramesConcurrently(8<<20))
	}
	dec, err := kpzstd.NewReader(r, opts...)
	if err != nil {
		return nil, err
	}
	return dec.IOReadCloser(), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	lvl := kpzstd.SpeedDefault
	switch {
	case opts.Level <= 0:
		lvl = kpzstd.SpeedDefault
	case opts.Level <= 2:
		lvl = kpzstd.SpeedFastest
	case opts.Level <= 5:
		lvl = kpzstd.SpeedDefault
	case opts.Level <= 8:
		lvl = kpzstd.SpeedBetterCompression
	default:
		lvl = kpzstd.SpeedBestCompression
	}
	encOpts := []kpzstd.EOption{
		kpzstd.WithEncoderLevel(lvl),
		kpzstd.WithEncoderConcurrency(workers),
	}
	if workers > 1 {
		encOpts = append(encOpts, kpzstd.WithConcurrentBlocks(true))
	}
	return kpzstd.NewWriter(w, encOpts...)
}
