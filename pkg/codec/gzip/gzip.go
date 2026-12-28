// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package gzip

import (
	"io"
	"runtime"

	kpgzip "github.com/klauspost/compress/gzip"
	"github.com/klauspost/pgzip"
	"github.com/scriptk1d/packvector/pkg/codec"
)

const parallelThresholdBytes = 1 << 20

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
	if concurrency <= 0 {
		concurrency = max(runtime.GOMAXPROCS(0), 1)
	}
	if concurrency > 1 {
		return pgzip.NewReaderN(r, 256<<10, min(concurrency, 8))
	}
	return kpgzip.NewReader(r)
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	lvl := opts.Level
	if lvl < kpgzip.HuffmanOnly || lvl > kpgzip.BestCompression {
		lvl = kpgzip.DefaultCompression
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if workers > 1 && (opts.SizeHint <= 0 || opts.SizeHint >= parallelThresholdBytes) {
		pw, err := pgzip.NewWriterLevel(w, lvl)
		if err != nil {
			return nil, err
		}
		_ = pw.SetConcurrency(1<<20, workers)
		return pw, nil
	}
	return kpgzip.NewWriterLevel(w, lvl)
}
