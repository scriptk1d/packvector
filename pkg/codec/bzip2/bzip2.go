// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bzip2

import (
	stdbz2 "compress/bzip2"
	"io"

	dsbz2 "github.com/dsnet/compress/bzip2"
	"github.com/scriptk1d/packvector/pkg/codec"
)

func init() {
	codec.Register(Driver{})
}

// Driver pairs Go's standard library bzip2 reader with dsnet/compress pure-Go bzip2 writer.
type Driver struct{}

func (Driver) ID() string           { return "bzip2" }
func (Driver) Extensions() []string { return []string{".bz2", ".bzip2"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= 3 && header[0] == 'B' && header[1] == 'Z' && header[2] == 'h'
}

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return io.NopCloser(stdbz2.NewReader(r)), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	lvl := opts.Level
	if lvl < dsbz2.BestSpeed || lvl > dsbz2.BestCompression {
		lvl = dsbz2.DefaultCompression
	}
	return dsbz2.NewWriter(w, &dsbz2.WriterConfig{Level: lvl})
}
