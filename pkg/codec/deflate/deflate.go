// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deflate

import (
	"io"

	"github.com/klauspost/compress/flate"
	"github.com/scriptk1d/packvector/pkg/codec"
)

func init() {
	codec.Register(Driver{})
}

// Driver implements raw RFC 1951 DEFLATE stream compression and decompression.
type Driver struct{}

func (Driver) ID() string               { return "deflate" }
func (Driver) Extensions() []string     { return []string{".deflate"} }
func (Driver) MatchMagic(_ []byte) bool { return false }

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return flate.NewReader(r), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	lvl := opts.Level
	if lvl < flate.HuffmanOnly || lvl > flate.BestCompression {
		lvl = flate.DefaultCompression
	}
	return flate.NewWriter(w, lvl)
}
