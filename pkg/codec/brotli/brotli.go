// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package brotli

import (
	"io"

	abrotli "github.com/andybalholm/brotli"
	"github.com/scriptk1d/packvector/pkg/codec"
)

func init() {
	codec.Register(Driver{})
}

// Driver implements RFC 7932 Brotli (.br) stream compression and decompression in pure Go.
type Driver struct{}

func (Driver) ID() string               { return "brotli" }
func (Driver) Extensions() []string     { return []string{".br"} }
func (Driver) MatchMagic(_ []byte) bool { return false }

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return io.NopCloser(abrotli.NewReader(r)), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	lvl := opts.Level
	if lvl < abrotli.BestSpeed || lvl > abrotli.BestCompression {
		lvl = abrotli.DefaultCompression
	}
	return abrotli.NewWriterLevel(w, lvl), nil
}
