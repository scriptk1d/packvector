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

func brotliLevel(level int) int {
	switch {
	case level <= 0:
		return abrotli.DefaultCompression
	case level <= 9:
		return 1 + ((level-1)*10+4)/8
	case level > abrotli.BestCompression:
		return abrotli.BestCompression
	default:
		return level
	}
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	return abrotli.NewWriterLevel(w, brotliLevel(opts.Level)), nil
}
