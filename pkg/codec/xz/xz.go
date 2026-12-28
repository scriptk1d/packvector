// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xz

import (
	"bytes"
	"io"

	"github.com/scriptk1d/packvector/pkg/codec"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

var xzMagic = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}

func init() {
	codec.Register(XZDriver{})
	codec.Register(LZMADriver{})
}

// XZDriver implements pure-Go XZ (LZMA2 container) stream compression and decompression.
type XZDriver struct{}

func (XZDriver) ID() string           { return "xz" }
func (XZDriver) Extensions() []string { return []string{".xz"} }

func (XZDriver) MatchMagic(header []byte) bool {
	return len(header) >= 6 && bytes.Equal(header[:6], xzMagic)
}

func (XZDriver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	xr, err := uxz.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(xr), nil
}

func (XZDriver) NewWriter(w io.Writer, _ codec.Options) (io.WriteCloser, error) {
	return uxz.NewWriter(w)
}

// LZMADriver implements classic standalone .lzma stream compression and decompression.
type LZMADriver struct{}

func (LZMADriver) ID() string           { return "lzma" }
func (LZMADriver) Extensions() []string { return []string{".lzma"} }
func (LZMADriver) MatchMagic(_ []byte) bool {
	// Classic LZMA headers lack a strong magic signature; match by extension or container tag.
	return false
}

func (LZMADriver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	lr, err := lzma.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(lr), nil
}

func (LZMADriver) NewWriter(w io.Writer, _ codec.Options) (io.WriteCloser, error) {
	return lzma.NewWriter(w)
}
