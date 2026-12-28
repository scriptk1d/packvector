// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package s2

import (
	"bytes"
	"io"
	"runtime"

	kps2 "github.com/klauspost/compress/s2"
	"github.com/scriptk1d/packvector/pkg/codec"
)

// Snappy/S2 stream identifier chunk magic: 0xff 0x06 0x00 0x00 "sNaPpY" or "S2sTwO".
var (
	snappyStreamMagic = []byte{0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'}
	s2StreamMagic     = []byte{0xff, 0x06, 0x00, 0x00, 'S', '2', 's', 'T', 'w', 'O'}
)

func init() {
	codec.Register(Driver{})
}

// Driver implements high-throughput S2 and framed Snappy stream compression and decompression.
type Driver struct{}

func (Driver) ID() string           { return "s2" }
func (Driver) Extensions() []string { return []string{".s2", ".sz", ".snappy"} }

func (Driver) MatchMagic(header []byte) bool {
	if len(header) < 10 {
		return false
	}
	return bytes.Equal(header[:10], snappyStreamMagic) || bytes.Equal(header[:10], s2StreamMagic)
}

func (Driver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return io.NopCloser(kps2.NewReader(r)), nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	var wOpts []kps2.WriterOption
	wOpts = append(wOpts, kps2.WriterConcurrency(workers))
	if opts.Level >= 7 {
		wOpts = append(wOpts, kps2.WriterBestCompression())
	} else if opts.Level >= 4 {
		wOpts = append(wOpts, kps2.WriterBetterCompression())
	}
	return kps2.NewWriter(w, wOpts...), nil
}
