// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package codec

import (
	"bytes"
	"io"
	"testing"
)

type stubCodec struct {
	id   string
	exts []string
	mag  []byte
}

func (s stubCodec) ID() string               { return s.id }
func (s stubCodec) Extensions() []string     { return s.exts }
func (s stubCodec) MatchMagic(h []byte) bool { return bytes.HasPrefix(h, s.mag) }
func (s stubCodec) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	return io.NopCloser(r), nil
}
func (s stubCodec) NewWriter(w io.Writer, _ Options) (io.WriteCloser, error) {
	return nopWriteCloser{w}, nil
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestRegistryDeterministicDetectAndExtensions(t *testing.T) {
	reg := NewRegistry()
	reg.Register(stubCodec{id: "zeta", exts: []string{".zt"}, mag: []byte("ZETA")})
	reg.Register(stubCodec{id: "alpha", exts: []string{".al"}, mag: []byte("ALPH")})

	all := reg.All()
	if len(all) != 2 || all[0].ID() != "alpha" || all[1].ID() != "zeta" {
		t.Fatalf("expected deterministic sorted All(): %+v", all)
	}
	if got, ok := reg.Get("zeta"); !ok || got.ID() != "zeta" {
		t.Fatalf("Get(zeta) failed: ok=%v", ok)
	}
	if got, ok := reg.Detect([]byte("ZETA123"), "file.al", true); !ok || got.ID() != "zeta" {
		t.Fatalf("expected magic to outrank extension, got %+v ok=%v", got, ok)
	}
	if _, ok := reg.Detect([]byte("NONE"), "file.al", false); ok {
		t.Fatal("expected extension detection disabled when allowExt=false")
	}
	if got, ok := reg.Detect([]byte("NONE"), "dir/file.AL", true); !ok || got.ID() != "alpha" {
		t.Fatalf("expected case-insensitive extension match alpha, got %+v ok=%v", got, ok)
	}
}
