// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"os/exec"
	"strings"
	"testing"

	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

func makeTestCorpus() []struct {
	name string
	data []byte
} {
	rng := make([]byte, 700<<10)
	_, _ = rand.Read(rng)

	mixed := make([]byte, 1200<<10)
	text := []byte("package lzmafast\n// High-throughput zero-alloc LZMA1/LZMA2 codec test line\nfunc Check(x uint64) uint64 { return x*0x9e3779b1 ^ (x>>17) }\n")
	pos := 0
	for pos < 800<<10 {
		n := copy(mixed[pos:], text)
		pos += n
		if pos+16 < 800<<10 {
			binary.LittleEndian.PutUint64(mixed[pos:], uint64(pos))
			pos += 8
		}
	}
	copy(mixed[pos:], rng[:len(mixed)-pos])

	return []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"one_byte", []byte{'Z'}},
		{"two_bytes", []byte{'A', 'B'}},
		{"short_text", []byte("hello world hello world")},
		{"zeros_128k", make([]byte, 128<<10)},
		{"pattern_64k", bytes.Repeat([]byte("ABCD0123456789\n"), (64<<10)/15+1)[:64<<10]},
		{"random_200k", rng[:200<<10]},
		{"mixed_1200k", mixed},
	}
}

func TestMatchLenScalarDifferential(t *testing.T) {
	a := make([]byte, 512)
	b := make([]byte, 512)
	_, _ = rand.Read(a)
	for maxL := 0; maxL <= 300; maxL++ {
		for matchTo := 0; matchTo <= maxL; matchTo++ {
			copy(b, a)
			if matchTo < len(b) {
				b[matchTo] ^= 0x5a
			}
			got := matchLen(a, b, maxL)
			want := matchLenScalar(a, b, maxL)
			if got != want || got != matchTo {
				t.Fatalf("maxL=%d matchTo=%d: matchLen=%d scalar=%d", maxL, matchTo, got, want)
			}
		}
	}
}

func TestLZMA1BidirectionalInterop(t *testing.T) {
	corpus := makeTestCorpus()
	for _, tc := range corpus {
		for _, lvl := range []int{1, 5} {
			// 1. lzmafast encode -> lzmafast decode & ulikunitz decode
			var enc bytes.Buffer
			w, err := NewLZMA1Writer(&enc, LZMA1WriteOptions{
				DictCap:     1 << 20,
				Level:       lvl,
				WriteHeader: true,
				EOSMarker:   true,
			})
			if err != nil {
				t.Fatalf("%s L%d NewLZMA1Writer: %v", tc.name, lvl, err)
			}
			// Write in irregular slices to stress window buffering.
			for off := 0; off < len(tc.data); {
				step := min(37000, len(tc.data)-off)
				if _, err := w.Write(tc.data[off : off+step]); err != nil {
					t.Fatalf("%s L%d Write: %v", tc.name, lvl, err)
				}
				off += step
			}
			if err := w.Close(); err != nil {
				t.Fatalf("%s L%d Close: %v", tc.name, lvl, err)
			}
			rawEnc := enc.Bytes()

			rFast, err := NewLZMA1Reader(bytes.NewReader(rawEnc), 16<<20)
			if err != nil {
				t.Fatalf("%s L%d NewLZMA1Reader: %v", tc.name, lvl, err)
			}
			gotFast, err := io.ReadAll(rFast)
			_ = rFast.Close()
			if err != nil || !bytes.Equal(gotFast, tc.data) {
				t.Fatalf("%s L%d fast decode mismatch: err=%v len=%d want=%d", tc.name, lvl, err, len(gotFast), len(tc.data))
			}

			rRef, err := lzma.NewReader(bytes.NewReader(rawEnc))
			if err != nil {
				t.Fatalf("%s L%d ulikunitz NewReader: %v", tc.name, lvl, err)
			}
			gotRef, err := io.ReadAll(rRef)
			if err != nil || !bytes.Equal(gotRef, tc.data) {
				t.Fatalf("%s L%d ulikunitz decode mismatch: err=%v len=%d want=%d", tc.name, lvl, err, len(gotRef), len(tc.data))
			}
		}

		// 2. ulikunitz encode -> lzmafast decode (including non-default LC/LP/PB)
		for _, props := range []lzma.Properties{
			{LC: 3, LP: 0, PB: 2},
			{LC: 2, LP: 1, PB: 1},
			{LC: 8, LP: 0, PB: 0},
		} {
			if len(tc.data) > 256<<10 && props.LC != 3 {
				continue
			}
			var refBuf bytes.Buffer
			uw, err := lzma.WriterConfig{
				Properties: &props,
				DictCap:    64 << 10,
				Matcher:    lzma.HashTable4,
			}.NewWriter(&refBuf)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = uw.Write(tc.data)
			if err := uw.Close(); err != nil {
				t.Fatal(err)
			}
			lr, err := NewLZMA1Reader(bytes.NewReader(refBuf.Bytes()), 16<<20)
			if err != nil {
				t.Fatalf("%s props=%v NewLZMA1Reader: %v", tc.name, props, err)
			}
			got, err := io.ReadAll(lr)
			_ = lr.Close()
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Fatalf("%s props=%v decode ulikunitz mismatch: err=%v len=%d want=%d", tc.name, props, err, len(got), len(tc.data))
			}
		}
	}

	// 3. System `lzma` CLI interop if installed
	if lzmaBin, err := exec.LookPath("lzma"); err == nil {
		sample := bytes.Repeat([]byte("system-lzma-interop-line-0123456789\n"), 2000)
		var enc bytes.Buffer
		w, _ := NewLZMA1Writer(&enc, LZMA1WriteOptions{DictCap: 1 << 20, Level: 3, WriteHeader: true})
		_, _ = w.Write(sample)
		_ = w.Close()

		cmd := exec.Command(lzmaBin, "-d", "-c")
		cmd.Stdin = bytes.NewReader(enc.Bytes())
		out, err := cmd.Output()
		if err != nil || !bytes.Equal(out, sample) {
			t.Fatalf("system lzma -d failed: err=%v len=%d", err, len(out))
		}
	}
}

func TestLZMA2BidirectionalInteropAndParallel(t *testing.T) {
	corpus := makeTestCorpus()
	for _, tc := range corpus {
		for _, lvl := range []int{1, 5} {
			// Block encode -> ulikunitz Reader2 & lzmafast DecodeLZMA2Block & lzmafast NewLZMA2Reader
			enc := EncodeLZMA2Block(nil, tc.data, 256<<10, lvl, true)

			gotSlice, err := DecodeLZMA2Block(nil, enc, len(tc.data))
			if err != nil || !bytes.Equal(gotSlice, tc.data) {
				t.Fatalf("%s L%d DecodeLZMA2Block mismatch: err=%v len=%d want=%d", tc.name, lvl, err, len(gotSlice), len(tc.data))
			}

			rStream, err := NewLZMA2Reader(bytes.NewReader(enc), 256<<10)
			if err != nil {
				t.Fatalf("%s L%d NewLZMA2Reader: %v", tc.name, lvl, err)
			}
			gotStream, err := io.ReadAll(rStream)
			_ = rStream.Close()
			if err != nil || !bytes.Equal(gotStream, tc.data) {
				t.Fatalf("%s L%d LZMA2Reader mismatch: err=%v len=%d want=%d", tc.name, lvl, err, len(gotStream), len(tc.data))
			}

			r2, err := lzma.Reader2Config{DictCap: 256 << 10}.NewReader2(bytes.NewReader(enc))
			if err != nil {
				t.Fatalf("%s L%d ulikunitz Reader2 init: %v", tc.name, lvl, err)
			}
			gotRef, err := io.ReadAll(r2)
			if err != nil || !bytes.Equal(gotRef, tc.data) {
				t.Fatalf("%s L%d ulikunitz Reader2 mismatch: err=%v len=%d want=%d", tc.name, lvl, err, len(gotRef), len(tc.data))
			}
		}

		// ulikunitz Writer2 -> lzmafast LZMA2Reader & DecodeLZMA2Block
		var refBuf bytes.Buffer
		w2, err := lzma.Writer2Config{DictCap: 64 << 10, Matcher: lzma.HashTable4}.NewWriter2(&refBuf)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w2.Write(tc.data)
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
		rFast, err := NewLZMA2Reader(bytes.NewReader(refBuf.Bytes()), 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(rFast)
		_ = rFast.Close()
		if err != nil || !bytes.Equal(got, tc.data) {
			t.Fatalf("%s ulikunitz->lzmafast LZMA2Reader mismatch: err=%v len=%d want=%d", tc.name, err, len(got), len(tc.data))
		}
		got2, err := DecodeLZMA2Block(nil, refBuf.Bytes(), len(tc.data))
		if err != nil || !bytes.Equal(got2, tc.data) {
			t.Fatalf("%s ulikunitz->lzmafast DecodeLZMA2Block mismatch: err=%v len=%d want=%d", tc.name, err, len(got2), len(tc.data))
		}
	}

	// Parallel streaming LZMA2Writer test
	big := make([]byte, 2<<20)
	for i := range big {
		if i < 1<<20 {
			big[i] = byte('a' + (i % 17))
		} else {
			big[i] = byte(i * 73)
		}
	}
	_, _ = rand.Read(big[1<<20 : (1<<20)+(300<<10)])

	var parBuf bytes.Buffer
	pw, err := NewLZMA2Writer(&parBuf, LZMA2WriteOptions{DictCap: 256 << 10, Level: 3, Concurrency: 4, BlockSize: 256 << 10})
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(big); off += 70000 {
		end := min(off+70000, len(big))
		if _, err := pw.Write(big[off:end]); err != nil {
			t.Fatal(err)
		}
	}
	if err := pw.Close(); err != nil {
		t.Fatal(err)
	}

	r2, err := lzma.Reader2Config{DictCap: 256 << 10}.NewReader2(bytes.NewReader(parBuf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r2)
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("parallel LZMA2Writer mismatch: err=%v len=%d want=%d", err, len(got), len(big))
	}
}

func TestXZSingleAndMultiBlockInterop(t *testing.T) {
	corpus := makeTestCorpus()
	for _, tc := range corpus {
		// Single-block XZ stream -> ulikunitz/xz & lzmafast XZReader & DecodeXZSingleBlockStream
		xzStream := EncodeXZSingleBlockStream(nil, tc.data, 256<<10, 3)

		gotSingle, err := DecodeXZSingleBlockStream(nil, xzStream)
		if err != nil || !bytes.Equal(gotSingle, tc.data) {
			t.Fatalf("%s DecodeXZSingleBlockStream: err=%v len=%d want=%d", tc.name, err, len(gotSingle), len(tc.data))
		}

		xrFast, err := NewXZReader(bytes.NewReader(xzStream), 16<<20)
		if err != nil {
			t.Fatalf("%s NewXZReader: %v", tc.name, err)
		}
		gotXZFast, err := io.ReadAll(xrFast)
		_ = xrFast.Close()
		if err != nil || !bytes.Equal(gotXZFast, tc.data) {
			t.Fatalf("%s NewXZReader: err=%v len=%d want=%d", tc.name, err, len(gotXZFast), len(tc.data))
		}

		xrRef, err := uxz.NewReader(bytes.NewReader(xzStream))
		if err != nil {
			t.Fatalf("%s ulikunitz/xz.NewReader: %v", tc.name, err)
		}
		gotRef, err := io.ReadAll(xrRef)
		if err != nil || !bytes.Equal(gotRef, tc.data) {
			t.Fatalf("%s ulikunitz/xz decode mismatch: err=%v len=%d want=%d", tc.name, err, len(gotRef), len(tc.data))
		}
	}

	// System `xz` CLI interop
	if xzBin, err := exec.LookPath("xz"); err == nil {
		sample := []byte(strings.Repeat("xz-interop-fast-block-check-0123456789\n", 15000))
		// 1. lzmafast -> system xz -d
		enc := EncodeXZSingleBlockStream(nil, sample, 256<<10, 5)
		cmd := exec.Command(xzBin, "-d", "-c")
		cmd.Stdin = bytes.NewReader(enc)
		out, err := cmd.Output()
		if err != nil || !bytes.Equal(out, sample) {
			t.Fatalf("system xz -d failed: err=%v len=%d", err, len(out))
		}

		// 2. system xz (CRC64 multi-block) -> lzmafast NewXZReader
		cmd2 := exec.Command(xzBin, "-T0", "-3", "--block-size=256K", "-c")
		cmd2.Stdin = bytes.NewReader(sample)
		sysXZ, err := cmd2.Output()
		if err != nil {
			t.Fatalf("system xz encode failed: %v", err)
		}
		xr, err := NewXZReader(bytes.NewReader(sysXZ), 16<<20)
		if err != nil {
			t.Fatalf("NewXZReader on system xz: %v", err)
		}
		got, err := io.ReadAll(xr)
		_ = xr.Close()
		if err != nil || !bytes.Equal(got, sample) {
			t.Fatalf("NewXZReader on system xz mismatch: err=%v len=%d", err, len(got))
		}
	}
}

func TestCorruptInputsFailCleanly(t *testing.T) {
	if _, err := DecodeLZMA2Block(nil, []byte{0xff, 0x00, 0x00, 0x00, 0x01, 0x5d, 0x01}, 1); err == nil {
		t.Fatal("expected error on non-zero leading range byte")
	}
	if _, err := DecodeLZMA2Block(nil, []byte{0x03, 0x00}, -1); err == nil {
		t.Fatal("expected error on invalid LZMA2 chunk type 0x03")
	}
	if _, err := NewXZReader(bytes.NewReader([]byte("badxz")), 1<<20); err == nil {
		t.Fatal("expected error on invalid XZ magic")
	}
	if _, err := NewLZMA1Reader(bytes.NewReader([]byte{0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), 1<<20); err == nil {
		t.Fatal("expected error on invalid LZMA1 props")
	}
}

func BenchmarkLZMA2BlockEncodeDecode4MiB(b *testing.B) {
	const sz = 4 << 20
	textLen := (sz * 70) / 100
	raw := make([]byte, sz)
	seed := []byte("package packvector\n// Pure-Go SIMD accelerated archival & security inspection engine.\nfunc ProcessBlock(dst, src []byte, level int) int {\n\tfor i := range src { dst[i] ^= src[i] }\n\treturn len(src)\n}\n")
	pos := 0
	for pos < textLen {
		n := copy(raw[pos:textLen], seed)
		pos += n
	}
	_, _ = rand.Read(raw[textLen:])

	for _, lvl := range []int{3, 5} {
		enc := EncodeLZMA2Block(nil, raw, 512<<10, lvl, true)
		ratio := float64(len(enc)) * 100.0 / float64(sz)
		b.Run("Encode_L"+string(rune('0'+lvl)), func(b *testing.B) {
			b.SetBytes(sz)
			dst := make([]byte, 0, len(enc)+4096)
			b.ResetTimer()
			for range b.N {
				dst = EncodeLZMA2Block(dst[:0], raw, 512<<10, lvl, true)
			}
			b.ReportMetric(ratio, "ratio%")
		})
		b.Run("Decode_L"+string(rune('0'+lvl)), func(b *testing.B) {
			b.SetBytes(sz)
			dst := make([]byte, sz)
			b.ResetTimer()
			for range b.N {
				if _, err := DecodeLZMA2Block(dst, enc, sz); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(ratio, "ratio%")
		})
	}
}
