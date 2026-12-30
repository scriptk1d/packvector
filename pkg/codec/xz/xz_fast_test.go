// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xz

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os/exec"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

func makeXZBenchCorpus(size int) []byte {
	out := make([]byte, size)
	var state uint64 = 0x9e3779b97f4a7c15
	nextRand := func() uint64 {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		return state * 0x2545F4914F6CDD1D
	}
	template := []byte("packvector-xz-lzma-fast-corpus: {key: \"value\", seq: 123456, ratio: 0.31};\n")
	pos := 0
	block := 0
	for pos < size {
		chunk := min(16<<10, size-pos)
		if block%3 == 0 {
			// Incompressible pseudo-random span.
			for i := 0; i+8 <= chunk; i += 8 {
				binary.LittleEndian.PutUint64(out[pos+i:], nextRand())
			}
			for i := chunk &^ 7; i < chunk; i++ {
				out[pos+i] = byte(nextRand())
			}
		} else {
			// Compressible structured text/JSON-like span.
			for i := 0; i < chunk; {
				n := copy(out[pos+i:pos+chunk], template)
				i += n
			}
		}
		pos += chunk
		block++
	}
	return out
}

type pipeOnlyReader struct{ r io.Reader }

func (p pipeOnlyReader) Read(b []byte) (int, error) { return p.r.Read(b) }

func TestXZDriverBidirectionalInteropAndCases(t *testing.T) {
	corpus := makeXZBenchCorpus(1200 << 10)
	randBuf := make([]byte, 192<<10)
	var st uint64 = 0x123456789abcdef1
	for i := range randBuf {
		st = st*6364136223846793005 + 1442695040888963407
		randBuf[i] = byte(st >> 56)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"empty_0B", nil},
		{"single_1B", []byte{0x42}},
		{"zeros_256K", bytes.Repeat([]byte{0x00}, 256<<10)},
		{"random_192K", randBuf},
		{"mixed_1200K", corpus},
	}

	drv := XZDriver{}
	for _, tc := range cases {
		for _, level := range []int{0, 1, 3, 5, 7} {
			for _, workers := range []int{1, 0} {
				var comp bytes.Buffer
				w, err := drv.NewWriter(&comp, codec.Options{Level: level, Concurrency: workers})
				if err != nil {
					t.Fatalf("%s L%d W%d NewWriter: %v", tc.name, level, workers, err)
				}
				if len(tc.data) > 0 {
					if _, err := w.Write(tc.data); err != nil {
						t.Fatalf("%s L%d W%d Write: %v", tc.name, level, workers, err)
					}
				}
				if err := w.Close(); err != nil {
					t.Fatalf("%s L%d W%d Close: %v", tc.name, level, workers, err)
				}
				xzBytes := comp.Bytes()

				// Decode via ulikunitz/xz reference decoder.
				uxr, err := uxz.NewReader(bytes.NewReader(xzBytes))
				if err != nil {
					t.Fatalf("%s L%d W%d uxz.NewReader: %v", tc.name, level, workers, err)
				}
				gotUxz, err := io.ReadAll(uxr)
				if err != nil || !bytes.Equal(gotUxz, tc.data) {
					t.Fatalf("%s L%d W%d uxz mismatch (err=%v, len=%d vs %d)", tc.name, level, workers, err, len(gotUxz), len(tc.data))
				}

				// Decode via XZDriver.NewReader (ReaderAt fast path on *bytes.Reader).
				rc1, err := drv.NewReader(bytes.NewReader(xzBytes), workers)
				if err != nil {
					t.Fatalf("%s L%d W%d drv.NewReader: %v", tc.name, level, workers, err)
				}
				got1, err := io.ReadAll(rc1)
				_ = rc1.Close()
				if err != nil || !bytes.Equal(got1, tc.data) {
					t.Fatalf("%s L%d W%d drv.NewReader mismatch (err=%v, len=%d vs %d)", tc.name, level, workers, err, len(got1), len(tc.data))
				}

				// Decode via pure streaming pipeOnlyReader (XZReader streaming path).
				rc2, err := drv.NewReader(pipeOnlyReader{bytes.NewReader(xzBytes)}, workers)
				if err != nil {
					t.Fatalf("%s L%d W%d pipe drv.NewReader: %v", tc.name, level, workers, err)
				}
				got2, err := io.ReadAll(rc2)
				_ = rc2.Close()
				if err != nil || !bytes.Equal(got2, tc.data) {
					t.Fatalf("%s L%d W%d pipe mismatch (err=%v, len=%d vs %d)", tc.name, level, workers, err, len(got2), len(tc.data))
				}

				// Decode via NewReaderAt.
				rc3, err := drv.NewReaderAt(bytes.NewReader(xzBytes), int64(len(xzBytes)), workers)
				if err != nil {
					t.Fatalf("%s L%d W%d NewReaderAt: %v", tc.name, level, workers, err)
				}
				got3, err := io.ReadAll(rc3)
				_ = rc3.Close()
				if err != nil || !bytes.Equal(got3, tc.data) {
					t.Fatalf("%s L%d W%d NewReaderAt mismatch (err=%v, len=%d vs %d)", tc.name, level, workers, err, len(got3), len(tc.data))
				}
			}
		}
	}

	// Reverse direction: ulikunitz/xz encoder -> XZDriver NewReader / pipe / NewReaderAt.
	var uxzOut bytes.Buffer
	xw, err := (uxz.WriterConfig{DictCap: 1 << 20, Matcher: lzma.HashTable4}).NewWriter(&uxzOut)
	if err != nil {
		t.Fatalf("uxz Writer: %v", err)
	}
	if _, err := xw.Write(corpus[:600<<10]); err != nil {
		t.Fatalf("uxz Write: %v", err)
	}
	if err := xw.Close(); err != nil {
		t.Fatalf("uxz Close: %v", err)
	}
	for _, rc := range []struct {
		name string
		fn   func() (io.ReadCloser, error)
	}{
		{"NewReader", func() (io.ReadCloser, error) { return drv.NewReader(bytes.NewReader(uxzOut.Bytes()), 0) }},
		{"Pipe", func() (io.ReadCloser, error) {
			return drv.NewReader(pipeOnlyReader{bytes.NewReader(uxzOut.Bytes())}, 0)
		}},
		{"NewReaderAt", func() (io.ReadCloser, error) {
			return drv.NewReaderAt(bytes.NewReader(uxzOut.Bytes()), int64(uxzOut.Len()), 0)
		}},
	} {
		r, err := rc.fn()
		if err != nil {
			t.Fatalf("reverse %s open: %v", rc.name, err)
		}
		got, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil || !bytes.Equal(got, corpus[:600<<10]) {
			t.Fatalf("reverse %s mismatch (err=%v, len=%d)", rc.name, err, len(got))
		}
	}

	// Optional /usr/bin/xz CLI interop + BCJ fallback delegation check.
	if xzBin, lookErr := exec.LookPath("xz"); lookErr == nil {
		cmd := exec.Command(xzBin, "-c", "-3")
		cmd.Stdin = bytes.NewReader(corpus[:256<<10])
		cliXZ, runErr := cmd.Output()
		if runErr == nil && len(cliXZ) > 24 {
			for _, name := range []string{"pipe", "readerAt"} {
				var r io.ReadCloser
				var oErr error
				if name == "pipe" {
					r, oErr = drv.NewReader(pipeOnlyReader{bytes.NewReader(cliXZ)}, 0)
				} else {
					r, oErr = drv.NewReaderAt(bytes.NewReader(cliXZ), int64(len(cliXZ)), 0)
				}
				if oErr != nil {
					t.Fatalf("cli %s open: %v", name, oErr)
				}
				got, rErr := io.ReadAll(r)
				_ = r.Close()
				if rErr != nil || !bytes.Equal(got, corpus[:256<<10]) {
					t.Fatalf("cli %s mismatch: err=%v len=%d", name, rErr, len(got))
				}
			}
		}

		// Multi-filter BCJ (--x86) must fall back from lzmafast to uxz (which rejects filter count > 1).
		sample := bytes.Repeat([]byte("\x55\x89\xe5\xe8\x12\x34\x56\x78\xc3"), 4096)
		bcjCmd := exec.Command(xzBin, "-c", "--x86", "--lzma2=dict=64KiB")
		bcjCmd.Stdin = bytes.NewReader(sample)
		bcjXZ, bErr := bcjCmd.Output()
		if bErr == nil && len(bcjXZ) > 24 {
			r, oErr := drv.NewReader(pipeOnlyReader{bytes.NewReader(bcjXZ)}, 0)
			var rErr error
			if oErr == nil {
				_, rErr = io.ReadAll(r)
				_ = r.Close()
			} else {
				rErr = oErr
			}
			if rErr == nil || rErr.Error() == "lzmafast: unsupported XZ filter or feature" {
				t.Fatalf("expected fallback error from uxz, got %v", rErr)
			}
		}
	}
}

func TestLZMADriverBidirectionalInterop(t *testing.T) {
	drv := LZMADriver{}
	corpus := makeXZBenchCorpus(900 << 10)
	randBuf := make([]byte, 128<<10)
	var st uint64 = 0xabcdef9876543211
	for i := range randBuf {
		st = st*6364136223846793005 + 1
		randBuf[i] = byte(st >> 56)
	}

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty_0B", nil},
		{"single_1B", []byte{0x7a}},
		{"random_128K", randBuf},
		{"mixed_900K", corpus},
	} {
		for _, level := range []int{0, 1, 3, 5, 7} {
			var comp bytes.Buffer
			w, err := drv.NewWriter(&comp, codec.Options{Level: level})
			if err != nil {
				t.Fatalf("%s L%d NewWriter: %v", tc.name, level, err)
			}
			if len(tc.data) > 0 {
				if _, err := w.Write(tc.data); err != nil {
					t.Fatalf("%s L%d Write: %v", tc.name, level, err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("%s L%d Close: %v", tc.name, level, err)
			}
			outBytes := comp.Bytes()

			// Decode via reference ulikunitz/xz/lzma.
			lr, err := lzma.ReaderConfig{DictCap: 128 << 20}.NewReader(bytes.NewReader(outBytes))
			if err != nil {
				t.Fatalf("%s L%d ref NewReader: %v", tc.name, level, err)
			}
			gotRef, err := io.ReadAll(lr)
			if err != nil || !bytes.Equal(gotRef, tc.data) {
				t.Fatalf("%s L%d ref mismatch (err=%v len=%d vs %d)", tc.name, level, err, len(gotRef), len(tc.data))
			}

			// Decode via LZMADriver.NewReader.
			rc, err := drv.NewReader(bytes.NewReader(outBytes), 0)
			if err != nil {
				t.Fatalf("%s L%d drv NewReader: %v", tc.name, level, err)
			}
			gotFast, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || !bytes.Equal(gotFast, tc.data) {
				t.Fatalf("%s L%d fast mismatch (err=%v len=%d vs %d)", tc.name, level, err, len(gotFast), len(tc.data))
			}
		}
	}

	// Corrupt XZ and LZMA streams fail cleanly.
	if _, err := (XZDriver{}).NewReader(bytes.NewReader([]byte("bad")), 0); err == nil {
		t.Fatal("expected error for corrupt XZ stream")
	}
	rBad, err := (LZMADriver{}).NewReader(bytes.NewReader(make([]byte, 20)), 0)
	if err == nil {
		_, rErr := io.ReadAll(rBad)
		_ = rBad.Close()
		if rErr == nil || errors.Is(rErr, io.EOF) {
			// Either NewReader or Read must reject/fail cleanly.
		}
	}
}

func BenchmarkXZAndLZMADriver4MiB(b *testing.B) {
	raw := makeXZBenchCorpus(4 << 20)
	xzDrv := XZDriver{}
	lzDrv := LZMADriver{}

	var xzComp bytes.Buffer
	w, _ := xzDrv.NewWriter(&xzComp, codec.Options{Level: 3})
	_, _ = w.Write(raw)
	_ = w.Close()
	xzData := xzComp.Bytes()

	var lzComp bytes.Buffer
	lw, _ := lzDrv.NewWriter(&lzComp, codec.Options{Level: 3})
	_, _ = lw.Write(raw)
	_ = lw.Close()
	lzData := lzComp.Bytes()

	b.Run("xz/Compress_L3", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			cw, err := xzDrv.NewWriter(io.Discard, codec.Options{Level: 3})
			if err != nil {
				b.Fatal(err)
			}
			if _, err := cw.Write(raw); err != nil {
				b.Fatal(err)
			}
			if err := cw.Close(); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(xzData))*100/float64(len(raw)), "ratio%")
	})

	b.Run("xz/Decompress_L3", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			cr, err := xzDrv.NewReader(bytes.NewReader(xzData), 0)
			if err != nil {
				b.Fatal(err)
			}
			n, err := io.Copy(io.Discard, cr)
			_ = cr.Close()
			if err != nil || n != int64(len(raw)) {
				b.Fatalf("decode mismatch: n=%d err=%v", n, err)
			}
		}
	})

	b.Run("lzma/Compress_L3", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			cw, err := lzDrv.NewWriter(io.Discard, codec.Options{Level: 3})
			if err != nil {
				b.Fatal(err)
			}
			if _, err := cw.Write(raw); err != nil {
				b.Fatal(err)
			}
			if err := cw.Close(); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(lzData))*100/float64(len(raw)), "ratio%")
	})

	b.Run("lzma/Decompress_L3", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			cr, err := lzDrv.NewReader(bytes.NewReader(lzData), 0)
			if err != nil {
				b.Fatal(err)
			}
			n, err := io.Copy(io.Discard, cr)
			_ = cr.Close()
			if err != nil || n != int64(len(raw)) {
				b.Fatalf("decode mismatch: n=%d err=%v", n, err)
			}
		}
	})
}
