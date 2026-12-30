// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wim

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestXPRESSRoundTripChunk(t *testing.T) {
	orig := bytes.Repeat([]byte("PackVector-WIM-XPRESS-Huffman-LZ77-Verification-Block-0123456789\n"), 220)
	comp := compressXPRESS(orig)
	if len(comp) >= len(orig) {
		t.Fatalf("expected XPRESS compression to shrink repetitive block: raw=%d comp=%d", len(orig), len(comp))
	}
	got, err := decompressXPRESS(comp, len(orig))
	if err != nil {
		t.Fatalf("decompressXPRESS: %v", err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("XPRESS round-trip mismatch: got=%dB want=%dB", len(got), len(orig))
	}
}

func TestWIMWriteAndReadStoreXPRESSAndDedup(t *testing.T) {
	ctx := context.Background()
	modTime := time.Date(2026, 8, 10, 14, 22, 0, 0, time.UTC)
	sharedPayload := bytes.Repeat([]byte("Windows-Imaging-Format-Deduplicated-Payload-Line\n"), 180)
	uniquePayload := []byte("Unique-WIM-Config-Content")

	for _, tc := range []struct {
		name    string
		codecID string
		level   int
		onDisk  bool
	}{
		{"store_buf", "store", 0, false},
		{"xpress_buf", "xpress", 5, false},
		{"xpress_file", "xpress", 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				buf     bytes.Buffer
				outW    io.Writer = &buf
				tmpPath string
				f       *os.File
			)
			if tc.onDisk {
				tmpPath = filepath.Join(t.TempDir(), "image.wim")
				var err error
				f, err = os.Create(tmpPath)
				if err != nil {
					t.Fatal(err)
				}
				outW = f
			}

			aw, err := (Driver{}).Create(ctx, outW, vfs.WriteOptions{
				CodecID: tc.codecID,
				Level:   tc.level,
			})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			_ = aw.SetComment("PackVector WIM Verify")

			dw, _ := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "Windows/System32", Mode: fs.ModeDir | 0o755, ModTime: modTime})
			_ = dw.Close()

			// Add two identical files to exercise single-instance SHA-1 deduplication.
			for _, p := range []string{"Windows/System32/shared1.dat", "Windows/System32/shared2.dat"} {
				w, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: p, Mode: 0o644, ModTime: modTime})
				if err != nil {
					t.Fatalf("CreateEntry %s: %v", p, err)
				}
				_, _ = w.Write(sharedPayload)
				if err := w.Close(); err != nil {
					t.Fatalf("Close %s: %v", p, err)
				}
			}

			w3, _ := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "README.txt", Mode: 0o444, ModTime: modTime})
			_, _ = w3.Write(uniquePayload)
			_ = w3.Close()

			if err := aw.Close(); err != nil {
				t.Fatalf("Close archive: %v", err)
			}

			var (
				readerAt io.ReaderAt
				size     int64
			)
			if tc.onDisk {
				_ = f.Close()
				rf, err := os.Open(tmpPath)
				if err != nil {
					t.Fatal(err)
				}
				defer rf.Close()
				st, _ := rf.Stat()
				readerAt = rf
				size = st.Size()
			} else {
				raw := buf.Bytes()
				readerAt = bytes.NewReader(raw)
				size = int64(len(raw))
			}

			ar, err := (Driver{}).Open(ctx, readerAt, vfs.OpenOptions{
				Name: "image.wim",
				Size: size,
			})
			if err != nil {
				t.Fatalf("Open WIM: %v", err)
			}
			defer ar.Close()

			if ar.Caps().FormatID != "wim" {
				t.Fatalf("unexpected caps: %+v", ar.Caps())
			}
			if !strings.Contains(ar.Comment(), "PackVector WIM Verify") {
				t.Fatalf("missing XML comment metadata: %q", ar.Comment())
			}

			byPath := make(map[string]vfs.Entry)
			for _, e := range ar.Entries() {
				byPath[strings.TrimSuffix(e.Path, "/")] = e
			}
			if _, ok := byPath["Windows/System32"]; !ok || !byPath["Windows/System32"].Mode.IsDir() {
				t.Fatalf("missing Windows/System32 directory: %+v", byPath)
			}
			if e1, e2 := byPath["Windows/System32/shared1.dat"], byPath["Windows/System32/shared2.dat"]; e1.PhysicalOffset != e2.PhysicalOffset || e1.PhysicalOffset == 0 {
				t.Fatalf("expected SHA-1 single-instance deduplication (same PhysicalOffset), got %d vs %d", e1.PhysicalOffset, e2.PhysicalOffset)
			}

			for name, want := range map[string][]byte{
				"Windows/System32/shared1.dat": sharedPayload,
				"Windows/System32/shared2.dat": sharedPayload,
				"README.txt":                   uniquePayload,
			} {
				e := byPath[name]
				rc, err := ar.OpenEntry(ctx, e.ID)
				if err != nil {
					t.Fatalf("OpenEntry(%s): %v", name, err)
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Fatalf("ReadAll(%s): %v", name, err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("%s mismatch: got %dB want %dB", name, len(got), len(want))
				}
			}
		})
	}
}

func TestXPRESSBoundedHuffmanClampAndEdgeChunks(t *testing.T) {
	// Exercise bounded Huffman length clamping (> 15 bits) directly via Fibonacci frequencies.
	var freqs [xpressNumSymbols]uint32
	a, b := uint32(1), uint32(1)
	for sym := range 20 {
		freqs[sym] = a
		a, b = b, a+b
	}
	var lengths [xpressNumSymbols]uint8
	buildBoundedHuffmanLengthsInto(&freqs, &lengths, 15)
	kraftSum := 0
	for sym := range 20 {
		l := int(lengths[sym])
		if l <= 0 || l > 15 {
			t.Fatalf("sym %d got invalid clamped length %d", sym, l)
		}
		kraftSum += 1 << uint(15-l)
	}
	if kraftSum > (1 << 15) {
		t.Fatalf("clamped Kraft sum %d exceeds 32768", kraftSum)
	}
	if _, err := buildCanonicalHuffman(lengths[:], 15); err != nil {
		t.Fatalf("buildCanonicalHuffman failed on clamped lengths: %v", err)
	}

	// Edge chunk sizes: empty, <16, exact 16, single repeated byte, exact 32KiB, 32KiB+1, random incompressible.
	rng := rand.New(rand.NewSource(12345))
	incomp := make([]byte, 32768)
	rng.Read(incomp)

	cases := [][]byte{
		nil,
		[]byte("short"),
		[]byte("0123456789abcdef"),
		bytes.Repeat([]byte{'A'}, 32768),
		bytes.Repeat([]byte("WIM-XPRESS-EXACT-32K-BLOCK-"), 1214)[:32768],
		incomp,
	}
	for i, src := range cases {
		comp := compressXPRESS(src)
		got, err := decompressXPRESS(comp, len(src))
		if err != nil {
			t.Fatalf("case %d decompressXPRESS: %v", i, err)
		}
		if !bytes.Equal(got, src) {
			t.Fatalf("case %d round-trip mismatch: got %dB want %dB", i, len(got), len(src))
		}
	}
}

func TestWIMMultiChunkParallelSequentialParity(t *testing.T) {
	ctx := context.Background()
	modTime := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)

	// Mix of compressible multi-chunk (32KiB * 5 + 777 bytes), exact 32KiB+1, incompressible multi-chunk, and empty.
	var compMulti bytes.Buffer
	for i := range 3200 {
		compMulti.WriteString("PACKVECTOR-WIM-MULTICHUNK-RECORD-")
		compMulti.WriteByte(byte('A' + (i % 26)))
		if i%4 == 0 {
			compMulti.WriteString("-REPEATED-PATTERN-0123456789ABCDEF")
		}
		compMulti.WriteByte('\n')
	}
	compMultiBytes := compMulti.Bytes()

	rng := rand.New(rand.NewSource(777))
	incompMulti := make([]byte, 32768*3+123)
	rng.Read(incompMulti)

	edgeMulti := bytes.Repeat([]byte("EDGE-BOUNDARY-CHUNK-"), 1639)[:32769]

	entriesSpec := []struct {
		path string
		data []byte
	}{
		{"empty.bin", nil},
		{"tiny.txt", []byte("tiny")},
		{"boundary_32k_plus_1.dat", edgeMulti},
		{"multi_comp.log", compMultiBytes},
		{"multi_incomp.bin", incompMulti},
	}

	writeWIM := func(concurrency int) []byte {
		var buf bytes.Buffer
		aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{
			CodecID:     "xpress",
			Level:       5,
			Concurrency: concurrency,
		})
		if err != nil {
			t.Fatalf("Create(concurrency=%d): %v", concurrency, err)
		}
		for _, spec := range entriesSpec {
			w, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             spec.path,
				UncompressedSize: int64(len(spec.data)),
				Mode:             0o644,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatalf("CreateEntry(%s): %v", spec.path, err)
			}
			if len(spec.data) > 0 {
				if _, err := w.Write(spec.data); err != nil {
					t.Fatalf("Write(%s): %v", spec.path, err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close(%s): %v", spec.path, err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("Close archive: %v", err)
		}
		return buf.Bytes()
	}

	seqRaw := writeWIM(1)
	parRaw := writeWIM(4)

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"sequential", seqRaw},
		{"parallel", parRaw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ar, err := (Driver{}).Open(ctx, bytes.NewReader(tc.raw), vfs.OpenOptions{
				Name: "parity.wim",
				Size: int64(len(tc.raw)),
			})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer ar.Close()

			byPath := make(map[string]vfs.Entry)
			for _, e := range ar.Entries() {
				byPath[e.Path] = e
			}
			for _, spec := range entriesSpec {
				e, ok := byPath[spec.path]
				if !ok {
					t.Fatalf("missing entry %q", spec.path)
				}
				rc, err := ar.OpenEntry(ctx, e.ID)
				if err != nil {
					t.Fatalf("OpenEntry(%s): %v", spec.path, err)
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Fatalf("ReadAll(%s): %v", spec.path, err)
				}
				if !bytes.Equal(got, spec.data) {
					t.Fatalf("%s mismatch: got %dB want %dB", spec.path, len(got), len(spec.data))
				}
			}
		})
	}
}

func BenchmarkWIMXPRESSCompress32K(b *testing.B) {
	chunk := bytes.Repeat([]byte("PackVector-WIM-XPRESS-Huffman-LZ77-Verification-Block-0123456789\n"), 600)[:32768]
	st := getXpressEncodeState()
	defer putXpressEncodeState(st)

	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		out := compressXPRESSWithState(st, chunk)
		if len(out) == 0 {
			b.Fatal("expected compressed output")
		}
	}
}

func BenchmarkWIMWrite8MiB(b *testing.B) {
	ctx := context.Background()
	chunk := bytes.Repeat([]byte("PackVector-WIM-XPRESS-Benchmark-Payload-Line-0123456789ABCDEF\n"), 140000)[:8<<20]

	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		aw, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{
			CodecID: "xpress",
			Level:   5,
		})
		if err != nil {
			b.Fatal(err)
		}
		w, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             "payload.bin",
			UncompressedSize: int64(len(chunk)),
			Mode:             0o644,
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := w.Write(chunk); err != nil {
			b.Fatal(err)
		}
		if err := w.Close(); err != nil {
			b.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

type wimDiscardSink struct{}

func (wimDiscardSink) ThreadSafe() bool { return true }
func (wimDiscardSink) ConsumeEntry(_ context.Context, _ *vfs.Entry, r io.Reader) error {
	if r != nil {
		_, err := io.Copy(io.Discard, r)
		return err
	}
	return nil
}
func (wimDiscardSink) ConsumeBufferedEntry(_ context.Context, _ *vfs.Entry, _ []byte) error {
	return nil
}

func BenchmarkWIMXPRESSDecompress32K(b *testing.B) {
	chunk := bytes.Repeat([]byte("PackVector-WIM-XPRESS-Huffman-LZ77-Verification-Block-0123456789\n"), 600)[:32768]
	comp := compressXPRESS(chunk)
	dst := make([]byte, len(chunk))
	st := getXpressDecodeState()
	defer putXpressDecodeState(st)

	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := decompressXPRESSInto(dst, comp, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWIMWriteBatch8MiB(b *testing.B) {
	ctx := context.Background()
	const numFiles = 16
	const fileSize = (8 << 20) / numFiles
	payload := bytes.Repeat([]byte("PackVector-WIM-XPRESS-Benchmark-Payload-Line-0123456789ABCDEF\n"), 12000)[:fileSize]

	b.SetBytes(8 << 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		aw, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "xpress", Level: 5})
		if err != nil {
			b.Fatal(err)
		}
		ch := make(chan vfs.BatchItem, numFiles)
		for i := range numFiles {
			ch <- vfs.BatchItem{
				Header: vfs.EntryHeader{
					Path:             "dir/file_" + string(rune('a'+i)) + ".dat",
					UncompressedSize: int64(len(payload)),
					Mode:             0o644,
				},
				Open: func(context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(payload)), nil
				},
			}
		}
		close(ch)
		if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, ch, nil); err != nil {
			b.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWIMExtractBatch8MiB(b *testing.B) {
	ctx := context.Background()
	const numFiles = 16
	const fileSize = (8 << 20) / numFiles
	payload := bytes.Repeat([]byte("PackVector-WIM-XPRESS-Benchmark-Payload-Line-0123456789ABCDEF\n"), 12000)[:fileSize]

	var arc bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &arc, vfs.WriteOptions{CodecID: "xpress", Level: 5})
	if err != nil {
		b.Fatal(err)
	}
	ch := make(chan vfs.BatchItem, numFiles)
	for i := range numFiles {
		ch <- vfs.BatchItem{
			Header: vfs.EntryHeader{
				Path:             "dir/file_" + string(rune('a'+i)) + ".dat",
				UncompressedSize: int64(len(payload)),
				Mode:             0o644,
			},
			Open: func(context.Context) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(payload)), nil
			},
		}
	}
	close(ch)
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, ch, nil); err != nil {
		b.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		b.Fatal(err)
	}
	rawArc := arc.Bytes()
	var sink wimDiscardSink

	b.SetBytes(8 << 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ar, err := (Driver{}).Open(ctx, bytes.NewReader(rawArc), vfs.OpenOptions{Name: "bench.wim", Size: int64(len(rawArc))})
		if err != nil {
			b.Fatal(err)
		}
		if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
			b.Fatal(err)
		}
		_ = ar.Close()
	}
}
