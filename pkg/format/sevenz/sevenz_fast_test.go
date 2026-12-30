// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func makeSevenZipBenchFiles(totalBytes int, numFiles int) []struct {
	name string
	data []byte
} {
	perFile := totalBytes / numFiles
	files := make([]struct {
		name string
		data []byte
	}, numFiles)
	var st uint64 = 0x517cc1b727220a95
	nextR := func() uint64 {
		st ^= st >> 12
		st ^= st << 25
		st ^= st >> 27
		return st * 0x2545F4914F6CDD1D
	}
	tpl := []byte("packvector-sevenz-benchmark-corpus-entry: {\"status\":\"ok\",\"codec\":\"fast\",\"idx\":42}\n")
	for i := range files {
		buf := make([]byte, perFile)
		textLen := (perFile * 70) / 100
		for pos := 0; pos < textLen; {
			pos += copy(buf[pos:textLen], tpl)
		}
		for pos := textLen; pos+8 <= perFile; pos += 8 {
			binary.LittleEndian.PutUint64(buf[pos:], nextR())
		}
		files[i].name = fmt.Sprintf("dir/entry_%02d.dat", i)
		files[i].data = buf
	}
	return files
}

func TestSevenZipFastDecompressorsAndEdges(t *testing.T) {
	ctx := context.Background()
	randPayload := make([]byte, 96<<10)
	var st uint64 = 0x9e3779b97f4a7c15
	for i := range randPayload {
		st = st*6364136223846793005 + 1
		randPayload[i] = byte(st >> 56)
	}

	entries := []struct {
		name string
		data []byte
	}{
		{"empty.bin", nil},
		{"one.bin", []byte{0x5a}},
		{"random.bin", randPayload},
		{"text.txt", bytes.Repeat([]byte("sevenz-fast-lzma2-lzma1-zstd-verification\n"), 4000)},
	}

	for _, codecID := range []string{"lzma2", "lzma", "zstd"} {
		for _, solid := range []bool{false, true} {
			var out bytes.Buffer
			aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{
				CodecID: codecID,
				Level:   5,
				Solid:   solid,
			})
			if err != nil {
				t.Fatalf("%s solid=%v Create: %v", codecID, solid, err)
			}
			for _, e := range entries {
				hdr := vfs.EntryHeader{
					Path:             e.name,
					UncompressedSize: int64(len(e.data)),
					Mode:             0o644,
				}
				w, err := aw.CreateEntry(ctx, hdr)
				if err != nil {
					t.Fatalf("%s solid=%v CreateEntry(%s): %v", codecID, solid, e.name, err)
				}
				if len(e.data) > 0 {
					if _, err := w.Write(e.data); err != nil {
						t.Fatalf("%s solid=%v Write(%s): %v", codecID, solid, e.name, err)
					}
				}
				if err := w.Close(); err != nil {
					t.Fatalf("%s solid=%v CloseEntry(%s): %v", codecID, solid, e.name, err)
				}
			}
			if err := aw.Close(); err != nil {
				t.Fatalf("%s solid=%v Close: %v", codecID, solid, err)
			}

			raw := out.Bytes()
			ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
				Name: "test.7z",
				Size: int64(len(raw)),
			})
			if err != nil {
				t.Fatalf("%s solid=%v Open: %v", codecID, solid, err)
			}
			gotMap := make(map[string][]byte, len(entries))
			for _, ent := range ar.Entries() {
				rc, err := ar.OpenEntry(ctx, ent.ID)
				if err != nil {
					t.Fatalf("%s solid=%v OpenEntry(%s): %v", codecID, solid, ent.Path, err)
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Fatalf("%s solid=%v ReadAll(%s): %v", codecID, solid, ent.Path, err)
				}
				gotMap[ent.Path] = got
			}
			_ = ar.Close()

			for _, e := range entries {
				if !bytes.Equal(gotMap[e.name], e.data) {
					t.Fatalf("%s solid=%v data mismatch for %s: got %d want %d", codecID, solid, e.name, len(gotMap[e.name]), len(e.data))
				}
			}
		}
	}
}

func BenchmarkSevenZip8MiB(b *testing.B) {
	ctx := context.Background()
	files := makeSevenZipBenchFiles(8<<20, 16)
	const totalRaw = 8 << 20

	for _, codecID := range []string{"lzma2", "zstd"} {
		packArchive := func() []byte {
			var out bytes.Buffer
			aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{
				CodecID: codecID,
				Level:   5,
				Solid:   true,
			})
			if err != nil {
				b.Fatal(err)
			}
			bw := aw.(vfs.BatchArchiveWriter)
			ch := make(chan vfs.BatchItem, len(files))
			for _, f := range files {
				data := f.data
				ch <- vfs.BatchItem{
					Header: vfs.EntryHeader{Path: f.name, UncompressedSize: int64(len(data)), Mode: 0o644},
					Open: func(_ context.Context) (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(data)), nil
					},
				}
			}
			close(ch)
			if err := bw.WriteBatch(ctx, ch, nil); err != nil {
				b.Fatal(err)
			}
			if err := aw.Close(); err != nil {
				b.Fatal(err)
			}
			return out.Bytes()
		}

		packed := packArchive()

		b.Run("7z_"+codecID+"/Pack", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(totalRaw)
			for b.Loop() {
				aw, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{
					CodecID: codecID,
					Level:   5,
					Solid:   true,
				})
				if err != nil {
					b.Fatal(err)
				}
				bw := aw.(vfs.BatchArchiveWriter)
				ch := make(chan vfs.BatchItem, len(files))
				for _, f := range files {
					data := f.data
					ch <- vfs.BatchItem{
						Header: vfs.EntryHeader{Path: f.name, UncompressedSize: int64(len(data)), Mode: 0o644},
						Open: func(_ context.Context) (io.ReadCloser, error) {
							return io.NopCloser(bytes.NewReader(data)), nil
						},
					}
				}
				close(ch)
				if err := bw.WriteBatch(ctx, ch, nil); err != nil {
					b.Fatal(err)
				}
				if err := aw.Close(); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(packed))*100/float64(totalRaw), "ratio%")
		})

		b.Run("7z_"+codecID+"/Extract", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(totalRaw)
			for b.Loop() {
				ar, err := (Driver{}).Open(ctx, bytes.NewReader(packed), vfs.OpenOptions{
					Name: "bench.7z",
					Size: int64(len(packed)),
				})
				if err != nil {
					b.Fatal(err)
				}
				for _, ent := range ar.Entries() {
					if ent.IsDir() || strings.HasSuffix(ent.Path, "/") {
						continue
					}
					rc, err := ar.OpenEntry(ctx, ent.ID)
					if err != nil {
						b.Fatal(err)
					}
					_, err = io.Copy(io.Discard, rc)
					_ = rc.Close()
					if err != nil {
						b.Fatal(err)
					}
				}
				_ = ar.Close()
			}
		})
	}
}
