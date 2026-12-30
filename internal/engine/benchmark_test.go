// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/brotli"
	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lz4"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzw"
	_ "github.com/scriptk1d/packvector/pkg/codec/pbzx"
	_ "github.com/scriptk1d/packvector/pkg/codec/s2"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/arj"
	_ "github.com/scriptk1d/packvector/pkg/format/cab"
	_ "github.com/scriptk1d/packvector/pkg/format/cfb"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/deb"
	_ "github.com/scriptk1d/packvector/pkg/format/erofs"
	_ "github.com/scriptk1d/packvector/pkg/format/exfat"
	_ "github.com/scriptk1d/packvector/pkg/format/ext4"
	_ "github.com/scriptk1d/packvector/pkg/format/fat"
	_ "github.com/scriptk1d/packvector/pkg/format/hfsplus"
	_ "github.com/scriptk1d/packvector/pkg/format/iso"
	_ "github.com/scriptk1d/packvector/pkg/format/lzh"
	_ "github.com/scriptk1d/packvector/pkg/format/ntfs"
	_ "github.com/scriptk1d/packvector/pkg/format/rawstream"
	_ "github.com/scriptk1d/packvector/pkg/format/rpm"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/squashfs"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/udf"
	_ "github.com/scriptk1d/packvector/pkg/format/wim"
	_ "github.com/scriptk1d/packvector/pkg/format/xar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func buildBenchMixedBuffer(size int) []byte {
	textSize := (size * 70) / 100
	binSize := size - textSize
	seed := []byte("package packvector\n// Pure-Go SIMD accelerated archival & security inspection engine.\nfunc ProcessBlock(dst, src []byte, level int) int {\n\tfor i := range src { dst[i] ^= src[i] }\n\treturn len(src)\n}\n")
	out := make([]byte, 0, size+256)
	for len(out) < textSize {
		out = append(out, seed...)
		out = fmt.Appendf(out, "// record-offset=%d\n", len(out))
	}
	out = out[:textSize]
	binPart := make([]byte, binSize)
	_, _ = rand.Read(binPart)
	return append(out, binPart...)
}

func buildBenchCorpusDir(b *testing.B, totalBytes int) string {
	b.Helper()
	dir := b.TempDir()
	srcDir := filepath.Join(dir, "corpus")
	subDir := filepath.Join(srcDir, "assets")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		b.Fatal(err)
	}
	textTotal := (totalBytes * 70) / 100
	binTotal := totalBytes - textTotal
	const numFiles = 16
	perFile := textTotal / numFiles
	seed := []byte("package module\n// Synthetic source corpus for repeatable archival throughput benchmarking.\nfunc Compute(a, b uint64) uint64 { return (a * 6364136223846793005) ^ b }\n")
	for i := range numFiles {
		buf := make([]byte, 0, perFile+128)
		for len(buf) < perFile {
			buf = append(buf, seed...)
			buf = fmt.Appendf(buf, "// line-%02d-%d\n", i, len(buf))
		}
		if err := os.WriteFile(filepath.Join(srcDir, fmt.Sprintf("mod_%02d.go", i)), buf[:perFile], 0o644); err != nil {
			b.Fatal(err)
		}
	}
	binA := make([]byte, binTotal/2)
	binB := make([]byte, binTotal-len(binA))
	_, _ = rand.Read(binA)
	_, _ = rand.Read(binB)
	if err := os.WriteFile(filepath.Join(subDir, "blob_a.bin"), binA, 0o644); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "blob_b.bin"), binB, 0o644); err != nil {
		b.Fatal(err)
	}
	return srcDir
}

func BenchmarkStreamCodecs(b *testing.B) {
	const corpusSize = 4 << 20 // 4 MiB mixed corpus
	raw := buildBenchMixedBuffer(corpusSize)

	cases := []struct {
		id    string
		level int
	}{
		{"zstd", 3},
		{"lz4", 3},
		{"s2", 3},
		{"gzip", 5},
		{"deflate", 5},
		{"brotli", 4},
		{"bzip2", 5},
		{"xz", 3},
		{"lzma", 3},
		{"pbzx", 3},
		{"compress", 0},
	}

	for _, tc := range cases {
		sc, ok := codec.Get(tc.id)
		if !ok {
			b.Fatalf("codec %q missing", tc.id)
		}
		var sample bytes.Buffer
		w, err := sc.NewWriter(&sample, codec.Options{Level: tc.level})
		if err != nil {
			b.Fatalf("%s NewWriter: %v", tc.id, err)
		}
		if _, err := w.Write(raw); err != nil {
			b.Fatalf("%s Write: %v", tc.id, err)
		}
		if err := w.Close(); err != nil {
			b.Fatalf("%s Close: %v", tc.id, err)
		}
		compBytes := sample.Bytes()
		ratioPct := float64(len(compBytes)) * 100.0 / float64(len(raw))

		b.Run(tc.id+"/Compress", func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			var sink bytes.Buffer
			sink.Grow(len(compBytes) + 1024)
			b.ResetTimer()
			for range b.N {
				sink.Reset()
				cw, err := sc.NewWriter(&sink, codec.Options{Level: tc.level})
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
			b.StopTimer()
			b.ReportMetric(ratioPct, "ratio%")
		})

		b.Run(tc.id+"/Decompress", func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ResetTimer()
			for range b.N {
				rc, err := sc.NewReader(bytes.NewReader(compBytes), 0)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := io.Copy(io.Discard, rc); err != nil {
					b.Fatal(err)
				}
				_ = rc.Close()
			}
			b.StopTimer()
			b.ReportMetric(ratioPct, "ratio%")
		})
	}
}

func BenchmarkContainersPackAndExtract(b *testing.B) {
	ctx := context.Background()
	const corpusBytes = 8 << 20 // 8 MiB multi-file tree
	srcDir := buildBenchCorpusDir(b, corpusBytes)

	cases := []struct {
		name     string
		fileName string
		wOpts    vfs.WriteOptions
	}{
		{"tar.zst", "bench.tar.zst", vfs.WriteOptions{CodecID: "zstd", Level: 3}},
		{"tar.gz", "bench.tar.gz", vfs.WriteOptions{CodecID: "gzip", Level: 5}},
		{"tar.xz", "bench.tar.xz", vfs.WriteOptions{CodecID: "xz", Level: 3}},
		{"tar.bz2", "bench.tar.bz2", vfs.WriteOptions{CodecID: "bzip2", Level: 5}},
		{"tar.Z", "bench.tar.Z", vfs.WriteOptions{}},
		{"zip_deflate", "bench_def.zip", vfs.WriteOptions{CodecID: "deflate", Level: 5}},
		{"zip_zstd", "bench_zst.zip", vfs.WriteOptions{CodecID: "zstd", Level: 5}},
		{"zip_aes256", "bench_aes.zip", vfs.WriteOptions{CodecID: "deflate", Level: 5, Encryption: vfs.EncryptAES256, Password: []byte("BenchSecret!23")}},
		{"7z_lzma2", "bench_lzma2.7z", vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: true}},
		{"7z_zstd", "bench_zst.7z", vfs.WriteOptions{CodecID: "zstd", Level: 5, Solid: true}},
		{"deb_zstd", "bench.deb", vfs.WriteOptions{CodecID: "zstd", Level: 3}},
		{"rpm_zstd", "bench.rpm", vfs.WriteOptions{CodecID: "zstd", Level: 3}},
		{"xar_zlib", "bench.xar", vfs.WriteOptions{CodecID: "zlib", Level: 5}},
		{"lzh_lh5", "bench.lzh", vfs.WriteOptions{Level: 5}},
		{"arj_m1", "bench.arj", vfs.WriteOptions{Level: 5}},
		{"cab_mszip", "bench.cab", vfs.WriteOptions{CodecID: "mszip", Level: 5}},
		{"wim_xpress", "bench.wim", vfs.WriteOptions{CodecID: "xpress", Level: 5}},
		{"cfb", "bench.cfb", vfs.WriteOptions{}},
		{"cpio_store", "bench.cpio", vfs.WriteOptions{}},
		{"ar_store", "bench.ar", vfs.WriteOptions{}},
		{"iso", "bench.iso", vfs.WriteOptions{}},
		{"udf", "bench.udf", vfs.WriteOptions{}},
		{"squashfs_zstd", "bench_zst.squashfs", vfs.WriteOptions{CodecID: "zstd", Level: 3}},
		{"squashfs_gzip", "bench_gz.squashfs", vfs.WriteOptions{CodecID: "gzip", Level: 5}},
		{"erofs", "bench.erofs", vfs.WriteOptions{}},
		{"ext4", "bench.ext4", vfs.WriteOptions{}},
		{"fat", "bench.fat", vfs.WriteOptions{}},
		{"exfat", "bench.exfat", vfs.WriteOptions{}},
		{"hfsplus", "bench.hfs", vfs.WriteOptions{}},
		{"ntfs", "bench.ntfs", vfs.WriteOptions{}},
	}

	pwdProv := vfs.StaticPassword("BenchSecret!23")

	for _, tc := range cases {
		workDir := b.TempDir()
		sampleArc := filepath.Join(workDir, "sample_"+tc.fileName)
		res, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: sampleArc,
			Inputs:     []string{srcDir},
			WriteOpts:  tc.wOpts,
		})
		if err != nil {
			b.Fatalf("%s seed pack: %v", tc.name, err)
		}
		st, err := os.Stat(sampleArc)
		if err != nil {
			b.Fatalf("%s stat: %v", tc.name, err)
		}
		rawSum := max(res.RawBytes, int64(1))
		ratioPct := float64(st.Size()) * 100.0 / float64(rawSum)

		b.Run(tc.name+"/Pack", func(b *testing.B) {
			b.SetBytes(rawSum)
			outArc := filepath.Join(workDir, "iter_"+tc.fileName)
			b.ResetTimer()
			for range b.N {
				if _, err := engine.ExecutePack(ctx, engine.PackJob{
					OutputPath: outArc,
					Inputs:     []string{srcDir},
					WriteOpts:  tc.wOpts,
				}); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(ratioPct, "ratio%")
			_ = os.Remove(outArc)
		})

		b.Run(tc.name+"/Extract", func(b *testing.B) {
			b.SetBytes(rawSum)
			destOut := filepath.Join(workDir, "ext")
			b.ResetTimer()
			for range b.N {
				b.StopTimer()
				_ = os.RemoveAll(destOut)
				_ = os.MkdirAll(destOut, 0o755)
				b.StartTimer()
				if _, err := engine.ExecuteDirectFileExtract(ctx, sampleArc, engine.DirectExtractJob{
					BaseDestDir: destOut,
					UseSmartDir: false,
					Password:    pwdProv,
					WriterOpts:  security.RootWriterOptions{FastOverwrite: true},
				}); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(ratioPct, "ratio%")
			_ = os.RemoveAll(destOut)
		})
	}
}

func BenchmarkInPlaceIncrementalAdd(b *testing.B) {
	ctx := context.Background()
	const corpusBytes = 16 << 20 // 16 MiB base archive
	srcDir := buildBenchCorpusDir(b, corpusBytes)
	tmp := b.TempDir()
	patchFile := filepath.Join(tmp, "patch.txt")
	if err := os.WriteFile(patchFile, []byte("small-incremental-update-4k-"+strings.Repeat("x", 4000)), 0o644); err != nil {
		b.Fatal(err)
	}

	runCase := func(b *testing.B, name, arcExt string, wOpts vfs.WriteOptions) {
		b.Helper()
		seedArc := filepath.Join(tmp, "seed"+arcExt)
		res, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: seedArc,
			Inputs:     []string{srcDir},
			WriteOpts:  wOpts,
		})
		if err != nil {
			b.Fatal(err)
		}
		seedBytes, err := os.ReadFile(seedArc)
		if err != nil {
			b.Fatal(err)
		}
		b.SetBytes(res.RawBytes)
		b.ResetTimer()
		for i := range b.N {
			b.StopTimer()
			workArc := filepath.Join(tmp, fmt.Sprintf("mut_%s_%d%s", name, i, arcExt))
			if err := os.WriteFile(workArc, seedBytes, 0o644); err != nil {
				b.Fatal(err)
			}
			sess := engine.NewSession()
			if err := sess.OpenRootFile(ctx, workArc, nil); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			if _, err := sess.AddPathsToActive(ctx, "corpus", []string{patchFile}, nil, nil); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			_ = sess.Close()
			_ = os.Remove(workArc)
		}
	}

	b.Run("ZIP_RawCopy_16MiB", func(b *testing.B) {
		runCase(b, "zip", ".zip", vfs.WriteOptions{CodecID: "deflate", Level: 5})
	})
	b.Run("SevenZip_NonSolid_RawCopy_16MiB", func(b *testing.B) {
		runCase(b, "7z", ".7z", vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: false})
	})
	b.Run("TarZst_FullRewrite_16MiB", func(b *testing.B) {
		runCase(b, "tzst", ".tar.zst", vfs.WriteOptions{CodecID: "zstd", Level: 3})
	})
}
