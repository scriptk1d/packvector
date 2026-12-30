// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package packvector_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	cgzip "github.com/scriptk1d/packvector/pkg/codec/gzip"
	"github.com/scriptk1d/packvector/pkg/codec/lzip"
	cxz "github.com/scriptk1d/packvector/pkg/codec/xz"
	czstd "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/format/ext4"
	"github.com/scriptk1d/packvector/pkg/format/squashfs"
	"github.com/scriptk1d/packvector/pkg/format/tar"
	"github.com/scriptk1d/packvector/pkg/format/zip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func requireExternalTool(t *testing.T, name string) string {
	t.Helper()
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin"} {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	if os.Getenv("PACKVECTOR_REQUIRE_INTEROP") == "1" {
		t.Fatalf("required external interop tool %q not found in PATH", name)
	}
	t.Skipf("external tool %q not installed; skipping interop subtest", name)
	return ""
}

func interopSampleFiles() map[string][]byte {
	return map[string][]byte{
		"hello.txt":           []byte("PackVector external interop verification payload\n"),
		"nested/sub/data.bin": bytes.Repeat([]byte("0123456789ABCDEFpackvector-interop-block\n"), 400),
		"nested/empty.txt":    []byte{},
	}
}

func writeArchiveWithDriver(t *testing.T, drv vfs.FormatDriver, w io.Writer, files map[string][]byte, opts vfs.WriteOptions) {
	t.Helper()
	ctx := context.Background()
	aw, err := drv.Create(ctx, w, opts)
	if err != nil {
		t.Fatalf("Create(%s): %v", drv.ID(), err)
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Emit parent directories before regular files for filesystem-oriented writers.
	dirsSeen := make(map[string]bool)
	var dirs []string
	for _, k := range keys {
		for d := filepath.ToSlash(filepath.Dir(k)); d != "." && d != "/"; d = filepath.ToSlash(filepath.Dir(d)) {
			if !dirsSeen[d] {
				dirsSeen[d] = true
				dirs = append(dirs, d)
			}
		}
	}
	sort.Strings(dirs)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for _, d := range dirs {
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:    d + "/",
			Mode:    fs.ModeDir | 0o755,
			ModTime: now,
		})
		if err != nil {
			t.Fatalf("CreateEntry dir %q: %v", d, err)
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("Close dir %q: %v", d, err)
		}
	}
	for _, k := range keys {
		data := files[k]
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             k,
			UncompressedSize: int64(len(data)),
			Mode:             0o644,
			ModTime:          now,
		})
		if err != nil {
			t.Fatalf("CreateEntry file %q: %v", k, err)
		}
		if _, err := ew.Write(data); err != nil {
			_ = ew.Close()
			t.Fatalf("Write file %q: %v", k, err)
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("Close file %q: %v", k, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close(%s): %v", drv.ID(), err)
	}
}

func readAllFromDriver(t *testing.T, drv vfs.FormatDriver, data []byte, name string) map[string][]byte {
	t.Helper()
	ctx := context.Background()
	ar, err := drv.Open(ctx, bytes.NewReader(data), vfs.OpenOptions{Name: name, Size: int64(len(data))})
	if err != nil {
		t.Fatalf("Open(%s, %s): %v", drv.ID(), name, err)
	}
	defer ar.Close()

	got := make(map[string][]byte)
	for _, ent := range ar.Entries() {
		if ent.IsDir() {
			continue
		}
		rc, err := ar.OpenEntry(ctx, ent.ID)
		if err != nil {
			t.Fatalf("OpenEntry(%s, %q): %v", drv.ID(), ent.Path, err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s, %q): %v", drv.ID(), ent.Path, err)
		}
		got[strings.TrimPrefix(filepath.ToSlash(ent.Path), "./")] = b
	}
	return got
}

func verifyExtractedDir(t *testing.T, root string, want map[string][]byte) {
	t.Helper()
	for rel, expected := range want {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("missing extracted file %q: %v", rel, err)
		}
		if !bytes.Equal(got, expected) {
			t.Fatalf("content mismatch for %q: got %d bytes, want %d bytes", rel, len(got), len(expected))
		}
	}
}

func materializeSampleDir(t *testing.T, files map[string][]byte) string {
	t.Helper()
	srcDir := t.TempDir()
	for rel, data := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return srcDir
}

func TestExternalInterop(t *testing.T) {
	files := interopSampleFiles()

	t.Run("GNU_tar", func(t *testing.T) {
		tarBin := requireExternalTool(t, "tar")
		tmp := t.TempDir()

		// 1. PackVector -> GNU tar (.tar, .tar.gz, .tar.xz, .tar.zst)
		type tarCase struct {
			ext        string
			codec      codec.StreamCodec
			extractArg string
		}
		cases := []tarCase{
			{ext: ".tar", codec: nil, extractArg: "-xf"},
			{ext: ".tar.gz", codec: cgzip.Driver{}, extractArg: "-xzf"},
		}
		if _, err := exec.LookPath("xz"); err == nil {
			cases = append(cases, tarCase{ext: ".tar.xz", codec: cxz.XZDriver{}, extractArg: "-xJf"})
		}
		if _, err := exec.LookPath("zstd"); err == nil {
			cases = append(cases, tarCase{ext: ".tar.zst", codec: czstd.Driver{}, extractArg: "--zstd"})
		}

		for _, tc := range cases {
			var buf bytes.Buffer
			if tc.codec == nil {
				writeArchiveWithDriver(t, tar.Driver{}, &buf, files, vfs.WriteOptions{})
			} else {
				cw, err := tc.codec.NewWriter(&buf, codec.Options{Level: 3, Concurrency: 2})
				if err != nil {
					t.Fatalf("codec %s NewWriter: %v", tc.codec.ID(), err)
				}
				writeArchiveWithDriver(t, tar.Driver{}, cw, files, vfs.WriteOptions{})
				if err := cw.Close(); err != nil {
					t.Fatalf("codec %s Close: %v", tc.codec.ID(), err)
				}
			}

			arcPath := filepath.Join(tmp, "pv"+tc.ext)
			if err := os.WriteFile(arcPath, buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			outDir := t.TempDir()
			var args []string
			if tc.extractArg == "--zstd" {
				args = []string{"--zstd", "-xf", arcPath, "-C", outDir}
			} else {
				args = []string{tc.extractArg, arcPath, "-C", outDir}
			}
			if out, err := exec.Command(tarBin, args...).CombinedOutput(); err != nil {
				t.Fatalf("tar %v failed: %v\n%s", args, err, out)
			}
			verifyExtractedDir(t, outDir, files)
		}

		// 2. GNU tar -> PackVector (.tar.gz)
		srcDir := materializeSampleDir(t, files)
		extTarGz := filepath.Join(tmp, "gnu.tar.gz")
		if out, err := exec.Command(tarBin, "-czf", extTarGz, "-C", srcDir, ".").CombinedOutput(); err != nil {
			t.Fatalf("tar -czf failed: %v\n%s", err, out)
		}
		rawGz, err := os.ReadFile(extTarGz)
		if err != nil {
			t.Fatal(err)
		}
		gzr, err := (cgzip.Driver{}).NewReader(bytes.NewReader(rawGz), 1)
		if err != nil {
			t.Fatal(err)
		}
		tarRaw, err := io.ReadAll(gzr)
		_ = gzr.Close()
		if err != nil {
			t.Fatal(err)
		}
		got := readAllFromDriver(t, tar.Driver{}, tarRaw, "gnu.tar")
		for k, want := range files {
			if !bytes.Equal(got[k], want) {
				t.Fatalf("GNU tar -> PackVector mismatch for %q: got %d want %d", k, len(got[k]), len(want))
			}
		}
	})

	t.Run("bsdtar", func(t *testing.T) {
		bsdtarBin := requireExternalTool(t, "bsdtar")
		tmp := t.TempDir()

		// 1. PackVector .zip -> bsdtar extract
		var zipBuf bytes.Buffer
		writeArchiveWithDriver(t, zip.Driver{}, &zipBuf, files, vfs.WriteOptions{Level: 5})
		zipPath := filepath.Join(tmp, "pv.zip")
		if err := os.WriteFile(zipPath, zipBuf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := t.TempDir()
		if out, err := exec.Command(bsdtarBin, "-xf", zipPath, "-C", outDir).CombinedOutput(); err != nil {
			t.Fatalf("bsdtar -xf zip failed: %v\n%s", err, out)
		}
		verifyExtractedDir(t, outDir, files)

		// 2. bsdtar .zip -> PackVector
		srcDir := materializeSampleDir(t, files)
		bsdZip := filepath.Join(tmp, "bsd.zip")
		if out, err := exec.Command(bsdtarBin, "-a", "-cf", bsdZip, "-C", srcDir, "hello.txt", "nested").CombinedOutput(); err != nil {
			t.Fatalf("bsdtar -a -cf zip failed: %v\n%s", err, out)
		}
		rawZip, err := os.ReadFile(bsdZip)
		if err != nil {
			t.Fatal(err)
		}
		got := readAllFromDriver(t, zip.Driver{}, rawZip, "bsd.zip")
		for k, want := range files {
			if !bytes.Equal(got[k], want) {
				t.Fatalf("bsdtar zip -> PackVector mismatch for %q", k)
			}
		}
	})

	t.Run("unzip", func(t *testing.T) {
		unzipBin := requireExternalTool(t, "unzip")
		tmp := t.TempDir()

		var zipBuf bytes.Buffer
		writeArchiveWithDriver(t, zip.Driver{}, &zipBuf, files, vfs.WriteOptions{Level: 6})
		zipPath := filepath.Join(tmp, "pv_unzip.zip")
		if err := os.WriteFile(zipPath, zipBuf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(unzipBin, "-t", zipPath).CombinedOutput(); err != nil {
			t.Fatalf("unzip -t failed: %v\n%s", err, out)
		}
		outDir := t.TempDir()
		if out, err := exec.Command(unzipBin, "-q", zipPath, "-d", outDir).CombinedOutput(); err != nil {
			t.Fatalf("unzip extract failed: %v\n%s", err, out)
		}
		verifyExtractedDir(t, outDir, files)
	})

	t.Run("SquashFS", func(t *testing.T) {
		mksqBin := requireExternalTool(t, "mksquashfs")
		unsqBin := requireExternalTool(t, "unsquashfs")
		tmp := t.TempDir()

		// 1. PackVector -> unsquashfs
		var sqBuf bytes.Buffer
		writeArchiveWithDriver(t, squashfs.Driver{}, &sqBuf, files, vfs.WriteOptions{Level: 5})
		sqPath := filepath.Join(tmp, "pv.squashfs")
		if err := os.WriteFile(sqPath, sqBuf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(tmp, "unsq_out")
		if out, err := exec.Command(unsqBin, "-d", outDir, sqPath).CombinedOutput(); err != nil {
			t.Fatalf("unsquashfs failed: %v\n%s", err, out)
		}
		verifyExtractedDir(t, outDir, files)

		// 2. mksquashfs -> PackVector
		srcDir := materializeSampleDir(t, files)
		extSq := filepath.Join(tmp, "ext.squashfs")
		if out, err := exec.Command(mksqBin, srcDir, extSq, "-noappend", "-quiet").CombinedOutput(); err != nil {
			t.Fatalf("mksquashfs failed: %v\n%s", err, out)
		}
		rawSq, err := os.ReadFile(extSq)
		if err != nil {
			t.Fatal(err)
		}
		got := readAllFromDriver(t, squashfs.Driver{}, rawSq, "ext.squashfs")
		for k, want := range files {
			if !bytes.Equal(got[k], want) {
				t.Fatalf("mksquashfs -> PackVector mismatch for %q: got %d want %d", k, len(got[k]), len(want))
			}
		}
	})

	t.Run("EXT4_fsck_and_debugfs", func(t *testing.T) {
		fsckBin := requireExternalTool(t, "fsck.ext4")
		debugfsBin := requireExternalTool(t, "debugfs")
		tmp := t.TempDir()

		var ext4Buf bytes.Buffer
		writeArchiveWithDriver(t, ext4.Driver{}, &ext4Buf, files, vfs.WriteOptions{})
		imgPath := filepath.Join(tmp, "pv.ext4")
		if err := os.WriteFile(imgPath, ext4Buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}

		// Verify filesystem structural integrity with e2fsprogs fsck.ext4 (-f force, -n read-only).
		if out, err := exec.Command(fsckBin, "-fn", imgPath).CombinedOutput(); err != nil {
			t.Fatalf("fsck.ext4 -fn failed: %v\n%s", err, out)
		}

		// Verify debugfs can read both small and multi-block files byte-for-byte.
		for _, rel := range []string{"hello.txt", "nested/sub/data.bin"} {
			dumpPath := filepath.Join(tmp, filepath.Base(rel)+".dump")
			cmd := exec.Command(debugfsBin, "-R", "dump /"+rel+" "+dumpPath, imgPath)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("debugfs dump %q failed: %v\n%s", rel, err, out)
			}
			got, err := os.ReadFile(dumpPath)
			if err != nil {
				t.Fatalf("read debugfs dump %q: %v", rel, err)
			}
			if !bytes.Equal(got, files[rel]) {
				t.Fatalf("debugfs content mismatch for %q: got %d want %d", rel, len(got), len(files[rel]))
			}
		}
	})

	t.Run("LZIP", func(t *testing.T) {
		lzipBin := requireExternalTool(t, "lzip")
		tmp := t.TempDir()
		payload := bytes.Repeat([]byte("PackVector GNU LZIP external interop stream 0123456789\n"), 2000)

		// 1. PackVector lzip -> GNU lzip -t and lzip -dc
		var lzBuf bytes.Buffer
		w, err := (lzip.Driver{}).NewWriter(&lzBuf, codec.Options{Level: 3, Concurrency: 2})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		lzPath := filepath.Join(tmp, "pv.lz")
		if err := os.WriteFile(lzPath, lzBuf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(lzipBin, "-t", lzPath).CombinedOutput(); err != nil {
			t.Fatalf("lzip -t failed: %v\n%s", err, out)
		}
		decoded, err := exec.Command(lzipBin, "-dc", lzPath).Output()
		if err != nil {
			t.Fatalf("lzip -dc failed: %v", err)
		}
		if !bytes.Equal(decoded, payload) {
			t.Fatalf("PackVector -> lzip -dc mismatch: got %d want %d", len(decoded), len(payload))
		}

		// 2. GNU lzip -> PackVector lzip (NewReader & NewReaderAt)
		rawPath := filepath.Join(tmp, "input.dat")
		if err := os.WriteFile(rawPath, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		extLz, err := exec.Command(lzipBin, "-c", rawPath).Output()
		if err != nil {
			t.Fatalf("lzip -c failed: %v", err)
		}
		rc1, err := (lzip.Driver{}).NewReader(bytes.NewReader(extLz), 1)
		if err != nil {
			t.Fatal(err)
		}
		got1, err := io.ReadAll(rc1)
		_ = rc1.Close()
		if err != nil || !bytes.Equal(got1, payload) {
			t.Fatalf("lzip -> PackVector NewReader mismatch: err=%v len=%d", err, len(got1))
		}
		rc2, err := (lzip.Driver{}).NewReaderAt(bytes.NewReader(extLz), int64(len(extLz)), 2)
		if err != nil {
			t.Fatal(err)
		}
		got2, err := io.ReadAll(rc2)
		_ = rc2.Close()
		if err != nil || !bytes.Equal(got2, payload) {
			t.Fatalf("lzip -> PackVector NewReaderAt mismatch: err=%v len=%d", err, len(got2))
		}
	})
}
