// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type hugeSparseReaderAt struct {
	size   int64
	marker []byte
	pos    int64
}

func (h *hugeSparseReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= h.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), h.size-off))
	clear(p[:n])
	mStart := max(off, h.pos)
	mEnd := min(off+int64(n), h.pos+int64(len(h.marker)))
	if mEnd > mStart {
		copy(p[mStart-off:mEnd-off], h.marker[mStart-h.pos:mEnd-h.pos])
	}
	if off+int64(n) >= h.size {
		return n, io.EOF
	}
	return n, nil
}

func TestWinZipMultiVolumeDiscoveryAndGapDetection(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("Backup.Z01", []byte("PART1_"))
	mustWrite("backup.z02", []byte("PART2_"))
	mustWrite("BACKUP.ZIP", []byte("CENTRAL"))

	// Opening the .ZIP directly must discover .Z01/.z02 siblings case-insensitively.
	src, err := OpenLocalArchiveSource(filepath.Join(dir, "BACKUP.ZIP"))
	if err != nil {
		t.Fatalf("OpenLocalArchiveSource(.ZIP): %v", err)
	}
	defer src.Close()

	if src.VolumeCount != 3 || src.TotalSize != 19 {
		t.Fatalf("expected 3 volumes / 19 bytes, got count=%d size=%d", src.VolumeCount, src.TotalSize)
	}
	mv, ok := src.Reader.(*MultiVolumeReaderAt)
	if !ok {
		t.Fatalf("expected *MultiVolumeReaderAt, got %T", src.Reader)
	}
	if !slices.Equal(mv.PartOffsets(), []int64{0, 6, 12}) {
		t.Fatalf("unexpected PartOffsets: %v", mv.PartOffsets())
	}
	if !slices.Equal(mv.PartSizes(), []int64{6, 6, 7}) {
		t.Fatalf("unexpected PartSizes: %v", mv.PartSizes())
	}
	buf := make([]byte, 19)
	if _, err := src.Reader.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt stitched: %v", err)
	}
	if string(buf) != "PART1_PART2_CENTRAL" {
		t.Fatalf("stitched content mismatch: %q", string(buf))
	}

	// Missing intermediate .z02 (.z01 + .z03 + .zip) must return ErrMissingVolume.
	dirGap := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirGap, "set.z01"), []byte("1"), 0o644)
	_ = os.WriteFile(filepath.Join(dirGap, "set.z03"), []byte("3"), 0o644)
	_ = os.WriteFile(filepath.Join(dirGap, "set.zip"), []byte("end"), 0o644)

	if s, gErr := OpenLocalArchiveSource(filepath.Join(dirGap, "set.z01")); !errors.Is(gErr, ErrMissingVolume) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected ErrMissingVolume for missing .z02, got %v", gErr)
	}
	if s, gErr := OpenLocalArchiveSource(filepath.Join(dirGap, "set.zip")); !errors.Is(gErr, ErrMissingVolume) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected ErrMissingVolume when opening .zip with missing .z02, got %v", gErr)
	}

	// Missing final .zip (.z01 + .z02) must return ErrMissingVolume.
	dirNoZip := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirNoZip, "noend.z01"), []byte("1"), 0o644)
	_ = os.WriteFile(filepath.Join(dirNoZip, "noend.z02"), []byte("2"), 0o644)
	if s, zErr := OpenLocalArchiveSource(filepath.Join(dirNoZip, "noend.z01")); !errors.Is(zErr, ErrMissingVolume) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected ErrMissingVolume for missing .zip, got %v", zErr)
	}
}

func TestFindSignatureInSuffixChunkedAndBounded(t *testing.T) {
	sig := []byte("EOCD_SIG")
	// Place signature straddling a 64 KiB backward chunk boundary on a virtual 100 GiB file.
	const virtualSize = int64(100) << 30
	wantPos := virtualSize - (64 << 10) - 3
	hr := &hugeSparseReaderAt{
		size:   virtualSize,
		marker: sig,
		pos:    wantPos,
	}

	// maxScan <= 0 must not allocate 100 GiB and must locate sig across chunk boundary.
	got := FindSignatureInSuffix(hr, virtualSize, sig, 0)
	if got != wantPos {
		t.Fatalf("expected signature at %d, got %d", wantPos, got)
	}
}

type stubFSArchive struct {
	entries []Entry
}

func (s *stubFSArchive) Caps() ReaderCaps {
	return ReaderCaps{FormatID: "stub", Topology: TopologyRandomAccess}
}
func (s *stubFSArchive) Comment() string                { return "" }
func (s *stubFSArchive) Entries() []Entry               { return s.entries }
func (s *stubFSArchive) Close() error                   { return nil }
func (s *stubFSArchive) Open(p string) (fs.File, error) { return OpenFSByPath(s, p) }
func (s *stubFSArchive) OpenEntry(_ context.Context, _ EntryID) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader([]byte("ok"))), nil
}
func (s *stubFSArchive) ExtractBatch(_ context.Context, _ []EntryID, _ EntrySink) error { return nil }

func TestOpenFSByPathDotAndImplicitParentDirs(t *testing.T) {
	ar := &stubFSArchive{
		entries: []Entry{
			{ID: 0, Path: "a/b/hello.txt", UncompressedSize: 2, Mode: 0o644},
		},
	}

	// 1. Root "." must open cleanly as a directory.
	rootF, err := ar.Open(".")
	if err != nil {
		t.Fatalf("Open('.'): %v", err)
	}
	st, err := rootF.Stat()
	_ = rootF.Close()
	if err != nil || !st.IsDir() || st.Name() != "." {
		t.Fatalf("unexpected root stat: info=%+v err=%v", st, err)
	}

	// 2. Implicit parent directories "a" and "a/b" must open and list children via fs.ReadDir.
	for _, dirPath := range []string{"a", "a/b"} {
		df, dErr := ar.Open(dirPath)
		if dErr != nil {
			t.Fatalf("Open(%q): %v", dirPath, dErr)
		}
		dst, sErr := df.Stat()
		_ = df.Close()
		if sErr != nil || !dst.IsDir() {
			t.Fatalf("Stat(%q): isDir=%v err=%v", dirPath, dst != nil && dst.IsDir(), sErr)
		}
	}

	list, err := fs.ReadDir(ar, "a/b")
	if err != nil || len(list) != 1 || list[0].Name() != "hello.txt" {
		t.Fatalf("fs.ReadDir('a/b'): list=%+v err=%v", list, err)
	}
}
