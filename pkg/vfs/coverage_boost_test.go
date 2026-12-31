// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"testing"
)

type mockDriver struct {
	id    string
	score int
}

func (m *mockDriver) ID() string           { return m.id }
func (m *mockDriver) Extensions() []string { return []string{".mock"} }
func (m *mockDriver) WriterCaps() (WriterCaps, bool) {
	return WriterCaps{FormatID: m.id}, false
}
func (m *mockDriver) Probe(_ context.Context, p ProbeContext) int {
	if bytes.HasPrefix(p.Header, []byte("MOCK!")) {
		return m.score
	}
	return 0
}
func (m *mockDriver) Open(_ context.Context, _ io.ReaderAt, _ OpenOptions) (ArchiveReader, error) {
	return &mockReader{id: m.id}, nil
}
func (m *mockDriver) Create(_ context.Context, _ io.Writer, _ WriteOptions) (ArchiveWriter, error) {
	return nil, ErrUnsupportedFormat
}

type mockReader struct{ id string }

func (r *mockReader) Open(name string) (fs.File, error) { return OpenFSByPath(r, name) }
func (r *mockReader) Caps() ReaderCaps {
	return ReaderCaps{FormatID: r.id, Topology: TopologyRandomAccess}
}
func (r *mockReader) Comment() string { return "mock" }
func (r *mockReader) Entries() []Entry {
	return []Entry{{ID: 0, Path: "hello.txt", Mode: 0o644, UncompressedSize: 5}}
}
func (r *mockReader) OpenEntry(_ context.Context, _ EntryID) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader([]byte("hello"))), nil
}
func (r *mockReader) ExtractBatch(_ context.Context, _ []EntryID, _ EntrySink) error { return nil }
func (r *mockReader) Close() error                                                   { return nil }

func TestVFS_RegistryEntryHelpersAndErrors(t *testing.T) {
	reg := NewRegistry()
	d := &mockDriver{id: "mockfmt", score: 95}
	reg.Register(d)
	if got, ok := reg.Driver("mockfmt"); !ok || got.ID() != "mockfmt" {
		t.Fatalf("Driver lookup failed: ok=%v", ok)
	}
	if len(reg.Drivers()) != 1 {
		t.Fatalf("expected 1 registered driver, got %d", len(reg.Drivers()))
	}

	payload := []byte("MOCK!payload-data")
	pctx := BuildProbeContext("sample.mock", int64(len(payload)), bytes.NewReader(payload))
	if pctx.Size != int64(len(payload)) || len(pctx.Header) == 0 {
		t.Fatalf("BuildProbeContext invalid: %+v", pctx)
	}

	rd, err := reg.Open(context.Background(), bytes.NewReader(payload), OpenOptions{Name: "sample.mock", Size: int64(len(payload))})
	if err != nil {
		t.Fatalf("Registry.Open failed: %v", err)
	}
	defer rd.Close()

	mv := WithMultiVolumeCaps(rd, 3)
	if mv.Caps().VolumeCount != 3 {
		t.Errorf("expected VolumeCount=3, got %d", mv.Caps().VolumeCount)
	}
	f, err := OpenFSByPath(mv, "hello.txt")
	if err != nil {
		t.Fatalf("OpenFSByPath: %v", err)
	}
	data, _ := io.ReadAll(f)
	_ = f.Close()
	if string(data) != "hello" {
		t.Errorf("OpenFSByPath content = %q", string(data))
	}

	if _, err := reg.Open(context.Background(), bytes.NewReader([]byte("NOPE")), OpenOptions{Name: "bad.bin", Size: 4}); err == nil {
		t.Errorf("expected error for unsupported format")
	}
	if _, err := reg.Create(context.Background(), "nonexistent", io.Discard, WriteOptions{}); err == nil {
		t.Errorf("expected error for unknown format Create")
	}
	if _, ok := reg.ResolveDirectExtract(context.Background(), bytes.NewReader(payload), OpenOptions{Name: "sample.mock", Size: int64(len(payload))}); ok {
		t.Errorf("mockDriver should not implement DirectExtractDriver")
	}

	pwFn := StaticPassword("s3cr3t")
	gotPw, err := pwFn(context.Background(), PasswordRequest{ArchiveName: "a.7z"})
	if err != nil || string(gotPw) != "s3cr3t" {
		t.Fatalf("StaticPassword failed: %q err=%v", string(gotPw), err)
	}

	if TopologyRandomAccess.String() == "" || !TopologySolidStream.IsSolid() {
		t.Errorf("TopologyKind helpers failed")
	}
	e := Entry{
		Path:             "sub/link",
		Mode:             fs.ModeSymlink | 0o777,
		UncompressedSize: 1000,
		CompressedSize:   250,
		Flags:            EntryFlagSolid,
		LinkTarget:       "target.txt",
	}
	if !e.IsSymlink() || e.IsHardlink() {
		t.Errorf("expected symlink=true, hardlink=false")
	}
	if e.Flags&EntryFlagSolid == 0 {
		t.Errorf("expected EntryFlagSolid set")
	}
	if r := e.CompressionRatio(); r < 74.0 || r > 76.0 {
		t.Errorf("CompressionRatio = %v, want ~0.25", r)
	}
	hard := Entry{Path: "h", Mode: 0o644, LinkTarget: "orig"}
	if !hard.IsHardlink() {
		t.Errorf("expected IsHardlink=true")
	}
	if !LooksLikeNestedArchive("inner.tar.gz") || LooksLikeNestedArchive("readme.txt") {
		t.Errorf("LooksLikeNestedArchive mismatch")
	}
	if !IsIncompressibleExt("photo.jpg") || IsIncompressibleExt("source.go") {
		t.Errorf("IsIncompressibleExt mismatch")
	}

	baseErr := errors.New("boom")
	ae := &VolumeError{Index: 2, VolumeName: "a.002", Err: baseErr}
	if ae.Error() == "" || !errors.Is(ae, baseErr) {
		t.Errorf("ArchiveError Error/Unwrap failed")
	}
}

func TestVFS_ExecutableStubSignatureScanAndVolumes(t *testing.T) {
	stubs := [][]byte{
		{0x7F, 'E', 'L', 'F', 2, 1, 1, 0},
		{'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00},
		{0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01},
		[]byte("#!/bin/sh\necho hi\n"),
	}
	for i, hdr := range stubs {
		if !LooksLikeExecutableStub(ProbeContext{Header: hdr, Size: int64(len(hdr))}) {
			t.Errorf("stub %d not recognized as executable stub", i)
		}
	}
	if LooksLikeExecutableStub(ProbeContext{Header: []byte("plain text file"), Size: 15}) {
		t.Errorf("plain text falsely recognized as executable stub")
	}

	buf := bytes.Repeat([]byte{0x00}, 4096)
	copy(buf[512:], []byte("SIG_HEAD"))
	copy(buf[3500:], []byte("SIG_TAIL"))
	r := bytes.NewReader(buf)
	if off := FindSignatureInPrefix(r, int64(len(buf)), []byte("SIG_HEAD"), 2048); off != 512 {
		t.Errorf("FindSignatureInPrefix = %d, want 512", off)
	}
	if off := FindSignatureInSuffix(r, int64(len(buf)), []byte("SIG_TAIL"), 2048); off != 3500 {
		t.Errorf("FindSignatureInSuffix = %d, want 3500", off)
	}
	if off := FindSignatureInPrefix(r, int64(len(buf)), []byte("MISSING!"), 2048); off != -1 {
		t.Errorf("FindSignatureInPrefix missing = %d, want -1", off)
	}

	tmp := t.TempDir()
	base := filepath.Join(tmp, "vol.bin")
	sw, err := NewSplitVolumeWriter(base, 128)
	if err != nil {
		t.Fatalf("NewSplitVolumeWriter: %v", err)
	}
	payload := bytes.Repeat([]byte("ABCDEFGH"), 40)
	if _, err := sw.Write(payload); err != nil {
		t.Fatalf("SplitVolumeWriter.Write: %v", err)
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("SplitVolumeWriter.Close: %v", err)
	}
	vols := sw.CreatedVolumes()
	if len(vols) != 3 {
		t.Fatalf("expected 3 volumes, got %d (%v)", len(vols), vols)
	}
	src, err := OpenLocalArchiveSource(vols[0])
	if err != nil {
		t.Fatalf("OpenLocalArchiveSource: %v", err)
	}
	defer src.Close()
	if src.TotalSize != int64(len(payload)) || src.VolumeCount != 3 {
		t.Fatalf("OpenLocalArchiveSource mismatch: size=%d vols=%d", src.TotalSize, src.VolumeCount)
	}
	out := make([]byte, len(payload))
	if _, err := src.Reader.ReadAt(out, 0); err != nil {
		t.Fatalf("MultiVolumeReaderAt.ReadAt: %v", err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("MultiVolumeReaderAt content mismatch")
	}

	sb := GetSmallBuf()
	PutSmallBuf(sb)
	lb := GetLargeBuf()
	PutLargeBuf(lb)
}
