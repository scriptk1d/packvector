// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deb

import (
	stdtar "archive/tar"
	"bytes"
	"context"
	"io"
	"io/fs"
	"testing"

	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildInnerTar(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := stdtar.NewWriter(&buf)
	if err := tw.WriteHeader(&stdtar.Header{
		Name:     name,
		Mode:     0o644,
		Size:     int64(len(body)),
		Typeflag: stdtar.TypeReg,
	}); err != nil {
		t.Fatalf("write inner tar header: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("write inner tar body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close inner tar: %v", err)
	}
	return buf.Bytes()
}

func TestDEBTarWrappedAndReaderMetadata(t *testing.T) {
	ctx := context.Background()
	ctrlTar := buildInnerTar(t, "./control", []byte("Package: demo\nVersion: 1.0\n"))
	dataTar := buildInnerTar(t, "./usr/bin/demo", []byte("binary-payload"))

	var outer bytes.Buffer
	tw := stdtar.NewWriter(&outer)
	for _, m := range []struct {
		name string
		data []byte
	}{
		{"./debian-binary", []byte("2.0\n")},
		{"./control.tar", ctrlTar},
		{"./data.tar", dataTar},
	} {
		if err := tw.WriteHeader(&stdtar.Header{
			Name:     m.name,
			Mode:     0o644,
			Size:     int64(len(m.data)),
			Typeflag: stdtar.TypeReg,
		}); err != nil {
			t.Fatalf("write outer header: %v", err)
		}
		if _, err := tw.Write(m.data); err != nil {
			t.Fatalf("write outer body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close outer tar: %v", err)
	}

	raw := outer.Bytes()
	drv := Driver{}
	members, err := scanTarWrappedDebMembers(ctx, bytes.NewReader(raw), int64(len(raw)), 2)
	if err != nil {
		t.Fatalf("scanTarWrappedDebMembers failed: %v", err)
	}
	if len(members) < 2 {
		t.Fatalf("expected >= 2 deb members, got %d", len(members))
	}

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw)), Name: "demo.ipk"})
	if err != nil {
		t.Fatalf("Open tar-wrapped ipk failed: %v", err)
	}
	defer ar.Close()

	caps := ar.Caps()
	if caps.FormatID != "deb" {
		t.Fatalf("unexpected format id: %q", caps.FormatID)
	}
	_ = ar.Comment()

	if f, err := ar.Open("usr/bin/demo"); err == nil {
		b, _ := io.ReadAll(f)
		_ = f.Close()
		if string(b) != "binary-payload" {
			t.Fatalf("unexpected demo content: %q", b)
		}
	} else {
		t.Fatalf("Open(usr/bin/demo) failed: %v", err)
	}

	if _, err := scanTarWrappedDebMembers(ctx, bytes.NewReader(nil), 0, 1); err == nil {
		t.Fatal("expected error for empty tar-wrapped deb")
	}
}

func TestDEBWriterWriteBatchAndDoubleClose(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	items := make(chan vfs.BatchItem, 3)
	items <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "DEBIAN/", Mode: fs.ModeDir | 0o755}}
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "DEBIAN/control", Mode: 0o644, UncompressedSize: int64(len("Package: batch\n"))},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte("Package: batch\n"))), nil },
	}
	items <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "usr/share/doc/readme.txt", Mode: 0o644, UncompressedSize: int64(len("hello deb batch"))},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte("hello deb batch"))), nil },
	}
	close(items)

	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, nil); err != nil {
		t.Fatalf("WriteBatch failed: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	raw := buf.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open written deb failed: %v", err)
	}
	defer ar.Close()

	var found bool
	for _, e := range ar.Entries() {
		if e.Path == "usr/share/doc/readme.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected readme.txt in entries: %+v", ar.Entries())
	}
}
