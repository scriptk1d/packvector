// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package tar

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type memSink struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (m *memSink) ThreadSafe() bool { return true }

func (m *memSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if e.Mode.IsDir() || r == nil {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.files[e.Path] = b
	m.mu.Unlock()
	return nil
}

func TestTar_UncompressedBatchHardlinkSymlinkAndDriverCaps(t *testing.T) {
	ctx := context.Background()
	d := &Driver{}
	if caps, ok := d.WriterCaps(); !ok || caps.FormatID == "" {
		t.Fatalf("WriterCaps failed: ok=%v caps=%+v", ok, caps)
	}

	// Build a tar archive with regular files, subdirectory, symlink, and hardlink.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now().Truncate(time.Second)

	writeFile := func(name string, body []byte) {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			ModTime:  now,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader %s: %v", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
	}

	_ = tw.WriteHeader(&tar.Header{Name: "sub/", Mode: 0o755, Typeflag: tar.TypeDir, ModTime: now})
	writeFile("sub/alpha.txt", bytes.Repeat([]byte("ALPHA-"), 512))
	writeFile("sub/beta.txt", []byte("BETA-PAYLOAD"))
	_ = tw.WriteHeader(&tar.Header{Name: "sub/sym.txt", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "alpha.txt", ModTime: now})
	_ = tw.WriteHeader(&tar.Header{Name: "sub/hard.txt", Mode: 0o644, Typeflag: tar.TypeLink, Linkname: "sub/beta.txt", ModTime: now})
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}

	raw := buf.Bytes()
	rd, err := d.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "test.tar", Size: int64(len(raw)), Concurrency: 2})
	if err != nil {
		t.Fatalf("Driver.Open uncompressed tar: %v", err)
	}
	defer rd.Close()

	if rd.Comment() != "" {
		t.Errorf("unexpected tar comment: %q", rd.Comment())
	}

	entries := rd.Entries()
	if len(entries) < 4 {
		t.Fatalf("expected >= 4 entries, got %d", len(entries))
	}

	// OpenEntry on regular file and hardlink.
	for _, e := range entries {
		if e.Path == "sub/beta.txt" || e.Path == "sub/hard.txt" {
			rc, err := rd.OpenEntry(ctx, e.ID)
			if err != nil {
				t.Fatalf("OpenEntry(%s): %v", e.Path, err)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if string(got) != "BETA-PAYLOAD" {
				t.Errorf("OpenEntry(%s) = %q, want BETA-PAYLOAD", e.Path, string(got))
			}
		}
	}

	// Open via fs.FS interface.
	if f, err := rd.Open("sub/beta.txt"); err == nil {
		got, _ := io.ReadAll(f)
		_ = f.Close()
		if string(got) != "BETA-PAYLOAD" {
			t.Errorf("fs.FS Open = %q", string(got))
		}
	} else {
		t.Errorf("rd.Open(sub/beta.txt): %v", err)
	}

	// ExtractBatch on uncompressed tar (exercises parallel batch path).
	sink := &memSink{files: map[string][]byte{}}
	if err := rd.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch all: %v", err)
	}
	if string(sink.files["sub/beta.txt"]) != "BETA-PAYLOAD" {
		t.Errorf("ExtractBatch beta.txt mismatch: %q", string(sink.files["sub/beta.txt"]))
	}

	// Writer round-trip with SetComment and compressed codec (gzip).
	var gzBuf bytes.Buffer
	aw, err := d.Create(ctx, &gzBuf, vfs.WriteOptions{CodecID: "gzip", Level: 1})
	if err != nil {
		t.Fatalf("Driver.Create tar.gz: %v", err)
	}
	_ = aw.SetComment("ignored-comment")
	wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "hello.txt", Mode: 0o644, UncompressedSize: 5, ModTime: now})
	if err != nil {
		t.Fatalf("CreateEntry file: %v", err)
	}
	_, _ = wc.Write([]byte("hello"))
	_ = wc.Close()
	wd, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "dir", Mode: fs.ModeDir | 0o755, ModTime: now})
	if err != nil {
		t.Fatalf("CreateEntry dir: %v", err)
	}
	_ = wd.Close()
	if err := aw.Close(); err != nil {
		t.Fatalf("aw.Close: %v", err)
	}

	// Re-open tar.gz and run ExtractBatch.
	gzRaw := gzBuf.Bytes()
	rdGz, err := d.Open(ctx, bytes.NewReader(gzRaw), vfs.OpenOptions{Name: "out.tar.gz", Size: int64(len(gzRaw))})
	if err != nil {
		t.Fatalf("Open tar.gz: %v", err)
	}
	defer rdGz.Close()
	sinkGz := &memSink{files: map[string][]byte{}}
	if err := rdGz.ExtractBatch(ctx, nil, sinkGz); err != nil {
		t.Fatalf("ExtractBatch tar.gz: %v", err)
	}
	if string(sinkGz.files["hello.txt"]) != "hello" {
		t.Errorf("tar.gz ExtractBatch mismatch: %q", string(sinkGz.files["hello.txt"]))
	}

	// Direct normalize helper checks.
	if got := normalizeTarRelPath("./a/b/c.txt"); got != "a/b/c.txt" {
		t.Errorf("normalizeTarRelPath = %q", got)
	}

	// Verify file-backed open (exercises bufferedReadSeeker path).
	tmpFile := filepath.Join(t.TempDir(), "disk.tar")
	if err := os.WriteFile(tmpFile, raw, 0o644); err != nil {
		t.Fatalf("write disk.tar: %v", err)
	}
	f, err := os.Open(tmpFile)
	if err != nil {
		t.Fatalf("open disk.tar: %v", err)
	}
	defer f.Close()
	rdDisk, err := d.Open(ctx, f, vfs.OpenOptions{Name: "disk.tar", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open disk.tar: %v", err)
	}
	_ = rdDisk.Close()
}
