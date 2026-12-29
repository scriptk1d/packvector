// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wim

import (
	"bytes"
	"context"
	"io"
	"io/fs"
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
