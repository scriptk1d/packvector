// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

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

func TestSevenZipWriteUint64Boundaries(t *testing.T) {
	cases := []uint64{
		0, 1, 127, 128, 255, 16383, 16384, (1 << 21) - 1, 1 << 21,
		(1 << 28) - 1, 1 << 28, (1 << 49) - 1, 1 << 49, (1 << 56) - 1, 1 << 56,
		1<<63 + 12345, ^uint64(0),
	}
	var b bytes.Buffer
	for _, want := range cases {
		b.Reset()
		write7zUint64(&b, want)
		// Independently decode using 7z variable-length rule.
		raw := b.Bytes()
		first := raw[0]
		var lead int
		for lead < 8 && (first&(0x80>>lead)) != 0 {
			lead++
		}
		if len(raw) != 1+lead {
			t.Fatalf("val=%d encoded len=%d want %d", want, len(raw), 1+lead)
		}
		var got uint64
		if lead < 7 {
			got |= uint64(first&((1<<(8-lead))-1)) << (8 * lead)
		}
		for i := range lead {
			got |= uint64(raw[1+i]) << (8 * i)
		}
		if got != want {
			t.Fatalf("roundtrip uint64 mismatch: want=%#x got=%#x", want, got)
		}
	}
}

func TestSevenZipWriteAndReadAllCodecsAndModes(t *testing.T) {
	ctx := context.Background()
	codecs := []string{"lzma2", "lzma", "zstd", "bzip2", "deflate", "brotli", "lz4", "store"}
	modTime := time.Date(2026, 7, 15, 12, 34, 56, 0, time.UTC)

	sampleA := bytes.Repeat([]byte("PackVector-7z-LZMA2-Solid-Test-Alpha-0123456789\n"), 80)
	sampleB := []byte("second-entry-payload-with-distinct-content-!@#$%")

	for _, codecID := range codecs {
		for _, solid := range []bool{false, true} {
			t.Run(codecID+"/solid="+map[bool]string{false: "false", true: "true"}[solid], func(t *testing.T) {
				var arcBuf bytes.Buffer
				aw, err := (Driver{}).Create(ctx, &arcBuf, vfs.WriteOptions{
					CodecID: codecID,
					Level:   5,
					Solid:   solid,
				})
				if err != nil {
					t.Fatalf("Create(%s, solid=%v): %v", codecID, solid, err)
				}

				// Directory
				dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{
					Path:    "docs",
					Mode:    fs.ModeDir | 0o755,
					ModTime: modTime,
				})
				if err != nil {
					t.Fatalf("CreateEntry dir: %v", err)
				}
				_ = dw.Close()

				// Empty file
				ewEmpty, err := aw.CreateEntry(ctx, vfs.EntryHeader{
					Path:    "docs/empty.txt",
					Mode:    0o644,
					ModTime: modTime,
				})
				if err != nil {
					t.Fatalf("CreateEntry empty: %v", err)
				}
				if err := ewEmpty.Close(); err != nil {
					t.Fatalf("Close empty: %v", err)
				}

				// Regular file A
				ewA, err := aw.CreateEntry(ctx, vfs.EntryHeader{
					Path:             "docs/alpha.txt",
					Mode:             0o750,
					ModTime:          modTime,
					UncompressedSize: int64(len(sampleA)),
				})
				if err != nil {
					t.Fatalf("CreateEntry alpha: %v", err)
				}
				if _, err := ewA.Write(sampleA); err != nil {
					t.Fatalf("Write alpha: %v", err)
				}
				if err := ewA.Close(); err != nil {
					t.Fatalf("Close alpha: %v", err)
				}

				// Regular file B
				ewB, err := aw.CreateEntry(ctx, vfs.EntryHeader{
					Path:             "docs/beta.bin",
					Mode:             0o640,
					ModTime:          modTime,
					UncompressedSize: int64(len(sampleB)),
				})
				if err != nil {
					t.Fatalf("CreateEntry beta: %v", err)
				}
				if _, err := ewB.Write(sampleB); err != nil {
					t.Fatalf("Write beta: %v", err)
				}
				if err := ewB.Close(); err != nil {
					t.Fatalf("Close beta: %v", err)
				}

				// Symlink
				ewLnk, err := aw.CreateEntry(ctx, vfs.EntryHeader{
					Path:       "docs/latest.txt",
					Mode:       fs.ModeSymlink | 0o777,
					LinkTarget: "alpha.txt",
					ModTime:    modTime,
				})
				if err != nil {
					t.Fatalf("CreateEntry symlink: %v", err)
				}
				if err := ewLnk.Close(); err != nil {
					t.Fatalf("Close symlink: %v", err)
				}

				if err := aw.Close(); err != nil {
					t.Fatalf("Close archive(%s, solid=%v): %v", codecID, solid, err)
				}

				raw := arcBuf.Bytes()
				ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
					Name: "out.7z",
					Size: int64(len(raw)),
				})
				if err != nil {
					t.Fatalf("Open(%s, solid=%v): %v", codecID, solid, err)
				}
				defer ar.Close()
				entries := ar.Entries()
				if len(entries) != 5 {
					t.Fatalf("(%s, solid=%v): expected 5 entries, got %d", codecID, solid, len(entries))
				}

				byPath := make(map[string]vfs.Entry, len(entries))
				for _, e := range entries {
					byPath[strings.TrimSuffix(e.Path, "/")] = e
				}

				if dirE, ok := byPath["docs"]; !ok || !dirE.Mode.IsDir() {
					t.Fatalf("missing or non-dir entry 'docs': %+v", byPath)
				}
				if emptyE, ok := byPath["docs/empty.txt"]; !ok || emptyE.Mode.IsDir() || emptyE.UncompressedSize != 0 {
					t.Fatalf("invalid empty file metadata: %+v", emptyE)
				}
				if symE, ok := byPath["docs/latest.txt"]; !ok || symE.Mode&fs.ModeSymlink == 0 || symE.LinkTarget != "alpha.txt" {
					rc, oErr := ar.OpenEntry(ctx, symE.ID)
					var body []byte
					var rErr error
					if oErr == nil {
						body, rErr = io.ReadAll(rc)
						_ = rc.Close()
					}
					t.Fatalf("symlink roundtrip failed: entry=%+v openErr=%v readErr=%v body=%q", symE, oErr, rErr, string(body))
				}
				if alphaE := byPath["docs/alpha.txt"]; alphaE.Mode.Perm() != 0o750 {
					t.Fatalf("alpha perm mismatch: got=%o want=750", alphaE.Mode.Perm())
				}

				for name, wantData := range map[string][]byte{
					"docs/empty.txt": nil,
					"docs/alpha.txt": sampleA,
					"docs/beta.bin":  sampleB,
				} {
					e := byPath[name]
					rc, err := ar.OpenEntry(ctx, e.ID)
					if err != nil {
						t.Fatalf("OpenEntry(%s, %s, solid=%v): %v", codecID, name, solid, err)
					}
					got, err := io.ReadAll(rc)
					_ = rc.Close()
					if err != nil {
						t.Fatalf("ReadAll(%s, %s, solid=%v): %v", codecID, name, solid, err)
					}
					if !bytes.Equal(got, wantData) {
						t.Fatalf("(%s, solid=%v) %s payload mismatch: got=%dB want=%dB", codecID, solid, name, len(got), len(wantData))
					}
				}
			})
		}
	}
}

func TestSevenZipWriteEncryptedPayloadAndEncryptedHeaders(t *testing.T) {
	ctx := context.Background()
	secret := []byte("PackVector-Ultra-7z-Secret!#2026")
	payload := bytes.Repeat([]byte("Confidential-7z-Stream-Data\n"), 45)

	// 1. Header-encrypted + payload-encrypted Solid 7z
	var encAll bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &encAll, vfs.WriteOptions{
		CodecID:        "lzma2",
		Level:          5,
		Solid:          true,
		Encryption:     vfs.EncryptAES256,
		EncryptHeaders: true,
		Password:       secret,
	})
	if err != nil {
		t.Fatalf("Create header-encrypted 7z: %v", err)
	}
	w1, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "secret/keys.txt", Mode: 0o600})
	if err != nil {
		t.Fatalf("CreateEntry 1: %v", err)
	}
	_, _ = w1.Write(payload)
	_ = w1.Close()

	w2, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "secret/note.txt", Mode: 0o644})
	if err != nil {
		t.Fatalf("CreateEntry 2: %v", err)
	}
	_, _ = w2.Write([]byte("second secret entry"))
	_ = w2.Close()
	if err := aw.Close(); err != nil {
		t.Fatalf("Close header-encrypted 7z: %v", err)
	}

	raw := encAll.Bytes()
	// Opening without password MUST fail with ErrPasswordRequired.
	if _, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "enc_hdr.7z",
		Size: int64(len(raw)),
	}); err != vfs.ErrPasswordRequired {
		t.Fatalf("expected ErrPasswordRequired opening header-encrypted 7z without password, got %v", err)
	}

	// Wrong password MUST fail with ErrInvalidPassword.
	if _, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name:     "enc_hdr.7z",
		Size:     int64(len(raw)),
		Password: vfs.StaticPassword("wrong-pass"),
	}); err != vfs.ErrInvalidPassword {
		t.Fatalf("expected ErrInvalidPassword on wrong password, got %v", err)
	}

	// Correct password MUST succeed and decrypt cleanly.
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name:     "enc_hdr.7z",
		Size:     int64(len(raw)),
		Password: vfs.StaticPassword(string(secret)),
	})
	if err != nil {
		t.Fatalf("Open header-encrypted 7z with password: %v", err)
	}
	if !ar.Caps().HeaderEncrypted {
		t.Fatal("expected Caps().HeaderEncrypted=true")
	}
	for _, e := range ar.Entries() {
		rc, err := ar.OpenEntry(ctx, e.ID)
		if err != nil {
			t.Fatalf("OpenEntry(%s): %v", e.Path, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", e.Path, err)
		}
		if e.Path == "secret/keys.txt" && !bytes.Equal(got, payload) {
			t.Fatalf("decrypted payload mismatch")
		}
		if e.Path == "secret/note.txt" && string(got) != "second secret entry" {
			t.Fatalf("decrypted note mismatch: %q", string(got))
		}
	}
	_ = ar.Close()

	// 2. Payload-only encrypted non-solid 7z written directly to seekable file on disk.
	tmpPath := filepath.Join(t.TempDir(), "payload_only.7z")
	f, err := os.Create(tmpPath)
	if err != nil {
		t.Fatalf("os.Create: %v", err)
	}
	aw2, err := (Driver{}).Create(ctx, f, vfs.WriteOptions{
		CodecID:        "zstd",
		Level:          5,
		Solid:          false,
		Encryption:     vfs.EncryptAES256,
		EncryptHeaders: false,
		Password:       secret,
	})
	if err != nil {
		_ = f.Close()
		t.Fatalf("Create payload-encrypted 7z: %v", err)
	}
	ew, _ := aw2.CreateEntry(ctx, vfs.EntryHeader{Path: "visible_name.txt", Mode: 0o644})
	_, _ = ew.Write(payload)
	_ = ew.Close()
	if err := aw2.Close(); err != nil {
		_ = f.Close()
		t.Fatalf("Close payload-encrypted 7z: %v", err)
	}
	_ = f.Close()

	rf, err := os.Open(tmpPath)
	if err != nil {
		t.Fatalf("os.Open: %v", err)
	}
	defer rf.Close()
	st, _ := rf.Stat()

	// Filenames MUST be inspectable without password, while OpenEntry requires password.
	arNoPwd, err := (Driver{}).Open(ctx, rf, vfs.OpenOptions{Name: "payload_only.7z", Size: st.Size()})
	if err != nil {
		t.Fatalf("Open payload-only 7z without password: %v", err)
	}
	if len(arNoPwd.Entries()) != 1 || arNoPwd.Entries()[0].Path != "visible_name.txt" {
		t.Fatalf("expected visible filename metadata without header encryption: %+v", arNoPwd.Entries())
	}
	if _, err := arNoPwd.OpenEntry(ctx, 0); err == nil {
		t.Fatal("expected OpenEntry without password to fail on encrypted payload")
	}
	_ = arNoPwd.Close()

	arWithPwd, err := (Driver{}).Open(ctx, rf, vfs.OpenOptions{
		Name:     "payload_only.7z",
		Size:     st.Size(),
		Password: vfs.StaticPassword(string(secret)),
	})
	if err != nil {
		t.Fatalf("Open payload-only 7z with password: %v", err)
	}
	rc, err := arWithPwd.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry with password: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("decrypted seekable file payload mismatch")
	}
	_ = arWithPwd.Close()
}

func TestSevenZipWriteBatchParallelNonSolid(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{
		CodecID:     "lzma2",
		Level:       3,
		Concurrency: 4,
		Solid:       false,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	bw := aw.(vfs.BatchArchiveWriter)
	ch := make(chan vfs.BatchItem, 6)
	want := map[string]string{
		"a.txt": "alpha-batch-item-11111111",
		"b.txt": "beta-batch-item-22222222",
		"c.txt": "gamma-batch-item-33333333",
	}
	for name, body := range want {
		bodyCopy := body
		ch <- vfs.BatchItem{
			Header: vfs.EntryHeader{
				Path:             name,
				Mode:             0o644,
				UncompressedSize: int64(len(bodyCopy)),
			},
			Open: func(_ context.Context) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(bodyCopy)), nil
			},
		}
	}
	close(ch)

	var seenBytes int64
	if err := bw.WriteBatch(ctx, ch, func(rawDelta, _ int64) {
		seenBytes += rawDelta
	}); err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if seenBytes == 0 {
		t.Fatal("expected positive rawDelta telemetry in WriteBatch")
	}

	raw := buf.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "batch.7z",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()
	if len(ar.Entries()) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(ar.Entries()))
	}
	for _, e := range ar.Entries() {
		rc, err := ar.OpenEntry(ctx, e.ID)
		if err != nil {
			t.Fatalf("OpenEntry(%s): %v", e.Path, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", e.Path, err)
		}
		if string(got) != want[e.Path] {
			t.Fatalf("mismatch for %s: got=%q want=%q", e.Path, string(got), want[e.Path])
		}
	}
}
