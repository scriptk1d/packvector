// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestOpenSalvageTruncatedZipWithoutEOCD(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	w, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{Level: 3})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	files := map[string]string{
		"alpha.txt":     "hello salvaged world from packvector!",
		"dir/beta.json": `{"status":"recovered","simd":true}`,
	}
	for name, body := range files {
		ew, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: name, Mode: 0o644, UncompressedSize: int64(len(body))})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		if _, err := ew.Write([]byte(body)); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("Close entry %s: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw := buf.Bytes()
	// Chop off the entire Central Directory + EOCD at the tail (keep only Local Headers + payloads).
	cdIdx := bytes.Index(raw, []byte{'P', 'K', 0x01, 0x02})
	if cdIdx <= 30 {
		t.Fatalf("expected central directory signature in zip")
	}
	truncated := raw[:cdIdx]

	// Normal open must fail because EOCD is gone.
	if _, err := (Driver{}).Open(ctx, bytes.NewReader(truncated), vfs.OpenOptions{
		Name: "broken.zip",
		Size: int64(len(truncated)),
	}); err == nil {
		t.Fatalf("expected standard open to fail without EOCD")
	}

	// Salvage open must recover both entries cleanly!
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(truncated), vfs.OpenOptions{
		Name:    "broken.zip",
		Size:    int64(len(truncated)),
		Salvage: true,
	})
	if err != nil {
		t.Fatalf("Salvage open failed: %v", err)
	}
	defer ar.Close()

	if len(ar.Entries()) != 2 {
		t.Fatalf("expected 2 salvaged entries, got %d", len(ar.Entries()))
	}
	for _, e := range ar.Entries() {
		rc, err := ar.OpenEntry(ctx, e.ID)
		if err != nil {
			t.Fatalf("OpenEntry %s: %v", e.Path, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll %s: %v", e.Path, err)
		}
		if want := files[e.Path]; string(got) != want {
			t.Fatalf("entry %s mismatch: got %q want %q", e.Path, string(got), want)
		}
	}
}

func BenchmarkAES256Encrypt4MiB(b *testing.B) {
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	pwd := []byte("PackVectorBench!")
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for range b.N {
		if _, err := encryptWinZipAESPayload(payload, pwd, AES256); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWinZipCTR4MiB(b *testing.B) {
	key := make([]byte, 32)
	ctr, _ := newWinZipCTR(key)
	buf := make([]byte, 4<<20)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for range b.N {
		ctr.XORKeyStream(buf, buf)
	}
}
