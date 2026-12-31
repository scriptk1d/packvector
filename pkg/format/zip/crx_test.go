// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildTestZIP(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := (Driver{}).Create(context.Background(), &buf, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	payload := []byte(`{"manifest_version":3,"name":"PackVector Test Extension","version":"1.0.0"}`)
	ew, err := w.CreateEntry(context.Background(), vfs.EntryHeader{
		Path:             "manifest.json",
		UncompressedSize: int64(len(payload)),
		Mode:             0o644,
	})
	if err != nil {
		t.Fatalf("create entry: %v", err)
	}
	if _, err := ew.Write(payload); err != nil {
		t.Fatalf("write entry: %v", err)
	}
	if err := ew.Close(); err != nil {
		t.Fatalf("close entry: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func wrapCRX2(zipData []byte, pubKey, sig []byte) []byte {
	var out bytes.Buffer
	out.WriteString("Cr24")
	var hdr [12]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 2)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(pubKey)))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(sig)))
	out.Write(hdr[:])
	out.Write(pubKey)
	out.Write(sig)
	out.Write(zipData)
	return out.Bytes()
}

func wrapCRX3(zipData []byte, protoHeader []byte) []byte {
	var out bytes.Buffer
	out.WriteString("Cr24")
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 3)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(protoHeader)))
	out.Write(hdr[:])
	out.Write(protoHeader)
	out.Write(zipData)
	return out.Bytes()
}

func TestCRX2AndCRX3OpenAndExtract(t *testing.T) {
	zipData := buildTestZIP(t)
	cases := []struct {
		name string
		data []byte
	}{
		{
			name: "crx2",
			data: wrapCRX2(zipData, bytes.Repeat([]byte{0x30}, 162), bytes.Repeat([]byte{0xAB}, 128)),
		},
		{
			name: "crx3",
			data: wrapCRX3(zipData, bytes.Repeat([]byte{0x0A, 0x01, 0xFF}, 40)),
		},
	}

	drv := Driver{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdrLen := min(len(tc.data), 64)
			score := drv.Probe(context.Background(), vfs.ProbeContext{
				Name:   "extension.crx",
				Header: tc.data[:hdrLen],
				Size:   int64(len(tc.data)),
				Source: bytes.NewReader(tc.data),
			})
			if score < 95 {
				t.Fatalf("expected high probe score for %s, got %d", tc.name, score)
			}

			ar, err := drv.Open(context.Background(), bytes.NewReader(tc.data), vfs.OpenOptions{
				Size: int64(len(tc.data)),
			})
			if err != nil {
				t.Fatalf("open %s: %v", tc.name, err)
			}
			defer ar.Close()

			entries := ar.Entries()
			if len(entries) != 1 || entries[0].Path != "manifest.json" {
				t.Fatalf("unexpected entries: %+v", entries)
			}
			rc, err := ar.OpenEntry(context.Background(), entries[0].ID)
			if err != nil {
				t.Fatalf("open entry: %v", err)
			}
			defer rc.Close()
			got, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read entry: %v", err)
			}
			if !bytes.Contains(got, []byte("PackVector Test Extension")) {
				t.Fatalf("unexpected manifest content: %q", string(got))
			}
		})
	}
}

func TestCRXCorruptHeadersRejected(t *testing.T) {
	drv := Driver{}
	badCases := []struct {
		name string
		data []byte
	}{
		{
			name: "unsupported_version",
			data: append([]byte{'C', 'r', '2', '4', 99, 0, 0, 0, 0, 0, 0, 0}, make([]byte, 32)...),
		},
		{
			name: "crx3_header_overflow",
			data: []byte{'C', 'r', '2', '4', 3, 0, 0, 0, 0xFF, 0xFF, 0x00, 0x00, 1, 2, 3, 4},
		},
		{
			name: "crx2_truncated",
			data: []byte{'C', 'r', '2', '4', 2, 0, 0, 0, 10, 0, 0, 0},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := drv.Open(context.Background(), bytes.NewReader(tc.data), vfs.OpenOptions{
				Size: int64(len(tc.data)),
			}); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
