// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cab

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/klauspost/compress/flate"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildTestMSZIPCAB(t *testing.T, files []struct{ name, body string }) []byte {
	t.Helper()
	var solid bytes.Buffer
	type meta struct {
		name string
		off  uint32
		size uint32
	}
	metas := make([]meta, len(files))
	for i, f := range files {
		metas[i] = meta{name: f.name, off: uint32(solid.Len()), size: uint32(len(f.body))}
		solid.WriteString(f.body)
	}

	// Compress the entire folder into 1 MSZIP block ("CK" + raw deflate).
	var compBuf bytes.Buffer
	compBuf.WriteString("CK")
	fw, err := flate.NewWriter(&compBuf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(solid.Bytes())
	_ = fw.Close()

	// Layout: CFHEADER (36) + 1 CFFOLDER (8) + CFFILEs + 1 CFDATA (8 + len(compBuf))
	var filesBuf bytes.Buffer
	for _, m := range metas {
		var fe [16]byte
		binary.LittleEndian.PutUint32(fe[0:4], m.size)
		binary.LittleEndian.PutUint32(fe[4:8], m.off)
		binary.LittleEndian.PutUint16(fe[8:10], 0) // folder 0
		binary.LittleEndian.PutUint16(fe[10:12], (46<<9)|(12<<5)|28)
		binary.LittleEndian.PutUint16(fe[14:16], attribUTF8)
		filesBuf.Write(fe[:])
		filesBuf.WriteString(m.name)
		filesBuf.WriteByte(0)
	}

	coffFiles := uint32(36 + 8)
	coffData := coffFiles + uint32(filesBuf.Len())
	totalSize := coffData + 8 + uint32(compBuf.Len())

	var out bytes.Buffer
	var hdr [36]byte
	copy(hdr[0:4], "MSCF")
	binary.LittleEndian.PutUint32(hdr[8:12], totalSize)
	binary.LittleEndian.PutUint32(hdr[16:20], coffFiles)
	hdr[24] = 3
	hdr[25] = 1
	binary.LittleEndian.PutUint16(hdr[26:28], 1) // 1 folder
	binary.LittleEndian.PutUint16(hdr[28:30], uint16(len(files)))
	out.Write(hdr[:])

	var folder [8]byte
	binary.LittleEndian.PutUint32(folder[0:4], coffData)
	binary.LittleEndian.PutUint16(folder[4:6], 1) // 1 CFDATA block
	binary.LittleEndian.PutUint16(folder[6:8], compMSZIP)
	out.Write(folder[:])

	out.Write(filesBuf.Bytes())

	var dh [8]byte
	binary.LittleEndian.PutUint16(dh[4:6], uint16(compBuf.Len()))
	binary.LittleEndian.PutUint16(dh[6:8], uint16(solid.Len()))
	out.Write(dh[:])
	out.Write(compBuf.Bytes())

	return out.Bytes()
}

func TestCABMSZIPProbeOpenAndExtract(t *testing.T) {
	items := []struct{ name, body string }{
		{"drivers\\net.inf", "[Version]\nSignature=\"$Windows NT$\"\nProvider=PackVector\n"},
		{"readme.txt", "Pure-Go MSZIP Cabinet Extraction Verified!"},
	}
	raw := buildTestMSZIPCAB(t, items)

	ctx := context.Background()
	r := bytes.NewReader(raw)
	probe := vfs.BuildProbeContext("update.cab", int64(len(raw)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected CAB probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "update.cab", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open CAB: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].Path != "drivers/net.inf" || entries[1].Path != "readme.txt" {
		t.Fatalf("unexpected paths: %+v", entries)
	}

	for i, want := range items {
		rc, err := ar.OpenEntry(ctx, vfs.EntryID(i))
		if err != nil {
			t.Fatalf("OpenEntry %d: %v", i, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll %d: %v", i, err)
		}
		if string(got) != want.body {
			t.Fatalf("entry %d mismatch: got %q want %q", i, string(got), want.body)
		}
	}
}
