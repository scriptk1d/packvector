// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xar

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestXARProbeOpenAndRead(t *testing.T) {
	payload1 := []byte("PackVector XAR / macOS .pkg Pure-Go Payload!")
	var comp1 bytes.Buffer
	zw1 := zlib.NewWriter(&comp1)
	_, _ = zw1.Write(payload1)
	_ = zw1.Close()

	payload2 := []byte(`{"installer":"packvector"}`)
	heap := append(bytes.Clone(comp1.Bytes()), payload2...)

	tocStr := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<xar><toc>
  <file id="1">
    <name>Distribution</name>
    <type>file</type>
    <mode>0644</mode>
    <mtime>2026-12-28T10:00:00Z</mtime>
    <data>
      <length>%d</length>
      <offset>0</offset>
      <size>%d</size>
      <encoding style="application/x-gzip"/>
    </data>
  </file>
  <file id="2">
    <name>App.pkg</name>
    <type>directory</type>
    <mode>0755</mode>
    <file id="3">
      <name>PackageInfo.json</name>
      <type>file</type>
      <mode>0644</mode>
      <data>
        <length>%d</length>
        <offset>%d</offset>
        <size>%d</size>
        <encoding style="application/octet-stream"/>
      </data>
    </file>
  </file>
</toc></xar>`, comp1.Len(), len(payload1), len(payload2), comp1.Len(), len(payload2))

	var tocComp bytes.Buffer
	zt := zlib.NewWriter(&tocComp)
	_, _ = zt.Write([]byte(tocStr))
	_ = zt.Close()

	var hdr [xarHeaderMinLen]byte
	copy(hdr[0:4], "xar!")
	binary.BigEndian.PutUint16(hdr[4:6], xarHeaderMinLen)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(tocComp.Len()))
	binary.BigEndian.PutUint64(hdr[16:24], uint64(len(tocStr)))
	binary.BigEndian.PutUint32(hdr[24:28], 1)

	var raw bytes.Buffer
	raw.Write(hdr[:])
	raw.Write(tocComp.Bytes())
	raw.Write(heap)

	ctx := context.Background()
	r := bytes.NewReader(raw.Bytes())
	probe := vfs.BuildProbeContext("installer.pkg", int64(raw.Len()), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected XAR probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "installer.pkg", Size: int64(raw.Len())})
	if err != nil {
		t.Fatalf("Open XAR: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Path != "Distribution" || entries[1].Path != "App.pkg/" || entries[2].Path != "App.pkg/PackageInfo.json" {
		t.Fatalf("unexpected paths: %+v", entries)
	}

	rc0, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got0, _ := io.ReadAll(rc0)
	_ = rc0.Close()
	if !bytes.Equal(got0, payload1) {
		t.Fatalf("entry 0 mismatch: got %q", string(got0))
	}

	rc2, err := ar.OpenEntry(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if !bytes.Equal(got2, payload2) {
		t.Fatalf("entry 2 mismatch: got %q", string(got2))
	}
}
