// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cpio

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"testing"

	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildODCRecord(name string, mode uint32, payload []byte) []byte {
	nameBytes := append([]byte(name), 0)
	hdr := fmt.Sprintf("%s%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o",
		odcMagic,
		1,
		1,
		mode,
		1000,
		1000,
		1,
		0,
		1700000000,
		len(nameBytes),
		len(payload),
	)
	var buf bytes.Buffer
	buf.WriteString(hdr)
	buf.Write(nameBytes)
	buf.Write(payload)
	return buf.Bytes()
}

func TestCPIOODCMacOSPkgPayloadProbeAndOpen(t *testing.T) {
	ctx := context.Background()

	var odcRaw bytes.Buffer
	odcRaw.Write(buildODCRecord("./Applications", 0o040755, nil))
	odcRaw.Write(buildODCRecord("./Applications/App.txt", 0o100644, []byte("macOS pkg odc payload content!")))
	odcRaw.Write(buildODCRecord("./Applications/Link", 0o120777, []byte("App.txt")))
	odcRaw.Write(buildODCRecord(trailerName, 0, nil))

	// 1. Uncompressed odc random-access test.
	rawBytes := odcRaw.Bytes()
	r := bytes.NewReader(rawBytes)
	probe := vfs.BuildProbeContext("Payload", int64(len(rawBytes)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected odc magic probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "Payload", Size: int64(len(rawBytes))})
	if err != nil {
		t.Fatalf("Open odc CPIO: %v", err)
	}
	defer ar.Close()

	if ar.Caps().Topology != vfs.TopologyRandomAccess {
		t.Fatalf("expected TopologyRandomAccess for uncompressed CPIO, got %v", ar.Caps().Topology)
	}
	entries := ar.Entries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if entries[1].Path != "Applications/App.txt" || entries[2].LinkTarget != "App.txt" || !entries[2].IsSymlink() {
		t.Fatalf("unexpected odc entries: %+v", entries)
	}
	rc, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "macOS pkg odc payload content!" {
		t.Fatalf("odc content mismatch: %q", string(got))
	}

	// 2. Gzip-compressed extensionless "Payload" probed by stream peek (96 > rawstream 70).
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(rawBytes)
	_ = gw.Close()

	gzBytes := gzBuf.Bytes()
	gzReader := bytes.NewReader(gzBytes)
	gzProbe := vfs.BuildProbeContext("Payload", int64(len(gzBytes)), gzReader)
	if sc := (Driver{}).Probe(ctx, gzProbe); sc != 96 {
		t.Fatalf("expected compressed Payload stream-peek probe score 96, got %d", sc)
	}

	arGz, err := (Driver{}).Open(ctx, gzReader, vfs.OpenOptions{Name: "Payload", Size: int64(len(gzBytes))})
	if err != nil {
		t.Fatalf("Open compressed Payload: %v", err)
	}
	defer arGz.Close()
	rc2, err := arGz.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatalf("OpenEntry compressed: %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "macOS pkg odc payload content!" {
		t.Fatalf("compressed odc content mismatch: %q", string(got2))
	}
}

func TestCPIOConcatenatedInitramfsAndCompoundExtensions(t *testing.T) {
	ctx := context.Background()

	var part1 bytes.Buffer
	w1, err := (Driver{}).Create(ctx, &part1, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew1, _ := w1.CreateEntry(ctx, vfs.EntryHeader{Path: "kernel/x86/microcode/GenuineIntel.bin", Mode: 0o644})
	_, _ = ew1.Write([]byte("INTEL-UCODE-BLOB"))
	_ = ew1.Close()
	_ = w1.Close()

	var part2 bytes.Buffer
	w2, err := (Driver{}).Create(ctx, &part2, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew2, _ := w2.CreateEntry(ctx, vfs.EntryHeader{Path: "init", Mode: 0o755})
	_, _ = ew2.Write([]byte("#!/bin/sh\nexec /sbin/init\n"))
	_ = ew2.Close()
	ew3, _ := w2.CreateEntry(ctx, vfs.EntryHeader{Path: "bin/sh", Mode: fs.ModeSymlink | 0o777, LinkTarget: "busybox"})
	_ = ew3.Close()
	_ = w2.Close()

	// Concatenate part1 + 512-byte NUL alignment padding + part2 + trailing NUL padding.
	var initramfs bytes.Buffer
	initramfs.Write(part1.Bytes())
	if rem := initramfs.Len() % 512; rem != 0 {
		initramfs.Write(make([]byte, 512-rem))
	}
	initramfs.Write(part2.Bytes())
	initramfs.Write(make([]byte, 128))

	raw := initramfs.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "initrd.cpio",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open concatenated initramfs: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries across concatenated CPIO segments, got %d: %+v", len(entries), entries)
	}
	rcInit, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatalf("OpenEntry init: %v", err)
	}
	gotInit, _ := io.ReadAll(rcInit)
	_ = rcInit.Close()
	if string(gotInit) != "#!/bin/sh\nexec /sbin/init\n" {
		t.Fatalf("init content mismatch: %q", string(gotInit))
	}

	// Verify RPM-style compound extensions (.cpio.zstd, .cpio.gzip, .cpio.bzip2, .cpio.lzma, .cpio.pbzx).
	for _, name := range []string{"payload.cpio.zstd", "payload.cpio.gzip", "payload.cpio.bzip2", "payload.cpio.lzma", "payload.cpio.pbzx"} {
		if sc := (Driver{}).Probe(ctx, vfs.ProbeContext{Name: name}); sc < 90 {
			t.Fatalf("expected high probe score for %s, got %d", name, sc)
		}
	}
}
