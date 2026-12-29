// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ntfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], c)
	}
	return out
}

func buildMFTRecord(flags uint16, usn uint16, attrs ...[]byte) []byte {
	rec := make([]byte, 1024)
	copy(rec[0:4], "FILE")
	binary.LittleEndian.PutUint16(rec[4:6], 48)   // USA offset
	binary.LittleEndian.PutUint16(rec[6:8], 3)    // USA count (USN + 2 sectors)
	binary.LittleEndian.PutUint16(rec[20:22], 56) // firstAttrOff
	binary.LittleEndian.PutUint16(rec[22:24], flags)

	pos := 56
	for _, a := range attrs {
		copy(rec[pos:], a)
		pos += len(a)
	}
	binary.LittleEndian.PutUint32(rec[pos:pos+4], ntfsAttrEnd)

	// Apply USA protection: save original sector-end bytes into USA and stamp USN
	binary.LittleEndian.PutUint16(rec[48:50], usn)
	copy(rec[50:52], rec[510:512])
	copy(rec[52:54], rec[1022:1024])
	binary.LittleEndian.PutUint16(rec[510:512], usn)
	binary.LittleEndian.PutUint16(rec[1022:1024], usn)
	return rec
}

func buildResidentAttr(aType uint32, body []byte) []byte {
	aLen := ((24 + len(body) + 7) / 8) * 8
	buf := make([]byte, aLen)
	binary.LittleEndian.PutUint32(buf[0:4], aType)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(aLen))
	buf[8] = 0 // resident
	binary.LittleEndian.PutUint32(buf[16:20], uint32(len(body)))
	binary.LittleEndian.PutUint16(buf[20:22], 24)
	copy(buf[24:], body)
	return buf
}

func buildNonResidentDataAttr(realSize uint64, runList []byte) []byte {
	aLen := ((64 + len(runList) + 7) / 8) * 8
	buf := make([]byte, aLen)
	binary.LittleEndian.PutUint32(buf[0:4], ntfsAttrData)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(aLen))
	buf[8] = 1 // non-resident
	binary.LittleEndian.PutUint16(buf[32:34], 64)
	binary.LittleEndian.PutUint64(buf[48:56], realSize)
	binary.LittleEndian.PutUint64(buf[56:64], realSize)
	copy(buf[64:], runList)
	return buf
}

func buildFileNameBody(parentRef uint64, ns byte, name string) []byte {
	u := encodeUTF16LE(name)
	body := make([]byte, 66+len(u))
	binary.LittleEndian.PutUint64(body[0:8], parentRef)
	body[64] = byte(len(u) / 2)
	body[65] = ns
	copy(body[66:], u)
	return body
}

func TestNTFSResidentNonResidentSparseAndUSAFixup(t *testing.T) {
	// Build a minimal valid 64 KiB NTFS volume (sector=512, cluster=4096, 16 clusters).
	// Cluster 0: VBR boot sector
	// Cluster 2..6 (20 KiB = 20 MFT records of 1024B): $MFT
	//   - Record 0: $MFT ($DATA non-resident: 5 clusters at LCN 2)
	//   - Record 3: $Volume ($VOLUME_NAME = "PV_WIN_NTFS")
	//   - Record 5: Root "."
	//   - Record 16: Directory "docs" (parent=5)
	//   - Record 17: Resident file "docs/readme.txt" (parent=16)
	//   - Record 18: Non-resident file "big.bin" (parent=5): cluster 10 (raw) + 1 sparse zero cluster + cluster 11 (raw)
	const clusterSize = 4096
	img := make([]byte, 16*clusterSize)

	// VBR at Cluster 0
	copy(img[3:11], "NTFS    ")
	binary.LittleEndian.PutUint16(img[11:13], 512)
	img[13] = 8 // 8 * 512 = 4096B clusters
	binary.LittleEndian.PutUint64(img[40:48], 16*8)
	binary.LittleEndian.PutUint64(img[48:56], 2) // $MFT at LCN 2
	img[64] = 0xf6                               // int8(-10) -> 2^10 = 1024B MFT records

	writeRec := func(recNum int, rec []byte) {
		off := 2*clusterSize + recNum*1024
		copy(img[off:off+1024], rec)
	}

	// Record 0: $MFT -> 5 clusters at LCN 2 (header 0x11: 1B len=5, 1B off=2, end 0x00)
	writeRec(0, buildMFTRecord(0x0001, 0x0001,
		buildResidentAttr(ntfsAttrFileName, buildFileNameBody(5, 3, "$MFT")),
		buildNonResidentDataAttr(20*1024, []byte{0x11, 5, 2, 0x00}),
	))

	// Record 3: $Volume
	writeRec(3, buildMFTRecord(0x0001, 0x0002,
		buildResidentAttr(ntfsAttrFileName, buildFileNameBody(5, 3, "$Volume")),
		buildResidentAttr(0x60, encodeUTF16LE("PV_WIN_NTFS")),
	))

	// Record 5: Root directory
	writeRec(5, buildMFTRecord(0x0003, 0x0003,
		buildResidentAttr(ntfsAttrFileName, buildFileNameBody(5, 3, ".")),
	))

	// Record 16: Directory "docs"
	writeRec(16, buildMFTRecord(0x0003, 0x0004,
		buildResidentAttr(ntfsAttrFileName, buildFileNameBody(5, 1, "docs")),
	))

	// Record 17: Resident file "docs/readme.txt" (plus a DOS 8.3 short name to verify Win32 preference!)
	resPayload := []byte("PackVector Pure-Go NTFS Resident Stream OK!")
	writeRec(17, buildMFTRecord(0x0001, 0x0005,
		buildResidentAttr(ntfsAttrFileName, buildFileNameBody(16, 2, "README~1.TXT")),
		buildResidentAttr(ntfsAttrFileName, buildFileNameBody(16, 1, "readme.txt")),
		buildResidentAttr(ntfsAttrData, resPayload),
	))

	// Record 18: Non-resident file "big.bin" spanning LCN 10 + 1 sparse zero cluster + LCN 11 (total 8200 bytes -> 2 full + 8 bytes)
	copy(img[10*clusterSize:], "NTFS_CLUSTER10_HEAD")
	copy(img[11*clusterSize:], "NTFS_CLUSTER11_TAIL")
	// Runlist: (len=1, lcn=+10) | (len=1, sparse offSz=0) | (len=1, delta=+1 -> lcn=11) | 0x00
	runList := []byte{0x11, 1, 10, 0x01, 1, 0x11, 1, 1, 0x00}
	writeRec(18, buildMFTRecord(0x0001, 0x0006,
		buildResidentAttr(ntfsAttrFileName, buildFileNameBody(5, 1, "big.bin")),
		buildNonResidentDataAttr(2*clusterSize+19, runList),
	))

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("win11.ntfs", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected NTFS probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "win11.ntfs", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open NTFS: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_WIN_NTFS" {
		t.Fatalf("expected volume label PV_WIN_NTFS, got %q", ar.Comment())
	}

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}
	if _, ok := byPath["docs"]; !ok {
		t.Fatalf("missing docs dir: %+v", ar.Entries())
	}
	readmeEnt, ok := byPath["docs/readme.txt"]
	if !ok {
		t.Fatalf("missing docs/readme.txt (Win32 name preference failed): %+v", ar.Entries())
	}
	rc1, err := ar.OpenEntry(ctx, readmeEnt.ID)
	if err != nil {
		t.Fatal(err)
	}
	got1, _ := io.ReadAll(rc1)
	_ = rc1.Close()
	if !bytes.Equal(got1, resPayload) {
		t.Fatalf("resident payload mismatch: got %q", string(got1))
	}

	bigEnt, ok := byPath["big.bin"]
	if !ok {
		t.Fatalf("missing big.bin: %+v", ar.Entries())
	}
	rc2, err := ar.OpenEntry(ctx, bigEnt.ID)
	if err != nil {
		t.Fatal(err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if len(got2) != 2*clusterSize+19 {
		t.Fatalf("expected big.bin len %d, got %d", 2*clusterSize+19, len(got2))
	}
	if string(got2[:19]) != "NTFS_CLUSTER10_HEAD" {
		t.Fatalf("cluster 10 mismatch: %q", string(got2[:19]))
	}
	// Middle cluster [4096..8192) must be sparse zeros
	for i := clusterSize; i < 2*clusterSize; i++ {
		if got2[i] != 0 {
			t.Fatalf("expected zero in sparse NTFS run at %d, got 0x%02x", i, got2[i])
		}
	}
	if string(got2[2*clusterSize:2*clusterSize+19]) != "NTFS_CLUSTER11_TAIL" {
		t.Fatalf("cluster 11 mismatch: %q", string(got2[2*clusterSize:2*clusterSize+19]))
	}
}
