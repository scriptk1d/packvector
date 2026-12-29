// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package udf

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func stampUDFTag(sec []byte, tagID uint16, tagLoc uint32) {
	binary.LittleEndian.PutUint16(sec[0:2], tagID)
	binary.LittleEndian.PutUint16(sec[2:4], 2)
	binary.LittleEndian.PutUint16(sec[6:8], 1)
	binary.LittleEndian.PutUint32(sec[12:16], tagLoc)
	var sum byte
	for i := 0; i < 16; i++ {
		if i == 4 {
			continue
		}
		sum += sec[i]
	}
	sec[4] = sum
}

func encodeOSTACS0UTF16BE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, 1+len(u16)*2)
	out[0] = 16
	for i, v := range u16 {
		binary.BigEndian.PutUint16(out[1+i*2:3+i*2], v)
	}
	return out
}

func buildTestFID(chars uint8, name string, icbPart uint16, icbLBA, icbLen, tagLoc uint32) []byte {
	nameEnc := encodeOSTACS0UTF16BE(name)
	rawLen := ((38 + len(nameEnc)) + 3) &^ 3
	b := make([]byte, rawLen)
	b[18] = chars
	b[19] = byte(len(nameEnc))
	binary.LittleEndian.PutUint32(b[20:24], icbLen)
	binary.LittleEndian.PutUint32(b[24:28], icbLBA)
	binary.LittleEndian.PutUint16(b[28:30], icbPart)
	copy(b[38:], nameEnc)
	stampUDFTag(b, tagFileIdentifier, tagLoc)
	return b
}

func TestUDFImageAndHybridBridgePriority(t *testing.T) {
	const secSize = 2048
	const partStartLBA = 260
	img := make([]byte, 300*secSize)

	// Sector 16: ISO9660 PVD bridge stub ("CD001")
	pvd := img[16*secSize : 17*secSize]
	pvd[0] = 1
	copy(pvd[1:6], "CD001")
	pvd[6] = 1

	// Sectors 17..19: UDF Volume Recognition Sequence (BEA01, NSR03, TEA01)
	copy(img[17*secSize+1:17*secSize+6], "BEA01")
	copy(img[18*secSize+1:18*secSize+6], "NSR03")
	copy(img[19*secSize+1:19*secSize+6], "TEA01")

	// Sector 32..34: Main VDS (Partition Desc + Logical Vol Desc + Terminating Desc)
	pd := img[32*secSize : 33*secSize]
	binary.LittleEndian.PutUint16(pd[22:24], 0)              // PartitionNumber = 0
	binary.LittleEndian.PutUint32(pd[188:192], partStartLBA) // PartitionStartingLocation
	binary.LittleEndian.PutUint32(pd[192:196], 32)           // PartitionLength
	stampUDFTag(pd, tagPartitionDesc, 32)

	lvd := img[33*secSize : 34*secSize]
	copy(lvd[84:212], encodeOSTACS0UTF16BE("PV_UDF_DISC"))
	binary.LittleEndian.PutUint32(lvd[212:216], secSize) // LogicalBlockSize
	binary.LittleEndian.PutUint32(lvd[248:252], 512)     // Root FSD length
	binary.LittleEndian.PutUint32(lvd[252:256], 0)       // Root FSD LBA 0 inside partition
	binary.LittleEndian.PutUint16(lvd[256:258], 0)       // PartRef 0
	binary.LittleEndian.PutUint32(lvd[264:268], 6)       // MapTableLength
	binary.LittleEndian.PutUint32(lvd[268:272], 1)       // NumPartitionMaps
	lvd[440] = 1                                         // Type 1 Physical Map
	lvd[441] = 6
	binary.LittleEndian.PutUint16(lvd[444:446], 0)
	stampUDFTag(lvd, tagLogicalVolDesc, 33)

	td := img[34*secSize : 35*secSize]
	stampUDFTag(td, tagTerminatingDesc, 34)

	// Sector 256: Anchor Volume Descriptor Pointer (AVDP)
	avdp := img[256*secSize : 257*secSize]
	binary.LittleEndian.PutUint32(avdp[16:20], 3*secSize) // Main VDS len
	binary.LittleEndian.PutUint32(avdp[20:24], 32)        // Main VDS loc
	stampUDFTag(avdp, tagAnchorVolDescPtr, 256)

	// Partition Layout (relative LBAs from partStartLBA):
	// LBA 0: File Set Descriptor (RootICB -> LBA 1)
	fsd := img[(partStartLBA+0)*secSize : (partStartLBA+1)*secSize]
	binary.LittleEndian.PutUint32(fsd[400:404], secSize) // Root Dir ICB len
	binary.LittleEndian.PutUint32(fsd[404:408], 1)       // Root Dir ICB LBA 1
	stampUDFTag(fsd, tagFileSetDesc, 0)

	// LBA 1: Root Dir File Entry (inline FID list: docs dir -> LBA 2, readme.txt -> LBA 4)
	rootDirFIDs := append(
		buildTestFID(0x02, "docs", 0, 2, secSize, 1),
		buildTestFID(0x00, "hello.txt", 0, 4, secSize, 1)...,
	)
	rootFE := img[(partStartLBA+1)*secSize : (partStartLBA+2)*secSize]
	rootFE[27] = icbFileTypeDir
	binary.LittleEndian.PutUint16(rootFE[34:36], 3) // inline mode 3
	binary.LittleEndian.PutUint64(rootFE[56:64], uint64(len(rootDirFIDs)))
	binary.LittleEndian.PutUint32(rootFE[172:176], uint32(len(rootDirFIDs)))
	copy(rootFE[176:], rootDirFIDs)
	stampUDFTag(rootFE, tagFileEntry, 1)

	// LBA 2: docs/ Dir File Entry (inline FID: notes.bin -> LBA 3)
	docsFID := buildTestFID(0x00, "notes.bin", 0, 3, secSize, 2)
	docsFE := img[(partStartLBA+2)*secSize : (partStartLBA+3)*secSize]
	docsFE[27] = icbFileTypeDir
	binary.LittleEndian.PutUint16(docsFE[34:36], 3)
	binary.LittleEndian.PutUint64(docsFE[56:64], uint64(len(docsFID)))
	binary.LittleEndian.PutUint32(docsFE[172:176], uint32(len(docsFID)))
	copy(docsFE[176:], docsFID)
	stampUDFTag(docsFE, tagFileEntry, 2)

	// LBA 3: docs/notes.bin File Entry (extent at LBA 5)
	notesPayload := bytes.Repeat([]byte("UDF-EXTENT-PAYLOAD-DATA!"), 120) // 2880 bytes (2 blocks)
	notesFE := img[(partStartLBA+3)*secSize : (partStartLBA+4)*secSize]
	notesFE[27] = icbFileTypeFile
	binary.LittleEndian.PutUint16(notesFE[34:36], 0) // short_ad
	binary.LittleEndian.PutUint64(notesFE[56:64], uint64(len(notesPayload)))
	binary.LittleEndian.PutUint32(notesFE[172:176], 8) // 1 short_ad
	binary.LittleEndian.PutUint32(notesFE[176:180], uint32(len(notesPayload)))
	binary.LittleEndian.PutUint32(notesFE[180:184], 5) // LBA 5
	stampUDFTag(notesFE, tagFileEntry, 3)

	// LBA 4: hello.txt File Entry (inline resident payload)
	helloPayload := []byte("Inline UDF resident payload!")
	helloFE := img[(partStartLBA+4)*secSize : (partStartLBA+5)*secSize]
	helloFE[27] = icbFileTypeFile
	binary.LittleEndian.PutUint16(helloFE[34:36], 3) // inline mode 3
	binary.LittleEndian.PutUint64(helloFE[56:64], uint64(len(helloPayload)))
	binary.LittleEndian.PutUint32(helloFE[172:176], uint32(len(helloPayload)))
	copy(helloFE[176:], helloPayload)
	stampUDFTag(helloFE, tagFileEntry, 4)

	// LBA 5..6: Extent data for docs/notes.bin
	copy(img[(partStartLBA+5)*secSize:], notesPayload)

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("windows.iso", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc <= 100 {
		t.Fatalf("expected UDF probe score > 100 to beat ISO bridge stub, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "windows.iso", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open UDF: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_UDF_DISC" {
		t.Fatalf("expected comment PV_UDF_DISC, got %q", ar.Comment())
	}

	entries := ar.Entries()
	gotMap := make(map[string][]byte)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		rc, err := ar.OpenEntry(ctx, e.ID)
		if err != nil {
			t.Fatalf("OpenEntry(%s): %v", e.Path, err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", e.Path, err)
		}
		gotMap[e.Path] = b
	}
	if !bytes.Equal(gotMap["hello.txt"], helloPayload) {
		t.Fatalf("hello.txt mismatch: got %q, want %q", gotMap["hello.txt"], helloPayload)
	}
	if !bytes.Equal(gotMap["docs/notes.bin"], notesPayload) {
		t.Fatalf("docs/notes.bin mismatch: got %d bytes, want %d", len(gotMap["docs/notes.bin"]), len(notesPayload))
	}
}
