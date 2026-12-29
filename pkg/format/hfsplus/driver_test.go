// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package hfsplus

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func putHFSString(dst []byte, s string) int {
	u16 := utf16.Encode([]rune(s))
	binary.BigEndian.PutUint16(dst[0:2], uint16(len(u16)))
	for i, v := range u16 {
		binary.BigEndian.PutUint16(dst[2+i*2:4+i*2], v)
	}
	return 2 + len(u16)*2
}

func TestHFSPlusVolumeAndAPMPartitionMount(t *testing.T) {
	const blkSize = 4096
	const nodeSize = 4096
	const partOff = 2048 // 4 sectors in, wrapped in Apple Partition Map (APM)
	vol := make([]byte, 12*blkSize)

	// Volume Header at +1024
	vh := vol[1024:1536]
	binary.BigEndian.PutUint16(vh[0:2], hfsPlusSig)
	binary.BigEndian.PutUint16(vh[2:4], 4) // HFS+ version 4
	binary.BigEndian.PutUint32(vh[40:44], blkSize)

	// Catalog file: 2 nodes (Node 0 Header, Node 1 Leaf) at allocation block 2 (2 blocks)
	binary.BigEndian.PutUint64(vh[272:280], 2*nodeSize)
	binary.BigEndian.PutUint32(vh[284:288], 2)
	binary.BigEndian.PutUint32(vh[288:292], 2) // startBlock 2
	binary.BigEndian.PutUint32(vh[292:296], 2) // blockCount 2

	// Catalog Node 0 (Header Node)
	cat0 := vol[2*blkSize : 3*blkSize]
	cat0[8] = 1 // kBTHeaderNode
	binary.BigEndian.PutUint16(cat0[10:12], 1)
	// Header Record starts at +14:
	binary.BigEndian.PutUint32(cat0[14+24:14+28], 1)        // firstLeafNode = 1
	binary.BigEndian.PutUint32(cat0[14+28:14+32], 2)        // totalNodes = 2
	binary.BigEndian.PutUint16(cat0[14+32:14+34], nodeSize) // nodeSize

	// Catalog Node 1 (Leaf Node)
	cat1 := vol[3*blkSize : 4*blkSize]
	cat1[8] = 0xff // -1 = kBTLeafNode
	binary.BigEndian.PutUint16(cat1[10:12], 3)

	pos := 14
	var recOffsets []int

	// Record 0: Folder "Applications" (parent=2, cnid=16)
	recOffsets = append(recOffsets, pos)
	keyStrLen := putHFSString(cat1[pos+6:], "Applications")
	keyLen := 4 + keyStrLen
	binary.BigEndian.PutUint16(cat1[pos:pos+2], uint16(keyLen))
	binary.BigEndian.PutUint32(cat1[pos+2:pos+6], hfsRootCNID)
	dataOff := pos + 2 + keyLen
	if dataOff%2 != 0 {
		dataOff++
	}
	binary.BigEndian.PutUint16(cat1[dataOff:dataOff+2], recFolder)
	binary.BigEndian.PutUint32(cat1[dataOff+8:dataOff+12], 16) // CNID 16
	binary.BigEndian.PutUint16(cat1[dataOff+44:dataOff+46], 0o040755)
	pos = dataOff + 88

	// Record 1: File "Info.plist" inside "Applications" (parent=16, cnid=17) -> block 5
	plistData := []byte("<?xml version=\"1.0\"?><plist><dict><key>CFBundleName</key><string>PackVector</string></dict></plist>")
	recOffsets = append(recOffsets, pos)
	keyStrLen = putHFSString(cat1[pos+6:], "Info.plist")
	keyLen = 4 + keyStrLen
	binary.BigEndian.PutUint16(cat1[pos:pos+2], uint16(keyLen))
	binary.BigEndian.PutUint32(cat1[pos+2:pos+6], 16)
	dataOff = pos + 2 + keyLen
	if dataOff%2 != 0 {
		dataOff++
	}
	binary.BigEndian.PutUint16(cat1[dataOff:dataOff+2], recFile)
	binary.BigEndian.PutUint32(cat1[dataOff+8:dataOff+12], 17)
	binary.BigEndian.PutUint16(cat1[dataOff+44:dataOff+46], 0o100644)
	// dataFork at +88
	binary.BigEndian.PutUint64(cat1[dataOff+88:dataOff+96], uint64(len(plistData)))
	binary.BigEndian.PutUint32(cat1[dataOff+100:dataOff+104], 1)
	binary.BigEndian.PutUint32(cat1[dataOff+104:dataOff+108], 5) // startBlock 5
	binary.BigEndian.PutUint32(cat1[dataOff+108:dataOff+112], 1) // blockCount 1
	pos = dataOff + 248

	// Record 2: Root File "README.txt" (parent=2, cnid=18) -> block 6
	readmeData := []byte("Hello from PackVector HFS+ driver!")
	recOffsets = append(recOffsets, pos)
	keyStrLen = putHFSString(cat1[pos+6:], "README.txt")
	keyLen = 4 + keyStrLen
	binary.BigEndian.PutUint16(cat1[pos:pos+2], uint16(keyLen))
	binary.BigEndian.PutUint32(cat1[pos+2:pos+6], hfsRootCNID)
	dataOff = pos + 2 + keyLen
	if dataOff%2 != 0 {
		dataOff++
	}
	binary.BigEndian.PutUint16(cat1[dataOff:dataOff+2], recFile)
	binary.BigEndian.PutUint32(cat1[dataOff+8:dataOff+12], 18)
	binary.BigEndian.PutUint16(cat1[dataOff+44:dataOff+46], 0o100644)
	binary.BigEndian.PutUint64(cat1[dataOff+88:dataOff+96], uint64(len(readmeData)))
	binary.BigEndian.PutUint32(cat1[dataOff+100:dataOff+104], 1)
	binary.BigEndian.PutUint32(cat1[dataOff+104:dataOff+108], 6) // startBlock 6
	binary.BigEndian.PutUint32(cat1[dataOff+108:dataOff+112], 1) // blockCount 1

	for i, off := range recOffsets {
		binary.BigEndian.PutUint16(cat1[nodeSize-2*(i+1):nodeSize-2*i], uint16(off))
	}

	// Copy file payloads at blocks 5 and 6
	copy(vol[5*blkSize:], plistData)
	copy(vol[6*blkSize:], readmeData)

	// Wrap inside an Apple Partition Map (APM) disk image (partOff = 2048 = LBA 4)
	disk := make([]byte, partOff+len(vol))
	copy(disk[partOff:], vol)
	apm := disk[512 : 512+512]
	binary.BigEndian.PutUint16(apm[0:2], 0x504d) // "PM"
	binary.BigEndian.PutUint32(apm[4:8], 1)
	binary.BigEndian.PutUint32(apm[8:12], uint32(partOff/512))
	binary.BigEndian.PutUint32(apm[12:16], uint32(len(vol)/512))
	copy(apm[48:], "Apple_HFS")

	ctx := context.Background()
	r := bytes.NewReader(disk)
	probe := vfs.BuildProbeContext("app.dmg", int64(len(disk)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc < 95 {
		t.Fatalf("expected HFS+ probe score >= 95 on APM disk, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "app.dmg", Size: int64(len(disk))})
	if err != nil {
		t.Fatalf("Open HFS+: %v", err)
	}
	defer ar.Close()

	gotMap := make(map[string][]byte)
	for _, e := range ar.Entries() {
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
	if !bytes.Equal(gotMap["Applications/Info.plist"], plistData) {
		t.Fatalf("Applications/Info.plist mismatch: got %q, want %q", gotMap["Applications/Info.plist"], plistData)
	}
	if !bytes.Equal(gotMap["README.txt"], readmeData) {
		t.Fatalf("README.txt mismatch: got %q, want %q", gotMap["README.txt"], readmeData)
	}
}
