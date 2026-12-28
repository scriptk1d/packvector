// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func putUTF16Name(dst []byte, s string) {
	u16 := utf16.Encode([]rune(s))
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(dst[i*2:(i+1)*2], v)
	}
	binary.LittleEndian.PutUint16(dst[len(u16)*2:(len(u16)+1)*2], 0)
	binary.LittleEndian.PutUint16(dst[64:66], uint16((len(u16)+1)*2))
}

func TestCFBFProbeOpenAndReadStreams(t *testing.T) {
	// Minimal valid v3 CFBF container (512-byte sectors):
	// Header (512B) + Sector 0 (FAT) + Sector 1 (Directory) + Sector 2..10 (Stream >= 4096B)
	const sectSize = 512
	payload := bytes.Repeat([]byte("MSI-OLE2-PACKVECTOR-STREAM-PAYLOAD!\n"), 130) // 4680 bytes (10 sectors)
	numDataSects := (len(payload) + sectSize - 1) / sectSize

	img := make([]byte, (1+2+numDataSects)*sectSize)

	// Header
	copy(img[0:8], cfbMagic)
	binary.LittleEndian.PutUint16(img[24:26], 0x003e) // minor
	binary.LittleEndian.PutUint16(img[26:28], 3)      // major v3
	binary.LittleEndian.PutUint16(img[28:30], 0xfffe) // byte order
	binary.LittleEndian.PutUint16(img[30:32], 9)      // 2^9 = 512B sectors
	binary.LittleEndian.PutUint16(img[32:34], 6)      // 2^6 = 64B mini sectors
	binary.LittleEndian.PutUint32(img[44:48], 1)      // 1 FAT sector
	binary.LittleEndian.PutUint32(img[48:52], 1)      // dir starts at sector 1
	binary.LittleEndian.PutUint32(img[56:60], 4096)   // mini cutoff
	binary.LittleEndian.PutUint32(img[60:64], endOfChain)
	binary.LittleEndian.PutUint32(img[68:72], endOfChain)
	// DIFAT[0] = sector 0, rest FREE
	binary.LittleEndian.PutUint32(img[76:80], 0)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(img[76+i*4:76+(i+1)*4], freeSect)
	}

	// Sector 0: FAT
	fat := img[512 : 512+sectSize]
	for i := range sectSize / 4 {
		binary.LittleEndian.PutUint32(fat[i*4:(i+1)*4], freeSect)
	}
	binary.LittleEndian.PutUint32(fat[0:4], fatSect)    // sector 0 = FAT
	binary.LittleEndian.PutUint32(fat[4:8], endOfChain) // sector 1 = Directory
	for i := range numDataSects {
		sect := 2 + i
		next := endOfChain
		if i+1 < numDataSects {
			next = uint32(sect + 1)
		}
		binary.LittleEndian.PutUint32(fat[sect*4:(sect+1)*4], next)
	}

	// Sector 1: Directory (Entry 0 = Root Entry, Entry 1 = "SummaryInformation" stream)
	dir := img[512+sectSize : 512+2*sectSize]
	// Entry 0: Root Entry
	putUTF16Name(dir[0:128], "Root Entry")
	dir[66] = dirTypeRoot
	binary.LittleEndian.PutUint32(dir[68:72], noStream)
	binary.LittleEndian.PutUint32(dir[72:76], noStream)
	binary.LittleEndian.PutUint32(dir[76:80], 1) // child = Entry 1
	binary.LittleEndian.PutUint32(dir[116:120], endOfChain)

	// Entry 1: Stream "\x05SummaryInformation"
	e1 := dir[128:256]
	putUTF16Name(e1, "\x05SummaryInformation")
	e1[66] = dirTypeStream
	binary.LittleEndian.PutUint32(e1[68:72], noStream)
	binary.LittleEndian.PutUint32(e1[72:76], noStream)
	binary.LittleEndian.PutUint32(e1[76:80], noStream)
	binary.LittleEndian.PutUint32(e1[116:120], 2) // starts at sector 2
	binary.LittleEndian.PutUint32(e1[120:124], uint32(len(payload)))

	// Sectors 2..: Payload
	copy(img[512+2*sectSize:], payload)

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("setup.msi", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected CFB probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "setup.msi", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open CFB: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 1 || entries[0].Path != "SummaryInformation" {
		t.Fatalf("expected SummaryInformation stream, got %+v", entries)
	}

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("CFB payload mismatch: got %d bytes want %d", len(got), len(payload))
	}
}
