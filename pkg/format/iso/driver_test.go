// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package iso

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildDirRec(name []byte, lba, size uint32, isDir bool, su []byte) []byte {
	recLen := 33 + len(name)
	if len(name)%2 == 0 {
		recLen++
	}
	recLen += len(su)
	if recLen%2 == 1 {
		recLen++
	}
	b := make([]byte, recLen)
	b[0] = byte(recLen)
	binary.LittleEndian.PutUint32(b[2:6], lba)
	binary.BigEndian.PutUint32(b[6:10], lba)
	binary.LittleEndian.PutUint32(b[10:14], size)
	binary.BigEndian.PutUint32(b[14:18], size)
	b[18] = 126 // 2026
	b[19] = 12
	b[20] = 28
	if isDir {
		b[25] = 0x02
	}
	b[32] = byte(len(name))
	copy(b[33:], name)
	suOff := 33 + len(name)
	if len(name)%2 == 0 {
		suOff++
	}
	copy(b[suOff:], su)
	return b
}

func encodeUCS2BE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.BigEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func TestISO9660JolietAndRockRidge(t *testing.T) {
	// Construct a minimal valid 22-sector ISO 9660 image with PVD + Joliet SVD + file payload.
	const sectorSize = 2048
	img := make([]byte, 24*sectorSize)

	payload := []byte("PackVector ISO 9660 Pure-Go Random Access Payload!")
	copy(img[21*sectorSize:], payload)

	// Sector 19: PVD root directory (with Rock Ridge NM + PX)
	var pvdRoot bytes.Buffer
	pvdRoot.Write(buildDirRec([]byte{0x00}, 19, sectorSize, true, nil))
	pvdRoot.Write(buildDirRec([]byte{0x01}, 19, sectorSize, true, nil))
	// Rock Ridge NM field for "Long_File_Name.txt"
	rrName := "Long_File_Name.txt"
	nm := append([]byte{'N', 'M', byte(5 + len(rrName)), 1, 0}, []byte(rrName)...)
	pvdRoot.Write(buildDirRec([]byte("LONG_FIL.TXT;1"), 21, uint32(len(payload)), false, nm))
	copy(img[19*sectorSize:], pvdRoot.Bytes())

	// Sector 20: Joliet root directory
	var jolietRoot bytes.Buffer
	jolietRoot.Write(buildDirRec([]byte{0x00}, 20, sectorSize, true, nil))
	jolietRoot.Write(buildDirRec([]byte{0x01}, 20, sectorSize, true, nil))
	jolietRoot.Write(buildDirRec(encodeUCS2BE("Joliet_Unicode_File.txt;1"), 21, uint32(len(payload)), false, nil))
	copy(img[20*sectorSize:], jolietRoot.Bytes())

	// Sector 16: PVD
	pvd := img[16*sectorSize : 17*sectorSize]
	pvd[0] = 1
	copy(pvd[1:6], "CD001")
	pvd[6] = 1
	copy(pvd[40:72], "PACKVECTOR_ISO_TEST")
	binary.LittleEndian.PutUint16(pvd[128:130], sectorSize)
	copy(pvd[156:], buildDirRec([]byte{0x00}, 19, uint32(pvdRoot.Len()), true, nil))

	// Sector 17: Joliet SVD
	svd := img[17*sectorSize : 18*sectorSize]
	svd[0] = 2
	copy(svd[1:6], "CD001")
	svd[6] = 1
	copy(svd[88:91], "%/E")
	binary.LittleEndian.PutUint16(svd[128:130], sectorSize)
	copy(svd[156:], buildDirRec([]byte{0x00}, 20, uint32(jolietRoot.Len()), true, nil))

	// Sector 18: Terminator
	term := img[18*sectorSize : 19*sectorSize]
	term[0] = 255
	copy(term[1:6], "CD001")
	term[6] = 1

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("disk.iso", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected ISO probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "disk.iso", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open ISO: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PACKVECTOR_ISO_TEST" {
		t.Fatalf("unexpected volume label %q", ar.Comment())
	}
	entries := ar.Entries()
	if len(entries) != 1 || entries[0].Path != "Long_File_Name.txt" {
		t.Fatalf("expected Rock Ridge filename Long_File_Name.txt, got %+v", entries)
	}
	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q", string(got))
	}

	// Now clear Rock Ridge NM from sector 19 so Joliet SVD takes over!
	var plainPVD bytes.Buffer
	plainPVD.Write(buildDirRec([]byte{0x00}, 19, sectorSize, true, nil))
	plainPVD.Write(buildDirRec([]byte{0x01}, 19, sectorSize, true, nil))
	plainPVD.Write(buildDirRec([]byte("SHORT.TXT;1"), 21, uint32(len(payload)), false, nil))
	clear(img[19*sectorSize : 20*sectorSize])
	copy(img[19*sectorSize:], plainPVD.Bytes())

	ar2, err := (Driver{}).Open(ctx, bytes.NewReader(img), vfs.OpenOptions{Name: "disk.iso", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open Joliet ISO: %v", err)
	}
	defer ar2.Close()
	if len(ar2.Entries()) != 1 || ar2.Entries()[0].Path != "Joliet_Unicode_File.txt" {
		t.Fatalf("expected Joliet filename Joliet_Unicode_File.txt, got %+v", ar2.Entries())
	}
}
