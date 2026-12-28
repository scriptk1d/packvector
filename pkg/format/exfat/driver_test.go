// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package exfat

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func putUTF16LE(dst []byte, s string) {
	u := utf16.Encode([]rune(s))
	for i, c := range u {
		if i*2+2 > len(dst) {
			break
		}
		binary.LittleEndian.PutUint16(dst[i*2:i*2+2], c)
	}
}

func TestExFATContiguousAndFragmentedFATChain(t *testing.T) {
	// Build a minimal valid 64 KiB exFAT volume (bps=512, clusterSize=4096):
	// Sector 0: Boot Sector (FAT at sector 24, length 8 sectors; Heap at sector 32)
	// Cluster 2 (offset 32*512 = 16384): Root directory
	// Cluster 3..4: Contiguous NoFatChain file "video.bin" (5000 bytes)
	// Cluster 5 & Cluster 7 (fragmented via FAT: 5 -> 7 -> 0xFFFFFFFF): "frag.txt" (4200 bytes)
	const (
		bps         = 512
		clusterSize = 4096
		fatSecOff   = 24
		heapSecOff  = 32
	)
	img := make([]byte, 16*clusterSize)

	// Boot Sector
	copy(img[3:11], "EXFAT   ")
	binary.LittleEndian.PutUint32(img[80:84], fatSecOff)
	binary.LittleEndian.PutUint32(img[84:88], 8)
	binary.LittleEndian.PutUint32(img[88:92], heapSecOff)
	binary.LittleEndian.PutUint32(img[92:96], 12) // clusterCount
	binary.LittleEndian.PutUint32(img[96:100], 2) // rootCluster = 2
	img[108] = 9                                  // 512B sectors
	img[109] = 3                                  // 8 sectors/cluster = 4096B
	img[510], img[511] = 0x55, 0xaa

	// FAT table entries
	fatBase := fatSecOff * bps
	putFAT := func(cl, val uint32) {
		binary.LittleEndian.PutUint32(img[fatBase+int(cl)*4:], val)
	}
	putFAT(2, 0xffffffff) // root dir EOC
	putFAT(5, 7)          // fragmented chain: 5 -> 7 -> EOC
	putFAT(7, 0xffffffff)

	clusterOff := func(cl int) int {
		return heapSecOff*bps + (cl-2)*clusterSize
	}

	// File payloads
	contigPayload := append(bytes.Repeat([]byte("EXFAT_CONTIG_"), 384), []byte("END_CONTIG!")...)[:5000]
	copy(img[clusterOff(3):], contigPayload)

	fragPart1 := bytes.Repeat([]byte("A"), clusterSize)
	fragPart2 := []byte("FRAGMENTED_TAIL_CLUSTER7_OK")
	copy(img[clusterOff(5):], fragPart1)
	copy(img[clusterOff(7):], fragPart2)
	wantFrag := append(fragPart1, fragPart2...)

	// Root directory at Cluster 2
	dir := img[clusterOff(2) : clusterOff(2)+clusterSize]
	slot := 0
	// 1. Volume label entry (0x83): "PV_EXFAT_SD"
	vl := dir[slot*32 : (slot+1)*32]
	vl[0] = exfatEntryVolumeLabel
	vl[1] = 11
	putUTF16LE(vl[2:24], "PV_EXFAT_SD")
	slot++

	addFile := func(name string, firstCl uint32, size uint64, noFat bool) {
		// File entry (0x85)
		fe := dir[slot*32 : (slot+1)*32]
		fe[0] = exfatEntryFile
		fe[1] = 2 // 1 StreamExt + 1 FileName
		slot++
		// Stream Extension (0xC0)
		se := dir[slot*32 : (slot+1)*32]
		se[0] = exfatEntryStreamExt
		if noFat {
			se[1] = exfatFlagNoFatChain
		}
		se[3] = byte(len(name))
		binary.LittleEndian.PutUint64(se[8:16], size)
		binary.LittleEndian.PutUint32(se[20:24], firstCl)
		binary.LittleEndian.PutUint64(se[24:32], size)
		slot++
		// FileName Extension (0xC1)
		fn := dir[slot*32 : (slot+1)*32]
		fn[0] = exfatEntryFileName
		putUTF16LE(fn[2:32], name)
		slot++
	}

	addFile("video.bin", 3, uint64(len(contigPayload)), true)
	addFile("frag.txt", 5, uint64(len(wantFrag)), false)

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("sdcard.exfat", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected exFAT probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "sdcard.exfat", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open exFAT: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_EXFAT_SD" {
		t.Fatalf("expected volume label PV_EXFAT_SD, got %q", ar.Comment())
	}
	if len(ar.Entries()) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(ar.Entries()), ar.Entries())
	}

	rc0, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got0, _ := io.ReadAll(rc0)
	_ = rc0.Close()
	if !bytes.Equal(got0, contigPayload) {
		t.Fatalf("contiguous exFAT payload mismatch")
	}

	rc1, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	got1, _ := io.ReadAll(rc1)
	_ = rc1.Close()
	if !bytes.Equal(got1, wantFrag) {
		t.Fatalf("fragmented exFAT payload mismatch: got len %d want %d", len(got1), len(wantFrag))
	}
}
