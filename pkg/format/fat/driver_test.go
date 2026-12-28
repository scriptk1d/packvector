// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package fat

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestFAT12BootImageWithVFATLFN(t *testing.T) {
	// Construct a minimal valid 32-sector (16 KiB) FAT12 floppy/EFI image with 1 VFAT LFN file.
	const secSize = 512
	img := make([]byte, 32*secSize)

	// Sector 0: Boot Sector / BPB
	img[0] = 0xeb
	img[1] = 0x3c
	img[2] = 0x90
	copy(img[3:11], "PACKVEC ")
	binary.LittleEndian.PutUint16(img[11:13], secSize) // bytes/sector
	img[13] = 1                                        // sectors/cluster
	binary.LittleEndian.PutUint16(img[14:16], 1)       // reserved sectors
	img[16] = 1                                        // 1 FAT
	binary.LittleEndian.PutUint16(img[17:19], 16)      // 16 root entries (1 sector)
	binary.LittleEndian.PutUint16(img[19:21], 32)      // total sectors
	img[21] = 0xf8
	binary.LittleEndian.PutUint16(img[22:24], 1) // 1 FAT sector
	copy(img[43:54], "PV_EFI_TEST")
	img[510] = 0x55
	img[511] = 0xaa

	// Sector 1: FAT12 table (cluster 2 -> 3 -> EOF 0xFFF)
	fatSec := img[1*secSize : 2*secSize]
	fatSec[0] = 0xf8
	fatSec[1] = 0xff
	fatSec[2] = 0xff
	// Cluster 2 (even) = 3, Cluster 3 (odd) = 0xFFF -> 3 bytes at offset 3: [0x03, 0xF0, 0xFF]
	fatSec[3] = 0x03
	fatSec[4] = 0xf0
	fatSec[5] = 0xff

	// Sector 2: Root Directory (1 VFAT LFN entry for "firmware.cfg" + 1 8.3 entry)
	rootSec := img[2*secSize : 3*secSize]
	// LFN entry at offset 0
	lfn := rootSec[0:32]
	lfn[0] = 0x41 // sequence 1 + last flag
	lfn[11] = 0x0f
	nameRunes := []uint16{'f', 'i', 'r', 'm', 'w', 'a', 'r', 'e', '.', 'c', 'f', 'g', 0}
	offsets := []int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30}
	for i, off := range offsets {
		binary.LittleEndian.PutUint16(lfn[off:off+2], nameRunes[i])
	}

	// Short 8.3 entry at offset 32 (spanning 2 clusters = 700 bytes)
	payload := bytes.Repeat([]byte("UEFI-BOOT-CONFIG-PACKVECTOR\n"), 25) // 700 bytes
	ent := rootSec[32:64]
	copy(ent[0:11], "FIRMWARECFG")
	ent[11] = 0x20
	binary.LittleEndian.PutUint16(ent[26:28], 2) // first cluster = 2
	binary.LittleEndian.PutUint32(ent[28:32], uint32(len(payload)))

	// Sector 3 & 4: Data clusters 2 & 3
	copy(img[3*secSize:], payload)

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("efi.img", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc < 90 {
		t.Fatalf("expected FAT probe score >= 90, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "efi.img", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open FAT: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_EFI_TEST" {
		t.Fatalf("unexpected volume label %q", ar.Comment())
	}
	entries := ar.Entries()
	if len(entries) != 1 || entries[0].Path != "firmware.cfg" {
		t.Fatalf("expected VFAT LFN firmware.cfg, got %+v", entries)
	}

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("multi-cluster payload mismatch: got %d bytes want %d", len(got), len(payload))
	}
}
