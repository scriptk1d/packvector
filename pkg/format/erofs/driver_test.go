// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package erofs

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestEROFSCompactExtendedInlineAndAndroidSparse(t *testing.T) {
	// Build a minimal valid 16 KiB EROFS image (blockSize = 4096, 4 blocks):
	// Block 0 (0..4095): Superblock at offset 1024; metadata area starts at meta_blkaddr=1 (offset 4096).
	// Block 1 (4096..8191): Inodes:
	//   - NID 0 (offset 4096): Root directory (compact 32B, FLAT_PLAIN -> block 2)
	//   - NID 1 (offset 4128): Inline file "inline.txt" (compact 32B, FLAT_INLINE -> data at 4160)
	//   - NID 4 (offset 4224): Extended file "plain.bin" (extended 64B, FLAT_PLAIN -> block 3)
	//   - NID 6 (offset 4288): Symlink "latest" (compact 32B, FLAT_INLINE -> "inline.txt")
	// Block 2 (8192..12287): Root directory dirent block
	// Block 3 (12288..16383): Data for "plain.bin"
	const blkSize = 4096
	img := make([]byte, 4*blkSize)

	// Superblock at offset 1024
	sb := img[1024 : 1024+128]
	binary.LittleEndian.PutUint32(sb[0:4], erofsMagic)
	sb[12] = 12                                 // blockSize = 4096
	binary.LittleEndian.PutUint16(sb[14:16], 0) // root_nid = 0
	binary.LittleEndian.PutUint64(sb[24:32], 1700000000)
	binary.LittleEndian.PutUint32(sb[36:40], 4) // blocks = 4
	binary.LittleEndian.PutUint32(sb[40:44], 1) // meta_blkaddr = 1
	copy(sb[64:80], "PV_ANDROID_EROFS")

	metaBase := blkSize

	// NID 0: Root directory (compact, FLAT_PLAIN -> block 2)
	rootIno := img[metaBase : metaBase+32]
	binary.LittleEndian.PutUint16(rootIno[0:2], (erofsLayoutFlatPlain<<1)|0)
	binary.LittleEndian.PutUint16(rootIno[4:6], 0x41ed) // dir 0755
	binary.LittleEndian.PutUint32(rootIno[8:12], 128)   // dir size
	binary.LittleEndian.PutUint32(rootIno[16:20], 2)    // raw_blkaddr = 2

	// NID 1: Compact FLAT_INLINE file "inline.txt"
	inlinePayload := []byte("PackVector EROFS Inline Verified!")
	ino1 := img[metaBase+1*32 : metaBase+2*32]
	binary.LittleEndian.PutUint16(ino1[0:2], (erofsLayoutFlatInline<<1)|0)
	binary.LittleEndian.PutUint16(ino1[4:6], 0x81a4)
	binary.LittleEndian.PutUint32(ino1[8:12], uint32(len(inlinePayload)))
	copy(img[metaBase+2*32:], inlinePayload)

	// NID 4: Extended 64-byte FLAT_PLAIN file "plain.bin" -> block 3
	plainPayload := []byte("PackVector EROFS Extended FlatPlain Payload!")
	copy(img[3*blkSize:], plainPayload)
	ino4 := img[metaBase+4*32 : metaBase+6*32]
	binary.LittleEndian.PutUint16(ino4[0:2], (erofsLayoutFlatPlain<<1)|1) // version=1 extended
	binary.LittleEndian.PutUint16(ino4[4:6], 0x81ed)                      // 0755
	binary.LittleEndian.PutUint64(ino4[8:16], uint64(len(plainPayload)))
	binary.LittleEndian.PutUint32(ino4[16:20], 3) // raw_blkaddr = 3
	binary.LittleEndian.PutUint32(ino4[24:28], 1000)
	binary.LittleEndian.PutUint32(ino4[28:32], 1000)

	// NID 6: Symlink "latest" -> "inline.txt" (compact FLAT_INLINE)
	ino6 := img[metaBase+6*32 : metaBase+7*32]
	binary.LittleEndian.PutUint16(ino6[0:2], (erofsLayoutFlatInline<<1)|0)
	binary.LittleEndian.PutUint16(ino6[4:6], 0xa1ff)
	binary.LittleEndian.PutUint32(ino6[8:12], uint32(len("inline.txt")))
	copy(img[metaBase+7*32:], "inline.txt")

	// Block 2: Directory entries (3 entries * 12 bytes = 36 bytes header)
	dir := img[2*blkSize : 2*blkSize+128]
	names := []struct {
		nid   uint64
		ftype uint8
		name  string
	}{
		{1, 1, "inline.txt"},
		{4, 1, "plain.bin"},
		{6, 7, "latest"},
	}
	nameCursor := len(names) * 12
	for i, n := range names {
		ent := dir[i*12 : i*12+12]
		binary.LittleEndian.PutUint64(ent[0:8], n.nid)
		binary.LittleEndian.PutUint16(ent[8:10], uint16(nameCursor))
		ent[10] = n.ftype
		copy(dir[nameCursor:], n.name)
		nameCursor += len(n.name)
	}

	ctx := context.Background()
	verifyEROFS := func(name string, raw []byte, expectScore int) {
		t.Helper()
		r := bytes.NewReader(raw)
		probe := vfs.BuildProbeContext(name, int64(len(raw)), r)
		if sc := (Driver{}).Probe(ctx, probe); sc != expectScore {
			t.Fatalf("%s: expected probe score %d, got %d", name, expectScore, sc)
		}
		ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: name, Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("%s: Open EROFS: %v", name, err)
		}
		defer ar.Close()

		if ar.Comment() != "PV_ANDROID_EROFS" {
			t.Fatalf("%s: unexpected volume label %q", name, ar.Comment())
		}
		entries := ar.Entries()
		if len(entries) != 3 {
			t.Fatalf("%s: expected 3 entries, got %d: %+v", name, len(entries), entries)
		}
		if entries[0].Path != "inline.txt" || entries[1].Path != "plain.bin" || entries[2].Path != "latest" {
			t.Fatalf("%s: unexpected paths: %+v", name, entries)
		}
		if entries[2].LinkTarget != "inline.txt" {
			t.Fatalf("%s: expected symlink target inline.txt, got %q", name, entries[2].LinkTarget)
		}

		rc0, err := ar.OpenEntry(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		got0, _ := io.ReadAll(rc0)
		_ = rc0.Close()
		if !bytes.Equal(got0, inlinePayload) {
			t.Fatalf("%s: inline payload mismatch: %q", name, string(got0))
		}

		rc1, err := ar.OpenEntry(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		got1, _ := io.ReadAll(rc1)
		_ = rc1.Close()
		if !bytes.Equal(got1, plainPayload) {
			t.Fatalf("%s: plain payload mismatch: %q", name, string(got1))
		}
	}

	// 1. Raw EROFS image
	verifyEROFS("system.erofs", img, 100)

	// 2. Android Sparse Image (.simg) wrapping EROFS
	var simg bytes.Buffer
	var fh [28]byte
	binary.LittleEndian.PutUint32(fh[0:4], 0xed26ff3a)
	binary.LittleEndian.PutUint16(fh[4:6], 1)
	binary.LittleEndian.PutUint16(fh[8:10], 28)
	binary.LittleEndian.PutUint16(fh[10:12], 12)
	binary.LittleEndian.PutUint32(fh[12:16], blkSize)
	binary.LittleEndian.PutUint32(fh[16:20], 4)
	binary.LittleEndian.PutUint32(fh[20:24], 1)
	simg.Write(fh[:])
	var ch [12]byte
	binary.LittleEndian.PutUint16(ch[0:2], 0xcac1)
	binary.LittleEndian.PutUint32(ch[4:8], 4)
	binary.LittleEndian.PutUint32(ch[8:12], 12+4*blkSize)
	simg.Write(ch[:])
	simg.Write(img)

	verifyEROFS("system.simg", simg.Bytes(), 99)

	// 3. Fixed Microsoft VHD (.vhd) wrapping EROFS (raw bytes start at offset 0 -> score 100)
	vhdFooter := make([]byte, 512)
	copy(vhdFooter[0:8], "conectix")
	binary.BigEndian.PutUint32(vhdFooter[8:12], 2)
	binary.BigEndian.PutUint32(vhdFooter[12:16], 0x00010000)
	binary.BigEndian.PutUint64(vhdFooter[16:24], 0xffffffffffffffff)
	binary.BigEndian.PutUint64(vhdFooter[40:48], uint64(len(img)))
	binary.BigEndian.PutUint64(vhdFooter[48:56], uint64(len(img)))
	binary.BigEndian.PutUint32(vhdFooter[60:64], 2)
	vhdImg := append(append([]byte{}, img...), vhdFooter...)

	verifyEROFS("rootfs.vhd", vhdImg, 100)

	// 4. Dynamic Microsoft VHD (.vhd) wrapping EROFS (cxsparse BAT translation -> score 99)
	const vhdBlkSize = 16384 // 32 sectors = entire 16 KiB EROFS image in 1 dynamic block
	var dynVHD bytes.Buffer
	dynFooter := make([]byte, 512)
	copy(dynFooter[0:8], "conectix")
	binary.BigEndian.PutUint32(dynFooter[8:12], 2)
	binary.BigEndian.PutUint32(dynFooter[12:16], 0x00010000)
	binary.BigEndian.PutUint64(dynFooter[16:24], 512)
	binary.BigEndian.PutUint64(dynFooter[40:48], vhdBlkSize)
	binary.BigEndian.PutUint64(dynFooter[48:56], vhdBlkSize)
	binary.BigEndian.PutUint32(dynFooter[60:64], 3) // Dynamic
	dynVHD.Write(dynFooter)

	dynHdr := make([]byte, 1024)
	copy(dynHdr[0:8], "cxsparse")
	binary.BigEndian.PutUint64(dynHdr[8:16], 0xffffffffffffffff)
	binary.BigEndian.PutUint64(dynHdr[16:24], 1536)
	binary.BigEndian.PutUint32(dynHdr[24:28], 0x00010000)
	binary.BigEndian.PutUint32(dynHdr[28:32], 1)
	binary.BigEndian.PutUint32(dynHdr[32:36], vhdBlkSize)
	dynVHD.Write(dynHdr)

	batSec := make([]byte, 512)
	binary.BigEndian.PutUint32(batSec[0:4], 4) // Sector 4 = byte 2048
	dynVHD.Write(batSec)

	bitmap := make([]byte, 512)
	bitmap[0], bitmap[1], bitmap[2], bitmap[3] = 0xff, 0xff, 0xff, 0xff // All 32 sectors active
	dynVHD.Write(bitmap)
	dynVHD.Write(img)
	dynVHD.Write(dynFooter)

	verifyEROFS("dynamic_rootfs.vhd", dynVHD.Bytes(), 99)
}
