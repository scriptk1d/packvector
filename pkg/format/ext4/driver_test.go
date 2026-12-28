// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ext4

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestEXT4ExtentAndSymlinkImage(t *testing.T) {
	// Build a minimal valid 16 KiB EXT4 image (blockSize = 1024, 16 blocks).
	// Block 1 (offset 1024): Superblock
	// Block 2 (offset 2048): Block Group Descriptor Table (inode table at block 3)
	// Block 3..4: Inode Table (128 bytes/inode -> 8 inodes/block)
	// Block 5: Root directory data block
	// Block 6: Regular file data block (via EXT4 extent tree)
	const blkSize = 1024
	img := make([]byte, 16*blkSize)

	// Superblock at offset 1024
	sb := img[1024:2048]
	binary.LittleEndian.PutUint32(sb[0:4], 16)       // inodes_count
	binary.LittleEndian.PutUint32(sb[4:8], 16)       // blocks_count
	binary.LittleEndian.PutUint32(sb[24:28], 0)      // log_block_size = 0 -> 1024B
	binary.LittleEndian.PutUint32(sb[32:36], 16)     // blocks_per_group
	binary.LittleEndian.PutUint32(sb[40:44], 16)     // inodes_per_group
	binary.LittleEndian.PutUint16(sb[56:58], 0xef53) // magic
	binary.LittleEndian.PutUint32(sb[76:80], 1)      // rev_level = 1
	binary.LittleEndian.PutUint16(sb[88:90], 128)    // inode_size = 128
	copy(sb[120:136], "PV_EXT4_ROOTFS")

	// BGD at block 2 (offset 2048): inode table starts at block 3
	bgd := img[2*blkSize : 3*blkSize]
	binary.LittleEndian.PutUint32(bgd[8:12], 3)

	// Helper to locate inode N (1-based) in block 3
	inodeSlice := func(ino int) []byte {
		off := 3*blkSize + (ino-1)*128
		return img[off : off+128]
	}

	// Root directory data at block 5: entries for "hello.txt" (inode 3) and "link" (inode 4)
	dir := img[5*blkSize : 6*blkSize]
	// Entry 1: inode=3, rec_len=20, name_len=9, "hello.txt"
	binary.LittleEndian.PutUint32(dir[0:4], 3)
	binary.LittleEndian.PutUint16(dir[4:6], 20)
	dir[6] = 9
	copy(dir[8:17], "hello.txt")
	// Entry 2: inode=4, rec_len=blkSize-20, name_len=4, "link"
	binary.LittleEndian.PutUint32(dir[20:24], 4)
	binary.LittleEndian.PutUint16(dir[24:26], blkSize-20)
	dir[26] = 4
	copy(dir[28:32], "link")

	// Inode 2: Root directory (direct block 5)
	rootIno := inodeSlice(2)
	binary.LittleEndian.PutUint16(rootIno[0:2], 0x41ed) // dir 0755
	binary.LittleEndian.PutUint32(rootIno[4:8], blkSize)
	binary.LittleEndian.PutUint32(rootIno[40:44], 5)

	// Inode 3: Regular file using EXT4 Extent tree pointing to block 6
	payload := []byte("PackVector Pure-Go EXT4 Extent Tree Verified!")
	copy(img[6*blkSize:], payload)
	fileIno := inodeSlice(3)
	binary.LittleEndian.PutUint16(fileIno[0:2], 0x81a4) // reg 0644
	binary.LittleEndian.PutUint32(fileIno[4:8], uint32(len(payload)))
	binary.LittleEndian.PutUint32(fileIno[32:36], extFlagExtents)
	// Extent header at i_block[0..11]
	binary.LittleEndian.PutUint16(fileIno[40:42], extExtentMagic)
	binary.LittleEndian.PutUint16(fileIno[42:44], 1) // 1 entry
	binary.LittleEndian.PutUint16(fileIno[44:46], 4) // max 4
	binary.LittleEndian.PutUint16(fileIno[46:48], 0) // depth 0 leaf
	// Extent leaf at i_block[12..23]
	binary.LittleEndian.PutUint32(fileIno[52:56], 0) // logical block 0
	binary.LittleEndian.PutUint16(fileIno[56:58], 1) // 1 block
	binary.LittleEndian.PutUint16(fileIno[58:60], 0) // start_hi
	binary.LittleEndian.PutUint32(fileIno[60:64], 6) // start_lo = block 6

	// Inode 4: Fast inline symlink -> "hello.txt"
	symIno := inodeSlice(4)
	binary.LittleEndian.PutUint16(symIno[0:2], 0xa1ff) // symlink 0777
	binary.LittleEndian.PutUint32(symIno[4:8], 9)
	copy(symIno[40:49], "hello.txt")

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("rootfs.ext4", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected EXT4 probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "rootfs.ext4", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open EXT4: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_EXT4_ROOTFS" {
		t.Fatalf("unexpected volume label %q", ar.Comment())
	}
	entries := ar.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Path != "hello.txt" || entries[0].Method != "EXT4/Extent" {
		t.Fatalf("unexpected file entry: %+v", entries[0])
	}
	if entries[1].Path != "link" || entries[1].LinkTarget != "hello.txt" {
		t.Fatalf("unexpected symlink entry: %+v", entries[1])
	}

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("EXT4 payload mismatch: got %q", string(got))
	}

	// Now wrap the exact same 16 KiB EXT4 image inside an Android Sparse Image (.simg)
	// with a DONT_CARE hole for block 0 (first 1024B) + RAW chunk for blocks 1..6 + DONT_CARE tail.
	var simg bytes.Buffer
	var fh [28]byte
	binary.LittleEndian.PutUint32(fh[0:4], 0xed26ff3a)
	binary.LittleEndian.PutUint16(fh[4:6], 1)
	binary.LittleEndian.PutUint16(fh[8:10], 28)
	binary.LittleEndian.PutUint16(fh[10:12], 12)
	binary.LittleEndian.PutUint32(fh[12:16], blkSize)
	binary.LittleEndian.PutUint32(fh[16:20], 16)
	binary.LittleEndian.PutUint32(fh[20:24], 3)
	simg.Write(fh[:])

	// Chunk 1: DONT_CARE 1 block (block 0)
	var ch [12]byte
	binary.LittleEndian.PutUint16(ch[0:2], 0xcac3)
	binary.LittleEndian.PutUint32(ch[4:8], 1)
	binary.LittleEndian.PutUint32(ch[8:12], 12)
	simg.Write(ch[:])

	// Chunk 2: RAW 6 blocks (blocks 1..6)
	binary.LittleEndian.PutUint16(ch[0:2], 0xcac1)
	binary.LittleEndian.PutUint32(ch[4:8], 6)
	binary.LittleEndian.PutUint32(ch[8:12], 12+6*blkSize)
	simg.Write(ch[:])
	simg.Write(img[1*blkSize : 7*blkSize])

	// Chunk 3: DONT_CARE remaining 9 blocks
	binary.LittleEndian.PutUint16(ch[0:2], 0xcac3)
	binary.LittleEndian.PutUint32(ch[4:8], 9)
	binary.LittleEndian.PutUint32(ch[8:12], 12)
	simg.Write(ch[:])

	sr := bytes.NewReader(simg.Bytes())
	sProbe := vfs.BuildProbeContext("system.simg", int64(simg.Len()), sr)
	if sc := (Driver{}).Probe(ctx, sProbe); sc != 99 {
		t.Fatalf("expected Android Sparse EXT4 probe score 99, got %d", sc)
	}
	sar, err := (Driver{}).Open(ctx, sr, vfs.OpenOptions{Name: "system.simg", Size: int64(simg.Len())})
	if err != nil {
		t.Fatalf("Open Android Sparse EXT4: %v", err)
	}
	defer sar.Close()
	if sar.Comment() != "PV_EXT4_ROOTFS" || len(sar.Entries()) != 2 {
		t.Fatalf("unexpected sparse EXT4 metadata: comment=%q entries=%d", sar.Comment(), len(sar.Entries()))
	}
	src, err := sar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	sGot, _ := io.ReadAll(src)
	_ = src.Close()
	if !bytes.Equal(sGot, payload) {
		t.Fatalf("Android Sparse EXT4 payload mismatch: got %q", string(sGot))
	}
}
