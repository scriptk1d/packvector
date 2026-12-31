// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func buildTestVDI(imgType uint32, blockSize uint32, blocks [][]byte) []byte {
	numBlocks := uint32(len(blocks))
	diskSize := uint64(numBlocks) * uint64(blockSize)

	offBlocks := uint32(512)
	mapSize := numBlocks * 4
	offData := ((offBlocks + mapSize + 511) / 512) * 512

	var allocated uint32
	blockMap := make([]uint32, numBlocks)
	var dataBuf bytes.Buffer
	for i, blk := range blocks {
		if blk == nil {
			blockMap[i] = vdiBlockFree
			continue
		}
		if len(blk) == 0 {
			blockMap[i] = vdiBlockZero
			continue
		}
		blockMap[i] = allocated
		allocated++
		padded := make([]byte, blockSize)
		copy(padded, blk)
		dataBuf.Write(padded)
	}

	out := make([]byte, int(offData)+dataBuf.Len())
	copy(out[0:], "<<< VirtualBox Disk Image >>>\n")
	binary.LittleEndian.PutUint32(out[0x40:0x44], vdiImageSignature)
	binary.LittleEndian.PutUint32(out[0x44:0x48], 0x00010001)
	binary.LittleEndian.PutUint32(out[0x48:0x4C], 0x190)
	binary.LittleEndian.PutUint32(out[0x4C:0x50], imgType)
	binary.LittleEndian.PutUint32(out[0x154:0x158], offBlocks)
	binary.LittleEndian.PutUint32(out[0x158:0x15C], offData)
	binary.LittleEndian.PutUint32(out[0x16C:0x170], 512)
	binary.LittleEndian.PutUint64(out[0x174:0x17C], diskSize)
	binary.LittleEndian.PutUint32(out[0x17C:0x180], blockSize)
	binary.LittleEndian.PutUint32(out[0x184:0x188], numBlocks)
	binary.LittleEndian.PutUint32(out[0x188:0x18C], allocated)

	for i, entry := range blockMap {
		pos := int(offBlocks) + i*4
		binary.LittleEndian.PutUint32(out[pos:pos+4], entry)
	}
	copy(out[offData:], dataBuf.Bytes())
	return out
}

func TestVDIReaderAtDynamicAndSparse(t *testing.T) {
	const blkSz = 4096
	b0 := bytes.Repeat([]byte("A"), blkSz)
	b3 := bytes.Repeat([]byte("Z"), blkSz)
	img := buildTestVDI(vdiTypeDynamic, blkSz, [][]byte{
		b0,  // block 0: allocated
		nil, // block 1: free (sparse zeros)
		{},  // block 2: explicit zero block
		b3,  // block 3: allocated
	})

	if !IsVDIHeader(img[:128]) {
		t.Fatal("IsVDIHeader returned false for valid VDI 1.1 header")
	}

	vr, vSize, err := OpenVDIReaderAt(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatalf("OpenVDIReaderAt: %v", err)
	}
	if vSize != 4*blkSz {
		t.Fatalf("virtual size = %d, want %d", vSize, 4*blkSz)
	}

	// Cross-block read spanning end of block 0, all of block 1 & 2 (zeros), and start of block 3.
	buf := make([]byte, 2*blkSz+200)
	n, err := vr.ReadAt(buf, blkSz-100)
	if err != nil || n != len(buf) {
		t.Fatalf("cross-block ReadAt: n=%d err=%v", n, err)
	}
	if !bytes.Equal(buf[:100], bytes.Repeat([]byte("A"), 100)) {
		t.Fatal("block 0 tail mismatch")
	}
	if !bytes.Equal(buf[100:100+2*blkSz], make([]byte, 2*blkSz)) {
		t.Fatal("sparse zero blocks mismatch")
	}
	if !bytes.Equal(buf[100+2*blkSz:], bytes.Repeat([]byte("Z"), 100)) {
		t.Fatal("block 3 head mismatch")
	}

	// EOF handling past end of virtual disk.
	tail := make([]byte, 64)
	n, err = vr.ReadAt(tail, vSize-16)
	if n != 16 || err != io.EOF {
		t.Fatalf("tail ReadAt: n=%d err=%v, want n=16 err=io.EOF", n, err)
	}

	// Verify UnwrapDiskContainer detects VDI cleanly.
	unwrapped, uSize, kind := UnwrapDiskContainer(bytes.NewReader(img), int64(len(img)), img[:128])
	if kind != "vdi" || uSize != 4*blkSz || unwrapped == nil {
		t.Fatalf("UnwrapDiskContainer: kind=%q size=%d", kind, uSize)
	}
}

func TestVDIReaderAtFixedAndCorruptSafety(t *testing.T) {
	const blkSz = 4096
	b0 := bytes.Repeat([]byte("1"), blkSz)
	b1 := bytes.Repeat([]byte("2"), blkSz)
	img := buildTestVDI(vdiTypeFixed, blkSz, [][]byte{b0, b1})

	vr, vSize, err := OpenVDIReaderAt(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatalf("OpenVDIReaderAt fixed: %v", err)
	}
	if vSize != 2*blkSz {
		t.Fatalf("fixed virtual size = %d, want %d", vSize, 2*blkSz)
	}
	got := make([]byte, 2*blkSz)
	if _, err := vr.ReadAt(got, 0); err != nil {
		t.Fatalf("ReadAt fixed: %v", err)
	}
	if !bytes.Equal(got[:blkSz], b0) || !bytes.Equal(got[blkSz:], b1) {
		t.Fatal("fixed VDI data mismatch")
	}

	// Truncated & corrupted header rejection.
	if _, _, err := OpenVDIReaderAt(bytes.NewReader(img[:100]), 100); err == nil {
		t.Fatal("expected error for truncated VDI")
	}
	bad := append([]byte(nil), img...)
	binary.LittleEndian.PutUint32(bad[0x4C:0x50], 4) // differencing image
	if _, _, err := OpenVDIReaderAt(bytes.NewReader(bad), int64(len(bad))); err == nil {
		t.Fatal("expected error for unsupported differencing VDI")
	}
}
