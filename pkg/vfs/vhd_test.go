// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildVHDFooter(diskType uint32, virtualSize uint64, dataOff uint64) []byte {
	f := make([]byte, 512)
	copy(f[0:8], "conectix")
	binary.BigEndian.PutUint32(f[8:12], 2)
	binary.BigEndian.PutUint32(f[12:16], 0x00010000)
	binary.BigEndian.PutUint64(f[16:24], dataOff)
	binary.BigEndian.PutUint64(f[40:48], virtualSize)
	binary.BigEndian.PutUint64(f[48:56], virtualSize)
	binary.BigEndian.PutUint32(f[60:64], diskType)
	return f
}

func TestVHDReaderAtFixedAndDynamic(t *testing.T) {
	// 1. Fixed VHD
	payload := make([]byte, 4096)
	copy(payload[512:], "FIXED_VHD_PAYLOAD_OK")
	fixedRaw := append(append([]byte{}, payload...), buildVHDFooter(vhdDiskTypeFixed, 4096, 0xffffffffffffffff)...)

	vr, sz, err := OpenVHDReaderAt(bytes.NewReader(fixedRaw), int64(len(fixedRaw)))
	if err != nil {
		t.Fatalf("OpenVHDReaderAt fixed: %v", err)
	}
	if sz != 4096 {
		t.Fatalf("expected fixed size 4096, got %d", sz)
	}
	got := make([]byte, 20)
	if _, err := vr.ReadAt(got, 512); err != nil {
		t.Fatal(err)
	}
	if string(got) != "FIXED_VHD_PAYLOAD_OK" {
		t.Fatalf("fixed VHD mismatch: got %q", string(got))
	}

	// 2. Dynamic VHD: blockSize = 4096 (8 sectors), 2 blocks = 8192 virtual bytes.
	// Block 0 is unallocated (0xFFFFFFFF -> zeros), Block 1 is allocated with sector 2 active.
	const blkSize = 4096
	var dyn bytes.Buffer
	footer := buildVHDFooter(vhdDiskTypeDynamic, 2*blkSize, 512)
	dyn.Write(footer) // Copy of footer at offset 0 (512 bytes)

	// Dynamic Disk Header at offset 512 (1024 bytes)
	dynHdr := make([]byte, 1024)
	copy(dynHdr[0:8], "cxsparse")
	binary.BigEndian.PutUint64(dynHdr[8:16], 0xffffffffffffffff)
	binary.BigEndian.PutUint64(dynHdr[16:24], 1536) // BAT at offset 1536 (sector 3)
	binary.BigEndian.PutUint32(dynHdr[24:28], 0x00010000)
	binary.BigEndian.PutUint32(dynHdr[28:32], 2)       // 2 BAT entries
	binary.BigEndian.PutUint32(dynHdr[32:36], blkSize) // 4 KiB blocks
	dyn.Write(dynHdr)

	// BAT at offset 1536 (padded to 512 bytes -> ends at offset 2048, sector 4)
	batSec := make([]byte, 512)
	binary.BigEndian.PutUint32(batSec[0:4], 0xffffffff) // Block 0 sparse
	binary.BigEndian.PutUint32(batSec[4:8], 4)          // Block 1 starts at sector 4 (offset 2048)
	dyn.Write(batSec)

	// Block 1 at sector 4: 512-byte bitmap + 4096-byte data
	bitmap := make([]byte, 512)
	bitmap[0] = 0x20 // Bit 2 (0x80 >> 2) => sector 2 within block 1 is valid
	dyn.Write(bitmap)
	blkData := make([]byte, blkSize)
	copy(blkData[2*512:], "DYNAMIC_VHD_SEC2_OK")
	copy(blkData[0:], "UNALLOCATED_GARBAGE") // Sector 0 has bitmap bit 0 -> must read as zeros!
	dyn.Write(blkData)

	// Trailing footer
	dyn.Write(footer)

	dvr, dsz, err := OpenVHDReaderAt(bytes.NewReader(dyn.Bytes()), int64(dyn.Len()))
	if err != nil {
		t.Fatalf("OpenVHDReaderAt dynamic: %v", err)
	}
	if dsz != 2*blkSize {
		t.Fatalf("expected dynamic size %d, got %d", 2*blkSize, dsz)
	}

	// Verify unallocated block 0 reads as all zeros
	zBuf := make([]byte, 512)
	if _, err := dvr.ReadAt(zBuf, 0); err != nil {
		t.Fatal(err)
	}
	for i, b := range zBuf {
		if b != 0 {
			t.Fatalf("expected zero in sparse block 0 at %d, got 0x%02x", i, b)
		}
	}

	// Verify sector 0 of allocated block 1 (bitmap bit = 0) reads as zeros, not garbage
	if _, err := dvr.ReadAt(zBuf, blkSize); err != nil {
		t.Fatal(err)
	}
	for i, b := range zBuf {
		if b != 0 {
			t.Fatalf("expected zero in bitmap-masked sector at %d, got 0x%02x", i, b)
		}
	}

	// Verify sector 2 of allocated block 1 (virtual offset 4096 + 1024 = 5120)
	gotDyn := make([]byte, 19)
	if _, err := dvr.ReadAt(gotDyn, blkSize+2*512); err != nil {
		t.Fatal(err)
	}
	if string(gotDyn) != "DYNAMIC_VHD_SEC2_OK" {
		t.Fatalf("dynamic VHD mismatch: got %q", string(gotDyn))
	}
}

type countingReaderAt struct {
	r     *bytes.Reader
	calls int
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.calls++
	return c.r.ReadAt(p, off)
}

func TestVHDReaderAtCoalescingAndBitmapCache(t *testing.T) {
	const blkSize = 8192 // 16 sectors per block
	var dyn bytes.Buffer
	footer := buildVHDFooter(vhdDiskTypeDynamic, blkSize, 512)
	dyn.Write(footer)

	dynHdr := make([]byte, 1024)
	copy(dynHdr[0:8], "cxsparse")
	binary.BigEndian.PutUint64(dynHdr[8:16], 0xffffffffffffffff)
	binary.BigEndian.PutUint64(dynHdr[16:24], 1536)
	binary.BigEndian.PutUint32(dynHdr[24:28], 0x00010000)
	binary.BigEndian.PutUint32(dynHdr[28:32], 1)
	binary.BigEndian.PutUint32(dynHdr[32:36], blkSize)
	dyn.Write(dynHdr)

	batSec := make([]byte, 512)
	binary.BigEndian.PutUint32(batSec[0:4], 4)
	dyn.Write(batSec)

	// Mark sectors 0..7 allocated (0xFF), sectors 8..15 unallocated (0x00)
	bitmap := make([]byte, 512)
	bitmap[0] = 0xff
	bitmap[1] = 0x00
	dyn.Write(bitmap)

	blkData := make([]byte, blkSize)
	for i := range 4096 {
		blkData[i] = byte(i%251 + 1)
	}
	for i := 4096; i < blkSize; i++ {
		blkData[i] = 0xaa // unallocated half, must read as 0
	}
	dyn.Write(blkData)
	dyn.Write(footer)

	cr := &countingReaderAt{r: bytes.NewReader(dyn.Bytes())}
	vr, _, err := OpenVHDReaderAt(cr, int64(dyn.Len()))
	if err != nil {
		t.Fatalf("OpenVHDReaderAt: %v", err)
	}
	cr.calls = 0

	buf := make([]byte, blkSize)
	if _, err := vr.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt 1: %v", err)
	}
	// Expect exactly 2 ReadAt calls: 1 for bitmap + 1 coalesced read for sectors 0..7.
	if cr.calls != 2 {
		t.Fatalf("expected 2 ReadAt calls (bitmap + coalesced run), got %d", cr.calls)
	}
	for i := range 4096 {
		if buf[i] != byte(i%251+1) {
			t.Fatalf("mismatch at %d", i)
		}
	}
	for i := 4096; i < blkSize; i++ {
		if buf[i] != 0 {
			t.Fatalf("expected zero at %d, got %d", i, buf[i])
		}
	}

	// Second read should hit bitmap cache -> only 1 ReadAt call!
	cr.calls = 0
	if _, err := vr.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt 2: %v", err)
	}
	if cr.calls != 1 {
		t.Fatalf("expected 1 ReadAt call (cached bitmap + coalesced run), got %d", cr.calls)
	}
}
