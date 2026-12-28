// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAndroidSparseReaderAtRawFillAndDontCare(t *testing.T) {
	const blkSz = 1024
	// 3 chunks:
	// 1. DONT_CARE (1 block = 1024 zero bytes)
	// 2. RAW (1 block = 1024 bytes starting with "EXT4_RAW")
	// 3. FILL (1 block = 1024 bytes filled with 0xDEADBEEF)
	rawBlock := make([]byte, blkSz)
	copy(rawBlock, "EXT4_RAW_PAYLOAD")

	var img bytes.Buffer
	var hdr [28]byte
	binary.LittleEndian.PutUint32(hdr[0:4], androidSparseMagic)
	binary.LittleEndian.PutUint16(hdr[4:6], 1)
	binary.LittleEndian.PutUint16(hdr[8:10], 28)
	binary.LittleEndian.PutUint16(hdr[10:12], 12)
	binary.LittleEndian.PutUint32(hdr[12:16], blkSz)
	binary.LittleEndian.PutUint32(hdr[16:20], 3) // 3 output blocks
	binary.LittleEndian.PutUint32(hdr[20:24], 3) // 3 chunks
	img.Write(hdr[:])

	writeChunkHdr := func(typ uint16, blks uint32, totalSz uint32) {
		var ch [12]byte
		binary.LittleEndian.PutUint16(ch[0:2], typ)
		binary.LittleEndian.PutUint32(ch[4:8], blks)
		binary.LittleEndian.PutUint32(ch[8:12], totalSz)
		img.Write(ch[:])
	}

	writeChunkHdr(simgChunkDontCare, 1, 12)
	writeChunkHdr(simgChunkRaw, 1, 12+blkSz)
	img.Write(rawBlock)
	writeChunkHdr(simgChunkFill, 1, 12+4)
	img.Write([]byte{0xde, 0xad, 0xbe, 0xef})

	sr, vSize, err := OpenAndroidSparseReaderAt(bytes.NewReader(img.Bytes()), int64(img.Len()))
	if err != nil {
		t.Fatalf("OpenAndroidSparseReaderAt: %v", err)
	}
	if vSize != 3*blkSz {
		t.Fatalf("expected virtual size %d, got %d", 3*blkSz, vSize)
	}

	// Read spanning across DONT_CARE -> RAW -> FILL boundaries!
	got := make([]byte, 3*blkSz)
	n, err := sr.ReadAt(got, 0)
	if err != nil || n != len(got) {
		t.Fatalf("ReadAt failed: n=%d err=%v", n, err)
	}
	if !bytes.Equal(got[0:blkSz], make([]byte, blkSz)) {
		t.Fatalf("DONT_CARE block not zeroed")
	}
	if !bytes.Equal(got[blkSz:2*blkSz], rawBlock) {
		t.Fatalf("RAW block mismatch")
	}
	if !bytes.Equal(got[2*blkSz:2*blkSz+4], []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("FILL block mismatch: %x", got[2*blkSz:2*blkSz+4])
	}
}
