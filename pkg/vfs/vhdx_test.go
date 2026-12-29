// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func stampVHDXCRC32C(buf []byte) {
	clear(buf[4:8])
	h := crc32.New(vhdxCRC32CTable)
	_, _ = h.Write(buf)
	binary.LittleEndian.PutUint32(buf[4:8], h.Sum32())
}

func TestVHDXHeaderSelectionMetadataAndChunkRatioBAT(t *testing.T) {
	// Construct a spec-compliant VHDX image:
	//   - BlockSize = 256 MiB -> with 512B sectors, chunkRatio = (2^23 * 512) / 256 MiB = 4 GiB / 256 MiB = 16!
	//     So BAT entries 0..15 are Data Blocks 0..15, BAT[16] is Sector Bitmap 0 (must be skipped!),
	//     and BAT[17] is Data Block 16!
	//   - Physical file size = 4 MiB:
	//     - 0:       "vhdxfile" identifier
	//     - 64 KiB:  Header 1 (seq = 5, valid CRC-32C)
	//     - 128 KiB: Header 2 (seq = 9, valid CRC-32C -> must win!)
	//     - 192 KiB: Region Table ("regi", valid CRC-32C) -> Metadata at 1 MiB, BAT at 2 MiB
	//     - 1 MiB:   Metadata Region ("metadata")
	//     - 2 MiB:   BAT Region (Data Block 0 = NOT_PRESENT, Data Block 1 = ZERO, Data Block 16 at BAT[17] = FULLY_PRESENT @ 3 MiB!)
	//     - 3 MiB:   Payload block for Data Block 16 (first 4 KiB populated)
	const (
		oneMB       = 1 << 20
		vhdxBlkSize = 256 << 20 // chunkRatio = 16
		virtualDisk = 17 * int64(vhdxBlkSize)
	)
	img := make([]byte, 4*oneMB)
	copy(img[0:8], "vhdxfile")

	// Header 1 (seq = 5) at 64 KiB
	h1 := img[vhdxHeader1Offset : vhdxHeader1Offset+4096]
	copy(h1[0:4], "head")
	binary.LittleEndian.PutUint64(h1[8:16], 5)
	binary.LittleEndian.PutUint16(h1[66:68], 1)
	stampVHDXCRC32C(h1)

	// Header 2 (seq = 9) at 128 KiB
	h2 := img[vhdxHeader2Offset : vhdxHeader2Offset+4096]
	copy(h2[0:4], "head")
	binary.LittleEndian.PutUint64(h2[8:16], 9)
	binary.LittleEndian.PutUint16(h2[66:68], 1)
	stampVHDXCRC32C(h2)

	// Region Table at 192 KiB (64 KiB)
	reg := img[vhdxRegion1Offset : vhdxRegion1Offset+(64<<10)]
	copy(reg[0:4], "regi")
	binary.LittleEndian.PutUint32(reg[8:12], 2)
	// Region Entry 0: Metadata at 1 MiB, len 1 MiB
	copy(reg[16:32], vhdxRegionMetaGUID[:])
	binary.LittleEndian.PutUint64(reg[32:40], 1*oneMB)
	binary.LittleEndian.PutUint32(reg[40:44], oneMB)
	binary.LittleEndian.PutUint32(reg[44:48], 1)
	// Region Entry 1: BAT at 2 MiB, len 1 MiB
	copy(reg[48:64], vhdxRegionBATGUID[:])
	binary.LittleEndian.PutUint64(reg[64:72], 2*oneMB)
	binary.LittleEndian.PutUint32(reg[72:76], oneMB)
	binary.LittleEndian.PutUint32(reg[76:80], 1)
	stampVHDXCRC32C(reg)

	// Metadata Region at 1 MiB
	meta := img[1*oneMB : 2*oneMB]
	copy(meta[0:8], "metadata")
	binary.LittleEndian.PutUint16(meta[10:12], 3)

	// Meta Entry 0: FileParameters at +64 KiB (8 bytes)
	copy(meta[32:48], vhdxMetaFileParamsGUID[:])
	binary.LittleEndian.PutUint32(meta[48:52], 64<<10)
	binary.LittleEndian.PutUint32(meta[52:56], 8)
	binary.LittleEndian.PutUint32(meta[64<<10:(64<<10)+4], vhdxBlkSize)
	binary.LittleEndian.PutUint32(meta[(64<<10)+4:(64<<10)+8], 0)

	// Meta Entry 1: VirtualDiskSize at +64 KiB + 16 (8 bytes)
	copy(meta[64:80], vhdxMetaDiskSizeGUID[:])
	binary.LittleEndian.PutUint32(meta[80:84], (64<<10)+16)
	binary.LittleEndian.PutUint32(meta[84:88], 8)
	binary.LittleEndian.PutUint64(meta[(64<<10)+16:(64<<10)+24], uint64(virtualDisk))

	// Meta Entry 2: LogicalSectorSize at +64 KiB + 32 (4 bytes)
	copy(meta[96:112], vhdxMetaLogicalSecGUID[:])
	binary.LittleEndian.PutUint32(meta[112:116], (64<<10)+32)
	binary.LittleEndian.PutUint32(meta[116:120], 4)
	binary.LittleEndian.PutUint32(meta[(64<<10)+32:(64<<10)+36], 512)

	// BAT Region at 2 MiB:
	//   BAT[0]  = NOT_PRESENT (0)
	//   BAT[1]  = ZERO (2)
	//   BAT[16] = Sector Bitmap 0 (poison with bogus offset to prove chunk-ratio interleaving skips BAT[16]!)
	//   BAT[17] = Data Block 16 -> FULLY_PRESENT (6) at FileOffset = 3 MiB
	bat := img[2*oneMB : 3*oneMB]
	binary.LittleEndian.PutUint64(bat[0*8:1*8], vhdxPayloadNotPresent)
	binary.LittleEndian.PutUint64(bat[1*8:2*8], vhdxPayloadZero)
	binary.LittleEndian.PutUint64(bat[16*8:17*8], (1*oneMB)|vhdxPayloadFullyPresent) // SB[0] must NOT be read as payload!
	binary.LittleEndian.PutUint64(bat[17*8:18*8], (3*oneMB)|vhdxPayloadFullyPresent)

	// Payload for Data Block 16 at 3 MiB + 256
	copy(img[3*oneMB+256:], "VHDX_CHUNK_RATIO_BLOCK16_OK!")

	xr, sz, ok, err := OpenVHDXReaderAt(bytes.NewReader(img), int64(len(img)))
	if err != nil || !ok {
		t.Fatalf("OpenVHDXReaderAt: ok=%v err=%v", ok, err)
	}
	if sz != virtualDisk {
		t.Fatalf("expected virtual size %d, got %d", virtualDisk, sz)
	}
	vr := xr.(*VHDXReaderAt)
	if vr.activeSeq != 9 {
		t.Fatalf("expected active header SequenceNumber 9, got %d", vr.activeSeq)
	}
	if vr.chunkRatio != 16 {
		t.Fatalf("expected chunkRatio 16, got %d", vr.chunkRatio)
	}

	// Verify NOT_PRESENT (block 0) and ZERO (block 1) read as zeros
	zBuf := make([]byte, 128)
	for _, zOff := range []int64{0, int64(vhdxBlkSize) + 512} {
		if _, err := xr.ReadAt(zBuf, zOff); err != nil {
			t.Fatal(err)
		}
		for i, b := range zBuf {
			if b != 0 {
				t.Fatalf("expected zero at off %d+%d, got 0x%02x", zOff, i, b)
			}
		}
	}

	// Verify Data Block 16 (virtual offset 16 * 256 MiB + 256) maps to BAT[17] -> 3 MiB + 256!
	got := make([]byte, 28)
	if _, err := xr.ReadAt(got, 16*int64(vhdxBlkSize)+256); err != nil {
		t.Fatalf("ReadAt block 16: %v", err)
	}
	if string(got) != "VHDX_CHUNK_RATIO_BLOCK16_OK!" {
		t.Fatalf("VHDX block 16 payload mismatch: %q", string(got))
	}
}
