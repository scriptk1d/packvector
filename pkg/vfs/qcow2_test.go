// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"testing"
)

func TestQCOW2ReaderAtStandardZeroAndCompressedClusters(t *testing.T) {
	// Build a minimal valid QCOW2 v3 image with clusterBits=12 (clusterSize=4096):
	// Cluster 0 (0x0000): QCOW2 v3 header
	// Cluster 1 (0x1000): L1 table (1 entry -> L2 table at Cluster 2 = 0x2000)
	// Cluster 2 (0x2000): L2 table:
	//   - Cluster 0 (logical 0..4095):    unallocated (0 -> reads as zeros)
	//   - Cluster 1 (logical 4096..8191): standard raw cluster at Cluster 3 (0x3000)
	//   - Cluster 2 (logical 8192..12287): explicit v3 zero cluster (bit 0 = 1)
	//   - Cluster 3 (logical 12288..16383): Deflate-compressed cluster at offset 0x4000
	const clusterBits = 12
	const clusterSize = 1 << clusterBits
	img := make([]byte, 5*clusterSize)

	// Header at Cluster 0
	binary.BigEndian.PutUint32(img[0:4], qcow2Magic)
	binary.BigEndian.PutUint32(img[4:8], 3) // v3
	binary.BigEndian.PutUint32(img[20:24], clusterBits)
	binary.BigEndian.PutUint64(img[24:32], 4*clusterSize) // 16 KiB virtual disk
	binary.BigEndian.PutUint32(img[36:40], 1)             // l1_size = 1
	binary.BigEndian.PutUint64(img[40:48], 1*clusterSize) // l1_table_offset = 0x1000
	binary.BigEndian.PutUint32(img[96:100], 104)          // header_length

	// L1[0] -> L2 table at 0x2000
	binary.BigEndian.PutUint64(img[clusterSize:clusterSize+8], 2*clusterSize)

	// Cluster 3 (0x3000): raw data for logical cluster 1
	copy(img[3*clusterSize+128:], "QCOW2_STANDARD_CLUSTER_OK")

	// Cluster 4 (0x4000): Deflate-compressed data for logical cluster 3
	plainComp := make([]byte, clusterSize)
	copy(plainComp[64:], "QCOW2_COMPRESSED_CLUSTER_VERIFIED!")
	var compBuf bytes.Buffer
	fw, err := flate.NewWriter(&compBuf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(plainComp)
	_ = fw.Close()
	compOff := uint64(4 * clusterSize)
	copy(img[compOff:], compBuf.Bytes())

	// Encode L2 entries at 0x2000
	l2Base := 2 * clusterSize
	binary.BigEndian.PutUint64(img[l2Base+0*8:l2Base+1*8], 0)                                 // unallocated
	binary.BigEndian.PutUint64(img[l2Base+1*8:l2Base+2*8], 3*clusterSize)                     // raw at 0x3000
	binary.BigEndian.PutUint64(img[l2Base+2*8:l2Base+3*8], 3*clusterSize|qcow2ZeroClusterBit) // explicit zero
	x := 62 - (clusterBits - 8)
	nbSectors := uint64((compBuf.Len() + 511) / 512)
	if nbSectors > 0 {
		nbSectors--
	}
	compDesc := qcow2CompressedBit | (nbSectors << x) | compOff
	binary.BigEndian.PutUint64(img[l2Base+3*8:l2Base+4*8], compDesc)

	qr, sz, err := OpenQCOW2ReaderAt(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatalf("OpenQCOW2ReaderAt: %v", err)
	}
	if sz != 4*clusterSize {
		t.Fatalf("expected virtual size %d, got %d", 4*clusterSize, sz)
	}

	// Verify cluster 0 (unallocated) and cluster 2 (explicit zero) read as all zeros
	for _, off := range []int64{0, 2 * clusterSize} {
		buf := make([]byte, 256)
		if _, err := qr.ReadAt(buf, off); err != nil {
			t.Fatal(err)
		}
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("expected zero at virtual off %d+%d, got 0x%02x", off, i, b)
			}
		}
	}

	// Verify standard cluster 1
	gotRaw := make([]byte, 25)
	if _, err := qr.ReadAt(gotRaw, clusterSize+128); err != nil {
		t.Fatal(err)
	}
	if string(gotRaw) != "QCOW2_STANDARD_CLUSTER_OK" {
		t.Fatalf("raw cluster mismatch: got %q", string(gotRaw))
	}

	// Verify compressed cluster 3
	gotComp := make([]byte, 34)
	if _, err := qr.ReadAt(gotComp, 3*clusterSize+64); err != nil {
		t.Fatal(err)
	}
	if string(gotComp) != "QCOW2_COMPRESSED_CLUSTER_VERIFIED!" {
		t.Fatalf("compressed cluster mismatch: got %q", string(gotComp))
	}
}
