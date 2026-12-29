// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestQCOW2ReaderAtStandardZeroAndCompressedClusters(t *testing.T) {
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

	gotRaw := make([]byte, 25)
	if _, err := qr.ReadAt(gotRaw, clusterSize+128); err != nil {
		t.Fatal(err)
	}
	if string(gotRaw) != "QCOW2_STANDARD_CLUSTER_OK" {
		t.Fatalf("raw cluster mismatch: got %q", string(gotRaw))
	}

	for range 2 {
		gotComp := make([]byte, 34)
		if _, err := qr.ReadAt(gotComp, 3*clusterSize+64); err != nil {
			t.Fatal(err)
		}
		if string(gotComp) != "QCOW2_COMPRESSED_CLUSTER_VERIFIED!" {
			t.Fatalf("compressed cluster mismatch: got %q", string(gotComp))
		}
	}

	// Corrupt the Deflate stream and verify flate error is properly reported instead of swallowed.
	corruptImg := bytes.Clone(img)
	for i := int(compOff); i < int(compOff)+64; i++ {
		corruptImg[i] = 0xff
	}
	cqr, _, err := OpenQCOW2ReaderAt(bytes.NewReader(corruptImg), int64(len(corruptImg)))
	if err != nil {
		t.Fatal(err)
	}
	if _, cErr := cqr.ReadAt(make([]byte, 32), 3*clusterSize); !errors.Is(cErr, ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on corrupt deflate stream, got %v", cErr)
	}
}

func TestQCOW2v3ZstdCompressedClusterWithSectorPadding(t *testing.T) {
	const clusterBits = 12
	const clusterSize = 1 << clusterBits
	img := make([]byte, 4*clusterSize)

	binary.BigEndian.PutUint32(img[0:4], qcow2Magic)
	binary.BigEndian.PutUint32(img[4:8], 3) // v3
	binary.BigEndian.PutUint32(img[20:24], clusterBits)
	binary.BigEndian.PutUint64(img[24:32], clusterSize)
	binary.BigEndian.PutUint32(img[36:40], 1)
	binary.BigEndian.PutUint64(img[40:48], 1*clusterSize)
	binary.BigEndian.PutUint64(img[72:80], qcow2IncompatCompression) // bit 3 = compression_type
	binary.BigEndian.PutUint32(img[96:100], 112)
	img[104] = qcow2CompZstd // compression_type = 1 (zstd)

	binary.BigEndian.PutUint64(img[clusterSize:clusterSize+8], 2*clusterSize)

	plain := make([]byte, clusterSize)
	copy(plain[96:], "QCOW2_V3_ZSTD_CLUSTER_DECODED_OK!")
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	zBytes := enc.EncodeAll(plain, nil)
	_ = enc.Close()

	// Copy into 512-byte sector-aligned region at 0x3000 with trailing zero-padding bytes!
	compOff := uint64(3 * clusterSize)
	copy(img[compOff:], zBytes)
	x := 62 - (clusterBits - 8)
	nbSectors := uint64((len(zBytes) + 511) / 512)
	if nbSectors > 0 {
		nbSectors--
	}
	binary.BigEndian.PutUint64(img[2*clusterSize:2*clusterSize+8], qcow2CompressedBit|(nbSectors<<x)|compOff)

	qr, sz, err := OpenQCOW2ReaderAt(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatalf("OpenQCOW2ReaderAt zstd: %v", err)
	}
	if sz != clusterSize {
		t.Fatalf("expected virtual size %d, got %d", clusterSize, sz)
	}

	got := make([]byte, 33)
	if _, err := qr.ReadAt(got, 96); err != nil {
		t.Fatalf("ReadAt zstd cluster: %v", err)
	}
	if string(got) != "QCOW2_V3_ZSTD_CLUSTER_DECODED_OK!" {
		t.Fatalf("zstd cluster mismatch: %q", string(got))
	}
}
