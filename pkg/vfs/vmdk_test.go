// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"
)

func TestVMDKSparseHostedAndStreamOptimizedZlibGrains(t *testing.T) {
	// 1. Sparse Hosted VMDK ("KDMV", uncompressed grains):
	//    grainSize = 8 sectors (4096B), numGTEsPerGT = 4, capacity = 32 sectors (16 KiB = 4 grains):
	//      - Grain 0: unallocated (GTE = 0 -> zeros)
	//      - Grain 1: allocated at sector 4
	//      - Grain 2: zeroed GTE (GTE = 1 with vmdkFlagZeroedGTE)
	//      - Grain 3: allocated at sector 12
	hosted := make([]byte, 20*512)
	binary.LittleEndian.PutUint32(hosted[0:4], vmdkMagicLE)
	binary.LittleEndian.PutUint32(hosted[4:8], 2)                  // version 2
	binary.LittleEndian.PutUint32(hosted[8:12], vmdkFlagZeroedGTE) // zeroed GTE supported
	binary.LittleEndian.PutUint64(hosted[12:20], 32)               // 32 sectors = 16 KiB
	binary.LittleEndian.PutUint64(hosted[20:28], 8)                // 8 sectors/grain = 4 KiB
	binary.LittleEndian.PutUint32(hosted[44:48], 4)                // 4 GTEs per GT
	binary.LittleEndian.PutUint64(hosted[56:64], 1)                // GD at sector 1 (offset 512)
	binary.LittleEndian.PutUint16(hosted[77:79], vmdkCompNone)

	// GD at sector 1 -> GT[0] at sector 2
	binary.LittleEndian.PutUint32(hosted[512:516], 2)
	// GT[0] at sector 2 (offset 1024): [0, 4, 1, 12]
	binary.LittleEndian.PutUint32(hosted[1024+0:1024+4], 0)
	binary.LittleEndian.PutUint32(hosted[1024+4:1024+8], 4)
	binary.LittleEndian.PutUint32(hosted[1024+8:1024+12], 1)
	binary.LittleEndian.PutUint32(hosted[1024+12:1024+16], 12)

	copy(hosted[4*512+64:], "VMDK_HOSTED_GRAIN1_OK")
	copy(hosted[12*512+32:], "VMDK_HOSTED_GRAIN3_OK")

	vr, sz, ok, err := OpenVMDKReaderAt(bytes.NewReader(hosted), int64(len(hosted)))
	if err != nil || !ok {
		t.Fatalf("OpenVMDKReaderAt hosted: ok=%v err=%v", ok, err)
	}
	if sz != 16384 {
		t.Fatalf("expected virtual size 16384, got %d", sz)
	}

	zBuf := make([]byte, 128)
	for _, zOff := range []int64{0, 2 * 4096} {
		if _, err := vr.ReadAt(zBuf, zOff); err != nil {
			t.Fatal(err)
		}
		for i, b := range zBuf {
			if b != 0 {
				t.Fatalf("expected zero at off %d+%d, got 0x%02x", zOff, i, b)
			}
		}
	}

	got1 := make([]byte, 21)
	if _, err := vr.ReadAt(got1, 4096+64); err != nil {
		t.Fatal(err)
	}
	if string(got1) != "VMDK_HOSTED_GRAIN1_OK" {
		t.Fatalf("hosted grain 1 mismatch: %q", string(got1))
	}

	got3 := make([]byte, 21)
	if _, err := vr.ReadAt(got3, 3*4096+32); err != nil {
		t.Fatal(err)
	}
	if string(got3) != "VMDK_HOSTED_GRAIN3_OK" {
		t.Fatalf("hosted grain 3 mismatch: %q", string(got3))
	}

	// 2. StreamOptimized VMDK (version 3, gdOffset = GD_AT_END in header, footer at EOF-1024,
	//    EOS marker at EOF-512, VmdkGrainMarker + RFC 1950 zlib compressed grain)
	var stream bytes.Buffer
	hdr := make([]byte, 512)
	binary.LittleEndian.PutUint32(hdr[0:4], vmdkMagicLE)
	binary.LittleEndian.PutUint32(hdr[4:8], 3)
	binary.LittleEndian.PutUint32(hdr[8:12], vmdkFlagCompressed|vmdkFlagMarkers)
	binary.LittleEndian.PutUint64(hdr[12:20], 16) // 8 KiB (2 grains of 4 KiB)
	binary.LittleEndian.PutUint64(hdr[20:28], 8)  // 8 sectors = 4 KiB grain
	binary.LittleEndian.PutUint32(hdr[44:48], 4)
	binary.LittleEndian.PutUint64(hdr[56:64], vmdkGDAtEnd)
	binary.LittleEndian.PutUint16(hdr[77:79], vmdkCompDeflate)
	stream.Write(hdr) // Sector 0

	// Compressed Grain #1 at Sector 1 (logical LBA = 8): 12-byte marker + zlib data padded to 512B
	plainGrain := make([]byte, 4096)
	copy(plainGrain[128:], "VMDK_STREAM_OPTIMIZED_ZLIB_OK!")
	var zComp bytes.Buffer
	zw := zlib.NewWriter(&zComp)
	_, _ = zw.Write(plainGrain)
	_ = zw.Close()

	grainSec := uint32(stream.Len() / 512)
	var marker [12]byte
	binary.LittleEndian.PutUint64(marker[0:8], 8) // LBA 8
	binary.LittleEndian.PutUint32(marker[8:12], uint32(zComp.Len()))
	stream.Write(marker[:])
	stream.Write(zComp.Bytes())
	if rem := stream.Len() % 512; rem != 0 {
		stream.Write(make([]byte, 512-rem))
	}

	// GT at current sector
	gtSec := uint32(stream.Len() / 512)
	gt := make([]byte, 512)
	binary.LittleEndian.PutUint32(gt[0:4], 0)        // Grain 0 sparse
	binary.LittleEndian.PutUint32(gt[4:8], grainSec) // Grain 1 compressed
	stream.Write(gt)

	// GD at current sector
	gdSec := uint64(stream.Len() / 512)
	gd := make([]byte, 512)
	binary.LittleEndian.PutUint32(gd[0:4], gtSec)
	stream.Write(gd)

	// Footer marker (512B) + Footer SparseExtentHeader (512B at EOF-1024) + EOS marker (512B at EOF-512)
	footerMarker := make([]byte, 512)
	binary.LittleEndian.PutUint64(footerMarker[0:8], 1)
	binary.LittleEndian.PutUint32(footerMarker[12:16], 3) // MARKER_FOOTER
	stream.Write(footerMarker)

	footerHdr := bytes.Clone(hdr)
	binary.LittleEndian.PutUint64(footerHdr[56:64], gdSec)
	stream.Write(footerHdr)

	eosMarker := make([]byte, 512)
	stream.Write(eosMarker)

	svr, ssz, sok, serr := OpenVMDKReaderAt(bytes.NewReader(stream.Bytes()), int64(stream.Len()))
	if serr != nil || !sok {
		t.Fatalf("OpenVMDKReaderAt streamOptimized: ok=%v err=%v", sok, serr)
	}
	if ssz != 8192 {
		t.Fatalf("expected streamOptimized size 8192, got %d", ssz)
	}

	for range 2 {
		gotStream := make([]byte, 30)
		if _, err := svr.ReadAt(gotStream, 4096+128); err != nil {
			t.Fatal(err)
		}
		if string(gotStream) != "VMDK_STREAM_OPTIMIZED_ZLIB_OK!" {
			t.Fatalf("streamOptimized mismatch: %q", string(gotStream))
		}
	}
}
