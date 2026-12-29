// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/ulikunitz/xz"
)

func TestDMGReaderAtRawZeroZlibNestedXMLAndULMO(t *testing.T) {
	// Build a multi-partition Apple UDIF .dmg (6 virtual sectors = 3072 bytes):
	//   Partition 0 (mish #1, contains a nested <array> tag inside its <dict>!):
	//     - Sector 0 (0..511):    RAW uncompressed
	//     - Sector 1 (512..1023): ZERO fill
	//     - Sector 2..3 (1024..2047): Zlib (UDZO, 0x80000005)
	//   Partition 1 (mish #2, after the nested </array> — tests multi-partition XML depth fix + ULMO 0x80000008 XZ):
	//     - Sector 4..5 (2048..3071): XZ / LZMA (ULMO, 0x80000008)
	var dataFork bytes.Buffer

	sec0 := make([]byte, 512)
	copy(sec0, "DMG_RAW_SECTOR0_OK")
	rawOff := uint64(dataFork.Len())
	dataFork.Write(sec0)

	sec23 := make([]byte, 1024)
	copy(sec23[64:], "DMG_UDZO_ZLIB_VERIFIED!")
	var zBuf bytes.Buffer
	zw := zlib.NewWriter(&zBuf)
	_, _ = zw.Write(sec23)
	_ = zw.Close()
	zOff := uint64(dataFork.Len())
	dataFork.Write(zBuf.Bytes())

	sec45 := make([]byte, 1024)
	copy(sec45[32:], "DMG_ULMO_XZ_MULTI_PART_OK!")
	var xzBuf bytes.Buffer
	xw, err := xz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = xw.Write(sec45)
	_ = xw.Close()
	xzOff := uint64(dataFork.Len())
	dataFork.Write(xzBuf.Bytes())

	putChunk := func(mish []byte, idx int, cType uint32, secNum, secCnt, cOff, cLen uint64) {
		e := mish[204+idx*40 : 204+(idx+1)*40]
		binary.BigEndian.PutUint32(e[0:4], cType)
		binary.BigEndian.PutUint64(e[8:16], secNum)
		binary.BigEndian.PutUint64(e[16:24], secCnt)
		binary.BigEndian.PutUint64(e[24:32], cOff)
		binary.BigEndian.PutUint64(e[32:40], cLen)
	}

	mish1 := make([]byte, 204+4*40)
	copy(mish1[0:4], "mish")
	binary.BigEndian.PutUint32(mish1[4:8], 1)
	binary.BigEndian.PutUint64(mish1[8:16], 0)
	binary.BigEndian.PutUint64(mish1[16:24], 4)
	binary.BigEndian.PutUint64(mish1[24:32], 0)
	binary.BigEndian.PutUint32(mish1[200:204], 4)
	putChunk(mish1, 0, dmgChunkRaw, 0, 1, rawOff, 512)
	putChunk(mish1, 1, dmgChunkZero, 1, 1, 0, 0)
	putChunk(mish1, 2, dmgChunkZlib, 2, 2, zOff, uint64(zBuf.Len()))
	putChunk(mish1, 3, dmgChunkEnd, 4, 0, 0, 0)

	mish2 := make([]byte, 204+2*40)
	copy(mish2[0:4], "mish")
	binary.BigEndian.PutUint32(mish2[4:8], 1)
	binary.BigEndian.PutUint64(mish2[8:16], 4) // firstSector = 4
	binary.BigEndian.PutUint64(mish2[16:24], 2)
	binary.BigEndian.PutUint64(mish2[24:32], 0)
	binary.BigEndian.PutUint32(mish2[200:204], 2)
	putChunk(mish2, 0, dmgChunkLZMA, 0, 2, xzOff, uint64(xzBuf.Len()))
	putChunk(mish2, 1, dmgChunkEnd, 2, 0, 0, 0)

	xmlPlist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>resource-fork</key><dict><key>blkx</key><array>
<dict><key>NestedMeta</key><array><string>inner</string></array><key>Data</key><data>%s</data></dict>
<dict><key>Name</key><string>Apple_HFS</string><key>Data</key><data>%s</data></dict>
</array></dict></dict></plist>`,
		base64.StdEncoding.EncodeToString(mish1),
		base64.StdEncoding.EncodeToString(mish2),
	)

	var dmg bytes.Buffer
	dmg.Write(dataFork.Bytes())
	xmlOff := uint64(dmg.Len())
	dmg.WriteString(xmlPlist)

	koly := make([]byte, 512)
	copy(koly[0:4], "koly")
	binary.BigEndian.PutUint32(koly[4:8], 4)
	binary.BigEndian.PutUint32(koly[8:12], 512)
	binary.BigEndian.PutUint64(koly[24:32], 0)
	binary.BigEndian.PutUint64(koly[32:40], uint64(dataFork.Len()))
	binary.BigEndian.PutUint64(koly[216:224], xmlOff)
	binary.BigEndian.PutUint64(koly[224:232], uint64(len(xmlPlist)))
	binary.BigEndian.PutUint64(koly[492:500], 6)
	dmg.Write(koly)

	dr, sz, err := OpenDMGReaderAt(bytes.NewReader(dmg.Bytes()), int64(dmg.Len()))
	if err != nil {
		t.Fatalf("OpenDMGReaderAt: %v", err)
	}
	if sz != 3072 {
		t.Fatalf("expected virtual size 3072, got %d", sz)
	}

	got0 := make([]byte, 18)
	if _, err := dr.ReadAt(got0, 0); err != nil {
		t.Fatal(err)
	}
	if string(got0) != "DMG_RAW_SECTOR0_OK" {
		t.Fatalf("raw sector 0 mismatch: %q", string(got0))
	}

	gotZ := make([]byte, 512)
	if _, err := dr.ReadAt(gotZ, 512); err != nil {
		t.Fatal(err)
	}
	for i, b := range gotZ {
		if b != 0 {
			t.Fatalf("expected zero in sector 1 at %d, got 0x%02x", i, b)
		}
	}

	// Alternating reads between Zlib span and ULMO span also exercise the 8-slot LRU cache.
	for range 2 {
		gotUDZO := make([]byte, 23)
		if _, err := dr.ReadAt(gotUDZO, 1024+64); err != nil {
			t.Fatal(err)
		}
		if string(gotUDZO) != "DMG_UDZO_ZLIB_VERIFIED!" {
			t.Fatalf("UDZO zlib chunk mismatch: %q", string(gotUDZO))
		}

		gotULMO := make([]byte, 26)
		if _, err := dr.ReadAt(gotULMO, 2048+32); err != nil {
			t.Fatal(err)
		}
		if string(gotULMO) != "DMG_ULMO_XZ_MULTI_PART_OK!" {
			t.Fatalf("ULMO xz chunk mismatch: %q", string(gotULMO))
		}
	}
}
