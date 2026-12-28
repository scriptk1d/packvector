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
)

func TestDMGReaderAtRawZeroAndZlibUDZO(t *testing.T) {
	// Build a minimal valid Apple UDIF .dmg (4 virtual sectors = 2048 bytes):
	//   - Sector 0 (0..511):    RAW uncompressed
	//   - Sector 1 (512..1023): ZERO fill
	//   - Sector 2..3 (1024..2047): Zlib (UDZO, 0x80000005)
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

	// Build mish table (204B header + 4 chunk entries * 40B = 364B)
	mish := make([]byte, 204+4*40)
	copy(mish[0:4], "mish")
	binary.BigEndian.PutUint32(mish[4:8], 1)
	binary.BigEndian.PutUint64(mish[8:16], 0)  // firstSector = 0
	binary.BigEndian.PutUint64(mish[16:24], 4) // 4 sectors
	binary.BigEndian.PutUint64(mish[24:32], 0) // dataStart = 0
	binary.BigEndian.PutUint32(mish[200:204], 4)

	putChunk := func(idx int, cType uint32, secNum, secCnt, cOff, cLen uint64) {
		e := mish[204+idx*40 : 204+(idx+1)*40]
		binary.BigEndian.PutUint32(e[0:4], cType)
		binary.BigEndian.PutUint64(e[8:16], secNum)
		binary.BigEndian.PutUint64(e[16:24], secCnt)
		binary.BigEndian.PutUint64(e[24:32], cOff)
		binary.BigEndian.PutUint64(e[32:40], cLen)
	}
	putChunk(0, dmgChunkRaw, 0, 1, rawOff, 512)
	putChunk(1, dmgChunkZero, 1, 1, 0, 0)
	putChunk(2, dmgChunkZlib, 2, 2, zOff, uint64(zBuf.Len()))
	putChunk(3, dmgChunkEnd, 4, 0, 0, 0)

	xmlPlist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>resource-fork</key><dict><key>blkx</key><array>
<dict><key>Data</key><data>%s</data></dict>
</array></dict></dict></plist>`, base64.StdEncoding.EncodeToString(mish))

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
	binary.BigEndian.PutUint64(koly[492:500], 4)
	dmg.Write(koly)

	dr, sz, err := OpenDMGReaderAt(bytes.NewReader(dmg.Bytes()), int64(dmg.Len()))
	if err != nil {
		t.Fatalf("OpenDMGReaderAt: %v", err)
	}
	if sz != 2048 {
		t.Fatalf("expected virtual size 2048, got %d", sz)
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

	gotUDZO := make([]byte, 23)
	if _, err := dr.ReadAt(gotUDZO, 1024+64); err != nil {
		t.Fatal(err)
	}
	if string(gotUDZO) != "DMG_UDZO_ZLIB_VERIFIED!" {
		t.Fatalf("UDZO zlib chunk mismatch: %q", string(gotUDZO))
	}
}
