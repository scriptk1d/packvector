// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestPartition4KnGPTOverflowGuardAPMAndMBREBR(t *testing.T) {
	// 1. 4Kn GPT (sector size = 4096, "EFI PART" at offset 4096) + malicious overflow entry
	img4k := make([]byte, 10*4096)
	copy(img4k[4096:4104], "EFI PART")
	binary.LittleEndian.PutUint64(img4k[4096+72:4096+80], 2)   // partEntryLBA = 2 -> offset 8192
	binary.LittleEndian.PutUint32(img4k[4096+80:4096+84], 2)   // 2 entries
	binary.LittleEndian.PutUint32(img4k[4096+84:4096+88], 128) // 128B entry

	// Entry 0: malicious LBA that would wrap signed int64 if multiplied naively
	ent0 := img4k[8192 : 8192+128]
	ent0[0] = 0x11
	binary.LittleEndian.PutUint64(ent0[32:40], uint64(1)<<55)
	binary.LittleEndian.PutUint64(ent0[40:48], (uint64(1)<<55)+10)

	// Entry 1: valid 4Kn partition spanning LBA 4..7 (offset 16384, size 16384)
	ent1 := img4k[8192+128 : 8192+256]
	ent1[0] = 0x22
	binary.LittleEndian.PutUint64(ent1[32:40], 4)
	binary.LittleEndian.PutUint64(ent1[40:48], 7)

	spans := DiscoverDiskPartitions(bytes.NewReader(img4k), int64(len(img4k)))
	if len(spans) != 1 || !spans[0].IsGPT || spans[0].Offset != 4*4096 || spans[0].Size != 4*4096 {
		t.Fatalf("unexpected 4Kn GPT spans: %+v", spans)
	}

	// 2. Apple Partition Map (APM) at 2048-byte blocks with Apple_partition_map, smaller Apple_HFS, larger Apple_HFSX, and Apple_Free
	apmImg := make([]byte, 32*2048)
	copy(apmImg[0:2], "ER")
	binary.BigEndian.PutUint16(apmImg[2:4], 2048)

	putAPMEntry := func(slot int, total uint32, startBlk, cntBlk uint32, name, pType string) {
		e := apmImg[slot*2048 : slot*2048+512]
		copy(e[0:2], "PM")
		binary.BigEndian.PutUint32(e[4:8], total)
		binary.BigEndian.PutUint32(e[8:12], startBlk)
		binary.BigEndian.PutUint32(e[12:16], cntBlk)
		copy(e[16:48], name)
		copy(e[48:80], pType)
	}
	putAPMEntry(1, 4, 1, 4, "Apple", "Apple_partition_map")
	putAPMEntry(2, 4, 5, 4, "SmallHFS", "Apple_HFS")
	putAPMEntry(3, 4, 9, 16, "MainHFSX", "Apple_HFSX")
	putAPMEntry(4, 4, 25, 7, "Extra", "Apple_Free")

	apmSpans := DiscoverDiskPartitions(bytes.NewReader(apmImg), int64(len(apmImg)))
	if len(apmSpans) != 2 || !apmSpans[0].IsAPM {
		t.Fatalf("expected 2 APM data partitions, got %+v", apmSpans)
	}
	// Largest Apple_HFSX (16 * 2048 = 32768 at 9 * 2048 = 18432) must be selected first!
	if apmSpans[0].APMType != "Apple_HFSX" || apmSpans[0].Offset != 9*2048 || apmSpans[0].Size != 16*2048 {
		t.Fatalf("expected largest Apple_HFSX first, got %+v", apmSpans[0])
	}

	// 3. MBR + EBR logical partition chain (with cycle guard)
	mbrImg := make([]byte, 32*512)
	mbrImg[510], mbrImg[511] = 0x55, 0xaa
	// Primary slot 0: Extended LBA (0x0F) starting at LBA 4, length 28
	p0 := mbrImg[446 : 446+16]
	p0[4] = 0x0f
	binary.LittleEndian.PutUint32(p0[8:12], 4)
	binary.LittleEndian.PutUint32(p0[12:16], 28)

	// EBR #1 at LBA 4: logical partition at relLBA=1 (LBA 5, len 6, type 0x83), next EBR at extBase+8 (LBA 12)
	ebr1 := mbrImg[4*512 : 5*512]
	ebr1[510], ebr1[511] = 0x55, 0xaa
	ebr1[446+4] = 0x83
	binary.LittleEndian.PutUint32(ebr1[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(ebr1[446+12:446+16], 6)
	ebr1[462+4] = 0x05
	binary.LittleEndian.PutUint32(ebr1[462+8:462+12], 8) // extBase(4) + 8 = LBA 12

	// EBR #2 at LBA 12: logical partition at relLBA=2 (LBA 14, len 10, type 0x07), plus malicious cycle back to extBase+0 (LBA 4)
	ebr2 := mbrImg[12*512 : 13*512]
	ebr2[510], ebr2[511] = 0x55, 0xaa
	ebr2[446+4] = 0x07
	binary.LittleEndian.PutUint32(ebr2[446+8:446+12], 2)
	binary.LittleEndian.PutUint32(ebr2[446+12:446+16], 10)
	ebr2[462+4] = 0x05
	// Pointing back to relLBA=8 (same LBA 12) tests cycle termination
	binary.LittleEndian.PutUint32(ebr2[462+8:462+12], 8)

	mbrSpans := DiscoverDiskPartitions(bytes.NewReader(mbrImg), int64(len(mbrImg)))
	if len(mbrSpans) != 2 {
		t.Fatalf("expected 2 EBR logical partitions, got %+v", mbrSpans)
	}
	if mbrSpans[0].Offset != 5*512 || mbrSpans[0].Size != 6*512 || mbrSpans[0].MBRType != 0x83 {
		t.Fatalf("unexpected EBR logical #1: %+v", mbrSpans[0])
	}
	if mbrSpans[1].Offset != 14*512 || mbrSpans[1].Size != 10*512 || mbrSpans[1].MBRType != 0x07 {
		t.Fatalf("unexpected EBR logical #2: %+v", mbrSpans[1])
	}
}
