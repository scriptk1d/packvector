// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"io"
)

var gptSignature = []byte("EFI PART")

// PartitionSpan describes one discovered MBR or GPT partition byte range inside a raw disk image.
type PartitionSpan struct {
	Offset  int64
	Size    int64
	MBRType byte     // Non-zero for MBR partitions
	GPTType [16]byte // Non-zero for GPT partitions
	IsGPT   bool
}

// DiscoverDiskPartitions inspects an MBR (LBA 0) and optional GPT header (LBA 1)
// and returns candidate partition byte ranges within totalSize.
func DiscoverDiskPartitions(r io.ReaderAt, totalSize int64) []PartitionSpan {
	if r == nil || totalSize < 1024 {
		return nil
	}
	var lba01 [1024]byte
	if n, _ := r.ReadAt(lba01[:], 0); n < 512 {
		return nil
	}

	var spans []PartitionSpan

	// 1. Check GPT header at LBA 1 (offset 512) first.
	if totalSize >= 1024 && bytes.Equal(lba01[512:520], gptSignature) {
		partEntryLBA := int64(binary.LittleEndian.Uint64(lba01[512+72 : 512+80]))
		numEntries := int(binary.LittleEndian.Uint32(lba01[512+80 : 512+84]))
		entrySize := int(binary.LittleEndian.Uint32(lba01[512+84 : 512+88]))
		if partEntryLBA >= 2 && entrySize >= 128 && entrySize <= 512 && numEntries > 0 {
			numEntries = min(numEntries, 128)
			tableOff := partEntryLBA * 512
			tableLen := int64(numEntries) * int64(entrySize)
			if tableOff > 0 && tableOff+tableLen <= totalSize {
				buf := make([]byte, tableLen)
				if _, err := r.ReadAt(buf, tableOff); err == nil {
					var zeroGUID [16]byte
					for i := range numEntries {
						ent := buf[i*entrySize : (i+1)*entrySize]
						var typeGUID [16]byte
						copy(typeGUID[:], ent[0:16])
						if typeGUID == zeroGUID {
							continue
						}
						firstLBA := int64(binary.LittleEndian.Uint64(ent[32:40]))
						lastLBA := int64(binary.LittleEndian.Uint64(ent[40:48]))
						if firstLBA <= 0 || lastLBA < firstLBA {
							continue
						}
						off := firstLBA * 512
						sz := (lastLBA - firstLBA + 1) * 512
						if off < totalSize {
							spans = append(spans, PartitionSpan{
								Offset:  off,
								Size:    min(sz, totalSize-off),
								GPTType: typeGUID,
								IsGPT:   true,
							})
						}
					}
				}
			}
		}
	}

	// 2. Fallback to legacy MBR partition entries if no GPT partitions were found.
	if len(spans) == 0 && lba01[510] == 0x55 && lba01[511] == 0xaa {
		for i := range 4 {
			off := 446 + i*16
			pType := lba01[off+4]
			if pType == 0 || pType == 0xee { // empty or protective GPT
				continue
			}
			lba := int64(binary.LittleEndian.Uint32(lba01[off+8 : off+12]))
			secs := int64(binary.LittleEndian.Uint32(lba01[off+12 : off+16]))
			byteOff := lba * 512
			if byteOff > 0 && byteOff+512 <= totalSize {
				sz := secs * 512
				if sz <= 0 || byteOff+sz > totalSize {
					sz = totalSize - byteOff
				}
				spans = append(spans, PartitionSpan{
					Offset:  byteOff,
					Size:    sz,
					MBRType: pType,
				})
			}
		}
	}
	return spans
}
