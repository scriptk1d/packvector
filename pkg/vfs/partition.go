// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"io"
	"slices"
	"strings"
	"unicode/utf16"
)

var gptSignature = []byte("EFI PART")

const maxMBREBRHops = 32

// PartitionSpan describes one discovered GPT, APM, or MBR/EBR partition byte range inside a raw disk image.
type PartitionSpan struct {
	Offset  int64
	Size    int64
	MBRType byte     // Non-zero for MBR/EBR partitions
	GPTType [16]byte // Non-zero for GPT partitions
	GPTName string   // Optional UTF-16LE partition name from GPT entry
	APMType string   // Non-empty for Apple Partition Map (APM) partitions
	APMName string   // Optional partition name from APM
	IsGPT   bool
	IsAPM   bool
}

func mulSectorOffset(lba uint64, sectorSize, limit int64) (int64, bool) {
	if sectorSize <= 0 || limit <= 0 {
		return 0, false
	}
	maxLBA := uint64(limit) / uint64(sectorSize)
	if lba > maxLBA {
		return 0, false
	}
	return int64(lba) * sectorSize, true
}

func mulSectorSize(sectors uint64, sectorSize, avail int64) int64 {
	if sectorSize <= 0 || avail <= 0 {
		return 0
	}
	if sectors == 0 {
		return avail
	}
	maxSecs := uint64(avail) / uint64(sectorSize)
	if sectors > maxSecs {
		return avail
	}
	sz := int64(sectors) * sectorSize
	if sz <= 0 || sz > avail {
		return avail
	}
	return sz
}

func parseGPTAtSectorSize(r io.ReaderAt, totalSize, sectorSize int64) []PartitionSpan {
	if sectorSize <= 0 || totalSize < 2*sectorSize {
		return nil
	}
	var hdr [512]byte
	if n, _ := r.ReadAt(hdr[:], sectorSize); n < 92 {
		return nil
	}
	if !bytes.Equal(hdr[0:8], gptSignature) {
		return nil
	}
	partEntryLBA := binary.LittleEndian.Uint64(hdr[72:80])
	numEntriesU := binary.LittleEndian.Uint32(hdr[80:84])
	entrySizeU := binary.LittleEndian.Uint32(hdr[84:88])
	if partEntryLBA < 2 || entrySizeU < 128 || entrySizeU > 4096 || numEntriesU == 0 {
		return nil
	}
	numEntries := int(min(numEntriesU, 256))
	entrySize := int(entrySizeU)
	tableOff, ok := mulSectorOffset(partEntryLBA, sectorSize, totalSize)
	if !ok || tableOff <= 0 {
		return nil
	}
	tableLen := int64(numEntries) * int64(entrySize)
	if tableLen <= 0 || tableLen > totalSize-tableOff {
		return nil
	}

	buf := make([]byte, tableLen)
	if _, err := r.ReadAt(buf, tableOff); err != nil {
		return nil
	}

	var spans []PartitionSpan
	var zeroGUID [16]byte
	for i := range numEntries {
		ent := buf[i*entrySize : (i+1)*entrySize]
		var typeGUID [16]byte
		copy(typeGUID[:], ent[0:16])
		if typeGUID == zeroGUID {
			continue
		}
		firstLBA := binary.LittleEndian.Uint64(ent[32:40])
		lastLBA := binary.LittleEndian.Uint64(ent[40:48])
		if firstLBA == 0 || lastLBA < firstLBA {
			continue
		}
		off, ok := mulSectorOffset(firstLBA, sectorSize, totalSize)
		if !ok || off <= 0 || off >= totalSize {
			continue
		}
		secCount := lastLBA - firstLBA
		var sz int64
		if secCount == ^uint64(0) {
			sz = totalSize - off
		} else {
			sz = mulSectorSize(secCount+1, sectorSize, totalSize-off)
		}
		if sz <= 0 {
			continue
		}
		spans = append(spans, PartitionSpan{
			Offset:  off,
			Size:    sz,
			GPTType: typeGUID,
			GPTName: decodeGPTNameUTF16LE(ent[56:128]),
			IsGPT:   true,
		})
	}
	return spans
}

func decodeGPTNameUTF16LE(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	u16 := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		v := binary.LittleEndian.Uint16(raw[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	if len(u16) == 0 {
		return ""
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

func trimAPMCString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}

func isPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func classifyAPMType(partType string) (skip bool, priority int) {
	lower := strings.ToLower(partType)
	switch lower {
	case "", "apple_partition_map", "apple_free", "apple_extra", "apple_scratch", "apple_patches", "apple_void":
		return true, 0
	}
	if strings.HasPrefix(lower, "apple_driver") ||
		strings.HasPrefix(lower, "apple_loader") ||
		strings.HasPrefix(lower, "apple_fwdriver") ||
		strings.HasPrefix(lower, "apple_boot_raid") {
		return true, 0
	}
	switch lower {
	case "apple_hfs", "apple_hfsx", "apple_apfs", "apple_ufs", "apple_unix_svr2":
		return false, 3
	}
	if strings.HasPrefix(lower, "dos_fat") || strings.HasPrefix(lower, "windows_") || strings.HasPrefix(lower, "linux") {
		return false, 2
	}
	return false, 1
}

func parseAPMPartitions(r io.ReaderAt, totalSize int64, head0 []byte) []PartitionSpan {
	candidates := []int64{512, 2048, 4096}
	if len(head0) >= 4 && head0[0] == 'E' && head0[1] == 'R' {
		ddmBlk := int64(binary.BigEndian.Uint16(head0[2:4]))
		if ddmBlk == 512 || ddmBlk == 2048 || ddmBlk == 4096 {
			ordered := []int64{ddmBlk}
			for _, c := range candidates {
				if c != ddmBlk {
					ordered = append(ordered, c)
				}
			}
			candidates = ordered
		}
	}

	type scoredAPM struct {
		span     PartitionSpan
		priority int
	}

	var ent [512]byte
	for _, secSz := range candidates {
		if totalSize < secSz+512 {
			continue
		}
		if n, _ := r.ReadAt(ent[:], secSz); n < 512 {
			continue
		}
		if ent[0] != 'P' || ent[1] != 'M' || ent[2] != 0 || ent[3] != 0 {
			continue
		}
		mapCnt := binary.BigEndian.Uint32(ent[4:8])
		if mapCnt == 0 || mapCnt > 256 {
			continue
		}
		firstType := trimAPMCString(ent[48:80])
		if !isPrintableASCII(firstType) {
			continue
		}

		limit := min(int(mapCnt), 64)
		var found []scoredAPM
		for idx := 1; idx <= limit; idx++ {
			entryOff, ok := mulSectorOffset(uint64(idx), secSz, totalSize)
			if !ok || totalSize-entryOff < 512 {
				break
			}
			if idx > 1 {
				if n, _ := r.ReadAt(ent[:], entryOff); n < 512 {
					break
				}
				if ent[0] != 'P' || ent[1] != 'M' {
					break
				}
			}
			pName := trimAPMCString(ent[16:48])
			pType := trimAPMCString(ent[48:80])
			skip, prio := classifyAPMType(pType)
			if skip {
				continue
			}

			pyStart := uint64(binary.BigEndian.Uint32(ent[8:12]))
			blkCnt := uint64(binary.BigEndian.Uint32(ent[12:16]))
			lgStart := uint64(binary.BigEndian.Uint32(ent[80:84]))
			dataCnt := uint64(binary.BigEndian.Uint32(ent[84:88]))
			if blkCnt == 0 {
				continue
			}
			startBlk := pyStart
			countBlk := blkCnt
			if lgStart < blkCnt {
				startBlk = pyStart + lgStart
				countBlk = blkCnt - lgStart
				if dataCnt > 0 && dataCnt <= countBlk {
					countBlk = dataCnt
				}
			}
			off, ok := mulSectorOffset(startBlk, secSz, totalSize)
			if !ok || off <= 0 || off >= totalSize {
				continue
			}
			sz := mulSectorSize(countBlk, secSz, totalSize-off)
			if sz <= 0 {
				continue
			}
			found = append(found, scoredAPM{
				span: PartitionSpan{
					Offset:  off,
					Size:    sz,
					APMType: pType,
					APMName: pName,
					IsAPM:   true,
				},
				priority: prio,
			})
		}
		if len(found) > 0 {
			slices.SortFunc(found, func(a, b scoredAPM) int {
				if a.priority != b.priority {
					return cmp.Compare(b.priority, a.priority)
				}
				if a.span.Size != b.span.Size {
					return cmp.Compare(b.span.Size, a.span.Size)
				}
				return cmp.Compare(a.span.Offset, b.span.Offset)
			})
			out := make([]PartitionSpan, len(found))
			for i := range found {
				out[i] = found[i].span
			}
			return out
		}
	}
	return nil
}

func isMBRExtendedType(pType byte) bool {
	return pType == 0x05 || pType == 0x0f || pType == 0x85
}

func parseMBRExtendedChain(r io.ReaderAt, totalSize int64, extBaseLBA uint64) []PartitionSpan {
	if extBaseLBA == 0 {
		return nil
	}
	var spans []PartitionSpan
	visited := make(map[uint64]bool, 8)
	curEBRLBA := extBaseLBA
	var ebr [512]byte

	for hop := 0; hop < maxMBREBRHops; hop++ {
		if curEBRLBA == 0 || visited[curEBRLBA] {
			break
		}
		visited[curEBRLBA] = true

		ebrOff, ok := mulSectorOffset(curEBRLBA, 512, totalSize)
		if !ok || ebrOff <= 0 || totalSize-ebrOff < 512 {
			break
		}
		if n, _ := r.ReadAt(ebr[:], ebrOff); n < 512 {
			break
		}
		if ebr[510] != 0x55 || ebr[511] != 0xaa {
			break
		}

		var nextEBRLBA uint64
		for j := range 4 {
			off := 446 + j*16
			eType := ebr[off+4]
			if eType == 0 || eType == 0xee {
				continue
			}
			relLBA := uint64(binary.LittleEndian.Uint32(ebr[off+8 : off+12]))
			secs := uint64(binary.LittleEndian.Uint32(ebr[off+12 : off+16]))
			if relLBA == 0 {
				continue
			}
			if isMBRExtendedType(eType) {
				if nextEBRLBA == 0 && relLBA <= ^uint64(0)-extBaseLBA {
					nextEBRLBA = extBaseLBA + relLBA
				}
				continue
			}
			if relLBA > ^uint64(0)-curEBRLBA {
				continue
			}
			logLBA := curEBRLBA + relLBA
			byteOff, ok := mulSectorOffset(logLBA, 512, totalSize)
			if !ok || byteOff <= 0 || totalSize-byteOff < 512 {
				continue
			}
			sz := mulSectorSize(secs, 512, totalSize-byteOff)
			spans = append(spans, PartitionSpan{
				Offset:  byteOff,
				Size:    sz,
				MBRType: eType,
			})
		}
		if nextEBRLBA == 0 {
			break
		}
		curEBRLBA = nextEBRLBA
	}
	return spans
}

// DiscoverDiskPartitions inspects GPT (512e and 4Kn), Apple Partition Map (APM at 512/2048/4096),
// and MBR (+ EBR extended logical partition chains up to 32 hops) within totalSize.
func DiscoverDiskPartitions(r io.ReaderAt, totalSize int64) []PartitionSpan {
	if r == nil || totalSize < 1024 {
		return nil
	}
	var lba0 [512]byte
	if n, _ := r.ReadAt(lba0[:], 0); n < 512 {
		return nil
	}

	// 1. Check standard 512-byte GPT (LBA 1 = offset 512), then 4Kn GPT (LBA 1 = offset 4096).
	if spans := parseGPTAtSectorSize(r, totalSize, 512); len(spans) > 0 {
		return spans
	}
	if totalSize >= 8192 {
		if spans := parseGPTAtSectorSize(r, totalSize, 4096); len(spans) > 0 {
			return spans
		}
	}

	// 2. Check Apple Partition Map (APM, "PM" at sector 1: 512 / 2048 / 4096).
	if spans := parseAPMPartitions(r, totalSize, lba0[:]); len(spans) > 0 {
		return spans
	}

	// 3. Fallback to legacy MBR + Extended Boot Record (EBR) logical partition chains.
	var spans []PartitionSpan
	if lba0[510] == 0x55 && lba0[511] == 0xaa {
		for i := range 4 {
			off := 446 + i*16
			pType := lba0[off+4]
			if pType == 0 || pType == 0xee { // empty or protective GPT
				continue
			}
			lba := uint64(binary.LittleEndian.Uint32(lba0[off+8 : off+12]))
			secs := uint64(binary.LittleEndian.Uint32(lba0[off+12 : off+16]))
			if isMBRExtendedType(pType) {
				spans = append(spans, parseMBRExtendedChain(r, totalSize, lba)...)
				continue
			}
			byteOff, ok := mulSectorOffset(lba, 512, totalSize)
			if ok && byteOff > 0 && totalSize-byteOff >= 512 {
				sz := mulSectorSize(secs, 512, totalSize-byteOff)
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

// UnwrapFirstPartition returns a virtual SectionReader over the primary discovered GPT, APM, or MBR partition,
// or returns (r, totalSize, false) when r does not carry a partition table.
func UnwrapFirstPartition(r io.ReaderAt, totalSize int64) (io.ReaderAt, int64, bool) {
	spans := DiscoverDiskPartitions(r, totalSize)
	if len(spans) == 0 {
		return r, totalSize, false
	}
	sp := spans[0]
	return io.NewSectionReader(r, sp.Offset, sp.Size), sp.Size, true
}
