// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

var (
	zipCDMagic         = []byte{'P', 'K', 0x01, 0x02}
	zip64EOCDMagic     = []byte{'P', 'K', 0x06, 0x06}
	zip64EOCDLocMagic  = []byte{'P', 'K', 0x06, 0x07}
	extraIDZip64       = uint16(0x0001)
	extraIDUnicodePath = uint16(0x7075)
)

type multiDiskSource interface {
	PartOffsets() []int64
	PartSizes() []int64
}

// maybeNormalizeMultiDisk detects WinZip multi-disk split archives (.z01/.z02/.../.zip)
// stitched by vfs.MultiVolumeReaderAt and wraps r in a lightweight virtual ReaderAt whose
// Central Directory and EOCD/ZIP64-EOCD records are normalized to single-disk global offsets.
func maybeNormalizeMultiDisk(r io.ReaderAt, size int64) (io.ReaderAt, int64, int, error) {
	mv, ok := r.(multiDiskSource)
	if !ok {
		return r, size, 1, nil
	}
	partOffsets := mv.PartOffsets()
	partSizes := mv.PartSizes()
	if len(partOffsets) <= 1 || len(partOffsets) != len(partSizes) {
		return r, size, 1, nil
	}

	eocdOff, eocdBuf, err := findEOCD(r, size)
	if err != nil {
		return r, size, 1, nil
	}

	diskNbr := uint32(binary.LittleEndian.Uint16(eocdBuf[4:6]))
	cdStartDisk := uint32(binary.LittleEndian.Uint16(eocdBuf[6:8]))
	totalEntries := uint64(binary.LittleEndian.Uint16(eocdBuf[10:12]))
	cdSize := uint64(binary.LittleEndian.Uint32(eocdBuf[12:16]))
	cdOffset := uint64(binary.LittleEndian.Uint32(eocdBuf[16:20]))
	commentLen := int(binary.LittleEndian.Uint16(eocdBuf[20:22]))
	comment := eocdBuf[22 : 22+commentLen]

	totalDisks := int(diskNbr) + 1
	hasZip64 := false

	// Check for ZIP64 EOCD Locator immediately preceding EOCD.
	if eocdOff >= 20 {
		var loc [20]byte
		if n, rErr := r.ReadAt(loc[:], eocdOff-20); rErr == nil && n == 20 && bytes.Equal(loc[0:4], zip64EOCDLocMagic) {
			z64Disk := binary.LittleEndian.Uint32(loc[4:8])
			z64RelOff := binary.LittleEndian.Uint64(loc[8:16])
			z64TotalDisks := binary.LittleEndian.Uint32(loc[16:20])
			if z64TotalDisks > 0 {
				totalDisks = int(z64TotalDisks)
			}
			if int(z64Disk) >= len(partOffsets) {
				return nil, 0, 0, fmt.Errorf("%w: zip64 EOCD disk %d out of range", vfs.ErrMissingVolume, z64Disk)
			}
			z64GlobalOff := partOffsets[z64Disk] + int64(z64RelOff)
			var z64 [56]byte
			if n2, rErr2 := r.ReadAt(z64[:], z64GlobalOff); rErr2 == nil && n2 == 56 && bytes.Equal(z64[0:4], zip64EOCDMagic) {
				hasZip64 = true
				diskNbr = binary.LittleEndian.Uint32(z64[16:20])
				cdStartDisk = binary.LittleEndian.Uint32(z64[20:24])
				totalEntries = binary.LittleEndian.Uint64(z64[32:40])
				cdSize = binary.LittleEndian.Uint64(z64[40:48])
				cdOffset = binary.LittleEndian.Uint64(z64[48:56])
				if int(diskNbr)+1 > totalDisks {
					totalDisks = int(diskNbr) + 1
				}
			}
		}
	}

	// Single-disk archives split into raw .001/.002 chunks do not need disk-offset translation.
	if totalDisks <= 1 {
		return r, size, 1, nil
	}

	if int(cdStartDisk) >= len(partOffsets) {
		return nil, 0, 0, fmt.Errorf("%w: central directory disk %d out of range (%d volumes)", vfs.ErrMissingVolume, cdStartDisk, len(partOffsets))
	}

	cdGlobalOff := partOffsets[cdStartDisk] + int64(cdOffset)
	if cdGlobalOff < 0 || cdSize > 256<<20 || cdGlobalOff+int64(cdSize) > size {
		return nil, 0, 0, vfs.ErrCorruptArchive
	}

	cdRaw := make([]byte, cdSize)
	if _, err := io.ReadFull(io.NewSectionReader(r, cdGlobalOff, int64(cdSize)), cdRaw); err != nil {
		return nil, 0, 0, err
	}

	normCD, err := normalizeCentralDirectory(cdRaw, partOffsets)
	if err != nil {
		return nil, 0, 0, err
	}

	// Build virtual tail: normalized CD + optional ZIP64 EOCD/Locator + normalized EOCD.
	var tail bytes.Buffer
	tail.Grow(len(normCD) + 128 + len(comment))
	tail.Write(normCD)

	normCDSize := uint64(len(normCD))
	normCDOffset := uint64(cdGlobalOff)
	needZip64 := hasZip64 || totalEntries >= math.MaxUint16 || normCDSize >= math.MaxUint32 || normCDOffset >= math.MaxUint32

	if needZip64 {
		z64Off := normCDOffset + normCDSize
		var z64Rec [56]byte
		copy(z64Rec[0:4], zip64EOCDMagic)
		binary.LittleEndian.PutUint64(z64Rec[4:12], 44) // size of remaining record
		binary.LittleEndian.PutUint16(z64Rec[12:14], 45)
		binary.LittleEndian.PutUint16(z64Rec[14:16], 45)
		binary.LittleEndian.PutUint32(z64Rec[16:20], 0) // diskNbr = 0
		binary.LittleEndian.PutUint32(z64Rec[20:24], 0) // cdStartDisk = 0
		binary.LittleEndian.PutUint64(z64Rec[24:32], totalEntries)
		binary.LittleEndian.PutUint64(z64Rec[32:40], totalEntries)
		binary.LittleEndian.PutUint64(z64Rec[40:48], normCDSize)
		binary.LittleEndian.PutUint64(z64Rec[48:56], normCDOffset)
		tail.Write(z64Rec[:])

		var z64Loc [20]byte
		copy(z64Loc[0:4], zip64EOCDLocMagic)
		binary.LittleEndian.PutUint32(z64Loc[4:8], 0) // disk with zip64 EOCD = 0
		binary.LittleEndian.PutUint64(z64Loc[8:16], z64Off)
		binary.LittleEndian.PutUint32(z64Loc[16:20], 1) // totalDisks = 1
		tail.Write(z64Loc[:])
	}

	var eocdOut [22]byte
	copy(eocdOut[0:4], zipEmptyMagic)
	binary.LittleEndian.PutUint16(eocdOut[4:6], 0) // diskNbr = 0
	binary.LittleEndian.PutUint16(eocdOut[6:8], 0) // cdStartDisk = 0
	entries16 := uint16(min(totalEntries, uint64(math.MaxUint16)))
	binary.LittleEndian.PutUint16(eocdOut[8:10], entries16)
	binary.LittleEndian.PutUint16(eocdOut[10:12], entries16)
	cdSize32 := uint32(min(normCDSize, uint64(math.MaxUint32)))
	cdOff32 := uint32(min(normCDOffset, uint64(math.MaxUint32)))
	binary.LittleEndian.PutUint32(eocdOut[12:16], cdSize32)
	binary.LittleEndian.PutUint32(eocdOut[16:20], cdOff32)
	binary.LittleEndian.PutUint16(eocdOut[20:22], uint16(len(comment)))
	tail.Write(eocdOut[:])
	tail.Write(comment)

	tailBytes := tail.Bytes()
	virt := &virtualTailReaderAt{
		base:       r,
		tailOffset: cdGlobalOff,
		tail:       tailBytes,
	}
	return virt, cdGlobalOff + int64(len(tailBytes)), len(partOffsets), nil
}

func findEOCD(r io.ReaderAt, size int64) (int64, []byte, error) {
	if size < 22 {
		return 0, nil, vfs.ErrCorruptArchive
	}
	maxScan := min(size, int64(65535+22))
	buf := make([]byte, maxScan)
	start := size - maxScan
	if _, err := io.ReadFull(io.NewSectionReader(r, start, maxScan), buf); err != nil {
		return 0, nil, err
	}
	for i := len(buf) - 22; i >= 0; i-- {
		if !bytes.Equal(buf[i:i+4], zipEmptyMagic) {
			continue
		}
		commentLen := int(binary.LittleEndian.Uint16(buf[i+20 : i+22]))
		if i+22+commentLen == len(buf) {
			return start + int64(i), buf[i:], nil
		}
	}
	return 0, nil, vfs.ErrCorruptArchive
}

func normalizeCentralDirectory(cdRaw []byte, partOffsets []int64) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(cdRaw) + 256)

	pos := 0
	for pos < len(cdRaw) {
		if pos+46 > len(cdRaw) || !bytes.Equal(cdRaw[pos:pos+4], zipCDMagic) {
			return nil, vfs.ErrCorruptArchive
		}
		var hdr [46]byte
		copy(hdr[:], cdRaw[pos:pos+46])

		comp32 := binary.LittleEndian.Uint32(hdr[20:24])
		uncomp32 := binary.LittleEndian.Uint32(hdr[24:28])
		nameLen := int(binary.LittleEndian.Uint16(hdr[28:30]))
		extraLen := int(binary.LittleEndian.Uint16(hdr[30:32]))
		commentLen := int(binary.LittleEndian.Uint16(hdr[32:34]))
		diskNbrStart := uint32(binary.LittleEndian.Uint16(hdr[34:36]))
		relOff := uint64(binary.LittleEndian.Uint32(hdr[42:46]))

		entryEnd := pos + 46 + nameLen + extraLen + commentLen
		if entryEnd > len(cdRaw) {
			return nil, vfs.ErrCorruptArchive
		}
		nameBytes := cdRaw[pos+46 : pos+46+nameLen]
		extraBytes := cdRaw[pos+46+nameLen : pos+46+nameLen+extraLen]
		commentBytes := cdRaw[pos+46+nameLen+extraLen : entryEnd]

		// Parse any ZIP64 extra field (0x0001) to recover 64-bit relOff / diskNbrStart.
		var (
			z64Uncomp  uint64
			z64Comp    uint64
			hasZ64Un   = uncomp32 == math.MaxUint32
			hasZ64Comp = comp32 == math.MaxUint32
			hasZ64Off  = relOff == math.MaxUint32
			hasZ64Disk = diskNbrStart == math.MaxUint16
		)
		otherExtra := make([]byte, 0, len(extraBytes))
		for cur := extraBytes; len(cur) >= 4; {
			id := binary.LittleEndian.Uint16(cur[0:2])
			sz := int(binary.LittleEndian.Uint16(cur[2:4]))
			if 4+sz > len(cur) {
				otherExtra = append(otherExtra, cur...)
				break
			}
			payload := cur[4 : 4+sz]
			if id == extraIDZip64 {
				p := payload
				if hasZ64Un && len(p) >= 8 {
					z64Uncomp = binary.LittleEndian.Uint64(p[:8])
					p = p[8:]
				}
				if hasZ64Comp && len(p) >= 8 {
					z64Comp = binary.LittleEndian.Uint64(p[:8])
					p = p[8:]
				}
				if hasZ64Off && len(p) >= 8 {
					relOff = binary.LittleEndian.Uint64(p[:8])
					p = p[8:]
				}
				if hasZ64Disk && len(p) >= 4 {
					diskNbrStart = binary.LittleEndian.Uint32(p[:4])
				}
			} else {
				otherExtra = append(otherExtra, cur[:4+sz]...)
			}
			cur = cur[4+sz:]
		}

		if int(diskNbrStart) >= len(partOffsets) {
			return nil, fmt.Errorf("%w: entry disk %d out of range", vfs.ErrMissingVolume, diskNbrStart)
		}
		globalOff := uint64(partOffsets[diskNbrStart]) + relOff

		// Normalize diskNbrStart -> 0.
		binary.LittleEndian.PutUint16(hdr[34:36], 0)

		needZ64Off := hasZ64Off || globalOff >= math.MaxUint32
		if needZ64Off {
			binary.LittleEndian.PutUint32(hdr[42:46], math.MaxUint32)
		} else {
			binary.LittleEndian.PutUint32(hdr[42:46], uint32(globalOff))
		}

		newExtra := otherExtra
		if hasZ64Un || hasZ64Comp || needZ64Off {
			var z64Body bytes.Buffer
			var tmp8 [8]byte
			if hasZ64Un {
				binary.LittleEndian.PutUint64(tmp8[:], z64Uncomp)
				z64Body.Write(tmp8[:])
			}
			if hasZ64Comp {
				binary.LittleEndian.PutUint64(tmp8[:], z64Comp)
				z64Body.Write(tmp8[:])
			}
			if needZ64Off {
				binary.LittleEndian.PutUint64(tmp8[:], globalOff)
				z64Body.Write(tmp8[:])
			}
			var z64Hdr [4]byte
			binary.LittleEndian.PutUint16(z64Hdr[0:2], extraIDZip64)
			binary.LittleEndian.PutUint16(z64Hdr[2:4], uint16(z64Body.Len()))
			newExtra = append(newExtra, z64Hdr[:]...)
			newExtra = append(newExtra, z64Body.Bytes()...)
		}

		binary.LittleEndian.PutUint16(hdr[30:32], uint16(len(newExtra)))
		out.Write(hdr[:])
		out.Write(nameBytes)
		out.Write(newExtra)
		out.Write(commentBytes)
		pos = entryEnd
	}
	return out.Bytes(), nil
}

type virtualTailReaderAt struct {
	base       io.ReaderAt
	tailOffset int64
	tail       []byte
}

func (v *virtualTailReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("zip: negative ReadAt offset %d", off)
	}
	totalSize := v.tailOffset + int64(len(v.tail))
	if off >= totalSize {
		return 0, io.EOF
	}
	var totalRead int
	if off < v.tailOffset {
		baseEnd := min(off+int64(len(p)), v.tailOffset)
		n, err := v.base.ReadAt(p[:baseEnd-off], off)
		totalRead += n
		if err != nil && err != io.EOF {
			return totalRead, err
		}
		if int64(n) < baseEnd-off {
			return totalRead, err
		}
		p = p[n:]
		off += int64(n)
	}
	if len(p) > 0 && off >= v.tailOffset {
		rel := off - v.tailOffset
		n := copy(p, v.tail[rel:])
		totalRead += n
		if n < len(p) {
			return totalRead, io.EOF
		}
	}
	return totalRead, nil
}
