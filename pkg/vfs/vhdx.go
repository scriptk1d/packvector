// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
)

var (
	vhdxFileMagic = []byte("vhdxfile")
	vhdxHeadMagic = []byte("head")
	vhdxRegiMagic = []byte("regi")
	vhdxMetaMagic = []byte("metadata")

	// 2DC27766-F623-4200-9D64-115E9BFD4A08 (mixed-endian MS GUID)
	vhdxRegionBATGUID = [16]byte{
		0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42,
		0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08,
	}
	// 8B7CA206-4790-4B9A-B8FE-575F050F886E
	vhdxRegionMetaGUID = [16]byte{
		0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b,
		0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e,
	}
	// CAA16737-FA36-4D43-B3B6-33F0AA44E76B (FileParameters)
	vhdxMetaFileParamsGUID = [16]byte{
		0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d,
		0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b,
	}
	// 2FA54224-CD1B-4876-B211-5DBED83BF4B8 (VirtualDiskSize)
	vhdxMetaDiskSizeGUID = [16]byte{
		0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48,
		0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8,
	}
	// 8141BF1D-A96F-4709-BA47-F233A8FAAB5F (LogicalSectorSize)
	vhdxMetaLogicalSecGUID = [16]byte{
		0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47,
		0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f,
	}

	vhdxCRC32CTable = crc32.MakeTable(crc32.Castagnoli)
)

const (
	vhdxMaxVirtualSize int64 = int64(1) << 46

	vhdxHeader1Offset int64 = 64 << 10
	vhdxHeader2Offset int64 = 128 << 10
	vhdxRegion1Offset int64 = 192 << 10
	vhdxRegion2Offset int64 = 256 << 10

	vhdxPayloadNotPresent       uint64 = 0
	vhdxPayloadUndefined        uint64 = 1
	vhdxPayloadZero             uint64 = 2
	vhdxPayloadUnmapped         uint64 = 3
	vhdxPayloadFullyPresent     uint64 = 6
	vhdxPayloadPartiallyPresent uint64 = 7

	vhdxBATOffsetMask uint64 = 0xfffffffffff00000
)

// VHDXReaderAt presents a Microsoft Hyper-V VHDX virtual hard disk image
// as a random-access io.ReaderAt.
type VHDXReaderAt struct {
	r           io.ReaderAt
	fileSize    int64
	virtualSize int64
	blockSize   int64
	sectorSize  int64
	chunkRatio  uint64
	activeSeq   uint64
	bat         []uint64
}

// IsVHDXHeader reports whether header starts with the 8-byte "vhdxfile" signature.
func IsVHDXHeader(header []byte) bool {
	return len(header) >= 8 && bytes.Equal(header[0:8], vhdxFileMagic)
}

func verifyVHDXCRC32C(buf []byte) bool {
	if len(buf) < 8 {
		return false
	}
	stored := binary.LittleEndian.Uint32(buf[4:8])
	h := crc32.New(vhdxCRC32CTable)
	_, _ = h.Write(buf[0:4])
	_, _ = h.Write([]byte{0, 0, 0, 0})
	_, _ = h.Write(buf[8:])
	return h.Sum32() == stored
}

type vhdxHeaderInfo struct {
	seq      uint64
	crcValid bool
	crcZero  bool
	ok       bool
}

func readVHDXHeaderSlot(r io.ReaderAt, fileSize, off int64) vhdxHeaderInfo {
	if off < 0 || fileSize-off < 4096 {
		return vhdxHeaderInfo{}
	}
	var buf [4096]byte
	if n, _ := r.ReadAt(buf[:], off); n < 4096 {
		return vhdxHeaderInfo{}
	}
	if !bytes.Equal(buf[0:4], vhdxHeadMagic) {
		return vhdxHeaderInfo{}
	}
	ver := binary.LittleEndian.Uint16(buf[66:68])
	if ver != 1 {
		return vhdxHeaderInfo{}
	}
	stored := binary.LittleEndian.Uint32(buf[4:8])
	return vhdxHeaderInfo{
		seq:      binary.LittleEndian.Uint64(buf[8:16]),
		crcValid: verifyVHDXCRC32C(buf[:]),
		crcZero:  stored == 0,
		ok:       true,
	}
}

func parseVHDXRegionTable(r io.ReaderAt, fileSize, regOff int64) (batOff, batLen, metaOff, metaLen int64, err error) {
	if regOff < 0 || fileSize-regOff < 48 {
		return 0, 0, 0, 0, ErrCorruptArchive
	}
	tblLen := min(int64(64<<10), fileSize-regOff)
	buf := make([]byte, tblLen)
	if _, rErr := r.ReadAt(buf, regOff); rErr != nil && rErr != io.EOF {
		return 0, 0, 0, 0, rErr
	}
	if !bytes.Equal(buf[0:4], vhdxRegiMagic) {
		return 0, 0, 0, 0, ErrCorruptArchive
	}
	storedCRC := binary.LittleEndian.Uint32(buf[4:8])
	if storedCRC != 0 && tblLen == 64<<10 && !verifyVHDXCRC32C(buf) {
		return 0, 0, 0, 0, ErrCorruptArchive
	}
	entryCount := int(binary.LittleEndian.Uint32(buf[8:12]))
	if entryCount <= 0 || entryCount > 2047 || 16+int64(entryCount)*32 > int64(len(buf)) {
		return 0, 0, 0, 0, ErrCorruptArchive
	}

	var hasBAT, hasMeta bool
	for i := range entryCount {
		ent := buf[16+i*32 : 16+(i+1)*32]
		var guid [16]byte
		copy(guid[:], ent[0:16])
		fOffU := binary.LittleEndian.Uint64(ent[16:24])
		fLenU := uint64(binary.LittleEndian.Uint32(ent[24:28]))
		req := binary.LittleEndian.Uint32(ent[28:32])

		if fLenU == 0 || fOffU > uint64(fileSize) || fLenU > uint64(fileSize)-fOffU {
			if req&1 != 0 || guid == vhdxRegionBATGUID || guid == vhdxRegionMetaGUID {
				return 0, 0, 0, 0, ErrCorruptArchive
			}
			continue
		}
		switch guid {
		case vhdxRegionBATGUID:
			batOff = int64(fOffU)
			batLen = int64(fLenU)
			hasBAT = true
		case vhdxRegionMetaGUID:
			metaOff = int64(fOffU)
			metaLen = int64(fLenU)
			hasMeta = true
		default:
			if req&1 != 0 {
				return 0, 0, 0, 0, ErrUnsupportedFormat
			}
		}
	}
	if !hasBAT || !hasMeta {
		return 0, 0, 0, 0, ErrCorruptArchive
	}
	return batOff, batLen, metaOff, metaLen, nil
}

// OpenVHDXReaderAt inspects r for a Microsoft Hyper-V VHDX virtual disk container.
// If r does not start with the "vhdxfile" signature, (nil, 0, false, nil) is returned.
func OpenVHDXReaderAt(r io.ReaderAt, size int64) (io.ReaderAt, int64, bool, error) {
	if r == nil || size < 8 {
		return nil, 0, false, nil
	}
	var sig [8]byte
	if n, _ := r.ReadAt(sig[:], 0); n < 8 || !IsVHDXHeader(sig[:]) {
		return nil, 0, false, nil
	}
	if size < vhdxRegion1Offset+48 {
		return nil, 0, false, ErrCorruptArchive
	}

	// 1. Select active VHDX header at 64 KiB / 128 KiB by highest valid SequenceNumber.
	h1 := readVHDXHeaderSlot(r, size, vhdxHeader1Offset)
	h2 := readVHDXHeaderSlot(r, size, vhdxHeader2Offset)
	var activeSeq uint64
	switch {
	case h1.ok && h1.crcValid && h2.ok && h2.crcValid:
		activeSeq = max(h1.seq, h2.seq)
	case h1.ok && h1.crcValid:
		activeSeq = h1.seq
	case h2.ok && h2.crcValid:
		activeSeq = h2.seq
	case h1.ok && h1.crcZero && h2.ok && h2.crcZero:
		activeSeq = max(h1.seq, h2.seq)
	case h1.ok && h1.crcZero:
		activeSeq = h1.seq
	case h2.ok && h2.crcZero:
		activeSeq = h2.seq
	default:
		return nil, 0, false, ErrCorruptArchive
	}

	// 2. Parse Region Table at 192 KiB (fallback to mirror at 256 KiB).
	batOff, batLen, metaOff, metaLen, err := parseVHDXRegionTable(r, size, vhdxRegion1Offset)
	if err != nil && size >= vhdxRegion2Offset+48 {
		batOff, batLen, metaOff, metaLen, err = parseVHDXRegionTable(r, size, vhdxRegion2Offset)
	}
	if err != nil {
		return nil, 0, false, err
	}

	// 3. Parse Metadata Region ("metadata" table + FileParameters / VirtualDiskSize / LogicalSectorSize).
	metaReadLen := min(metaLen, int64(1<<20))
	if metaReadLen < 64 {
		return nil, 0, false, ErrCorruptArchive
	}
	metaBuf := make([]byte, metaReadLen)
	if _, err := r.ReadAt(metaBuf, metaOff); err != nil {
		return nil, 0, false, err
	}
	if !bytes.Equal(metaBuf[0:8], vhdxMetaMagic) {
		return nil, 0, false, ErrCorruptArchive
	}
	metaCount := int(binary.LittleEndian.Uint16(metaBuf[10:12]))
	if metaCount <= 0 || metaCount > 2047 || 32+int64(metaCount)*32 > int64(len(metaBuf)) {
		return nil, 0, false, ErrCorruptArchive
	}

	var (
		blockSize      int64
		hasBlockSize   bool
		virtualSize    int64
		hasVirtualSize bool
		sectorSize     int64 = 512
	)

	for i := range metaCount {
		ent := metaBuf[32+i*32 : 32+(i+1)*32]
		var itemID [16]byte
		copy(itemID[:], ent[0:16])
		itemOff := int64(binary.LittleEndian.Uint32(ent[16:20]))
		itemLen := int64(binary.LittleEndian.Uint32(ent[20:24]))
		if itemOff < 32 || itemLen <= 0 || itemOff > metaLen || itemLen > metaLen-itemOff {
			continue
		}
		var item []byte
		if itemOff+itemLen <= int64(len(metaBuf)) {
			item = metaBuf[itemOff : itemOff+itemLen]
		} else {
			if itemLen > 64<<10 || metaOff+itemOff > size || itemLen > size-(metaOff+itemOff) {
				continue
			}
			item = make([]byte, itemLen)
			if _, rErr := r.ReadAt(item, metaOff+itemOff); rErr != nil {
				continue
			}
		}

		switch itemID {
		case vhdxMetaFileParamsGUID:
			if len(item) < 8 {
				return nil, 0, false, ErrCorruptArchive
			}
			bs := int64(binary.LittleEndian.Uint32(item[0:4]))
			fpFlags := binary.LittleEndian.Uint32(item[4:8])
			if fpFlags&0x02 != 0 { // HasParent differencing disk requires external parent chain
				return nil, 0, false, ErrUnsupportedFormat
			}
			if bs < 4096 || bs > 512<<20 || (bs&(bs-1)) != 0 {
				return nil, 0, false, ErrCorruptArchive
			}
			blockSize = bs
			hasBlockSize = true
		case vhdxMetaDiskSizeGUID:
			if len(item) < 8 {
				return nil, 0, false, ErrCorruptArchive
			}
			vs := binary.LittleEndian.Uint64(item[0:8])
			if vs == 0 || vs > uint64(vhdxMaxVirtualSize) {
				return nil, 0, false, ErrCorruptArchive
			}
			virtualSize = int64(vs)
			hasVirtualSize = true
		case vhdxMetaLogicalSecGUID:
			if len(item) >= 4 {
				ls := int64(binary.LittleEndian.Uint32(item[0:4]))
				if ls != 512 && ls != 4096 {
					return nil, 0, false, ErrCorruptArchive
				}
				sectorSize = ls
			}
		}
	}

	if !hasBlockSize || !hasVirtualSize {
		return nil, 0, false, ErrCorruptArchive
	}

	// 4. Parse BAT with chunk-ratio sector-bitmap interleaving.
	chunkRatio := ((uint64(1) << 23) * uint64(sectorSize)) / uint64(blockSize)
	numDataBlocks := (uint64(virtualSize) + uint64(blockSize) - 1) / uint64(blockSize)
	neededEntries := numDataBlocks
	if chunkRatio > 0 && numDataBlocks > 0 {
		lastIdx := numDataBlocks - 1
		neededEntries = lastIdx + (lastIdx / chunkRatio) + 1
	}
	if neededEntries > 16_000_000 {
		return nil, 0, false, ErrCorruptArchive
	}
	availEntries := uint64(batLen / 8)
	readEntries := min(neededEntries, availEntries)
	batReadBytes := int64(readEntries) * 8
	if batReadBytes < 0 || batReadBytes > size-batOff {
		return nil, 0, false, ErrCorruptArchive
	}

	var bat []uint64
	if readEntries > 0 {
		rawBAT := make([]byte, batReadBytes)
		if _, err := r.ReadAt(rawBAT, batOff); err != nil {
			return nil, 0, false, err
		}
		bat = make([]uint64, int(readEntries))
		for i := range bat {
			bat[i] = binary.LittleEndian.Uint64(rawBAT[i*8 : i*8+8])
		}
	}

	return &VHDXReaderAt{
		r:           r,
		fileSize:    size,
		virtualSize: virtualSize,
		blockSize:   blockSize,
		sectorSize:  sectorSize,
		chunkRatio:  chunkRatio,
		activeSeq:   activeSeq,
		bat:         bat,
	}, virtualSize, true, nil
}

// ReadAt reads len(p) virtual disk bytes starting at logical offset off.
func (v *VHDXReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if off >= v.virtualSize {
		return 0, io.EOF
	}
	want := len(p)
	eofAfter := false
	if int64(want) > v.virtualSize-off {
		want = int(v.virtualSize - off)
		eofAfter = true
	}

	written := 0
	cur := off

	for written < want {
		dataBlkIdx := uint64(cur / v.blockSize)
		inBlockOff := cur % v.blockSize
		take := int(min(v.blockSize-inBlockOff, int64(want-written)))
		dst := p[written : written+take]

		batIdx := dataBlkIdx
		if v.chunkRatio > 0 {
			batIdx = dataBlkIdx + (dataBlkIdx / v.chunkRatio)
		}
		if batIdx >= uint64(len(v.bat)) {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}

		entry := v.bat[batIdx]
		state := entry & 0x07
		switch state {
		case vhdxPayloadNotPresent, vhdxPayloadUndefined, vhdxPayloadZero, vhdxPayloadUnmapped:
			clear(dst)
			written += take
			cur += int64(take)

		case vhdxPayloadFullyPresent:
			physBlockOffU := entry & vhdxBATOffsetMask
			if physBlockOffU == 0 || physBlockOffU >= uint64(v.fileSize) || uint64(inBlockOff) >= uint64(v.fileSize)-physBlockOffU {
				clear(dst)
				written += take
				cur += int64(take)
				continue
			}
			physOff := int64(physBlockOffU) + inBlockOff
			avail := int(min(int64(take), v.fileSize-physOff))
			n, err := v.r.ReadAt(dst[:avail], physOff)
			if err != nil && err != io.EOF {
				return written + n, err
			}
			if n < take {
				clear(dst[n:])
			}
			written += take
			cur += int64(take)

		case vhdxPayloadPartiallyPresent:
			return written, ErrUnsupportedFormat
		default:
			return written, ErrCorruptArchive
		}
	}

	if eofAfter {
		return written, io.EOF
	}
	return written, nil
}
