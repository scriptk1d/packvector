// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package udf implements a pure-Go random-access UDF (Universal Disk Format / ECMA-167,
// UDF 1.02 through 2.60) optical disc & image VFS driver, including UDF-Bridge hybrids,
// Metadata Partition Maps, inline resident files, extents, and symlinks.
package udf

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	udfSectorSize    int64 = 2048
	maxDirDepth            = 64
	maxEntriesLimit        = 1_000_000
	maxMetaFileBytes int64 = 64 << 20
	maxExtentsPerEnt       = 4096

	tagPrimaryVolDesc    uint16 = 1
	tagAnchorVolDescPtr  uint16 = 2
	tagVolDescPtr        uint16 = 3
	tagImplUseVolDesc    uint16 = 4
	tagPartitionDesc     uint16 = 5
	tagLogicalVolDesc    uint16 = 6
	tagUnallocSpaceDesc  uint16 = 7
	tagTerminatingDesc   uint16 = 8
	tagFileSetDesc       uint16 = 256
	tagFileIdentifier    uint16 = 257
	tagAllocExtentDesc   uint16 = 258
	tagIndirectEntry     uint16 = 259
	tagTerminalEntry     uint16 = 260
	tagFileEntry         uint16 = 261
	tagExtendedAttrHdr   uint16 = 262
	tagUnallocSpaceEntry uint16 = 263
	tagSpaceBitmapDesc   uint16 = 264
	tagPartitionInteg    uint16 = 265
	tagExtendedFileEntry uint16 = 266

	icbFileTypeDir     uint8 = 4
	icbFileTypeFile    uint8 = 5
	icbFileTypeSymlink uint8 = 12
	icbFileTypeMeta    uint8 = 250
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, and extraction for ECMA-167 UDF images.
type Driver struct{}

func (Driver) ID() string { return "udf" }

func (Driver) Extensions() []string {
	return []string{".udf", ".iso", ".img"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if hasValidUDFSurface(src, sz) {
			if wrapped != "" {
				return 104
			}
			// Score > 100 so UDF-Bridge hybrid ISOs prioritize full UDF long/Unicode trees over ISO9660 bridge stubs.
			return 105
		}
		for _, sp := range vfs.DiscoverDiskPartitions(src, sz) {
			partR := io.NewSectionReader(src, sp.Offset, sp.Size)
			if hasValidUDFSurface(partR, sp.Size) {
				return 103
			}
		}
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".udf") {
		return 40
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "udf",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newUDFWriter(ctx, w, opts)
}

func hasValidUDFSurface(r io.ReaderAt, size int64) bool {
	if r == nil || size < (256+1)*udfSectorSize {
		return false
	}
	if !hasUDFVRS(r, size) {
		return false
	}
	_, ok := findAVDP(r, size, udfSectorSize)
	return ok
}

func hasUDFVRS(r io.ReaderAt, size int64) bool {
	var sec [2048]byte
	sawNSR := false
	for lba := int64(16); lba < 32; lba++ {
		off := lba * udfSectorSize
		if off+udfSectorSize > size {
			break
		}
		if n, err := r.ReadAt(sec[:], off); (err != nil && err != io.EOF) || n < 8 {
			break
		}
		id := string(sec[1:6])
		switch id {
		case "NSR02", "NSR03":
			sawNSR = true
		case "TEA01":
			return sawNSR
		}
	}
	return sawNSR
}

func checkUDFTag(b []byte, expectedTag uint16) bool {
	if len(b) < 16 {
		return false
	}
	tagID := binary.LittleEndian.Uint16(b[0:2])
	if expectedTag != 0 && tagID != expectedTag {
		return false
	}
	var sum byte
	for i := 0; i < 16; i++ {
		if i == 4 {
			continue
		}
		sum += b[i]
	}
	return sum == b[4]
}

type udfExtentAD struct {
	length uint32
	loc    uint32
}

type udfLongAD struct {
	length  uint32 // top 2 bits are extent type (0=recorded & allocated, 1=unrecorded, 2=not allocated, 3=continuation)
	lba     uint32
	partRef uint16
}

func (a udfLongAD) recordedLen() int64 {
	return int64(a.length & 0x3fffffff)
}

func (a udfLongAD) extType() uint8 {
	return uint8(a.length >> 30)
}

func parseLongAD(b []byte) udfLongAD {
	if len(b) < 16 {
		return udfLongAD{}
	}
	return udfLongAD{
		length:  binary.LittleEndian.Uint32(b[0:4]),
		lba:     binary.LittleEndian.Uint32(b[4:8]),
		partRef: binary.LittleEndian.Uint16(b[8:10]),
	}
}

func findAVDP(r io.ReaderAt, size, sectorSize int64) ([]byte, bool) {
	totalSectors := size / sectorSize
	candidates := []int64{256}
	if totalSectors > 256 {
		candidates = append(candidates, totalSectors-256)
	}
	if totalSectors > 1 {
		candidates = append(candidates, totalSectors-1)
	}
	buf := make([]byte, 512)
	for _, lba := range candidates {
		if lba < 0 || lba*sectorSize+512 > size {
			continue
		}
		if n, err := r.ReadAt(buf, lba*sectorSize); (err == nil || err == io.EOF) && n == 512 {
			if checkUDFTag(buf, tagAnchorVolDescPtr) {
				return buf, true
			}
		}
	}
	return nil, false
}

type udfPartMap struct {
	kind          uint8
	partNum       uint16
	metaFileLoc   uint32
	metaMirrorLoc uint32
	isMeta        bool
}

type udfPhysExtent struct {
	offset int64 // -1 indicates unallocated sparse zero hole
	length int64
	inline []byte
}

type udfReader struct {
	r         io.ReaderAt
	size      int64
	blockSize int64
	comment   string

	partStarts map[uint16]int64
	partLens   map[uint16]int64
	partMaps   []udfPartMap
	metaExts   []udfPhysExtent

	entries []vfs.Entry
	extents [][]udfPhysExtent
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size >= 28 {
		var lead [28]byte
		n, _ := r.ReadAt(lead[:], 0)
		r, opts.Size, _ = vfs.UnwrapDiskContainer(r, opts.Size, lead[:n])
	}
	if !hasUDFVRS(r, opts.Size) {
		var found bool
		for _, sp := range vfs.DiscoverDiskPartitions(r, opts.Size) {
			partR := io.NewSectionReader(r, sp.Offset, sp.Size)
			if hasValidUDFSurface(partR, sp.Size) {
				r = partR
				opts.Size = sp.Size
				found = true
				break
			}
		}
		if !found {
			return nil, vfs.ErrCorruptArchive
		}
	}

	avdp, ok := findAVDP(r, opts.Size, udfSectorSize)
	if !ok {
		return nil, vfs.ErrCorruptArchive
	}

	mainVDS := udfExtentAD{
		length: binary.LittleEndian.Uint32(avdp[16:20]),
		loc:    binary.LittleEndian.Uint32(avdp[20:24]),
	}
	resVDS := udfExtentAD{
		length: binary.LittleEndian.Uint32(avdp[24:28]),
		loc:    binary.LittleEndian.Uint32(avdp[28:32]),
	}

	ur := &udfReader{
		r:          r,
		size:       opts.Size,
		blockSize:  udfSectorSize,
		partStarts: make(map[uint16]int64),
		partLens:   make(map[uint16]int64),
	}

	rootFSD, ok := ur.parseVDS(mainVDS)
	if !ok && resVDS.length > 0 {
		rootFSD, ok = ur.parseVDS(resVDS)
	}
	if !ok {
		return nil, vfs.ErrCorruptArchive
	}

	// If any partition map is Type 2 Metadata Partition (UDF 2.50+), resolve the metadata file ICB on the backing physical partition.
	for i := range ur.partMaps {
		if ur.partMaps[i].isMeta {
			if exts, err := ur.loadMetadataPartition(ur.partMaps[i]); err == nil && len(exts) > 0 {
				ur.metaExts = exts
				break
			}
		}
	}

	fsdBytes, err := ur.readLongADBytes(rootFSD, 4096)
	if err != nil || len(fsdBytes) < 416 || !checkUDFTag(fsdBytes, tagFileSetDesc) {
		return nil, vfs.ErrCorruptArchive
	}
	rootICB := parseLongAD(fsdBytes[400:416])
	visited := make(map[uint64]bool)
	if err := ur.walkDirectory(ctx, "", rootICB, 0, visited, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return ur, nil
}

func (ur *udfReader) parseVDS(vds udfExtentAD) (udfLongAD, bool) {
	if vds.length == 0 || vds.length > 16<<20 {
		return udfLongAD{}, false
	}
	off := int64(vds.loc) * udfSectorSize
	if off < 0 || off >= ur.size {
		return udfLongAD{}, false
	}
	avail := min(int64(vds.length), ur.size-off)
	buf := make([]byte, avail)
	if _, err := ur.r.ReadAt(buf, off); err != nil && err != io.EOF {
		return udfLongAD{}, false
	}

	var (
		hasLVD  bool
		rootFSD udfLongAD
	)
	for pos := 0; pos+512 <= len(buf); pos += int(udfSectorSize) {
		sec := buf[pos:]
		if !checkUDFTag(sec, 0) {
			break
		}
		tagID := binary.LittleEndian.Uint16(sec[0:2])
		if tagID == tagTerminatingDesc {
			break
		}
		switch tagID {
		case tagPrimaryVolDesc:
			if ur.comment == "" && len(sec) >= 56 {
				if volID := decodeOSTACS0(sec[24:56]); volID != "" {
					ur.comment = volID
				}
			}
		case tagVolDescPtr:
			nextExt := udfExtentAD{
				length: binary.LittleEndian.Uint32(sec[20:24]),
				loc:    binary.LittleEndian.Uint32(sec[24:28]),
			}
			if nextExt.length > 0 && nextExt.loc != vds.loc {
				if fsd, ok := ur.parseVDS(nextExt); ok {
					return fsd, true
				}
			}
		case tagPartitionDesc:
			if len(sec) < 196 {
				continue
			}
			partNum := binary.LittleEndian.Uint16(sec[22:24])
			partStart := int64(binary.LittleEndian.Uint32(sec[188:192]))
			partLen := int64(binary.LittleEndian.Uint32(sec[192:196]))
			ur.partStarts[partNum] = partStart
			ur.partLens[partNum] = partLen
		case tagLogicalVolDesc:
			if len(sec) < 440 {
				continue
			}
			if lvID := decodeOSTACS0(sec[84:212]); lvID != "" {
				ur.comment = lvID
			}
			blkSz := int64(binary.LittleEndian.Uint32(sec[212:216]))
			if blkSz >= 512 && blkSz <= 65536 && (blkSz&(blkSz-1)) == 0 {
				ur.blockSize = blkSz
			}
			rootFSD = parseLongAD(sec[248:264])
			mapTableLen := int(binary.LittleEndian.Uint32(sec[264:268]))
			numMaps := int(binary.LittleEndian.Uint32(sec[268:272]))
			ur.partMaps = ur.partMaps[:0]
			mapOff := 440
			endOff := min(mapOff+mapTableLen, len(sec))
			for m := 0; m < numMaps && mapOff+2 <= endOff; m++ {
				mType := sec[mapOff]
				mLen := int(sec[mapOff+1])
				if mLen < 2 || mapOff+mLen > endOff {
					break
				}
				rec := sec[mapOff : mapOff+mLen]
				if mType == 1 && mLen >= 6 {
					ur.partMaps = append(ur.partMaps, udfPartMap{
						kind:    1,
						partNum: binary.LittleEndian.Uint16(rec[4:6]),
					})
				} else if mType == 2 && mLen >= 64 {
					partNum := binary.LittleEndian.Uint16(rec[38:40])
					metaLoc := binary.LittleEndian.Uint32(rec[40:44])
					mirrorLoc := binary.LittleEndian.Uint32(rec[44:48])
					idStr := string(rec[4:36])
					isMeta := strings.Contains(idStr, "*UDF Metadata Partition")
					ur.partMaps = append(ur.partMaps, udfPartMap{
						kind:          2,
						partNum:       partNum,
						metaFileLoc:   metaLoc,
						metaMirrorLoc: mirrorLoc,
						isMeta:        isMeta,
					})
				}
				mapOff += mLen
			}
			hasLVD = true
		}
	}
	return rootFSD, hasLVD && len(ur.partStarts) > 0
}

func (ur *udfReader) loadMetadataPartition(pm udfPartMap) ([]udfPhysExtent, error) {
	partStart, ok := ur.partStarts[pm.partNum]
	if !ok {
		return nil, vfs.ErrCorruptArchive
	}
	for _, loc := range []uint32{pm.metaFileLoc, pm.metaMirrorLoc} {
		if loc == 0xffffffff {
			continue
		}
		off := (partStart + int64(loc)) * ur.blockSize
		if off < 0 || off+ur.blockSize > ur.size {
			continue
		}
		blk := make([]byte, ur.blockSize)
		if _, err := ur.r.ReadAt(blk, off); err != nil && err != io.EOF {
			continue
		}
		fe, ok := parseFileEntryBlock(blk)
		if !ok {
			continue
		}
		exts, err := ur.resolveAllocationDescriptors(fe, pm.partNum, false)
		if err == nil && len(exts) > 0 {
			return exts, nil
		}
	}
	return nil, vfs.ErrCorruptArchive
}

func (ur *udfReader) translateBlock(partRef uint16, lba uint32, allowMeta bool) (int64, bool) {
	var pm *udfPartMap
	if int(partRef) < len(ur.partMaps) {
		pm = &ur.partMaps[partRef]
	}
	if pm != nil && pm.isMeta && allowMeta && len(ur.metaExts) > 0 {
		logicalOff := int64(lba) * ur.blockSize
		var acc int64
		for _, ext := range ur.metaExts {
			if logicalOff < acc+ext.length {
				if ext.offset < 0 {
					return -1, true
				}
				return ext.offset + (logicalOff - acc), true
			}
			acc += ext.length
		}
		return 0, false
	}

	partNum := partRef
	if pm != nil {
		partNum = pm.partNum
	}
	partStart, ok := ur.partStarts[partNum]
	if !ok {
		return 0, false
	}
	off := (partStart + int64(lba)) * ur.blockSize
	if off < 0 || off >= ur.size {
		return 0, false
	}
	return off, true
}

func (ur *udfReader) readBlockByAD(ad udfLongAD) ([]byte, error) {
	off, ok := ur.translateBlock(ad.partRef, ad.lba, true)
	if !ok || off < 0 {
		return nil, vfs.ErrCorruptArchive
	}
	toRead := min(ur.blockSize, ur.size-off)
	buf := make([]byte, toRead)
	if _, err := ur.r.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, err
	}
	return buf, nil
}

func (ur *udfReader) readLongADBytes(ad udfLongAD, limit int64) ([]byte, error) {
	want := ad.recordedLen()
	if want <= 0 {
		return nil, nil
	}
	if limit > 0 && want > limit {
		want = limit
	}
	off, ok := ur.translateBlock(ad.partRef, ad.lba, true)
	if !ok || off < 0 {
		return nil, vfs.ErrCorruptArchive
	}
	toRead := min(want, ur.size-off)
	buf := make([]byte, toRead)
	if _, err := ur.r.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, err
	}
	return buf, nil
}

type udfParsedFE struct {
	fileType   uint8
	allocMode  uint8
	infoLen    int64
	mode       fs.FileMode
	uid        int
	gid        int
	modTime    time.Time
	allocDescs []byte
	defaultRef uint16
}

func parseFileEntryBlock(b []byte) (udfParsedFE, bool) {
	if len(b) < 176 {
		return udfParsedFE{}, false
	}
	tagID := binary.LittleEndian.Uint16(b[0:2])
	if (tagID != tagFileEntry && tagID != tagExtendedFileEntry) || !checkUDFTag(b, tagID) {
		return udfParsedFE{}, false
	}

	icbFileType := b[27]
	icbFlags := binary.LittleEndian.Uint16(b[34:36])
	allocMode := uint8(icbFlags & 0x07)
	uid := int(binary.LittleEndian.Uint32(b[36:40]))
	gid := int(binary.LittleEndian.Uint32(b[40:44]))
	perms := binary.LittleEndian.Uint32(b[44:48])
	infoLen := int64(binary.LittleEndian.Uint64(b[56:64]))
	if infoLen < 0 {
		return udfParsedFE{}, false
	}

	var modTime time.Time
	var lEA, lAD, adStart int
	if tagID == tagFileEntry {
		modTime = parseUDFTimestamp(b[96:108])
		lEA = int(binary.LittleEndian.Uint32(b[168:172]))
		lAD = int(binary.LittleEndian.Uint32(b[172:176]))
		adStart = 176 + lEA
	} else {
		if len(b) < 216 {
			return udfParsedFE{}, false
		}
		modTime = parseUDFTimestamp(b[104:116])
		lEA = int(binary.LittleEndian.Uint32(b[208:212]))
		lAD = int(binary.LittleEndian.Uint32(b[212:216]))
		adStart = 216 + lEA
	}

	if adStart < 0 || lAD < 0 || adStart > len(b) {
		return udfParsedFE{}, false
	}
	endAD := min(adStart+lAD, len(b))

	mode := udfPermsToFSMode(perms, icbFlags, icbFileType)
	return udfParsedFE{
		fileType:   icbFileType,
		allocMode:  allocMode,
		infoLen:    infoLen,
		mode:       mode,
		uid:        uid,
		gid:        gid,
		modTime:    modTime,
		allocDescs: b[adStart:endAD],
	}, true
}

func udfPermsToFSMode(perms uint32, icbFlags uint16, fileType uint8) fs.FileMode {
	var rwx uint32
	if perms&0x1000 != 0 {
		rwx |= 0o400
	}
	if perms&0x0800 != 0 {
		rwx |= 0o200
	}
	if perms&0x0400 != 0 {
		rwx |= 0o100
	}
	if perms&0x0080 != 0 {
		rwx |= 0o040
	}
	if perms&0x0040 != 0 {
		rwx |= 0o020
	}
	if perms&0x0020 != 0 {
		rwx |= 0o010
	}
	if perms&0x0004 != 0 {
		rwx |= 0o004
	}
	if perms&0x0002 != 0 {
		rwx |= 0o002
	}
	if perms&0x0001 != 0 {
		rwx |= 0o001
	}
	m := fs.FileMode(rwx)
	if icbFlags&0x0200 != 0 {
		m |= fs.ModeSetuid
	}
	if icbFlags&0x0400 != 0 {
		m |= fs.ModeSetgid
	}
	if icbFlags&0x0800 != 0 {
		m |= fs.ModeSticky
	}
	switch fileType {
	case icbFileTypeDir:
		if m&fs.ModePerm == 0 {
			m |= 0o755
		}
		return fs.ModeDir | m
	case icbFileTypeSymlink:
		if m&fs.ModePerm == 0 {
			m |= 0o777
		}
		return fs.ModeSymlink | m
	default:
		if m&fs.ModePerm == 0 {
			m |= 0o644
		}
		return m
	}
}

func parseUDFTimestamp(b []byte) time.Time {
	if len(b) < 12 {
		return time.Time{}
	}
	year := int(int16(binary.LittleEndian.Uint16(b[2:4])))
	month := time.Month(b[4])
	day := int(b[5])
	hour := int(b[6])
	minute := int(b[7])
	sec := int(b[8])
	if year < 1900 || year > 2300 || month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}
	}
	t := time.Date(year, month, day, hour, minute, sec, 0, time.UTC)
	tzRaw := int16(binary.LittleEndian.Uint16(b[0:2]) & 0x0fff)
	if tzRaw&0x0800 != 0 {
		tzRaw |= -4096 // sign-extend 12-bit signed minutes offset
	}
	if tzRaw >= -1440 && tzRaw <= 1440 {
		t = t.Add(-time.Duration(tzRaw) * time.Minute)
	}
	return t
}

func (ur *udfReader) resolveAllocationDescriptors(fe udfParsedFE, defaultPartRef uint16, allowMeta bool) ([]udfPhysExtent, error) {
	if fe.infoLen == 0 {
		return nil, nil
	}
	if fe.allocMode == 3 {
		take := min(fe.infoLen, int64(len(fe.allocDescs)))
		inline := make([]byte, take)
		copy(inline, fe.allocDescs[:take])
		return []udfPhysExtent{{length: take, inline: inline}}, nil
	}

	var exts []udfPhysExtent
	rem := fe.infoLen
	curBuf := fe.allocDescs
	steps := 0

	for rem > 0 && len(curBuf) > 0 && len(exts) < maxExtentsPerEnt && steps < 64 {
		steps++
		var nextBuf []byte
		switch fe.allocMode {
		case 0: // short_ad (8 bytes)
			for off := 0; off+8 <= len(curBuf) && rem > 0; off += 8 {
				rawLen := binary.LittleEndian.Uint32(curBuf[off : off+4])
				lba := binary.LittleEndian.Uint32(curBuf[off+4 : off+8])
				eType := rawLen >> 30
				eLen := min(int64(rawLen&0x3fffffff), rem)
				if eLen == 0 {
					continue
				}
				if eType == 3 {
					// Continuation extent of short_ad descriptors
					cOff, ok := ur.translateBlock(defaultPartRef, lba, allowMeta)
					if ok && cOff >= 0 {
						cLen := min(int64(rawLen&0x3fffffff), min(ur.blockSize*4, ur.size-cOff))
						if cLen > 16 {
							tmp := make([]byte, cLen)
							if _, err := ur.r.ReadAt(tmp, cOff); err == nil && checkUDFTag(tmp, tagAllocExtentDesc) {
								dLen := int(binary.LittleEndian.Uint32(tmp[20:24]))
								if 24+dLen <= len(tmp) {
									nextBuf = tmp[24 : 24+dLen]
								}
							}
						}
					}
					break
				}
				physOff := int64(-1)
				if eType == 0 {
					if o, ok := ur.translateBlock(defaultPartRef, lba, allowMeta); ok && o >= 0 {
						physOff = o
					}
				}
				exts = append(exts, udfPhysExtent{offset: physOff, length: eLen})
				rem -= eLen
			}
		case 1: // long_ad (16 bytes)
			for off := 0; off+16 <= len(curBuf) && rem > 0; off += 16 {
				ad := parseLongAD(curBuf[off : off+16])
				eType := ad.extType()
				eLen := min(ad.recordedLen(), rem)
				if eLen == 0 {
					continue
				}
				if eType == 3 {
					cOff, ok := ur.translateBlock(ad.partRef, ad.lba, allowMeta)
					if ok && cOff >= 0 {
						cLen := min(ad.recordedLen(), min(ur.blockSize*4, ur.size-cOff))
						if cLen > 16 {
							tmp := make([]byte, cLen)
							if _, err := ur.r.ReadAt(tmp, cOff); err == nil && checkUDFTag(tmp, tagAllocExtentDesc) {
								dLen := int(binary.LittleEndian.Uint32(tmp[20:24]))
								if 24+dLen <= len(tmp) {
									nextBuf = tmp[24 : 24+dLen]
								}
							}
						}
					}
					break
				}
				physOff := int64(-1)
				if eType == 0 {
					if o, ok := ur.translateBlock(ad.partRef, ad.lba, allowMeta); ok && o >= 0 {
						physOff = o
					}
				}
				exts = append(exts, udfPhysExtent{offset: physOff, length: eLen})
				rem -= eLen
			}
		case 2: // ext_ad (20 bytes)
			for off := 0; off+20 <= len(curBuf) && rem > 0; off += 20 {
				rawLen := binary.LittleEndian.Uint32(curBuf[off : off+4])
				lba := binary.LittleEndian.Uint32(curBuf[off+12 : off+16])
				pRef := binary.LittleEndian.Uint16(curBuf[off+16 : off+18])
				eType := rawLen >> 30
				eLen := min(int64(rawLen&0x3fffffff), rem)
				if eLen == 0 || eType == 3 {
					continue
				}
				physOff := int64(-1)
				if eType == 0 {
					if o, ok := ur.translateBlock(pRef, lba, allowMeta); ok && o >= 0 {
						physOff = o
					}
				}
				exts = append(exts, udfPhysExtent{offset: physOff, length: eLen})
				rem -= eLen
			}
		default:
			rem = 0
		}
		if len(nextBuf) == 0 {
			break
		}
		curBuf = nextBuf
	}
	return exts, nil
}

func (ur *udfReader) readAllExtents(exts []udfPhysExtent, maxCap int64) ([]byte, error) {
	var total int64
	for _, e := range exts {
		total += e.length
	}
	if total <= 0 {
		return nil, nil
	}
	if maxCap > 0 && total > maxCap {
		total = maxCap
	}
	out := make([]byte, total)
	written := int64(0)
	for _, e := range exts {
		if written >= total {
			break
		}
		take := min(e.length, total-written)
		if len(e.inline) > 0 {
			copy(out[written:written+take], e.inline[:min(take, int64(len(e.inline)))])
		} else if e.offset >= 0 && e.offset < ur.size {
			avail := min(take, ur.size-e.offset)
			_, _ = ur.r.ReadAt(out[written:written+avail], e.offset)
		}
		written += take
	}
	return out, nil
}

func (ur *udfReader) walkDirectory(
	ctx context.Context,
	prefix string,
	dirICB udfLongAD,
	depth int,
	visited map[uint64]bool,
	onIndexed func(int),
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxDirDepth || len(ur.entries) >= maxEntriesLimit {
		return nil
	}
	visitKey := (uint64(dirICB.partRef) << 32) | uint64(dirICB.lba)
	if visited[visitKey] {
		return nil
	}
	visited[visitKey] = true

	feBlk, err := ur.readBlockByAD(dirICB)
	if err != nil {
		return err
	}
	dirFE, ok := parseFileEntryBlock(feBlk)
	if !ok || dirFE.fileType != icbFileTypeDir {
		return nil
	}
	dirExts, err := ur.resolveAllocationDescriptors(dirFE, dirICB.partRef, true)
	if err != nil {
		return err
	}
	fidData, err := ur.readAllExtents(dirExts, maxMetaFileBytes)
	if err != nil {
		return err
	}

	pos := 0
	for pos+38 <= len(fidData) && len(ur.entries) < maxEntriesLimit {
		if err := ctx.Err(); err != nil {
			return err
		}
		fid := fidData[pos:]
		if !checkUDFTag(fid, tagFileIdentifier) {
			break
		}
		chars := fid[18]
		lFI := int(fid[19])
		childICB := parseLongAD(fid[20:36])
		lIU := int(binary.LittleEndian.Uint16(fid[36:38]))

		totalRecLen := ((38 + lIU + lFI) + 3) &^ 3
		if totalRecLen < 38 || pos+totalRecLen > len(fidData) {
			break
		}
		pos += totalRecLen

		// Skip deleted (0x04) and parent ".." (0x08) records.
		if chars&0x04 != 0 || chars&0x08 != 0 {
			continue
		}
		nameBytes := fid[38+lIU : 38+lIU+lFI]
		name := decodeOSTACS0(nameBytes)
		if name == "" || name == "." || name == ".." {
			continue
		}

		cBlk, cErr := ur.readBlockByAD(childICB)
		if cErr != nil {
			continue
		}
		cFE, cOK := parseFileEntryBlock(cBlk)
		if !cOK {
			continue
		}

		isDir := cFE.fileType == icbFileTypeDir || (chars&0x02 != 0)
		isSym := cFE.fileType == icbFileTypeSymlink
		fullPath := name
		if prefix != "" {
			fullPath = prefix + "/" + name
		}
		fullPath = path.Clean(fullPath)

		var exts []udfPhysExtent
		var linkTarget string
		fileSize := cFE.infoLen

		if isDir {
			if !strings.HasSuffix(fullPath, "/") {
				fullPath += "/"
			}
			fileSize = 0
		} else if isSym {
			if sExts, sErr := ur.resolveAllocationDescriptors(cFE, childICB.partRef, true); sErr == nil {
				if rawSym, rErr := ur.readAllExtents(sExts, 4096); rErr == nil {
					linkTarget = decodeUDFSymlinkPath(rawSym)
				}
			}
			fileSize = 0
		} else {
			exts, _ = ur.resolveAllocationDescriptors(cFE, childICB.partRef, true)
		}

		var physOff int64
		if len(exts) > 0 && exts[0].offset > 0 {
			physOff = exts[0].offset
		}

		flags := vfs.EntryFlagRawUTF8
		if !isDir && !isSym && vfs.LooksLikeNestedArchive(fullPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(ur.entries))
		ur.entries = append(ur.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			LinkTarget:       linkTarget,
			UncompressedSize: fileSize,
			CompressedSize:   fileSize,
			PhysicalOffset:   physOff,
			Mode:             cFE.mode,
			ModTime:          cFE.modTime,
			UID:              cFE.uid,
			GID:              cFE.gid,
			Method:           "UDF",
			Flags:            flags,
		})
		ur.extents = append(ur.extents, exts)

		if onIndexed != nil && len(ur.entries)&0x3ff == 0 {
			onIndexed(len(ur.entries))
		}

		if isDir {
			if err := ur.walkDirectory(ctx, strings.TrimSuffix(fullPath, "/"), childICB, depth+1, visited, onIndexed); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeOSTACS0(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	compID := raw[0]
	payload := raw[1:]
	switch compID {
	case 8:
		var out strings.Builder
		out.Grow(len(payload))
		for _, b := range payload {
			if b == 0 {
				break
			}
			out.WriteRune(rune(b))
		}
		return strings.TrimRight(out.String(), "\x00")
	case 16:
		n := len(payload) / 2
		u16 := make([]uint16, 0, n)
		for i := range n {
			v := binary.BigEndian.Uint16(payload[i*2 : i*2+2])
			if v == 0 {
				break
			}
			u16 = append(u16, v)
		}
		return string(utf16.Decode(u16))
	default:
		return strings.TrimRight(string(raw), "\x00")
	}
}

func decodeUDFSymlinkPath(raw []byte) string {
	var parts []string
	pos := 0
	for pos+4 <= len(raw) {
		cType := raw[pos]
		cLen := int(raw[pos+1])
		if pos+4+cLen > len(raw) {
			break
		}
		comp := raw[pos+4 : pos+4+cLen]
		pos += 4 + cLen
		switch cType {
		case 1, 2:
			parts = append(parts, "")
		case 3:
			parts = append(parts, "..")
		case 4:
			parts = append(parts, ".")
		case 5:
			parts = append(parts, decodeOSTACS0(comp))
		}
	}
	if len(parts) == 0 {
		return strings.TrimRight(string(raw), "\x00")
	}
	if len(parts) == 1 && parts[0] == "" {
		return "/"
	}
	return strings.Join(parts, "/")
}

func (ur *udfReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "udf",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (ur *udfReader) Comment() string { return ur.comment }

func (ur *udfReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(ur, name)
}

func (ur *udfReader) Entries() []vfs.Entry { return ur.entries }

func (ur *udfReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(ur.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &ur.entries[id]
	if e.IsDir() || e.IsSymlink() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	exts := ur.extents[id]
	if len(exts) == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if len(exts) == 1 && len(exts[0].inline) > 0 {
		return io.NopCloser(bytes.NewReader(exts[0].inline)), nil
	}
	return &udfExtentStream{
		ur:   ur,
		exts: exts,
		rem:  e.UncompressedSize,
	}, nil
}

type udfExtentStream struct {
	ur     *udfReader
	exts   []udfPhysExtent
	idx    int
	extOff int64
	rem    int64
}

func (s *udfExtentStream) Read(p []byte) (int, error) {
	if s.rem <= 0 || s.idx >= len(s.exts) {
		return 0, io.EOF
	}
	ext := s.exts[s.idx]
	avail := min(ext.length-s.extOff, s.rem)
	want := min(int64(len(p)), avail)
	if want <= 0 {
		return 0, io.EOF
	}

	var (
		n   int
		err error
	)
	if len(ext.inline) > 0 {
		if s.extOff < int64(len(ext.inline)) {
			n = copy(p[:want], ext.inline[s.extOff:])
		}
	} else if ext.offset < 0 {
		clear(p[:want])
		n = int(want)
	} else if ext.offset+s.extOff >= s.ur.size {
		clear(p[:want])
		n = int(want)
	} else {
		readOff := ext.offset + s.extOff
		toRead := min(want, s.ur.size-readOff)
		n, err = s.ur.r.ReadAt(p[:toRead], readOff)
	}

	if n > 0 {
		s.rem -= int64(n)
		s.extOff += int64(n)
		if s.extOff >= ext.length {
			s.extOff = 0
			s.idx++
		}
	}
	if err == io.EOF && s.rem > 0 && s.idx < len(s.exts) {
		err = nil
	}
	return n, err
}

func (s *udfExtentStream) Close() error { return nil }

func (ur *udfReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(ur.entries))
		for i := range ur.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(ur.entries) {
			continue
		}
		e := &ur.entries[id]
		if !e.Mode.IsRegular() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := ur.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		cErr := sink.ConsumeEntry(ctx, e, rc)
		_ = rc.Close()
		if cErr != nil {
			return cErr
		}
	}
	return nil
}

func (ur *udfReader) Close() error { return nil }
