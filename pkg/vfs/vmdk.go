// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	vmdkMagicLE        uint32 = 0x564d444b // "KDMV"
	vmdkSectorSize     int64  = 512
	vmdkMaxVirtualSize int64  = int64(1) << 46
	vmdkGDAtEnd        uint64 = 0xffffffffffffffff

	vmdkFlagRedundantGT uint32 = 1 << 1
	vmdkFlagZeroedGTE   uint32 = 1 << 2
	vmdkFlagCompressed  uint32 = 1 << 16
	vmdkFlagMarkers     uint32 = 1 << 17

	vmdkCompNone    uint16 = 0
	vmdkCompDeflate uint16 = 1

	vmdkGTCacheSlots    int = 32
	vmdkGrainCacheSlots int = 16
)

type vmdkGTSlot struct {
	gdIdx   uint64
	valid   bool
	entries []uint32
	stamp   uint64
}

type vmdkGrainSlot struct {
	grainIdx uint64
	valid    bool
	data     []byte
	stamp    uint64
}

// VMDKReaderAt presents a VMware Sparse Hosted or StreamOptimized (RFC 1950 zlib compressed-grain)
// VMDK virtual machine disk image as a random-access io.ReaderAt.
type VMDKReaderAt struct {
	r            io.ReaderAt
	fileSize     int64
	virtualSize  int64
	flags        uint32
	grainSectors uint64
	grainBytes   int64
	numGTEsPerGT uint64
	gd           []uint32

	gtMu    sync.Mutex
	gtClock uint64
	gtCache [vmdkGTCacheSlots]vmdkGTSlot

	grainMu    sync.Mutex
	grainClock uint64
	grainCache [vmdkGrainCacheSlots]vmdkGrainSlot
}

// IsVMDKHeader reports whether header begins with the 0x564D444B ("KDMV") sparse VMDK signature.
func IsVMDKHeader(header []byte) bool {
	return len(header) >= 4 && binary.LittleEndian.Uint32(header[0:4]) == vmdkMagicLE
}

type vmdkParsedHdr struct {
	version      uint32
	flags        uint32
	capacity     uint64
	grainSize    uint64
	numGTEsPerGT uint32
	rgdOffset    uint64
	gdOffset     uint64
	compAlgo     uint16
}

func parseVMDKSparseHeader(raw []byte) (vmdkParsedHdr, bool) {
	if len(raw) < 79 || binary.LittleEndian.Uint32(raw[0:4]) != vmdkMagicLE {
		return vmdkParsedHdr{}, false
	}
	return vmdkParsedHdr{
		version:      binary.LittleEndian.Uint32(raw[4:8]),
		flags:        binary.LittleEndian.Uint32(raw[8:12]),
		capacity:     binary.LittleEndian.Uint64(raw[12:20]),
		grainSize:    binary.LittleEndian.Uint64(raw[20:28]),
		numGTEsPerGT: binary.LittleEndian.Uint32(raw[44:48]),
		rgdOffset:    binary.LittleEndian.Uint64(raw[48:56]),
		gdOffset:     binary.LittleEndian.Uint64(raw[56:64]),
		compAlgo:     binary.LittleEndian.Uint16(raw[77:79]),
	}, true
}

// OpenVMDKReaderAt inspects r for a VMware Sparse Hosted or StreamOptimized VMDK container.
// If r does not carry a VMDK signature, (nil, 0, false, nil) is returned.
func OpenVMDKReaderAt(r io.ReaderAt, size int64) (io.ReaderAt, int64, bool, error) {
	if r == nil || size < 512 {
		return nil, 0, false, nil
	}
	var hdrBuf [512]byte
	if n, err := r.ReadAt(hdrBuf[:], 0); n < 512 {
		if err != nil && err != io.EOF {
			return nil, 0, false, nil
		}
		return nil, 0, false, nil
	}
	hdr, ok := parseVMDKSparseHeader(hdrBuf[:])
	if !ok {
		return nil, 0, false, nil
	}
	if hdr.version < 1 || hdr.version > 3 {
		return nil, 0, false, ErrUnsupportedFormat
	}

	// StreamOptimized VMDKs store gdOffset = 0xFFFFFFFFFFFFFFFF in the leading header and place
	// the authoritative SparseExtentHeader footer near EOF (typically at size-1024 before EOS).
	if hdr.gdOffset == vmdkGDAtEnd {
		foundFooter := false
		for _, back := range []int64{1024, 512, 1536, 2048} {
			if size < back+512 {
				continue
			}
			var footBuf [512]byte
			if n, _ := r.ReadAt(footBuf[:], size-back); n == 512 {
				if foot, fOK := parseVMDKSparseHeader(footBuf[:]); fOK && foot.gdOffset != vmdkGDAtEnd && foot.gdOffset > 0 {
					hdr = foot
					foundFooter = true
					break
				}
			}
		}
		if !foundFooter {
			return nil, 0, false, ErrCorruptArchive
		}
	}

	maxSectors := uint64(vmdkMaxVirtualSize / vmdkSectorSize)
	if hdr.capacity == 0 || hdr.capacity > maxSectors {
		return nil, 0, false, ErrCorruptArchive
	}
	if hdr.grainSize == 0 || hdr.grainSize > 65536 || (hdr.grainSize&(hdr.grainSize-1)) != 0 {
		return nil, 0, false, ErrCorruptArchive
	}
	if hdr.numGTEsPerGT == 0 || hdr.numGTEsPerGT > 65536 {
		return nil, 0, false, ErrCorruptArchive
	}
	if hdr.flags&vmdkFlagCompressed != 0 && hdr.compAlgo != vmdkCompDeflate {
		return nil, 0, false, ErrUnsupportedFormat
	}
	if hdr.flags&vmdkFlagCompressed == 0 && hdr.compAlgo != vmdkCompNone {
		return nil, 0, false, ErrUnsupportedFormat
	}

	activeGDOffSec := hdr.gdOffset
	if (activeGDOffSec == 0 || activeGDOffSec == vmdkGDAtEnd) && (hdr.flags&vmdkFlagRedundantGT != 0) {
		activeGDOffSec = hdr.rgdOffset
	}
	if activeGDOffSec == 0 || activeGDOffSec == vmdkGDAtEnd {
		return nil, 0, false, ErrCorruptArchive
	}

	gtCoverage := hdr.grainSize * uint64(hdr.numGTEsPerGT)
	numGDEsU := (hdr.capacity + gtCoverage - 1) / gtCoverage
	if numGDEsU == 0 || numGDEsU > 4_000_000 {
		return nil, 0, false, ErrCorruptArchive
	}
	gdOff, ok := mulSectorOffset(activeGDOffSec, vmdkSectorSize, size)
	if !ok || gdOff <= 0 {
		return nil, 0, false, ErrCorruptArchive
	}
	gdBytes := int64(numGDEsU) * 4
	if gdBytes <= 0 || gdBytes > size-gdOff {
		return nil, 0, false, ErrCorruptArchive
	}

	rawGD := make([]byte, gdBytes)
	if _, err := r.ReadAt(rawGD, gdOff); err != nil {
		return nil, 0, false, err
	}
	gd := make([]uint32, int(numGDEsU))
	for i := range gd {
		gd[i] = binary.LittleEndian.Uint32(rawGD[i*4 : i*4+4])
	}

	virtualSize := int64(hdr.capacity) * vmdkSectorSize
	vr := &VMDKReaderAt{
		r:            r,
		fileSize:     size,
		virtualSize:  virtualSize,
		flags:        hdr.flags,
		grainSectors: hdr.grainSize,
		grainBytes:   int64(hdr.grainSize) * vmdkSectorSize,
		numGTEsPerGT: uint64(hdr.numGTEsPerGT),
		gd:           gd,
	}
	return vr, virtualSize, true, nil
}

func (v *VMDKReaderAt) loadGrainTable(gdIdx uint64) ([]uint32, error) {
	if gdIdx >= uint64(len(v.gd)) {
		return nil, nil
	}
	gde := v.gd[gdIdx]
	if gde == 0 || gde == 0xffffffff {
		return nil, nil
	}

	v.gtMu.Lock()
	for i := range v.gtCache {
		if v.gtCache[i].valid && v.gtCache[i].gdIdx == gdIdx {
			v.gtClock++
			v.gtCache[i].stamp = v.gtClock
			entries := v.gtCache[i].entries
			v.gtMu.Unlock()
			return entries, nil
		}
	}
	v.gtMu.Unlock()

	gtOff, ok := mulSectorOffset(uint64(gde), vmdkSectorSize, v.fileSize)
	if !ok || gtOff <= 0 {
		return nil, ErrCorruptArchive
	}
	gtBytes := int64(v.numGTEsPerGT) * 4
	if gtBytes <= 0 || gtBytes > v.fileSize-gtOff {
		return nil, ErrCorruptArchive
	}
	raw := make([]byte, gtBytes)
	if _, err := v.r.ReadAt(raw, gtOff); err != nil {
		return nil, err
	}
	entries := make([]uint32, int(v.numGTEsPerGT))
	for i := range entries {
		entries[i] = binary.LittleEndian.Uint32(raw[i*4 : i*4+4])
	}

	v.gtMu.Lock()
	v.gtClock++
	victim := 0
	for i := range v.gtCache {
		if !v.gtCache[i].valid || v.gtCache[i].gdIdx == gdIdx {
			victim = i
			break
		}
		if v.gtCache[i].stamp < v.gtCache[victim].stamp {
			victim = i
		}
	}
	v.gtCache[victim] = vmdkGTSlot{
		gdIdx:   gdIdx,
		valid:   true,
		entries: entries,
		stamp:   v.gtClock,
	}
	v.gtMu.Unlock()
	return entries, nil
}

func isRFC1950ZlibHeader(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	cmf := b[0]
	flg := b[1]
	if cmf&0x0f != 8 || (cmf>>4) > 7 {
		return false
	}
	return ((uint16(cmf)<<8)|uint16(flg))%31 == 0
}

func (v *VMDKReaderAt) decodeCompressedGrain(grainIdx uint64, gte uint32) ([]byte, error) {
	v.grainMu.Lock()
	for i := range v.grainCache {
		if v.grainCache[i].valid && v.grainCache[i].grainIdx == grainIdx {
			v.grainClock++
			v.grainCache[i].stamp = v.grainClock
			data := v.grainCache[i].data
			v.grainMu.Unlock()
			return data, nil
		}
	}
	v.grainMu.Unlock()

	grainOff, ok := mulSectorOffset(uint64(gte), vmdkSectorSize, v.fileSize)
	if !ok || grainOff <= 0 || grainOff >= v.fileSize {
		return nil, ErrCorruptArchive
	}

	maxCompBytes := min(v.grainBytes*2+64, v.fileSize-grainOff)
	if maxCompBytes < 2 {
		return nil, ErrCorruptArchive
	}

	var compOff int64
	var compLen int64
	var probe [14]byte
	nProbe, _ := v.r.ReadAt(probe[:], grainOff)

	hasMarker := (v.flags & vmdkFlagMarkers) != 0
	if !hasMarker && nProbe >= 14 {
		markerLBA := binary.LittleEndian.Uint64(probe[0:8])
		markerSz := int64(binary.LittleEndian.Uint32(probe[8:12]))
		if markerLBA == grainIdx*v.grainSectors && markerSz > 0 && markerSz <= v.fileSize-grainOff-12 && isRFC1950ZlibHeader(probe[12:14]) {
			hasMarker = true
		}
	}

	if hasMarker {
		if nProbe < 12 {
			return nil, ErrCorruptArchive
		}
		markerSz := int64(binary.LittleEndian.Uint32(probe[8:12]))
		if markerSz <= 0 || markerSz > v.grainBytes*2+1024 || markerSz > v.fileSize-grainOff-12 {
			return nil, ErrCorruptArchive
		}
		compOff = grainOff + 12
		compLen = markerSz
	} else {
		compOff = grainOff
		compLen = maxCompBytes
	}

	compBuf := make([]byte, compLen)
	if _, err := v.r.ReadAt(compBuf, compOff); err != nil && err != io.EOF {
		return nil, err
	}

	zr, err := zlib.NewReader(bytes.NewReader(compBuf))
	if err != nil {
		return nil, fmt.Errorf("%w: vmdk zlib header: %v", ErrCorruptArchive, err)
	}
	grainBuf := make([]byte, v.grainBytes)
	nDec, err := io.ReadFull(zr, grainBuf)
	_ = zr.Close()
	minValid := int(min(v.grainBytes, v.virtualSize-int64(grainIdx)*v.grainBytes))
	if err != nil {
		if (err == io.EOF || err == io.ErrUnexpectedEOF) && nDec >= minValid && nDec > 0 {
			clear(grainBuf[nDec:])
		} else {
			return nil, fmt.Errorf("%w: vmdk zlib grain: %v", ErrCorruptArchive, err)
		}
	}

	v.grainMu.Lock()
	v.grainClock++
	victim := 0
	for i := range v.grainCache {
		if !v.grainCache[i].valid || v.grainCache[i].grainIdx == grainIdx {
			victim = i
			break
		}
		if v.grainCache[i].stamp < v.grainCache[victim].stamp {
			victim = i
		}
	}
	v.grainCache[victim] = vmdkGrainSlot{
		grainIdx: grainIdx,
		valid:    true,
		data:     grainBuf,
		stamp:    v.grainClock,
	}
	v.grainMu.Unlock()
	return grainBuf, nil
}

// ReadAt reads len(p) virtual disk bytes starting at logical offset off.
func (v *VMDKReaderAt) ReadAt(p []byte, off int64) (int, error) {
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
	compressed := (v.flags & vmdkFlagCompressed) != 0
	zeroedGTE := (v.flags & vmdkFlagZeroedGTE) != 0

	for written < want {
		grainIdx := uint64(cur / v.grainBytes)
		inGrainOff := cur % v.grainBytes
		take := int(min(v.grainBytes-inGrainOff, int64(want-written)))
		dst := p[written : written+take]

		gdIdx := grainIdx / v.numGTEsPerGT
		gtIdx := grainIdx % v.numGTEsPerGT

		gt, err := v.loadGrainTable(gdIdx)
		if err != nil {
			return written, err
		}
		if gt == nil || gtIdx >= uint64(len(gt)) {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		gte := gt[gtIdx]
		if gte == 0 || (zeroedGTE && gte == 1) {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}

		if compressed {
			grainBuf, err := v.decodeCompressedGrain(grainIdx, gte)
			if err != nil {
				return written, err
			}
			copy(dst, grainBuf[inGrainOff:inGrainOff+int64(take)])
			written += take
			cur += int64(take)
			continue
		}

		grainOff, ok := mulSectorOffset(uint64(gte), vmdkSectorSize, v.fileSize)
		if !ok || grainOff <= 0 || inGrainOff >= v.fileSize-grainOff {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		physOff := grainOff + inGrainOff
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
	}

	if eofAfter {
		return written, io.EOF
	}
	return written, nil
}
