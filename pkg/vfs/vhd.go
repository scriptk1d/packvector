// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"io"
	"sync"
)

var (
	vhdFooterMagic  = []byte("conectix")
	vhdDynamicMagic = []byte("cxsparse")
)

const (
	vhdDiskTypeFixed    uint32 = 2
	vhdDiskTypeDynamic  uint32 = 3
	vhdMaxVirtualSize   int64  = int64(1) << 46 // 64 TiB ceiling
	vhdSectorSize       int64  = 512
	vhdBitmapCacheSlots int    = 64
)

type vhdBitmapSlot struct {
	blockIdx int64
	valid    bool
	data     []byte
	stamp    uint64
}

// VHDReaderAt presents a Microsoft VHD (Fixed or Dynamic) virtual hard disk image
// as a virtual random-access io.ReaderAt.
type VHDReaderAt struct {
	r           io.ReaderAt
	fileSize    int64
	virtualSize int64
	diskType    uint32
	blockSize   int64
	bitmapBytes int64
	bat         []uint32

	bitmapMu    sync.Mutex
	bitmapClock uint64
	bitmapCache [vhdBitmapCacheSlots]vhdBitmapSlot
}

// OpenVHDReaderAt detects and mounts a Microsoft Fixed or Dynamic VHD container.
func OpenVHDReaderAt(r io.ReaderAt, fileSize int64) (*VHDReaderAt, int64, error) {
	if r == nil || fileSize < 512 {
		return nil, 0, ErrCorruptArchive
	}
	var footer [512]byte
	if _, err := r.ReadAt(footer[:], fileSize-512); err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(footer[0:8], vhdFooterMagic) {
		return nil, 0, ErrCorruptArchive
	}
	formatVer := binary.BigEndian.Uint32(footer[12:16])
	if formatVer != 0x00010000 {
		return nil, 0, ErrCorruptArchive
	}
	dataOff := binary.BigEndian.Uint64(footer[16:24])
	virtualSize := int64(binary.BigEndian.Uint64(footer[48:56]))
	diskType := binary.BigEndian.Uint32(footer[60:64])

	if virtualSize <= 0 || virtualSize > vhdMaxVirtualSize {
		return nil, 0, ErrCorruptArchive
	}

	switch diskType {
	case vhdDiskTypeFixed:
		// Fixed VHD stores raw disk bytes [0..virtualSize) followed by the 512-byte footer.
		usable := min(virtualSize, fileSize-512)
		if usable <= 0 {
			return nil, 0, ErrCorruptArchive
		}
		return &VHDReaderAt{
			r:           r,
			fileSize:    fileSize,
			virtualSize: usable,
			diskType:    vhdDiskTypeFixed,
		}, usable, nil

	case vhdDiskTypeDynamic:
		if dataOff >= uint64(fileSize) || int64(dataOff) < 0 || 1024 > fileSize-int64(dataOff) {
			return nil, 0, ErrCorruptArchive
		}
		var dynHdr [1024]byte
		if _, err := r.ReadAt(dynHdr[:], int64(dataOff)); err != nil {
			return nil, 0, err
		}
		if !bytes.Equal(dynHdr[0:8], vhdDynamicMagic) {
			return nil, 0, ErrCorruptArchive
		}
		batOffU := binary.BigEndian.Uint64(dynHdr[16:24])
		maxEntries := int(binary.BigEndian.Uint32(dynHdr[28:32]))
		blockSize := int64(binary.BigEndian.Uint32(dynHdr[32:36]))

		if blockSize < vhdSectorSize || blockSize > 64<<20 || (blockSize&(blockSize-1)) != 0 {
			return nil, 0, ErrCorruptArchive
		}
		if maxEntries <= 0 || maxEntries > 4_000_000 {
			return nil, 0, ErrCorruptArchive
		}
		batBytes := int64(maxEntries) * 4
		if batOffU >= uint64(fileSize) || int64(batOffU) < 0 || batBytes > fileSize-int64(batOffU) {
			return nil, 0, ErrCorruptArchive
		}
		batOff := int64(batOffU)
		rawBAT := make([]byte, batBytes)
		if _, err := r.ReadAt(rawBAT, batOff); err != nil {
			return nil, 0, err
		}
		bat := make([]uint32, maxEntries)
		for i := range maxEntries {
			bat[i] = binary.BigEndian.Uint32(rawBAT[i*4 : i*4+4])
		}
		sectorsPerBlock := blockSize / vhdSectorSize
		rawBitmapBytes := (sectorsPerBlock + 7) / 8
		bitmapBytes := ((rawBitmapBytes + vhdSectorSize - 1) / vhdSectorSize) * vhdSectorSize

		return &VHDReaderAt{
			r:           r,
			fileSize:    fileSize,
			virtualSize: virtualSize,
			diskType:    vhdDiskTypeDynamic,
			blockSize:   blockSize,
			bitmapBytes: bitmapBytes,
			bat:         bat,
		}, virtualSize, nil

	default:
		return nil, 0, ErrUnsupportedFormat
	}
}

func (v *VHDReaderAt) getBlockBitmap(blockIdx, physBlockOff int64) ([]byte, error) {
	v.bitmapMu.Lock()
	for i := range v.bitmapCache {
		if v.bitmapCache[i].valid && v.bitmapCache[i].blockIdx == blockIdx {
			v.bitmapClock++
			v.bitmapCache[i].stamp = v.bitmapClock
			data := v.bitmapCache[i].data
			v.bitmapMu.Unlock()
			return data, nil
		}
	}
	v.bitmapMu.Unlock()

	buf := make([]byte, v.bitmapBytes)
	if _, err := v.r.ReadAt(buf, physBlockOff); err != nil {
		return nil, err
	}

	v.bitmapMu.Lock()
	defer v.bitmapMu.Unlock()
	for i := range v.bitmapCache {
		if v.bitmapCache[i].valid && v.bitmapCache[i].blockIdx == blockIdx {
			v.bitmapClock++
			v.bitmapCache[i].stamp = v.bitmapClock
			return v.bitmapCache[i].data, nil
		}
	}
	victim := 0
	for i := range v.bitmapCache {
		if !v.bitmapCache[i].valid {
			victim = i
			break
		}
		if v.bitmapCache[i].stamp < v.bitmapCache[victim].stamp {
			victim = i
		}
	}
	v.bitmapClock++
	v.bitmapCache[victim] = vhdBitmapSlot{
		blockIdx: blockIdx,
		valid:    true,
		data:     buf,
		stamp:    v.bitmapClock,
	}
	return buf, nil
}

func vhdSectorAllocated(bitmap []byte, secIdx int64) bool {
	bIdx := secIdx / 8
	if bIdx < 0 || bIdx >= int64(len(bitmap)) {
		return false
	}
	return bitmap[bIdx]&(byte(0x80)>>uint(secIdx%8)) != 0
}

// ReadAt reads len(p) virtual disk bytes starting at logical byte offset off.
func (v *VHDReaderAt) ReadAt(p []byte, off int64) (int, error) {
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

	if v.diskType == vhdDiskTypeFixed {
		n, err := v.r.ReadAt(p[:want], off)
		if err == nil && eofAfter {
			return n, io.EOF
		}
		return n, err
	}

	// Dynamic VHD sector-accurate sparse translation with bitmap caching and run coalescing.
	written := 0
	cur := off

	for written < want {
		blockIdx := cur / v.blockSize
		inBlockOff := cur % v.blockSize
		blockRem := v.blockSize - inBlockOff
		step := int(min(blockRem, int64(want-written)))

		if blockIdx < 0 || blockIdx >= int64(len(v.bat)) || v.bat[blockIdx] == 0xffffffff {
			clear(p[written : written+step])
			written += step
			cur += int64(step)
			continue
		}

		physBlockOff := int64(v.bat[blockIdx]) * vhdSectorSize
		if physBlockOff < 0 || physBlockOff >= v.fileSize || v.bitmapBytes > v.fileSize-physBlockOff {
			return written, ErrCorruptArchive
		}
		bitmapBuf, err := v.getBlockBitmap(blockIdx, physBlockOff)
		if err != nil {
			return written, err
		}

		// Coalesce contiguous allocated or unallocated sectors into single ReadAt/clear calls.
		endInBlock := inBlockOff + int64(step)
		dataBase := physBlockOff + v.bitmapBytes
		for inBlockOff < endInBlock {
			secIdx := inBlockOff / vhdSectorSize
			allocated := vhdSectorAllocated(bitmapBuf, secIdx)

			runEnd := min((secIdx+1)*vhdSectorSize, endInBlock)
			for runEnd < endInBlock {
				nextSec := runEnd / vhdSectorSize
				if vhdSectorAllocated(bitmapBuf, nextSec) != allocated {
					break
				}
				runEnd = min((nextSec+1)*vhdSectorSize, endInBlock)
			}

			take := int(runEnd - inBlockOff)
			dst := p[written : written+take]
			if !allocated {
				clear(dst)
			} else if inBlockOff >= v.fileSize-dataBase {
				clear(dst)
			} else {
				dataOff := dataBase + inBlockOff
				readLen := take
				if int64(readLen) > v.fileSize-dataOff {
					readLen = int(v.fileSize - dataOff)
				}
				n, err := v.r.ReadAt(dst[:readLen], dataOff)
				if err != nil && err != io.EOF {
					return written + n, err
				}
				if n < take {
					clear(dst[n:])
				}
			}
			written += take
			cur += int64(take)
			inBlockOff = runEnd
		}
	}

	if eofAfter {
		return written, io.EOF
	}
	return written, nil
}

// UnwrapDiskContainer transparently unwraps Android Sparse (.simg), QEMU QCOW2 (.qcow2),
// Microsoft VHDX (.vhdx), VMware VMDK (.vmdk), Microsoft VHD (.vhd), or Apple UDIF (.dmg)
// virtual disk layers so filesystem drivers (FAT, NTFS, EXT4, EROFS, ISO, UDF, HFS+) can mount them directly.
func UnwrapDiskContainer(r io.ReaderAt, size int64, header []byte) (io.ReaderAt, int64, string) {
	if r == nil || size <= 0 {
		return r, size, ""
	}
	if IsAndroidSparseHeader(header) {
		if sr, vSize, err := OpenAndroidSparseReaderAt(r, size); err == nil && vSize > 0 {
			return sr, vSize, "simg"
		}
	}
	if IsQCOW2Header(header) {
		if qr, vSize, err := OpenQCOW2ReaderAt(r, size); err == nil && vSize > 0 {
			return qr, vSize, "qcow2"
		}
	}
	if IsVHDXHeader(header) {
		if vr, vSize, ok, err := OpenVHDXReaderAt(r, size); err == nil && ok && vSize > 0 {
			return vr, vSize, "vhdx"
		}
	}
	if IsVMDKHeader(header) {
		if vr, vSize, ok, err := OpenVMDKReaderAt(r, size); err == nil && ok && vSize > 0 {
			return vr, vSize, "vmdk"
		}
	}
	if IsVDIHeader(header) {
		if vr, vSize, err := OpenVDIReaderAt(r, size); err == nil && vSize > 0 {
			return vr, vSize, "vdi"
		}
	}
	if size >= 512 {
		if vr, vSize, err := OpenVHDReaderAt(r, size); err == nil && vSize > 0 {
			return vr, vSize, "vhd"
		}
		if dr, vSize, err := OpenDMGReaderAt(r, size); err == nil && vSize > 0 {
			return dr, vSize, "dmg"
		}
	}
	return r, size, ""
}
