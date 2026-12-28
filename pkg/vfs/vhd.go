// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"encoding/binary"
	"io"
)

var (
	vhdFooterMagic  = []byte("conectix")
	vhdDynamicMagic = []byte("cxsparse")
)

const (
	vhdDiskTypeFixed   uint32 = 2
	vhdDiskTypeDynamic uint32 = 3
	vhdMaxVirtualSize  int64  = int64(1) << 46 // 64 TiB ceiling
	vhdSectorSize      int64  = 512
)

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
		if dataOff >= uint64(fileSize) || int64(dataOff)+1024 > fileSize {
			return nil, 0, ErrCorruptArchive
		}
		var dynHdr [1024]byte
		if _, err := r.ReadAt(dynHdr[:], int64(dataOff)); err != nil {
			return nil, 0, err
		}
		if !bytes.Equal(dynHdr[0:8], vhdDynamicMagic) {
			return nil, 0, ErrCorruptArchive
		}
		batOff := int64(binary.BigEndian.Uint64(dynHdr[16:24]))
		maxEntries := int(binary.BigEndian.Uint32(dynHdr[28:32]))
		blockSize := int64(binary.BigEndian.Uint32(dynHdr[32:36]))

		if blockSize < vhdSectorSize || blockSize > 64<<20 || (blockSize&(blockSize-1)) != 0 {
			return nil, 0, ErrCorruptArchive
		}
		if maxEntries <= 0 || maxEntries > 4_000_000 {
			return nil, 0, ErrCorruptArchive
		}
		batBytes := int64(maxEntries) * 4
		if batOff < 0 || batOff+batBytes > fileSize {
			return nil, 0, ErrCorruptArchive
		}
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

	// Dynamic VHD sector-accurate sparse translation.
	written := 0
	cur := off
	var bitmapBuf []byte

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
		if physBlockOff < 0 || physBlockOff+v.bitmapBytes > v.fileSize {
			return written, ErrCorruptArchive
		}
		if int64(len(bitmapBuf)) != v.bitmapBytes {
			bitmapBuf = make([]byte, v.bitmapBytes)
		}
		if _, err := v.r.ReadAt(bitmapBuf, physBlockOff); err != nil {
			return written, err
		}

		// Process sector-by-sector within this block so unallocated sectors read as zeros.
		endInBlock := inBlockOff + int64(step)
		for inBlockOff < endInBlock {
			secIdx := inBlockOff / vhdSectorSize
			inSecOff := inBlockOff % vhdSectorSize
			take := int(min(vhdSectorSize-inSecOff, endInBlock-inBlockOff))
			dst := p[written : written+take]

			bIdx := secIdx / 8
			bitMask := byte(0x80 >> uint(secIdx%8))
			if bIdx >= int64(len(bitmapBuf)) || bitmapBuf[bIdx]&bitMask == 0 {
				clear(dst)
			} else {
				dataOff := physBlockOff + v.bitmapBytes + inBlockOff
				if dataOff+int64(take) > v.fileSize {
					clear(dst)
				} else {
					n, err := v.r.ReadAt(dst, dataOff)
					if err != nil && err != io.EOF {
						return written + n, err
					}
					if n < take {
						clear(dst[n:])
					}
				}
			}
			written += take
			cur += int64(take)
			inBlockOff += int64(take)
		}
	}

	if eofAfter {
		return written, io.EOF
	}
	return written, nil
}

// UnwrapDiskContainer transparently unwraps Android Sparse (.simg), QEMU QCOW2 (.qcow2),
// Microsoft VHD (.vhd), or Apple UDIF (.dmg) virtual disk layers so filesystem drivers
// (FAT, NTFS, EXT4, EROFS, ISO) can mount them directly.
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
