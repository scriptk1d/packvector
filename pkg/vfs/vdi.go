// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	vdiImageSignature  uint32 = 0xBEDA107F
	vdiHeaderMinSize   int64  = 0x190 // 400 bytes minimum to cover cBlocksAllocated
	vdiTypeDynamic     uint32 = 1
	vdiTypeFixed       uint32 = 2
	vdiBlockFree       uint32 = 0xFFFFFFFF
	vdiBlockZero       uint32 = 0xFFFFFFFE
	vdiMinBlockSize    uint32 = 4 << 10
	vdiMaxBlockSize    uint32 = 64 << 20
	vdiMaxBlockEntries uint32 = 16 << 20 // 16M blocks (~16 TiB at 1 MiB blocks)
)

// IsVDIHeader reports whether header begins with a VirtualBox Disk Image (VDI 1.1) signature.
func IsVDIHeader(header []byte) bool {
	if len(header) < 0x48 {
		return false
	}
	if binary.LittleEndian.Uint32(header[0x40:0x44]) != vdiImageSignature {
		return false
	}
	verMajor := binary.LittleEndian.Uint32(header[0x44:0x48]) >> 16
	return verMajor == 1
}

// VDIReaderAt exposes a VirtualBox VDI 1.1 (Dynamic or Fixed) virtual disk image
// as a flat virtual io.ReaderAt so partition and filesystem drivers mount it transparently.
type VDIReaderAt struct {
	src         io.ReaderAt
	fileSize    int64
	virtualSize int64
	offData     int64
	blockSize   int64
	blockStride int64
	blockExtra  int64
	blockMap    []uint32
	isFixed     bool
}

// OpenVDIReaderAt parses a VirtualBox VDI 1.1 image header and block allocation map.
func OpenVDIReaderAt(r io.ReaderAt, fileSize int64) (*VDIReaderAt, int64, error) {
	if r == nil || fileSize < vdiHeaderMinSize {
		return nil, 0, errors.New("vdi: image too small")
	}

	var hdr [0x190]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, 0, err
	}
	if !IsVDIHeader(hdr[:]) {
		return nil, 0, errors.New("vdi: invalid signature or version")
	}

	imgType := binary.LittleEndian.Uint32(hdr[0x4C:0x50])
	if imgType != vdiTypeDynamic && imgType != vdiTypeFixed {
		return nil, 0, errors.New("vdi: unsupported image type (differencing/undo images require parent chain)")
	}

	offBlocks := int64(binary.LittleEndian.Uint32(hdr[0x154:0x158]))
	offData := int64(binary.LittleEndian.Uint32(hdr[0x158:0x15C]))
	diskSize := binary.LittleEndian.Uint64(hdr[0x174:0x17C])
	blockSize := binary.LittleEndian.Uint32(hdr[0x17C:0x180])
	blockExtra := binary.LittleEndian.Uint32(hdr[0x180:0x184])
	numBlocks := binary.LittleEndian.Uint32(hdr[0x184:0x188])

	if diskSize == 0 || diskSize > (1<<62) {
		return nil, 0, errors.New("vdi: invalid virtual disk size")
	}
	if blockSize < vdiMinBlockSize || blockSize > vdiMaxBlockSize || (blockSize&(blockSize-1)) != 0 {
		return nil, 0, errors.New("vdi: invalid block size")
	}
	if blockExtra > blockSize {
		return nil, 0, errors.New("vdi: invalid block extra size")
	}
	if offData < vdiHeaderMinSize || offData > fileSize {
		return nil, 0, errors.New("vdi: data offset out of bounds")
	}

	expectedBlocks := (diskSize + uint64(blockSize) - 1) / uint64(blockSize)
	if uint64(numBlocks) < expectedBlocks || numBlocks > vdiMaxBlockEntries {
		return nil, 0, errors.New("vdi: invalid block count")
	}

	vr := &VDIReaderAt{
		src:         r,
		fileSize:    fileSize,
		virtualSize: int64(diskSize),
		offData:     offData,
		blockSize:   int64(blockSize),
		blockStride: int64(blockSize) + int64(blockExtra),
		blockExtra:  int64(blockExtra),
		isFixed:     imgType == vdiTypeFixed,
	}

	if !vr.isFixed {
		mapBytes := int64(numBlocks) * 4
		if offBlocks < vdiHeaderMinSize || offBlocks+mapBytes > fileSize {
			return nil, 0, errors.New("vdi: block map out of bounds")
		}
		rawMap := make([]byte, mapBytes)
		if _, err := r.ReadAt(rawMap, offBlocks); err != nil {
			return nil, 0, err
		}
		vr.blockMap = make([]uint32, numBlocks)
		for i := range numBlocks {
			vr.blockMap[i] = binary.LittleEndian.Uint32(rawMap[i*4 : i*4+4])
		}
	}

	return vr, vr.virtualSize, nil
}

// ReadAt reads len(p) bytes from the virtual disk starting at virtual offset off.
func (v *VDIReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("vdi: negative offset")
	}
	if off >= v.virtualSize {
		return 0, io.EOF
	}

	want := len(p)
	eof := false
	if int64(want) > v.virtualSize-off {
		want = int(v.virtualSize - off)
		eof = true
	}

	if v.isFixed && v.blockExtra == 0 {
		physOff := v.offData + off
		if physOff >= v.fileSize {
			clear(p[:want])
			if eof {
				return want, io.EOF
			}
			return want, nil
		}
		avail := min(int64(want), v.fileSize-physOff)
		n, err := v.src.ReadAt(p[:avail], physOff)
		if err != nil && !errors.Is(err, io.EOF) {
			return n, err
		}
		if n < want {
			clear(p[n:want])
		}
		if eof {
			return want, io.EOF
		}
		return want, nil
	}

	done := 0
	for done < want {
		curOff := off + int64(done)
		blkIdx := curOff / v.blockSize
		inBlk := curOff % v.blockSize
		step := int(min(int64(want-done), v.blockSize-inBlk))

		var physIdx uint32
		if v.isFixed {
			physIdx = uint32(blkIdx)
		} else {
			if blkIdx < 0 || blkIdx >= int64(len(v.blockMap)) {
				clear(p[done : done+step])
				done += step
				continue
			}
			physIdx = v.blockMap[blkIdx]
			if physIdx == vdiBlockFree || physIdx == vdiBlockZero {
				clear(p[done : done+step])
				done += step
				continue
			}
		}

		physOff := v.offData + int64(physIdx)*v.blockStride + v.blockExtra + inBlk
		if physOff < 0 || physOff >= v.fileSize {
			clear(p[done : done+step])
			done += step
			continue
		}
		avail := min(int64(step), v.fileSize-physOff)
		n, err := v.src.ReadAt(p[done:done+int(avail)], physOff)
		if err != nil && !errors.Is(err, io.EOF) {
			return done + n, err
		}
		if n < step {
			clear(p[done+n : done+step])
		}
		done += step
	}

	if eof {
		return done, io.EOF
	}
	return done, nil
}
