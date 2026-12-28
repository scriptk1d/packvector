// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
)

const (
	qcow2Magic          uint32 = 0x514649fb // "QFI\xfb"
	qcow2MaxVirtualSize int64  = int64(1) << 46
	qcow2CompressedBit  uint64 = 1 << 62
	qcow2ZeroClusterBit uint64 = 1
	qcow2OffsetMask     uint64 = 0x00fffffffffffe00
)

// QCOW2ReaderAt presents a standalone QEMU QCOW2 v2/v3 virtual machine disk image
// (supporting standard, sparse zero, and Deflate-compressed clusters) as an io.ReaderAt.
type QCOW2ReaderAt struct {
	r           io.ReaderAt
	fileSize    int64
	version     uint32
	clusterBits uint32
	clusterSize int64
	l2Entries   int64
	virtualSize int64
	l1Table     []uint64
}

// IsQCOW2Header reports whether header starts with the 0x514649FB ("QFI\xfb") QCOW2 magic.
func IsQCOW2Header(header []byte) bool {
	return len(header) >= 8 && binary.BigEndian.Uint32(header[0:4]) == qcow2Magic
}

// OpenQCOW2ReaderAt parses a QCOW2 v2/v3 image header and L1 table into a virtual io.ReaderAt.
func OpenQCOW2ReaderAt(r io.ReaderAt, fileSize int64) (*QCOW2ReaderAt, int64, error) {
	if r == nil || fileSize < 72 {
		return nil, 0, ErrCorruptArchive
	}
	var hdr [104]byte
	readLen := min(int64(len(hdr)), fileSize)
	if _, err := r.ReadAt(hdr[:readLen], 0); err != nil {
		return nil, 0, err
	}
	if !IsQCOW2Header(hdr[:readLen]) {
		return nil, 0, ErrCorruptArchive
	}
	version := binary.BigEndian.Uint32(hdr[4:8])
	if version != 2 && version != 3 {
		return nil, 0, ErrUnsupportedFormat
	}
	backingSize := binary.BigEndian.Uint32(hdr[16:20])
	if backingSize != 0 {
		// External backing files cannot be resolved from a single standalone container.
		return nil, 0, ErrUnsupportedFormat
	}
	clusterBits := binary.BigEndian.Uint32(hdr[20:24])
	if clusterBits < 9 || clusterBits > 21 {
		return nil, 0, ErrCorruptArchive
	}
	virtualSize := int64(binary.BigEndian.Uint64(hdr[24:32]))
	if virtualSize <= 0 || virtualSize > qcow2MaxVirtualSize {
		return nil, 0, ErrCorruptArchive
	}
	cryptMethod := binary.BigEndian.Uint32(hdr[32:36])
	if cryptMethod != 0 {
		return nil, 0, ErrUnsupportedFormat
	}
	l1Size := int(binary.BigEndian.Uint32(hdr[36:40]))
	l1Off := int64(binary.BigEndian.Uint64(hdr[40:48]))

	if version == 3 && readLen >= 104 {
		incompat := binary.BigEndian.Uint64(hdr[72:80])
		// Bit 3 = zstd compression type, Bit 4 = extended L2 entries (not yet decoded here).
		if incompat&(1<<3|1<<4) != 0 {
			return nil, 0, ErrUnsupportedFormat
		}
	}

	if l1Size <= 0 || l1Size > 4_000_000 {
		return nil, 0, ErrCorruptArchive
	}
	l1Bytes := int64(l1Size) * 8
	if l1Off < 0 || l1Off+l1Bytes > fileSize {
		return nil, 0, ErrCorruptArchive
	}
	rawL1 := make([]byte, l1Bytes)
	if _, err := r.ReadAt(rawL1, l1Off); err != nil {
		return nil, 0, err
	}
	l1 := make([]uint64, l1Size)
	for i := range l1Size {
		l1[i] = binary.BigEndian.Uint64(rawL1[i*8 : i*8+8])
	}

	clusterSize := int64(1) << clusterBits
	return &QCOW2ReaderAt{
		r:           r,
		fileSize:    fileSize,
		version:     version,
		clusterBits: clusterBits,
		clusterSize: clusterSize,
		l2Entries:   clusterSize / 8,
		virtualSize: virtualSize,
		l1Table:     l1,
	}, virtualSize, nil
}

// ReadAt reads len(p) virtual disk bytes starting at logical offset off.
func (q *QCOW2ReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if off >= q.virtualSize {
		return 0, io.EOF
	}
	want := len(p)
	eofAfter := false
	if int64(want) > q.virtualSize-off {
		want = int(q.virtualSize - off)
		eofAfter = true
	}

	written := 0
	cur := off
	var l2EntryBuf [8]byte

	for written < want {
		clusterIdx := cur >> q.clusterBits
		inClusterOff := cur & (q.clusterSize - 1)
		take := int(min(q.clusterSize-inClusterOff, int64(want-written)))
		dst := p[written : written+take]

		l1Idx := clusterIdx / q.l2Entries
		l2Idx := clusterIdx % q.l2Entries
		if l1Idx < 0 || l1Idx >= int64(len(q.l1Table)) {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		l2TableOff := int64(q.l1Table[l1Idx] & qcow2OffsetMask)
		if l2TableOff == 0 {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}

		l2EntryOff := l2TableOff + l2Idx*8
		if l2EntryOff < 0 || l2EntryOff+8 > q.fileSize {
			return written, ErrCorruptArchive
		}
		if _, err := q.r.ReadAt(l2EntryBuf[:], l2EntryOff); err != nil {
			return written, err
		}
		l2Entry := binary.BigEndian.Uint64(l2EntryBuf[:])

		if l2Entry&qcow2CompressedBit != 0 {
			// Deflate-compressed cluster per QCOW2 specification.
			x := 62 - (q.clusterBits - 8)
			hostOff := int64(l2Entry & ((uint64(1) << x) - 1))
			nbSectors := int64((l2Entry>>x)&((uint64(1)<<(62-x))-1)) + 1
			compLen := nbSectors*512 - (hostOff & 511)
			if hostOff < 0 || compLen <= 0 || hostOff >= q.fileSize {
				return written, ErrCorruptArchive
			}
			if hostOff+compLen > q.fileSize {
				compLen = q.fileSize - hostOff
			}
			compBuf := make([]byte, compLen)
			if _, err := q.r.ReadAt(compBuf, hostOff); err != nil && err != io.EOF {
				return written, err
			}
			fr := flate.NewReader(bytes.NewReader(compBuf))
			clusterBuf := make([]byte, q.clusterSize)
			nDec, _ := io.ReadFull(fr, clusterBuf)
			_ = fr.Close()
			if nDec < int(q.clusterSize) {
				clear(clusterBuf[nDec:])
			}
			copy(dst, clusterBuf[inClusterOff:inClusterOff+int64(take)])
			written += take
			cur += int64(take)
			continue
		}

		// Standard (uncompressed) cluster descriptor.
		if q.version >= 3 && l2Entry&qcow2ZeroClusterBit != 0 {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		hostOff := int64(l2Entry & qcow2OffsetMask)
		if hostOff == 0 {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		physOff := hostOff + inClusterOff
		if physOff < 0 || physOff >= q.fileSize {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		avail := int(min(int64(take), q.fileSize-physOff))
		n, err := q.r.ReadAt(dst[:avail], physOff)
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
