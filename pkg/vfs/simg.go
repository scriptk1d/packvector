// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"encoding/binary"
	"io"
	"sort"
)

const (
	androidSparseMagic uint32 = 0xed26ff3a
	simgChunkRaw       uint16 = 0xcac1
	simgChunkFill      uint16 = 0xcac2
	simgChunkDontCare  uint16 = 0xcac3
	simgChunkCRC32     uint16 = 0xcac4
)

type simgSpan struct {
	outStart int64
	outEnd   int64
	kind     uint16
	fileOff  int64   // for CHUNK_TYPE_RAW
	fillVal  [4]byte // for CHUNK_TYPE_FILL
}

// AndroidSparseReaderAt presents an Android Sparse Image (.simg / system.img)
// as a virtual random-access uncompressed io.ReaderAt with O(log chunks) lookup.
type AndroidSparseReaderAt struct {
	r         io.ReaderAt
	totalSize int64
	spans     []simgSpan
}

// IsAndroidSparseHeader reports whether header begins with the 0xED26FF3A Android Sparse magic.
func IsAndroidSparseHeader(header []byte) bool {
	return len(header) >= 28 && binary.LittleEndian.Uint32(header[0:4]) == androidSparseMagic
}

// OpenAndroidSparseReaderAt parses an Android Sparse Image chunk table into a virtual io.ReaderAt.
func OpenAndroidSparseReaderAt(r io.ReaderAt, fileSize int64) (*AndroidSparseReaderAt, int64, error) {
	if fileSize < 28 {
		return nil, 0, ErrCorruptArchive
	}
	var hdr [28]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, 0, err
	}
	if !IsAndroidSparseHeader(hdr[:]) {
		return nil, 0, ErrCorruptArchive
	}
	major := binary.LittleEndian.Uint16(hdr[4:6])
	fileHdrSz := int64(binary.LittleEndian.Uint16(hdr[8:10]))
	chunkHdrSz := int64(binary.LittleEndian.Uint16(hdr[10:12]))
	blkSz := int64(binary.LittleEndian.Uint32(hdr[12:16]))
	totalBlks := int64(binary.LittleEndian.Uint32(hdr[16:20]))
	totalChunks := int(binary.LittleEndian.Uint32(hdr[20:24]))

	if major != 1 || fileHdrSz < 28 || chunkHdrSz < 12 || blkSz < 512 || blkSz > 64<<20 || blkSz%4 != 0 || totalChunks <= 0 || totalChunks > 2_000_000 {
		return nil, 0, ErrCorruptArchive
	}
	if fileHdrSz > fileSize || int64(totalChunks) > (fileSize-fileHdrSz)/chunkHdrSz {
		return nil, 0, ErrCorruptArchive
	}

	const maxVirtualSparseSize = int64(1) << 46 // 64 TiB ceiling against int64 overflow

	spans := make([]simgSpan, 0, min(totalChunks, 4096))
	pos := fileHdrSz
	outPos := int64(0)
	var chBuf [12]byte
	var fillBuf [4]byte

	for range totalChunks {
		if pos+chunkHdrSz > fileSize {
			return nil, 0, ErrCorruptArchive
		}
		if _, err := r.ReadAt(chBuf[:], pos); err != nil {
			return nil, 0, err
		}
		cType := binary.LittleEndian.Uint16(chBuf[0:2])
		cBlks := int64(binary.LittleEndian.Uint32(chBuf[4:8]))
		totalSz := int64(binary.LittleEndian.Uint32(chBuf[8:12]))
		if totalSz < chunkHdrSz || pos+totalSz > fileSize {
			return nil, 0, ErrCorruptArchive
		}
		dataOff := pos + chunkHdrSz
		dataLen := totalSz - chunkHdrSz
		outLen := cBlks * blkSz
		if outLen < 0 || outPos > maxVirtualSparseSize-outLen {
			return nil, 0, ErrCorruptArchive
		}

		switch cType {
		case simgChunkRaw:
			if dataLen < outLen {
				return nil, 0, ErrCorruptArchive
			}
			if outLen > 0 {
				spans = append(spans, simgSpan{
					outStart: outPos,
					outEnd:   outPos + outLen,
					kind:     simgChunkRaw,
					fileOff:  dataOff,
				})
				outPos += outLen
			}
		case simgChunkFill:
			if dataLen < 4 {
				return nil, 0, ErrCorruptArchive
			}
			if _, err := r.ReadAt(fillBuf[:], dataOff); err != nil {
				return nil, 0, err
			}
			if outLen > 0 {
				spans = append(spans, simgSpan{
					outStart: outPos,
					outEnd:   outPos + outLen,
					kind:     simgChunkFill,
					fillVal:  fillBuf,
				})
				outPos += outLen
			}
		case simgChunkDontCare:
			if outLen > 0 {
				spans = append(spans, simgSpan{
					outStart: outPos,
					outEnd:   outPos + outLen,
					kind:     simgChunkDontCare,
				})
				outPos += outLen
			}
		case simgChunkCRC32:
			// Metadata-only checksum chunk; produces zero output blocks.
		default:
			return nil, 0, ErrCorruptArchive
		}
		pos += totalSz
	}

	virtualSize := max(totalBlks*blkSz, outPos)
	return &AndroidSparseReaderAt{
		r:         r,
		totalSize: virtualSize,
		spans:     spans,
	}, virtualSize, nil
}

// ReadAt reads len(p) virtual uncompressed bytes starting at logical offset off.
func (s *AndroidSparseReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if off >= s.totalSize {
		return 0, io.EOF
	}
	want := len(p)
	eofAfter := false
	if int64(want) > s.totalSize-off {
		want = int(s.totalSize - off)
		eofAfter = true
	}

	written := 0
	cur := off
	for written < want {
		idx := sort.Search(len(s.spans), func(i int) bool {
			return s.spans[i].outEnd > cur
		})
		if idx >= len(s.spans) {
			clear(p[written:want])
			written = want
			break
		}
		sp := s.spans[idx]
		if cur < sp.outStart {
			gap := int(min(sp.outStart-cur, int64(want-written)))
			clear(p[written : written+gap])
			written += gap
			cur += int64(gap)
			continue
		}
		take := int(min(sp.outEnd-cur, int64(want-written)))
		dst := p[written : written+take]
		switch sp.kind {
		case simgChunkRaw:
			n, err := s.r.ReadAt(dst, sp.fileOff+(cur-sp.outStart))
			written += n
			cur += int64(n)
			if err != nil && err != io.EOF {
				return written, err
			}
			if n < take {
				clear(dst[n:])
				written += take - n
				cur += int64(take - n)
			}
		case simgChunkFill:
			phase := int((cur - sp.outStart) & 3)
			for i := range dst {
				dst[i] = sp.fillVal[(phase+i)&3]
			}
			written += take
			cur += int64(take)
		default: // DONT_CARE
			clear(dst)
			written += take
			cur += int64(take)
		}
	}
	if eofAfter {
		return written, io.EOF
	}
	return written, nil
}
