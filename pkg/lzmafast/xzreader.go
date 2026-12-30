// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
)

// XZReader decodes concatenated XZ 1.0.4 streams and blocks using lzmafast's zero-alloc LZMA2 decoder.
// If an unsupported filter (such as BCJ/Delta) is encountered before any output is emitted,
// NewXZReader returns ErrUnsupportedXZ so callers can delegate seamlessly to ulikunitz/xz if needed.
type XZReader struct {
	r       io.Reader
	maxDict int

	inStream  bool
	checkType byte
	chkLen    int
	records   []XZIndexRecord

	// Active block state
	inBlock      bool
	blockHdrLen  int
	blockExpComp int64
	blockExpUnc  int64
	blockCompCnt int64
	blockUncCnt  int64
	blockHash    hash.Hash

	// Fast slice-decoded block buffer (when CompSize & UncompSize are known and <= 4 MiB)
	blkSlice    []byte
	blkSlicePos int
	blkSlicePtr *[]byte
	blkSliceTr  int

	// Streaming LZMA2 reader (when CompSize is unknown or oversized)
	lz2    *LZMA2Reader
	cntR   countingReader
	eof    bool
	err    error
	closed bool
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// NewXZReader validates the leading XZ stream header and returns a fast streaming XZ decoder.
func NewXZReader(r io.Reader, maxDictCap int) (*XZReader, error) {
	if r == nil {
		return nil, errors.New("lzmafast: nil reader")
	}
	if maxDictCap <= 0 {
		maxDictCap = 128 << 20
	}
	xr := &XZReader{
		r:       r,
		maxDict: maxDictCap,
	}
	if err := xr.openStreamHeader(true); err != nil {
		return nil, err
	}
	return xr, nil
}

func (xr *XZReader) openStreamHeader(first bool) error {
	var hdr [XZHeaderLen]byte
	for {
		_, err := io.ReadFull(xr.r, hdr[:4])
		if errors.Is(err, io.EOF) {
			if first {
				return io.ErrUnexpectedEOF
			}
			xr.eof = true
			return io.EOF
		}
		if err != nil {
			return err
		}
		if !first && hdr[0] == 0 && hdr[1] == 0 && hdr[2] == 0 && hdr[3] == 0 {
			// Skip 4-byte NUL stream padding between concatenated XZ streams.
			continue
		}
		break
	}
	if _, err := io.ReadFull(xr.r, hdr[4:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if !bytes.Equal(hdr[:6], xzStreamMagic[:]) {
		return ErrCorruptStream
	}
	if hdr[6] != 0x00 {
		return ErrCorruptStream
	}
	chkLen, ok := XZCheckSize(hdr[7])
	if !ok {
		return ErrUnsupportedXZ
	}
	if binary.LittleEndian.Uint32(hdr[8:12]) != crc32.ChecksumIEEE(hdr[6:8]) {
		return ErrCorruptStream
	}
	xr.inStream = true
	xr.checkType = hdr[7]
	xr.chkLen = chkLen
	xr.records = xr.records[:0]
	return nil
}

func (xr *XZReader) finishStreamTail() error {
	// We already consumed the 0x00 index indicator byte.
	idxSum := crc32.NewIEEE()
	_, _ = idxSum.Write([]byte{0x00})

	var one [1]byte
	readIdxByte := func() (byte, error) {
		if _, err := io.ReadFull(xr.r, one[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		_, _ = idxSum.Write(one[:])
		return one[0], nil
	}
	readIdxVarint := func() (uint64, int, error) {
		var val uint64
		for i := range 9 {
			b, err := readIdxByte()
			if err != nil {
				return 0, i, err
			}
			val |= uint64(b&0x7f) << (uint(i) * 7)
			if b&0x80 == 0 {
				return val, i + 1, nil
			}
		}
		return 0, 9, ErrCorruptStream
	}

	numRecs, nBytes, err := readIdxVarint()
	if err != nil {
		return err
	}
	if numRecs != uint64(len(xr.records)) {
		return ErrCorruptStream
	}
	totalIdx := 1 + nBytes
	for i := range xr.records {
		up, n1, err := readIdxVarint()
		if err != nil {
			return err
		}
		uc, n2, err := readIdxVarint()
		if err != nil {
			return err
		}
		totalIdx += n1 + n2
		if up != xr.records[i].UnpaddedSize || uc != xr.records[i].UncompSize {
			return ErrCorruptStream
		}
	}
	pad := (4 - (totalIdx & 3)) & 3
	for range pad {
		b, err := readIdxByte()
		if err != nil {
			return err
		}
		if b != 0 {
			return ErrCorruptStream
		}
	}
	totalIdx += pad
	var crcBuf [4]byte
	if _, err := io.ReadFull(xr.r, crcBuf[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if binary.LittleEndian.Uint32(crcBuf[:]) != idxSum.Sum32() {
		return ErrCorruptStream
	}
	totalIdx += 4

	var foot [XZFooterLen]byte
	if _, err := io.ReadFull(xr.r, foot[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if foot[10] != xzFooterMagic[0] || foot[11] != xzFooterMagic[1] {
		return ErrCorruptStream
	}
	if binary.LittleEndian.Uint32(foot[0:4]) != crc32.ChecksumIEEE(foot[4:10]) {
		return ErrCorruptStream
	}
	if foot[8] != 0x00 || foot[9] != xr.checkType {
		return ErrCorruptStream
	}
	backSize := (int(binary.LittleEndian.Uint32(foot[4:8])) + 1) * 4
	if backSize != totalIdx {
		return ErrCorruptStream
	}
	xr.inStream = false
	return nil
}

func (xr *XZReader) startNextBlock() error {
	for {
		if !xr.inStream {
			if err := xr.openStreamHeader(false); err != nil {
				return err
			}
		}

		var first [1]byte
		if _, err := io.ReadFull(xr.r, first[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if first[0] == 0x00 {
			if err := xr.finishStreamTail(); err != nil {
				return err
			}
			continue
		}

		hdrLen := (int(first[0]) + 1) * 4
		if hdrLen < 8 {
			return ErrCorruptStream
		}
		var hdrBuf [1024]byte
		hdrBuf[0] = first[0]
		if _, err := io.ReadFull(xr.r, hdrBuf[1:hdrLen]); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		bh, err := ParseXZBlockHeader(hdrBuf[:hdrLen])
		if err != nil {
			return err
		}
		if bh.DictCap > int64(xr.maxDict) {
			return ErrInvalidDictCap
		}

		// Fast path: if both CompSize and UncompSize are present and fit <= 4 MiB, read whole block
		// and decode in-place with zero ring-buffer overhead!
		if bh.CompSize > 0 && bh.CompSize <= (4<<20) && bh.UncompSize >= 0 && bh.UncompSize <= (4<<20) {
			pad := (4 - (int(bh.CompSize) & 3)) & 3
			totalRead := int(bh.CompSize) + pad + xr.chkLen
			inBuf, inPtr, inTier := getBufTiered(totalRead)
			_, rErr := io.ReadFull(xr.r, inBuf)
			if rErr != nil {
				putBufTiered(inPtr, inTier)
				if errors.Is(rErr, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return rErr
			}

			outBuf, outPtr, outTier := getBufTiered(int(bh.UncompSize))
			decoded, decErr := DecodeLZMA2Block(outBuf, inBuf[:bh.CompSize], int(bh.UncompSize))
			if decErr == nil {
				for _, b := range inBuf[bh.CompSize : int(bh.CompSize)+pad] {
					if b != 0 {
						decErr = ErrCorruptStream
						break
					}
				}
			}
			if decErr == nil && xr.chkLen > 0 {
				var gotChk [32]byte
				computeXZCheck(xr.checkType, decoded, gotChk[:xr.chkLen])
				if !bytes.Equal(gotChk[:xr.chkLen], inBuf[int(bh.CompSize)+pad:totalRead]) {
					decErr = ErrCorruptStream
				}
			}
			putBufTiered(inPtr, inTier)
			if decErr != nil {
				putBufTiered(outPtr, outTier)
				return decErr
			}

			xr.records = append(xr.records, XZIndexRecord{
				UnpaddedSize: uint64(bh.HeaderLen) + uint64(bh.CompSize) + uint64(xr.chkLen),
				UncompSize:   uint64(len(decoded)),
			})
			if len(decoded) == 0 {
				putBufTiered(outPtr, outTier)
				continue
			}
			xr.blkSlice = decoded
			xr.blkSlicePos = 0
			xr.blkSlicePtr = outPtr
			xr.blkSliceTr = outTier
			xr.inBlock = true
			return nil
		}

		// Streaming path for unknown block sizes or blocks > 4 MiB.
		xr.cntR = countingReader{r: xr.r, n: 0}
		lz2, err := NewLZMA2Reader(&xr.cntR, int(bh.DictCap))
		if err != nil {
			return err
		}
		h, _, _ := newXZHash(xr.checkType)
		xr.lz2 = lz2
		xr.blockHdrLen = bh.HeaderLen
		xr.blockExpComp = bh.CompSize
		xr.blockExpUnc = bh.UncompSize
		xr.blockCompCnt = 0
		xr.blockUncCnt = 0
		xr.blockHash = h
		xr.inBlock = true
		return nil
	}
}

func (xr *XZReader) finishStreamingBlock() error {
	compSize := xr.cntR.n
	uncSize := xr.blockUncCnt
	if xr.blockExpComp >= 0 && compSize != xr.blockExpComp {
		return ErrSizeMismatch
	}
	if xr.blockExpUnc >= 0 && uncSize != xr.blockExpUnc {
		return ErrSizeMismatch
	}
	pad := (4 - (int(compSize) & 3)) & 3
	var tail [36]byte
	if pad+xr.chkLen > 0 {
		if _, err := io.ReadFull(xr.r, tail[:pad+xr.chkLen]); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		for _, b := range tail[:pad] {
			if b != 0 {
				return ErrCorruptStream
			}
		}
		if xr.chkLen > 0 {
			var got [32]byte
			switch xr.checkType {
			case XZCheckCRC32:
				binary.LittleEndian.PutUint32(got[:4], xr.blockHash.(hash.Hash32).Sum32())
			case XZCheckCRC64:
				binary.LittleEndian.PutUint64(got[:8], xr.blockHash.(hash.Hash64).Sum64())
			case XZCheckSHA256:
				sum := xr.blockHash.Sum(nil)
				copy(got[:32], sum)
			}
			if !bytes.Equal(got[:xr.chkLen], tail[pad:pad+xr.chkLen]) {
				return ErrCorruptStream
			}
		}
	}
	xr.records = append(xr.records, XZIndexRecord{
		UnpaddedSize: uint64(xr.blockHdrLen) + uint64(compSize) + uint64(xr.chkLen),
		UncompSize:   uint64(uncSize),
	})
	_ = xr.lz2.Close()
	xr.lz2 = nil
	xr.inBlock = false
	return nil
}

func (xr *XZReader) releaseBlockBuffers() {
	if xr.blkSlicePtr != nil {
		putBufTiered(xr.blkSlicePtr, xr.blkSliceTr)
		xr.blkSlicePtr = nil
	}
	xr.blkSlice = nil
	xr.blkSlicePos = 0
	if xr.lz2 != nil {
		_ = xr.lz2.Close()
		xr.lz2 = nil
	}
}

func (xr *XZReader) Close() error {
	if !xr.closed {
		xr.closed = true
		xr.releaseBlockBuffers()
	}
	return nil
}

func (xr *XZReader) Read(p []byte) (int, error) {
	if xr.err != nil {
		return 0, xr.err
	}
	if xr.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	total := 0
	for total < len(p) {
		if !xr.inBlock {
			if err := xr.startNextBlock(); err != nil {
				if errors.Is(err, io.EOF) {
					xr.eof = true
					return total, io.EOF
				}
				xr.err = err
				return total, err
			}
		}
		if xr.blkSlice != nil {
			n := copy(p[total:], xr.blkSlice[xr.blkSlicePos:])
			xr.blkSlicePos += n
			total += n
			if xr.blkSlicePos >= len(xr.blkSlice) {
				if xr.blkSlicePtr != nil {
					putBufTiered(xr.blkSlicePtr, xr.blkSliceTr)
					xr.blkSlicePtr = nil
				}
				xr.blkSlice = nil
				xr.blkSlicePos = 0
				xr.inBlock = false
			}
			continue
		}

		n, err := xr.lz2.Read(p[total:])
		if n > 0 {
			if xr.blockHash != nil {
				_, _ = xr.blockHash.Write(p[total : total+n])
			}
			xr.blockUncCnt += int64(n)
			total += n
			if xr.blockExpUnc >= 0 && xr.blockUncCnt > xr.blockExpUnc {
				xr.err = ErrSizeMismatch
				return total, xr.err
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if fErr := xr.finishStreamingBlock(); fErr != nil {
					xr.err = fErr
					return total, fErr
				}
				continue
			}
			xr.err = err
			return total, err
		}
	}
	return total, nil
}
