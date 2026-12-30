// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
)

const (
	XZHeaderLen = 12
	XZFooterLen = 12

	XZCheckNone   byte = 0x00
	XZCheckCRC32  byte = 0x01
	XZCheckCRC64  byte = 0x04
	XZCheckSHA256 byte = 0x0a
)

var (
	xzStreamMagic = [6]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
	xzFooterMagic = [2]byte{'Y', 'Z'}
	crc64Table    = crc64.MakeTable(crc64.ECMA)

	ErrUnsupportedXZ = errors.New("lzmafast: unsupported XZ filter or feature")
)

// XZIndexRecord records one block's unpadded and uncompressed sizes for XZ Index emission.
type XZIndexRecord struct {
	UnpaddedSize uint64
	UncompSize   uint64
}

// BuildXZStreamHeader returns a 12-byte XZ 1.0.4 Stream Header for the given checkType.
func BuildXZStreamHeader(checkType byte) [XZHeaderLen]byte {
	var h [XZHeaderLen]byte
	copy(h[0:6], xzStreamMagic[:])
	h[6] = 0x00
	h[7] = checkType
	binary.LittleEndian.PutUint32(h[8:12], crc32.ChecksumIEEE(h[6:8]))
	return h
}

func appendUvarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func decodeUvarint(b []byte) (val uint64, n int, ok bool) {
	for i := 0; i < len(b) && i < 9; i++ {
		c := b[i]
		val |= uint64(c&0x7f) << (uint(i) * 7)
		if c&0x80 == 0 {
			return val, i + 1, true
		}
	}
	return 0, 0, false
}

// XZCheckSize returns the checksum byte length for an XZ check flag.
func XZCheckSize(checkType byte) (int, bool) {
	switch checkType {
	case XZCheckNone:
		return 0, true
	case XZCheckCRC32:
		return 4, true
	case XZCheckCRC64:
		return 8, true
	case XZCheckSHA256:
		return 32, true
	default:
		return 0, false
	}
}

func computeXZCheck(checkType byte, data []byte, out []byte) {
	switch checkType {
	case XZCheckCRC32:
		binary.LittleEndian.PutUint32(out[:4], crc32.ChecksumIEEE(data))
	case XZCheckCRC64:
		binary.LittleEndian.PutUint64(out[:8], crc64.Checksum(data, crc64Table))
	case XZCheckSHA256:
		sum := sha256.Sum256(data)
		copy(out[:32], sum[:])
	}
}

func newXZHash(checkType byte) (hash.Hash, int, bool) {
	switch checkType {
	case XZCheckNone:
		return nil, 0, true
	case XZCheckCRC32:
		return crc32.NewIEEE(), 4, true
	case XZCheckCRC64:
		return crc64.New(crc64Table), 8, true
	case XZCheckSHA256:
		return sha256.New(), 32, true
	default:
		return nil, 0, false
	}
}

func putUvarint(dst []byte, v uint64) int {
	i := 0
	for v >= 0x80 {
		dst[i] = byte(v) | 0x80
		v >>= 7
		i++
	}
	dst[i] = byte(v)
	return i + 1
}

// EncodeXZBlock appends one complete XZ 1.0.4 block (Block Header + LZMA2 payload + 0..3 pad + Checksum)
// into dst and returns the extended slice plus its XZIndexRecord.
func EncodeXZBlock(dst, src []byte, dictCap, level int, checkType byte) ([]byte, XZIndexRecord) {
	chkLen, ok := XZCheckSize(checkType)
	if !ok {
		checkType = XZCheckCRC32
		chkLen = 4
	}
	if dictCap < MinDictCap {
		dictCap = MinDictCap
	}
	dictCode := EncodeDictCap(int64(dictCap))

	// Encode LZMA2 payload into a pooled buffer so we know exact compressedSize for Block Header.
	lzPtr := getBuf512K()
	lzma2Payload := EncodeLZMA2Block((*lzPtr)[:0], src, dictCap, level, true)

	// Build XZ Block Header with both compressedSize and uncompressedSize (flags = 0xC0).
	var hdr [32]byte
	pos := 2
	hdr[1] = 0xc0 // 1 filter (0x00), compressedSize present (0x40), uncompressedSize present (0x80)
	pos += putUvarint(hdr[pos:], uint64(len(lzma2Payload)))
	pos += putUvarint(hdr[pos:], uint64(len(src)))
	hdr[pos] = 0x21 // LZMA2 filter ID
	hdr[pos+1] = 0x01
	hdr[pos+2] = dictCode
	pos += 3

	// Pad to 4-byte multiple including 4-byte header CRC32 (minimum total header length = 12 bytes per XZ spec).
	totalHdr := ((pos + 4) + 3) &^ 3
	if totalHdr < 12 {
		totalHdr = 12
	}
	for pos < totalHdr-4 {
		hdr[pos] = 0
		pos++
	}
	hdr[0] = byte(totalHdr/4 - 1)
	binary.LittleEndian.PutUint32(hdr[totalHdr-4:totalHdr], crc32.ChecksumIEEE(hdr[:totalHdr-4]))

	dst = append(dst, hdr[:totalHdr]...)
	dst = append(dst, lzma2Payload...)

	if cap(lzma2Payload) <= 1<<20 {
		*lzPtr = lzma2Payload[:cap(lzma2Payload)]
		putBuf512K(lzPtr)
	} else {
		putBuf512K(lzPtr)
	}

	pad := (4 - (len(lzma2Payload) & 3)) & 3
	for range pad {
		dst = append(dst, 0)
	}
	if chkLen > 0 {
		var chk [32]byte
		computeXZCheck(checkType, src, chk[:chkLen])
		dst = append(dst, chk[:chkLen]...)
	}

	rec := XZIndexRecord{
		UnpaddedSize: uint64(totalHdr) + uint64(len(lzma2Payload)) + uint64(chkLen),
		UncompSize:   uint64(len(src)),
	}
	return dst, rec
}

// AppendXZIndexAndFooter appends the XZ 1.0.4 Index and 12-byte Stream Footer for recs.
func AppendXZIndexAndFooter(dst []byte, recs []XZIndexRecord, checkType byte) []byte {
	idxStart := len(dst)
	dst = append(dst, 0x00)
	dst = appendUvarint(dst, uint64(len(recs)))
	for _, r := range recs {
		dst = appendUvarint(dst, r.UnpaddedSize)
		dst = appendUvarint(dst, r.UncompSize)
	}
	for (len(dst)-idxStart)%4 != 0 {
		dst = append(dst, 0)
	}
	idxCRC := crc32.ChecksumIEEE(dst[idxStart:])
	dst = binary.LittleEndian.AppendUint32(dst, idxCRC)

	idxLen := len(dst) - idxStart
	backSize := uint32(idxLen/4 - 1)

	var foot [XZFooterLen]byte
	binary.LittleEndian.PutUint32(foot[4:8], backSize)
	foot[8] = 0x00
	foot[9] = checkType
	foot[10] = xzFooterMagic[0]
	foot[11] = xzFooterMagic[1]
	binary.LittleEndian.PutUint32(foot[0:4], crc32.ChecksumIEEE(foot[4:10]))
	return append(dst, foot[:]...)
}

// EncodeXZSingleBlockStream encodes src as a complete 1-block XZ 1.0.4 stream (ideal for Apple pbzx chunks).
func EncodeXZSingleBlockStream(dst, src []byte, dictCap, level int) []byte {
	const chk = XZCheckCRC32
	hdr := BuildXZStreamHeader(chk)
	dst = append(dst, hdr[:]...)
	var rec XZIndexRecord
	dst, rec = EncodeXZBlock(dst, src, dictCap, level, chk)
	return AppendXZIndexAndFooter(dst, []XZIndexRecord{rec}, chk)
}

// XZBlockHeader holds parsed fields from an XZ 1.0.4 Block Header.
type XZBlockHeader struct {
	HeaderLen  int
	CompSize   int64
	UncompSize int64
	DictCap    int64
}

// ParseXZBlockHeader parses an XZ block header starting at raw[0] (whose first byte > 0).
// Returns ErrUnsupportedXZ if non-LZMA2 filters or unknown flags are present.
func ParseXZBlockHeader(raw []byte) (XZBlockHeader, error) {
	if len(raw) < 8 || raw[0] == 0 {
		return XZBlockHeader{}, ErrCorruptStream
	}
	hdrLen := (int(raw[0]) + 1) * 4
	if len(raw) < hdrLen {
		return XZBlockHeader{}, io.ErrUnexpectedEOF
	}
	storedCRC := binary.LittleEndian.Uint32(raw[hdrLen-4 : hdrLen])
	if crc32.ChecksumIEEE(raw[:hdrLen-4]) != storedCRC {
		return XZBlockHeader{}, ErrCorruptStream
	}
	flags := raw[1]
	if flags&0x3c != 0 {
		return XZBlockHeader{}, ErrUnsupportedXZ
	}
	if flags&0x03 != 0 {
		// More than 1 filter (e.g. BCJ/Delta + LZMA2).
		return XZBlockHeader{}, ErrUnsupportedXZ
	}

	body := raw[2 : hdrLen-4]
	var compSize int64 = -1
	if flags&0x40 != 0 {
		v, n, ok := decodeUvarint(body)
		if !ok || v >= 1<<63 {
			return XZBlockHeader{}, ErrCorruptStream
		}
		compSize = int64(v)
		body = body[n:]
	}
	var uncompSize int64 = -1
	if flags&0x80 != 0 {
		v, n, ok := decodeUvarint(body)
		if !ok || v >= 1<<63 {
			return XZBlockHeader{}, ErrCorruptStream
		}
		uncompSize = int64(v)
		body = body[n:]
	}

	filterID, n1, ok1 := decodeUvarint(body)
	if !ok1 || filterID != 0x21 {
		return XZBlockHeader{}, ErrUnsupportedXZ
	}
	body = body[n1:]
	propLen, n2, ok2 := decodeUvarint(body)
	if !ok2 || propLen != 1 || len(body[n2:]) < 1 {
		return XZBlockHeader{}, ErrUnsupportedXZ
	}
	body = body[n2:]
	dictCap, err := DecodeDictCap(body[0])
	if err != nil {
		return XZBlockHeader{}, ErrCorruptStream
	}
	for _, b := range body[1:] {
		if b != 0 {
			return XZBlockHeader{}, ErrCorruptStream
		}
	}

	return XZBlockHeader{
		HeaderLen:  hdrLen,
		CompSize:   compSize,
		UncompSize: uncompSize,
		DictCap:    dictCap,
	}, nil
}

// DecodeXZSingleBlock decodes a raw XZ block (starting with its Block Header, followed by LZMA2 payload,
// 0..3 pad bytes, and Checksum) into dst when CompSize is present in the block header.
func DecodeXZSingleBlock(dst, rawBlock []byte, checkType byte, uncompExpected int64) ([]byte, int64, int64, error) {
	return DecodeXZBlockWithSizes(dst, rawBlock, checkType, -1, uncompExpected)
}

// DecodeXZBlockWithSizes decodes a raw XZ block into dst, using unpaddedExpected (from XZ Index)
// when the block header omits Compressed Size.
func DecodeXZBlockWithSizes(dst, rawBlock []byte, checkType byte, unpaddedExpected, uncompExpected int64) ([]byte, int64, int64, error) {
	bh, err := ParseXZBlockHeader(rawBlock)
	if err != nil {
		return nil, 0, 0, err
	}
	chkLen, ok := XZCheckSize(checkType)
	if !ok {
		return nil, 0, 0, ErrUnsupportedXZ
	}
	compSize := bh.CompSize
	if compSize < 0 {
		if unpaddedExpected < 0 {
			return nil, 0, 0, ErrUnsupportedXZ
		}
		compSize = unpaddedExpected - int64(bh.HeaderLen) - int64(chkLen)
		if compSize <= 0 {
			return nil, 0, 0, ErrCorruptStream
		}
	} else if unpaddedExpected >= 0 {
		expUnpadded := int64(bh.HeaderLen) + compSize + int64(chkLen)
		if expUnpadded != unpaddedExpected {
			return nil, 0, 0, ErrSizeMismatch
		}
	}
	if uncompExpected >= 0 && bh.UncompSize >= 0 && bh.UncompSize != uncompExpected {
		return nil, 0, 0, ErrSizeMismatch
	}
	exp := uncompExpected
	if exp < 0 {
		exp = bh.UncompSize
	}
	pad := (4 - (int(compSize) & 3)) & 3
	needTotal := int64(bh.HeaderLen) + compSize + int64(pad) + int64(chkLen)
	if int64(len(rawBlock)) < needTotal {
		return nil, 0, 0, io.ErrUnexpectedEOF
	}
	compStart := bh.HeaderLen
	compEnd := compStart + int(compSize)
	passExp := int(exp)
	if exp > 64<<20 {
		passExp = -1
	}
	out, err := DecodeLZMA2Block(dst, rawBlock[compStart:compEnd], passExp)
	if err != nil {
		return nil, 0, 0, err
	}
	if exp >= 0 && int64(len(out)) != exp {
		return nil, 0, 0, ErrSizeMismatch
	}
	for _, b := range rawBlock[compEnd : compEnd+pad] {
		if b != 0 {
			return nil, 0, 0, ErrCorruptStream
		}
	}
	if chkLen > 0 {
		var gotChk [32]byte
		computeXZCheck(checkType, out, gotChk[:chkLen])
		if !bytes.Equal(gotChk[:chkLen], rawBlock[compEnd+pad:compEnd+pad+chkLen]) {
			return nil, 0, 0, ErrCorruptStream
		}
	}
	unpadded := int64(bh.HeaderLen) + compSize + int64(chkLen)
	return out, unpadded, int64(len(out)), nil
}

// DecodeXZSingleBlockStream decodes a complete single-block (or empty 0-block) XZ 1.0.4 stream into dst.
// Returns ErrUnsupportedXZ if multi-block, multi-stream, or non-LZMA2 filters are encountered.
func DecodeXZSingleBlockStream(dst, stream []byte) ([]byte, error) {
	if len(stream) < XZHeaderLen+XZFooterLen {
		return nil, io.ErrUnexpectedEOF
	}
	if !bytes.Equal(stream[:6], xzStreamMagic[:]) || stream[6] != 0x00 {
		return nil, ErrCorruptStream
	}
	checkType := stream[7]
	if _, ok := XZCheckSize(checkType); !ok {
		return nil, ErrUnsupportedXZ
	}
	if binary.LittleEndian.Uint32(stream[8:12]) != crc32.ChecksumIEEE(stream[6:8]) {
		return nil, ErrCorruptStream
	}
	// Quick check footer for backward index size.
	foot := stream[len(stream)-XZFooterLen:]
	if foot[10] != xzFooterMagic[0] || foot[11] != xzFooterMagic[1] {
		return nil, ErrUnsupportedXZ
	}
	if binary.LittleEndian.Uint32(foot[0:4]) != crc32.ChecksumIEEE(foot[4:10]) || foot[8] != 0x00 || foot[9] != checkType {
		return nil, ErrCorruptStream
	}
	backSize := (int(binary.LittleEndian.Uint32(foot[4:8])) + 1) * 4
	idxOff := len(stream) - XZFooterLen - backSize
	if idxOff < XZHeaderLen {
		return nil, ErrCorruptStream
	}
	idxBuf := stream[idxOff : len(stream)-XZFooterLen]
	if idxBuf[0] != 0x00 || binary.LittleEndian.Uint32(idxBuf[len(idxBuf)-4:]) != crc32.ChecksumIEEE(idxBuf[:len(idxBuf)-4]) {
		return nil, ErrCorruptStream
	}
	idxBody := idxBuf[1 : len(idxBuf)-4]
	numRecs, n0, ok0 := decodeUvarint(idxBody)
	if !ok0 {
		return nil, ErrCorruptStream
	}
	if numRecs == 0 {
		if idxOff != XZHeaderLen {
			return nil, ErrCorruptStream
		}
		for _, b := range idxBody[n0:] {
			if b != 0 {
				return nil, ErrCorruptStream
			}
		}
		return dst[:0], nil
	}
	if numRecs != 1 || idxOff < XZHeaderLen+12 {
		return nil, ErrUnsupportedXZ
	}
	idxBody = idxBody[n0:]
	up, n1, ok1 := decodeUvarint(idxBody)
	if !ok1 {
		return nil, ErrCorruptStream
	}
	idxBody = idxBody[n1:]
	uc, n2, ok2 := decodeUvarint(idxBody)
	if !ok2 {
		return nil, ErrCorruptStream
	}
	for _, b := range idxBody[n2:] {
		if b != 0 {
			return nil, ErrCorruptStream
		}
	}
	padded := (int(up) + 3) &^ 3
	if XZHeaderLen+padded != idxOff {
		return nil, ErrUnsupportedXZ
	}

	out, gotUp, gotUc, err := DecodeXZBlockWithSizes(dst, stream[XZHeaderLen:idxOff], checkType, int64(up), int64(uc))
	if err != nil {
		return nil, err
	}
	if uint64(gotUp) != up || uint64(gotUc) != uc {
		return nil, ErrCorruptStream
	}
	return out, nil
}
