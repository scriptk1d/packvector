// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

import (
	"bytes"
	"compress/bzip2"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"math/bits"
	"slices"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/bodgit/sevenzip"
	kpflate "github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/zstd"
	pierrelz4 "github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/lzmafast"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	szMaxParsedFolders     = 1 << 20
	szMaxParsedPackStreams = 4 * szMaxParsedFolders
	szMaxParsedCoders      = 64
	szMaxParsedHeaderBytes = 128 << 20
)

type szParsedCoder struct {
	id          []byte
	properties  []byte
	inStreams   uint64
	outStreams  uint64
	unpackSizes []uint64
}

type szParsedFolder struct {
	coders         []szParsedCoder
	bindPairs      []szBindPair
	packedIndices  []uint64
	packOffset     uint64
	packSizes      []uint64
	totalPackSize  uint64
	packCRCDefined []bool
	packCRCs       []uint32
	unpackSize     uint64
	unpackCRC      uint32
	hasCRC         bool
	numSubStreams  uint64
	hasAES         bool
	aesCycles      int
	aesSalt        []byte
	primaryCodecID string
	filterKind     string
	filterUnknown  bool
}

type szRawArchiveMeta struct {
	packBase uint64
	folders  []szParsedFolder
}

func (m *szRawArchiveMeta) folderAt(idx int) *szParsedFolder {
	if m == nil || idx < 0 || idx >= len(m.folders) {
		return nil
	}
	return &m.folders[idx]
}

type szParsedStreamsInfo struct {
	packPos        uint64
	packSizes      []uint64
	packCRCDefined []bool
	packCRCs       []uint32
	folders        []szParsedFolder
	totalPackBytes uint64
}

func findValid7zSignature(src io.ReaderAt, totalSize int64) (sigOff int64, packPos uint64, nextOff uint64, nextSize uint64, nextCRC uint32, err error) {
	_ = packPos
	if totalSize < 32 {
		return 0, 0, 0, 0, 0, errors.New("sevenz: archive shorter than 32-byte signature header")
	}
	var sh [32]byte
	if n, rErr := src.ReadAt(sh[:], 0); (rErr == nil || errors.Is(rErr, io.EOF)) && n == 32 && bytes.Equal(sh[:6], sevenzMagic) {
		startCRC := binary.LittleEndian.Uint32(sh[8:12])
		if crc32.ChecksumIEEE(sh[12:32]) == startCRC {
			return 0, 0, binary.LittleEndian.Uint64(sh[12:20]), binary.LittleEndian.Uint64(sh[20:28]), binary.LittleEndian.Uint32(sh[28:32]), nil
		}
	}

	const chunkSize = 4096
	const searchLimit = int64(1 << 20)
	limit := min(totalSize, searchLimit)
	chunk := make([]byte, chunkSize+len(sevenzMagic))
	for off := int64(0); off < limit; off += chunkSize {
		n, rErr := src.ReadAt(chunk, off)
		for pos := 0; ; {
			idx := bytes.Index(chunk[pos:n], sevenzMagic)
			if idx < 0 {
				break
			}
			cand := off + int64(pos+idx)
			if cand+32 <= totalSize {
				var hdr [32]byte
				if m, hErr := src.ReadAt(hdr[:], cand); (hErr == nil || errors.Is(hErr, io.EOF)) && m == 32 {
					startCRC := binary.LittleEndian.Uint32(hdr[8:12])
					if crc32.ChecksumIEEE(hdr[12:32]) == startCRC {
						return cand, 0, binary.LittleEndian.Uint64(hdr[12:20]), binary.LittleEndian.Uint64(hdr[20:28]), binary.LittleEndian.Uint32(hdr[28:32]), nil
					}
				}
			}
			pos += idx + 1
		}
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return 0, 0, 0, 0, 0, rErr
		}
	}
	return 0, 0, 0, 0, 0, errors.New("sevenz: valid signature header not found")
}

func parseSevenZipRawMeta(src io.ReaderAt, totalSize int64, password string) (*szRawArchiveMeta, error) {
	sigOff, _, nextOff, nextSize, nextCRC, err := findValid7zSignature(src, totalSize)
	if err != nil {
		return nil, err
	}
	if nextSize == 0 || nextSize > szMaxParsedHeaderBytes {
		return nil, fmt.Errorf("sevenz: invalid next header size %d", nextSize)
	}
	packBase := uint64(sigOff) + 32
	if nextOff > math.MaxUint64-packBase || nextOff+nextSize > uint64(totalSize)-packBase {
		return nil, errors.New("sevenz: next header range exceeds archive size")
	}
	nextHdrOff := int64(packBase + nextOff)
	nextHdr := make([]byte, int(nextSize))
	if _, err := io.ReadFull(io.NewSectionReader(src, nextHdrOff, int64(nextSize)), nextHdr); err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(nextHdr) != nextCRC {
		return nil, vfs.ErrCorruptArchive
	}

	hdrBytes := nextHdr
	if hdrBytes[0] == szIDEncodedHeader {
		encSI, err := parseStreamsInfoFromBytes(hdrBytes[1:], packBase, nextOff)
		if err != nil {
			return nil, err
		}
		if len(encSI.folders) != 1 {
			return nil, errors.New("sevenz: expected single folder in encoded header")
		}
		plainHdr, err := decodeParsedFolderBytes(src, encSI.folders[0], password)
		if err != nil {
			return nil, err
		}
		if encSI.folders[0].hasCRC && crc32.ChecksumIEEE(plainHdr) != encSI.folders[0].unpackCRC {
			return nil, vfs.ErrCorruptArchive
		}
		hdrBytes = plainHdr
	}

	if len(hdrBytes) == 0 || hdrBytes[0] != szIDHeader {
		return nil, errors.New("sevenz: expected main header id")
	}
	br := bytes.NewReader(hdrBytes[1:])
	id, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	if id == szIDArchiveProperties {
		if err := skip7zArchiveProperties(br); err != nil {
			return nil, err
		}
		id, err = br.ReadByte()
		if err != nil {
			return nil, err
		}
	}
	if id == szIDAdditionalStreamsInfo {
		return nil, errors.New("sevenz: unsupported additional streams info")
	}
	var folders []szParsedFolder
	if id == szIDMainStreamsInfo {
		si, err := parseStreamsInfoReader(br, packBase, nextOff)
		if err != nil {
			return nil, err
		}
		folders = si.folders
	}
	return &szRawArchiveMeta{
		packBase: packBase,
		folders:  folders,
	}, nil
}

func skip7zArchiveProperties(r *bytes.Reader) error {
	for {
		id, err := r.ReadByte()
		if err != nil {
			return err
		}
		if id == szIDEnd {
			return nil
		}
		length, err := read7zVarUint64(r)
		if err != nil {
			return err
		}
		if length > uint64(r.Len()) {
			return io.ErrUnexpectedEOF
		}
		if _, err := r.Seek(int64(length), io.SeekCurrent); err != nil {
			return err
		}
	}
}

func parseStreamsInfoFromBytes(data []byte, packBase, limit uint64) (*szParsedStreamsInfo, error) {
	return parseStreamsInfoReader(bytes.NewReader(data), packBase, limit)
}

func parseStreamsInfoReader(r *bytes.Reader, packBase, streamLimit uint64) (*szParsedStreamsInfo, error) {
	si := &szParsedStreamsInfo{}
	id, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if id == szIDPackInfo {
		if err := parse7zPackInfo(r, si); err != nil {
			return nil, err
		}
		id, err = r.ReadByte()
		if err != nil {
			return nil, err
		}
	}
	if id == szIDUnpackInfo {
		if err := parse7zUnpackInfo(r, si); err != nil {
			return nil, err
		}
		id, err = r.ReadByte()
		if err != nil {
			return nil, err
		}
	}
	if id == szIDSubStreamsInfo {
		if len(si.folders) == 0 {
			return nil, errors.New("sevenz: missing unpack info")
		}
		if err := parse7zSubStreamsInfo(r, si); err != nil {
			return nil, err
		}
		id, err = r.ReadByte()
		if err != nil {
			return nil, err
		}
	} else {
		for i := range si.folders {
			si.folders[i].numSubStreams = 1
		}
	}
	if id != szIDEnd {
		return nil, fmt.Errorf("sevenz: unexpected streams info tag 0x%02x", id)
	}

	var expectedPackStreams uint64
	for i := range si.folders {
		expectedPackStreams += uint64(len(si.folders[i].packedIndices))
	}
	if expectedPackStreams != uint64(len(si.packSizes)) {
		return nil, errors.New("sevenz: pack stream count mismatch")
	}
	if si.packPos > streamLimit {
		return nil, errors.New("sevenz: pack position exceeds stream region")
	}
	rem := streamLimit - si.packPos
	for _, sz := range si.packSizes {
		if sz > rem {
			return nil, errors.New("sevenz: pack stream exceeds stream region")
		}
		rem -= sz
	}

	curOffset := packBase + si.packPos
	packIdx := 0
	for i := range si.folders {
		f := &si.folders[i]
		nPack := len(f.packedIndices)
		f.packOffset = curOffset
		f.packSizes = make([]uint64, nPack)
		if len(f.packCRCDefined) == 0 && len(si.packCRCDefined) == len(si.packSizes) {
			f.packCRCDefined = make([]bool, nPack)
			f.packCRCs = make([]uint32, nPack)
		}
		var sumPack uint64
		for k := range nPack {
			sz := si.packSizes[packIdx+k]
			f.packSizes[k] = sz
			sumPack += sz
			if len(f.packCRCDefined) == nPack {
				f.packCRCDefined[k] = si.packCRCDefined[packIdx+k]
				f.packCRCs[k] = si.packCRCs[packIdx+k]
			}
		}
		f.totalPackSize = sumPack
		curOffset += sumPack
		packIdx += nPack
		classifyParsedFolder(f)
	}
	return si, nil
}

func parse7zPackInfo(r *bytes.Reader, si *szParsedStreamsInfo) error {
	var err error
	if si.packPos, err = read7zVarUint64(r); err != nil {
		return err
	}
	numPack, err := read7zVarUint64(r)
	if err != nil {
		return err
	}
	if numPack > szMaxParsedPackStreams {
		return errors.New("sevenz: too many pack streams")
	}
	id, err := r.ReadByte()
	if err != nil {
		return err
	}
	if id == szIDSize {
		si.packSizes = make([]uint64, int(numPack))
		for i := range si.packSizes {
			if si.packSizes[i], err = read7zVarUint64(r); err != nil {
				return err
			}
			si.totalPackBytes += si.packSizes[i]
		}
		id, err = r.ReadByte()
		if err != nil {
			return err
		}
	}
	if id == szIDCRC {
		si.packCRCDefined, si.packCRCs, err = read7zCRCList(r, int(numPack))
		if err != nil {
			return err
		}
		id, err = r.ReadByte()
		if err != nil {
			return err
		}
	}
	if id != szIDEnd {
		return fmt.Errorf("sevenz: unexpected pack info tag 0x%02x", id)
	}
	return nil
}

func parse7zUnpackInfo(r *bytes.Reader, si *szParsedStreamsInfo) error {
	id, err := r.ReadByte()
	if err != nil {
		return err
	}
	if id != szIDFolder {
		return fmt.Errorf("sevenz: unexpected unpack info tag 0x%02x", id)
	}
	numFolders, err := read7zVarUint64(r)
	if err != nil {
		return err
	}
	if numFolders > szMaxParsedFolders {
		return errors.New("sevenz: too many folders")
	}
	external, err := r.ReadByte()
	if err != nil {
		return err
	}
	if external != 0 {
		return errors.New("sevenz: external folder metadata unsupported")
	}

	si.folders = make([]szParsedFolder, int(numFolders))
	folderTotalsOut := make([]uint64, int(numFolders))
	for i := range si.folders {
		f, totalOut, fErr := parse7zFolder(r)
		if fErr != nil {
			return fErr
		}
		si.folders[i] = f
		folderTotalsOut[i] = totalOut
	}

	id, err = r.ReadByte()
	if err != nil {
		return err
	}
	if id != szIDCodersUnpackSize {
		return fmt.Errorf("sevenz: expected coders unpack size tag, got 0x%02x", id)
	}
	for i := range si.folders {
		f := &si.folders[i]
		allOut := make([]uint64, int(folderTotalsOut[i]))
		for k := range allOut {
			v, vErr := read7zVarUint64(r)
			if vErr != nil {
				return vErr
			}
			allOut[k] = v
		}
		off := 0
		for ci := range f.coders {
			cnt := int(f.coders[ci].outStreams)
			f.coders[ci].unpackSizes = slicesCloneOrSub(allOut, off, cnt)
			off += cnt
		}
		f.unpackSize = findUnboundOutputSize(allOut, f.bindPairs)
	}

	id, err = r.ReadByte()
	if err != nil {
		return err
	}
	if id == szIDCRC {
		defs, crcs, cErr := read7zCRCList(r, len(si.folders))
		if cErr != nil {
			return cErr
		}
		for i := range si.folders {
			si.folders[i].hasCRC = defs[i]
			si.folders[i].unpackCRC = crcs[i]
		}
		id, err = r.ReadByte()
		if err != nil {
			return err
		}
	}
	if id != szIDEnd {
		return fmt.Errorf("sevenz: unexpected unpack info tail tag 0x%02x", id)
	}
	return nil
}

func slicesCloneOrSub(all []uint64, off, cnt int) []uint64 {
	out := make([]uint64, cnt)
	copy(out, all[off:off+cnt])
	return out
}

func parse7zFolder(r *bytes.Reader) (szParsedFolder, uint64, error) {
	numCoders, err := read7zVarUint64(r)
	if err != nil {
		return szParsedFolder{}, 0, err
	}
	if numCoders == 0 || numCoders > szMaxParsedCoders {
		return szParsedFolder{}, 0, errors.New("sevenz: invalid coder count")
	}
	var f szParsedFolder
	f.coders = make([]szParsedCoder, int(numCoders))
	var totalIn, totalOut uint64
	for i := range f.coders {
		flags, err := r.ReadByte()
		if err != nil {
			return szParsedFolder{}, 0, err
		}
		if flags&0x80 != 0 {
			return szParsedFolder{}, 0, errors.New("sevenz: alternative coder streams unsupported")
		}
		idLen := int(flags & 0x0f)
		idBytes := make([]byte, idLen)
		if _, err := io.ReadFull(r, idBytes); err != nil {
			return szParsedFolder{}, 0, err
		}
		inStreams := uint64(1)
		outStreams := uint64(1)
		if flags&0x10 != 0 {
			if inStreams, err = read7zVarUint64(r); err != nil {
				return szParsedFolder{}, 0, err
			}
			if outStreams, err = read7zVarUint64(r); err != nil {
				return szParsedFolder{}, 0, err
			}
			if inStreams == 0 || outStreams == 0 {
				return szParsedFolder{}, 0, errors.New("sevenz: zero coder streams")
			}
		}
		var props []byte
		if flags&0x20 != 0 {
			propLen, err := read7zVarUint64(r)
			if err != nil {
				return szParsedFolder{}, 0, err
			}
			if propLen > 1024 {
				return szParsedFolder{}, 0, errors.New("sevenz: coder properties too large")
			}
			props = make([]byte, int(propLen))
			if _, err := io.ReadFull(r, props); err != nil {
				return szParsedFolder{}, 0, err
			}
		}
		f.coders[i] = szParsedCoder{
			id:         idBytes,
			properties: props,
			inStreams:  inStreams,
			outStreams: outStreams,
		}
		totalIn += inStreams
		totalOut += outStreams
		if totalIn > szMaxParsedCoders || totalOut > szMaxParsedCoders {
			return szParsedFolder{}, 0, errors.New("sevenz: too many coder streams in folder")
		}
	}
	if totalOut == 0 || totalIn < totalOut {
		return szParsedFolder{}, 0, errors.New("sevenz: invalid folder stream topology")
	}

	numBindPairs := int(totalOut - 1)
	f.bindPairs = make([]szBindPair, numBindPairs)
	for i := range numBindPairs {
		inIdx, err := read7zVarUint64(r)
		if err != nil {
			return szParsedFolder{}, 0, err
		}
		outIdx, err := read7zVarUint64(r)
		if err != nil {
			return szParsedFolder{}, 0, err
		}
		if inIdx >= totalIn || outIdx >= totalOut {
			return szParsedFolder{}, 0, errors.New("sevenz: invalid bind pair index")
		}
		f.bindPairs[i] = szBindPair{in: inIdx, out: outIdx}
	}

	packedCount := totalIn - uint64(numBindPairs)
	if packedCount == 1 {
		for idx := range totalIn {
			bound := false
			for _, bp := range f.bindPairs {
				if bp.in == idx {
					bound = true
					break
				}
			}
			if !bound {
				f.packedIndices = append(f.packedIndices, idx)
			}
		}
	} else {
		f.packedIndices = make([]uint64, int(packedCount))
		for i := range f.packedIndices {
			idx, err := read7zVarUint64(r)
			if err != nil {
				return szParsedFolder{}, 0, err
			}
			f.packedIndices[i] = idx
		}
	}
	if uint64(len(f.packedIndices)) != packedCount {
		return szParsedFolder{}, 0, errors.New("sevenz: packed stream count mismatch")
	}
	for _, idx := range f.packedIndices {
		if idx >= totalIn {
			return szParsedFolder{}, 0, errors.New("sevenz: packed stream index out of range")
		}
	}
	return f, totalOut, nil
}

func findUnboundOutputSize(allOut []uint64, bindPairs []szBindPair) uint64 {
	for i := len(allOut) - 1; i >= 0; i-- {
		bound := false
		for _, bp := range bindPairs {
			if bp.out == uint64(i) {
				bound = true
				break
			}
		}
		if !bound {
			return allOut[i]
		}
	}
	if len(allOut) > 0 {
		return allOut[len(allOut)-1]
	}
	return 0
}

func parse7zSubStreamsInfo(r *bytes.Reader, si *szParsedStreamsInfo) error {
	id, err := r.ReadByte()
	if err != nil {
		return err
	}
	totalSubs := uint64(0)
	if id == szIDNumUnpackStream {
		for i := range si.folders {
			n, err := read7zVarUint64(r)
			if err != nil {
				return err
			}
			si.folders[i].numSubStreams = n
			totalSubs += n
		}
		id, err = r.ReadByte()
		if err != nil {
			return err
		}
	} else {
		for i := range si.folders {
			si.folders[i].numSubStreams = 1
			totalSubs++
		}
	}
	if totalSubs > szMaxParsedFolders {
		return errors.New("sevenz: too many substreams")
	}

	if id == szIDSize {
		for i := range si.folders {
			n := si.folders[i].numSubStreams
			if n <= 1 {
				continue
			}
			var sum uint64
			for range n - 1 {
				sz, err := read7zVarUint64(r)
				if err != nil {
					return err
				}
				if sz > si.folders[i].unpackSize-sum {
					return errors.New("sevenz: substream sizes exceed folder size")
				}
				sum += sz
			}
		}
		id, err = r.ReadByte()
		if err != nil {
			return err
		}
	}

	if id == szIDCRC {
		// Standard bodgit/PackVector emits CRC for totalSubs; official 7-Zip may emit only unknown CRC streams.
		snapPos, _ := r.Seek(0, io.SeekCurrent)
		_, _, errAll := read7zCRCList(r, int(totalSubs))
		if errAll != nil {
			var unknownCount int
			for i := range si.folders {
				if si.folders[i].numSubStreams != 1 || !si.folders[i].hasCRC {
					unknownCount += int(si.folders[i].numSubStreams)
				}
			}
			if _, sErr := r.Seek(snapPos, io.SeekStart); sErr != nil {
				return sErr
			}
			if unknownCount == 0 {
				return errAll
			}
			if _, _, errUnk := read7zCRCList(r, unknownCount); errUnk != nil {
				return errAll
			}
		}
		id, err = r.ReadByte()
		if err != nil {
			return err
		}
	}
	if id != szIDEnd {
		return fmt.Errorf("sevenz: unexpected substreams tag 0x%02x", id)
	}
	return nil
}

func read7zVarUint64(r *bytes.Reader) (uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	l := bits.LeadingZeros8(^b)
	var v uint64
	if l < 7 {
		v |= uint64(b&((1<<(8-l))-1)) << (8 * l)
	}
	for i := range l {
		nb, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint64(nb) << (8 * i)
	}
	return v, nil
}

func read7zBools(r *bytes.Reader, count int) ([]bool, error) {
	if count < 0 || count > szMaxParsedPackStreams {
		return nil, errors.New("sevenz: invalid bool vector size")
	}
	out := make([]bool, count)
	var cur byte
	var mask byte
	for i := range count {
		if mask == 0 {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			cur = b
			mask = 0x80
		}
		out[i] = (cur & mask) != 0
		mask >>= 1
	}
	return out, nil
}

func read7zOptionalBools(r *bytes.Reader, count int) ([]bool, error) {
	all, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if all != 0 {
		out := make([]bool, count)
		for i := range out {
			out[i] = true
		}
		return out, nil
	}
	return read7zBools(r, count)
}

func read7zCRCList(r *bytes.Reader, count int) ([]bool, []uint32, error) {
	defs, err := read7zOptionalBools(r, count)
	if err != nil {
		return nil, nil, err
	}
	crcs := make([]uint32, count)
	var raw [4]byte
	for i := range count {
		if !defs[i] {
			continue
		}
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return nil, nil, err
		}
		crcs[i] = binary.LittleEndian.Uint32(raw[:])
	}
	return defs, crcs, nil
}

func parse7zAESProperties(props []byte) (cycles int, salt, iv []byte, ok bool) {
	if len(props) < 2 || props[0]&0xc0 == 0 {
		return 0, nil, nil, false
	}
	saltLen := int((props[0]>>7)&1 + (props[1] >> 4))
	ivLen := int((props[0]>>6)&1 + (props[1] & 0x0f))
	if len(props) != 2+saltLen+ivLen {
		return 0, nil, nil, false
	}
	cycles = int(props[0] & 0x3f)
	if saltLen > 0 {
		salt = append([]byte(nil), props[2:2+saltLen]...)
	}
	iv = make([]byte, aes.BlockSize)
	if ivLen > 0 {
		copy(iv, props[2+saltLen:])
	}
	return cycles, salt, iv, true
}

func classifyParsedFolder(f *szParsedFolder) {
	var primaryCodec string
	var filterKind string
	var filterUnknown bool
	for _, c := range f.coders {
		switch {
		case bytes.Equal(c.id, coder7zAES):
			f.hasAES = true
			cycles, salt, _, ok := parse7zAESProperties(c.properties)
			if ok {
				f.aesCycles = cycles
				f.aesSalt = salt
			}
		case bytes.Equal(c.id, coderBCJ):
			if filterKind != "" {
				filterUnknown = true
			}
			filterKind = FilterBCJ
		case bytes.Equal(c.id, coderARM64):
			if filterKind != "" {
				filterUnknown = true
			}
			filterKind = FilterARM64
		case bytes.Equal(c.id, coderDelta):
			if filterKind != "" {
				filterUnknown = true
			}
			filterKind = FilterDelta
		case bytes.Equal(c.id, coderLZMA2):
			primaryCodec = "lzma2"
		case bytes.Equal(c.id, coderLZMA):
			primaryCodec = "lzma"
		case bytes.Equal(c.id, coderZstd):
			primaryCodec = "zstd"
		case bytes.Equal(c.id, coderBZip2):
			primaryCodec = "bzip2"
		case bytes.Equal(c.id, coderDeflate):
			primaryCodec = "deflate"
		case bytes.Equal(c.id, coderBrotli):
			primaryCodec = "brotli"
		case bytes.Equal(c.id, coderLZ4):
			primaryCodec = "lz4"
		case bytes.Equal(c.id, coderCopy):
			if primaryCodec == "" {
				primaryCodec = "store"
			}
		default:
			filterUnknown = true
		}
	}
	f.primaryCodecID = primaryCodec
	f.filterKind = filterKind
	f.filterUnknown = filterUnknown
}

func format7zMethodLabel(sf *szParsedFolder, isSolid bool) string {
	var codecLabel string
	if sf != nil {
		switch sf.primaryCodecID {
		case "lzma2":
			codecLabel = "LZMA2"
		case "lzma":
			codecLabel = "LZMA"
		case "zstd":
			codecLabel = "Zstd"
		case "bzip2":
			codecLabel = "BZip2"
		case "deflate":
			codecLabel = "Deflate"
		case "brotli":
			codecLabel = "Brotli"
		case "lz4":
			codecLabel = "LZ4"
		case "store":
			codecLabel = "Store"
		default:
			for _, c := range sf.coders {
				if bytes.Equal(c.id, []byte{0x03, 0x04, 0x01}) {
					codecLabel = "PPMd"
					break
				}
				if bytes.Equal(c.id, []byte{0x03, 0x03, 0x01, 0x1b}) {
					codecLabel = "BCJ2"
				}
			}
		}
	}
	var b [4]string
	n := 0
	b[n] = "7z"
	n++
	if codecLabel != "" {
		b[n] = codecLabel
		n++
	}
	if sf != nil && sf.hasAES {
		b[n] = "AES"
		n++
	}
	if isSolid {
		b[n] = "Solid"
		n++
	}
	if n == 1 {
		return "7z"
	}
	out := b[0]
	for i := 1; i < n; i++ {
		out += "/" + b[i]
	}
	return out
}

func decodeParsedFolderBytes(src io.ReaderAt, f szParsedFolder, password string) ([]byte, error) {
	if len(f.coders) == 0 || f.unpackSize > szMaxParsedHeaderBytes {
		return nil, errors.New("sevenz: cannot decode folder")
	}
	var totalIn, totalOut int
	for _, c := range f.coders {
		totalIn += int(c.inStreams)
		totalOut += int(c.outStreams)
	}
	inReaders := make([]io.ReadCloser, totalIn)
	outReaders := make([]io.ReadCloser, totalOut)
	closeAll := func() {
		for _, rc := range inReaders {
			if rc != nil {
				_ = rc.Close()
			}
		}
		for _, rc := range outReaders {
			if rc != nil {
				_ = rc.Close()
			}
		}
	}
	defer closeAll()

	packOff := int64(f.packOffset)
	for i, inIdx := range f.packedIndices {
		sz := int64(f.packSizes[i])
		inReaders[int(inIdx)] = io.NopCloser(io.NewSectionReader(src, packOff, sz))
		packOff += sz
	}

	findInBP := func(inIdx uint64) *szBindPair {
		for idx := range f.bindPairs {
			if f.bindPairs[idx].in == inIdx {
				return &f.bindPairs[idx]
			}
		}
		return nil
	}
	findOutBP := func(outIdx uint64) *szBindPair {
		for idx := range f.bindPairs {
			if f.bindPairs[idx].out == outIdx {
				return &f.bindPairs[idx]
			}
		}
		return nil
	}

	var inCursor, outCursor int
	for _, c := range f.coders {
		if c.outStreams != 1 {
			return nil, errors.New("sevenz: multi-output header coder unsupported")
		}
		for j := inCursor; j < inCursor+int(c.inStreams); j++ {
			if inReaders[j] != nil {
				continue
			}
			bp := findInBP(uint64(j))
			if bp == nil || outReaders[int(bp.out)] == nil {
				return nil, errors.New("sevenz: missing bound header coder stream")
			}
			inReaders[j] = outReaders[int(bp.out)]
		}
		cUnpack := c.unpackSizes[0]
		decRC, err := openParsedCoderReader(c.id, c.properties, cUnpack, inReaders[inCursor:inCursor+int(c.inStreams)], password)
		if err != nil {
			return nil, err
		}
		outReaders[outCursor] = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.LimitReader(decRC, int64(cUnpack)),
			Closer: decRC,
		}
		inCursor += int(c.inStreams)
		outCursor += int(c.outStreams)
	}

	var finalOut io.ReadCloser
	for i := range totalOut {
		if findOutBP(uint64(i)) == nil {
			if finalOut != nil {
				return nil, errors.New("sevenz: multiple unbound header outputs")
			}
			finalOut = outReaders[i]
		}
	}
	if finalOut == nil {
		return nil, errors.New("sevenz: missing unbound header output")
	}
	buf := make([]byte, int(f.unpackSize))
	if _, err := io.ReadFull(finalOut, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func openParsedCoderReader(id, props []byte, unpackSize uint64, readers []io.ReadCloser, password string) (io.ReadCloser, error) {
	if len(readers) != 1 {
		return nil, errors.New("sevenz: coder expects single input reader")
	}
	src := readers[0]
	switch {
	case bytes.Equal(id, coderCopy):
		return src, nil
	case bytes.Equal(id, coder7zAES):
		cycles, salt, iv, ok := parse7zAESProperties(props)
		if !ok || (cycles > 24 && cycles != 0x3f) {
			return nil, errors.New("sevenz: invalid AES properties")
		}
		key := derive7zAESKey([]byte(password), cycles, salt)
		blk, err := aes.NewCipher(key)
		clear(key)
		if err != nil {
			return nil, err
		}
		return &szAESDecryptReader{
			src: src,
			cbc: cipher.NewCBCDecrypter(blk, iv),
		}, nil
	case bytes.Equal(id, coderLZMA2):
		if len(props) != 1 {
			return nil, errors.New("sevenz: invalid LZMA2 properties")
		}
		dictCap, err := lzmafast.DecodeDictCap(props[0])
		if err != nil {
			return nil, err
		}
		effDict := int(dictCap)
		if unpackSize > 0 && unpackSize != ^uint64(0) && unpackSize < uint64(effDict) {
			effDict = max(int(unpackSize), lzmafast.MinDictCap)
		}
		lr, err := lzmafast.NewLZMA2Reader(src, effDict)
		if err != nil {
			return nil, err
		}
		return &szWrapReadCloser{dec: lr, src: src}, nil
	case bytes.Equal(id, coderLZMA):
		if len(props) != 5 {
			return nil, errors.New("sevenz: invalid LZMA properties")
		}
		var p5 [5]byte
		copy(p5[:], props)
		sz := int64(-1)
		if unpackSize != ^uint64(0) {
			sz = int64(unpackSize)
		}
		lr, err := lzmafast.NewLZMA1ReaderRaw(src, p5, sz)
		if err != nil {
			return nil, err
		}
		return &szWrapReadCloser{dec: lr, src: src}, nil
	case bytes.Equal(id, coderDeflate):
		fr := kpflate.NewReader(src)
		return &szWrapReadCloser{dec: fr, src: src}, nil
	case bytes.Equal(id, coderBZip2):
		return &szWrapReadCloser{dec: io.NopCloser(bzip2.NewReader(src)), src: src}, nil
	case bytes.Equal(id, coderZstd):
		var dec *zstd.Decoder
		if pooled, ok := szZstdDecPool.Get().(*zstd.Decoder); ok {
			if err := pooled.Reset(src); err != nil {
				return nil, err
			}
			dec = pooled
		} else {
			var err error
			dec, err = zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
			if err != nil {
				return nil, err
			}
		}
		return &szPooledZstdReadCloser{dec: dec, src: src}, nil
	case bytes.Equal(id, coderLZ4):
		return &szWrapReadCloser{dec: io.NopCloser(pierrelz4.NewReader(src)), src: src}, nil
	case bytes.Equal(id, coderBrotli):
		return &szWrapReadCloser{dec: io.NopCloser(brotli.NewReader(src)), src: src}, nil
	default:
		return nil, fmt.Errorf("sevenz: unsupported encoded header coder %x", id)
	}
}

type szAESDecryptReader struct {
	src io.ReadCloser
	cbc cipher.BlockMode
	buf bytes.Buffer
}

func (a *szAESDecryptReader) Read(p []byte) (int, error) {
	var block [aes.BlockSize]byte
	for a.buf.Len() < len(p) {
		if _, err := io.ReadFull(a.src, block[:]); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return 0, err
		}
		a.cbc.CryptBlocks(block[:], block[:])
		a.buf.Write(block[:])
	}
	return a.buf.Read(p)
}

func (a *szAESDecryptReader) Close() error {
	if a.src != nil {
		err := a.src.Close()
		a.src = nil
		return err
	}
	return nil
}

func decodeParsedFolderVerify(src io.ReaderAt, f szParsedFolder, password string, expectedCRC uint32, hasExpectedCRC bool) bool {
	if len(f.coders) == 0 {
		return false
	}
	var totalIn, totalOut int
	for _, c := range f.coders {
		totalIn += int(c.inStreams)
		totalOut += int(c.outStreams)
	}
	inReaders := make([]io.ReadCloser, totalIn)
	outReaders := make([]io.ReadCloser, totalOut)
	closeAll := func() {
		for _, rc := range inReaders {
			if rc != nil {
				_ = rc.Close()
			}
		}
		for _, rc := range outReaders {
			if rc != nil {
				_ = rc.Close()
			}
		}
	}
	defer closeAll()

	packOff := int64(f.packOffset)
	for i, inIdx := range f.packedIndices {
		sz := int64(f.packSizes[i])
		inReaders[int(inIdx)] = io.NopCloser(io.NewSectionReader(src, packOff, sz))
		packOff += sz
	}

	findInBP := func(inIdx uint64) *szBindPair {
		for idx := range f.bindPairs {
			if f.bindPairs[idx].in == inIdx {
				return &f.bindPairs[idx]
			}
		}
		return nil
	}
	findOutBP := func(outIdx uint64) *szBindPair {
		for idx := range f.bindPairs {
			if f.bindPairs[idx].out == outIdx {
				return &f.bindPairs[idx]
			}
		}
		return nil
	}

	var inCursor, outCursor int
	for _, c := range f.coders {
		if c.outStreams != 1 {
			return false
		}
		for j := inCursor; j < inCursor+int(c.inStreams); j++ {
			if inReaders[j] != nil {
				continue
			}
			bp := findInBP(uint64(j))
			if bp == nil || outReaders[int(bp.out)] == nil {
				return false
			}
			inReaders[j] = outReaders[int(bp.out)]
		}
		cUnpack := c.unpackSizes[0]
		decRC, err := openParsedCoderReader(c.id, c.properties, cUnpack, inReaders[inCursor:inCursor+int(c.inStreams)], password)
		if err != nil {
			return false
		}
		outReaders[outCursor] = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.LimitReader(decRC, int64(cUnpack)),
			Closer: decRC,
		}
		inCursor += int(c.inStreams)
		outCursor += int(c.outStreams)
	}

	var finalOut io.ReadCloser
	for i := range totalOut {
		if findOutBP(uint64(i)) == nil {
			if finalOut != nil {
				return false
			}
			finalOut = outReaders[i]
		}
	}
	if finalOut == nil {
		return false
	}

	buf := vfs.GetSmallBuf()
	defer vfs.PutSmallBuf(buf)
	var crcSum uint32
	var total uint64
	for {
		n, rErr := finalOut.Read(buf)
		if n > 0 {
			crcSum = crc32.Update(crcSum, crc32.IEEETable, buf[:n])
			total += uint64(n)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return false
		}
	}
	if total != f.unpackSize {
		return false
	}
	if hasExpectedCRC && crcSum != expectedCRC {
		return false
	}
	return true
}

func makeRawPwdCacheKey(cycles int, salt []byte, pwd string) string {
	var hdr [16]byte
	binary.LittleEndian.PutUint64(hdr[0:8], uint64(cycles))
	binary.LittleEndian.PutUint64(hdr[8:16], uint64(len(salt)))
	h := sha256.New()
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte(pwd))
	return string(h.Sum(nil))
}

func (r *archiveReader) verifyRawFolderPassword(entryIdx int, sf *szParsedFolder, candidatePwd string) bool {
	if candidatePwd == "" || sf == nil {
		return false
	}
	r.mu.Lock()
	activePwd := r.activePwd
	hdrCrypt := r.headerCrypted
	r.mu.Unlock()
	if hdrCrypt {
		return activePwd == candidatePwd
	}
	if activePwd != "" {
		return activePwd == candidatePwd
	}

	cacheKey := makeRawPwdCacheKey(sf.aesCycles, sf.aesSalt, candidatePwd)

	r.rawPwdMu.Lock()
	defer r.rawPwdMu.Unlock()

	r.mu.Lock()
	activePwd = r.activePwd
	r.mu.Unlock()
	if activePwd != "" {
		return activePwd == candidatePwd
	}
	if r.rawPwdCache != nil {
		if ok, found := r.rawPwdCache[cacheKey]; found {
			return ok
		}
	}

	var expCRC uint32
	var hasExp bool
	if sf.hasCRC {
		expCRC = sf.unpackCRC
		hasExp = true
	} else if entryIdx >= 0 && entryIdx < len(r.entries) && r.entries[entryIdx].Flags&vfs.EntryFlagHasCRC32 != 0 {
		expCRC = r.entries[entryIdx].CRC32
		hasExp = true
	}

	verified := decodeParsedFolderVerify(r.src, *sf, candidatePwd, expCRC, hasExp)
	if r.rawPwdCache == nil {
		r.rawPwdCache = make(map[string]bool, 4)
	}
	r.rawPwdCache[cacheKey] = verified
	if verified {
		szWithPwd, err := sevenzip.NewReaderWithPassword(r.src, r.size, candidatePwd)
		r.mu.Lock()
		if err == nil {
			r.sz = szWithPwd
		}
		r.activePwd = candidatePwd
		r.mu.Unlock()
	}
	return verified
}

var _ vfs.RawEntryCopier = (*archiveWriter)(nil)

func (aw *archiveWriter) prepareRawCopy(src vfs.ArchiveReader, srcID vfs.EntryID, newHdr vfs.EntryHeader, checkPassword bool) (bool, *archiveReader, *szParsedFolder, vfs.Entry, string) {
	if aw == nil || aw.closed || aw.solid {
		return false, nil, nil, vfs.Entry{}, ""
	}
	src7z, ok := src.(*archiveReader)
	if !ok || src7z == nil {
		return false, nil, nil, vfs.Entry{}, ""
	}
	idx := int(srcID)
	if idx < 0 || idx >= len(src7z.entries) {
		return false, nil, nil, vfs.Entry{}, ""
	}
	ent := src7z.entries[idx]

	isDir := newHdr.Mode.IsDir()
	if isDir != ent.IsDir() {
		return false, nil, nil, vfs.Entry{}, ""
	}
	if (newHdr.Mode&fs.ModeSymlink != 0) != (ent.Mode&fs.ModeSymlink != 0) {
		return false, nil, nil, vfs.Entry{}, ""
	}
	if newHdr.Mode&fs.ModeSymlink != 0 && newHdr.LinkTarget != "" && newHdr.LinkTarget != ent.LinkTarget {
		return false, nil, nil, vfs.Entry{}, ""
	}

	cleanPath := cleanSevenZipEntryPath(newHdr.Path, isDir)
	if cleanPath == "" {
		return false, nil, nil, vfs.Entry{}, ""
	}

	if isDir || ent.UncompressedSize == 0 {
		if src7z.headerCrypted {
			if !aw.encrypt || string(aw.opts.Password) != src7z.activePwd {
				return false, nil, nil, vfs.Entry{}, ""
			}
		}
		return true, src7z, nil, ent, cleanPath
	}

	if src7z.rawMeta == nil || src7z.src == nil || ent.Flags&vfs.EntryFlagSolid != 0 {
		return false, nil, nil, vfs.Entry{}, ""
	}
	sf := src7z.rawMeta.folderAt(int(ent.StreamID))
	if sf == nil || sf.numSubStreams != 1 || len(sf.packSizes) == 0 || sf.totalPackSize == 0 {
		return false, nil, nil, vfs.Entry{}, ""
	}
	if sf.unpackSize != uint64(ent.UncompressedSize) {
		return false, nil, nil, vfs.Entry{}, ""
	}
	if sf.hasCRC && ent.Flags&vfs.EntryFlagHasCRC32 != 0 && sf.unpackCRC != ent.CRC32 {
		return false, nil, nil, vfs.Entry{}, ""
	}
	if sf.primaryCodecID == "" || sf.primaryCodecID != aw.codecID {
		return false, nil, nil, vfs.Entry{}, ""
	}
	if aw.codecID != "store" {
		switch aw.filterMode {
		case FilterNone:
			if sf.filterKind != "" || sf.filterUnknown {
				return false, nil, nil, vfs.Entry{}, ""
			}
		case FilterBCJ, FilterARM64, FilterDelta:
			if sf.filterUnknown || sf.filterKind != aw.filterMode {
				return false, nil, nil, vfs.Entry{}, ""
			}
		}
	}
	if sf.hasAES != aw.encrypt {
		return false, nil, nil, vfs.Entry{}, ""
	}
	if sf.hasAES && checkPassword {
		candPwd := string(aw.opts.Password)
		if !src7z.verifyRawFolderPassword(idx, sf, candPwd) {
			return false, nil, nil, vfs.Entry{}, ""
		}
	}
	return true, src7z, sf, ent, cleanPath
}

func (aw *archiveWriter) CanCopyRaw(src vfs.ArchiveReader, srcID vfs.EntryID, newHdr vfs.EntryHeader) bool {
	ok, _, _, _, _ := aw.prepareRawCopy(src, srcID, newHdr, true)
	return ok
}

func (aw *archiveWriter) CopyEntryRaw(ctx context.Context, src vfs.ArchiveReader, srcID vfs.EntryID, newHdr vfs.EntryHeader) (bool, int64, error) {
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	ok, src7z, sf, ent, cleanPath := aw.prepareRawCopy(src, srcID, newHdr, true)
	if !ok {
		return false, 0, nil
	}

	if ent.IsDir() {
		aw.mu.Lock()
		if aw.closed || aw.solid {
			aw.mu.Unlock()
			return false, 0, nil
		}
		aw.files = append(aw.files, szFileRecord{
			header:        newHdr,
			cleanPath:     strings.TrimSuffix(cleanPath, "/"),
			isDir:         true,
			isEmptyStream: true,
			isEmptyFile:   false,
		})
		aw.mu.Unlock()
		return true, 0, nil
	}

	if ent.UncompressedSize == 0 {
		aw.mu.Lock()
		if aw.closed || aw.solid {
			aw.mu.Unlock()
			return false, 0, nil
		}
		aw.files = append(aw.files, szFileRecord{
			header:        newHdr,
			cleanPath:     cleanPath,
			isEmptyStream: true,
			isEmptyFile:   true,
		})
		aw.mu.Unlock()
		return true, 0, nil
	}

	aw.mu.Lock()
	defer aw.mu.Unlock()
	if aw.closed || aw.solid {
		return false, 0, nil
	}

	var buf []byte
	if sf.totalPackSize >= 128<<10 {
		buf = vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(buf)
	} else {
		buf = vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(buf)
	}

	packOff := int64(sf.packOffset)
	for k, packSz := range sf.packSizes {
		if err := ctx.Err(); err != nil {
			return false, 0, err
		}
		sr := io.NewSectionReader(src7z.src, packOff, int64(packSz))
		checkPackCRC := len(sf.packCRCDefined) == len(sf.packSizes) && sf.packCRCDefined[k]
		var packCRC uint32
		var copied uint64
		for copied < packSz {
			toRead := len(buf)
			rem := packSz - copied
			if rem < uint64(toRead) {
				toRead = int(rem)
			}
			n, rErr := sr.Read(buf[:toRead])
			if n > 0 {
				if checkPackCRC {
					packCRC = crc32.Update(packCRC, crc32.IEEETable, buf[:n])
				}
				if _, wErr := aw.dataSink.Write(buf[:n]); wErr != nil {
					return false, 0, wErr
				}
				copied += uint64(n)
			}
			if rErr != nil {
				if rErr == io.EOF && copied == packSz {
					break
				}
				return false, 0, rErr
			}
		}
		if copied != packSz {
			return false, 0, io.ErrUnexpectedEOF
		}
		if checkPackCRC && packCRC != sf.packCRCs[k] {
			return false, 0, vfs.ErrCorruptArchive
		}
		packOff += int64(packSz)
	}

	coders := make([]szCoderMeta, len(sf.coders))
	for i, c := range sf.coders {
		var u0 uint64
		if len(c.unpackSizes) > 0 {
			u0 = c.unpackSizes[0]
		}
		coders[i] = szCoderMeta{
			id:          slices.Clone(c.id),
			properties:  slices.Clone(c.properties),
			unpackSize:  u0,
			inStreams:   c.inStreams,
			outStreams:  c.outStreams,
			unpackSizes: slices.Clone(c.unpackSizes),
		}
	}
	hasCRC := sf.hasCRC
	unpackCRC := sf.unpackCRC
	if !hasCRC && ent.Flags&vfs.EntryFlagHasCRC32 != 0 {
		hasCRC = true
		unpackCRC = ent.CRC32
	}
	recCRC := ent.CRC32
	if hasCRC && recCRC == 0 {
		recCRC = unpackCRC
	}
	aw.files = append(aw.files, szFileRecord{
		header:    newHdr,
		cleanPath: cleanPath,
		crc:       recCRC,
		size:      sf.unpackSize,
	})
	aw.folders = append(aw.folders, szFolderMeta{
		coders:        coders,
		packSize:      sf.totalPackSize,
		packSizes:     slices.Clone(sf.packSizes),
		bindPairs:     slices.Clone(sf.bindPairs),
		packedIndices: slices.Clone(sf.packedIndices),
		unpackCRC:     unpackCRC,
		hasCRC:        hasCRC,
	})
	aw.totalPackBytes += sf.totalPackSize
	return true, int64(sf.totalPackSize), nil
}
