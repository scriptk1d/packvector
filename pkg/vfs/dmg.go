// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/bzip2"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"io"
	"sort"
	"strings"
	"sync"
)

const (
	dmgChunkZero    uint32 = 0x00000000
	dmgChunkRaw     uint32 = 0x00000001
	dmgChunkIgnore  uint32 = 0x00000002
	dmgChunkZlib    uint32 = 0x80000005
	dmgChunkBzip2   uint32 = 0x80000006
	dmgChunkComment uint32 = 0x7fffffff
	dmgChunkEnd     uint32 = 0xffffffff

	dmgSectorSize     int64 = 512
	dmgMaxXMLBytes    int64 = 32 << 20
	dmgMaxChunkBytes  int64 = 32 << 20
	dmgMaxVirtualSize int64 = int64(1) << 46
)

type dmgSpan struct {
	outStart int64
	outEnd   int64
	kind     uint32
	compOff  int64
	compLen  int64
}

// DMGReaderAt presents an Apple UDIF (.dmg, "koly" trailer + XML blkx/mish tables)
// disk image supporting Raw, Zero, Zlib (UDZO), and Bzip2 (UDBZ) blocks as an io.ReaderAt.
type DMGReaderAt struct {
	r           io.ReaderAt
	fileSize    int64
	virtualSize int64
	spans       []dmgSpan

	cacheMu    sync.Mutex
	cacheIdx   int
	cacheBytes []byte
}

// OpenDMGReaderAt parses an Apple UDIF (.dmg) koly footer and blkx/mish block tables.
func OpenDMGReaderAt(r io.ReaderAt, fileSize int64) (*DMGReaderAt, int64, error) {
	if r == nil || fileSize < 512 {
		return nil, 0, ErrCorruptArchive
	}
	var koly [512]byte
	if _, err := r.ReadAt(koly[:], fileSize-512); err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(koly[0:4], []byte("koly")) {
		return nil, 0, ErrCorruptArchive
	}
	ver := binary.BigEndian.Uint32(koly[4:8])
	hdrSz := binary.BigEndian.Uint32(koly[8:12])
	if ver != 4 || hdrSz != 512 {
		return nil, 0, ErrUnsupportedFormat
	}

	dataForkOff := int64(binary.BigEndian.Uint64(koly[24:32]))
	xmlOff := int64(binary.BigEndian.Uint64(koly[216:224]))
	xmlLen := int64(binary.BigEndian.Uint64(koly[224:232]))
	totalSectors := int64(binary.BigEndian.Uint64(koly[492:500]))

	if xmlOff < 0 || xmlLen <= 0 || xmlLen > dmgMaxXMLBytes || xmlOff+xmlLen > fileSize-512 {
		return nil, 0, ErrCorruptArchive
	}
	xmlBytes := make([]byte, xmlLen)
	if _, err := r.ReadAt(xmlBytes, xmlOff); err != nil {
		return nil, 0, err
	}

	spans := parseDMGBlkxXML(string(xmlBytes), dataForkOff, fileSize)
	if len(spans) == 0 {
		return nil, 0, ErrCorruptArchive
	}
	sort.Slice(spans, func(i, j int) bool {
		return spans[i].outStart < spans[j].outStart
	})

	virtualSize := totalSectors * dmgSectorSize
	if lastEnd := spans[len(spans)-1].outEnd; lastEnd > virtualSize {
		virtualSize = lastEnd
	}
	if virtualSize <= 0 || virtualSize > dmgMaxVirtualSize {
		return nil, 0, ErrCorruptArchive
	}

	return &DMGReaderAt{
		r:           r,
		fileSize:    fileSize,
		virtualSize: virtualSize,
		spans:       spans,
		cacheIdx:    -1,
	}, virtualSize, nil
}

func parseDMGBlkxXML(xmlStr string, dataForkOff, fileSize int64) []dmgSpan {
	// Locate <key>blkx</key> section to avoid decoding unrelated plist <data> tags.
	search := xmlStr
	if idx := strings.Index(search, "<key>blkx</key>"); idx >= 0 {
		search = search[idx:]
		if arrEnd := strings.Index(search, "</array>"); arrEnd >= 0 {
			search = search[:arrEnd]
		}
	}

	var spans []dmgSpan
	pos := 0
	for {
		openIdx := strings.Index(search[pos:], "<data>")
		if openIdx < 0 {
			break
		}
		start := pos + openIdx + len("<data>")
		closeIdx := strings.Index(search[start:], "</data>")
		if closeIdx < 0 {
			break
		}
		b64 := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
				return -1
			}
			return r
		}, search[start:start+closeIdx])
		pos = start + closeIdx + len("</data>")

		mish, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(mish) < 204 || !bytes.Equal(mish[0:4], []byte("mish")) {
			continue
		}
		firstSector := int64(binary.BigEndian.Uint64(mish[8:16]))
		dataStart := int64(binary.BigEndian.Uint64(mish[24:32]))
		numChunks := int(binary.BigEndian.Uint32(mish[200:204]))
		maxChunks := (len(mish) - 204) / 40
		if numChunks > maxChunks {
			numChunks = maxChunks
		}

		for i := range numChunks {
			ent := mish[204+i*40 : 204+(i+1)*40]
			cType := binary.BigEndian.Uint32(ent[0:4])
			if cType == dmgChunkEnd {
				break
			}
			if cType == dmgChunkComment {
				continue
			}
			secNum := int64(binary.BigEndian.Uint64(ent[8:16]))
			secCnt := int64(binary.BigEndian.Uint64(ent[16:24]))
			compOff := int64(binary.BigEndian.Uint64(ent[24:32]))
			compLen := int64(binary.BigEndian.Uint64(ent[32:40]))
			if secCnt <= 0 || firstSector+secNum < 0 {
				continue
			}
			outStart := (firstSector + secNum) * dmgSectorSize
			outLen := secCnt * dmgSectorSize
			if outStart < 0 || outLen <= 0 || outStart > dmgMaxVirtualSize-outLen {
				continue
			}
			absCompOff := dataForkOff + dataStart + compOff
			if cType == dmgChunkRaw || cType == dmgChunkZlib || cType == dmgChunkBzip2 {
				if absCompOff < 0 || compLen < 0 || absCompOff+compLen > fileSize {
					continue
				}
			}
			spans = append(spans, dmgSpan{
				outStart: outStart,
				outEnd:   outStart + outLen,
				kind:     cType,
				compOff:  absCompOff,
				compLen:  compLen,
			})
			if len(spans) >= 2_000_000 {
				return spans
			}
		}
	}
	return spans
}

func (d *DMGReaderAt) decodeCompressedSpan(idx int, sp dmgSpan) ([]byte, error) {
	d.cacheMu.Lock()
	if d.cacheIdx == idx && d.cacheBytes != nil {
		data := d.cacheBytes
		d.cacheMu.Unlock()
		return data, nil
	}
	d.cacheMu.Unlock()

	outLen := sp.outEnd - sp.outStart
	if outLen <= 0 || outLen > dmgMaxChunkBytes || sp.compLen > dmgMaxChunkBytes {
		return nil, ErrCorruptArchive
	}
	comp := make([]byte, sp.compLen)
	if _, err := d.r.ReadAt(comp, sp.compOff); err != nil && err != io.EOF {
		return nil, err
	}

	var reader io.Reader
	var closer io.Closer
	switch sp.kind {
	case dmgChunkZlib:
		zr, err := zlib.NewReader(bytes.NewReader(comp))
		if err != nil {
			return nil, ErrCorruptArchive
		}
		reader = zr
		closer = zr
	case dmgChunkBzip2:
		reader = bzip2.NewReader(bytes.NewReader(comp))
	default:
		return nil, ErrUnsupportedFormat
	}
	out := make([]byte, outLen)
	n, err := io.ReadFull(reader, out)
	if closer != nil {
		_ = closer.Close()
	}
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	if int64(n) < outLen {
		clear(out[n:])
	}

	d.cacheMu.Lock()
	d.cacheIdx = idx
	d.cacheBytes = out
	d.cacheMu.Unlock()
	return out, nil
}

// ReadAt reads len(p) virtual disk bytes starting at logical offset off.
func (d *DMGReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if off >= d.virtualSize {
		return 0, io.EOF
	}
	want := len(p)
	eofAfter := false
	if int64(want) > d.virtualSize-off {
		want = int(d.virtualSize - off)
		eofAfter = true
	}

	written := 0
	cur := off
	for written < want {
		idx := sort.Search(len(d.spans), func(i int) bool {
			return d.spans[i].outEnd > cur
		})
		if idx >= len(d.spans) {
			clear(p[written:want])
			written = want
			break
		}
		sp := d.spans[idx]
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
		case dmgChunkRaw:
			rel := cur - sp.outStart
			n, err := d.r.ReadAt(dst, sp.compOff+rel)
			if err != nil && err != io.EOF {
				return written + n, err
			}
			if n < take {
				clear(dst[n:])
			}
			written += take
			cur += int64(take)
		case dmgChunkZlib, dmgChunkBzip2:
			dec, err := d.decodeCompressedSpan(idx, sp)
			if err != nil {
				return written, err
			}
			rel := cur - sp.outStart
			copy(dst, dec[rel:rel+int64(take)])
			written += take
			cur += int64(take)
		case dmgChunkZero, dmgChunkIgnore:
			clear(dst)
			written += take
			cur += int64(take)
		default:
			return written, ErrUnsupportedFormat
		}
	}

	if eofAfter {
		return written, io.EOF
	}
	return written, nil
}
