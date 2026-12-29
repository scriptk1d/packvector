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

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	dmgChunkZero    uint32 = 0x00000000
	dmgChunkRaw     uint32 = 0x00000001
	dmgChunkIgnore  uint32 = 0x00000002
	dmgChunkZlib    uint32 = 0x80000005
	dmgChunkBzip2   uint32 = 0x80000006
	dmgChunkLZMA    uint32 = 0x80000008 // Apple ULMO (XZ / LZMA)
	dmgChunkComment uint32 = 0x7fffffff
	dmgChunkEnd     uint32 = 0xffffffff

	dmgSectorSize     int64 = 512
	dmgMaxXMLBytes    int64 = 32 << 20
	dmgMaxChunkBytes  int64 = 32 << 20
	dmgMaxVirtualSize int64 = int64(1) << 46
	dmgCacheSlots     int   = 8
)

type dmgSpan struct {
	outStart int64
	outEnd   int64
	kind     uint32
	compOff  int64
	compLen  int64
}

type dmgCacheSlot struct {
	spanIdx int
	data    []byte
	stamp   uint64
}

// DMGReaderAt presents an Apple UDIF (.dmg, "koly" trailer + XML blkx/mish tables)
// disk image supporting Raw, Zero, Zlib (UDZO), Bzip2 (UDBZ), and XZ/LZMA (ULMO) blocks as an io.ReaderAt.
type DMGReaderAt struct {
	r           io.ReaderAt
	fileSize    int64
	virtualSize int64
	spans       []dmgSpan

	cacheMu    sync.Mutex
	cacheClock uint64
	cache      [dmgCacheSlots]dmgCacheSlot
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

	dataForkOffU := binary.BigEndian.Uint64(koly[24:32])
	xmlOffU := binary.BigEndian.Uint64(koly[216:224])
	xmlLenU := binary.BigEndian.Uint64(koly[224:232])
	totalSectorsU := binary.BigEndian.Uint64(koly[492:500])

	bodyLimit := uint64(fileSize - 512)
	if xmlLenU == 0 || xmlLenU > uint64(dmgMaxXMLBytes) || xmlOffU > bodyLimit || xmlLenU > bodyLimit-xmlOffU {
		return nil, 0, ErrCorruptArchive
	}
	if dataForkOffU > uint64(fileSize) {
		return nil, 0, ErrCorruptArchive
	}
	maxVirtualSectors := uint64(dmgMaxVirtualSize / dmgSectorSize)
	if totalSectorsU > maxVirtualSectors {
		return nil, 0, ErrCorruptArchive
	}

	xmlBytes := make([]byte, int(xmlLenU))
	if _, err := r.ReadAt(xmlBytes, int64(xmlOffU)); err != nil {
		return nil, 0, err
	}

	spans := parseDMGBlkxXML(string(xmlBytes), dataForkOffU, fileSize)
	if len(spans) == 0 {
		return nil, 0, ErrCorruptArchive
	}
	sort.Slice(spans, func(i, j int) bool {
		return spans[i].outStart < spans[j].outStart
	})

	virtualSize := int64(totalSectorsU) * dmgSectorSize
	if lastEnd := spans[len(spans)-1].outEnd; lastEnd > virtualSize {
		virtualSize = lastEnd
	}
	if virtualSize <= 0 || virtualSize > dmgMaxVirtualSize {
		return nil, 0, ErrCorruptArchive
	}

	dr := &DMGReaderAt{
		r:           r,
		fileSize:    fileSize,
		virtualSize: virtualSize,
		spans:       spans,
	}
	for i := range dr.cache {
		dr.cache[i].spanIdx = -1
	}
	return dr, virtualSize, nil
}

func extractDMGBlkxArraySection(xmlStr string) string {
	idx := strings.Index(xmlStr, "<key>blkx</key>")
	if idx < 0 {
		return xmlStr
	}
	rest := xmlStr[idx+len("<key>blkx</key>"):]
	depth := 0
	outerStart := -1
	cur := 0
	for cur < len(rest) {
		lt := strings.IndexByte(rest[cur:], '<')
		if lt < 0 {
			break
		}
		cur += lt
		gt := strings.IndexByte(rest[cur:], '>')
		if gt < 0 {
			break
		}
		tagBody := strings.TrimSpace(rest[cur+1 : cur+gt])
		isSelfClosing := strings.HasSuffix(tagBody, "/")
		if isSelfClosing {
			tagBody = strings.TrimSpace(strings.TrimSuffix(tagBody, "/"))
		}
		if tagBody == "array" || strings.HasPrefix(tagBody, "array ") || strings.HasPrefix(tagBody, "array\t") {
			if isSelfClosing {
				if depth == 0 {
					return ""
				}
			} else {
				if depth == 0 {
					outerStart = cur + gt + 1
				}
				depth++
			}
		} else if tagBody == "/array" {
			if depth > 0 {
				depth--
				if depth == 0 && outerStart >= 0 {
					return rest[outerStart:cur]
				}
			}
		} else if depth == 0 && (tagBody == "key" || strings.HasPrefix(tagBody, "/dict")) {
			break
		}
		cur += gt + 1
	}
	if outerStart >= 0 {
		return rest[outerStart:]
	}
	return rest
}

func parseDMGBlkxXML(xmlStr string, dataForkOff uint64, fileSize int64) []dmgSpan {
	search := extractDMGBlkxArraySection(xmlStr)
	maxVirtualSectors := uint64(dmgMaxVirtualSize / dmgSectorSize)
	uFileSize := uint64(fileSize)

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
		firstSector := binary.BigEndian.Uint64(mish[8:16])
		dataStart := binary.BigEndian.Uint64(mish[24:32])
		numChunksU := binary.BigEndian.Uint32(mish[200:204])
		maxChunks := uint32((len(mish) - 204) / 40)
		if numChunksU > maxChunks {
			numChunksU = maxChunks
		}
		numChunks := int(numChunksU)

		for i := range numChunks {
			ent := mish[204+i*40 : 204+(i+1)*40]
			cType := binary.BigEndian.Uint32(ent[0:4])
			if cType == dmgChunkEnd {
				break
			}
			if cType == dmgChunkComment {
				continue
			}
			secNum := binary.BigEndian.Uint64(ent[8:16])
			secCnt := binary.BigEndian.Uint64(ent[16:24])
			compOff := binary.BigEndian.Uint64(ent[24:32])
			compLen := binary.BigEndian.Uint64(ent[32:40])

			if secCnt == 0 || firstSector > maxVirtualSectors || secNum > maxVirtualSectors-firstSector {
				continue
			}
			startSec := firstSector + secNum
			if secCnt > maxVirtualSectors-startSec {
				continue
			}
			outStart := int64(startSec) * dmgSectorSize
			outLen := int64(secCnt) * dmgSectorSize

			var absCompOff int64
			var signedCompLen int64
			if cType == dmgChunkRaw || cType == dmgChunkZlib || cType == dmgChunkBzip2 || cType == dmgChunkLZMA {
				if dataForkOff > uFileSize || dataStart > uFileSize-dataForkOff {
					continue
				}
				base := dataForkOff + dataStart
				if compOff > uFileSize-base {
					continue
				}
				absU := base + compOff
				if compLen > uFileSize-absU {
					continue
				}
				absCompOff = int64(absU)
				signedCompLen = int64(compLen)
			}
			spans = append(spans, dmgSpan{
				outStart: outStart,
				outEnd:   outStart + outLen,
				kind:     cType,
				compOff:  absCompOff,
				compLen:  signedCompLen,
			})
			if len(spans) >= 2_000_000 {
				return spans
			}
		}
	}
	return spans
}

func (d *DMGReaderAt) lookupCache(idx int) ([]byte, bool) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	for i := range d.cache {
		if d.cache[i].spanIdx == idx && d.cache[i].data != nil {
			d.cacheClock++
			d.cache[i].stamp = d.cacheClock
			return d.cache[i].data, true
		}
	}
	return nil, false
}

func (d *DMGReaderAt) storeCache(idx int, data []byte) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	d.cacheClock++
	victim := 0
	for i := range d.cache {
		if d.cache[i].spanIdx == idx || d.cache[i].data == nil {
			victim = i
			break
		}
		if d.cache[i].stamp < d.cache[victim].stamp {
			victim = i
		}
	}
	d.cache[victim] = dmgCacheSlot{
		spanIdx: idx,
		data:    data,
		stamp:   d.cacheClock,
	}
}

func (d *DMGReaderAt) decodeCompressedSpan(idx int, sp dmgSpan) ([]byte, error) {
	if cached, ok := d.lookupCache(idx); ok {
		return cached, nil
	}

	outLen := sp.outEnd - sp.outStart
	if outLen <= 0 || outLen > dmgMaxChunkBytes || sp.compLen <= 0 || sp.compLen > dmgMaxChunkBytes {
		return nil, ErrCorruptArchive
	}
	if sp.compOff < 0 || sp.compOff > d.fileSize || sp.compLen > d.fileSize-sp.compOff {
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
	case dmgChunkLZMA:
		if len(comp) >= 6 && bytes.Equal(comp[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) {
			xr, err := xz.NewReader(bytes.NewReader(comp))
			if err != nil {
				return nil, ErrCorruptArchive
			}
			reader = xr
		} else {
			lr, err := lzma.NewReader(bytes.NewReader(comp))
			if err != nil {
				return nil, ErrCorruptArchive
			}
			reader = lr
		}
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

	d.storeCache(idx, out)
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
			if rel < 0 || sp.compOff < 0 || sp.compOff > d.fileSize || rel > d.fileSize-sp.compOff {
				clear(dst)
			} else {
				readCap := int(min(int64(take), d.fileSize-sp.compOff-rel))
				n, err := d.r.ReadAt(dst[:readCap], sp.compOff+rel)
				if err != nil && err != io.EOF {
					return written + n, err
				}
				if n < take {
					clear(dst[n:])
				}
			}
			written += take
			cur += int64(take)
		case dmgChunkZlib, dmgChunkBzip2, dmgChunkLZMA:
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
