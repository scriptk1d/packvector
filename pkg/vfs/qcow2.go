// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	qcow2Magic          uint32 = 0x514649fb // "QFI\xfb"
	qcow2MaxVirtualSize int64  = int64(1) << 46
	qcow2CompressedBit  uint64 = 1 << 62
	qcow2ZeroClusterBit uint64 = 1
	qcow2OffsetMask     uint64 = 0x00fffffffffffe00

	qcow2IncompatExternalData uint64 = 1 << 2
	qcow2IncompatCompression  uint64 = 1 << 3
	qcow2IncompatExtL2        uint64 = 1 << 4

	qcow2CompDeflate uint8 = 0
	qcow2CompZstd    uint8 = 1

	qcow2L2CacheSlots   int = 32
	qcow2CompCacheSlots int = 16
)

var qcow2ZstdReaderPool = sync.Pool{
	New: func() any {
		dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(32<<20))
		if err != nil {
			return nil
		}
		return dec
	},
}

type qcow2L2Slot struct {
	l2Off   int64
	entries []uint64
	stamp   uint64
}

type qcow2ClusterSlot struct {
	clusterIdx int64
	data       []byte
	stamp      uint64
}

// QCOW2ReaderAt presents a standalone QEMU QCOW2 v2/v3 virtual machine disk image
// (supporting standard, sparse zero, Deflate, and v3 Zstd compressed clusters) as an io.ReaderAt.
type QCOW2ReaderAt struct {
	r           io.ReaderAt
	fileSize    int64
	version     uint32
	compType    uint8
	clusterBits uint32
	clusterSize int64
	l2Entries   int64
	virtualSize int64
	l1Table     []uint64

	l2Mu    sync.Mutex
	l2Clock uint64
	l2Cache [qcow2L2CacheSlots]qcow2L2Slot

	compMu    sync.Mutex
	compClock uint64
	compCache [qcow2CompCacheSlots]qcow2ClusterSlot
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
	var hdr [112]byte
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
	virtualSizeU := binary.BigEndian.Uint64(hdr[24:32])
	if virtualSizeU == 0 || virtualSizeU > uint64(qcow2MaxVirtualSize) {
		return nil, 0, ErrCorruptArchive
	}
	virtualSize := int64(virtualSizeU)

	cryptMethod := binary.BigEndian.Uint32(hdr[32:36])
	if cryptMethod != 0 {
		return nil, 0, ErrUnsupportedFormat
	}
	l1SizeU := binary.BigEndian.Uint32(hdr[36:40])
	l1OffU := binary.BigEndian.Uint64(hdr[40:48])

	compType := qcow2CompDeflate
	if version == 3 && readLen >= 104 {
		incompat := binary.BigEndian.Uint64(hdr[72:80])
		if incompat&(qcow2IncompatExternalData|qcow2IncompatExtL2) != 0 {
			return nil, 0, ErrUnsupportedFormat
		}
		if incompat&qcow2IncompatCompression != 0 {
			if readLen >= 105 && hdr[104] != 0 {
				compType = hdr[104]
			} else {
				compType = qcow2CompZstd
			}
			if compType != qcow2CompDeflate && compType != qcow2CompZstd {
				return nil, 0, ErrUnsupportedFormat
			}
		}
	}

	if l1SizeU == 0 || l1SizeU > 4_000_000 {
		return nil, 0, ErrCorruptArchive
	}
	l1Size := int(l1SizeU)
	l1Bytes := int64(l1Size) * 8
	if l1Bytes <= 0 || l1Bytes > fileSize || l1OffU > uint64(fileSize-l1Bytes) {
		return nil, 0, ErrCorruptArchive
	}
	rawL1 := make([]byte, l1Bytes)
	if _, err := r.ReadAt(rawL1, int64(l1OffU)); err != nil {
		return nil, 0, err
	}
	l1 := make([]uint64, l1Size)
	for i := range l1Size {
		l1[i] = binary.BigEndian.Uint64(rawL1[i*8 : i*8+8])
	}

	clusterSize := int64(1) << clusterBits
	qr := &QCOW2ReaderAt{
		r:           r,
		fileSize:    fileSize,
		version:     version,
		compType:    compType,
		clusterBits: clusterBits,
		clusterSize: clusterSize,
		l2Entries:   clusterSize / 8,
		virtualSize: virtualSize,
		l1Table:     l1,
	}
	for i := range qr.compCache {
		qr.compCache[i].clusterIdx = -1
	}
	return qr, virtualSize, nil
}

func (q *QCOW2ReaderAt) loadL2Table(l2TableOff int64) ([]uint64, error) {
	q.l2Mu.Lock()
	for i := range q.l2Cache {
		if q.l2Cache[i].l2Off == l2TableOff && q.l2Cache[i].entries != nil {
			q.l2Clock++
			q.l2Cache[i].stamp = q.l2Clock
			entries := q.l2Cache[i].entries
			q.l2Mu.Unlock()
			return entries, nil
		}
	}
	q.l2Mu.Unlock()

	if l2TableOff <= 0 || l2TableOff >= q.fileSize || q.fileSize-l2TableOff < 8 {
		return nil, ErrCorruptArchive
	}
	readBytes := min(q.clusterSize, q.fileSize-l2TableOff)
	raw := make([]byte, q.clusterSize)
	if _, err := q.r.ReadAt(raw[:readBytes], l2TableOff); err != nil && err != io.EOF {
		return nil, err
	}
	entries := make([]uint64, q.l2Entries)
	for i := int64(0); i < q.l2Entries; i++ {
		entries[i] = binary.BigEndian.Uint64(raw[i*8 : i*8+8])
	}

	q.l2Mu.Lock()
	q.l2Clock++
	victim := 0
	for i := range q.l2Cache {
		if q.l2Cache[i].l2Off == l2TableOff || q.l2Cache[i].entries == nil {
			victim = i
			break
		}
		if q.l2Cache[i].stamp < q.l2Cache[victim].stamp {
			victim = i
		}
	}
	q.l2Cache[victim] = qcow2L2Slot{
		l2Off:   l2TableOff,
		entries: entries,
		stamp:   q.l2Clock,
	}
	q.l2Mu.Unlock()
	return entries, nil
}

func (q *QCOW2ReaderAt) decodeCompressedCluster(clusterIdx int64, l2Entry uint64) ([]byte, error) {
	q.compMu.Lock()
	for i := range q.compCache {
		if q.compCache[i].clusterIdx == clusterIdx && q.compCache[i].data != nil {
			q.compClock++
			q.compCache[i].stamp = q.compClock
			data := q.compCache[i].data
			q.compMu.Unlock()
			return data, nil
		}
	}
	q.compMu.Unlock()

	x := 62 - (q.clusterBits - 8)
	hostOffU := l2Entry & ((uint64(1) << x) - 1)
	nbSectorsU := ((l2Entry >> x) & ((uint64(1) << (62 - x)) - 1)) + 1
	if hostOffU == 0 || hostOffU >= uint64(q.fileSize) {
		return nil, ErrCorruptArchive
	}
	hostOff := int64(hostOffU)
	compLen := int64(nbSectorsU)*512 - (hostOff & 511)
	if compLen <= 0 {
		return nil, ErrCorruptArchive
	}
	if compLen > q.fileSize-hostOff {
		compLen = q.fileSize - hostOff
	}
	compBuf := make([]byte, compLen)
	if _, err := q.r.ReadAt(compBuf, hostOff); err != nil && err != io.EOF {
		return nil, err
	}

	clusterBuf := make([]byte, q.clusterSize)
	minValid := int(min(q.clusterSize, q.virtualSize-(clusterIdx<<q.clusterBits)))
	var (
		nDec int
		err  error
	)

	switch q.compType {
	case qcow2CompDeflate:
		fr := flate.NewReader(bytes.NewReader(compBuf))
		nDec, err = io.ReadFull(fr, clusterBuf)
		_ = fr.Close()
	case qcow2CompZstd:
		var dec *zstd.Decoder
		if pooled := qcow2ZstdReaderPool.Get(); pooled != nil {
			dec = pooled.(*zstd.Decoder)
		} else {
			dec, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(32<<20))
			if err != nil {
				return nil, err
			}
		}
		if rErr := dec.Reset(bytes.NewReader(compBuf)); rErr != nil {
			qcow2ZstdReaderPool.Put(dec)
			return nil, fmt.Errorf("%w: qcow2 zstd reset: %v", ErrCorruptArchive, rErr)
		}
		nDec, err = io.ReadFull(dec, clusterBuf)
		_ = dec.Reset(nil)
		qcow2ZstdReaderPool.Put(dec)
	default:
		return nil, ErrUnsupportedFormat
	}

	if err != nil {
		if (err == io.EOF || err == io.ErrUnexpectedEOF) && nDec >= minValid && nDec > 0 {
			clear(clusterBuf[nDec:])
		} else {
			return nil, fmt.Errorf("%w: qcow2 compressed cluster: %v", ErrCorruptArchive, err)
		}
	} else if nDec < int(q.clusterSize) {
		clear(clusterBuf[nDec:])
	}

	q.compMu.Lock()
	q.compClock++
	victim := 0
	for i := range q.compCache {
		if q.compCache[i].clusterIdx == clusterIdx || q.compCache[i].data == nil {
			victim = i
			break
		}
		if q.compCache[i].stamp < q.compCache[victim].stamp {
			victim = i
		}
	}
	q.compCache[victim] = qcow2ClusterSlot{
		clusterIdx: clusterIdx,
		data:       clusterBuf,
		stamp:      q.compClock,
	}
	q.compMu.Unlock()
	return clusterBuf, nil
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
		l2TableOffU := q.l1Table[l1Idx] & qcow2OffsetMask
		if l2TableOffU == 0 {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		if l2TableOffU >= uint64(q.fileSize) {
			return written, ErrCorruptArchive
		}

		l2Table, err := q.loadL2Table(int64(l2TableOffU))
		if err != nil {
			return written, err
		}
		if l2Idx < 0 || l2Idx >= int64(len(l2Table)) {
			return written, ErrCorruptArchive
		}
		l2Entry := l2Table[l2Idx]

		if l2Entry&qcow2CompressedBit != 0 {
			clusterBuf, err := q.decodeCompressedCluster(clusterIdx, l2Entry)
			if err != nil {
				return written, err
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
		hostOffU := l2Entry & qcow2OffsetMask
		if hostOffU == 0 {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		if hostOffU >= uint64(q.fileSize) || uint64(inClusterOff) >= uint64(q.fileSize)-hostOffU {
			clear(dst)
			written += take
			cur += int64(take)
			continue
		}
		physOff := int64(hostOffU) + inClusterOff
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
