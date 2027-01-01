// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	kpzip "github.com/klauspost/compress/zip"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	zipFileHeaderSig     uint32 = 0x04034b50
	zipDataDescriptorSig uint32 = 0x08074b50
	zipDirHeaderSig      uint32 = 0x02014b50
	zipDir64EndSig       uint32 = 0x06064b50
	zipDir64LocSig       uint32 = 0x07064b50
	zipDirEndSig         uint32 = 0x06054b50

	zipFileHeaderLen = 30
	zipDirHeaderLen  = 46
	zipDirEndLen     = 22
	zipDataDescLen   = 16
	zipDataDesc64Len = 24
	zipDir64EndLen   = 56
	zipDir64LocLen   = 20

	zip64ExtraID      uint16 = 0x0001
	zipExtTimeExtraID uint16 = 0x5455

	zipVersion20 uint16 = 20
	zipVersion45 uint16 = 45

	zipUint16Max = 0xffff
	zipUint32Max = 0xffffffff
)

type rawEntryCreator interface {
	CreateRaw(fh *kpzip.FileHeader) (io.Writer, error)
}

type zipBuf1M struct {
	buf [1 << 20]byte
}

var zipOutBuf1MPool = sync.Pool{
	New: func() any { return new(zipBuf1M) },
}

var zipExtraArenaPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 8<<10)
		return &b
	},
}

type zipDirEntry struct {
	creatorVersion     uint16
	readerVersion      uint16
	flags              uint16
	method             uint16
	modifiedTime       uint16
	modifiedDate       uint16
	crc32              uint32
	compressedSize64   uint64
	uncompressedSize64 uint64
	externalAttrs      uint32
	offset             uint64
	raw                bool
	name               string
	comment            string
	extraStart         int
	extraLen           int
}

var zipDirSlicePool = sync.Pool{
	New: func() any {
		s := make([]zipDirEntry, 0, 256)
		return &s
	},
}

type zipBufWriter struct {
	dst   io.Writer
	slab  *zipBuf1M
	n     int
	count int64
}

func newZipBufWriter(dst io.Writer) *zipBufWriter {
	return &zipBufWriter{
		dst:  dst,
		slab: zipOutBuf1MPool.Get().(*zipBuf1M),
	}
}

func (b *zipBufWriter) release() {
	if b.slab != nil {
		b.dst = nil
		b.n = 0
		b.count = 0
		zipOutBuf1MPool.Put(b.slab)
		b.slab = nil
	}
}

func writeFullZip(dst io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := dst.Write(p)
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (b *zipBufWriter) Flush() error {
	if b.n == 0 {
		return nil
	}
	err := writeFullZip(b.dst, b.slab.buf[:b.n])
	b.n = 0
	return err
}

func (b *zipBufWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := len(p)
	avail := len(b.slab.buf) - b.n
	if len(p) <= avail {
		copy(b.slab.buf[b.n:], p)
		b.n += len(p)
		b.count += int64(total)
		return total, nil
	}
	if b.n > 0 {
		if err := b.Flush(); err != nil {
			return 0, err
		}
	}
	if len(p) >= len(b.slab.buf) {
		if err := writeFullZip(b.dst, p); err != nil {
			return 0, err
		}
		b.count += int64(total)
		return total, nil
	}
	copy(b.slab.buf[:len(p)], p)
	b.n = len(p)
	b.count += int64(total)
	return total, nil
}

func (b *zipBufWriter) WriteString(s string) (int, error) {
	if len(s) == 0 {
		return 0, nil
	}
	total := len(s)
	for len(s) > 0 {
		avail := len(b.slab.buf) - b.n
		if avail == 0 {
			if err := b.Flush(); err != nil {
				return 0, err
			}
			avail = len(b.slab.buf)
		}
		take := min(avail, len(s))
		copy(b.slab.buf[b.n:b.n+take], s[:take])
		b.n += take
		b.count += int64(take)
		s = s[take:]
	}
	return total, nil
}

func (b *zipBufWriter) ReadFromAt(src io.ReaderAt, off, size int64) error {
	if size <= 0 {
		return nil
	}
	if fr, ok := src.(vfs.FastReaderAt); ok {
		if data, ok := fr.BytesAt(off, size); ok {
			if size >= int64(len(b.slab.buf)) {
				if err := b.Flush(); err != nil {
					return err
				}
				const directChunk = 4 << 20
				for len(data) > 0 {
					take := min(len(data), directChunk)
					nw, err := b.dst.Write(data[:take])
					b.count += int64(nw)
					if err != nil {
						return err
					}
					if nw != take {
						return io.ErrShortWrite
					}
					data = data[take:]
				}
				return nil
			}
			_, err := b.Write(data)
			return err
		}
	}
	rem := size
	for rem > 0 {
		avail := len(b.slab.buf) - b.n
		if avail == 0 {
			if err := b.Flush(); err != nil {
				return err
			}
			avail = len(b.slab.buf)
		}
		toRead := avail
		if rem < int64(toRead) {
			toRead = int(rem)
		}
		nr, rErr := src.ReadAt(b.slab.buf[b.n:b.n+toRead], off)
		if nr > 0 {
			b.n += nr
			b.count += int64(nr)
			off += int64(nr)
			rem -= int64(nr)
		}
		if rErr != nil {
			if rErr == io.EOF && rem == 0 {
				break
			}
			return rErr
		}
		if nr == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func (b *zipBufWriter) CopyFromReader(r io.Reader, size int64) error {
	rem := size
	for rem > 0 {
		avail := len(b.slab.buf) - b.n
		if avail == 0 {
			if err := b.Flush(); err != nil {
				return err
			}
			avail = len(b.slab.buf)
		}
		toRead := avail
		if rem < int64(toRead) {
			toRead = int(rem)
		}
		nr, rErr := r.Read(b.slab.buf[b.n : b.n+toRead])
		if nr > 0 {
			b.n += nr
			b.count += int64(nr)
			rem -= int64(nr)
		}
		if rErr != nil {
			if rErr == io.EOF && rem == 0 {
				break
			}
			return rErr
		}
		if nr == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

type zipCountSink struct {
	w     *zipBufWriter
	count int64
}

func (c *zipCountSink) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.count += int64(n)
	return n, err
}

func (c *zipCountSink) WriteString(s string) (int, error) {
	n, err := c.w.WriteString(s)
	c.count += int64(n)
	return n, err
}

type zipStreamEntryWriter struct {
	sw       *zipStreamWriter
	dirIdx   int
	liveFH   *kpzip.FileHeader
	raw      bool
	rawCount int64
	compSink zipCountSink
	comp     io.WriteCloser
	crc      hash.Hash32
	closed   bool
}

func (ew *zipStreamEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("zip: write to closed file")
	}
	if ew.raw {
		return ew.sw.bw.Write(p)
	}
	if ew.crc != nil {
		_, _ = ew.crc.Write(p)
	}
	n, err := ew.comp.Write(p)
	ew.rawCount += int64(n)
	return n, err
}

func (ew *zipStreamEntryWriter) close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	entry := &ew.sw.dir[ew.dirIdx]
	if ew.raw {
		if ew.liveFH != nil {
			entry.crc32 = ew.liveFH.CRC32
			entry.compressedSize64 = ew.liveFH.CompressedSize64
			entry.uncompressedSize64 = ew.liveFH.UncompressedSize64
			entry.flags = ew.liveFH.Flags
			entry.method = ew.liveFH.Method
			entry.readerVersion = ew.liveFH.ReaderVersion
		}
		if entry.flags&flagDataDescriptor != 0 {
			return writeZipDataDescriptor(ew.sw.bw, entry.crc32, entry.compressedSize64, entry.uncompressedSize64)
		}
		return nil
	}
	if ew.comp != nil {
		if err := ew.comp.Close(); err != nil {
			return err
		}
	}
	if ew.crc != nil {
		entry.crc32 = ew.crc.Sum32()
	}
	entry.compressedSize64 = uint64(ew.compSink.count)
	entry.uncompressedSize64 = uint64(ew.rawCount)
	if entry.compressedSize64 > zipUint32Max || entry.uncompressedSize64 > zipUint32Max {
		entry.readerVersion = zipVersion45
	}
	if entry.flags&flagDataDescriptor != 0 {
		return writeZipDataDescriptor(ew.sw.bw, entry.crc32, entry.compressedSize64, entry.uncompressedSize64)
	}
	return nil
}

type zipDirWriter struct{}

func (zipDirWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return 0, errors.New("zip: write to directory")
}

type zipStreamWriter struct {
	bw         *zipBufWriter
	level      int
	workers    int
	dirPtr     *[]zipDirEntry
	dir        []zipDirEntry
	arenaPtr   *[]byte
	extraArena []byte
	last       *zipStreamEntryWriter
	lastFH     *kpzip.FileHeader
	comment    string
	closed     bool
}

func newZipStreamWriter(dst io.Writer, level, workers int) *zipStreamWriter {
	bw := newZipBufWriter(dst)
	dirPtr := zipDirSlicePool.Get().(*[]zipDirEntry)
	arenaPtr := zipExtraArenaPool.Get().(*[]byte)
	return &zipStreamWriter{
		bw:         bw,
		level:      level,
		workers:    max(workers, 1),
		dirPtr:     dirPtr,
		dir:        (*dirPtr)[:0],
		arenaPtr:   arenaPtr,
		extraArena: (*arenaPtr)[:0],
	}
}

func (w *zipStreamWriter) SetComment(comment string) error {
	if len(comment) > zipUint16Max {
		return errors.New("zip: Writer.Comment too long")
	}
	w.comment = comment
	return nil
}

func (w *zipStreamWriter) releasePools() {
	if w.bw != nil {
		w.bw.release()
		w.bw = nil
	}
	if w.dirPtr != nil {
		clear(w.dir)
		if cap(w.dir) <= 1<<16 {
			*w.dirPtr = w.dir[:0]
			zipDirSlicePool.Put(w.dirPtr)
		}
		w.dirPtr = nil
		w.dir = nil
	}
	if w.arenaPtr != nil {
		if cap(w.extraArena) <= 4<<20 {
			*w.arenaPtr = w.extraArena[:0]
			zipExtraArenaPool.Put(w.arenaPtr)
		}
		w.arenaPtr = nil
		w.extraArena = nil
	}
}

func (w *zipStreamWriter) prepare(fh *kpzip.FileHeader) error {
	if w.last != nil && !w.last.closed {
		if err := w.last.close(); err != nil {
			return err
		}
	}
	w.last = nil
	if fh != nil && w.lastFH == fh {
		return errors.New("archive/zip: invalid duplicate FileHeader")
	}
	w.lastFH = fh
	return nil
}

func detectZipUTF8(s string) (valid, require bool) {
	for i := 0; i < len(s); {
		r, sz := utf8.DecodeRuneInString(s[i:])
		i += sz
		if r < 0x20 || r > 0x7d || r == 0x5c {
			if !utf8.ValidRune(r) || (r == utf8.RuneError && sz == 1) {
				return false, false
			}
			require = true
		}
	}
	return true, require
}

func timeToDosDateTime(t time.Time) (dosDate, dosTime uint16) {
	return uint16(t.Day() + int(t.Month())<<5 + (t.Year()-1980)<<9),
		uint16(t.Second()/2 + t.Minute()<<5 + t.Hour()<<11)
}

func (w *zipStreamWriter) openCompressor(method uint16, out io.Writer) (io.WriteCloser, error) {
	switch method {
	case MethodStore:
		return nopWriteCloser{out}, nil
	case MethodDeflate:
		fw, idx, err := acquireFlateWriter(out, w.level)
		if err != nil {
			return nil, err
		}
		return &pooledFlateWriteCloser{fw: fw, idx: idx}, nil
	case MethodZstd, MethodBZip2, MethodLZMA, MethodXZ:
		return newZipCodecWriter(out, method, w.level, w.workers)
	default:
		return nil, kpzip.ErrAlgorithm
	}
}

func appendExtraStripZip64(arena []byte, extra []byte) ([]byte, int, int) {
	if len(extra) == 0 {
		return arena, 0, 0
	}
	hasZip64 := false
	for cur := extra; len(cur) >= 4; {
		id := binary.LittleEndian.Uint16(cur[0:2])
		sz := int(binary.LittleEndian.Uint16(cur[2:4]))
		if 4+sz > len(cur) {
			break
		}
		if id == zip64ExtraID {
			hasZip64 = true
			break
		}
		cur = cur[4+sz:]
	}
	start := len(arena)
	if !hasZip64 {
		arena = append(arena, extra...)
		return arena, start, len(extra)
	}
	for cur := extra; len(cur) >= 4; {
		id := binary.LittleEndian.Uint16(cur[0:2])
		sz := int(binary.LittleEndian.Uint16(cur[2:4]))
		if 4+sz > len(cur) {
			arena = append(arena, cur...)
			break
		}
		if id != zip64ExtraID {
			arena = append(arena, cur[:4+sz]...)
		}
		cur = cur[4+sz:]
	}
	return arena, start, len(arena) - start
}

func writeZipLFH(bw *zipBufWriter, ent *zipDirEntry, extraSlice []byte) error {
	if len(ent.name) > zipUint16Max {
		return errors.New("zip: FileHeader.Name too long")
	}
	var z64Buf [20]byte
	z64Len := 0
	readerVersion := ent.readerVersion
	noDataDesc := ent.raw && (ent.flags&flagDataDescriptor) == 0
	if noDataDesc && (ent.compressedSize64 > zipUint32Max || ent.uncompressedSize64 > zipUint32Max) {
		readerVersion = max(readerVersion, zipVersion45)
		binary.LittleEndian.PutUint16(z64Buf[0:2], zip64ExtraID)
		binary.LittleEndian.PutUint16(z64Buf[2:4], 16)
		binary.LittleEndian.PutUint64(z64Buf[4:12], ent.uncompressedSize64)
		binary.LittleEndian.PutUint64(z64Buf[12:20], ent.compressedSize64)
		z64Len = 20
	}
	if len(extraSlice)+z64Len > zipUint16Max {
		return errors.New("zip: FileHeader.Extra too long")
	}

	var buf [zipFileHeaderLen]byte
	binary.LittleEndian.PutUint32(buf[0:4], zipFileHeaderSig)
	binary.LittleEndian.PutUint16(buf[4:6], readerVersion)
	binary.LittleEndian.PutUint16(buf[6:8], ent.flags)
	binary.LittleEndian.PutUint16(buf[8:10], ent.method)
	binary.LittleEndian.PutUint16(buf[10:12], ent.modifiedTime)
	binary.LittleEndian.PutUint16(buf[12:14], ent.modifiedDate)
	if noDataDesc {
		binary.LittleEndian.PutUint32(buf[14:18], ent.crc32)
		if z64Len > 0 {
			binary.LittleEndian.PutUint32(buf[18:22], zipUint32Max)
			binary.LittleEndian.PutUint32(buf[22:26], zipUint32Max)
		} else {
			binary.LittleEndian.PutUint32(buf[18:22], uint32(ent.compressedSize64))
			binary.LittleEndian.PutUint32(buf[22:26], uint32(ent.uncompressedSize64))
		}
	}
	binary.LittleEndian.PutUint16(buf[26:28], uint16(len(ent.name)))
	binary.LittleEndian.PutUint16(buf[28:30], uint16(len(extraSlice)+z64Len))
	if _, err := bw.Write(buf[:]); err != nil {
		return err
	}
	if _, err := bw.WriteString(ent.name); err != nil {
		return err
	}
	if len(extraSlice) > 0 {
		if _, err := bw.Write(extraSlice); err != nil {
			return err
		}
	}
	if z64Len > 0 {
		if _, err := bw.Write(z64Buf[:z64Len]); err != nil {
			return err
		}
	}
	return nil
}

func writeZipDataDescriptor(bw *zipBufWriter, crc uint32, compSize, uncompSize uint64) error {
	var buf [zipDataDesc64Len]byte
	binary.LittleEndian.PutUint32(buf[0:4], zipDataDescriptorSig)
	binary.LittleEndian.PutUint32(buf[4:8], crc)
	if compSize > zipUint32Max || uncompSize > zipUint32Max {
		binary.LittleEndian.PutUint64(buf[8:16], compSize)
		binary.LittleEndian.PutUint64(buf[16:24], uncompSize)
		_, err := bw.Write(buf[:zipDataDesc64Len])
		return err
	}
	binary.LittleEndian.PutUint32(buf[8:12], uint32(compSize))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(uncompSize))
	_, err := bw.Write(buf[:zipDataDescLen])
	return err
}

func (w *zipStreamWriter) CreateHeader(fh *kpzip.FileHeader) (io.Writer, error) {
	if err := w.prepare(fh); err != nil {
		return nil, err
	}
	utf8Valid1, utf8Req1 := detectZipUTF8(fh.Name)
	utf8Valid2, utf8Req2 := detectZipUTF8(fh.Comment)
	switch {
	case fh.NonUTF8:
		fh.Flags &^= flagUTF8
	case (utf8Req1 || utf8Req2) && (utf8Valid1 && utf8Valid2):
		fh.Flags |= flagUTF8
	}
	fh.CreatorVersion = (fh.CreatorVersion & 0xff00) | zipVersion20
	fh.ReaderVersion = zipVersion20

	extraStart := len(w.extraArena)
	if len(fh.Extra) > 0 {
		w.extraArena = append(w.extraArena, fh.Extra...)
	}
	if !fh.Modified.IsZero() {
		fh.ModifiedDate, fh.ModifiedTime = timeToDosDateTime(fh.Modified)
		var mbuf [9]byte
		binary.LittleEndian.PutUint16(mbuf[0:2], zipExtTimeExtraID)
		binary.LittleEndian.PutUint16(mbuf[2:4], 5)
		mbuf[4] = 1
		binary.LittleEndian.PutUint32(mbuf[5:9], uint32(fh.Modified.Unix()))
		w.extraArena = append(w.extraArena, mbuf[:]...)
	}
	extraLen := len(w.extraArena) - extraStart

	isDir := strings.HasSuffix(fh.Name, "/")
	flags := fh.Flags
	method := fh.Method
	if isDir {
		method = MethodStore
		flags &^= flagDataDescriptor
	} else {
		flags |= flagDataDescriptor
	}

	dirIdx := len(w.dir)
	w.dir = append(w.dir, zipDirEntry{
		creatorVersion: fh.CreatorVersion,
		readerVersion:  fh.ReaderVersion,
		flags:          flags,
		method:         method,
		modifiedTime:   fh.ModifiedTime,
		modifiedDate:   fh.ModifiedDate,
		externalAttrs:  fh.ExternalAttrs,
		offset:         uint64(w.bw.count),
		name:           fh.Name,
		comment:        fh.Comment,
		extraStart:     extraStart,
		extraLen:       extraLen,
	})
	if err := writeZipLFH(w.bw, &w.dir[dirIdx], w.extraArena[extraStart:extraStart+extraLen]); err != nil {
		return nil, err
	}
	if isDir {
		return zipDirWriter{}, nil
	}

	ew := &zipStreamEntryWriter{
		sw:     w,
		dirIdx: dirIdx,
		crc:    crc32.NewIEEE(),
	}
	ew.compSink = zipCountSink{w: w.bw}
	comp, err := w.openCompressor(method, &ew.compSink)
	if err != nil {
		return nil, err
	}
	ew.comp = comp
	w.last = ew
	return ew, nil
}

func (w *zipStreamWriter) CreateRaw(fh *kpzip.FileHeader) (io.Writer, error) {
	if err := w.prepare(fh); err != nil {
		return nil, err
	}
	var extraStart, extraLen int
	w.extraArena, extraStart, extraLen = appendExtraStripZip64(w.extraArena, fh.Extra)
	dirIdx := len(w.dir)
	w.dir = append(w.dir, zipDirEntry{
		creatorVersion:     fh.CreatorVersion,
		readerVersion:      fh.ReaderVersion,
		flags:              fh.Flags,
		method:             fh.Method,
		modifiedTime:       fh.ModifiedTime,
		modifiedDate:       fh.ModifiedDate,
		crc32:              fh.CRC32,
		compressedSize64:   fh.CompressedSize64,
		uncompressedSize64: fh.UncompressedSize64,
		externalAttrs:      fh.ExternalAttrs,
		offset:             uint64(w.bw.count),
		raw:                true,
		name:               fh.Name,
		comment:            fh.Comment,
		extraStart:         extraStart,
		extraLen:           extraLen,
	})
	if err := writeZipLFH(w.bw, &w.dir[dirIdx], w.extraArena[extraStart:extraStart+extraLen]); err != nil {
		return nil, err
	}
	if strings.HasSuffix(fh.Name, "/") {
		return zipDirWriter{}, nil
	}
	ew := &zipStreamEntryWriter{
		sw:     w,
		dirIdx: dirIdx,
		liveFH: fh,
		raw:    true,
	}
	w.last = ew
	return ew, nil
}

// copyRawFromReader writes an entire existing entry directly from src into the 1 MiB output buffer
// with zero per-entry heap allocations and zero intermediate copies.
func (w *zipStreamWriter) copyRawFromReader(
	zf *kpzip.File,
	cleanPath string,
	isDir bool,
	creatorVer uint16,
	flags uint16,
	extAttrs uint32,
	src io.ReaderAt,
	dataOff int64,
) error {
	if w.last != nil && !w.last.closed {
		if err := w.last.close(); err != nil {
			return err
		}
	}
	w.last = nil
	w.lastFH = nil

	var extraStart, extraLen int
	w.extraArena, extraStart, extraLen = appendExtraStripZip64(w.extraArena, zf.Extra)

	dirIdx := len(w.dir)
	w.dir = append(w.dir, zipDirEntry{
		creatorVersion:     creatorVer,
		readerVersion:      zf.ReaderVersion,
		flags:              flags,
		method:             zf.Method,
		modifiedTime:       zf.ModifiedTime,
		modifiedDate:       zf.ModifiedDate,
		crc32:              zf.CRC32,
		compressedSize64:   zf.CompressedSize64,
		uncompressedSize64: zf.UncompressedSize64,
		externalAttrs:      extAttrs,
		offset:             uint64(w.bw.count),
		raw:                true,
		name:               cleanPath,
		comment:            zf.Comment,
		extraStart:         extraStart,
		extraLen:           extraLen,
	})
	ent := &w.dir[dirIdx]
	if err := writeZipLFH(w.bw, ent, w.extraArena[extraStart:extraStart+extraLen]); err != nil {
		return err
	}
	if !isDir && ent.compressedSize64 > 0 {
		if src != nil && dataOff >= 0 {
			if err := w.bw.ReadFromAt(src, dataOff, int64(ent.compressedSize64)); err != nil {
				return err
			}
		} else {
			rawR, err := zf.OpenRaw()
			if err != nil {
				return err
			}
			if err := w.bw.CopyFromReader(rawR, int64(ent.compressedSize64)); err != nil {
				return err
			}
		}
	}
	if !isDir && ent.flags&flagDataDescriptor != 0 {
		return writeZipDataDescriptor(w.bw, ent.crc32, ent.compressedSize64, ent.uncompressedSize64)
	}
	return nil
}

func (w *zipStreamWriter) Close() error {
	if w.last != nil && !w.last.closed {
		if err := w.last.close(); err != nil {
			w.releasePools()
			return err
		}
		w.last = nil
	}
	if w.closed {
		return errors.New("zip: writer closed twice")
	}
	w.closed = true
	defer w.releasePools()

	cdStart := w.bw.count
	usedZip64 := false
	var z64Buf [28]byte
	var cdBuf [zipDirHeaderLen]byte

	for i := range w.dir {
		h := &w.dir[i]
		readerVersion := h.readerVersion
		z64Len := 0
		if h.compressedSize64 >= zipUint32Max || h.uncompressedSize64 >= zipUint32Max || h.offset >= zipUint32Max {
			usedZip64 = true
			readerVersion = max(readerVersion, zipVersion45)
			pos := 4
			if h.uncompressedSize64 >= zipUint32Max {
				binary.LittleEndian.PutUint64(z64Buf[pos:pos+8], h.uncompressedSize64)
				pos += 8
			}
			if h.compressedSize64 >= zipUint32Max {
				binary.LittleEndian.PutUint64(z64Buf[pos:pos+8], h.compressedSize64)
				pos += 8
			}
			if h.offset >= zipUint32Max {
				binary.LittleEndian.PutUint64(z64Buf[pos:pos+8], h.offset)
				pos += 8
			}
			binary.LittleEndian.PutUint16(z64Buf[0:2], zip64ExtraID)
			binary.LittleEndian.PutUint16(z64Buf[2:4], uint16(pos-4))
			z64Len = pos
		}

		extraLen := h.extraLen + z64Len
		if extraLen > zipUint16Max {
			return errors.New("zip: central directory extra too long")
		}

		binary.LittleEndian.PutUint32(cdBuf[0:4], zipDirHeaderSig)
		binary.LittleEndian.PutUint16(cdBuf[4:6], h.creatorVersion)
		binary.LittleEndian.PutUint16(cdBuf[6:8], readerVersion)
		binary.LittleEndian.PutUint16(cdBuf[8:10], h.flags)
		binary.LittleEndian.PutUint16(cdBuf[10:12], h.method)
		binary.LittleEndian.PutUint16(cdBuf[12:14], h.modifiedTime)
		binary.LittleEndian.PutUint16(cdBuf[14:16], h.modifiedDate)
		binary.LittleEndian.PutUint32(cdBuf[16:20], h.crc32)
		binary.LittleEndian.PutUint32(cdBuf[20:24], uint32(min(h.compressedSize64, zipUint32Max)))
		binary.LittleEndian.PutUint32(cdBuf[24:28], uint32(min(h.uncompressedSize64, zipUint32Max)))
		binary.LittleEndian.PutUint16(cdBuf[28:30], uint16(len(h.name)))
		binary.LittleEndian.PutUint16(cdBuf[30:32], uint16(extraLen))
		binary.LittleEndian.PutUint16(cdBuf[32:34], uint16(len(h.comment)))
		binary.LittleEndian.PutUint16(cdBuf[34:36], 0)
		binary.LittleEndian.PutUint16(cdBuf[36:38], 0)
		binary.LittleEndian.PutUint32(cdBuf[38:42], h.externalAttrs)
		binary.LittleEndian.PutUint32(cdBuf[42:46], uint32(min(h.offset, zipUint32Max)))

		if _, err := w.bw.Write(cdBuf[:]); err != nil {
			return err
		}
		if _, err := w.bw.WriteString(h.name); err != nil {
			return err
		}
		if h.extraLen > 0 {
			if _, err := w.bw.Write(w.extraArena[h.extraStart : h.extraStart+h.extraLen]); err != nil {
				return err
			}
		}
		if z64Len > 0 {
			if _, err := w.bw.Write(z64Buf[:z64Len]); err != nil {
				return err
			}
		}
		if _, err := w.bw.WriteString(h.comment); err != nil {
			return err
		}
	}

	cdEnd := w.bw.count
	records := uint64(len(w.dir))
	cdSize := uint64(cdEnd - cdStart)
	cdOffset := uint64(cdStart)

	if usedZip64 || records >= zipUint16Max || cdSize >= zipUint32Max || cdOffset >= zipUint32Max {
		var z64End [zipDir64EndLen + zipDir64LocLen]byte
		binary.LittleEndian.PutUint32(z64End[0:4], zipDir64EndSig)
		binary.LittleEndian.PutUint64(z64End[4:12], zipDir64EndLen-12)
		binary.LittleEndian.PutUint16(z64End[12:14], zipVersion45)
		binary.LittleEndian.PutUint16(z64End[14:16], zipVersion45)
		binary.LittleEndian.PutUint32(z64End[16:20], 0)
		binary.LittleEndian.PutUint32(z64End[20:24], 0)
		binary.LittleEndian.PutUint64(z64End[24:32], records)
		binary.LittleEndian.PutUint64(z64End[32:40], records)
		binary.LittleEndian.PutUint64(z64End[40:48], cdSize)
		binary.LittleEndian.PutUint64(z64End[48:56], cdOffset)

		binary.LittleEndian.PutUint32(z64End[56:60], zipDir64LocSig)
		binary.LittleEndian.PutUint32(z64End[60:64], 0)
		binary.LittleEndian.PutUint64(z64End[64:72], uint64(cdEnd))
		binary.LittleEndian.PutUint32(z64End[72:76], 1)

		if _, err := w.bw.Write(z64End[:]); err != nil {
			return err
		}
	}

	var eocd [zipDirEndLen]byte
	binary.LittleEndian.PutUint32(eocd[0:4], zipDirEndSig)
	binary.LittleEndian.PutUint16(eocd[8:10], uint16(min(zipUint16Max, records)))
	binary.LittleEndian.PutUint16(eocd[10:12], uint16(min(zipUint16Max, records)))
	binary.LittleEndian.PutUint32(eocd[12:16], uint32(min(zipUint32Max, cdSize)))
	binary.LittleEndian.PutUint32(eocd[16:20], uint32(min(zipUint32Max, cdOffset)))
	binary.LittleEndian.PutUint16(eocd[20:22], uint16(len(w.comment)))
	if _, err := w.bw.Write(eocd[:]); err != nil {
		return err
	}
	if _, err := w.bw.WriteString(w.comment); err != nil {
		return err
	}
	return w.bw.Flush()
}
