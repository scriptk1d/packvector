// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package cab implements a pure-Go Microsoft Cabinet (.cab) VFS container driver
// supporting uncompressed (NONE) and MSZIP (Deflate with 32 KiB sliding dictionary) folders.
package cab

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/flate"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	cabFlagPrevCabinet uint16 = 0x0001
	cabFlagNextCabinet uint16 = 0x0002
	cabFlagReserve     uint16 = 0x0004

	compMask  uint16 = 0x000f
	compNone  uint16 = 0x0000
	compMSZIP uint16 = 0x0001
	compQuant uint16 = 0x0002
	compLZX   uint16 = 0x0003

	attribUTF8 uint16 = 0x0080

	maxCabFolders       = 65535
	maxCabFiles         = 65535
	maxFolderCacheBytes = 64 << 20
)

var cabMagic = []byte{'M', 'S', 'C', 'F'}

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only probing, browsing, searching, auditing, and extraction for Microsoft CAB archives.
type Driver struct{}

func (Driver) ID() string { return "cab" }

func (Driver) Extensions() []string { return []string{".cab"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 36 && bytes.Equal(p.Header[0:4], cabMagic) {
		return 100
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".cab") {
		return 30
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "cab",
		MinLevel:     0,
		MaxLevel:     9,
		DefaultLevel: 6,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newCABWriter(ctx, w, opts)
}

type cabFolder struct {
	dataOffset uint32
	numBlocks  uint16
	compType   uint16
	compRaw    uint16
}

type cabFileLoc struct {
	folderIdx uint16
	folderOff uint32
	size      uint32
}

type cabReader struct {
	r           io.ReaderAt
	size        int64
	cbCFData    int
	folders     []cabFolder
	entries     []vfs.Entry
	locs        []cabFileLoc
	cacheMu     sync.Mutex
	cachedIdx   int
	cachedBuf   []byte
	cachedArena *cabArena
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size < 36 {
		return nil, vfs.ErrCorruptArchive
	}
	var hdr [36]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:4], cabMagic) {
		return nil, vfs.ErrCorruptArchive
	}

	coffFiles := int64(binary.LittleEndian.Uint32(hdr[16:20]))
	cFolders := int(binary.LittleEndian.Uint16(hdr[26:28]))
	cFiles := int(binary.LittleEndian.Uint16(hdr[28:30]))
	flags := binary.LittleEndian.Uint16(hdr[30:32])

	if cFolders > maxCabFolders || cFiles > maxCabFiles || coffFiles >= opts.Size {
		return nil, vfs.ErrCorruptArchive
	}

	pos := int64(36)
	var cbCFFolder, cbCFData int
	if flags&cabFlagReserve != 0 {
		var res [4]byte
		if _, err := r.ReadAt(res[:], pos); err != nil {
			return nil, vfs.ErrCorruptArchive
		}
		cbCFHeader := int(binary.LittleEndian.Uint16(res[0:2]))
		cbCFFolder = int(res[2])
		cbCFData = int(res[3])
		pos += 4 + int64(cbCFHeader)
	}
	if flags&cabFlagPrevCabinet != 0 {
		for range 2 {
			next, err := skipNullString(r, pos, opts.Size)
			if err != nil {
				return nil, err
			}
			pos = next
		}
	}
	if flags&cabFlagNextCabinet != 0 {
		for range 2 {
			next, err := skipNullString(r, pos, opts.Size)
			if err != nil {
				return nil, err
			}
			pos = next
		}
	}

	// Parse CFFOLDER table.
	folderStride := int64(8 + cbCFFolder)
	if pos+int64(cFolders)*folderStride > opts.Size {
		return nil, vfs.ErrCorruptArchive
	}
	folders := make([]cabFolder, cFolders)
	if cFolders > 0 {
		var fBuf [8]byte
		for i := range cFolders {
			if _, err := r.ReadAt(fBuf[:], pos); err != nil {
				return nil, err
			}
			compRaw := binary.LittleEndian.Uint16(fBuf[6:8])
			folders[i] = cabFolder{
				dataOffset: binary.LittleEndian.Uint32(fBuf[0:4]),
				numBlocks:  binary.LittleEndian.Uint16(fBuf[4:6]),
				compType:   compRaw & compMask,
				compRaw:    compRaw,
			}
			pos += folderStride
		}
	}

	// Parse CFFILE table starting at coffFiles using a buffered lookahead reader.
	entries := make([]vfs.Entry, 0, cFiles)
	locs := make([]cabFileLoc, 0, cFiles)
	lrBuf := vfs.GetSmallBuf()
	defer vfs.PutSmallBuf(lrBuf)
	lr := cabLookahead{
		r:     r,
		off:   coffFiles,
		limit: opts.Size,
		buf:   lrBuf,
	}
	for i := range cFiles {
		feBuf, ok, err := lr.peekSlice(16)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		cbFile := binary.LittleEndian.Uint32(feBuf[0:4])
		uoffFolder := binary.LittleEndian.Uint32(feBuf[4:8])
		iFolder := binary.LittleEndian.Uint16(feBuf[8:10])
		dosDate := binary.LittleEndian.Uint16(feBuf[10:12])
		dosTime := binary.LittleEndian.Uint16(feBuf[12:14])
		attribs := binary.LittleEndian.Uint16(feBuf[14:16])
		lr.consume(16)

		nameBytes, err := lr.readCString()
		if err != nil {
			return nil, err
		}

		cleanPath := strings.TrimPrefix(strings.ReplaceAll(string(nameBytes), "\\", "/"), "/")
		if cleanPath == "" {
			continue
		}

		method := "CAB/Store"
		var eFlags vfs.EntryFlags
		eFlags |= vfs.EntryFlagSolid
		if iFolder >= 0xfffd {
			method = "CAB/Spanned"
			eFlags |= vfs.EntryFlagMultiVolume
		} else if int(iFolder) < len(folders) {
			switch folders[iFolder].compType {
			case compMSZIP:
				method = "CAB/MSZIP"
			case compLZX:
				method = "CAB/LZX"
			case compQuant:
				method = "CAB/Quantum"
			}
		}

		if attribs&attribUTF8 != 0 {
			eFlags |= vfs.EntryFlagRawUTF8
		}
		if vfs.LooksLikeNestedArchive(cleanPath) {
			eFlags |= vfs.EntryFlagNestedHint
		}

		perm := fs.FileMode(0o644)
		if attribs&0x01 != 0 {
			perm = 0o444
		}

		id := vfs.EntryID(len(entries))
		entries = append(entries, vfs.Entry{
			ID:               id,
			StreamID:         int32(iFolder),
			RawName:          nameBytes,
			Path:             cleanPath,
			UncompressedSize: int64(cbFile),
			CompressedSize:   -1,
			PhysicalOffset:   int64(uoffFolder),
			Mode:             perm,
			ModTime:          dosDateTime(dosDate, dosTime),
			Method:           method,
			Flags:            eFlags,
		})
		locs = append(locs, cabFileLoc{
			folderIdx: iFolder,
			folderOff: uoffFolder,
			size:      cbFile,
		})
		if opts.OnEntryIndexed != nil && i&255 == 0 {
			opts.OnEntryIndexed(len(entries))
		}
	}

	return &cabReader{
		r:         r,
		size:      opts.Size,
		cbCFData:  cbCFData,
		folders:   folders,
		entries:   entries,
		locs:      locs,
		cachedIdx: -1,
	}, nil
}

type cabLookahead struct {
	r     io.ReaderAt
	off   int64
	limit int64
	buf   []byte
	pos   int
	end   int
	eof   bool
}

func (l *cabLookahead) fill() error {
	if l.eof || l.off >= l.limit {
		l.eof = true
		return nil
	}
	rem := l.end - l.pos
	if rem > 0 && l.pos > 0 {
		copy(l.buf[:rem], l.buf[l.pos:l.end])
	}
	l.pos = 0
	l.end = rem
	avail := len(l.buf) - l.end
	if int64(avail) > l.limit-l.off {
		avail = int(l.limit - l.off)
	}
	if avail <= 0 {
		l.eof = true
		return nil
	}
	n, err := l.r.ReadAt(l.buf[l.end:l.end+avail], l.off)
	l.end += n
	l.off += int64(n)
	if n == 0 && err != nil && err != io.EOF {
		return err
	}
	if l.off >= l.limit || (err == io.EOF && n == 0) {
		l.eof = true
	}
	return nil
}

func (l *cabLookahead) peekSlice(need int) ([]byte, bool, error) {
	for l.end-l.pos < need {
		if l.eof || l.off >= l.limit {
			return nil, false, nil
		}
		if err := l.fill(); err != nil {
			return nil, false, err
		}
	}
	return l.buf[l.pos : l.pos+need], true, nil
}

func (l *cabLookahead) consume(n int) {
	l.pos += n
}

func (l *cabLookahead) readInto(dst []byte) error {
	copied := 0
	for copied < len(dst) {
		if l.pos < l.end {
			take := min(len(dst)-copied, l.end-l.pos)
			copy(dst[copied:], l.buf[l.pos:l.pos+take])
			l.pos += take
			copied += take
			continue
		}
		if l.eof || l.off >= l.limit {
			return vfs.ErrCorruptArchive
		}
		if len(dst)-copied >= len(l.buf) {
			want := len(dst) - copied
			if int64(want) > l.limit-l.off {
				return vfs.ErrCorruptArchive
			}
			n, err := readFullAt(l.r, dst[copied:], l.off)
			l.off += int64(n)
			copied += n
			if err != nil {
				return err
			}
			continue
		}
		if err := l.fill(); err != nil {
			return err
		}
		if l.pos == l.end {
			return vfs.ErrCorruptArchive
		}
	}
	return nil
}

func (l *cabLookahead) readCString() ([]byte, error) {
	for {
		if idx := bytes.IndexByte(l.buf[l.pos:l.end], 0); idx >= 0 {
			if idx > 512 {
				return nil, vfs.ErrCorruptArchive
			}
			out := bytes.Clone(l.buf[l.pos : l.pos+idx])
			l.pos += idx + 1
			return out, nil
		}
		if l.end-l.pos >= 512 || l.eof || l.off >= l.limit {
			return nil, vfs.ErrCorruptArchive
		}
		if err := l.fill(); err != nil {
			return nil, err
		}
		if l.pos == l.end {
			return nil, vfs.ErrCorruptArchive
		}
	}
}

func readFullAt(r io.ReaderAt, dst []byte, off int64) (int, error) {
	read := 0
	for read < len(dst) {
		n, err := r.ReadAt(dst[read:], off+int64(read))
		read += n
		if err != nil {
			if err == io.EOF && read == len(dst) {
				return read, nil
			}
			return read, err
		}
		if n == 0 {
			return read, io.ErrUnexpectedEOF
		}
	}
	return read, nil
}

func skipNullString(r io.ReaderAt, off, limit int64) (int64, error) {
	_, next, err := readNullString(r, off, limit)
	return next, err
}

func readNullString(r io.ReaderAt, off, limit int64) ([]byte, int64, error) {
	if off < 0 || off >= limit {
		return nil, off, vfs.ErrCorruptArchive
	}
	var stackBuf [512]byte
	maxRead := int(min(int64(len(stackBuf)), limit-off))
	n, err := r.ReadAt(stackBuf[:maxRead], off)
	if n == 0 && err != nil {
		return nil, off, vfs.ErrCorruptArchive
	}
	idx := bytes.IndexByte(stackBuf[:n], 0)
	if idx < 0 {
		return nil, off, vfs.ErrCorruptArchive
	}
	return bytes.Clone(stackBuf[:idx]), off + int64(idx+1), nil
}

func dosDateTime(d, t uint16) time.Time {
	year := int((d>>9)&0x7f) + 1980
	month := time.Month((d >> 5) & 0x0f)
	day := int(d & 0x1f)
	hour := int((t >> 11) & 0x1f)
	minute := int((t >> 5) & 0x3f)
	sec := int((t & 0x1f) * 2)
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, sec, 0, time.UTC)
}

const cabMaxPooledArena = 32 << 20

type cabBlockSpan struct {
	rawOff    int
	rawLen    int
	outOff    int
	uncompLen int
}

type cabArena struct {
	raw    []byte
	out    []byte
	blocks []cabBlockSpan
	inBuf  []byte
}

var cabArenaPool = sync.Pool{
	New: func() any {
		return &cabArena{
			inBuf: make([]byte, 256<<10),
		}
	},
}

func getCABArena() *cabArena {
	a := cabArenaPool.Get().(*cabArena)
	a.raw = a.raw[:0]
	a.out = a.out[:0]
	a.blocks = a.blocks[:0]
	if cap(a.inBuf) < (256 << 10) {
		a.inBuf = make([]byte, 256<<10)
	}
	return a
}

func putCABArena(a *cabArena) {
	if a == nil {
		return
	}
	if cap(a.raw) > cabMaxPooledArena {
		a.raw = nil
	}
	if cap(a.out) > cabMaxPooledArena {
		a.out = nil
	}
	if cap(a.blocks) > 65536 {
		a.blocks = nil
	}
	cabArenaPool.Put(a)
}

type cabFlateDec struct {
	fr io.ReadCloser
	br bytes.Reader
}

var cabFlateReaderPool = sync.Pool{
	New: func() any {
		return &cabFlateDec{
			fr: flate.NewReader(bytes.NewReader(nil)),
		}
	},
}

func getCABFlateDec() *cabFlateDec {
	return cabFlateReaderPool.Get().(*cabFlateDec)
}

func putCABFlateDec(d *cabFlateDec) {
	if d == nil {
		return
	}
	d.br.Reset(nil)
	cabFlateReaderPool.Put(d)
}

func decodeMSZIPBlockWith(d *cabFlateDec, rawPayload, dst, dict []byte) error {
	d.br.Reset(rawPayload)
	if err := d.fr.(flate.Resetter).Reset(&d.br, dict); err != nil {
		return err
	}
	n := 0
	for n < len(dst) {
		k, err := d.fr.Read(dst[n:])
		n += k
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
	}
	return nil
}

func (cr *cabReader) decompressFolderInto(folderIdx int, arena *cabArena) ([]byte, error) {
	if folderIdx >= 0xfffd {
		return nil, vfs.ErrMissingVolume
	}
	if folderIdx < 0 || folderIdx >= len(cr.folders) {
		return nil, fmt.Errorf("cab: folder index %d out of range", folderIdx)
	}

	folder := cr.folders[folderIdx]
	switch folder.compType {
	case compNone, compMSZIP, compQuant, compLZX:
	default:
		return nil, fmt.Errorf("cab: unsupported folder compression type %d", folder.compType)
	}

	numBlocks := int(folder.numBlocks)
	if numBlocks == 0 {
		return arena.out[:0], nil
	}

	// Upper-bound raw span for single-folder or contiguous multi-folder CABs.
	spanEst := cr.size - int64(folder.dataOffset)
	if folderIdx+1 < len(cr.folders) && cr.folders[folderIdx+1].dataOffset > folder.dataOffset {
		spanEst = int64(cr.folders[folderIdx+1].dataOffset - folder.dataOffset)
	}
	if spanEst > 0 && spanEst <= cabMaxPooledArena && cap(arena.raw) < int(spanEst) {
		arena.raw = make([]byte, 0, int(spanEst))
	}
	if cap(arena.blocks) < numBlocks {
		arena.blocks = make([]cabBlockSpan, 0, numBlocks)
	} else {
		arena.blocks = arena.blocks[:0]
	}

	lr := cabLookahead{
		r:     cr.r,
		off:   int64(folder.dataOffset),
		limit: cr.size,
		buf:   arena.inBuf,
	}
	hdrSize := 8 + cr.cbCFData
	totalUncomp := 0
	rawLen := 0
	outLen := 0

	for range numBlocks {
		dh, ok, err := lr.peekSlice(hdrSize)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, vfs.ErrCorruptArchive
		}
		cbData := int(binary.LittleEndian.Uint16(dh[4:6]))
		cbUncomp := int(binary.LittleEndian.Uint16(dh[6:8]))
		lr.consume(hdrSize)

		if cbData > 0 && cbUncomp == 0 {
			// Skip zero-uncompressed block payload.
			skip := cbData
			for skip > 0 {
				chunk, ok2, err2 := lr.peekSlice(min(skip, len(arena.inBuf)))
				if err2 != nil {
					return nil, err2
				}
				if !ok2 || len(chunk) == 0 {
					return nil, vfs.ErrCorruptArchive
				}
				lr.consume(len(chunk))
				skip -= len(chunk)
			}
			continue
		}
		if cbUncomp == 0 {
			continue
		}

		switch folder.compType {
		case compNone:
			take := min(cbData, cbUncomp)
			need := outLen + take
			if cap(arena.out) < need {
				newCap := max(need, cap(arena.out)*2)
				grown := make([]byte, need, newCap)
				copy(grown, arena.out[:outLen])
				arena.out = grown
			} else {
				arena.out = arena.out[:need]
			}
			if err := lr.readInto(arena.out[outLen:need]); err != nil {
				return nil, err
			}
			if cbData > take {
				extra := cbData - take
				for extra > 0 {
					chunk, ok2, err2 := lr.peekSlice(min(extra, len(arena.inBuf)))
					if err2 != nil || !ok2 {
						return nil, vfs.ErrCorruptArchive
					}
					lr.consume(len(chunk))
					extra -= len(chunk)
				}
			}
			outLen = need
			totalUncomp += cbUncomp

		case compMSZIP:
			if cbData < 2 {
				return nil, fmt.Errorf("cab/mszip: missing CK block signature")
			}
			needRaw := rawLen + cbData
			if cap(arena.raw) < needRaw {
				newCap := max(needRaw, max(cap(arena.raw)*2, 64<<10))
				grown := make([]byte, needRaw, newCap)
				copy(grown, arena.raw[:rawLen])
				arena.raw = grown
			} else {
				arena.raw = arena.raw[:needRaw]
			}
			if err := lr.readInto(arena.raw[rawLen:needRaw]); err != nil {
				return nil, err
			}
			if arena.raw[rawLen] != 'C' || arena.raw[rawLen+1] != 'K' {
				return nil, fmt.Errorf("cab/mszip: missing CK block signature")
			}
			arena.blocks = append(arena.blocks, cabBlockSpan{
				rawOff:    rawLen + 2,
				rawLen:    cbData - 2,
				outOff:    totalUncomp,
				uncompLen: cbUncomp,
			})
			rawLen = needRaw
			totalUncomp += cbUncomp

		case compQuant, compLZX:
			needRaw := rawLen + cbData
			if cap(arena.raw) < needRaw {
				newCap := max(needRaw, max(cap(arena.raw)*2, 64<<10))
				grown := make([]byte, needRaw, newCap)
				copy(grown, arena.raw[:rawLen])
				arena.raw = grown
			} else {
				arena.raw = arena.raw[:needRaw]
			}
			if err := lr.readInto(arena.raw[rawLen:needRaw]); err != nil {
				return nil, err
			}
			rawLen = needRaw
			totalUncomp += cbUncomp
		}
	}

	if folder.compType == compNone {
		return arena.out[:outLen], nil
	}
	if folder.compType == compLZX {
		winBits := int((folder.compRaw >> 8) & 0x1f)
		return decompressCABLZXFolder(arena.raw[:rawLen], totalUncomp, winBits)
	}
	if folder.compType == compQuant {
		winBits := int((folder.compRaw >> 8) & 0x1f)
		return decompressCABQuantumFolder(arena.raw[:rawLen], totalUncomp, winBits)
	}

	// compMSZIP: pre-size exact output slice once.
	if cap(arena.out) < totalUncomp {
		arena.out = make([]byte, totalUncomp)
	} else {
		arena.out = arena.out[:totalUncomp]
	}
	out := arena.out[:totalUncomp]
	raw := arena.raw[:rawLen]
	blocks := arena.blocks

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}

	failIdx := -1
	if workers > 1 && len(blocks) >= 2 {
		workerCount := min(workers, len(blocks))
		var next atomic.Int64
		var failMu sync.Mutex
		var wg sync.WaitGroup
		wg.Add(workerCount)
		for range workerCount {
			go func() {
				defer wg.Done()
				dec := getCABFlateDec()
				defer putCABFlateDec(dec)
				for {
					i := int(next.Add(1) - 1)
					if i >= len(blocks) {
						return
					}
					blk := blocks[i]
					err := decodeMSZIPBlockWith(
						dec,
						raw[blk.rawOff:blk.rawOff+blk.rawLen],
						out[blk.outOff:blk.outOff+blk.uncompLen],
						nil,
					)
					if err != nil {
						failMu.Lock()
						if failIdx < 0 || i < failIdx {
							failIdx = i
						}
						failMu.Unlock()
					}
				}
			}()
		}
		wg.Wait()
	} else {
		failIdx = 0
	}

	// Single-thread decode or fallback for cross-block preset dictionary dependencies (level >= 7 / makecab).
	if failIdx >= 0 {
		dec := getCABFlateDec()
		defer putCABFlateDec(dec)
		var prevDict []byte
		if failIdx > 0 {
			prevBlk := blocks[failIdx-1]
			start := prevBlk.outOff
			end := start + prevBlk.uncompLen
			if end-start > 32768 {
				start = end - 32768
			}
			prevDict = out[start:end]
		}
		for i := failIdx; i < len(blocks); i++ {
			blk := blocks[i]
			dst := out[blk.outOff : blk.outOff+blk.uncompLen]
			if err := decodeMSZIPBlockWith(dec, raw[blk.rawOff:blk.rawOff+blk.rawLen], dst, prevDict); err != nil {
				return nil, err
			}
			if len(dst) > 32768 {
				prevDict = dst[len(dst)-32768:]
			} else {
				prevDict = dst
			}
		}
	}

	return out, nil
}

func (cr *cabReader) decompressFolder(folderIdx int) ([]byte, error) {
	if folderIdx >= 0xfffd {
		return nil, vfs.ErrMissingVolume
	}
	if folderIdx < 0 || folderIdx >= len(cr.folders) {
		return nil, fmt.Errorf("cab: folder index %d out of range", folderIdx)
	}

	cr.cacheMu.Lock()
	if cr.cachedIdx == folderIdx && cr.cachedBuf != nil {
		buf := cr.cachedBuf
		cr.cacheMu.Unlock()
		return buf, nil
	}
	cr.cacheMu.Unlock()

	arena := getCABArena()
	res, err := cr.decompressFolderInto(folderIdx, arena)
	if err != nil {
		putCABArena(arena)
		return nil, err
	}

	cr.cacheMu.Lock()
	if cr.cachedIdx == folderIdx && cr.cachedBuf != nil {
		cached := cr.cachedBuf
		cr.cacheMu.Unlock()
		putCABArena(arena)
		return cached, nil
	}
	oldArena := cr.cachedArena
	cr.cachedIdx = folderIdx
	if len(res) <= maxFolderCacheBytes {
		cr.cachedBuf = res
		cr.cachedArena = arena
		cr.cacheMu.Unlock()
		if oldArena != nil {
			putCABArena(oldArena)
		}
		return res, nil
	}
	cr.cacheMu.Unlock()
	if oldArena != nil {
		putCABArena(oldArena)
	}
	// Large folder exceeding cache threshold: return independent slice and recycle arena.
	cloned := append([]byte(nil), res...)
	putCABArena(arena)
	return cloned, nil
}

func (cr *cabReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "cab",
		Topology:        vfs.TopologySolidStream,
		SupportsFastIdx: true,
	}
}

func (cr *cabReader) Comment() string { return "" }

func (cr *cabReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(cr, name)
}

func (cr *cabReader) Entries() []vfs.Entry { return cr.entries }

func (cr *cabReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(cr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	loc := cr.locs[id]
	folderData, err := cr.decompressFolder(int(loc.folderIdx))
	if err != nil {
		return nil, err
	}
	start := int64(loc.folderOff)
	end := start + int64(loc.size)
	if start < 0 || end > int64(len(folderData)) {
		return nil, vfs.ErrCorruptArchive
	}
	return io.NopCloser(bytes.NewReader(folderData[start:end])), nil
}

type bufferedEntrySink interface {
	ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error
}

func (cr *cabReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(cr.entries))
		for i := range cr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}

	var folderOrder []uint16
	var singleFolderIDs []vfs.EntryID
	var byFolder map[uint16][]vfs.EntryID
	if len(cr.folders) <= 1 {
		singleFolderIDs = make([]vfs.EntryID, 0, len(targets))
		for _, id := range targets {
			if int(id) >= len(cr.entries) {
				continue
			}
			fIdx := cr.locs[id].folderIdx
			if len(folderOrder) == 0 {
				folderOrder = []uint16{fIdx}
			} else if folderOrder[0] != fIdx {
				// Fallback if corrupt/multi-folder entries appear.
				byFolder = map[uint16][]vfs.EntryID{folderOrder[0]: singleFolderIDs}
				folderOrder = append(folderOrder, fIdx)
				byFolder[fIdx] = []vfs.EntryID{id}
				singleFolderIDs = nil
				continue
			}
			if byFolder == nil {
				singleFolderIDs = append(singleFolderIDs, id)
			} else {
				byFolder[fIdx] = append(byFolder[fIdx], id)
			}
		}
	} else {
		byFolder = make(map[uint16][]vfs.EntryID, len(cr.folders))
		for _, id := range targets {
			if int(id) >= len(cr.entries) {
				continue
			}
			fIdx := cr.locs[id].folderIdx
			if _, seen := byFolder[fIdx]; !seen {
				folderOrder = append(folderOrder, fIdx)
			}
			byFolder[fIdx] = append(byFolder[fIdx], id)
		}
	}

	bsink, hasBufSink := sink.(bufferedEntrySink)
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}

	for _, fIdx := range folderOrder {
		if err := ctx.Err(); err != nil {
			return err
		}
		var ids []vfs.EntryID
		if byFolder == nil {
			ids = singleFolderIDs
		} else {
			ids = byFolder[fIdx]
		}
		if len(ids) == 0 {
			continue
		}

		cr.cacheMu.Lock()
		var folderData []byte
		var tempArena *cabArena
		if cr.cachedIdx == int(fIdx) && cr.cachedBuf != nil {
			folderData = cr.cachedBuf
			cr.cacheMu.Unlock()
		} else {
			cr.cacheMu.Unlock()
			tempArena = getCABArena()
			var err error
			folderData, err = cr.decompressFolderInto(int(fIdx), tempArena)
			if err != nil {
				putCABArena(tempArena)
				return err
			}
		}

		if sink.ThreadSafe() && workers > 1 && len(ids) > 1 {
			runCtx, cancel := context.WithCancelCause(ctx)
			workerCount := min(workers, len(ids))
			var next atomic.Int64
			var errOnce sync.Once
			var firstErr error
			recordErr := func(err error) {
				errOnce.Do(func() {
					firstErr = err
					cancel(err)
				})
			}
			var wg sync.WaitGroup
			wg.Add(workerCount)
			for range workerCount {
				go func() {
					defer wg.Done()
					var br bytes.Reader
					for {
						if runCtx.Err() != nil {
							return
						}
						i := int(next.Add(1) - 1)
						if i >= len(ids) {
							return
						}
						id := ids[i]
						loc := cr.locs[id]
						start := int64(loc.folderOff)
						end := start + int64(loc.size)
						if start < 0 || end > int64(len(folderData)) {
							recordErr(vfs.ErrCorruptArchive)
							return
						}
						e := &cr.entries[id]
						payload := folderData[start:end]
						if hasBufSink {
							if err := bsink.ConsumeBufferedEntry(runCtx, e, payload); err != nil {
								recordErr(err)
								return
							}
						} else {
							br.Reset(payload)
							if err := sink.ConsumeEntry(runCtx, e, &br); err != nil {
								recordErr(err)
								return
							}
						}
					}
				}()
			}
			wg.Wait()
			cancel(nil)
			if tempArena != nil {
				putCABArena(tempArena)
			}
			if firstErr != nil {
				return firstErr
			}
			continue
		}

		var br bytes.Reader
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				if tempArena != nil {
					putCABArena(tempArena)
				}
				return err
			}
			loc := cr.locs[id]
			start := int64(loc.folderOff)
			end := start + int64(loc.size)
			if start < 0 || end > int64(len(folderData)) {
				if tempArena != nil {
					putCABArena(tempArena)
				}
				return vfs.ErrCorruptArchive
			}
			e := &cr.entries[id]
			payload := folderData[start:end]
			var err error
			if hasBufSink {
				err = bsink.ConsumeBufferedEntry(ctx, e, payload)
			} else {
				br.Reset(payload)
				err = sink.ConsumeEntry(ctx, e, &br)
			}
			if err != nil {
				if tempArena != nil {
					putCABArena(tempArena)
				}
				return err
			}
		}
		if tempArena != nil {
			putCABArena(tempArena)
		}
	}
	return nil
}

func (cr *cabReader) Close() error {
	cr.cacheMu.Lock()
	cr.cachedBuf = nil
	cr.cachedIdx = -1
	arena := cr.cachedArena
	cr.cachedArena = nil
	cr.cacheMu.Unlock()
	if arena != nil {
		putCABArena(arena)
	}
	return nil
}
