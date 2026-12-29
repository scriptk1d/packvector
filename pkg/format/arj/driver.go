// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package arj implements a pure-Go ARJ (.arj) archive reader supporting main archive
// headers/comments, file headers, Store (Method 0), Huffman+LZSS (Methods 1..3),
// and ARJ-Fastest LZ77 (Method 4) with IEEE CRC-32 verification.
package arj

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	arjMagic0 byte = 0x60
	arjMagic1 byte = 0xea

	arjMaxEntries    = 500_000
	arjMaxBasicHdr   = 2600
	arjFlagGarbled   = 0x01
	arjFlagVolume    = 0x04
	arjFileTypeDir   = 3
	arjFileTypeLabel = 4

	arjDicSize    = 1 << 15 // 32768-byte sliding window for ARJ Methods 1..4
	arjDicMask    = arjDicSize - 1
	arjHuffMax    = 16
	arjCTreeSyms  = 510
	arjTTreeSyms  = 19
	arjPTreeSyms  = 17
	arjMatchThres = 3
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only probing, browsing, and extraction for ARJ archives.
type Driver struct{}

func (Driver) ID() string { return "arj" }

func (Driver) Extensions() []string { return []string{".arj"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 12 && p.Header[0] == arjMagic0 && p.Header[1] == arjMagic1 {
		bSize := int(binary.LittleEndian.Uint16(p.Header[2:4]))
		if bSize >= 30 && bSize <= arjMaxBasicHdr && 4+bSize+4 <= len(p.Header) {
			hdrCRC := binary.LittleEndian.Uint32(p.Header[4+bSize : 8+bSize])
			if crc32.ChecksumIEEE(p.Header[4:4+bSize]) == hdrCRC {
				return 100
			}
		}
		if bSize >= 30 && bSize <= arjMaxBasicHdr {
			return 82
		}
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".arj") {
		return 35
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) { return vfs.WriterCaps{}, false }

func (Driver) Create(_ context.Context, _ io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return nil, vfs.ErrReadOnlyFormat
}

type arjLoc struct {
	method     uint8
	dataOffset int64
	compSize   int64
	origSize   int64
	crc32Val   uint32
	encrypted  bool
}

type arjReader struct {
	r       io.ReaderAt
	size    int64
	comment string
	entries []vfs.Entry
	locs    []arjLoc
	isMulti bool
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	ar := &arjReader{
		r:    r,
		size: opts.Size,
	}
	if err := ar.parseHeaders(ctx, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	if len(ar.entries) == 0 && ar.comment == "" {
		return nil, vfs.ErrCorruptArchive
	}
	return ar, nil
}

func (ar *arjReader) readHeaderAt(pos int64) (basicHdr []byte, nextPos int64, isEnd bool, err error) {
	var pre [4]byte
	if _, err := io.ReadFull(io.NewSectionReader(ar.r, pos, 4), pre[:]); err != nil {
		return nil, 0, true, err
	}
	if pre[0] != arjMagic0 || pre[1] != arjMagic1 {
		return nil, 0, false, vfs.ErrCorruptArchive
	}
	bSize := int(binary.LittleEndian.Uint16(pre[2:4]))
	if bSize == 0 {
		return nil, pos + 4, true, nil
	}
	if bSize < 30 || bSize > arjMaxBasicHdr || pos+4+int64(bSize)+4 > ar.size {
		return nil, 0, false, vfs.ErrCorruptArchive
	}
	buf := make([]byte, bSize+4)
	if _, err := io.ReadFull(io.NewSectionReader(ar.r, pos+4, int64(len(buf))), buf); err != nil {
		return nil, 0, false, err
	}
	basic := buf[:bSize]
	wantCRC := binary.LittleEndian.Uint32(buf[bSize:])
	if crc32.ChecksumIEEE(basic) != wantCRC {
		return nil, 0, false, vfs.ErrCorruptArchive
	}

	cur := pos + 4 + int64(bSize) + 4
	for steps := 0; cur+2 <= ar.size && steps < 64; steps++ {
		var ePre [2]byte
		if _, err := io.ReadFull(io.NewSectionReader(ar.r, cur, 2), ePre[:]); err != nil {
			return nil, 0, false, err
		}
		cur += 2
		extSize := int64(binary.LittleEndian.Uint16(ePre[:]))
		if extSize == 0 {
			break
		}
		if cur+extSize+4 > ar.size {
			return nil, 0, false, vfs.ErrCorruptArchive
		}
		cur += extSize + 4
	}
	return basic, cur, false, nil
}

func (ar *arjReader) parseHeaders(ctx context.Context, onIndexed func(int)) error {
	// Main archive header at offset 0 (optionally preceded by SFX stub search in future; offset 0 standard).
	mainBasic, pos, isEnd, err := ar.readHeaderAt(0)
	if err != nil || isEnd {
		return vfs.ErrCorruptArchive
	}
	if mainBasic[4]&arjFlagVolume != 0 {
		ar.isMulti = true
	}
	_, mainComment := extractARJStrings(mainBasic)
	ar.comment = mainComment

	for pos < ar.size && len(ar.entries) < arjMaxEntries {
		if err := ctx.Err(); err != nil {
			return err
		}
		basic, dataStart, endReached, err := ar.readHeaderAt(pos)
		if err != nil {
			return err
		}
		if endReached {
			break
		}

		flagsByte := basic[4]
		method := basic[5]
		fileType := basic[6]
		dosTS := binary.LittleEndian.Uint32(basic[8:12])
		compSize := int64(binary.LittleEndian.Uint32(basic[12:16]))
		origSize := int64(binary.LittleEndian.Uint32(basic[16:20]))
		fileCRC := binary.LittleEndian.Uint32(basic[20:24])
		rawMode := binary.LittleEndian.Uint16(basic[26:28])
		hostOS := basic[3]

		rawNameBytes, _ := extractARJStrings(basic)
		pos = dataStart + compSize
		if fileType == arjFileTypeLabel || len(rawNameBytes) == 0 {
			continue
		}

		isDir := fileType == arjFileTypeDir
		mode := parseARJMode(rawMode, hostOS, isDir)
		if isDir {
			origSize = 0
			if rawNameBytes[len(rawNameBytes)-1] != '/' {
				rawNameBytes = append(rawNameBytes, '/')
			}
		}
		displayPath := strings.TrimPrefix(strings.ReplaceAll(string(rawNameBytes), "\\", "/"), "/")

		var eFlags vfs.EntryFlags
		if !isDir {
			eFlags |= vfs.EntryFlagHasCRC32
		}
		if flagsByte&arjFlagGarbled != 0 {
			eFlags |= vfs.EntryFlagEncrypted
		}
		if flagsByte&arjFlagVolume != 0 || ar.isMulti {
			eFlags |= vfs.EntryFlagMultiVolume
		}
		if !isDir && vfs.LooksLikeNestedArchive(displayPath) {
			eFlags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(ar.entries))
		ar.entries = append(ar.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          rawNameBytes,
			Path:             displayPath,
			UncompressedSize: origSize,
			CompressedSize:   compSize,
			PhysicalOffset:   dataStart,
			ModTime:          parseARJDOSTime(dosTS),
			Mode:             mode,
			CRC32:            fileCRC,
			Method:           fmt.Sprintf("ARJ/M%d", method),
			Flags:            eFlags,
		})
		ar.locs = append(ar.locs, arjLoc{
			method:     method,
			dataOffset: dataStart,
			compSize:   compSize,
			origSize:   origSize,
			crc32Val:   fileCRC,
			encrypted:  flagsByte&arjFlagGarbled != 0,
		})

		if onIndexed != nil && len(ar.entries)&0x3ff == 0 {
			onIndexed(len(ar.entries))
		}
	}
	return nil
}

func extractARJStrings(basic []byte) (nameBytes []byte, comment string) {
	firstLen := int(basic[0])
	if firstLen < 30 || firstLen > len(basic) {
		return nil, ""
	}
	rest := basic[firstLen:]
	nul1 := bytes.IndexByte(rest, 0)
	if nul1 < 0 {
		return append([]byte(nil), rest...), ""
	}
	nameBytes = append([]byte(nil), rest[:nul1]...)
	after := rest[nul1+1:]
	nul2 := bytes.IndexByte(after, 0)
	if nul2 < 0 {
		comment = string(after)
	} else {
		comment = string(after[:nul2])
	}
	return nameBytes, comment
}

func parseARJMode(raw uint16, hostOS uint8, isDir bool) fs.FileMode {
	if hostOS == 2 || hostOS == 7 { // UNIX / Linux
		perm := fs.FileMode(raw & 0o777)
		if isDir || raw&0xf000 == 0x4000 {
			if perm == 0 {
				perm = 0o755
			}
			return fs.ModeDir | perm
		}
		if raw&0xf000 == 0xa000 {
			return fs.ModeSymlink | perm
		}
		if perm == 0 {
			perm = 0o644
		}
		return perm
	}
	if isDir || raw&0x10 != 0 {
		return fs.ModeDir | 0o755
	}
	if raw&0x01 != 0 {
		return 0o444
	}
	return 0o644
}

func parseARJDOSTime(v uint32) time.Time {
	d := uint16(v >> 16)
	t := uint16(v)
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

func (ar *arjReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "arj",
		Topology:        vfs.TopologyRandomAccess,
		IsMultiVolume:   ar.isMulti,
		SupportsFastIdx: true,
	}
}

func (ar *arjReader) Comment() string { return ar.comment }

func (ar *arjReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(ar, name)
}

func (ar *arjReader) Entries() []vfs.Entry { return ar.entries }

func (ar *arjReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(ar.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &ar.entries[id]
	if e.IsDir() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	loc := ar.locs[id]
	if loc.encrypted {
		return nil, vfs.ErrPasswordRequired
	}
	if loc.dataOffset < 0 || loc.dataOffset+loc.compSize > ar.size {
		return nil, vfs.ErrCorruptArchive
	}
	sec := io.NewSectionReader(ar.r, loc.dataOffset, loc.compSize)

	switch loc.method {
	case 0:
		return &crc32VerifyReader{r: sec, wantCRC: loc.crc32Val}, nil
	case 1, 2, 3:
		dec := newARJHuffReader(sec, loc.origSize)
		return &crc32VerifyReader{r: dec, wantCRC: loc.crc32Val}, nil
	case 4:
		dec := newARJMethod4Reader(sec, loc.origSize)
		return &crc32VerifyReader{r: dec, wantCRC: loc.crc32Val}, nil
	default:
		return nil, fmt.Errorf("%w: arj method %d", vfs.ErrUnsupportedFormat, loc.method)
	}
}

func (ar *arjReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(ar.entries))
		for i := range ar.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(ar.entries) {
			continue
		}
		e := &ar.entries[id]
		if e.IsDir() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := ar.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		cErr := sink.ConsumeEntry(ctx, e, rc)
		_ = rc.Close()
		if cErr != nil {
			return cErr
		}
	}
	return nil
}

func (ar *arjReader) Close() error { return nil }

type crc32VerifyReader struct {
	r       io.Reader
	wantCRC uint32
	cur     uint32
}

func (c *crc32VerifyReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.cur = crc32.Update(c.cur, crc32.IEEETable, p[:n])
	}
	if err == io.EOF && c.cur != c.wantCRC {
		return n, fmt.Errorf("%w: arj CRC-32 mismatch (expected %08X, got %08X)", vfs.ErrCorruptArchive, c.wantCRC, c.cur)
	}
	return n, err
}

func (c *crc32VerifyReader) Close() error { return nil }

// --- Bitstream & ARJ Methods 1..3 (Canonical Huffman + LZSS) + Method 4 (ARJ-Fastest) ---

type bitReaderMSB struct {
	r      io.ByteReader
	buf    uint32
	bitCnt uint8
	eof    bool
}

func newBitReaderMSB(r io.Reader) *bitReaderMSB {
	br, ok := r.(io.ByteReader)
	if !ok {
		br = &byteReaderAdapter{r: r}
	}
	return &bitReaderMSB{r: br}
}

type byteReaderAdapter struct {
	r   io.Reader
	one [1]byte
}

func (b *byteReaderAdapter) ReadByte() (byte, error) {
	n, err := b.r.Read(b.one[:])
	if n == 1 {
		return b.one[0], nil
	}
	if err == nil {
		err = io.EOF
	}
	return 0, err
}

func (b *bitReaderMSB) fill(need uint8) {
	for b.bitCnt < need && !b.eof {
		ch, err := b.r.ReadByte()
		if err != nil {
			b.eof = true
			break
		}
		b.buf = (b.buf << 8) | uint32(ch)
		b.bitCnt += 8
	}
}

func (b *bitReaderMSB) peekBits(n uint8) uint32 {
	if n == 0 {
		return 0
	}
	b.fill(n)
	if b.bitCnt >= n {
		return (b.buf >> (b.bitCnt - n)) & ((1 << n) - 1)
	}
	return (b.buf << (n - b.bitCnt)) & ((1 << n) - 1)
}

func (b *bitReaderMSB) dropBits(n uint8) {
	if n <= b.bitCnt {
		b.bitCnt -= n
		b.buf &= (1 << b.bitCnt) - 1
	} else {
		b.bitCnt = 0
		b.buf = 0
	}
}

func (b *bitReaderMSB) readBits(n uint8) uint32 {
	v := b.peekBits(n)
	b.dropBits(n)
	return v
}

type arjHuffTree struct {
	constSym  int
	isConst   bool
	maxBits   int
	count     [arjHuffMax + 1]int
	firstCode [arjHuffMax + 1]uint32
	firstSym  [arjHuffMax + 1]int
	symbols   []uint16
}

func buildARJHuffTree(lengths []uint8, constSym int, isConst bool) (*arjHuffTree, error) {
	if isConst {
		return &arjHuffTree{constSym: constSym, isConst: true}, nil
	}
	t := &arjHuffTree{}
	for _, l := range lengths {
		if int(l) > arjHuffMax {
			return nil, errors.New("arj: huffman code length exceeds 16 bits")
		}
		if l > 0 {
			t.count[l]++
			if int(l) > t.maxBits {
				t.maxBits = int(l)
			}
		}
	}
	if t.maxBits == 0 {
		t.isConst = true
		return t, nil
	}
	var code uint32
	total := 0
	var offs [arjHuffMax + 1]int
	for bits := 1; bits <= t.maxBits; bits++ {
		code = (code + uint32(t.count[bits-1])) << 1
		t.firstCode[bits] = code
		t.firstSym[bits] = total
		offs[bits] = total
		total += t.count[bits]
	}
	t.symbols = make([]uint16, total)
	for sym, l := range lengths {
		if l > 0 {
			t.symbols[offs[l]] = uint16(sym)
			offs[l]++
		}
	}
	return t, nil
}

func (t *arjHuffTree) decode(br *bitReaderMSB) (uint16, error) {
	if t.isConst {
		return uint16(t.constSym), nil
	}
	var code uint32
	for bits := 1; bits <= t.maxBits; bits++ {
		code = (code << 1) | br.readBits(1)
		cnt := uint32(t.count[bits])
		if cnt > 0 && code >= t.firstCode[bits] && code-t.firstCode[bits] < cnt {
			return t.symbols[t.firstSym[bits]+int(code-t.firstCode[bits])], nil
		}
	}
	return 0, errors.New("arj: invalid canonical huffman code")
}

func readPTTree(br *bitReaderMSB, nn int, nBit uint8, special int) (*arjHuffTree, error) {
	n := int(br.readBits(nBit))
	if n == 0 {
		return buildARJHuffTree(nil, int(br.readBits(nBit)), true)
	}
	if n > nn {
		n = nn
	}
	lens := make([]uint8, nn)
	i := 0
	for i < n {
		c := int(br.readBits(3))
		if c == 7 {
			for br.readBits(1) != 0 {
				c++
				if c > 16 {
					break
				}
			}
		}
		lens[i] = uint8(c)
		i++
		if i == special {
			skip := int(br.readBits(2))
			for skip > 0 && i < n {
				lens[i] = 0
				i++
				skip--
			}
		}
	}
	return buildARJHuffTree(lens, 0, false)
}

func readCTree(br *bitReaderMSB, pt *arjHuffTree, nc int, cBit uint8) (*arjHuffTree, error) {
	n := int(br.readBits(cBit))
	if n == 0 {
		return buildARJHuffTree(nil, int(br.readBits(cBit)), true)
	}
	if n > nc {
		n = nc
	}
	lens := make([]uint8, nc)
	i := 0
	for i < n {
		sym, err := pt.decode(br)
		if err != nil {
			return nil, err
		}
		c := int(sym)
		if c <= 2 {
			switch c {
			case 0:
				c = 1
			case 1:
				c = int(br.readBits(4)) + 3
			default:
				c = int(br.readBits(9)) + 20
			}
			for c > 0 && i < n {
				lens[i] = 0
				i++
				c--
			}
		} else {
			lens[i] = uint8(c - 2)
			i++
		}
	}
	return buildARJHuffTree(lens, 0, false)
}

type arjHuffReader struct {
	br       *bitReaderMSB
	origSize int64
	written  int64
	ring     []byte
	ringPos  int
	blockRem int
	cTree    *arjHuffTree
	pTree    *arjHuffTree
	copyRem  int
	copyOff  int
}

func newARJHuffReader(r io.Reader, origSize int64) *arjHuffReader {
	return &arjHuffReader{
		br:       newBitReaderMSB(r),
		origSize: origSize,
		ring:     make([]byte, arjDicSize),
	}
}

func (a *arjHuffReader) Read(p []byte) (int, error) {
	if a.written >= a.origSize {
		return 0, io.EOF
	}
	outIdx := 0
	for outIdx < len(p) && a.written < a.origSize {
		if a.copyRem > 0 {
			b := a.ring[a.copyOff&arjDicMask]
			a.copyOff++
			a.copyRem--
			a.ring[a.ringPos&arjDicMask] = b
			a.ringPos++
			p[outIdx] = b
			outIdx++
			a.written++
			continue
		}
		if a.blockRem <= 0 {
			a.blockRem = int(a.br.readBits(16))
			if a.blockRem == 0 {
				break
			}
			tTree, err := readPTTree(a.br, arjTTreeSyms, 5, 3)
			if err != nil {
				return outIdx, err
			}
			a.cTree, err = readCTree(a.br, tTree, arjCTreeSyms, 9)
			if err != nil {
				return outIdx, err
			}
			a.pTree, err = readPTTree(a.br, arjPTreeSyms, 5, -1)
			if err != nil {
				return outIdx, err
			}
		}
		a.blockRem--
		sym, err := a.cTree.decode(a.br)
		if err != nil {
			return outIdx, err
		}
		if sym < 256 {
			b := byte(sym)
			a.ring[a.ringPos&arjDicMask] = b
			a.ringPos++
			p[outIdx] = b
			outIdx++
			a.written++
			continue
		}
		matchLen := int(sym) - 256 + arjMatchThres
		j, err := a.pTree.decode(a.br)
		if err != nil {
			return outIdx, err
		}
		var dist int
		if j <= 1 {
			dist = int(j)
		} else {
			dist = (1 << (j - 1)) | int(a.br.readBits(uint8(j-1)))
		}
		a.copyOff = (a.ringPos - dist - 1) & arjDicMask
		a.copyRem = matchLen
	}
	if outIdx == 0 && a.written >= a.origSize {
		return 0, io.EOF
	}
	return outIdx, nil
}

type arjMethod4Reader struct {
	br       *bitReaderMSB
	origSize int64
	written  int64
	ring     []byte
	ringPos  int
	copyRem  int
	copyOff  int
}

func newARJMethod4Reader(r io.Reader, origSize int64) *arjMethod4Reader {
	return &arjMethod4Reader{
		br:       newBitReaderMSB(r),
		origSize: origSize,
		ring:     make([]byte, arjDicSize),
	}
}

func (a *arjMethod4Reader) decodeLen() int {
	width := uint8(0)
	for width < 7 && a.br.readBits(1) != 0 {
		width++
	}
	if width == 0 {
		return 0
	}
	return ((1 << width) - 1) + int(a.br.readBits(width))
}

func (a *arjMethod4Reader) decodePtr() int {
	width := uint8(0)
	for width < 4 && a.br.readBits(1) != 0 {
		width++
	}
	return (((1 << width) - 1) << 9) + int(a.br.readBits(width+9))
}

func (a *arjMethod4Reader) Read(p []byte) (int, error) {
	if a.written >= a.origSize {
		return 0, io.EOF
	}
	outIdx := 0
	for outIdx < len(p) && a.written < a.origSize {
		if a.copyRem > 0 {
			b := a.ring[a.copyOff&arjDicMask]
			a.copyOff++
			a.copyRem--
			a.ring[a.ringPos&arjDicMask] = b
			a.ringPos++
			p[outIdx] = b
			outIdx++
			a.written++
			continue
		}
		if a.br.eof {
			break
		}
		c := a.decodeLen()
		if c == 0 {
			b := byte(a.br.readBits(8))
			a.ring[a.ringPos&arjDicMask] = b
			a.ringPos++
			p[outIdx] = b
			outIdx++
			a.written++
			continue
		}
		matchLen := c + 2
		dist := a.decodePtr()
		a.copyOff = (a.ringPos - dist - 1) & arjDicMask
		a.copyRem = matchLen
	}
	if outIdx == 0 && a.written >= a.origSize {
		return 0, io.EOF
	}
	return outIdx, nil
}
