// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package lzh implements a pure-Go LZH / LHA (.lzh, .lha, .pma) archive reader
// supporting Level 0/1/2/3 headers, extended POSIX/UTF-8 headers, raw Shift-JIS
// filename preservation for live charset switching, Store (-lh0-/-lz4-/-lhd-),
// and canonical Huffman LZSS (-lh4-/-lh5-/-lh6-/-lh7-) with CRC-16-ARC checks.
package lzh

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	maxLZHEntries = 500_000
	huffMaxBits   = 16
	cTreeSymbols  = 510
	tTreeSymbols  = 19
	matchThresh   = 3
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements probing and read/extract support for LZH / LHA archives.
type Driver struct{}

func (Driver) ID() string { return "lzh" }

func (Driver) Extensions() []string {
	return []string{".lzh", ".lha", ".pma"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 24 && isSupportedMethod(string(p.Header[2:7])) {
		lvl := p.Header[20]
		switch lvl {
		case 0, 1:
			hdrLen := int(p.Header[0])
			if hdrLen >= 21 && 2+hdrLen <= len(p.Header) {
				var sum byte
				for _, b := range p.Header[2 : 2+hdrLen] {
					sum += b
				}
				if sum == p.Header[1] {
					return 100
				}
			}
			return 88
		case 2, 3:
			return 98
		}
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range []string{".lzh", ".lha", ".pma"} {
		if strings.HasSuffix(lower, ext) {
			return 35
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) { return vfs.WriterCaps{}, false }

func (Driver) Create(_ context.Context, _ io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return nil, vfs.ErrReadOnlyFormat
}

func isSupportedMethod(m string) bool {
	switch m {
	case "-lh0-", "-lh1-", "-lh4-", "-lh5-", "-lh6-", "-lh7-", "-lhd-", "-lzs-", "-lz4-", "-lz5-":
		return true
	default:
		return false
	}
}

type lzhLoc struct {
	method     string
	dataOffset int64
	compSize   int64
	origSize   int64
	crc16      uint16
}

type lzhReader struct {
	r       io.ReaderAt
	size    int64
	entries []vfs.Entry
	locs    []lzhLoc
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	lr := &lzhReader{
		r:    r,
		size: opts.Size,
	}
	if err := lr.parseAllHeaders(ctx, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	if len(lr.entries) == 0 {
		return nil, vfs.ErrCorruptArchive
	}
	return lr, nil
}

func (lr *lzhReader) parseAllHeaders(ctx context.Context, onIndexed func(int)) error {
	var pos int64
	var lead [32]byte
	for pos < lr.size && len(lr.entries) < maxLZHEntries {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := lr.r.ReadAt(lead[:], pos)
		if n == 0 || (n == 1 && lead[0] == 0) {
			break
		}
		if err != nil && err != io.EOF {
			return err
		}
		if n < 22 || !isSupportedMethod(string(lead[2:7])) {
			if len(lr.entries) == 0 {
				return vfs.ErrCorruptArchive
			}
			break
		}

		method := string(lead[2:7])
		level := lead[20]

		var (
			compSize   int64
			origSize   int64
			dataOffset int64
			modTime    time.Time
			mode       fs.FileMode
			uid, gid   int
			crc16Val   uint16
			rawName    []byte
			rawDir     []byte
			isUTF8     bool
			extSum     int64
		)

		switch level {
		case 0, 1:
			hdrLen := int64(lead[0])
			if hdrLen < 21 || pos+2+hdrLen > lr.size {
				return vfs.ErrCorruptArchive
			}
			hdrBuf := make([]byte, 2+hdrLen)
			if _, rErr := io.ReadFull(io.NewSectionReader(lr.r, pos, int64(len(hdrBuf))), hdrBuf); rErr != nil {
				return rErr
			}
			var sum byte
			for _, b := range hdrBuf[2:] {
				sum += b
			}
			if sum != hdrBuf[1] {
				return vfs.ErrCorruptArchive
			}

			skipSize := int64(binary.LittleEndian.Uint32(hdrBuf[7:11]))
			origSize = int64(binary.LittleEndian.Uint32(hdrBuf[11:15]))
			modTime = parseDOSTime(binary.LittleEndian.Uint32(hdrBuf[15:19]))
			attr := hdrBuf[19]
			mode = 0o644
			if attr&0x01 != 0 {
				mode = 0o444
			}

			nameLen := int(hdrBuf[21])
			if 24+nameLen > len(hdrBuf) {
				return vfs.ErrCorruptArchive
			}
			rawName = append([]byte(nil), hdrBuf[22:22+nameLen]...)
			crc16Val = binary.LittleEndian.Uint16(hdrBuf[22+nameLen : 24+nameLen])

			curOff := pos + 2 + hdrLen
			if level == 1 {
				nextExt := int(binary.LittleEndian.Uint16(hdrBuf[len(hdrBuf)-2:]))
				var eMode fs.FileMode
				var hasUnixMode bool
				var eUID, eGID int
				var eTime time.Time
				curOff, extSum, rawName, rawDir, isUTF8, eMode, hasUnixMode, eUID, eGID, eTime = lr.readExtHeaders16(curOff, nextExt, rawName)
				if hasUnixMode {
					mode = eMode
				}
				uid, gid = eUID, eGID
				if !eTime.IsZero() {
					modTime = eTime
				}
			}
			if skipSize < extSum {
				return vfs.ErrCorruptArchive
			}
			compSize = skipSize - extSum
			dataOffset = curOff
			pos = dataOffset + compSize

		case 2:
			if lr.size-pos < 26 {
				return vfs.ErrCorruptArchive
			}
			totalHdr := int64(binary.LittleEndian.Uint16(lead[0:2]))
			if totalHdr < 26 || pos+totalHdr > lr.size {
				return vfs.ErrCorruptArchive
			}
			compSize = int64(binary.LittleEndian.Uint32(lead[7:11]))
			origSize = int64(binary.LittleEndian.Uint32(lead[11:15]))
			modTime = time.Unix(int64(binary.LittleEndian.Uint32(lead[15:19])), 0).UTC()
			crc16Val = binary.LittleEndian.Uint16(lead[21:23])
			mode = 0o644
			nextExt := int(binary.LittleEndian.Uint16(lead[24:26]))
			var eMode fs.FileMode
			var hasUnixMode bool
			var eUID, eGID int
			var eTime time.Time
			_, _, rawName, rawDir, isUTF8, eMode, hasUnixMode, eUID, eGID, eTime = lr.readExtHeaders16(pos+26, nextExt, nil)
			if hasUnixMode {
				mode = eMode
			}
			uid, gid = eUID, eGID
			if !eTime.IsZero() {
				modTime = eTime
			}
			dataOffset = pos + totalHdr
			pos = dataOffset + compSize

		case 3:
			if lr.size-pos < 32 {
				return vfs.ErrCorruptArchive
			}
			compSize = int64(binary.LittleEndian.Uint32(lead[7:11]))
			origSize = int64(binary.LittleEndian.Uint32(lead[11:15]))
			modTime = time.Unix(int64(binary.LittleEndian.Uint32(lead[15:19])), 0).UTC()
			crc16Val = binary.LittleEndian.Uint16(lead[21:23])
			totalHdr := int64(binary.LittleEndian.Uint32(lead[24:28]))
			nextExt := int(binary.LittleEndian.Uint32(lead[28:32]))
			if totalHdr < 32 || pos+totalHdr > lr.size {
				return vfs.ErrCorruptArchive
			}
			mode = 0o644
			var eMode fs.FileMode
			var hasUnixMode bool
			var eUID, eGID int
			var eTime time.Time
			_, _, rawName, rawDir, isUTF8, eMode, hasUnixMode, eUID, eGID, eTime = lr.readExtHeaders32(pos+32, nextExt, nil)
			if hasUnixMode {
				mode = eMode
			}
			uid, gid = eUID, eGID
			if !eTime.IsZero() {
				modTime = eTime
			}
			dataOffset = pos + totalHdr
			pos = dataOffset + compSize

		default:
			return vfs.ErrCorruptArchive
		}

		// Combine directory + filename bytes preserving raw non-UTF8 encoding in Entry.RawName.
		var fullRaw []byte
		if len(rawDir) > 0 {
			normDir := bytes.ReplaceAll(rawDir, []byte{0xff}, []byte{'/'})
			normDir = bytes.Trim(normDir, "/\\")
			if len(normDir) > 0 {
				fullRaw = append(fullRaw, normDir...)
				if len(rawName) > 0 {
					fullRaw = append(fullRaw, '/')
				}
			}
		}
		fullRaw = append(fullRaw, rawName...)
		fullRaw = bytes.ReplaceAll(fullRaw, []byte{0xff}, []byte{'/'})

		isDir := method == "-lhd-" || mode.IsDir()
		if isDir {
			mode |= fs.ModeDir
			if mode.Perm() == 0 {
				mode |= 0o755
			}
			if len(fullRaw) > 0 && fullRaw[len(fullRaw)-1] != '/' {
				fullRaw = append(fullRaw, '/')
			}
			origSize = 0
		}
		if len(fullRaw) == 0 {
			continue
		}

		displayPath := strings.TrimPrefix(strings.ReplaceAll(string(fullRaw), "\\", "/"), "/")
		var flags vfs.EntryFlags
		if isUTF8 {
			flags |= vfs.EntryFlagRawUTF8
		}
		if !isDir && vfs.LooksLikeNestedArchive(displayPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(lr.entries))
		lr.entries = append(lr.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          fullRaw,
			Path:             displayPath,
			UncompressedSize: origSize,
			CompressedSize:   compSize,
			PhysicalOffset:   dataOffset,
			ModTime:          modTime,
			Mode:             mode,
			UID:              uid,
			GID:              gid,
			Method:           "LHA/" + method,
			Flags:            flags,
		})
		lr.locs = append(lr.locs, lzhLoc{
			method:     method,
			dataOffset: dataOffset,
			compSize:   compSize,
			origSize:   origSize,
			crc16:      crc16Val,
		})

		if onIndexed != nil && len(lr.entries)&0x3ff == 0 {
			onIndexed(len(lr.entries))
		}
	}
	return nil
}

func (lr *lzhReader) readExtHeaders16(curOff int64, extSize int, baseName []byte) (
	endOff, extSum int64,
	nameBytes, dirBytes []byte,
	isUTF8 bool,
	unixMode fs.FileMode, hasMode bool,
	uid, gid int,
	unixTime time.Time,
) {
	nameBytes = baseName
	for steps := 0; extSize >= 3 && curOff+int64(extSize) <= lr.size && steps < 256; steps++ {
		buf := make([]byte, extSize)
		if _, err := io.ReadFull(io.NewSectionReader(lr.r, curOff, int64(extSize)), buf); err != nil {
			break
		}
		curOff += int64(extSize)
		extSum += int64(extSize)

		extType := buf[0]
		body := buf[1 : len(buf)-2]
		nextSize := int(binary.LittleEndian.Uint16(buf[len(buf)-2:]))
		switch extType {
		case 0x01:
			nameBytes = append([]byte(nil), body...)
		case 0x02:
			dirBytes = append([]byte(nil), body...)
		case 0x44:
			nameBytes = append([]byte(nil), body...)
			isUTF8 = true
		case 0x45:
			dirBytes = append([]byte(nil), body...)
			isUTF8 = true
		case 0x50:
			if len(body) >= 2 {
				unixMode = parseUnixMode(binary.LittleEndian.Uint16(body[0:2]))
				hasMode = true
			}
		case 0x51:
			if len(body) >= 4 {
				gid = int(binary.LittleEndian.Uint16(body[0:2]))
				uid = int(binary.LittleEndian.Uint16(body[2:4]))
			}
		case 0x54:
			if len(body) >= 4 {
				unixTime = time.Unix(int64(binary.LittleEndian.Uint32(body[0:4])), 0).UTC()
			}
		}
		extSize = nextSize
	}
	return curOff, extSum, nameBytes, dirBytes, isUTF8, unixMode, hasMode, uid, gid, unixTime
}

func (lr *lzhReader) readExtHeaders32(curOff int64, extSize int, baseName []byte) (
	endOff, extSum int64,
	nameBytes, dirBytes []byte,
	isUTF8 bool,
	unixMode fs.FileMode, hasMode bool,
	uid, gid int,
	unixTime time.Time,
) {
	nameBytes = baseName
	for steps := 0; extSize >= 5 && curOff+int64(extSize) <= lr.size && steps < 256; steps++ {
		buf := make([]byte, extSize)
		if _, err := io.ReadFull(io.NewSectionReader(lr.r, curOff, int64(extSize)), buf); err != nil {
			break
		}
		curOff += int64(extSize)
		extSum += int64(extSize)

		extType := buf[0]
		body := buf[1 : len(buf)-4]
		nextSize := int(binary.LittleEndian.Uint32(buf[len(buf)-4:]))
		switch extType {
		case 0x01:
			nameBytes = append([]byte(nil), body...)
		case 0x02:
			dirBytes = append([]byte(nil), body...)
		case 0x44:
			nameBytes = append([]byte(nil), body...)
			isUTF8 = true
		case 0x45:
			dirBytes = append([]byte(nil), body...)
			isUTF8 = true
		case 0x50:
			if len(body) >= 2 {
				unixMode = parseUnixMode(binary.LittleEndian.Uint16(body[0:2]))
				hasMode = true
			}
		case 0x51:
			if len(body) >= 4 {
				gid = int(binary.LittleEndian.Uint16(body[0:2]))
				uid = int(binary.LittleEndian.Uint16(body[2:4]))
			}
		case 0x54:
			if len(body) >= 4 {
				unixTime = time.Unix(int64(binary.LittleEndian.Uint32(body[0:4])), 0).UTC()
			}
		}
		extSize = nextSize
	}
	return curOff, extSum, nameBytes, dirBytes, isUTF8, unixMode, hasMode, uid, gid, unixTime
}

func parseUnixMode(m uint16) fs.FileMode {
	perm := fs.FileMode(m & 0o777)
	if m&0xf000 == 0x4000 {
		return fs.ModeDir | perm
	}
	if m&0xf000 == 0xa000 {
		return fs.ModeSymlink | perm
	}
	return perm
}

func parseDOSTime(v uint32) time.Time {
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

func (lr *lzhReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "lzh",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (lr *lzhReader) Comment() string { return "" }

func (lr *lzhReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(lr, name)
}

func (lr *lzhReader) Entries() []vfs.Entry { return lr.entries }

func (lr *lzhReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(lr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &lr.entries[id]
	if e.IsDir() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	loc := lr.locs[id]
	if loc.dataOffset < 0 || loc.dataOffset+loc.compSize > lr.size {
		return nil, vfs.ErrCorruptArchive
	}
	sec := io.NewSectionReader(lr.r, loc.dataOffset, loc.compSize)

	switch loc.method {
	case "-lh0-", "-lz4-":
		return &crc16VerifyReader{r: sec, wantCRC: loc.crc16}, nil
	case "-lh4-":
		dec, err := newLhaHuffmanReader(sec, loc.origSize, 12, 14, 4)
		if err != nil {
			return nil, err
		}
		return &crc16VerifyReader{r: dec, wantCRC: loc.crc16}, nil
	case "-lh5-":
		dec, err := newLhaHuffmanReader(sec, loc.origSize, 13, 14, 4)
		if err != nil {
			return nil, err
		}
		return &crc16VerifyReader{r: dec, wantCRC: loc.crc16}, nil
	case "-lh6-":
		dec, err := newLhaHuffmanReader(sec, loc.origSize, 15, 16, 5)
		if err != nil {
			return nil, err
		}
		return &crc16VerifyReader{r: dec, wantCRC: loc.crc16}, nil
	case "-lh7-":
		dec, err := newLhaHuffmanReader(sec, loc.origSize, 16, 17, 5)
		if err != nil {
			return nil, err
		}
		return &crc16VerifyReader{r: dec, wantCRC: loc.crc16}, nil
	default:
		return nil, fmt.Errorf("%w: lzh method %s", vfs.ErrUnsupportedFormat, loc.method)
	}
}

func (lr *lzhReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(lr.entries))
		for i := range lr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(lr.entries) {
			continue
		}
		e := &lr.entries[id]
		if e.IsDir() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := lr.OpenEntry(ctx, id)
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

func (lr *lzhReader) Close() error { return nil }

// --- CRC-16-ARC Verification Wrapper ---

var crc16Table = func() [256]uint16 {
	var tab [256]uint16
	for i := range 256 {
		c := uint16(i)
		for range 8 {
			if c&1 != 0 {
				c = (c >> 1) ^ 0xa001
			} else {
				c >>= 1
			}
		}
		tab[i] = c
	}
	return tab
}()

type crc16VerifyReader struct {
	r       io.Reader
	wantCRC uint16
	curCRC  uint16
}

func (c *crc16VerifyReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	for _, b := range p[:n] {
		c.curCRC = crc16Table[(c.curCRC^uint16(b))&0xff] ^ (c.curCRC >> 8)
	}
	if err == io.EOF && c.curCRC != c.wantCRC {
		return n, fmt.Errorf("%w: lzh CRC-16 mismatch (expected %04X, got %04X)", vfs.ErrCorruptArchive, c.wantCRC, c.curCRC)
	}
	return n, err
}

func (c *crc16VerifyReader) Close() error { return nil }

// --- Pure-Go LHA Canonical Static Huffman + LZSS Decoder (-lh4-/-lh5-/-lh6-/-lh7-) ---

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

type lhaHuffTree struct {
	constSym  int
	isConst   bool
	lengths   []uint8
	maxBits   int
	count     [huffMaxBits + 1]int
	firstCode [huffMaxBits + 1]uint32
	firstSym  [huffMaxBits + 1]int
	symbols   []uint16
}

func buildLhaHuffTree(lengths []uint8, constSym int, isConst bool) (*lhaHuffTree, error) {
	if isConst {
		return &lhaHuffTree{constSym: constSym, isConst: true}, nil
	}
	t := &lhaHuffTree{lengths: lengths}
	for _, l := range lengths {
		if int(l) > huffMaxBits {
			return nil, errors.New("lzh: huffman code length exceeds 16 bits")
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
	var offs [huffMaxBits + 1]int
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

func (t *lhaHuffTree) decode(br *bitReaderMSB) (uint16, error) {
	if t.isConst {
		return uint16(t.constSym), nil
	}
	var code uint32
	for bits := 1; bits <= t.maxBits; bits++ {
		code = (code << 1) | br.readBits(1)
		cnt := uint32(t.count[bits])
		if cnt > 0 && code >= t.firstCode[bits] && code-t.firstCode[bits] < cnt {
			idx := t.firstSym[bits] + int(code-t.firstCode[bits])
			return t.symbols[idx], nil
		}
	}
	return 0, errors.New("lzh: invalid canonical huffman code")
}

func readPTTree(br *bitReaderMSB, nn int, nBit uint8, special int) (*lhaHuffTree, error) {
	n := int(br.readBits(nBit))
	if n == 0 {
		c := int(br.readBits(nBit))
		return buildLhaHuffTree(nil, c, true)
	}
	if n > nn {
		n = nn
	}
	lens := make([]uint8, nn)
	i := 0
	for i < n {
		c := int(br.peekBits(3))
		br.dropBits(3)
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
	return buildLhaHuffTree(lens, 0, false)
}

func readCTree(br *bitReaderMSB, pt *lhaHuffTree, nc int, cBit uint8) (*lhaHuffTree, error) {
	n := int(br.readBits(cBit))
	if n == 0 {
		c := int(br.readBits(cBit))
		return buildLhaHuffTree(nil, c, true)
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
	return buildLhaHuffTree(lens, 0, false)
}

type lhaHuffmanReader struct {
	br       *bitReaderMSB
	origSize int64
	written  int64

	np      int
	pBit    uint8
	dicSize int
	dicMask int
	ring    []byte
	ringPos int

	blockRem int
	cTree    *lhaHuffTree
	pTree    *lhaHuffTree

	copyRem int
	copyOff int
}

func newLhaHuffmanReader(r io.Reader, origSize int64, dicBits uint8, np int, pBit uint8) (*lhaHuffmanReader, error) {
	dicSize := 1 << dicBits
	return &lhaHuffmanReader{
		br:       newBitReaderMSB(r),
		origSize: origSize,
		np:       np,
		pBit:     pBit,
		dicSize:  dicSize,
		dicMask:  dicSize - 1,
		ring:     make([]byte, dicSize),
	}, nil
}

func (l *lhaHuffmanReader) nextBlock() error {
	l.blockRem = int(l.br.readBits(16))
	if l.blockRem == 0 && l.br.eof {
		return io.EOF
	}
	tTree, err := readPTTree(l.br, tTreeSymbols, 5, 3)
	if err != nil {
		return err
	}
	l.cTree, err = readCTree(l.br, tTree, cTreeSymbols, 9)
	if err != nil {
		return err
	}
	l.pTree, err = readPTTree(l.br, l.np, l.pBit, -1)
	return err
}

func (l *lhaHuffmanReader) Read(p []byte) (int, error) {
	if l.written >= l.origSize {
		return 0, io.EOF
	}
	outIdx := 0
	for outIdx < len(p) && l.written < l.origSize {
		if l.copyRem > 0 {
			b := l.ring[l.copyOff&l.dicMask]
			l.copyOff++
			l.copyRem--
			l.ring[l.ringPos&l.dicMask] = b
			l.ringPos++
			p[outIdx] = b
			outIdx++
			l.written++
			continue
		}
		if l.blockRem <= 0 {
			if err := l.nextBlock(); err != nil {
				if err == io.EOF && outIdx > 0 {
					return outIdx, nil
				}
				return outIdx, err
			}
			if l.blockRem <= 0 {
				break
			}
		}
		l.blockRem--
		sym, err := l.cTree.decode(l.br)
		if err != nil {
			return outIdx, err
		}
		if sym < 256 {
			b := byte(sym)
			l.ring[l.ringPos&l.dicMask] = b
			l.ringPos++
			p[outIdx] = b
			outIdx++
			l.written++
			continue
		}
		matchLen := int(sym) - 256 + matchThresh
		j, err := l.pTree.decode(l.br)
		if err != nil {
			return outIdx, err
		}
		var dist int
		if j <= 1 {
			dist = int(j)
		} else {
			dist = (1 << (j - 1)) | int(l.br.readBits(uint8(j-1)))
		}
		l.copyOff = (l.ringPos - dist - 1) & l.dicMask
		l.copyRem = matchLen
	}
	if outIdx == 0 && l.written >= l.origSize {
		return 0, io.EOF
	}
	return outIdx, nil
}

// Unused helper guard if path is needed in future helpers.
var _ = path.Clean
