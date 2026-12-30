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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	arjMagic0 byte = 0x60
	arjMagic1 byte = 0xea

	arjMaxEntries      = 500_000
	arjMaxBasicHdr     = 2600
	arjMaxSFXScanBytes = 2 << 20
	arjFlagGarbled     = 0x01
	arjFlagVolume      = 0x04
	arjFileTypeDir     = 3
	arjFileTypeLabel   = 4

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

var arjMagicSig = []byte{arjMagic0, arjMagic1}

// findARJSFXMainHeaderInSlice scans buf (starting at offset 1) for a CRC-verified
// ARJ main archive header embedded after an executable SFX stub.
func findARJSFXMainHeaderInSlice(buf []byte) int {
	for off := 1; off+38 <= len(buf); {
		idx := bytes.Index(buf[off:], arjMagicSig)
		if idx < 0 {
			return -1
		}
		off += idx
		if off+38 > len(buf) {
			return -1
		}
		bSize := int(binary.LittleEndian.Uint16(buf[off+2 : off+4]))
		if bSize >= 30 && bSize <= arjMaxBasicHdr && off+4+bSize+4 <= len(buf) {
			basic := buf[off+4 : off+4+bSize]
			if int(basic[0]) >= 30 && int(basic[0]) <= bSize && basic[6] == arjFileTypeMain {
				hdrCRC := binary.LittleEndian.Uint32(buf[off+4+bSize : off+8+bSize])
				if crc32.ChecksumIEEE(basic) == hdrCRC {
					return off
				}
			}
		}
		off += 2
	}
	return -1
}

func (Driver) Probe(ctx context.Context, p vfs.ProbeContext) int {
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
	if findARJSFXMainHeaderInSlice(p.Header) > 0 {
		return 94
	}
	if p.Source != nil && vfs.LooksLikeExecutableStub(p) {
		tmp := arjReader{r: p.Source, size: p.Size}
		var hdrBuf [4 + arjMaxBasicHdr + 4]byte
		if _, _, isSFX, err := tmp.findMainHeader(ctx, &hdrBuf, vfs.DefaultSFXScanLimit); err == nil && isSFX {
			return 94
		}
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".arj") {
		return 35
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "arj",
		MinLevel:       0,
		MaxLevel:       9,
		DefaultLevel:   5,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newARJWriter(ctx, w, opts)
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
	isSFX   bool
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

func (ar *arjReader) readHeaderAt(pos int64, buf *[4 + arjMaxBasicHdr + 4]byte) (basicHdr []byte, nextPos int64, isEnd bool, err error) {
	avail := ar.size - pos
	if avail < 4 {
		return nil, 0, true, io.ErrUnexpectedEOF
	}
	pref := int(min(avail, int64(512)))
	n, rErr := readFullAt(ar.r, buf[:pref], pos)
	if rErr != nil && rErr != io.EOF {
		return nil, 0, true, rErr
	}
	if n < 4 {
		return nil, 0, true, io.ErrUnexpectedEOF
	}
	if buf[0] != arjMagic0 || buf[1] != arjMagic1 {
		return nil, 0, false, vfs.ErrCorruptArchive
	}
	bSize := int(binary.LittleEndian.Uint16(buf[2:4]))
	if bSize == 0 {
		return nil, pos + 4, true, nil
	}
	need := 4 + bSize + 4
	if bSize < 30 || bSize > arjMaxBasicHdr || pos+int64(need) > ar.size {
		return nil, 0, false, vfs.ErrCorruptArchive
	}
	if n < need {
		got, err2 := readFullAt(ar.r, buf[n:need], pos+int64(n))
		if err2 != nil {
			return nil, 0, false, err2
		}
		n += got
	}
	basic := buf[4 : 4+bSize]
	wantCRC := binary.LittleEndian.Uint32(buf[4+bSize : need])
	if crc32.ChecksumIEEE(basic) != wantCRC {
		return nil, 0, false, vfs.ErrCorruptArchive
	}

	cur := pos + int64(need)
	for steps := 0; cur+2 <= ar.size && steps < 64; steps++ {
		var extSize uint16
		if need+2 <= n && cur == pos+int64(need) {
			extSize = binary.LittleEndian.Uint16(buf[need : need+2])
		} else {
			var ePre [2]byte
			if _, err := readFullAt(ar.r, ePre[:], cur); err != nil {
				return nil, 0, false, err
			}
			extSize = binary.LittleEndian.Uint16(ePre[:])
		}
		cur += 2
		if extSize == 0 {
			break
		}
		if cur+int64(extSize)+4 > ar.size {
			return nil, 0, false, vfs.ErrCorruptArchive
		}
		cur += int64(extSize) + 4
	}
	return basic, cur, false, nil
}

func (ar *arjReader) findMainHeader(ctx context.Context, hdrBuf *[4 + arjMaxBasicHdr + 4]byte, scanLimit int64) ([]byte, int64, bool, error) {
	if mainBasic, pos, isEnd, err := ar.readHeaderAt(0, hdrBuf); err == nil && !isEnd {
		return mainBasic, pos, false, nil
	}

	// Probe for an ARJ SFX stub followed by a CRC-verified main archive header.
	maxScan := min(ar.size, scanLimit)
	if maxScan < 38 {
		return nil, 0, false, vfs.ErrCorruptArchive
	}
	const chunkSize = 64 << 10
	scanBuf := make([]byte, chunkSize+1)
	for base := int64(1); base+38 <= maxScan; base += chunkSize {
		if err := ctx.Err(); err != nil {
			return nil, 0, false, err
		}
		want := int(min(int64(len(scanBuf)), maxScan-base))
		n, rErr := readFullAt(ar.r, scanBuf[:want], base)
		if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
			return nil, 0, false, rErr
		}
		if n < 2 {
			break
		}
		slice := scanBuf[:n]
		for rel := 0; rel+2 <= len(slice); {
			idx := bytes.Index(slice[rel:], arjMagicSig)
			if idx < 0 {
				break
			}
			candOff := base + int64(rel+idx)
			if mainBasic, nextPos, isEnd, err := ar.readHeaderAt(candOff, hdrBuf); err == nil && !isEnd {
				if int(mainBasic[0]) >= 30 && int(mainBasic[0]) <= len(mainBasic) && mainBasic[6] == arjFileTypeMain {
					return mainBasic, nextPos, true, nil
				}
			}
			rel += idx + 2
		}
	}
	return nil, 0, false, vfs.ErrCorruptArchive
}

func (ar *arjReader) parseHeaders(ctx context.Context, onIndexed func(int)) error {
	var hdrBuf [4 + arjMaxBasicHdr + 4]byte
	mainBasic, pos, isSFX, err := ar.findMainHeader(ctx, &hdrBuf, arjMaxSFXScanBytes)
	if err != nil {
		return err
	}
	ar.isSFX = isSFX
	if mainBasic[4]&arjFlagVolume != 0 {
		ar.isMulti = true
	}
	_, mainComment := extractARJStrings(mainBasic)
	ar.comment = mainComment

	for pos < ar.size && len(ar.entries) < arjMaxEntries {
		if err := ctx.Err(); err != nil {
			return err
		}
		basic, dataStart, endReached, err := ar.readHeaderAt(pos, &hdrBuf)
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
		IsSFX:           ar.isSFX,
		IsMultiVolume:   ar.isMulti,
		SupportsFastIdx: true,
	}
}

func (ar *arjReader) Comment() string { return ar.comment }

func (ar *arjReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(ar, name)
}

func (ar *arjReader) Entries() []vfs.Entry { return ar.entries }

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

	switch loc.method {
	case 0:
		sec := io.NewSectionReader(ar.r, loc.dataOffset, loc.compSize)
		return &crc32VerifyReader{r: sec, wantCRC: loc.crc32Val}, nil
	case 1, 2, 3:
		return acquireARJHuffReaderAt(ar.r, loc.dataOffset, loc.compSize, loc.origSize, true, loc.crc32Val), nil
	case 4:
		return acquireARJMethod4ReaderAt(ar.r, loc.dataOffset, loc.compSize, loc.origSize, true, loc.crc32Val), nil
	default:
		return nil, fmt.Errorf("%w: arj method %d", vfs.ErrUnsupportedFormat, loc.method)
	}
}

type bufferedEntrySink interface {
	ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error
}

func (ar *arjReader) decodeEntryToBuf(id vfs.EntryID, out []byte) error {
	loc := ar.locs[id]
	if loc.encrypted {
		return vfs.ErrPasswordRequired
	}
	if loc.dataOffset < 0 || loc.dataOffset+loc.compSize > ar.size {
		return vfs.ErrCorruptArchive
	}
	switch loc.method {
	case 0:
		if int64(len(out)) > loc.compSize {
			return io.ErrUnexpectedEOF
		}
		if _, err := readFullAt(ar.r, out, loc.dataOffset); err != nil {
			return err
		}
	case 1, 2, 3:
		dec := acquireARJHuffReaderAt(ar.r, loc.dataOffset, loc.compSize, loc.origSize, false, 0)
		defer dec.Close()
		if err := dec.decodeAll(out); err != nil {
			return err
		}
	case 4:
		dec := acquireARJMethod4ReaderAt(ar.r, loc.dataOffset, loc.compSize, loc.origSize, false, 0)
		defer dec.Close()
		if err := dec.decodeAll(out); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: arj method %d", vfs.ErrUnsupportedFormat, loc.method)
	}
	gotCRC := crc32.Update(0, crc32.IEEETable, out)
	if gotCRC != loc.crc32Val {
		return fmt.Errorf("%w: arj CRC-32 mismatch (expected %08X, got %08X)", vfs.ErrCorruptArchive, loc.crc32Val, gotCRC)
	}
	return nil
}

func (ar *arjReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(ar.entries))
		for i := range ar.entries {
			targets[i] = vfs.EntryID(i)
		}
	}

	var regular []vfs.EntryID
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
		regular = append(regular, id)
	}
	if len(regular) == 0 {
		return nil
	}

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	bsink, hasBufSink := sink.(bufferedEntrySink)

	if !sink.ThreadSafe() || len(regular) == 1 || workers == 1 {
		for _, id := range regular {
			if err := ctx.Err(); err != nil {
				return err
			}
			e := &ar.entries[id]
			if hasBufSink && e.UncompressedSize > 0 && e.UncompressedSize <= vfs.LargeBufSize {
				buf := vfs.GetLargeBuf()
				out := buf[:int(e.UncompressedSize)]
				err := ar.decodeEntryToBuf(id, out)
				if err == nil {
					err = bsink.ConsumeBufferedEntry(ctx, e, out)
				}
				vfs.PutLargeBuf(buf)
				if err != nil {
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

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	workerCount := min(workers, len(regular))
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
			var localBuf []byte
			if hasBufSink {
				localBuf = vfs.GetLargeBuf()
				defer vfs.PutLargeBuf(localBuf)
			}
			for {
				if runCtx.Err() != nil {
					return
				}
				i := int(next.Add(1) - 1)
				if i >= len(regular) {
					return
				}
				id := regular[i]
				e := &ar.entries[id]
				if hasBufSink && e.UncompressedSize > 0 && e.UncompressedSize <= vfs.LargeBufSize {
					out := localBuf[:int(e.UncompressedSize)]
					if err := ar.decodeEntryToBuf(id, out); err != nil {
						recordErr(err)
						return
					}
					if err := bsink.ConsumeBufferedEntry(runCtx, e, out); err != nil {
						recordErr(err)
						return
					}
					continue
				}
				rc, err := ar.OpenEntry(runCtx, id)
				if err != nil {
					recordErr(err)
					return
				}
				cErr := sink.ConsumeEntry(runCtx, e, rc)
				_ = rc.Close()
				if cErr != nil {
					recordErr(cErr)
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func (ar *arjReader) Close() error { return nil }

type crc32VerifyReader struct {
	r       io.Reader
	closer  io.Closer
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

func (c *crc32VerifyReader) Close() error {
	if c.closer != nil {
		cl := c.closer
		c.closer = nil
		return cl.Close()
	}
	return nil
}

// --- Bitstream & ARJ Methods 1..3 (12-bit 2-level LUT Canonical Huffman + LZSS) + Method 4 (ARJ-Fastest) ---

const (
	arjLUTBits = 12
	arjLUTSize = 1 << arjLUTBits // 4096
)

var (
	errARJInvalidCode = errors.New("arj: invalid canonical huffman code")
	errARJCodeTooLong = errors.New("arj: huffman code length exceeds 16 bits")
	errARJCorruptTree = errors.New("arj: corrupt canonical huffman tree")
)

type arjDecHuffTable struct {
	isConst  bool
	constSym uint16
	primary  [arjLUTSize]uint32
	sub      []uint32
}

type arjLongSym struct {
	sym  uint16
	len  uint8
	code uint32
}

func buildARJHuffTableInto(t *arjDecHuffTable, lengths []uint8, constSym int, isConst bool, prefixMax *[arjLUTSize]uint8) error {
	if isConst {
		t.isConst = true
		t.constSym = uint16(constSym)
		return nil
	}
	var count [arjHuffMax + 1]uint16
	maxBits := 0
	for _, l := range lengths {
		if int(l) > arjHuffMax {
			return errARJCodeTooLong
		}
		if l > 0 {
			count[l]++
			if int(l) > maxBits {
				maxBits = int(l)
			}
		}
	}
	if maxBits == 0 {
		t.isConst = true
		t.constSym = 0
		return nil
	}
	t.isConst = false
	clear(t.primary[:])

	var code uint32
	var nextCode [arjHuffMax + 1]uint32
	for bits := 1; bits <= maxBits; bits++ {
		code = (code + uint32(count[bits-1])) << 1
		nextCode[bits] = code
	}

	if maxBits <= arjLUTBits {
		for sym, l := range lengths {
			if l == 0 {
				continue
			}
			c := nextCode[l]
			nextCode[l]++
			shift := arjLUTBits - int(l)
			fillStart := int(c << shift)
			fillCount := 1 << shift
			if fillStart+fillCount > arjLUTSize {
				return errARJCorruptTree
			}
			entry := (uint32(l) << 16) | uint32(sym)
			for k := 0; k < fillCount; k++ {
				t.primary[fillStart+k] = entry
			}
		}
		return nil
	}

	var longBuf [arjCTreeSyms]arjLongSym
	nLong := 0
	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		c := nextCode[l]
		nextCode[l]++
		if l <= arjLUTBits {
			shift := arjLUTBits - int(l)
			fillStart := int(c << shift)
			fillCount := 1 << shift
			if fillStart+fillCount > arjLUTSize {
				return errARJCorruptTree
			}
			entry := (uint32(l) << 16) | uint32(sym)
			for k := 0; k < fillCount; k++ {
				t.primary[fillStart+k] = entry
			}
			continue
		}
		p := int(c >> (l - arjLUTBits))
		if p >= arjLUTSize {
			return errARJCorruptTree
		}
		if l > prefixMax[p] {
			prefixMax[p] = l
		}
		longBuf[nLong] = arjLongSym{sym: uint16(sym), len: l, code: c}
		nLong++
	}

	t.sub = t.sub[:0]
	for i := 0; i < nLong; i++ {
		ls := longBuf[i]
		p := int(ls.code >> (ls.len - arjLUTBits))
		var pMax uint8
		var subOff int
		if t.primary[p] == 0 {
			pMax = prefixMax[p]
			prefixMax[p] = 0
			subBits := pMax - arjLUTBits
			subSize := 1 << subBits
			subOff = len(t.sub)
			if subOff > 0xffff {
				clear(prefixMax[:])
				return errARJCorruptTree
			}
			need := subOff + subSize
			if cap(t.sub) < need {
				grown := make([]uint32, need, max(need, cap(t.sub)*2))
				copy(grown, t.sub)
				t.sub = grown
			} else {
				t.sub = t.sub[:need]
				clear(t.sub[subOff:need])
			}
			t.primary[p] = (uint32(pMax) << 16) | uint32(subOff)
		} else {
			prim := t.primary[p]
			pMax = uint8(prim >> 16)
			subOff = int(uint16(prim))
		}
		remBits := ls.len - arjLUTBits
		subSuffix := ls.code & ((uint32(1) << remBits) - 1)
		fillBits := pMax - ls.len
		subStart := subOff + int(subSuffix<<fillBits)
		subCount := 1 << fillBits
		if subStart+subCount > len(t.sub) {
			clear(prefixMax[:])
			return errARJCorruptTree
		}
		entry := (uint32(ls.len) << 16) | uint32(ls.sym)
		for k := 0; k < subCount; k++ {
			t.sub[subStart+k] = entry
		}
	}
	return nil
}

type arjMSBInput struct {
	r      io.Reader
	ra     io.ReaderAt
	raOff  int64
	raRem  int64
	eof    bool
	inBuf  [64 << 10]byte
	inPos  int
	inEnd  int
	bitBuf uint64
	bitCnt uint8
}

func (b *arjMSBInput) reset(r io.Reader, ra io.ReaderAt, off, rem int64) {
	b.r = r
	b.ra = ra
	b.raOff = off
	b.raRem = rem
	b.eof = false
	b.inPos = 0
	b.inEnd = 0
	b.bitBuf = 0
	b.bitCnt = 0
}

func (b *arjMSBInput) fillInput() {
	if b.eof {
		return
	}
	rem := b.inEnd - b.inPos
	if rem > 0 && b.inPos > 0 {
		copy(b.inBuf[:rem], b.inBuf[b.inPos:b.inEnd])
	}
	b.inPos = 0
	b.inEnd = rem
	for b.inEnd < len(b.inBuf) {
		if b.ra != nil {
			if b.raRem <= 0 {
				b.eof = true
				return
			}
			want := len(b.inBuf) - b.inEnd
			if int64(want) > b.raRem {
				want = int(b.raRem)
			}
			n, err := b.ra.ReadAt(b.inBuf[b.inEnd:b.inEnd+want], b.raOff)
			b.inEnd += n
			b.raOff += int64(n)
			b.raRem -= int64(n)
			if err != nil || n == 0 || b.raRem <= 0 {
				if err == io.EOF || b.raRem <= 0 || n == 0 {
					b.eof = true
				}
				return
			}
			return
		}
		n, err := b.r.Read(b.inBuf[b.inEnd:])
		b.inEnd += n
		if err != nil || n == 0 {
			if err == io.EOF || n == 0 {
				b.eof = true
			}
			return
		}
		return
	}
}

func (b *arjMSBInput) refillBits(need uint8) {
	if b.bitCnt <= 32 && b.inPos+4 <= b.inEnd {
		v := binary.BigEndian.Uint32(b.inBuf[b.inPos : b.inPos+4])
		b.bitBuf |= uint64(v) << (32 - b.bitCnt)
		b.inPos += 4
		b.bitCnt += 32
		if b.bitCnt >= need {
			return
		}
	}
	for b.bitCnt <= 56 {
		if b.inPos >= b.inEnd {
			b.fillInput()
			if b.inPos+4 <= b.inEnd && b.bitCnt <= 32 {
				v := binary.BigEndian.Uint32(b.inBuf[b.inPos : b.inPos+4])
				b.bitBuf |= uint64(v) << (32 - b.bitCnt)
				b.inPos += 4
				b.bitCnt += 32
				continue
			}
			if b.inPos >= b.inEnd {
				break
			}
		}
		b.bitBuf |= uint64(b.inBuf[b.inPos]) << (56 - b.bitCnt)
		b.inPos++
		b.bitCnt += 8
	}
}

func (b *arjMSBInput) readBits(n uint8) uint32 {
	if n == 0 {
		return 0
	}
	if b.bitCnt < n {
		b.refillBits(n)
	}
	v := uint32(b.bitBuf >> (64 - n))
	if n <= b.bitCnt {
		b.bitBuf <<= n
		b.bitCnt -= n
	} else {
		b.bitBuf = 0
		b.bitCnt = 0
	}
	return v
}

func (b *arjMSBInput) decodeTable(t *arjDecHuffTable) (uint16, error) {
	if t.isConst {
		return t.constSym, nil
	}
	if b.bitCnt < arjHuffMax {
		b.refillBits(arjHuffMax)
		if b.bitCnt == 0 {
			return 0, io.EOF
		}
	}
	entry := t.primary[b.bitBuf>>(64-arjLUTBits)]
	n := uint8(entry >> 16)
	if n <= arjLUTBits {
		if n == 0 || n > b.bitCnt {
			return 0, errARJInvalidCode
		}
		b.bitBuf <<= n
		b.bitCnt -= n
		return uint16(entry), nil
	}
	subBits := n - arjLUTBits
	subOff := uint32(uint16(entry))
	subIdx := uint32((b.bitBuf << arjLUTBits) >> (64 - subBits))
	subEntry := t.sub[subOff+subIdx]
	totalLen := uint8(subEntry >> 16)
	if totalLen == 0 || totalLen > b.bitCnt {
		return 0, errARJInvalidCode
	}
	b.bitBuf <<= totalLen
	b.bitCnt -= totalLen
	return uint16(subEntry), nil
}

var arjDecPool = sync.Pool{
	New: func() any {
		return new(arjHuffReader)
	},
}

type arjHuffReader struct {
	arjMSBInput
	closed   bool
	origSize int64
	written  int64
	ring     [arjDicSize]byte
	ringPos  int
	blockRem int
	copyRem  int
	copyOff  int

	verifyCRC   bool
	crcVerified bool
	wantCRC     uint32
	curCRC      uint32

	cLens     [arjCTreeSyms]uint8
	pLens     [32]uint8
	tLens     [arjTTreeSyms]uint8
	prefixMax [arjLUTSize]uint8
	cTree     arjDecHuffTable
	pTree     arjDecHuffTable
	tTree     arjDecHuffTable
}

func newARJHuffReader(r io.Reader, origSize int64) *arjHuffReader {
	return acquireARJHuffReader(r, nil, 0, 0, origSize, false, 0)
}

func acquireARJHuffReaderAt(ra io.ReaderAt, off, compSize, origSize int64, verifyCRC bool, wantCRC uint32) *arjHuffReader {
	return acquireARJHuffReader(nil, ra, off, compSize, origSize, verifyCRC, wantCRC)
}

func acquireARJHuffReader(r io.Reader, ra io.ReaderAt, off, compSize, origSize int64, verifyCRC bool, wantCRC uint32) *arjHuffReader {
	a := arjDecPool.Get().(*arjHuffReader)
	a.arjMSBInput.reset(r, ra, off, compSize)
	a.closed = false
	a.origSize = origSize
	a.written = 0
	a.ringPos = 0
	a.blockRem = 0
	a.copyRem = 0
	a.copyOff = 0
	a.verifyCRC = verifyCRC
	a.crcVerified = false
	a.wantCRC = wantCRC
	a.curCRC = 0
	clear(a.ring[:])
	return a
}

func (a *arjHuffReader) Close() error {
	if !a.closed {
		a.closed = true
		a.r = nil
		a.ra = nil
		arjDecPool.Put(a)
	}
	return nil
}

func (a *arjHuffReader) readPTInto(t *arjDecHuffTable, lens []uint8, nn int, nBit uint8, special int) error {
	n := int(a.readBits(nBit))
	if n == 0 {
		c := int(a.readBits(nBit))
		return buildARJHuffTableInto(t, nil, c, true, &a.prefixMax)
	}
	if n > nn {
		n = nn
	}
	clear(lens[:nn])
	i := 0
	for i < n {
		c := int(a.readBits(3))
		if c == 7 {
			for a.readBits(1) != 0 {
				c++
				if c > arjHuffMax {
					break
				}
			}
		}
		lens[i] = uint8(c)
		i++
		if i == special {
			skip := int(a.readBits(2))
			for skip > 0 && i < n {
				lens[i] = 0
				i++
				skip--
			}
		}
	}
	return buildARJHuffTableInto(t, lens[:nn], 0, false, &a.prefixMax)
}

func (a *arjHuffReader) readCTreeInto() error {
	n := int(a.readBits(9))
	if n == 0 {
		c := int(a.readBits(9))
		return buildARJHuffTableInto(&a.cTree, nil, c, true, &a.prefixMax)
	}
	if n > arjCTreeSyms {
		n = arjCTreeSyms
	}
	lens := a.cLens[:arjCTreeSyms]
	clear(lens)
	i := 0
	for i < n {
		sym, err := a.decodeTable(&a.tTree)
		if err != nil {
			return err
		}
		c := int(sym)
		if c <= 2 {
			switch c {
			case 0:
				c = 1
			case 1:
				c = int(a.readBits(4)) + 3
			default:
				c = int(a.readBits(9)) + 20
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
	return buildARJHuffTableInto(&a.cTree, lens, 0, false, &a.prefixMax)
}

func (a *arjHuffReader) nextBlock() error {
	if a.bitCnt < 16 {
		a.refillBits(16)
		if a.eof && a.bitCnt == 0 {
			return io.EOF
		}
	}
	a.blockRem = int(a.readBits(16))
	if a.blockRem == 0 {
		return io.EOF
	}
	if err := a.readPTInto(&a.tTree, a.tLens[:], arjTTreeSyms, 5, 3); err != nil {
		return err
	}
	if err := a.readCTreeInto(); err != nil {
		return err
	}
	return a.readPTInto(&a.pTree, a.pLens[:], arjPTreeSyms, 5, -1)
}

func copyARJMatchToSlice(p []byte, ring *[arjDicSize]byte, ringPos, copyOff, n int) {
	rp := ringPos & arjDicMask
	co := copyOff & arjDicMask
	dist := (ringPos - copyOff - 1) & arjDicMask
	if rp+n <= arjDicSize && co+n <= arjDicSize {
		if dist == 0 {
			b := ring[co]
			dstR := ring[rp : rp+n]
			dstP := p[:n]
			for i := range dstR {
				dstR[i] = b
				dstP[i] = b
			}
			return
		}
		if dist+1 >= n {
			copy(ring[rp:rp+n], ring[co:co+n])
			copy(p[:n], ring[rp:rp+n])
			return
		}
		for i := 0; i < n; i++ {
			b := ring[co+i]
			ring[rp+i] = b
			p[i] = b
		}
		return
	}
	for i := 0; i < n; i++ {
		b := ring[(copyOff+i)&arjDicMask]
		ring[(ringPos+i)&arjDicMask] = b
		p[i] = b
	}
}

func (a *arjHuffReader) Read(p []byte) (int, error) {
	if a.written >= a.origSize {
		if a.verifyCRC && !a.crcVerified {
			a.crcVerified = true
			if a.curCRC != a.wantCRC {
				return 0, fmt.Errorf("%w: arj CRC-32 mismatch (expected %08X, got %08X)", vfs.ErrCorruptArchive, a.wantCRC, a.curCRC)
			}
		}
		return 0, io.EOF
	}
	maxOut := len(p)
	if rem := a.origSize - a.written; int64(maxOut) > rem {
		maxOut = int(rem)
	}
	if maxOut == 0 {
		return 0, nil
	}

	outIdx := 0
	ring := &a.ring
	ringPos := a.ringPos

	if a.copyRem > 0 {
		n := min(a.copyRem, maxOut)
		copyARJMatchToSlice(p[:n], ring, ringPos, a.copyOff, n)
		ringPos += n
		outIdx += n
		a.copyOff = (a.copyOff + n) & arjDicMask
		a.copyRem -= n
	}

	bitBuf := a.bitBuf
	bitCnt := a.bitCnt
	inPos := a.inPos
	inEnd := a.inEnd
	inBuf := &a.inBuf
	blockRem := a.blockRem
	cTree := &a.cTree
	pTree := &a.pTree
	var retErr error

	for outIdx < maxOut {
		if blockRem <= 0 {
			a.bitBuf, a.bitCnt, a.inPos, a.inEnd, a.ringPos = bitBuf, bitCnt, inPos, inEnd, ringPos
			if err := a.nextBlock(); err != nil {
				bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
				blockRem = a.blockRem
				if err != io.EOF || outIdx == 0 {
					retErr = err
				}
				break
			}
			bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
			blockRem = a.blockRem
			if blockRem <= 0 {
				break
			}
		}
		blockRem--

		var sym uint16
		if cTree.isConst {
			sym = cTree.constSym
		} else {
			if bitCnt < arjHuffMax {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
					a.refillBits(arjHuffMax)
					bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
					if bitCnt == 0 {
						retErr = io.ErrUnexpectedEOF
						break
					}
				}
			}
			entry := cTree.primary[bitBuf>>(64-arjLUTBits)]
			n := uint8(entry >> 16)
			if n <= arjLUTBits {
				if n == 0 || n > bitCnt {
					retErr = errARJInvalidCode
					break
				}
				bitBuf <<= n
				bitCnt -= n
				sym = uint16(entry)
			} else {
				subBits := n - arjLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << arjLUTBits) >> (64 - subBits))
				subEntry := cTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					retErr = errARJInvalidCode
					break
				}
				bitBuf <<= totalLen
				bitCnt -= totalLen
				sym = uint16(subEntry)
			}
		}

		if sym < 256 {
			b := byte(sym)
			ring[ringPos&arjDicMask] = b
			ringPos++
			p[outIdx] = b
			outIdx++
			continue
		}

		matchLen := int(sym) - 256 + arjMatchThres
		var j uint16
		if pTree.isConst {
			j = pTree.constSym
		} else {
			if bitCnt < arjHuffMax {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
					a.refillBits(arjHuffMax)
					bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
					if bitCnt == 0 {
						retErr = io.ErrUnexpectedEOF
						break
					}
				}
			}
			entry := pTree.primary[bitBuf>>(64-arjLUTBits)]
			n := uint8(entry >> 16)
			if n <= arjLUTBits {
				if n == 0 || n > bitCnt {
					retErr = errARJInvalidCode
					break
				}
				bitBuf <<= n
				bitCnt -= n
				j = uint16(entry)
			} else {
				subBits := n - arjLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << arjLUTBits) >> (64 - subBits))
				subEntry := pTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					retErr = errARJInvalidCode
					break
				}
				bitBuf <<= totalLen
				bitCnt -= totalLen
				j = uint16(subEntry)
			}
		}

		var dist int
		if j <= 1 {
			dist = int(j)
		} else {
			eb := uint8(j - 1)
			if bitCnt < eb {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
					a.refillBits(eb)
					bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
				}
			}
			extra := uint32(bitBuf >> (64 - eb))
			if eb <= bitCnt {
				bitBuf <<= eb
				bitCnt -= eb
			} else {
				bitBuf = 0
				bitCnt = 0
			}
			dist = (1 << eb) | int(extra)
		}

		copyOff := (ringPos - dist - 1) & arjDicMask
		n := min(matchLen, maxOut-outIdx)
		copyARJMatchToSlice(p[outIdx:outIdx+n], ring, ringPos, copyOff, n)
		ringPos += n
		outIdx += n
		if n < matchLen {
			a.copyOff = (copyOff + n) & arjDicMask
			a.copyRem = matchLen - n
			break
		}
	}

	a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
	a.ringPos = ringPos
	a.blockRem = blockRem
	a.written += int64(outIdx)

	if outIdx > 0 && a.verifyCRC {
		a.curCRC = crc32.Update(a.curCRC, crc32.IEEETable, p[:outIdx])
	}
	if retErr != nil {
		return outIdx, retErr
	}
	if a.written >= a.origSize && a.verifyCRC && !a.crcVerified {
		a.crcVerified = true
		if a.curCRC != a.wantCRC {
			return outIdx, fmt.Errorf("%w: arj CRC-32 mismatch (expected %08X, got %08X)", vfs.ErrCorruptArchive, a.wantCRC, a.curCRC)
		}
	}
	if outIdx == 0 && a.written >= a.origSize {
		return 0, io.EOF
	}
	return outIdx, nil
}

func (a *arjHuffReader) decodeAll(out []byte) error {
	maxOut := len(out)
	outIdx := 0
	bitBuf := a.bitBuf
	bitCnt := a.bitCnt
	inPos := a.inPos
	inEnd := a.inEnd
	inBuf := &a.inBuf
	blockRem := a.blockRem
	cTree := &a.cTree
	pTree := &a.pTree

	for outIdx < maxOut {
		if blockRem <= 0 {
			a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
			if err := a.nextBlock(); err != nil {
				return err
			}
			bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
			blockRem = a.blockRem
			if blockRem <= 0 {
				return io.ErrUnexpectedEOF
			}
		}
		blockRem--

		var sym uint16
		if cTree.isConst {
			sym = cTree.constSym
		} else {
			if bitCnt < arjHuffMax {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
					a.refillBits(arjHuffMax)
					bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
					if bitCnt == 0 {
						return io.ErrUnexpectedEOF
					}
				}
			}
			entry := cTree.primary[bitBuf>>(64-arjLUTBits)]
			n := uint8(entry >> 16)
			if n <= arjLUTBits {
				if n == 0 || n > bitCnt {
					return errARJInvalidCode
				}
				bitBuf <<= n
				bitCnt -= n
				sym = uint16(entry)
			} else {
				subBits := n - arjLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << arjLUTBits) >> (64 - subBits))
				subEntry := cTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					return errARJInvalidCode
				}
				bitBuf <<= totalLen
				bitCnt -= totalLen
				sym = uint16(subEntry)
			}
		}

		if sym < 256 {
			out[outIdx] = byte(sym)
			outIdx++
			continue
		}

		matchLen := int(sym) - 256 + arjMatchThres
		var j uint16
		if pTree.isConst {
			j = pTree.constSym
		} else {
			if bitCnt < arjHuffMax {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
					a.refillBits(arjHuffMax)
					bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
					if bitCnt == 0 {
						return io.ErrUnexpectedEOF
					}
				}
			}
			entry := pTree.primary[bitBuf>>(64-arjLUTBits)]
			n := uint8(entry >> 16)
			if n <= arjLUTBits {
				if n == 0 || n > bitCnt {
					return errARJInvalidCode
				}
				bitBuf <<= n
				bitCnt -= n
				j = uint16(entry)
			} else {
				subBits := n - arjLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << arjLUTBits) >> (64 - subBits))
				subEntry := pTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					return errARJInvalidCode
				}
				bitBuf <<= totalLen
				bitCnt -= totalLen
				j = uint16(subEntry)
			}
		}

		var dist int
		if j <= 1 {
			dist = int(j)
		} else {
			eb := uint8(j - 1)
			if bitCnt < eb {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					a.bitBuf, a.bitCnt, a.inPos, a.inEnd = bitBuf, bitCnt, inPos, inEnd
					a.refillBits(eb)
					bitBuf, bitCnt, inPos, inEnd = a.bitBuf, a.bitCnt, a.inPos, a.inEnd
				}
			}
			extra := uint32(bitBuf >> (64 - eb))
			if eb <= bitCnt {
				bitBuf <<= eb
				bitCnt -= eb
			} else {
				bitBuf = 0
				bitCnt = 0
			}
			dist = (1 << eb) | int(extra)
		}

		n := min(matchLen, maxOut-outIdx)
		off := outIdx - dist - 1
		if off < 0 {
			zeros := min(n, -off)
			clear(out[outIdx : outIdx+zeros])
			outIdx += zeros
			n -= zeros
			off = 0
		}
		if n > 0 {
			if dist == 0 {
				b := out[outIdx-1]
				dst := out[outIdx : outIdx+n]
				for i := range dst {
					dst[i] = b
				}
			} else if dist+1 >= n {
				copy(out[outIdx:outIdx+n], out[off:off+n])
			} else {
				for i := 0; i < n; i++ {
					out[outIdx+i] = out[off+i]
				}
			}
			outIdx += n
		}
	}
	return nil
}

var arjM4DecPool = sync.Pool{
	New: func() any {
		return new(arjMethod4Reader)
	},
}

type arjMethod4Reader struct {
	arjMSBInput
	closed      bool
	origSize    int64
	written     int64
	ring        [arjDicSize]byte
	ringPos     int
	copyRem     int
	copyOff     int
	verifyCRC   bool
	crcVerified bool
	wantCRC     uint32
	curCRC      uint32
}

func newARJMethod4Reader(r io.Reader, origSize int64) *arjMethod4Reader {
	return acquireARJMethod4Reader(r, nil, 0, 0, origSize, false, 0)
}

func acquireARJMethod4ReaderAt(ra io.ReaderAt, off, compSize, origSize int64, verifyCRC bool, wantCRC uint32) *arjMethod4Reader {
	return acquireARJMethod4Reader(nil, ra, off, compSize, origSize, verifyCRC, wantCRC)
}

func acquireARJMethod4Reader(r io.Reader, ra io.ReaderAt, off, compSize, origSize int64, verifyCRC bool, wantCRC uint32) *arjMethod4Reader {
	a := arjM4DecPool.Get().(*arjMethod4Reader)
	a.arjMSBInput.reset(r, ra, off, compSize)
	a.closed = false
	a.origSize = origSize
	a.written = 0
	a.ringPos = 0
	a.copyRem = 0
	a.copyOff = 0
	a.verifyCRC = verifyCRC
	a.crcVerified = false
	a.wantCRC = wantCRC
	a.curCRC = 0
	clear(a.ring[:])
	return a
}

func (a *arjMethod4Reader) Close() error {
	if !a.closed {
		a.closed = true
		a.r = nil
		a.ra = nil
		arjM4DecPool.Put(a)
	}
	return nil
}

func (a *arjMethod4Reader) decodeLen() int {
	width := uint8(0)
	for width < 7 && a.readBits(1) != 0 {
		width++
	}
	if width == 0 {
		return 0
	}
	return ((1 << width) - 1) + int(a.readBits(width))
}

func (a *arjMethod4Reader) decodePtr() int {
	width := uint8(0)
	for width < 4 && a.readBits(1) != 0 {
		width++
	}
	return (((1 << width) - 1) << 9) + int(a.readBits(width+9))
}

func (a *arjMethod4Reader) Read(p []byte) (int, error) {
	if a.written >= a.origSize {
		if a.verifyCRC && !a.crcVerified {
			a.crcVerified = true
			if a.curCRC != a.wantCRC {
				return 0, fmt.Errorf("%w: arj CRC-32 mismatch (expected %08X, got %08X)", vfs.ErrCorruptArchive, a.wantCRC, a.curCRC)
			}
		}
		return 0, io.EOF
	}
	maxOut := len(p)
	if rem := a.origSize - a.written; int64(maxOut) > rem {
		maxOut = int(rem)
	}
	outIdx := 0
	if a.copyRem > 0 {
		n := min(a.copyRem, maxOut)
		copyARJMatchToSlice(p[:n], &a.ring, a.ringPos, a.copyOff, n)
		a.ringPos += n
		outIdx += n
		a.copyOff = (a.copyOff + n) & arjDicMask
		a.copyRem -= n
	}
	for outIdx < maxOut {
		if a.bitCnt == 0 {
			a.refillBits(16)
			if a.bitCnt == 0 {
				break
			}
		}
		c := a.decodeLen()
		if c == 0 {
			b := byte(a.readBits(8))
			a.ring[a.ringPos&arjDicMask] = b
			a.ringPos++
			p[outIdx] = b
			outIdx++
			continue
		}
		matchLen := c + 2
		dist := a.decodePtr()
		copyOff := (a.ringPos - dist - 1) & arjDicMask
		n := min(matchLen, maxOut-outIdx)
		copyARJMatchToSlice(p[outIdx:outIdx+n], &a.ring, a.ringPos, copyOff, n)
		a.ringPos += n
		outIdx += n
		if n < matchLen {
			a.copyOff = (copyOff + n) & arjDicMask
			a.copyRem = matchLen - n
			break
		}
	}
	a.written += int64(outIdx)
	if outIdx > 0 && a.verifyCRC {
		a.curCRC = crc32.Update(a.curCRC, crc32.IEEETable, p[:outIdx])
	}
	if a.written >= a.origSize && a.verifyCRC && !a.crcVerified {
		a.crcVerified = true
		if a.curCRC != a.wantCRC {
			return outIdx, fmt.Errorf("%w: arj CRC-32 mismatch (expected %08X, got %08X)", vfs.ErrCorruptArchive, a.wantCRC, a.curCRC)
		}
	}
	if outIdx == 0 && a.written >= a.origSize {
		return 0, io.EOF
	}
	return outIdx, nil
}

func (a *arjMethod4Reader) decodeAll(out []byte) error {
	maxOut := len(out)
	outIdx := 0
	for outIdx < maxOut {
		if a.bitCnt == 0 {
			a.refillBits(16)
			if a.bitCnt == 0 {
				return io.ErrUnexpectedEOF
			}
		}
		c := a.decodeLen()
		if c == 0 {
			out[outIdx] = byte(a.readBits(8))
			outIdx++
			continue
		}
		matchLen := c + 2
		dist := a.decodePtr()
		n := min(matchLen, maxOut-outIdx)
		off := outIdx - dist - 1
		if off < 0 {
			zeros := min(n, -off)
			clear(out[outIdx : outIdx+zeros])
			outIdx += zeros
			n -= zeros
			off = 0
		}
		if n > 0 {
			if dist == 0 {
				b := out[outIdx-1]
				dst := out[outIdx : outIdx+n]
				for i := range dst {
					dst[i] = b
				}
			} else if dist+1 >= n {
				copy(out[outIdx:outIdx+n], out[off:off+n])
			} else {
				for i := 0; i < n; i++ {
					out[outIdx+i] = out[off+i]
				}
			}
			outIdx += n
		}
	}
	return nil
}
