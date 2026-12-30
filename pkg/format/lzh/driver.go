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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "lzh",
		MinLevel:       0,
		MaxLevel:       9,
		DefaultLevel:   5,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newLZHWriter(ctx, w, opts)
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

	switch loc.method {
	case "-lh0-", "-lz4-":
		sec := io.NewSectionReader(lr.r, loc.dataOffset, loc.compSize)
		return &crc16VerifyReader{r: sec, wantCRC: loc.crc16}, nil
	case "-lh4-":
		return acquireLhaHuffmanReaderAt(lr.r, loc.dataOffset, loc.compSize, loc.origSize, 12, 14, 4, true, loc.crc16), nil
	case "-lh5-":
		return acquireLhaHuffmanReaderAt(lr.r, loc.dataOffset, loc.compSize, loc.origSize, 13, 14, 4, true, loc.crc16), nil
	case "-lh6-":
		return acquireLhaHuffmanReaderAt(lr.r, loc.dataOffset, loc.compSize, loc.origSize, 15, 16, 5, true, loc.crc16), nil
	case "-lh7-":
		return acquireLhaHuffmanReaderAt(lr.r, loc.dataOffset, loc.compSize, loc.origSize, 16, 17, 5, true, loc.crc16), nil
	default:
		return nil, fmt.Errorf("%w: lzh method %s", vfs.ErrUnsupportedFormat, loc.method)
	}
}

type bufferedEntrySink interface {
	ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error
}

func methodHuffParams(method string) (dicBits uint8, np int, pBit uint8, isStore, supported bool) {
	switch method {
	case "-lh0-", "-lz4-":
		return 0, 0, 0, true, true
	case "-lh4-":
		return 12, 14, 4, false, true
	case "-lh5-":
		return 13, 14, 4, false, true
	case "-lh6-":
		return 15, 16, 5, false, true
	case "-lh7-":
		return 16, 17, 5, false, true
	default:
		return 0, 0, 0, false, false
	}
}

func (lr *lzhReader) decodeEntryToBuf(id vfs.EntryID, out []byte) error {
	loc := lr.locs[id]
	if loc.dataOffset < 0 || loc.dataOffset+loc.compSize > lr.size {
		return vfs.ErrCorruptArchive
	}
	dicBits, np, pBit, isStore, ok := methodHuffParams(loc.method)
	if !ok {
		return fmt.Errorf("%w: lzh method %s", vfs.ErrUnsupportedFormat, loc.method)
	}
	if isStore {
		if int64(len(out)) > loc.compSize {
			return io.ErrUnexpectedEOF
		}
		if _, err := readFullAt(lr.r, out, loc.dataOffset); err != nil {
			return err
		}
		gotCRC := updateCRC16(0, out)
		if gotCRC != loc.crc16 {
			return fmt.Errorf("%w: lzh CRC-16 mismatch (expected %04X, got %04X)", vfs.ErrCorruptArchive, loc.crc16, gotCRC)
		}
		return nil
	}
	dec := acquireLhaHuffmanReaderAt(lr.r, loc.dataOffset, loc.compSize, loc.origSize, dicBits, np, pBit, false, 0)
	defer dec.Close()
	if err := dec.decodeAll(out); err != nil {
		return err
	}
	gotCRC := updateCRC16(0, out)
	if gotCRC != loc.crc16 {
		return fmt.Errorf("%w: lzh CRC-16 mismatch (expected %04X, got %04X)", vfs.ErrCorruptArchive, loc.crc16, gotCRC)
	}
	return nil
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

func (lr *lzhReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(lr.entries))
		for i := range lr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}

	var regular []vfs.EntryID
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
			e := &lr.entries[id]
			if hasBufSink && e.UncompressedSize > 0 && e.UncompressedSize <= vfs.LargeBufSize {
				buf := vfs.GetLargeBuf()
				out := buf[:int(e.UncompressedSize)]
				err := lr.decodeEntryToBuf(id, out)
				if err == nil {
					err = bsink.ConsumeBufferedEntry(ctx, e, out)
				}
				vfs.PutLargeBuf(buf)
				if err != nil {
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
				e := &lr.entries[id]
				if hasBufSink && e.UncompressedSize > 0 && e.UncompressedSize <= vfs.LargeBufSize {
					out := localBuf[:int(e.UncompressedSize)]
					if err := lr.decodeEntryToBuf(id, out); err != nil {
						recordErr(err)
						return
					}
					if err := bsink.ConsumeBufferedEntry(runCtx, e, out); err != nil {
						recordErr(err)
						return
					}
					continue
				}
				rc, err := lr.OpenEntry(runCtx, id)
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

func (lr *lzhReader) Close() error { return nil }

// --- CRC-16-ARC Slicing-by-8 Verification Wrapper ---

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

var crc16Slicing8 = func() [8][256]uint16 {
	var tab [8][256]uint16
	tab[0] = crc16Table
	for i := range 256 {
		c := tab[0][i]
		for k := 1; k < 8; k++ {
			c = tab[0][c&0xff] ^ (c >> 8)
			tab[k][i] = c
		}
	}
	return tab
}()

func updateCRC16(c uint16, p []byte) uint16 {
	for len(p) >= 8 {
		v := uint64(c) ^ binary.LittleEndian.Uint64(p[:8])
		c = crc16Slicing8[7][byte(v)] ^
			crc16Slicing8[6][byte(v>>8)] ^
			crc16Slicing8[5][byte(v>>16)] ^
			crc16Slicing8[4][byte(v>>24)] ^
			crc16Slicing8[3][byte(v>>32)] ^
			crc16Slicing8[2][byte(v>>40)] ^
			crc16Slicing8[1][byte(v>>48)] ^
			crc16Slicing8[0][byte(v>>56)]
		p = p[8:]
	}
	for _, b := range p {
		c = crc16Table[(c^uint16(b))&0xff] ^ (c >> 8)
	}
	return c
}

type crc16VerifyReader struct {
	r       io.Reader
	closer  io.Closer
	wantCRC uint16
	curCRC  uint16
}

func (c *crc16VerifyReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.curCRC = updateCRC16(c.curCRC, p[:n])
	}
	if err == io.EOF && c.curCRC != c.wantCRC {
		return n, fmt.Errorf("%w: lzh CRC-16 mismatch (expected %04X, got %04X)", vfs.ErrCorruptArchive, c.wantCRC, c.curCRC)
	}
	return n, err
}

func (c *crc16VerifyReader) Close() error {
	if c.closer != nil {
		cl := c.closer
		c.closer = nil
		return cl.Close()
	}
	return nil
}

// --- Pure-Go LHA Canonical Static Huffman + LZSS Decoder (-lh4-/-lh5-/-lh6-/-lh7-) ---

const (
	lhaLUTBits = 12
	lhaLUTSize = 1 << lhaLUTBits // 4096
)

var (
	errLHAInvalidCode = errors.New("lzh: invalid canonical huffman code")
	errLHACodeTooLong = errors.New("lzh: huffman code length exceeds 16 bits")
	errLHACorruptTree = errors.New("lzh: corrupt canonical huffman tree")
)

type lhaHuffTable struct {
	isConst  bool
	constSym uint16
	primary  [lhaLUTSize]uint32 // 0 = invalid; [31..16] = codeLen (1..12) or prefixMaxLen (13..16), [15..0] = sym or subOff
	sub      []uint32           // secondary lookup tables for 13..16-bit codes
}

type lhaLongSym struct {
	sym  uint16
	len  uint8
	code uint32
}

func buildLhaHuffTableInto(t *lhaHuffTable, lengths []uint8, constSym int, isConst bool, prefixMax *[lhaLUTSize]uint8) error {
	if isConst {
		t.isConst = true
		t.constSym = uint16(constSym)
		return nil
	}
	var count [huffMaxBits + 1]uint16
	maxBits := 0
	for _, l := range lengths {
		if int(l) > huffMaxBits {
			return errLHACodeTooLong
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
	var nextCode [huffMaxBits + 1]uint32
	for bits := 1; bits <= maxBits; bits++ {
		code = (code + uint32(count[bits-1])) << 1
		nextCode[bits] = code
	}

	if maxBits <= lhaLUTBits {
		for sym, l := range lengths {
			if l == 0 {
				continue
			}
			c := nextCode[l]
			nextCode[l]++
			shift := lhaLUTBits - int(l)
			fillStart := int(c << shift)
			fillCount := 1 << shift
			if fillStart+fillCount > lhaLUTSize {
				return errLHACorruptTree
			}
			entry := (uint32(l) << 16) | uint32(sym)
			for k := 0; k < fillCount; k++ {
				t.primary[fillStart+k] = entry
			}
		}
		return nil
	}

	var longBuf [cTreeSymbols]lhaLongSym
	nLong := 0
	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		c := nextCode[l]
		nextCode[l]++
		if l <= lhaLUTBits {
			shift := lhaLUTBits - int(l)
			fillStart := int(c << shift)
			fillCount := 1 << shift
			if fillStart+fillCount > lhaLUTSize {
				return errLHACorruptTree
			}
			entry := (uint32(l) << 16) | uint32(sym)
			for k := 0; k < fillCount; k++ {
				t.primary[fillStart+k] = entry
			}
			continue
		}
		p := int(c >> (l - lhaLUTBits))
		if p >= lhaLUTSize {
			return errLHACorruptTree
		}
		if l > prefixMax[p] {
			prefixMax[p] = l
		}
		longBuf[nLong] = lhaLongSym{sym: uint16(sym), len: l, code: c}
		nLong++
	}

	t.sub = t.sub[:0]
	for i := 0; i < nLong; i++ {
		ls := longBuf[i]
		p := int(ls.code >> (ls.len - lhaLUTBits))
		var pMax uint8
		var subOff int
		if t.primary[p] == 0 {
			pMax = prefixMax[p]
			prefixMax[p] = 0
			subBits := pMax - lhaLUTBits
			subSize := 1 << subBits
			subOff = len(t.sub)
			if subOff > 0xffff {
				clear(prefixMax[:])
				return errLHACorruptTree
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
		remBits := ls.len - lhaLUTBits
		subSuffix := ls.code & ((uint32(1) << remBits) - 1)
		fillBits := pMax - ls.len
		subStart := subOff + int(subSuffix<<fillBits)
		subCount := 1 << fillBits
		if subStart+subCount > len(t.sub) {
			clear(prefixMax[:])
			return errLHACorruptTree
		}
		entry := (uint32(ls.len) << 16) | uint32(ls.sym)
		for k := 0; k < subCount; k++ {
			t.sub[subStart+k] = entry
		}
	}
	return nil
}

var lhaDecPool = sync.Pool{
	New: func() any {
		return new(lhaHuffmanReader)
	},
}

type lhaHuffmanReader struct {
	r      io.Reader
	ra     io.ReaderAt
	raOff  int64
	raRem  int64
	eof    bool
	closed bool

	inBuf  [64 << 10]byte
	inPos  int
	inEnd  int
	bitBuf uint64
	bitCnt uint8

	origSize int64
	written  int64

	np      int
	pBit    uint8
	dicSize int
	dicMask int
	ring    [64 << 10]byte
	ringPos int

	blockRem int
	copyRem  int
	copyOff  int

	verifyCRC   bool
	crcVerified bool
	wantCRC     uint16
	curCRC      uint16

	cLens     [cTreeSymbols]uint8
	pLens     [32]uint8
	tLens     [tTreeSymbols]uint8
	prefixMax [lhaLUTSize]uint8
	cTree     lhaHuffTable
	pTree     lhaHuffTable
	tTree     lhaHuffTable
}

func newLhaHuffmanReader(r io.Reader, origSize int64, dicBits uint8, np int, pBit uint8) (*lhaHuffmanReader, error) {
	dec := acquireLhaHuffmanReader(r, nil, 0, 0, origSize, dicBits, np, pBit, false, 0)
	return dec, nil
}

func acquireLhaHuffmanReaderAt(ra io.ReaderAt, off, compSize, origSize int64, dicBits uint8, np int, pBit uint8, verifyCRC bool, wantCRC uint16) *lhaHuffmanReader {
	return acquireLhaHuffmanReader(nil, ra, off, compSize, origSize, dicBits, np, pBit, verifyCRC, wantCRC)
}

func acquireLhaHuffmanReader(r io.Reader, ra io.ReaderAt, raOff, raRem, origSize int64, dicBits uint8, np int, pBit uint8, verifyCRC bool, wantCRC uint16) *lhaHuffmanReader {
	l := lhaDecPool.Get().(*lhaHuffmanReader)
	dicSize := 1 << dicBits
	l.r = r
	l.ra = ra
	l.raOff = raOff
	l.raRem = raRem
	l.eof = false
	l.closed = false
	l.inPos = 0
	l.inEnd = 0
	l.bitBuf = 0
	l.bitCnt = 0
	l.origSize = origSize
	l.written = 0
	l.np = np
	l.pBit = pBit
	l.dicSize = dicSize
	l.dicMask = dicSize - 1
	l.ringPos = 0
	l.blockRem = 0
	l.copyRem = 0
	l.copyOff = 0
	l.verifyCRC = verifyCRC
	l.crcVerified = false
	l.wantCRC = wantCRC
	l.curCRC = 0
	clear(l.ring[:dicSize])
	return l
}

func (l *lhaHuffmanReader) Close() error {
	if !l.closed {
		l.closed = true
		l.r = nil
		l.ra = nil
		lhaDecPool.Put(l)
	}
	return nil
}

func (l *lhaHuffmanReader) fillInput() {
	if l.eof {
		return
	}
	rem := l.inEnd - l.inPos
	if rem > 0 && l.inPos > 0 {
		copy(l.inBuf[:rem], l.inBuf[l.inPos:l.inEnd])
	}
	l.inPos = 0
	l.inEnd = rem
	for l.inEnd < len(l.inBuf) {
		if l.ra != nil {
			if l.raRem <= 0 {
				l.eof = true
				return
			}
			want := len(l.inBuf) - l.inEnd
			if int64(want) > l.raRem {
				want = int(l.raRem)
			}
			n, err := l.ra.ReadAt(l.inBuf[l.inEnd:l.inEnd+want], l.raOff)
			l.inEnd += n
			l.raOff += int64(n)
			l.raRem -= int64(n)
			if err != nil || n == 0 {
				if err == io.EOF || l.raRem <= 0 || n == 0 {
					l.eof = true
				}
				return
			}
			if l.raRem <= 0 {
				l.eof = true
				return
			}
			return
		}
		n, err := l.r.Read(l.inBuf[l.inEnd:])
		l.inEnd += n
		if err != nil {
			if err == io.EOF || n == 0 {
				l.eof = true
			}
			return
		}
		if n == 0 {
			l.eof = true
			return
		}
		return
	}
}

func (l *lhaHuffmanReader) refillBits(need uint8) {
	if l.bitCnt <= 32 && l.inPos+4 <= l.inEnd {
		v := binary.BigEndian.Uint32(l.inBuf[l.inPos : l.inPos+4])
		l.bitBuf |= uint64(v) << (32 - l.bitCnt)
		l.inPos += 4
		l.bitCnt += 32
		if l.bitCnt >= need {
			return
		}
	}
	for l.bitCnt <= 56 {
		if l.inPos >= l.inEnd {
			l.fillInput()
			if l.inPos+4 <= l.inEnd && l.bitCnt <= 32 {
				v := binary.BigEndian.Uint32(l.inBuf[l.inPos : l.inPos+4])
				l.bitBuf |= uint64(v) << (32 - l.bitCnt)
				l.inPos += 4
				l.bitCnt += 32
				continue
			}
			if l.inPos >= l.inEnd {
				break
			}
		}
		l.bitBuf |= uint64(l.inBuf[l.inPos]) << (56 - l.bitCnt)
		l.inPos++
		l.bitCnt += 8
	}
}

func (l *lhaHuffmanReader) readBits(n uint8) uint32 {
	if n == 0 {
		return 0
	}
	if l.bitCnt < n {
		l.refillBits(n)
	}
	v := uint32(l.bitBuf >> (64 - n))
	if n <= l.bitCnt {
		l.bitBuf <<= n
		l.bitCnt -= n
	} else {
		l.bitBuf = 0
		l.bitCnt = 0
	}
	return v
}

func (l *lhaHuffmanReader) peekBits(n uint8) uint32 {
	if n == 0 {
		return 0
	}
	if l.bitCnt < n {
		l.refillBits(n)
	}
	return uint32(l.bitBuf >> (64 - n))
}

func (l *lhaHuffmanReader) dropBits(n uint8) {
	if n <= l.bitCnt {
		l.bitBuf <<= n
		l.bitCnt -= n
	} else {
		l.bitBuf = 0
		l.bitCnt = 0
	}
}

func (l *lhaHuffmanReader) decodeTable(t *lhaHuffTable) (uint16, error) {
	if t.isConst {
		return t.constSym, nil
	}
	if l.bitCnt < huffMaxBits {
		l.refillBits(huffMaxBits)
		if l.bitCnt == 0 {
			return 0, io.EOF
		}
	}
	entry := t.primary[l.bitBuf>>(64-lhaLUTBits)]
	n := uint8(entry >> 16)
	if n <= lhaLUTBits {
		if n == 0 || n > l.bitCnt {
			return 0, errLHAInvalidCode
		}
		l.bitBuf <<= n
		l.bitCnt -= n
		return uint16(entry), nil
	}
	subBits := n - lhaLUTBits
	subOff := uint32(uint16(entry))
	subIdx := uint32((l.bitBuf << lhaLUTBits) >> (64 - subBits))
	subEntry := t.sub[subOff+subIdx]
	totalLen := uint8(subEntry >> 16)
	if totalLen == 0 || totalLen > l.bitCnt {
		return 0, errLHAInvalidCode
	}
	l.bitBuf <<= totalLen
	l.bitCnt -= totalLen
	return uint16(subEntry), nil
}

func (l *lhaHuffmanReader) readPTInto(t *lhaHuffTable, lens []uint8, nn int, nBit uint8, special int) error {
	n := int(l.readBits(nBit))
	if n == 0 {
		c := int(l.readBits(nBit))
		return buildLhaHuffTableInto(t, nil, c, true, &l.prefixMax)
	}
	if n > nn {
		n = nn
	}
	clear(lens[:nn])
	i := 0
	for i < n {
		c := int(l.peekBits(3))
		l.dropBits(3)
		if c == 7 {
			for l.readBits(1) != 0 {
				c++
				if c > huffMaxBits {
					break
				}
			}
		}
		lens[i] = uint8(c)
		i++
		if i == special {
			skip := int(l.readBits(2))
			for skip > 0 && i < n {
				lens[i] = 0
				i++
				skip--
			}
		}
	}
	return buildLhaHuffTableInto(t, lens[:nn], 0, false, &l.prefixMax)
}

func (l *lhaHuffmanReader) readCTreeInto() error {
	n := int(l.readBits(9))
	if n == 0 {
		c := int(l.readBits(9))
		return buildLhaHuffTableInto(&l.cTree, nil, c, true, &l.prefixMax)
	}
	if n > cTreeSymbols {
		n = cTreeSymbols
	}
	lens := l.cLens[:cTreeSymbols]
	clear(lens)
	i := 0
	for i < n {
		sym, err := l.decodeTable(&l.tTree)
		if err != nil {
			return err
		}
		c := int(sym)
		if c <= 2 {
			switch c {
			case 0:
				c = 1
			case 1:
				c = int(l.readBits(4)) + 3
			default:
				c = int(l.readBits(9)) + 20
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
	return buildLhaHuffTableInto(&l.cTree, lens, 0, false, &l.prefixMax)
}

func (l *lhaHuffmanReader) nextBlock() error {
	if l.bitCnt < 16 {
		l.refillBits(16)
		if l.eof && l.bitCnt == 0 {
			return io.EOF
		}
	}
	l.blockRem = int(l.readBits(16))
	if l.blockRem == 0 && l.eof {
		return io.EOF
	}
	if err := l.readPTInto(&l.tTree, l.tLens[:], tTreeSymbols, 5, 3); err != nil {
		return err
	}
	if err := l.readCTreeInto(); err != nil {
		return err
	}
	return l.readPTInto(&l.pTree, l.pLens[:], l.np, l.pBit, -1)
}

func (l *lhaHuffmanReader) copyMatchToSlice(p []byte, ring *[64 << 10]byte, dicSize, dicMask, ringPos, copyOff, n int) {
	rp := ringPos & dicMask
	co := copyOff & dicMask
	dist := (ringPos - copyOff - 1) & dicMask
	if rp+n <= dicSize && co+n <= dicSize {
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
		b := ring[(copyOff+i)&dicMask]
		ring[(ringPos+i)&dicMask] = b
		p[i] = b
	}
}

func (l *lhaHuffmanReader) Read(p []byte) (int, error) {
	if l.written >= l.origSize {
		if l.verifyCRC && !l.crcVerified {
			l.crcVerified = true
			if l.curCRC != l.wantCRC {
				return 0, fmt.Errorf("%w: lzh CRC-16 mismatch (expected %04X, got %04X)", vfs.ErrCorruptArchive, l.wantCRC, l.curCRC)
			}
		}
		return 0, io.EOF
	}
	maxOut := len(p)
	if rem := l.origSize - l.written; int64(maxOut) > rem {
		maxOut = int(rem)
	}
	if maxOut == 0 {
		return 0, nil
	}

	outIdx := 0
	ring := &l.ring
	dicSize := l.dicSize
	dicMask := l.dicMask
	ringPos := l.ringPos

	if l.copyRem > 0 {
		n := min(l.copyRem, maxOut)
		l.copyMatchToSlice(p[:n], ring, dicSize, dicMask, ringPos, l.copyOff, n)
		ringPos += n
		outIdx += n
		l.copyOff = (l.copyOff + n) & dicMask
		l.copyRem -= n
	}

	bitBuf := l.bitBuf
	bitCnt := l.bitCnt
	inPos := l.inPos
	inEnd := l.inEnd
	inBuf := &l.inBuf
	blockRem := l.blockRem
	cTree := &l.cTree
	pTree := &l.pTree
	var retErr error

	for outIdx < maxOut {
		if blockRem <= 0 {
			l.bitBuf, l.bitCnt, l.inPos, l.inEnd, l.ringPos = bitBuf, bitCnt, inPos, inEnd, ringPos
			if err := l.nextBlock(); err != nil {
				bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
				blockRem = l.blockRem
				if err != io.EOF || outIdx == 0 {
					retErr = err
				}
				break
			}
			bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
			blockRem = l.blockRem
			if blockRem <= 0 {
				break
			}
		}
		blockRem--

		var sym uint16
		if cTree.isConst {
			sym = cTree.constSym
		} else {
			if bitCnt < huffMaxBits {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
					l.refillBits(huffMaxBits)
					bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
					if bitCnt == 0 {
						retErr = io.ErrUnexpectedEOF
						break
					}
				}
			}
			entry := cTree.primary[bitBuf>>(64-lhaLUTBits)]
			n := uint8(entry >> 16)
			if n <= lhaLUTBits {
				if n == 0 || n > bitCnt {
					retErr = errLHAInvalidCode
					break
				}
				bitBuf <<= n
				bitCnt -= n
				sym = uint16(entry)
			} else {
				subBits := n - lhaLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << lhaLUTBits) >> (64 - subBits))
				subEntry := cTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					retErr = errLHAInvalidCode
					break
				}
				bitBuf <<= totalLen
				bitCnt -= totalLen
				sym = uint16(subEntry)
			}
		}

		if sym < 256 {
			b := byte(sym)
			ring[ringPos&dicMask] = b
			ringPos++
			p[outIdx] = b
			outIdx++
			continue
		}

		matchLen := int(sym) - 256 + matchThresh
		var j uint16
		if pTree.isConst {
			j = pTree.constSym
		} else {
			if bitCnt < huffMaxBits {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
					l.refillBits(huffMaxBits)
					bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
					if bitCnt == 0 {
						retErr = io.ErrUnexpectedEOF
						break
					}
				}
			}
			entry := pTree.primary[bitBuf>>(64-lhaLUTBits)]
			n := uint8(entry >> 16)
			if n <= lhaLUTBits {
				if n == 0 || n > bitCnt {
					retErr = errLHAInvalidCode
					break
				}
				bitBuf <<= n
				bitCnt -= n
				j = uint16(entry)
			} else {
				subBits := n - lhaLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << lhaLUTBits) >> (64 - subBits))
				subEntry := pTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					retErr = errLHAInvalidCode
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
					l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
					l.refillBits(eb)
					bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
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

		copyOff := (ringPos - dist - 1) & dicMask
		n := min(matchLen, maxOut-outIdx)
		l.copyMatchToSlice(p[outIdx:outIdx+n], ring, dicSize, dicMask, ringPos, copyOff, n)
		ringPos += n
		outIdx += n
		if n < matchLen {
			l.copyOff = (copyOff + n) & dicMask
			l.copyRem = matchLen - n
			break
		}
	}

	l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
	l.ringPos = ringPos
	l.blockRem = blockRem
	l.written += int64(outIdx)

	if outIdx > 0 && l.verifyCRC {
		l.curCRC = updateCRC16(l.curCRC, p[:outIdx])
	}
	if retErr != nil {
		return outIdx, retErr
	}
	if l.written >= l.origSize && l.verifyCRC && !l.crcVerified {
		l.crcVerified = true
		if l.curCRC != l.wantCRC {
			return outIdx, fmt.Errorf("%w: lzh CRC-16 mismatch (expected %04X, got %04X)", vfs.ErrCorruptArchive, l.wantCRC, l.curCRC)
		}
	}
	if outIdx == 0 && l.written >= l.origSize {
		return 0, io.EOF
	}
	return outIdx, nil
}

func (l *lhaHuffmanReader) decodeAll(out []byte) error {
	maxOut := len(out)
	outIdx := 0
	bitBuf := l.bitBuf
	bitCnt := l.bitCnt
	inPos := l.inPos
	inEnd := l.inEnd
	inBuf := &l.inBuf
	blockRem := l.blockRem
	cTree := &l.cTree
	pTree := &l.pTree

	for outIdx < maxOut {
		if blockRem <= 0 {
			l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
			if err := l.nextBlock(); err != nil {
				return err
			}
			bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
			blockRem = l.blockRem
			if blockRem <= 0 {
				return io.ErrUnexpectedEOF
			}
		}
		blockRem--

		var sym uint16
		if cTree.isConst {
			sym = cTree.constSym
		} else {
			if bitCnt < huffMaxBits {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
					l.refillBits(huffMaxBits)
					bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
					if bitCnt == 0 {
						return io.ErrUnexpectedEOF
					}
				}
			}
			entry := cTree.primary[bitBuf>>(64-lhaLUTBits)]
			n := uint8(entry >> 16)
			if n <= lhaLUTBits {
				if n == 0 || n > bitCnt {
					return errLHAInvalidCode
				}
				bitBuf <<= n
				bitCnt -= n
				sym = uint16(entry)
			} else {
				subBits := n - lhaLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << lhaLUTBits) >> (64 - subBits))
				subEntry := cTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					return errLHAInvalidCode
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

		matchLen := int(sym) - 256 + matchThresh
		var j uint16
		if pTree.isConst {
			j = pTree.constSym
		} else {
			if bitCnt < huffMaxBits {
				if bitCnt <= 32 && inPos+4 <= inEnd {
					v := binary.BigEndian.Uint32(inBuf[inPos : inPos+4])
					bitBuf |= uint64(v) << (32 - bitCnt)
					inPos += 4
					bitCnt += 32
				} else {
					l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
					l.refillBits(huffMaxBits)
					bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
					if bitCnt == 0 {
						return io.ErrUnexpectedEOF
					}
				}
			}
			entry := pTree.primary[bitBuf>>(64-lhaLUTBits)]
			n := uint8(entry >> 16)
			if n <= lhaLUTBits {
				if n == 0 || n > bitCnt {
					return errLHAInvalidCode
				}
				bitBuf <<= n
				bitCnt -= n
				j = uint16(entry)
			} else {
				subBits := n - lhaLUTBits
				subOff := uint32(uint16(entry))
				subIdx := uint32((bitBuf << lhaLUTBits) >> (64 - subBits))
				subEntry := pTree.sub[subOff+subIdx]
				totalLen := uint8(subEntry >> 16)
				if totalLen == 0 || totalLen > bitCnt {
					return errLHAInvalidCode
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
					l.bitBuf, l.bitCnt, l.inPos, l.inEnd = bitBuf, bitCnt, inPos, inEnd
					l.refillBits(eb)
					bitBuf, bitCnt, inPos, inEnd = l.bitBuf, l.bitCnt, l.inPos, l.inEnd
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

// Unused helper guard if path is needed in future helpers.
var _ = path.Clean
