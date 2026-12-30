// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package iso implements a pure-Go random-access ISO 9660 (ECMA-119) VFS driver
// with Joliet UCS-2BE long filenames and Rock Ridge SUSP/RRIP POSIX extensions.
package iso

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	defaultSectorSize = 2048
	pvdStartOffset    = 16 * defaultSectorSize
	maxVDScan         = 64
	maxDirDepth       = 64
	maxEntriesLimit   = 1_000_000
)

var cd001Magic = []byte("CD001")

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, searching, and extraction for ISO 9660 images.
type Driver struct{}

func (Driver) ID() string { return "iso" }

func (Driver) Extensions() []string { return []string{".iso", ".udf", ".dmg"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if sz >= pvdStartOffset+defaultSectorSize {
			var sig [8]byte
			if n, _ := src.ReadAt(sig[:], pvdStartOffset); n >= 6 {
				if bytes.Equal(sig[1:6], cd001Magic) && (sig[0] <= 2 || sig[0] == 255) {
					if wrapped != "" {
						return 99
					}
					return 100
				}
			}
		}
	}
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".iso") {
		return 30
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "iso",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newISOWriter(ctx, w, opts)
}

type dirRecord struct {
	extentLBA  uint32
	dataLen    uint32
	modTime    time.Time
	flags      byte
	rawName    []byte
	systemUse  []byte
	rrName     string
	rrMode     fs.FileMode
	hasRRMode  bool
	rrSymlink  string
	hasRRField bool
}

type isoReader struct {
	r         io.ReaderAt
	size      int64
	blockSize int64
	comment   string
	entries   []vfs.Entry
	extents   [][]isoExtent
}

type isoExtent struct {
	offset int64
	length int64
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size >= 28 {
		var lead [28]byte
		n, _ := r.ReadAt(lead[:], 0)
		r, opts.Size, _ = vfs.UnwrapDiskContainer(r, opts.Size, lead[:n])
	}
	if opts.Size < pvdStartOffset+defaultSectorSize {
		return nil, vfs.ErrCorruptArchive
	}

	var (
		hasPVD        bool
		pvdRoot       dirRecord
		pvdBlockSize  int64 = defaultSectorSize
		volumeLabel   string
		hasJoliet     bool
		jolietRoot    dirRecord
		jolietBlkSize int64 = defaultSectorSize
	)

	// Read initial VD window (sectors 16..23) in a single ReadAt; expand only if needed up to maxVDScan.
	const initialVDSectors = 8
	vdStart := int64(16) * defaultSectorSize
	vdWindowEnd := min(opts.Size, vdStart+int64(maxVDScan)*defaultSectorSize)
	if vdWindowEnd <= vdStart+defaultSectorSize {
		return nil, vfs.ErrCorruptArchive
	}
	initLen := min(vdWindowEnd-vdStart, int64(initialVDSectors)*defaultSectorSize)
	vdBuf := make([]byte, initLen)
	nRead, _ := r.ReadAt(vdBuf, vdStart)
	vdBuf = vdBuf[:nRead]

	for i := range maxVDScan {
		secStart := i * defaultSectorSize
		if int64(secStart+defaultSectorSize) > vdWindowEnd-vdStart {
			break
		}
		if secStart+defaultSectorSize > len(vdBuf) {
			// Rare image with > 8 volume descriptors before terminator: read remaining scan window at once.
			remStart := vdStart + int64(len(vdBuf))
			remLen := vdWindowEnd - remStart
			if remLen < defaultSectorSize {
				break
			}
			more := make([]byte, remLen)
			mn, _ := r.ReadAt(more, remStart)
			if mn == 0 {
				break
			}
			vdBuf = append(vdBuf, more[:mn]...)
			if secStart+defaultSectorSize > len(vdBuf) {
				break
			}
		}
		sector := vdBuf[secStart : secStart+defaultSectorSize]
		if !bytes.Equal(sector[1:6], cd001Magic) {
			break
		}
		vdType := sector[0]
		if vdType == 255 { // Volume Descriptor Set Terminator
			break
		}
		if vdType == 1 && !hasPVD {
			hasPVD = true
			volumeLabel = strings.TrimSpace(strings.TrimRight(string(sector[40:72]), " \x00"))
			bs := int64(binary.LittleEndian.Uint16(sector[128:130]))
			if bs >= 512 && bs <= 65536 {
				pvdBlockSize = bs
			}
			if rec, ok := parseDirRecord(sector[156:156+34], r, pvdBlockSize, opts.Size); ok {
				pvdRoot = rec
			}
		} else if vdType == 2 && !hasJoliet {
			// Check Joliet UCS-2 Level 1/2/3 escape sequences at bytes 88..91.
			esc := sector[88:91]
			if bytes.Equal(esc, []byte("%/@")) || bytes.Equal(esc, []byte("%/C")) || bytes.Equal(esc, []byte("%/E")) {
				hasJoliet = true
				bs := int64(binary.LittleEndian.Uint16(sector[128:130]))
				if bs >= 512 && bs <= 65536 {
					jolietBlkSize = bs
				}
				if rec, ok := parseDirRecord(sector[156:156+34], r, jolietBlkSize, opts.Size); ok {
					jolietRoot = rec
				}
			}
		}
	}

	if !hasPVD {
		return nil, vfs.ErrCorruptArchive
	}

	// Probe whether the PVD root directory contains Rock Ridge extensions (NM/PX/SL).
	// If Rock Ridge is present, prefer PVD for full POSIX permissions & symlinks; otherwise prefer Joliet for Unicode names.
	useJoliet := false
	rootRec := pvdRoot
	blockSize := pvdBlockSize
	if hasJoliet && !directoryHasRockRidge(r, opts.Size, pvdBlockSize, pvdRoot) {
		useJoliet = true
		rootRec = jolietRoot
		blockSize = jolietBlkSize
	}

	ir := &isoReader{
		r:         r,
		size:      opts.Size,
		blockSize: blockSize,
		comment:   volumeLabel,
	}

	visited := make(map[uint32]bool)
	if err := ir.walkDir("", rootRec.extentLBA, rootRec.dataLen, useJoliet, 0, visited, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return ir, nil
}

func directoryHasRockRidge(r io.ReaderAt, totalSize, blockSize int64, root dirRecord) bool {
	if root.dataLen == 0 {
		return false
	}
	off := int64(root.extentLBA) * blockSize
	readLen := int(min(int64(root.dataLen), min(blockSize, totalSize-off)))
	if off < 0 || readLen <= 0 {
		return false
	}
	buf := make([]byte, readLen)
	if _, err := r.ReadAt(buf, off); err != nil {
		return false
	}
	pos := 0
	for pos < len(buf) {
		recLen := int(buf[pos])
		if recLen == 0 {
			break
		}
		if pos+recLen > len(buf) {
			break
		}
		rec, ok := parseDirRecord(buf[pos:pos+recLen], r, blockSize, totalSize)
		if ok && rec.hasRRField {
			return true
		}
		pos += recLen
	}
	return false
}

func (ir *isoReader) walkDir(
	dirPrefix string,
	lba uint32,
	dataLen uint32,
	useJoliet bool,
	depth int,
	visited map[uint32]bool,
	onIndexed func(int),
) error {
	if depth > maxDirDepth || dataLen == 0 || visited[lba] {
		return nil
	}
	visited[lba] = true

	off := int64(lba) * ir.blockSize
	if off < 0 || off >= ir.size {
		return nil
	}
	avail := min(int64(dataLen), ir.size-off)
	if avail <= 0 || avail > 64<<20 {
		return nil
	}

	buf := make([]byte, avail)
	if _, err := ir.r.ReadAt(buf, off); err != nil && err != io.EOF {
		return err
	}

	var (
		pendingExts  []isoExtent
		pendingSize  int64
		pendingPath  string
		multiStarted bool
	)

	pos := 0
	for pos < len(buf) {
		if len(ir.entries) >= maxEntriesLimit {
			break
		}
		recLen := int(buf[pos])
		if recLen == 0 {
			// Advance to next logical sector boundary (ISO 9660 records never span sectors).
			bs := int(ir.blockSize)
			nextSector := ((pos / bs) + 1) * bs
			if nextSector <= pos || nextSector >= len(buf) {
				break
			}
			pos = nextSector
			continue
		}
		if pos+recLen > len(buf) || recLen < 34 {
			break
		}

		rec, ok := parseDirRecord(buf[pos:pos+recLen], ir.r, ir.blockSize, ir.size)
		pos += recLen
		if !ok {
			continue
		}
		// Skip "." (0x00) and ".." (0x01) self/parent directory pointers.
		if len(rec.rawName) == 1 && (rec.rawName[0] == 0x00 || rec.rawName[0] == 0x01) {
			continue
		}

		isDir := rec.flags&0x02 != 0
		isMultiExtent := !isDir && rec.flags&0x80 != 0
		name := decodeISOName(rec, useJoliet, isDir)
		if name == "" || name == "." || name == ".." {
			continue
		}

		fullPath := name
		if dirPrefix != "" {
			fullPath = dirPrefix + "/" + name
		}
		fullPath = path.Clean(fullPath)
		if isDir && !strings.HasSuffix(fullPath, "/") {
			fullPath += "/"
		}

		dataOffset := int64(rec.extentLBA) * ir.blockSize
		extLen := int64(rec.dataLen)
		if isMultiExtent {
			if !multiStarted || pendingPath != fullPath {
				pendingExts = nil
				pendingSize = 0
				pendingPath = fullPath
				multiStarted = true
			}
			pendingExts = append(pendingExts, isoExtent{offset: dataOffset, length: extLen})
			pendingSize += extLen
			continue
		}

		var entryExts []isoExtent
		fileSize := extLen
		if multiStarted && pendingPath == fullPath {
			pendingExts = append(pendingExts, isoExtent{offset: dataOffset, length: extLen})
			pendingSize += extLen
			entryExts = pendingExts
			fileSize = pendingSize
			pendingExts = nil
			pendingSize = 0
			pendingPath = ""
			multiStarted = false
		} else {
			multiStarted = false
			pendingExts = nil
			pendingSize = 0
			pendingPath = ""
			entryExts = []isoExtent{{offset: dataOffset, length: extLen}}
		}

		mode := fs.FileMode(0o644)
		if isDir {
			mode = fs.ModeDir | 0o755
		}
		if rec.hasRRMode {
			mode = rec.rrMode
		}
		if rec.rrSymlink != "" {
			mode = fs.ModeSymlink | (mode & fs.ModePerm)
			if mode.Perm() == 0 {
				mode = fs.ModeSymlink | 0o777
			}
			isDir = false
			fullPath = strings.TrimSuffix(fullPath, "/")
		}

		if isDir || rec.rrSymlink != "" {
			fileSize = 0
			entryExts = []isoExtent{{offset: dataOffset, length: 0}}
		}

		var eFlags vfs.EntryFlags
		eFlags |= vfs.EntryFlagRawUTF8
		if !isDir && rec.rrSymlink == "" && vfs.LooksLikeNestedArchive(fullPath) {
			eFlags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(ir.entries))
		method := "ISO9660"
		if useJoliet {
			method = "ISO9660/Joliet"
		} else if rec.hasRRField {
			method = "ISO9660/RR"
		}
		ir.entries = append(ir.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			UncompressedSize: fileSize,
			CompressedSize:   fileSize,
			PhysicalOffset:   entryExts[0].offset,
			Mode:             mode,
			ModTime:          rec.modTime,
			Method:           method,
			Flags:            eFlags,
			LinkTarget:       rec.rrSymlink,
		})
		ir.extents = append(ir.extents, entryExts)

		if onIndexed != nil && len(ir.entries)&0x3ff == 0 {
			onIndexed(len(ir.entries))
		}

		if isDir {
			if err := ir.walkDir(strings.TrimSuffix(fullPath, "/"), rec.extentLBA, rec.dataLen, useJoliet, depth+1, visited, onIndexed); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseDirRecord(raw []byte, r io.ReaderAt, blockSize, totalSize int64) (dirRecord, bool) {
	if len(raw) < 34 {
		return dirRecord{}, false
	}
	nameLen := int(raw[32])
	if 33+nameLen > len(raw) {
		return dirRecord{}, false
	}

	rec := dirRecord{
		extentLBA: binary.LittleEndian.Uint32(raw[2:6]),
		dataLen:   binary.LittleEndian.Uint32(raw[10:14]),
		modTime:   parseISODirTime(raw[18:25]),
		flags:     raw[25],
		rawName:   raw[33 : 33+nameLen],
	}

	suOff := 33 + nameLen
	if nameLen%2 == 0 {
		suOff++ // ISO 9660 pads odd-offset system use area to even boundary
	}
	if suOff < len(raw) {
		rec.systemUse = raw[suOff:]
		parseRockRidge(&rec, rec.systemUse, r, blockSize, totalSize, 0)
	}
	return rec, true
}

func parseRockRidge(rec *dirRecord, su []byte, r io.ReaderAt, blockSize, totalSize int64, ceDepth int) {
	if ceDepth > 4 {
		return
	}
	var slParts []string
	var slCur strings.Builder

	for pos := 0; pos+4 <= len(su); {
		sig := string(su[pos : pos+2])
		slen := int(su[pos+2])
		if slen < 4 || pos+slen > len(su) {
			break
		}
		field := su[pos : pos+slen]
		pos += slen

		switch sig {
		case "NM": // Alternate Name (RRIP)
			if len(field) >= 5 {
				rec.hasRRField = true
				rec.rrName += string(field[5:])
			}
		case "PX": // POSIX File Attributes
			if len(field) >= 12 {
				rec.hasRRField = true
				posixMode := binary.LittleEndian.Uint32(field[4:8])
				rec.rrMode = posixToFSMode(posixMode)
				rec.hasRRMode = true
			}
		case "SL": // Symbolic Link
			if len(field) >= 5 {
				rec.hasRRField = true
				cPos := 5
				for cPos+2 <= len(field) {
					cFlags := field[cPos]
					cLen := int(field[cPos+1])
					cPos += 2
					if cPos+cLen > len(field) {
						break
					}
					comp := string(field[cPos : cPos+cLen])
					cPos += cLen
					switch {
					case cFlags&0x02 != 0:
						slCur.WriteString(".")
					case cFlags&0x04 != 0:
						slCur.WriteString("..")
					case cFlags&0x08 != 0:
						slCur.WriteString("/")
					default:
						slCur.WriteString(comp)
					}
					if cFlags&0x01 == 0 {
						slParts = append(slParts, slCur.String())
						slCur.Reset()
					}
				}
			}
		case "CE": // Continuation Area
			if len(field) >= 28 && r != nil {
				ceBlock := int64(binary.LittleEndian.Uint32(field[4:8]))
				ceOff := int64(binary.LittleEndian.Uint32(field[12:16]))
				ceLen := int64(binary.LittleEndian.Uint32(field[20:24]))
				absOff := ceBlock*blockSize + ceOff
				if ceLen > 0 && ceLen <= 64<<10 && absOff >= 0 && absOff+ceLen <= totalSize {
					ceBuf := make([]byte, ceLen)
					if _, err := r.ReadAt(ceBuf, absOff); err == nil {
						parseRockRidge(rec, ceBuf, r, blockSize, totalSize, ceDepth+1)
					}
				}
			}
		}
	}

	if slCur.Len() > 0 {
		slParts = append(slParts, slCur.String())
	}
	if len(slParts) > 0 {
		joined := strings.Join(slParts, "/")
		joined = strings.ReplaceAll(joined, "//", "/")
		if rec.rrSymlink == "" {
			rec.rrSymlink = joined
		} else {
			rec.rrSymlink += "/" + joined
		}
	}
}

func posixToFSMode(m uint32) fs.FileMode {
	perm := fs.FileMode(m & 0o777)
	switch m & 0o170000 {
	case 0o040000:
		return fs.ModeDir | perm
	case 0o120000:
		return fs.ModeSymlink | perm
	case 0o060000:
		return fs.ModeDevice | perm
	case 0o020000:
		return fs.ModeDevice | fs.ModeCharDevice | perm
	case 0o010000:
		return fs.ModeNamedPipe | perm
	case 0o140000:
		return fs.ModeSocket | perm
	default:
		return perm
	}
}

func decodeISOName(rec dirRecord, useJoliet, isDir bool) string {
	if rec.rrName != "" {
		return rec.rrName
	}
	if useJoliet && len(rec.rawName) >= 2 {
		n := len(rec.rawName) / 2
		u16 := make([]uint16, n)
		for i := range n {
			u16[i] = binary.BigEndian.Uint16(rec.rawName[i*2 : i*2+2])
		}
		s := string(utf16.Decode(u16))
		if semi := strings.LastIndexByte(s, ';'); semi >= 0 {
			s = s[:semi]
		}
		if !isDir {
			s = strings.TrimSuffix(s, ".")
		}
		return s
	}
	s := string(rec.rawName)
	if semi := strings.LastIndexByte(s, ';'); semi >= 0 {
		s = s[:semi]
	}
	if !isDir {
		s = strings.TrimSuffix(s, ".")
	}
	return s
}

func parseISODirTime(b []byte) time.Time {
	if len(b) < 7 {
		return time.Time{}
	}
	year := 1900 + int(b[0])
	month := time.Month(b[1])
	day := int(b[2])
	hour := int(b[3])
	minute := int(b[4])
	sec := int(b[5])
	tzOffset := int(int8(b[6])) * 15 * 60
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, sec, 0, time.FixedZone("ISO", tzOffset)).UTC()
}

func (ir *isoReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "iso",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (ir *isoReader) Comment() string { return ir.comment }

func (ir *isoReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(ir, name)
}

func (ir *isoReader) Entries() []vfs.Entry { return ir.entries }

func (ir *isoReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(ir.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &ir.entries[id]
	if e.IsDir() || e.IsSymlink() {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	exts := ir.extents[id]
	if len(exts) == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if len(exts) == 1 {
		ext := exts[0]
		if ext.offset < 0 || ext.offset > ir.size {
			return nil, vfs.ErrCorruptArchive
		}
		avail := min(ext.length, ir.size-ext.offset)
		return io.NopCloser(io.NewSectionReader(ir.r, ext.offset, max(avail, 0))), nil
	}
	readers := make([]io.Reader, 0, len(exts))
	for _, ext := range exts {
		if ext.offset < 0 || ext.offset > ir.size {
			return nil, vfs.ErrCorruptArchive
		}
		avail := min(ext.length, ir.size-ext.offset)
		if avail > 0 {
			readers = append(readers, io.NewSectionReader(ir.r, ext.offset, avail))
		}
	}
	return io.NopCloser(io.MultiReader(readers...)), nil
}

func (ir *isoReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(ir.entries))
		for i := range ir.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(ir.entries) {
			continue
		}
		e := &ir.entries[id]
		if e.IsDir() || e.IsSymlink() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := ir.OpenEntry(ctx, id)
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

func (ir *isoReader) Close() error { return nil }
