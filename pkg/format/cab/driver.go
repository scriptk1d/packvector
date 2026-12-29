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
	"strings"
	"sync"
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
	r         io.ReaderAt
	size      int64
	cbCFData  int
	folders   []cabFolder
	entries   []vfs.Entry
	locs      []cabFileLoc
	cacheMu   sync.Mutex
	cachedIdx int
	cachedBuf []byte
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

	// Parse CFFILE table starting at coffFiles.
	entries := make([]vfs.Entry, 0, cFiles)
	locs := make([]cabFileLoc, 0, cFiles)
	fPos := coffFiles
	var feBuf [16]byte
	for i := range cFiles {
		if fPos+16 > opts.Size {
			break
		}
		if _, err := r.ReadAt(feBuf[:], fPos); err != nil {
			return nil, err
		}
		cbFile := binary.LittleEndian.Uint32(feBuf[0:4])
		uoffFolder := binary.LittleEndian.Uint32(feBuf[4:8])
		iFolder := binary.LittleEndian.Uint16(feBuf[8:10])
		dosDate := binary.LittleEndian.Uint16(feBuf[10:12])
		dosTime := binary.LittleEndian.Uint16(feBuf[12:14])
		attribs := binary.LittleEndian.Uint16(feBuf[14:16])
		fPos += 16

		nameBytes, nextPos, err := readNullString(r, fPos, opts.Size)
		if err != nil {
			return nil, err
		}
		fPos = nextPos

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

func skipNullString(r io.ReaderAt, off, limit int64) (int64, error) {
	_, next, err := readNullString(r, off, limit)
	return next, err
}

func readNullString(r io.ReaderAt, off, limit int64) ([]byte, int64, error) {
	if off < 0 || off >= limit {
		return nil, off, vfs.ErrCorruptArchive
	}
	maxRead := int(min(int64(512), limit-off))
	buf := make([]byte, maxRead)
	n, err := r.ReadAt(buf, off)
	if n == 0 && err != nil {
		return nil, off, vfs.ErrCorruptArchive
	}
	idx := bytes.IndexByte(buf[:n], 0)
	if idx < 0 {
		return nil, off, vfs.ErrCorruptArchive
	}
	return bytes.Clone(buf[:idx]), off + int64(idx+1), nil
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

	folder := cr.folders[folderIdx]
	switch folder.compType {
	case compNone, compMSZIP, compQuant, compLZX:
	default:
		return nil, fmt.Errorf("cab: unsupported folder compression type %d", folder.compType)
	}

	var out bytes.Buffer
	var combinedRaw bytes.Buffer
	totalUncomp := 0
	var prevDict []byte
	pos := int64(folder.dataOffset)
	var dh [8]byte

	for range int(folder.numBlocks) {
		if pos+8+int64(cr.cbCFData) > cr.size {
			return nil, vfs.ErrCorruptArchive
		}
		if _, err := cr.r.ReadAt(dh[:], pos); err != nil {
			return nil, err
		}
		cbData := int(binary.LittleEndian.Uint16(dh[4:6]))
		cbUncomp := int(binary.LittleEndian.Uint16(dh[6:8]))
		pos += 8 + int64(cr.cbCFData)
		if pos+int64(cbData) > cr.size {
			return nil, vfs.ErrCorruptArchive
		}

		raw := make([]byte, cbData)
		if _, err := cr.r.ReadAt(raw, pos); err != nil {
			return nil, err
		}
		pos += int64(cbData)

		if cbUncomp == 0 {
			continue
		}
		totalUncomp += cbUncomp

		switch folder.compType {
		case compNone:
			out.Write(raw[:min(len(raw), cbUncomp)])
		case compMSZIP:
			if len(raw) < 2 || raw[0] != 'C' || raw[1] != 'K' {
				return nil, fmt.Errorf("cab/mszip: missing CK block signature")
			}
			var fr io.ReadCloser
			if len(prevDict) > 0 {
				fr = flate.NewReaderDict(bytes.NewReader(raw[2:]), prevDict)
			} else {
				fr = flate.NewReader(bytes.NewReader(raw[2:]))
			}
			dec, err := io.ReadAll(io.LimitReader(fr, int64(cbUncomp)+1))
			_ = fr.Close()
			if err != nil {
				return nil, err
			}
			out.Write(dec)
			if len(dec) > 32768 {
				prevDict = dec[len(dec)-32768:]
			} else {
				prevDict = dec
			}
		case compQuant, compLZX:
			combinedRaw.Write(raw)
		}
	}

	if folder.compType == compLZX {
		winBits := int((folder.compRaw >> 8) & 0x1f)
		dec, err := decompressCABLZXFolder(combinedRaw.Bytes(), totalUncomp, winBits)
		if err != nil {
			return nil, err
		}
		out.Write(dec)
	} else if folder.compType == compQuant {
		winBits := int((folder.compRaw >> 8) & 0x1f)
		dec, err := decompressCABQuantumFolder(combinedRaw.Bytes(), totalUncomp, winBits)
		if err != nil {
			return nil, err
		}
		out.Write(dec)
	}

	result := out.Bytes()
	if len(result) <= maxFolderCacheBytes {
		cr.cacheMu.Lock()
		cr.cachedIdx = folderIdx
		cr.cachedBuf = result
		cr.cacheMu.Unlock()
	}
	return result, nil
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

func (cr *cabReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(cr.entries))
		for i := range cr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}

	var folderOrder []uint16
	byFolder := make(map[uint16][]vfs.EntryID)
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

	for _, fIdx := range folderOrder {
		if err := ctx.Err(); err != nil {
			return err
		}
		folderData, err := cr.decompressFolder(int(fIdx))
		if err != nil {
			return err
		}
		for _, id := range byFolder[fIdx] {
			if err := ctx.Err(); err != nil {
				return err
			}
			loc := cr.locs[id]
			start := int64(loc.folderOff)
			end := start + int64(loc.size)
			if start < 0 || end > int64(len(folderData)) {
				return vfs.ErrCorruptArchive
			}
			e := cr.entries[id]
			if err := sink.ConsumeEntry(ctx, &e, bytes.NewReader(folderData[start:end])); err != nil {
				return err
			}
		}
	}
	return nil
}

func (cr *cabReader) Close() error {
	cr.cacheMu.Lock()
	cr.cachedBuf = nil
	cr.cachedIdx = -1
	cr.cacheMu.Unlock()
	return nil
}
