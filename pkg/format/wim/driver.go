// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package wim implements a pure-Go Windows Imaging Format (.wim / .swm / .esd)
// container driver supporting reading (Store, XPRESS, LZX) and writing (Store, XPRESS)
// with SHA-1 single-instance content deduplication.
package wim

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	wimHeaderSize  = 208
	wimResShortLen = 24
	wimResEntryLen = 50
	wimDirMinLen   = 102

	wimFlagCompress   uint32 = 0x00000002
	wimFlagReadOnly   uint32 = 0x00000004
	wimFlagSpanned    uint32 = 0x00000008
	wimFlagXPRESS     uint32 = 0x00020000
	wimFlagLZX        uint32 = 0x00040000
	wimFlagLZMS       uint32 = 0x00080000
	wimFlagXPRESS2    uint32 = 0x00100000
	wimDefaultChunk   uint32 = 32768
	wimResFlagFree    byte   = 0x01
	wimResFlagMeta    byte   = 0x02
	wimResFlagComp    byte   = 0x04
	wimResFlagSpanned byte   = 0x08
)

var wimMagic = []byte{'M', 'S', 'W', 'I', 'M', 0, 0, 0}

func init() {
	vfs.Register(Driver{})
}

// Driver implements probing, reading, extracting, and writing for Microsoft WIM/ESD images.
type Driver struct{}

func (Driver) ID() string { return "wim" }

func (Driver) Extensions() []string { return []string{".wim", ".swm", ".esd"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 8 && bytes.Equal(p.Header[:8], wimMagic) {
		return 100
	}
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".wim") || strings.HasSuffix(lower, ".swm") || strings.HasSuffix(lower, ".esd") {
		return 35
	}
	return 0
}

type wimResShort struct {
	size     int64
	flags    byte
	offset   int64
	origSize int64
}

type wimResEntry struct {
	short    wimResShort
	partNum  uint16
	refCount uint32
	hash     [20]byte
}

func parseResShort(b []byte) wimResShort {
	val := binary.LittleEndian.Uint64(b[0:8])
	return wimResShort{
		size:     int64(val & 0x00FFFFFFFFFFFFFF),
		flags:    byte(val >> 56),
		offset:   int64(binary.LittleEndian.Uint64(b[8:16])),
		origSize: int64(binary.LittleEndian.Uint64(b[16:24])),
	}
}

func marshalResShort(b []byte, r wimResShort) {
	val := (uint64(r.size) & 0x00FFFFFFFFFFFFFF) | (uint64(r.flags) << 56)
	binary.LittleEndian.PutUint64(b[0:8], val)
	binary.LittleEndian.PutUint64(b[8:16], uint64(r.offset))
	binary.LittleEndian.PutUint64(b[16:24], uint64(r.origSize))
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size < wimHeaderSize {
		return nil, vfs.ErrCorruptArchive
	}
	var hdr [wimHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:8], wimMagic) {
		return nil, vfs.ErrCorruptArchive
	}
	hdrSz := binary.LittleEndian.Uint32(hdr[8:12])
	if hdrSz < wimHeaderSize {
		return nil, vfs.ErrCorruptArchive
	}
	flags := binary.LittleEndian.Uint32(hdr[16:20])
	chunkSize := int(binary.LittleEndian.Uint32(hdr[20:24]))
	if chunkSize <= 0 {
		chunkSize = int(wimDefaultChunk)
	}
	partNum := binary.LittleEndian.Uint16(hdr[40:42])
	totalParts := binary.LittleEndian.Uint16(hdr[42:44])
	if totalParts == 0 {
		totalParts = 1
	}
	_ = binary.LittleEndian.Uint32(hdr[44:48]) // imageCount

	offsetTableRes := parseResShort(hdr[48:72])
	xmlRes := parseResShort(hdr[72:96])

	var comment string
	if xmlRes.size > 0 && xmlRes.offset >= wimHeaderSize && xmlRes.offset+xmlRes.size <= opts.Size {
		if rawXML, err := readWIMResource(r, opts.Size, xmlRes, flags, chunkSize); err == nil {
			comment = decodeUTF16LESafe(rawXML)
		}
	}

	var (
		lookupByHash = make(map[[20]byte]wimResEntry)
		metaList     []wimResEntry
	)
	if offsetTableRes.origSize > 0 && offsetTableRes.offset >= wimHeaderSize {
		rawTbl, err := readWIMResource(r, opts.Size, offsetTableRes, flags, chunkSize)
		if err != nil {
			return nil, fmt.Errorf("wim: read lookup table: %w", err)
		}
		count := len(rawTbl) / wimResEntryLen
		for i := range count {
			off := i * wimResEntryLen
			re := wimResEntry{
				short:    parseResShort(rawTbl[off : off+wimResShortLen]),
				partNum:  binary.LittleEndian.Uint16(rawTbl[off+24 : off+26]),
				refCount: binary.LittleEndian.Uint32(rawTbl[off+26 : off+30]),
			}
			copy(re.hash[:], rawTbl[off+30:off+50])
			if re.short.flags&wimResFlagMeta != 0 {
				metaList = append(metaList, re)
			} else {
				lookupByHash[re.hash] = re
			}
		}
	}

	var entries []vfs.Entry
	var locMap []wimResShort
	var symTargets []string

	multiImage := len(metaList) > 1
	for imgIdx, metaRes := range metaList {
		metaBytes, err := readWIMResource(r, opts.Size, metaRes.short, flags, chunkSize)
		if err != nil {
			return nil, fmt.Errorf("wim: read metadata image %d: %w", imgIdx+1, err)
		}
		prefix := ""
		if multiImage {
			prefix = fmt.Sprintf("Image_%d", imgIdx+1)
		}
		parseImageMetadata(metaBytes, prefix, flags, chunkSize, lookupByHash, &entries, &locMap, &symTargets, opts.OnEntryIndexed)
	}

	return &wimReader{
		r:            r,
		size:         opts.Size,
		flags:        flags,
		chunkSize:    chunkSize,
		partNum:      partNum,
		totalParts:   totalParts,
		comment:      strings.TrimSpace(comment),
		entries:      entries,
		locs:         locMap,
		symTargets:   symTargets,
		lookupByHash: lookupByHash,
	}, nil
}

func parseImageMetadata(
	meta []byte,
	prefix string,
	flags uint32,
	chunkSize int,
	lookup map[[20]byte]wimResEntry,
	entries *[]vfs.Entry,
	locs *[]wimResShort,
	symTargets *[]string,
	onIndexed func(int),
) {
	if len(meta) < 8 {
		return
	}
	secTotalLen := int(binary.LittleEndian.Uint32(meta[0:4]))
	dirStart := int64((secTotalLen + 7) &^ 7)
	if dirStart < 8 {
		dirStart = 8
	}
	if int(dirStart) >= len(meta) {
		return
	}

	var walkDir func(off int64, curPrefix string)
	walkDir = func(off int64, curPrefix string) {
		pos := off
		for pos+8 <= int64(len(meta)) {
			entryLen := binary.LittleEndian.Uint64(meta[pos : pos+8])
			if entryLen == 0 {
				break
			}
			if entryLen < wimDirMinLen || pos+int64(entryLen) > int64(len(meta)) {
				break
			}
			rec := meta[pos : pos+int64(entryLen)]
			attribs := binary.LittleEndian.Uint32(rec[8:12])
			subdirOff := int64(binary.LittleEndian.Uint64(rec[16:24]))
			cTime := winFiletimeToTime(int64(binary.LittleEndian.Uint64(rec[40:48])))
			mTime := winFiletimeToTime(int64(binary.LittleEndian.Uint64(rec[56:64])))
			var hash [20]byte
			copy(hash[:], rec[64:84])
			streams := int(binary.LittleEndian.Uint16(rec[96:98]))
			nameLen := int(binary.LittleEndian.Uint16(rec[100:102]))

			var name string
			if nameLen > 0 && wimDirMinLen+nameLen <= len(rec) {
				name = decodeUTF16LESafe(rec[wimDirMinLen : wimDirMinLen+nameLen])
			}

			// Advance past DIRENTRY and any trailing alternate stream entries.
			pos += int64(entryLen)
			for range streams {
				if pos+8 > int64(len(meta)) {
					break
				}
				sLen := binary.LittleEndian.Uint64(meta[pos : pos+8])
				if sLen < 8 || pos+int64(sLen) > int64(len(meta)) {
					break
				}
				pos += int64(sLen)
			}

			isDir := attribs&0x10 != 0
			if name == "" && isDir && subdirOff > 0 {
				// Root wrapper node inside WIM metadata
				walkDir(subdirOff, curPrefix)
				continue
			}
			if name == "" {
				continue
			}

			cleanName := strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "/")
			fullPath := cleanName
			if curPrefix != "" {
				fullPath = path.Join(curPrefix, cleanName)
			}
			fullPath = strings.TrimPrefix(fullPath, "/")
			if fullPath == "" {
				continue
			}

			mode := fs.FileMode(0o644)
			if isDir {
				mode = fs.ModeDir | 0o755
			} else if attribs&0x01 != 0 {
				mode = 0o444
			}
			_ = cTime

			method := wimMethodLabel(flags, wimResShort{})
			var resLoc wimResShort
			var rawSize int64
			var eFlags vfs.EntryFlags = vfs.EntryFlagRawUTF8
			if !isDir {
				if re, ok := lookup[hash]; ok {
					resLoc = re.short
					rawSize = re.short.origSize
					method = wimMethodLabel(flags, resLoc)
				}
			}
			if !isDir && vfs.LooksLikeNestedArchive(fullPath) {
				eFlags |= vfs.EntryFlagNestedHint
			}
			var crc uint32
			if resLoc.origSize > 0 {
				crc = binary.LittleEndian.Uint32(hash[0:4])
			}

			id := vfs.EntryID(len(*entries))
			displayPath := fullPath
			if isDir && !strings.HasSuffix(displayPath, "/") {
				displayPath += "/"
			}
			*entries = append(*entries, vfs.Entry{
				ID:               id,
				StreamID:         int32(id),
				RawName:          []byte(fullPath),
				Path:             displayPath,
				UncompressedSize: rawSize,
				CompressedSize:   resLoc.size,
				PhysicalOffset:   resLoc.offset,
				ModTime:          mTime,
				Mode:             mode,
				UID:              -1,
				GID:              -1,
				CRC32:            crc,
				Method:           method,
				Flags:            eFlags,
			})
			*locs = append(*locs, resLoc)
			*symTargets = append(*symTargets, "")
			if onIndexed != nil && len(*entries)&255 == 0 {
				onIndexed(len(*entries))
			}

			if isDir && subdirOff > 0 {
				walkDir(subdirOff, fullPath)
			}
		}
	}

	walkDir(dirStart, prefix)
	_ = chunkSize
}

func wimMethodLabel(flags uint32, res wimResShort) string {
	if res.size > 0 && res.flags&wimResFlagComp == 0 {
		return "WIM/Store"
	}
	switch {
	case flags&wimFlagLZMS != 0:
		return "WIM/LZMS"
	case flags&wimFlagLZX != 0:
		return "WIM/LZX"
	case flags&wimFlagXPRESS != 0 || flags&wimFlagXPRESS2 != 0:
		return "WIM/XPRESS"
	default:
		return "WIM/Store"
	}
}

func readWIMResource(r io.ReaderAt, totalSize int64, res wimResShort, flags uint32, chunkSize int) ([]byte, error) {
	if res.origSize == 0 {
		return nil, nil
	}
	if res.offset < 0 || res.size < 0 || res.offset+res.size > totalSize {
		return nil, vfs.ErrCorruptArchive
	}
	if res.flags&wimResFlagComp == 0 || res.size == res.origSize {
		buf := make([]byte, res.origSize)
		if _, err := r.ReadAt(buf, res.offset); err != nil {
			return nil, err
		}
		return buf, nil
	}

	raw := make([]byte, res.size)
	if _, err := r.ReadAt(raw, res.offset); err != nil {
		return nil, err
	}

	if flags&wimFlagLZMS != 0 {
		return nil, fmt.Errorf("wim: LZMS solid stream compression requires non-solid WIM conversion")
	}

	numChunks := int((res.origSize + int64(chunkSize) - 1) / int64(chunkSize))
	entrySize := 4
	if res.origSize > (1 << 32) {
		entrySize = 8
	}
	tableLen := (numChunks - 1) * entrySize
	if tableLen > len(raw) {
		return nil, vfs.ErrCorruptArchive
	}

	offsets := make([]int64, numChunks+1)
	offsets[0] = int64(tableLen)
	for i := range numChunks - 1 {
		var endOff int64
		if entrySize == 4 {
			endOff = int64(binary.LittleEndian.Uint32(raw[i*4 : i*4+4]))
		} else {
			endOff = int64(binary.LittleEndian.Uint64(raw[i*8 : i*8+8]))
		}
		offsets[i+1] = int64(tableLen) + endOff
	}
	offsets[numChunks] = int64(len(raw))

	out := make([]byte, 0, res.origSize)
	for i := range numChunks {
		start := offsets[i]
		end := offsets[i+1]
		if start < int64(tableLen) || end < start || end > int64(len(raw)) {
			return nil, vfs.ErrCorruptArchive
		}
		wantLen := chunkSize
		if i == numChunks-1 {
			rem := int(res.origSize - int64(i)*int64(chunkSize))
			wantLen = rem
		}
		chunkRaw := raw[start:end]
		if len(chunkRaw) == wantLen {
			out = append(out, chunkRaw...)
			continue
		}

		var (
			dec []byte
			err error
		)
		switch {
		case flags&wimFlagLZX != 0:
			dec, err = decompressLZXChunk(chunkRaw, wantLen)
		case flags&wimFlagXPRESS != 0 || flags&wimFlagXPRESS2 != 0:
			dec, err = decompressXPRESS(chunkRaw, wantLen)
		default:
			return nil, fmt.Errorf("wim: unknown compression flags %#x", flags)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, dec...)
	}
	return out, nil
}

type wimReader struct {
	r            io.ReaderAt
	size         int64
	flags        uint32
	chunkSize    int
	partNum      uint16
	totalParts   uint16
	comment      string
	entries      []vfs.Entry
	locs         []wimResShort
	symTargets   []string
	lookupByHash map[[20]byte]wimResEntry
	mu           sync.Mutex
}

func (wr *wimReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "wim",
		Topology:        vfs.TopologyRandomAccess,
		IsMultiVolume:   wr.totalParts > 1,
		VolumeCount:     max(int(wr.totalParts), 1),
		SupportsFastIdx: true,
	}
}

func (wr *wimReader) Comment() string      { return wr.comment }
func (wr *wimReader) Entries() []vfs.Entry { return wr.entries }
func (wr *wimReader) Close() error         { return nil }
func (wr *wimReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(wr, name)
}

func (wr *wimReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if int(id) >= len(wr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := wr.entries[id]
	if e.IsDir() || e.UncompressedSize == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	res := wr.locs[id]
	data, err := readWIMResource(wr.r, wr.size, res, wr.flags, wr.chunkSize)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (wr *wimReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(wr.entries))
		for i := range wr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(wr.entries) {
			continue
		}
		entry := wr.entries[id]
		if entry.IsDir() {
			if err := sink.ConsumeEntry(ctx, &entry, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := wr.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		err = sink.ConsumeEntry(ctx, &entry, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "wim",
		MinLevel:     0,
		MaxLevel:     9,
		DefaultLevel: 5,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newWIMWriter(ctx, w, opts)
}

func decodeUTF16LESafe(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := range n {
		v := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func winFiletimeToTime(ft int64) time.Time {
	const epochDiff = int64(11644473600) * 10_000_000
	if ft <= epochDiff {
		return time.Time{}
	}
	return time.Unix(0, (ft-epochDiff)*100).UTC()
}

func timeToWinFiletime(t time.Time) int64 {
	const epochDiff = int64(11644473600) * 10_000_000
	if t.IsZero() {
		return epochDiff
	}
	return t.UTC().UnixNano()/100 + epochDiff
}

var _ = sha1.Size
