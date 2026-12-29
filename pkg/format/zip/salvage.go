// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type salvagedEntry struct {
	dataOffset int64
	compSize   int64
	method     uint16
	flags      uint16
	crc32      uint32
}

type salvageReader struct {
	r       io.ReaderAt
	size    int64
	entries []vfs.Entry
	meta    []salvagedEntry
}

// OpenSalvage scans a damaged or truncated ZIP stream for Local File Headers (PK\x03\x04)
// without relying on the End-of-Central-Directory record, recovering every readable entry.
func OpenSalvage(r io.ReaderAt, size int64, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if size < 30 {
		return nil, vfs.ErrCorruptArchive
	}

	const scanChunk = 256 << 10
	buf := make([]byte, scanChunk+4)
	var lfhOffsets []int64

	for pos := int64(0); pos < size; {
		want := int(min(int64(scanChunk), size-pos))
		n, err := r.ReadAt(buf[:want], pos)
		if n > 0 {
			slice := buf[:n]
			search := 0
			for search < len(slice) {
				idx := bytes.Index(slice[search:], zipLocalMagic)
				if idx < 0 {
					break
				}
				lfhOffsets = append(lfhOffsets, pos+int64(search+idx))
				search += idx + 4
			}
			if want < scanChunk {
				break
			}
			// Overlap 3 bytes so a signature straddling a chunk boundary is never missed.
			pos += int64(n) - 3
		} else {
			break
		}
		if err != nil && err != io.EOF {
			break
		}
	}

	if len(lfhOffsets) == 0 {
		return nil, vfs.ErrCorruptArchive
	}

	var (
		entries []vfs.Entry
		meta    []salvagedEntry
		hdrBuf  [30]byte
	)

	for i, off := range lfhOffsets {
		if off+30 > size {
			continue
		}
		if _, err := r.ReadAt(hdrBuf[:], off); err != nil {
			continue
		}
		if !bytes.Equal(hdrBuf[0:4], zipLocalMagic) {
			continue
		}
		flags := binary.LittleEndian.Uint16(hdrBuf[6:8])
		method := binary.LittleEndian.Uint16(hdrBuf[8:10])
		modTime := binary.LittleEndian.Uint16(hdrBuf[10:12])
		modDate := binary.LittleEndian.Uint16(hdrBuf[12:14])
		crcVal := binary.LittleEndian.Uint32(hdrBuf[14:18])
		compSize := int64(binary.LittleEndian.Uint32(hdrBuf[18:22]))
		uncompSize := int64(binary.LittleEndian.Uint32(hdrBuf[22:26]))
		nameLen := int(binary.LittleEndian.Uint16(hdrBuf[26:28]))
		extraLen := int(binary.LittleEndian.Uint16(hdrBuf[28:30]))

		if nameLen == 0 || nameLen > 4096 || off+30+int64(nameLen)+int64(extraLen) > size {
			continue
		}
		// Reject false-positive PK\x03\x04 hits inside compressed data by checking method sanity.
		if !isSupportedZipMethod(method) {
			continue
		}

		nameBytes := make([]byte, nameLen)
		if _, err := r.ReadAt(nameBytes, off+30); err != nil {
			continue
		}
		// Reject obvious garbage filenames containing NUL bytes.
		if bytes.IndexByte(nameBytes, 0) >= 0 {
			continue
		}

		// Parse ZIP64 0x0001 extra field when 32-bit size fields hold 0xFFFFFFFF sentinel.
		if extraLen > 0 && (compSize == 0xFFFFFFFF || uncompSize == 0xFFFFFFFF) {
			extraBuf := make([]byte, extraLen)
			if _, err := r.ReadAt(extraBuf, off+30+int64(nameLen)); err == nil {
				for cur := extraBuf; len(cur) >= 4; {
					eid := binary.LittleEndian.Uint16(cur[0:2])
					esz := int(binary.LittleEndian.Uint16(cur[2:4]))
					if 4+esz > len(cur) {
						break
					}
					if eid == extraIDZip64 {
						p := cur[4 : 4+esz]
						if uncompSize == 0xFFFFFFFF && len(p) >= 8 {
							uncompSize = int64(binary.LittleEndian.Uint64(p[:8]))
							p = p[8:]
						}
						if compSize == 0xFFFFFFFF && len(p) >= 8 {
							compSize = int64(binary.LittleEndian.Uint64(p[:8]))
						}
						break
					}
					cur = cur[4+esz:]
				}
			}
		}

		dataOff := off + 30 + int64(nameLen) + int64(extraLen)
		nextBoundary := size
		if i+1 < len(lfhOffsets) {
			nextBoundary = lfhOffsets[i+1]
		}
		if compSize == 0 && (flags&flagDataDescriptor != 0 || method != MethodStore) {
			// Best-effort bound up to next LFH or EOF.
			compSize = max(nextBoundary-dataOff, 0)
		}
		if dataOff+compSize > size {
			compSize = max(size-dataOff, 0)
		}

		rawName := string(nameBytes)
		cleanName := strings.TrimPrefix(strings.ReplaceAll(rawName, "\\", "/"), "/")
		mode := fs.FileMode(0o644)
		if strings.HasSuffix(cleanName, "/") {
			mode = fs.ModeDir | 0o755
		}

		var eFlags vfs.EntryFlags
		if crcVal != 0 {
			eFlags |= vfs.EntryFlagHasCRC32
		}
		if flags&flagUTF8 != 0 {
			eFlags |= vfs.EntryFlagRawUTF8
		}
		if flags&flagEncrypted != 0 || method == MethodWinZipAES {
			eFlags |= vfs.EntryFlagEncrypted
		}

		id := vfs.EntryID(len(entries))
		entries = append(entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          nameBytes,
			Path:             cleanName,
			UncompressedSize: uncompSize,
			CompressedSize:   compSize,
			PhysicalOffset:   dataOff,
			Mode:             mode,
			ModTime:          dosDateTimeToTime(modDate, modTime),
			CRC32:            crcVal,
			Method:           fmt.Sprintf("Salvage/%d", method),
			Flags:            eFlags,
		})
		meta = append(meta, salvagedEntry{
			dataOffset: dataOff,
			compSize:   compSize,
			method:     method,
			flags:      flags,
			crc32:      crcVal,
		})
	}

	if len(entries) == 0 {
		return nil, vfs.ErrCorruptArchive
	}
	return &salvageReader{
		r:       r,
		size:    size,
		entries: entries,
		meta:    meta,
	}, nil
}

func isSupportedZipMethod(m uint16) bool {
	switch m {
	case MethodStore, MethodDeflate, MethodDeflate64, MethodBZip2, MethodLZMA,
		MethodZstdLegacy, MethodZstd, MethodXZ, MethodPPMd, MethodWinZipAES:
		return true
	default:
		return false
	}
}

func dosDateTimeToTime(d, t uint16) time.Time {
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

func (s *salvageReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "zip-salvage",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (s *salvageReader) Comment() string { return "" }

func (s *salvageReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(s, name)
}

func (s *salvageReader) Entries() []vfs.Entry { return s.entries }

func (s *salvageReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(s.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	m := s.meta[id]
	if m.flags&flagEncrypted != 0 || m.method == MethodWinZipAES {
		return nil, vfs.ErrPasswordRequired
	}
	sec := io.NewSectionReader(s.r, m.dataOffset, m.compSize)
	return wrapInnerDecompressorSized(sec, m.method, s.entries[id].UncompressedSize)
}

func (s *salvageReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(s.entries))
		for i := range s.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(s.entries) {
			continue
		}
		e := &s.entries[id]
		if e.IsDir() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := s.OpenEntry(ctx, id)
		if err != nil {
			continue
		}
		cErr := sink.ConsumeEntry(ctx, e, rc)
		_ = rc.Close()
		if cErr != nil {
			return cErr
		}
	}
	return nil
}

func (s *salvageReader) Close() error { return nil }
