// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package ntfs implements a pure-Go random-access read/write NTFS v3.1 filesystem image
// VFS container driver supporting creation, USA fixups, resident & non-resident data runs,
// sparse runs, fragmented $MFT tables, B-tree directory indexes, GPT/MBR partitions, VHD, QCOW2, and DMG images.
package ntfs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	ntfsAttrStdInfo  uint32 = 0x10
	ntfsAttrFileName uint32 = 0x30
	ntfsAttrData     uint32 = 0x80
	ntfsAttrEnd      uint32 = 0xffffffff

	ntfsRootRecordNum uint64 = 5
	ntfsMaxMFTRecords uint64 = 1_000_000
	ntfsMaxRuns       int    = 1 << 18
	ntfsMaxPathDepth  int    = 64

	// Windows FILETIME epoch delta: seconds between 1601-01-01 and 1970-01-01.
	filetimeEpochDiff int64 = 11644473600
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements mounting, browsing, auditing, extraction, and creation for NTFS disk images.
type Driver struct{}

func (Driver) ID() string { return "ntfs" }

func (Driver) Extensions() []string {
	return []string{".ntfs", ".img", ".vhd", ".qcow2", ".vdi", ".dmg"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 512 && isValidNTFSBootSector(p.Header[:512]) {
		return 100
	}
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if wrapped != "" && sz >= 512 {
			var boot [512]byte
			if n, _ := src.ReadAt(boot[:], 0); n == 512 && isValidNTFSBootSector(boot[:]) {
				return 99
			}
		}
		if _, ok := findPartitionNTFSOffset(src, sz); ok {
			return 97
		}
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".ntfs") {
		return 30
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "ntfs",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newNTFSWriter(ctx, w, opts)
}

func isValidNTFSBootSector(b []byte) bool {
	if len(b) < 512 {
		return false
	}
	if !bytes.Equal(b[3:11], []byte("NTFS    ")) {
		return false
	}
	bps := binary.LittleEndian.Uint16(b[11:13])
	if bps != 512 && bps != 1024 && bps != 2048 && bps != 4096 {
		return false
	}
	spc := b[13]
	if spc == 0 || (spc&(spc-1)) != 0 {
		return false
	}
	mftLCN := binary.LittleEndian.Uint64(b[48:56])
	return mftLCN > 0
}

func findPartitionNTFSOffset(r io.ReaderAt, totalSize int64) (int64, bool) {
	var sec [512]byte
	for _, sp := range vfs.DiscoverDiskPartitions(r, totalSize) {
		if sp.Offset+512 > totalSize {
			continue
		}
		if n, _ := r.ReadAt(sec[:], sp.Offset); n == 512 && isValidNTFSBootSector(sec[:]) {
			return sp.Offset, true
		}
	}
	return 0, false
}

type dataRun struct {
	lcn      int64 // < 0 indicates sparse zero hole
	clusters int64
}

type ntfsDataLoc struct {
	isResident bool
	resident   []byte
	runs       []dataRun
	size       int64
	initSize   int64
}

type mftLink struct {
	parentRef uint64
	name      string
	nameSpace byte
}

type mftMeta struct {
	recNum uint64
	links  []mftLink
	isDir  bool
	mtime  time.Time
	data   ntfsDataLoc
}

type ntfsReader struct {
	r           io.ReaderAt
	partOff     int64
	size        int64
	bps         int64
	clusterSize int64
	mftRecSize  int64
	volumeLabel string
	entries     []vfs.Entry
	locs        []ntfsDataLoc
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size >= 28 {
		var lead [28]byte
		n, _ := r.ReadAt(lead[:], 0)
		r, opts.Size, _ = vfs.UnwrapDiskContainer(r, opts.Size, lead[:n])
	}
	if opts.Size < 512 {
		return nil, vfs.ErrCorruptArchive
	}

	partOff := int64(0)
	var boot [512]byte
	if _, err := r.ReadAt(boot[:], 0); err != nil {
		return nil, err
	}
	if !isValidNTFSBootSector(boot[:]) {
		off, ok := findPartitionNTFSOffset(r, opts.Size)
		if !ok {
			return nil, vfs.ErrCorruptArchive
		}
		if _, err := r.ReadAt(boot[:], off); err != nil || !isValidNTFSBootSector(boot[:]) {
			return nil, vfs.ErrCorruptArchive
		}
		partOff = off
	}

	bps := int64(binary.LittleEndian.Uint16(boot[11:13]))
	spc := int64(boot[13])
	clusterSize := bps * spc
	mftLCN := int64(binary.LittleEndian.Uint64(boot[48:56]))
	rawCPFR := int8(boot[64])
	var mftRecSize int64
	if rawCPFR > 0 {
		mftRecSize = int64(rawCPFR) * clusterSize
	} else if rawCPFR < 0 && -rawCPFR <= 16 {
		mftRecSize = int64(1) << uint(-rawCPFR)
	} else {
		mftRecSize = 1024
	}
	if mftRecSize < 512 || mftRecSize > 65536 || mftRecSize%512 != 0 {
		return nil, vfs.ErrCorruptArchive
	}

	nr := &ntfsReader{
		r:           r,
		partOff:     partOff,
		size:        opts.Size,
		bps:         bps,
		clusterSize: clusterSize,
		mftRecSize:  mftRecSize,
	}

	// Read MFT record #0 ($MFT) to locate all $MFT data runs (supports fragmented MFTs).
	mft0Off := partOff + mftLCN*clusterSize
	if mft0Off < 0 || mft0Off+mftRecSize > opts.Size {
		return nil, vfs.ErrCorruptArchive
	}
	rec0 := make([]byte, mftRecSize)
	if _, err := r.ReadAt(rec0, mft0Off); err != nil {
		return nil, err
	}
	if err := applyUSAFixup(rec0); err != nil {
		return nil, err
	}
	mft0Meta, ok := parseMFTRecord(0, rec0)
	if !ok {
		return nil, vfs.ErrCorruptArchive
	}

	var mftRuns []dataRun
	var mftBytes int64
	if !mft0Meta.data.isResident && len(mft0Meta.data.runs) > 0 && mft0Meta.data.size > 0 {
		mftRuns = mft0Meta.data.runs
		mftBytes = mft0Meta.data.size
	} else {
		// Fallback for minimal images where $MFT record 0 lacks explicit $DATA runs:
		// scan contiguous records starting at mftLCN up to end of image.
		avail := opts.Size - mft0Off
		clusters := (avail + clusterSize - 1) / clusterSize
		mftRuns = []dataRun{{lcn: mftLCN, clusters: clusters}}
		mftBytes = avail
	}

	totalRecords := uint64(mftBytes / mftRecSize)
	if totalRecords > ntfsMaxMFTRecords {
		totalRecords = ntfsMaxMFTRecords
	}

	nodes := make(map[uint64]mftMeta, min(int(totalRecords), 4096))
	batchBuf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(batchBuf)
	recsPerBatch := int64(len(batchBuf)) / mftRecSize
	if recsPerBatch < 1 {
		batchBuf = make([]byte, mftRecSize)
		recsPerBatch = 1
	}
	maxChunkBytes := recsPerBatch * mftRecSize
	var curRec uint64

	for _, run := range mftRuns {
		if curRec >= totalRecords {
			break
		}
		if run.lcn < 0 {
			skip := uint64((run.clusters * clusterSize) / mftRecSize)
			curRec += skip
			continue
		}
		runBytes := run.clusters * clusterSize
		runOff := partOff + run.lcn*clusterSize
		if runOff < 0 || runOff >= opts.Size {
			break
		}
		for pos := int64(0); pos+mftRecSize <= runBytes && curRec < totalRecords; {
			recOff := runOff + pos
			if recOff+mftRecSize > opts.Size {
				break
			}
			remRun := runBytes - pos
			remRecsBytes := int64(totalRecords-curRec) * mftRecSize
			remImg := opts.Size - recOff
			chunkBytes := min(maxChunkBytes, remRun, remRecsBytes, remImg)
			chunkBytes = (chunkBytes / mftRecSize) * mftRecSize
			if chunkBytes < mftRecSize {
				break
			}
			n, err := r.ReadAt(batchBuf[:chunkBytes], recOff)
			usable := (int64(n) / mftRecSize) * mftRecSize
			if usable <= 0 {
				break
			}
			for off := int64(0); off < usable && curRec < totalRecords; off += mftRecSize {
				rec := batchBuf[off : off+mftRecSize]
				if bytes.Equal(rec[0:4], []byte("FILE")) {
					if applyUSAFixup(rec) == nil {
						// Record #3 is $Volume: extract optional $VOLUME_NAME (0x60).
						if curRec == 3 {
							if lbl := parseVolumeName(rec); lbl != "" {
								nr.volumeLabel = lbl
							}
						}
						if meta, valid := parseMFTRecord(curRec, rec); valid && len(meta.links) > 0 {
							nodes[curRec] = meta
						}
					}
				}
				curRec++
			}
			pos += usable
			if err != nil && err != io.EOF {
				break
			}
		}
	}

	// Reconstruct root-relative paths for all user files & directories (skip internal metafiles < 16 except root 5).
	pathCache := make(map[uint64]string, len(nodes))
	pathCache[ntfsRootRecordNum] = ""

	var resolvePath func(recNum uint64, depth int) (string, bool)
	resolvePath = func(recNum uint64, depth int) (string, bool) {
		if p, cached := pathCache[recNum]; cached {
			return p, true
		}
		if depth > ntfsMaxPathDepth {
			return "", false
		}
		meta, exists := nodes[recNum]
		if !exists || len(meta.links) == 0 {
			return "", false
		}
		// Skip NTFS internal system metafiles ($MFT, $Bitmap, $LogFile, $Extend, etc.)
		if recNum < 16 && recNum != ntfsRootRecordNum {
			return "", false
		}
		primary := meta.links[0]
		if primary.parentRef == recNum {
			return "", false
		}
		parentPath, ok := resolvePath(primary.parentRef, depth+1)
		if !ok {
			return "", false
		}
		full := primary.name
		if parentPath != "" {
			full = path.Join(parentPath, primary.name)
		}
		pathCache[recNum] = full
		return full, true
	}

	for recNum := uint64(16); recNum < totalRecords; recNum++ {
		meta, exists := nodes[recNum]
		if !exists || len(meta.links) == 0 {
			continue
		}

		mode := fs.FileMode(0o644)
		uncomp := meta.data.size
		method := "NTFS/Runlist"
		if meta.data.isResident {
			method = "NTFS/Resident"
		}
		if meta.isDir {
			mode = fs.ModeDir | 0o755
			uncomp = 0
			method = "NTFS/Dir"
		}

		for _, lnk := range meta.links {
			if lnk.name == "" || lnk.parentRef == recNum {
				continue
			}
			parentPath, ok := resolvePath(lnk.parentRef, 0)
			if !ok {
				continue
			}
			fullPath := lnk.name
			if parentPath != "" {
				fullPath = path.Join(parentPath, lnk.name)
			}
			if fullPath == "" {
				continue
			}

			flags := vfs.EntryFlagRawUTF8
			if !meta.isDir && vfs.LooksLikeNestedArchive(fullPath) {
				flags |= vfs.EntryFlagNestedHint
			}

			id := vfs.EntryID(len(nr.entries))
			nr.entries = append(nr.entries, vfs.Entry{
				ID:               id,
				StreamID:         -1,
				RawName:          []byte(fullPath),
				Path:             fullPath,
				UncompressedSize: uncomp,
				CompressedSize:   uncomp,
				PhysicalOffset:   int64(recNum) * mftRecSize,
				ModTime:          meta.mtime,
				Mode:             mode,
				Method:           method,
				Flags:            flags,
			})
			nr.locs = append(nr.locs, meta.data)
			if opts.OnEntryIndexed != nil && len(nr.entries)&255 == 0 {
				opts.OnEntryIndexed(len(nr.entries))
			}
		}
	}
	if opts.OnEntryIndexed != nil && len(nr.entries) > 0 {
		opts.OnEntryIndexed(len(nr.entries))
	}

	return nr, nil
}

// applyUSAFixup restores the last 2 bytes of every 512-byte sector inside an MFT record
// using the NTFS Update Sequence Array (USA).
func applyUSAFixup(rec []byte) error {
	if len(rec) < 48 || !bytes.Equal(rec[0:4], []byte("FILE")) {
		return vfs.ErrCorruptArchive
	}
	usaOff := int(binary.LittleEndian.Uint16(rec[4:6]))
	usaCount := int(binary.LittleEndian.Uint16(rec[6:8]))
	if usaCount <= 1 || usaOff < 42 || usaOff+usaCount*2 > len(rec) {
		return nil // Minimal record without USA fixups
	}
	usn := binary.LittleEndian.Uint16(rec[usaOff : usaOff+2])
	for i := 1; i < usaCount; i++ {
		secEnd := i * 512
		if secEnd > len(rec) {
			break
		}
		if binary.LittleEndian.Uint16(rec[secEnd-2:secEnd]) != usn {
			return vfs.ErrCorruptArchive
		}
		copy(rec[secEnd-2:secEnd], rec[usaOff+i*2:usaOff+i*2+2])
	}
	return nil
}

func parseVolumeName(rec []byte) string {
	attrOff := int(binary.LittleEndian.Uint16(rec[20:22]))
	for attrOff >= 42 && attrOff+16 <= len(rec) {
		aType := binary.LittleEndian.Uint32(rec[attrOff : attrOff+4])
		if aType == ntfsAttrEnd {
			break
		}
		aLen := int(binary.LittleEndian.Uint32(rec[attrOff+4 : attrOff+8]))
		if aLen < 16 || attrOff+aLen > len(rec) {
			break
		}
		if aType == 0x60 && rec[attrOff+8] == 0 { // $VOLUME_NAME resident
			vLen := int(binary.LittleEndian.Uint32(rec[attrOff+16 : attrOff+20]))
			vOff := int(binary.LittleEndian.Uint16(rec[attrOff+20 : attrOff+22]))
			if vOff >= 24 && attrOff+vOff+vLen <= attrOff+aLen {
				return decodeUTF16LE(rec[attrOff+vOff : attrOff+vOff+vLen])
			}
		}
		attrOff += aLen
	}
	return ""
}

func parseMFTRecord(recNum uint64, rec []byte) (mftMeta, bool) {
	if len(rec) < 48 || !bytes.Equal(rec[0:4], []byte("FILE")) {
		return mftMeta{}, false
	}
	flags := binary.LittleEndian.Uint16(rec[22:24])
	if flags&0x0001 == 0 { // Not in use
		return mftMeta{}, false
	}
	meta := mftMeta{
		recNum: recNum,
		isDir:  flags&0x0002 != 0,
	}

	type vcnRunChunk struct {
		lowestVCN int64
		runs      []dataRun
	}
	var (
		nonDOSLinks  []mftLink
		dosLinks     []mftLink
		seenLinks    map[mftLink]bool
		nonResChunks []vcnRunChunk
		hasNonRes    bool
		realSize     int64
		initSize     int64
		hasBaseSize  bool
	)

	attrOff := int(binary.LittleEndian.Uint16(rec[20:22]))
	for attrOff >= 42 && attrOff+16 <= len(rec) {
		aType := binary.LittleEndian.Uint32(rec[attrOff : attrOff+4])
		if aType == ntfsAttrEnd {
			break
		}
		aLen := int(binary.LittleEndian.Uint32(rec[attrOff+4 : attrOff+8]))
		if aLen < 16 || attrOff+aLen > len(rec) {
			break
		}
		nonRes := rec[attrOff+8]
		nameLen := rec[attrOff+9]

		switch aType {
		case ntfsAttrStdInfo:
			if nonRes == 0 && attrOff+24 <= len(rec) {
				vLen := int(binary.LittleEndian.Uint32(rec[attrOff+16 : attrOff+20]))
				vOff := int(binary.LittleEndian.Uint16(rec[attrOff+20 : attrOff+22]))
				if vLen >= 16 && vOff >= 24 && attrOff+vOff+16 <= attrOff+aLen {
					ft := binary.LittleEndian.Uint64(rec[attrOff+vOff+8 : attrOff+vOff+16])
					meta.mtime = filetimeToTime(ft)
				}
			}

		case ntfsAttrFileName:
			if nonRes == 0 && attrOff+24 <= len(rec) {
				vLen := int(binary.LittleEndian.Uint32(rec[attrOff+16 : attrOff+20]))
				vOff := int(binary.LittleEndian.Uint16(rec[attrOff+20 : attrOff+22]))
				if vLen >= 66 && vOff >= 24 && attrOff+vOff+vLen <= attrOff+aLen {
					fn := rec[attrOff+vOff : attrOff+vOff+vLen]
					parentRef := binary.LittleEndian.Uint64(fn[0:8]) & 0x0000ffffffffffff
					fnLen := int(fn[64])
					ns := fn[65]
					if 66+fnLen*2 <= len(fn) {
						name := decodeUTF16LE(fn[66 : 66+fnLen*2])
						if name != "" {
							if meta.mtime.IsZero() {
								ft := binary.LittleEndian.Uint64(fn[16:24])
								meta.mtime = filetimeToTime(ft)
							}
							lnk := mftLink{parentRef: parentRef, name: name, nameSpace: ns}
							key := mftLink{parentRef: parentRef, name: name}
							if seenLinks == nil {
								seenLinks = make(map[mftLink]bool, 4)
							}
							if ns != 2 {
								if !seenLinks[key] {
									seenLinks[key] = true
									nonDOSLinks = append(nonDOSLinks, lnk)
								}
							} else {
								dosLinks = append(dosLinks, lnk)
							}
						}
					}
				}
			}

		case ntfsAttrData:
			// Only index the primary unnamed $DATA stream (skip Alternate Data Streams).
			if nameLen == 0 {
				if nonRes == 0 && attrOff+24 <= len(rec) {
					vLen := int(binary.LittleEndian.Uint32(rec[attrOff+16 : attrOff+20]))
					vOff := int(binary.LittleEndian.Uint16(rec[attrOff+20 : attrOff+22]))
					if vOff >= 24 && vLen >= 0 && attrOff+vOff+vLen <= attrOff+aLen {
						meta.data = ntfsDataLoc{
							isResident: true,
							resident:   bytes.Clone(rec[attrOff+vOff : attrOff+vOff+vLen]),
							size:       int64(vLen),
							initSize:   int64(vLen),
						}
					}
				} else if nonRes == 1 && attrOff+64 <= len(rec) {
					lowestVCN := int64(binary.LittleEndian.Uint64(rec[attrOff+16 : attrOff+24]))
					runsOff := int(binary.LittleEndian.Uint16(rec[attrOff+32 : attrOff+34]))
					if lowestVCN == 0 {
						rs := int64(binary.LittleEndian.Uint64(rec[attrOff+48 : attrOff+56]))
						is := int64(binary.LittleEndian.Uint64(rec[attrOff+56 : attrOff+64]))
						if rs >= 0 {
							realSize = rs
							if is < 0 {
								is = 0
							}
							if is > rs {
								is = rs
							}
							initSize = is
							hasBaseSize = true
						}
					}
					if runsOff >= 64 && attrOff+runsOff < attrOff+aLen && lowestVCN >= 0 {
						runs := decodeDataRuns(rec[attrOff+runsOff : attrOff+aLen])
						if len(runs) > 0 {
							nonResChunks = append(nonResChunks, vcnRunChunk{
								lowestVCN: lowestVCN,
								runs:      runs,
							})
							hasNonRes = true
						}
					}
				}
			}
		}

		attrOff += aLen
	}

	if len(nonDOSLinks) > 0 {
		meta.links = nonDOSLinks
	} else if len(dosLinks) > 0 {
		meta.links = dosLinks[:1]
	}

	if hasNonRes && hasBaseSize {
		slices.SortFunc(nonResChunks, func(a, b vcnRunChunk) int {
			return cmp.Compare(a.lowestVCN, b.lowestVCN)
		})
		var stitched []dataRun
		var curVCN int64
		for _, ch := range nonResChunks {
			if ch.lowestVCN > curVCN {
				stitched = append(stitched, dataRun{lcn: -1, clusters: ch.lowestVCN - curVCN})
				curVCN = ch.lowestVCN
			}
			for _, r := range ch.runs {
				if len(stitched) >= ntfsMaxRuns {
					break
				}
				stitched = append(stitched, r)
				curVCN += r.clusters
			}
		}
		meta.data = ntfsDataLoc{
			isResident: false,
			runs:       stitched,
			size:       realSize,
			initSize:   initSize,
		}
	}

	return meta, true
}

func decodeDataRuns(raw []byte) []dataRun {
	var runs []dataRun
	pos := 0
	prevLCN := int64(0)
	for pos < len(raw) && len(runs) < ntfsMaxRuns {
		hdr := raw[pos]
		pos++
		if hdr == 0 {
			break
		}
		lenSz := int(hdr & 0x0f)
		offSz := int(hdr >> 4)
		if lenSz == 0 || lenSz > 8 || offSz > 8 || pos+lenSz+offSz > len(raw) {
			break
		}
		var count uint64
		for i := range lenSz {
			count |= uint64(raw[pos+i]) << (uint(i) * 8)
		}
		pos += lenSz

		if offSz == 0 {
			// Sparse zero run
			runs = append(runs, dataRun{lcn: -1, clusters: int64(count)})
			continue
		}
		// Signed delta LCN relative to previous run's LCN
		var delta uint64
		for i := range offSz {
			delta |= uint64(raw[pos+i]) << (uint(i) * 8)
		}
		pos += offSz
		if raw[pos-1]&0x80 != 0 {
			// Sign-extend negative delta
			for i := offSz; i < 8; i++ {
				delta |= uint64(0xff) << (uint(i) * 8)
			}
		}
		lcn := prevLCN + int64(delta)
		if lcn < 0 {
			break
		}
		prevLCN = lcn
		runs = append(runs, dataRun{lcn: lcn, clusters: int64(count)})
	}
	return runs
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := range n {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return strings.TrimRight(string(utf16.Decode(u16)), "\x00")
}

func filetimeToTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	sec := int64(ft/10_000_000) - filetimeEpochDiff
	nsec := int64(ft%10_000_000) * 100
	if sec < 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec).UTC()
}

func (nr *ntfsReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "ntfs",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (nr *ntfsReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(nr, name)
}

func (nr *ntfsReader) Entries() []vfs.Entry { return nr.entries }

func (nr *ntfsReader) Comment() string { return nr.volumeLabel }

func (nr *ntfsReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(nr.locs) {
		return nil, vfs.ErrEntryNotFound
	}
	loc := nr.locs[id]
	if loc.size <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if loc.isResident {
		return io.NopCloser(bytes.NewReader(loc.resident)), nil
	}
	return &ntfsRunReader{
		nr:      nr,
		runs:    loc.runs,
		initRem: loc.initSize,
		rem:     loc.size,
	}, nil
}

func (nr *ntfsReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(nr.entries))
		for i := range nr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(nr.entries) {
			continue
		}
		e := &nr.entries[id]
		if !e.Mode.IsRegular() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := nr.OpenEntry(ctx, id)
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

func (nr *ntfsReader) Close() error { return nil }

type ntfsRunReader struct {
	nr      *ntfsReader
	runs    []dataRun
	idx     int
	runOff  int64
	initRem int64
	rem     int64
}

func (s *ntfsRunReader) Read(p []byte) (int, error) {
	if s.rem <= 0 {
		return 0, io.EOF
	}
	if s.initRem <= 0 || s.idx >= len(s.runs) {
		take := int(min(int64(len(p)), s.rem))
		clear(p[:take])
		s.rem -= int64(take)
		return take, nil
	}
	for s.initRem > 0 && s.idx < len(s.runs) {
		run := s.runs[s.idx]
		runBytes := run.clusters * s.nr.clusterSize
		avail := min(runBytes-s.runOff, s.initRem)
		if avail <= 0 {
			s.idx++
			s.runOff = 0
			continue
		}
		take := int(min(int64(len(p)), avail))
		if run.lcn < 0 {
			clear(p[:take])
			s.runOff += int64(take)
			s.initRem -= int64(take)
			s.rem -= int64(take)
			return take, nil
		}
		physOff := s.nr.partOff + run.lcn*s.nr.clusterSize + s.runOff
		if physOff < 0 || physOff >= s.nr.size {
			clear(p[:take])
			s.runOff += int64(take)
			s.initRem -= int64(take)
			s.rem -= int64(take)
			return take, nil
		}
		readCap := int(min(int64(take), s.nr.size-physOff))
		n, err := s.nr.r.ReadAt(p[:readCap], physOff)
		if n < take && (err == nil || err == io.EOF) {
			clear(p[n:take])
			n = take
			err = nil
		}
		s.runOff += int64(n)
		s.initRem -= int64(n)
		s.rem -= int64(n)
		if err == io.EOF && n > 0 {
			return n, nil
		}
		return n, err
	}
	if s.rem > 0 {
		take := int(min(int64(len(p)), s.rem))
		clear(p[:take])
		s.rem -= int64(take)
		return take, nil
	}
	return 0, io.EOF
}

func (s *ntfsRunReader) Close() error { return nil }
