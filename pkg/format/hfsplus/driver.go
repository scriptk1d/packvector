// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package hfsplus implements a pure-Go random-access Apple HFS+ and HFSX filesystem
// driver supporting raw images as well as Apple DMG (UDIF), APM, and GPT partitions.
package hfsplus

import (
	"bytes"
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
	hfsVolHeaderOff int64  = 1024
	hfsPlusSig      uint16 = 0x482b // "H+"
	hfsxSig         uint16 = 0x4858 // "HX"
	hfsRootCNID     uint32 = 2
	hfsCatalogCNID  uint32 = 4

	hfsEpochOffset  int64 = -2082844800 // 1904-01-01 00:00:00 UTC in Unix seconds
	maxCatalogBytes int64 = 128 << 20
	maxBTreeNodes         = 200_000
	maxEntriesLimit       = 1_000_000

	recFolder       uint16 = 0x0001
	recFile         uint16 = 0x0002
	recFolderThread uint16 = 0x0003
	recFileThread   uint16 = 0x0004
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, and extraction for Apple HFS+ / HFSX volumes.
type Driver struct{}

func (Driver) ID() string { return "hfsplus" }

func (Driver) Extensions() []string {
	return []string{".hfs", ".hfsx", ".dmg", ".img"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= int(hfsVolHeaderOff)+64 && isValidHFSPlusHeader(p.Header[hfsVolHeaderOff:]) {
		return 100
	}
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if wrapped != "" && sz >= hfsVolHeaderOff+64 {
			var vh [64]byte
			if n, _ := src.ReadAt(vh[:], hfsVolHeaderOff); n == 64 && isValidHFSPlusHeader(vh[:]) {
				return 99
			}
		}
		if _, ok := findPartitionHFSOffset(src, sz); ok {
			return 98
		}
	}
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".hfs") || strings.HasSuffix(lower, ".hfsx") {
		return 35
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "hfsplus",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newHFSPlusWriter(ctx, w, opts)
}

func isValidHFSPlusHeader(vh []byte) bool {
	if len(vh) < 64 {
		return false
	}
	sig := binary.BigEndian.Uint16(vh[0:2])
	ver := binary.BigEndian.Uint16(vh[2:4])
	if sig == hfsPlusSig && ver != 4 {
		return false
	}
	if sig == hfsxSig && ver != 5 {
		return false
	}
	if sig != hfsPlusSig && sig != hfsxSig {
		return false
	}
	blkSize := binary.BigEndian.Uint32(vh[40:44])
	return blkSize >= 512 && blkSize <= 1<<20 && (blkSize&(blkSize-1)) == 0
}

func findPartitionHFSOffset(r io.ReaderAt, totalSize int64) (int64, bool) {
	var vh [64]byte
	for _, sp := range vfs.DiscoverDiskPartitions(r, totalSize) {
		if sp.Size < hfsVolHeaderOff+64 || sp.Offset+hfsVolHeaderOff+64 > totalSize {
			continue
		}
		if n, _ := r.ReadAt(vh[:], sp.Offset+hfsVolHeaderOff); n == 64 && isValidHFSPlusHeader(vh[:]) {
			return sp.Offset, true
		}
	}
	return 0, false
}

type hfsExtent struct {
	startBlock uint32
	blockCount uint32
}

type hfsForkData struct {
	logicalSize int64
	totalBlocks uint32
	extents     [8]hfsExtent
}

func parseHFSForkData(b []byte) hfsForkData {
	var fd hfsForkData
	if len(b) < 80 {
		return fd
	}
	fd.logicalSize = int64(binary.BigEndian.Uint64(b[0:8]))
	fd.totalBlocks = binary.BigEndian.Uint32(b[12:16])
	for i := range 8 {
		off := 16 + i*8
		fd.extents[i] = hfsExtent{
			startBlock: binary.BigEndian.Uint32(b[off : off+4]),
			blockCount: binary.BigEndian.Uint32(b[off+4 : off+8]),
		}
	}
	return fd
}

type hfsNodeRecord struct {
	isDir      bool
	cnid       uint32
	parentID   uint32
	name       string
	modTime    time.Time
	mode       fs.FileMode
	uid        int
	gid        int
	size       int64
	extents    []hfsExtent
	linkTarget string
}

type hfsReader struct {
	r          io.ReaderAt
	partOff    int64
	size       int64
	blockSize  int64
	sigName    string
	comment    string
	entries    []vfs.Entry
	fileExtens [][]hfsExtent
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size >= 28 {
		var lead [28]byte
		n, _ := r.ReadAt(lead[:], 0)
		r, opts.Size, _ = vfs.UnwrapDiskContainer(r, opts.Size, lead[:n])
	}
	if opts.Size < hfsVolHeaderOff+512 {
		return nil, vfs.ErrCorruptArchive
	}

	partOff := int64(0)
	var vh [512]byte
	if _, err := r.ReadAt(vh[:], hfsVolHeaderOff); err != nil || !isValidHFSPlusHeader(vh[:]) {
		pOff, ok := findPartitionHFSOffset(r, opts.Size)
		if !ok {
			return nil, vfs.ErrCorruptArchive
		}
		partOff = pOff
		if _, err := r.ReadAt(vh[:], partOff+hfsVolHeaderOff); err != nil || !isValidHFSPlusHeader(vh[:]) {
			return nil, vfs.ErrCorruptArchive
		}
	}

	sig := binary.BigEndian.Uint16(vh[0:2])
	sigName := "HFS+"
	if sig == hfsxSig {
		sigName = "HFSX"
	}
	blockSize := int64(binary.BigEndian.Uint32(vh[40:44]))
	extentsFork := parseHFSForkData(vh[192:272])
	catalogFork := parseHFSForkData(vh[272:352])
	if catalogFork.logicalSize <= 0 || catalogFork.logicalSize > maxCatalogBytes {
		return nil, vfs.ErrCorruptArchive
	}

	hr := &hfsReader{
		r:         r,
		partOff:   partOff,
		size:      opts.Size,
		blockSize: blockSize,
		sigName:   sigName,
	}

	overflowMap := hr.parseExtentsOverflow(extentsFork)
	catExts := hr.expandForkExtents(hfsCatalogCNID, catalogFork, overflowMap)
	catRaw, err := hr.readExtentsBytes(catExts, catalogFork.logicalSize)
	if err != nil || len(catRaw) < 120 {
		return nil, vfs.ErrCorruptArchive
	}

	records, err := hr.parseCatalogBTree(ctx, catRaw, overflowMap)
	if err != nil {
		return nil, err
	}

	// Build CNID -> folder record map to reconstruct clean slash-separated paths.
	foldersByID := make(map[uint32]*hfsNodeRecord, len(records)/4+8)
	for i := range records {
		if records[i].isDir {
			foldersByID[records[i].cnid] = &records[i]
		}
	}

	if rootRec, ok := foldersByID[hfsRootCNID]; ok {
		hr.comment = rootRec.name
	}

	buildPath := func(rec *hfsNodeRecord) string {
		if rec.cnid == hfsRootCNID || rec.parentID <= 1 {
			return ""
		}
		var segs []string
		segs = append(segs, rec.name)
		curParent := rec.parentID
		for guard := 0; guard < 128 && curParent != hfsRootCNID && curParent > 1; guard++ {
			pRec, ok := foldersByID[curParent]
			if !ok {
				break
			}
			segs = append(segs, pRec.name)
			curParent = pRec.parentID
		}
		slices.Reverse(segs)
		joined := path.Clean(strings.Join(segs, "/"))
		joined = strings.TrimPrefix(joined, "/")
		if joined == "" || joined == "." {
			return ""
		}
		return joined
	}

	for i := range records {
		if len(hr.entries) >= maxEntriesLimit {
			break
		}
		rec := &records[i]
		if rec.cnid == hfsRootCNID || rec.parentID <= 1 || rec.name == "" {
			continue
		}
		fullPath := buildPath(rec)
		if fullPath == "" {
			continue
		}

		fileSize := rec.size
		linkTarget := rec.linkTarget
		isSym := rec.mode&fs.ModeSymlink != 0
		if rec.isDir {
			if !strings.HasSuffix(fullPath, "/") {
				fullPath += "/"
			}
			fileSize = 0
		} else if isSym {
			if linkTarget == "" && fileSize > 0 && fileSize <= 4096 {
				if rawSym, sErr := hr.readExtentsBytes(rec.extents, fileSize); sErr == nil {
					linkTarget = string(rawSym)
				}
			}
			fileSize = 0
		}

		var physOff int64
		if len(rec.extents) > 0 && rec.extents[0].blockCount > 0 {
			physOff = hr.partOff + int64(rec.extents[0].startBlock)*hr.blockSize
		}

		flags := vfs.EntryFlagRawUTF8
		if !rec.isDir && !isSym && vfs.LooksLikeNestedArchive(fullPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(hr.entries))
		hr.entries = append(hr.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			LinkTarget:       linkTarget,
			UncompressedSize: fileSize,
			CompressedSize:   fileSize,
			PhysicalOffset:   physOff,
			Mode:             rec.mode,
			ModTime:          rec.modTime,
			UID:              rec.uid,
			GID:              rec.gid,
			Method:           hr.sigName,
			Flags:            flags,
		})
		hr.fileExtens = append(hr.fileExtens, rec.extents)

		if opts.OnEntryIndexed != nil && len(hr.entries)&0x3ff == 0 {
			opts.OnEntryIndexed(len(hr.entries))
		}
	}

	return hr, nil
}

func (hr *hfsReader) parseExtentsOverflow(fork hfsForkData) map[uint32][]hfsExtent {
	if fork.logicalSize <= 0 || fork.logicalSize > 16<<20 {
		return nil
	}
	var baseExts []hfsExtent
	for _, ex := range fork.extents {
		if ex.blockCount > 0 {
			baseExts = append(baseExts, ex)
		}
	}
	if len(baseExts) == 0 {
		return nil
	}
	raw, err := hr.readExtentsBytes(baseExts, fork.logicalSize)
	if err != nil || len(raw) < 120 {
		return nil
	}
	firstLeaf, totalNodes, nodeSize := parseBTHeaderOffsets(raw)
	if nodeSize < 512 || nodeSize > 65536 || firstLeaf == 0 {
		return nil
	}

	type extChunk struct {
		startBlock uint32
		exts       []hfsExtent
	}
	perCNID := make(map[uint32][]extChunk)
	seen := make(map[uint32]bool)
	curNode := firstLeaf
	for steps := 0; curNode != 0 && curNode < totalNodes && steps < maxBTreeNodes; steps++ {
		if seen[curNode] {
			break
		}
		seen[curNode] = true
		nOff := int(curNode) * nodeSize
		if nOff < 0 || nOff+nodeSize > len(raw) {
			break
		}
		node := raw[nOff : nOff+nodeSize]
		fLink := binary.BigEndian.Uint32(node[0:4])
		kind := int8(node[8])
		numRecs := int(binary.BigEndian.Uint16(node[10:12]))
		if kind != -1 {
			break
		}
		for rIdx := 0; rIdx < numRecs; rIdx++ {
			ptrOff := nodeSize - 2*(rIdx+1)
			if ptrOff < 14 {
				break
			}
			recOff := int(binary.BigEndian.Uint16(node[ptrOff : ptrOff+2]))
			if recOff+12+64 > nodeSize-2*numRecs {
				continue
			}
			keyLen := int(binary.BigEndian.Uint16(node[recOff : recOff+2]))
			if keyLen != 10 || recOff+2+keyLen+64 > nodeSize {
				continue
			}
			forkType := node[recOff+2]
			if forkType != 0x00 { // data fork only
				continue
			}
			cnid := binary.BigEndian.Uint32(node[recOff+4 : recOff+8])
			startFABlock := binary.BigEndian.Uint32(node[recOff+8 : recOff+12])
			dataOff := recOff + 2 + keyLen
			var exts []hfsExtent
			for i := range 8 {
				ex := hfsExtent{
					startBlock: binary.BigEndian.Uint32(node[dataOff+i*8 : dataOff+i*8+4]),
					blockCount: binary.BigEndian.Uint32(node[dataOff+i*8+4 : dataOff+i*8+8]),
				}
				if ex.blockCount > 0 {
					exts = append(exts, ex)
				}
			}
			if len(exts) > 0 {
				perCNID[cnid] = append(perCNID[cnid], extChunk{startBlock: startFABlock, exts: exts})
			}
		}
		curNode = fLink
	}

	out := make(map[uint32][]hfsExtent, len(perCNID))
	for cnid, chunks := range perCNID {
		slices.SortFunc(chunks, func(a, b extChunk) int {
			if a.startBlock < b.startBlock {
				return -1
			}
			if a.startBlock > b.startBlock {
				return 1
			}
			return 0
		})
		var all []hfsExtent
		for _, ch := range chunks {
			all = append(all, ch.exts...)
		}
		out[cnid] = all
	}
	return out
}

func (hr *hfsReader) expandForkExtents(cnid uint32, fork hfsForkData, overflow map[uint32][]hfsExtent) []hfsExtent {
	var out []hfsExtent
	for _, ex := range fork.extents {
		if ex.blockCount > 0 {
			out = append(out, ex)
		}
	}
	if extra, ok := overflow[cnid]; ok {
		out = append(out, extra...)
	}
	return out
}

func (hr *hfsReader) readExtentsBytes(exts []hfsExtent, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, nil
	}
	out := make([]byte, 0, min(maxBytes, 1<<20))
	rem := maxBytes
	for _, ex := range exts {
		if rem <= 0 {
			break
		}
		extBytes := int64(ex.blockCount) * hr.blockSize
		take := min(extBytes, rem)
		off := hr.partOff + int64(ex.startBlock)*hr.blockSize
		if off < 0 || off >= hr.size {
			break
		}
		avail := min(take, hr.size-off)
		buf := make([]byte, avail)
		n, err := hr.r.ReadAt(buf, off)
		if n > 0 {
			out = append(out, buf[:n]...)
			rem -= int64(n)
		}
		if err != nil && err != io.EOF {
			return out, err
		}
	}
	return out, nil
}

func parseBTHeaderOffsets(raw []byte) (firstLeaf, totalNodes uint32, nodeSize int) {
	specNodeSize := int(binary.BigEndian.Uint16(raw[14+18 : 14+20]))
	specTotalNodes := binary.BigEndian.Uint32(raw[14+22 : 14+26])
	if specNodeSize >= 512 && specNodeSize <= 65536 && (specNodeSize&(specNodeSize-1)) == 0 && specTotalNodes > 0 {
		specFirstLeaf := binary.BigEndian.Uint32(raw[14+10 : 14+14])
		return specFirstLeaf, specTotalNodes, specNodeSize
	}
	// Legacy fallback for synthetic test images with +14 shifted offsets.
	firstLeaf = binary.BigEndian.Uint32(raw[14+24 : 14+28])
	totalNodes = binary.BigEndian.Uint32(raw[14+28 : 14+32])
	nodeSize = int(binary.BigEndian.Uint16(raw[14+32 : 14+34]))
	return firstLeaf, totalNodes, nodeSize
}

func (hr *hfsReader) parseCatalogBTree(ctx context.Context, catRaw []byte, overflow map[uint32][]hfsExtent) ([]hfsNodeRecord, error) {
	// B-Tree Header Record begins at byte 14 of node 0.
	if len(catRaw) < 120 {
		return nil, vfs.ErrCorruptArchive
	}
	firstLeaf, totalNodes, nodeSize := parseBTHeaderOffsets(catRaw)
	if nodeSize < 512 || nodeSize > 65536 || len(catRaw) < nodeSize {
		return nil, vfs.ErrCorruptArchive
	}
	if firstLeaf == 0 {
		return nil, nil
	}

	var out []hfsNodeRecord
	seen := make(map[uint32]bool)
	curNode := firstLeaf
	for steps := 0; curNode != 0 && curNode < totalNodes && steps < maxBTreeNodes; steps++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[curNode] {
			break
		}
		seen[curNode] = true
		nOff := int(curNode) * nodeSize
		if nOff < 0 || nOff+nodeSize > len(catRaw) {
			break
		}
		node := catRaw[nOff : nOff+nodeSize]
		fLink := binary.BigEndian.Uint32(node[0:4])
		kind := int8(node[8])
		numRecs := int(binary.BigEndian.Uint16(node[10:12]))
		if kind != -1 {
			break
		}

		for rIdx := 0; rIdx < numRecs; rIdx++ {
			ptrOff := nodeSize - 2*(rIdx+1)
			if ptrOff < 14 {
				break
			}
			recOff := int(binary.BigEndian.Uint16(node[ptrOff : ptrOff+2]))
			if recOff < 14 || recOff+8 > nodeSize-2*numRecs {
				continue
			}
			keyLen := int(binary.BigEndian.Uint16(node[recOff : recOff+2]))
			if keyLen < 6 || recOff+2+keyLen+2 > nodeSize {
				continue
			}
			parentID := binary.BigEndian.Uint32(node[recOff+2 : recOff+6])
			nameCharLen := int(binary.BigEndian.Uint16(node[recOff+6 : recOff+8]))
			var name string
			if nameCharLen > 0 && recOff+8+nameCharLen*2 <= recOff+2+keyLen {
				u16 := make([]uint16, nameCharLen)
				for c := range nameCharLen {
					u16[c] = binary.BigEndian.Uint16(node[recOff+8+c*2 : recOff+10+c*2])
				}
				// HFS+ uses ":" on disk where POSIX presents "/"
				name = strings.ReplaceAll(string(utf16.Decode(u16)), "/", ":")
			}

			// Catalog record data starts right after 2-byte keyLength + keyLen bytes (2-byte aligned).
			dataOff := recOff + 2 + keyLen
			if dataOff%2 != 0 {
				dataOff++
			}
			if dataOff+2 > nodeSize {
				continue
			}
			recType := binary.BigEndian.Uint16(node[dataOff : dataOff+2])
			data := node[dataOff:]
			switch recType {
			case recFolder:
				if len(data) < 88 {
					continue
				}
				cnid := binary.BigEndian.Uint32(data[8:12])
				modSec := binary.BigEndian.Uint32(data[16:20])
				uid, gid, mode := parseHFSBSDInfo(data[32:48], true)
				out = append(out, hfsNodeRecord{
					isDir:    true,
					cnid:     cnid,
					parentID: parentID,
					name:     name,
					modTime:  parseHFSTime(modSec),
					mode:     mode,
					uid:      uid,
					gid:      gid,
				})
			case recFile:
				if len(data) < 248 {
					continue
				}
				cnid := binary.BigEndian.Uint32(data[8:12])
				modSec := binary.BigEndian.Uint32(data[16:20])
				uid, gid, mode := parseHFSBSDInfo(data[32:48], false)
				fork := parseHFSForkData(data[88:168])
				exts := hr.expandForkExtents(cnid, fork, overflow)
				out = append(out, hfsNodeRecord{
					isDir:    false,
					cnid:     cnid,
					parentID: parentID,
					name:     name,
					modTime:  parseHFSTime(modSec),
					mode:     mode,
					uid:      uid,
					gid:      gid,
					size:     max(fork.logicalSize, 0),
					extents:  exts,
				})
			}
		}
		curNode = fLink
	}
	return out, nil
}

func parseHFSTime(macSec uint32) time.Time {
	if macSec == 0 {
		return time.Time{}
	}
	return time.Unix(int64(macSec)+hfsEpochOffset, 0).UTC()
}

func parseHFSBSDInfo(b []byte, defaultDir bool) (uid, gid int, mode fs.FileMode) {
	if len(b) < 16 {
		if defaultDir {
			return 0, 0, fs.ModeDir | 0o755
		}
		return 0, 0, 0o644
	}
	uid = int(binary.BigEndian.Uint32(b[0:4]))
	gid = int(binary.BigEndian.Uint32(b[4:8]))
	rawMode := binary.BigEndian.Uint16(b[10:12])
	if rawMode == 0 {
		rawMode = binary.BigEndian.Uint16(b[12:14])
	}
	if rawMode == 0 {
		if defaultDir {
			return uid, gid, fs.ModeDir | 0o755
		}
		return uid, gid, 0o644
	}
	perm := fs.FileMode(rawMode & 0o777)
	if rawMode&0o4000 != 0 {
		perm |= fs.ModeSetuid
	}
	if rawMode&0o2000 != 0 {
		perm |= fs.ModeSetgid
	}
	if rawMode&0o1000 != 0 {
		perm |= fs.ModeSticky
	}
	switch rawMode & 0xf000 {
	case 0x4000:
		return uid, gid, fs.ModeDir | perm
	case 0xa000:
		return uid, gid, fs.ModeSymlink | perm
	default:
		if defaultDir {
			return uid, gid, fs.ModeDir | perm
		}
		return uid, gid, perm
	}
}

func (hr *hfsReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "hfsplus",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (hr *hfsReader) Comment() string { return hr.comment }

func (hr *hfsReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(hr, name)
}

func (hr *hfsReader) Entries() []vfs.Entry { return hr.entries }

func (hr *hfsReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(hr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &hr.entries[id]
	if !e.Mode.IsRegular() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return &hfsExtentStream{
		hr:   hr,
		exts: hr.fileExtens[id],
		rem:  e.UncompressedSize,
	}, nil
}

type hfsExtentStream struct {
	hr     *hfsReader
	exts   []hfsExtent
	idx    int
	extOff int64
	rem    int64
}

func (s *hfsExtentStream) Read(p []byte) (int, error) {
	if s.rem <= 0 || s.idx >= len(s.exts) {
		return 0, io.EOF
	}
	ex := s.exts[s.idx]
	extBytes := int64(ex.blockCount) * s.hr.blockSize
	avail := min(extBytes-s.extOff, s.rem)
	want := min(int64(len(p)), avail)
	if want <= 0 {
		return 0, io.EOF
	}

	off := s.hr.partOff + int64(ex.startBlock)*s.hr.blockSize + s.extOff
	if off < 0 || off >= s.hr.size {
		return 0, io.EOF
	}
	toRead := min(want, s.hr.size-off)
	n, err := s.hr.r.ReadAt(p[:toRead], off)
	if n > 0 {
		s.rem -= int64(n)
		s.extOff += int64(n)
		if s.extOff >= extBytes {
			s.extOff = 0
			s.idx++
		}
	}
	if err == io.EOF && s.rem > 0 && s.idx < len(s.exts) {
		err = nil
	}
	return n, err
}

func (s *hfsExtentStream) Close() error { return nil }

func (hr *hfsReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(hr.entries))
		for i := range hr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(hr.entries) {
			continue
		}
		e := &hr.entries[id]
		if !e.Mode.IsRegular() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := hr.OpenEntry(ctx, id)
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

func (hr *hfsReader) Close() error { return nil }
