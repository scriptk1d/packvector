// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package erofs implements a pure-Go random-access EROFS (Enhanced Read-Only File System)
// container driver supporting compact/extended inodes, FLAT_PLAIN, FLAT_INLINE, CHUNK_BASED
// layouts, symlinks, GPT/MBR partitions, VHD virtual disks, and Android Sparse (.simg) images.
package erofs

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	erofsSuperblockOff = 1024
	erofsMagic         = 0xe0f5e1e2

	erofsLayoutFlatPlain  = 0
	erofsLayoutFlatInline = 2
	erofsLayoutChunkBased = 4

	erofsChunkFormatIndexes = 0x20
	erofsNullAddr           = 0xffffffff

	maxDirDepth     = 64
	maxEntriesLimit = 1_000_000
	maxChunksRead   = 1 << 20
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, searching, and extraction for EROFS images.
type Driver struct{}

func (Driver) ID() string { return "erofs" }

func (Driver) Extensions() []string {
	return []string{".erofs", ".img", ".simg", ".vhd", ".qcow2", ".vdi"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= erofsSuperblockOff+84 && isValidEROFSSuperblock(p.Header[erofsSuperblockOff:]) {
		return 100
	}
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if wrapped != "" && sz >= erofsSuperblockOff+84 {
			var sb [84]byte
			if n, _ := src.ReadAt(sb[:], erofsSuperblockOff); n == 84 && isValidEROFSSuperblock(sb[:]) {
				return 99
			}
		}
		if _, ok := findPartitionEROFSOffset(src, sz); ok {
			return 97
		}
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".erofs") {
		return 30
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "erofs",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newEROFSWriter(ctx, w, opts)
}

func isValidEROFSSuperblock(sb []byte) bool {
	if len(sb) < 84 {
		return false
	}
	if binary.LittleEndian.Uint32(sb[0:4]) != erofsMagic {
		return false
	}
	blkBits := sb[12]
	return blkBits >= 9 && blkBits <= 16
}

func findPartitionEROFSOffset(r io.ReaderAt, totalSize int64) (int64, bool) {
	var sb [84]byte
	for _, sp := range vfs.DiscoverDiskPartitions(r, totalSize) {
		if sp.Offset+erofsSuperblockOff+84 > totalSize {
			continue
		}
		if n, _ := r.ReadAt(sb[:], sp.Offset+erofsSuperblockOff); n == 84 && isValidEROFSSuperblock(sb[:]) {
			return sp.Offset, true
		}
	}
	return 0, false
}

type erofsInode struct {
	nid         uint64
	inoOff      int64
	inodeSize   int64
	xattrSize   int64
	layout      uint8
	mode        uint16
	size        int64
	rawBlkAddr  uint32
	chunkFormat uint16
	uid         int
	gid         int
	mtime       time.Time
}

type erofsReader struct {
	r           io.ReaderAt
	partOff     int64
	size        int64
	blkBits     uint8
	blockSize   int64
	rootNID     uint64
	metaBlkAddr uint32
	buildTime   time.Time
	volumeName  string
	entries     []vfs.Entry
	inodes      []erofsInode
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size >= 28 {
		var lead [28]byte
		n, _ := r.ReadAt(lead[:], 0)
		r, opts.Size, _ = vfs.UnwrapDiskContainer(r, opts.Size, lead[:n])
	}
	if opts.Size < erofsSuperblockOff+128 {
		return nil, vfs.ErrCorruptArchive
	}

	partOff := int64(0)
	var sb [128]byte
	if _, err := r.ReadAt(sb[:], erofsSuperblockOff); err != nil {
		return nil, err
	}
	if !isValidEROFSSuperblock(sb[:]) {
		off, ok := findPartitionEROFSOffset(r, opts.Size)
		if !ok {
			return nil, vfs.ErrCorruptArchive
		}
		if _, err := r.ReadAt(sb[:], off+erofsSuperblockOff); err != nil || !isValidEROFSSuperblock(sb[:]) {
			return nil, vfs.ErrCorruptArchive
		}
		partOff = off
	}

	blkBits := sb[12]
	blockSize := int64(1) << blkBits
	rootNID := uint64(binary.LittleEndian.Uint16(sb[14:16]))
	buildSec := int64(binary.LittleEndian.Uint64(sb[24:32]))
	metaBlkAddr := binary.LittleEndian.Uint32(sb[40:44])
	volumeName := strings.TrimRight(string(sb[64:80]), " \x00")

	er := &erofsReader{
		r:           r,
		partOff:     partOff,
		size:        opts.Size,
		blkBits:     blkBits,
		blockSize:   blockSize,
		rootNID:     rootNID,
		metaBlkAddr: metaBlkAddr,
		buildTime:   time.Unix(buildSec, 0).UTC(),
		volumeName:  volumeName,
	}

	visited := make(map[uint64]bool)
	if err := er.walkDir("", rootNID, 0, visited, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return er, nil
}

func (er *erofsReader) readInode(nid uint64) (erofsInode, error) {
	metaBase := er.partOff + int64(er.metaBlkAddr)*er.blockSize
	inoOff := metaBase + int64(nid)*32
	if inoOff < 0 || inoOff+32 > er.size {
		return erofsInode{}, vfs.ErrCorruptArchive
	}
	var head [32]byte
	if _, err := er.r.ReadAt(head[:], inoOff); err != nil {
		return erofsInode{}, err
	}
	format := binary.LittleEndian.Uint16(head[0:2])
	version := format & 1
	layout := uint8((format >> 1) & 7)
	xattrICount := binary.LittleEndian.Uint16(head[2:4])
	mode := binary.LittleEndian.Uint16(head[4:6])

	var xattrSize int64
	if xattrICount > 0 {
		xattrSize = 12 + int64(xattrICount-1)*4
	}

	node := erofsInode{
		nid:       nid,
		inoOff:    inoOff,
		xattrSize: xattrSize,
		layout:    layout,
		mode:      mode,
		mtime:     er.buildTime,
	}

	if version == 0 {
		// Compact 32-byte inode
		node.inodeSize = 32
		node.size = int64(binary.LittleEndian.Uint32(head[8:12]))
		iu := binary.LittleEndian.Uint32(head[16:20])
		node.rawBlkAddr = iu
		node.chunkFormat = uint16(iu)
		node.uid = int(binary.LittleEndian.Uint16(head[24:26]))
		node.gid = int(binary.LittleEndian.Uint16(head[26:28]))
	} else {
		// Extended 64-byte inode
		if inoOff+64 > er.size {
			return erofsInode{}, vfs.ErrCorruptArchive
		}
		var ext [64]byte
		copy(ext[:32], head[:])
		if _, err := er.r.ReadAt(ext[32:], inoOff+32); err != nil {
			return erofsInode{}, err
		}
		node.inodeSize = 64
		node.size = int64(binary.LittleEndian.Uint64(ext[8:16]))
		iu := binary.LittleEndian.Uint32(ext[16:20])
		node.rawBlkAddr = iu
		node.chunkFormat = uint16(iu)
		node.uid = int(binary.LittleEndian.Uint32(ext[24:28]))
		node.gid = int(binary.LittleEndian.Uint32(ext[28:32]))
		mtimeSec := int64(binary.LittleEndian.Uint64(ext[32:40]))
		mtimeNsec := int64(binary.LittleEndian.Uint32(ext[40:44]))
		if mtimeSec > 0 {
			node.mtime = time.Unix(mtimeSec, mtimeNsec).UTC()
		}
	}
	if node.size < 0 {
		return erofsInode{}, vfs.ErrCorruptArchive
	}
	return node, nil
}

type erofsExtent struct {
	fileOff int64 // < 0 means sparse zero hole
	length  int64
}

func (er *erofsReader) buildExtents(node erofsInode) ([]erofsExtent, error) {
	if node.size <= 0 {
		return nil, nil
	}
	switch node.layout {
	case erofsLayoutFlatPlain:
		off := er.partOff + int64(node.rawBlkAddr)*er.blockSize
		if off < 0 || off+node.size > er.size {
			return nil, vfs.ErrCorruptArchive
		}
		return []erofsExtent{{fileOff: off, length: node.size}}, nil

	case erofsLayoutFlatInline:
		fullBytes := (node.size / er.blockSize) * er.blockSize
		tailBytes := node.size % er.blockSize
		var out []erofsExtent
		if fullBytes > 0 {
			off := er.partOff + int64(node.rawBlkAddr)*er.blockSize
			if off < 0 || off+fullBytes > er.size {
				return nil, vfs.ErrCorruptArchive
			}
			out = append(out, erofsExtent{fileOff: off, length: fullBytes})
		}
		if tailBytes > 0 {
			inlineOff := node.inoOff + node.inodeSize + node.xattrSize
			if inlineOff < 0 || inlineOff+tailBytes > er.size {
				return nil, vfs.ErrCorruptArchive
			}
			out = append(out, erofsExtent{fileOff: inlineOff, length: tailBytes})
		}
		return out, nil

	case erofsLayoutChunkBased:
		chunkBits := er.blkBits + uint8(node.chunkFormat&0x1f)
		if chunkBits > 30 {
			return nil, vfs.ErrCorruptArchive
		}
		chunkSize := int64(1) << chunkBits
		numChunks := (node.size + chunkSize - 1) / chunkSize
		if numChunks <= 0 || numChunks > maxChunksRead {
			return nil, vfs.ErrCorruptArchive
		}
		hasIdxStruct := (node.chunkFormat & erofsChunkFormatIndexes) != 0
		entrySize := int64(4)
		if hasIdxStruct {
			entrySize = 8
		}
		tblOff := node.inoOff + node.inodeSize + node.xattrSize
		if rem := tblOff % entrySize; rem != 0 {
			tblOff += entrySize - rem
		}
		tblBytes := numChunks * entrySize
		if tblOff < 0 || tblOff+tblBytes > er.size {
			return nil, vfs.ErrCorruptArchive
		}
		rawTbl := make([]byte, tblBytes)
		if _, err := er.r.ReadAt(rawTbl, tblOff); err != nil {
			return nil, err
		}
		out := make([]erofsExtent, 0, numChunks)
		rem := node.size
		for i := range numChunks {
			take := min(chunkSize, rem)
			var blkAddr uint32
			if hasIdxStruct {
				blkAddr = binary.LittleEndian.Uint32(rawTbl[i*8+4 : i*8+8])
			} else {
				blkAddr = binary.LittleEndian.Uint32(rawTbl[i*4 : i*4+4])
			}
			if blkAddr == erofsNullAddr {
				out = append(out, erofsExtent{fileOff: -1, length: take})
			} else {
				off := er.partOff + int64(blkAddr)*er.blockSize
				if off < 0 || off+take > er.size {
					return nil, vfs.ErrCorruptArchive
				}
				out = append(out, erofsExtent{fileOff: off, length: take})
			}
			rem -= take
		}
		return out, nil

	default:
		return nil, vfs.ErrUnsupportedFormat
	}
}

func (er *erofsReader) readNodeBytes(node erofsInode, maxBytes int64) ([]byte, error) {
	if node.size <= 0 {
		return nil, nil
	}
	if maxBytes > 0 && node.size > maxBytes {
		return nil, vfs.ErrCorruptArchive
	}
	extents, err := er.buildExtents(node)
	if err != nil {
		return nil, err
	}
	out := make([]byte, node.size)
	pos := int64(0)
	for _, ex := range extents {
		if ex.fileOff >= 0 {
			if _, err := er.r.ReadAt(out[pos:pos+ex.length], ex.fileOff); err != nil && err != io.EOF {
				return nil, err
			}
		}
		pos += ex.length
	}
	return out, nil
}

func (er *erofsReader) walkDir(prefix string, nid uint64, depth int, visited map[uint64]bool, onIndexed func(int)) error {
	if depth > maxDirDepth || visited[nid] || len(er.entries) >= maxEntriesLimit {
		return nil
	}
	visited[nid] = true

	dirNode, err := er.readInode(nid)
	if err != nil {
		return err
	}
	if dirNode.mode&0xf000 != 0x4000 {
		return vfs.ErrCorruptArchive
	}
	dirData, err := er.readNodeBytes(dirNode, 64<<20)
	if err != nil {
		return err
	}

	// EROFS directories are organized in blockSize-aligned blocks (the final inline tail may be shorter).
	for blkOff := int64(0); blkOff < int64(len(dirData)); blkOff += er.blockSize {
		blkEnd := min(blkOff+er.blockSize, int64(len(dirData)))
		blk := dirData[blkOff:blkEnd]
		if len(blk) < 12 {
			break
		}
		firstNameOff := int(binary.LittleEndian.Uint16(blk[8:10]))
		if firstNameOff < 12 || firstNameOff > len(blk) || firstNameOff%12 != 0 {
			break
		}
		numEntries := firstNameOff / 12
		for i := range numEntries {
			ent := blk[i*12 : i*12+12]
			childNID := binary.LittleEndian.Uint64(ent[0:8])
			nameOff := int(binary.LittleEndian.Uint16(ent[8:10]))
			if nameOff < firstNameOff || nameOff >= len(blk) {
				continue
			}
			nextOff := len(blk)
			if i+1 < numEntries {
				cand := int(binary.LittleEndian.Uint16(blk[(i+1)*12+8 : (i+1)*12+10]))
				if cand >= nameOff && cand <= len(blk) {
					nextOff = cand
				}
			}
			rawName := bytes.TrimRight(blk[nameOff:nextOff], "\x00")
			name := string(rawName)
			if name == "" || name == "." || name == ".." {
				continue
			}

			childNode, cErr := er.readInode(childNID)
			if cErr != nil {
				continue
			}

			fullPath := name
			if prefix != "" {
				fullPath = path.Join(prefix, name)
			}

			fType := childNode.mode & 0xf000
			perm := fs.FileMode(childNode.mode & 0o777)
			if childNode.mode&0o4000 != 0 {
				perm |= fs.ModeSetuid
			}
			if childNode.mode&0o2000 != 0 {
				perm |= fs.ModeSetgid
			}
			if childNode.mode&0o1000 != 0 {
				perm |= fs.ModeSticky
			}

			var fsMode fs.FileMode
			var linkTarget string
			uncomp := childNode.size
			switch fType {
			case 0x4000:
				fsMode = perm | fs.ModeDir
				uncomp = 0
			case 0xa000:
				fsMode = perm | fs.ModeSymlink
				uncomp = 0
				if symBytes, sErr := er.readNodeBytes(childNode, 4096); sErr == nil {
					linkTarget = string(bytes.TrimRight(symBytes, "\x00"))
				}
			case 0x8000:
				fsMode = perm
			default:
				continue
			}

			method := "EROFS/Flat"
			switch childNode.layout {
			case erofsLayoutFlatInline:
				method = "EROFS/Inline"
			case erofsLayoutChunkBased:
				method = "EROFS/Chunk"
			}

			flags := vfs.EntryFlagRawUTF8
			if !fsMode.IsDir() && vfs.LooksLikeNestedArchive(fullPath) {
				flags |= vfs.EntryFlagNestedHint
			}

			id := vfs.EntryID(len(er.entries))
			er.entries = append(er.entries, vfs.Entry{
				ID:               id,
				StreamID:         -1,
				RawName:          []byte(fullPath),
				Path:             fullPath,
				LinkTarget:       linkTarget,
				UncompressedSize: uncomp,
				CompressedSize:   uncomp,
				PhysicalOffset:   childNode.inoOff,
				ModTime:          childNode.mtime,
				Mode:             fsMode,
				UID:              childNode.uid,
				GID:              childNode.gid,
				Method:           method,
				Flags:            flags,
			})
			er.inodes = append(er.inodes, childNode)
			if onIndexed != nil && len(er.entries)&255 == 0 {
				onIndexed(len(er.entries))
			}

			if fType == 0x4000 {
				if err := er.walkDir(fullPath, childNID, depth+1, visited, onIndexed); err != nil {
					return err
				}
			}
			if len(er.entries) >= maxEntriesLimit {
				return nil
			}
		}
	}
	if depth == 0 && onIndexed != nil && len(er.entries) > 0 {
		onIndexed(len(er.entries))
	}
	return nil
}

func (er *erofsReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "erofs",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (er *erofsReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(er, name)
}

func (er *erofsReader) Entries() []vfs.Entry { return er.entries }

func (er *erofsReader) Comment() string { return er.volumeName }

func (er *erofsReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(er.inodes) {
		return nil, vfs.ErrEntryNotFound
	}
	node := er.inodes[id]
	if node.mode&0xf000 != 0x8000 || node.size <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	extents, err := er.buildExtents(node)
	if err != nil {
		return nil, err
	}
	return &extentStreamReader{r: er.r, extents: extents}, nil
}

func (er *erofsReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(er.entries))
		for i := range er.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(er.entries) {
			continue
		}
		e := &er.entries[id]
		if !e.Mode.IsRegular() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := er.OpenEntry(ctx, id)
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

func (er *erofsReader) Close() error { return nil }

type extentStreamReader struct {
	r       io.ReaderAt
	extents []erofsExtent
	idx     int
	pos     int64
}

func (s *extentStreamReader) Read(p []byte) (int, error) {
	for s.idx < len(s.extents) {
		ex := s.extents[s.idx]
		rem := ex.length - s.pos
		if rem <= 0 {
			s.idx++
			s.pos = 0
			continue
		}
		take := int(min(int64(len(p)), rem))
		if ex.fileOff < 0 {
			clear(p[:take])
			s.pos += int64(take)
			return take, nil
		}
		n, err := s.r.ReadAt(p[:take], ex.fileOff+s.pos)
		s.pos += int64(n)
		if err == io.EOF && n > 0 {
			return n, nil
		}
		return n, err
	}
	return 0, io.EOF
}

func (s *extentStreamReader) Close() error { return nil }
