// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package ext4 implements a pure-Go random-access EXT2/EXT3/EXT4 filesystem image
// VFS container driver supporting indirect blocks, EXT4 extent trees, and symlinks.
package ext4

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
	extSuperblockOff = 1024
	extMagic         = 0xef53
	extRootInode     = 2

	extFlagExtents       uint32 = 0x00080000
	extFlagInlineData    uint32 = 0x10000000
	extExtentMagic       uint16 = 0xf30a
	extFeatIncompat64Bit        = 0x0080

	maxDirDepth     = 64
	maxEntriesLimit = 1_000_000
	maxBlocksRead   = 1 << 20
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, searching, and extraction for EXT2/EXT3/EXT4 images.
type Driver struct{}

func (Driver) ID() string { return "ext4" }

func (Driver) Extensions() []string {
	return []string{".ext4", ".ext3", ".ext2", ".img", ".simg", ".vhd", ".qcow2", ".vdi"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= extSuperblockOff+128 && isValidExtSuperblock(p.Header[extSuperblockOff:]) {
		return 100
	}
	// Transparently probe Android Sparse Images (.simg), Microsoft VHD (.vhd), and GPT/MBR partitions.
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if wrapped != "" && sz >= extSuperblockOff+128 {
			var sb [128]byte
			if n, _ := src.ReadAt(sb[:], extSuperblockOff); n == 128 && isValidExtSuperblock(sb[:]) {
				return 99
			}
		}
		if _, ok := findPartitionExtOffset(src, sz); ok {
			return 97
		}
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range []string{".ext4", ".ext3", ".ext2"} {
		if strings.HasSuffix(lower, ext) {
			return 30
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "ext4",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newExt4Writer(ctx, w, opts)
}

func isValidExtSuperblock(sb []byte) bool {
	if len(sb) < 100 {
		return false
	}
	if binary.LittleEndian.Uint16(sb[56:58]) != extMagic {
		return false
	}
	logBlk := binary.LittleEndian.Uint32(sb[24:28])
	if logBlk > 6 { // 1 KiB .. 64 KiB
		return false
	}
	inodesPerGrp := binary.LittleEndian.Uint32(sb[40:44])
	blocksPerGrp := binary.LittleEndian.Uint32(sb[32:36])
	return inodesPerGrp > 0 && blocksPerGrp > 0
}

func findPartitionExtOffset(r io.ReaderAt, totalSize int64) (int64, bool) {
	var sb [128]byte
	for _, sp := range vfs.DiscoverDiskPartitions(r, totalSize) {
		if sp.Offset+extSuperblockOff+128 > totalSize {
			continue
		}
		if n, _ := r.ReadAt(sb[:], sp.Offset+extSuperblockOff); n == 128 && isValidExtSuperblock(sb[:]) {
			return sp.Offset, true
		}
	}
	return 0, false
}

type blockSpan struct {
	physBlock uint64 // 0 indicates sparse zero hole
	lenBlocks uint64
}

type extInode struct {
	mode    uint16
	uid     int
	gid     int
	size    int64
	mtime   time.Time
	flags   uint32
	iBlock  [60]byte
	is64Bit bool
}

type extReader struct {
	r              io.ReaderAt
	partOff        int64
	size           int64
	blockSize      int64
	inodesCount    uint32
	blocksCount    uint64
	blocksPerGroup uint32
	inodesPerGroup uint32
	inodeSize      uint16
	descSize       uint16
	incompatFlags  uint32
	volumeLabel    string
	bgdTableOff    int64
	bgdTable       []byte
	entries        []vfs.Entry
	inodes         []extInode
	inoCacheOff    int64
	inoCacheBuf    []byte
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size >= 28 {
		var lead [28]byte
		n, _ := r.ReadAt(lead[:], 0)
		r, opts.Size, _ = vfs.UnwrapDiskContainer(r, opts.Size, lead[:n])
	}
	if opts.Size < extSuperblockOff+256 {
		return nil, vfs.ErrCorruptArchive
	}
	partOff := int64(0)
	var sb [1024]byte
	if _, err := r.ReadAt(sb[:], extSuperblockOff); err != nil {
		return nil, err
	}
	if !isValidExtSuperblock(sb[:]) {
		off, ok := findPartitionExtOffset(r, opts.Size)
		if !ok {
			return nil, vfs.ErrCorruptArchive
		}
		if _, err := r.ReadAt(sb[:], off+extSuperblockOff); err != nil || !isValidExtSuperblock(sb[:]) {
			return nil, vfs.ErrCorruptArchive
		}
		partOff = off
	}

	inodesCount := binary.LittleEndian.Uint32(sb[0:4])
	blocksCountLo := uint64(binary.LittleEndian.Uint32(sb[4:8]))
	logBlkSize := binary.LittleEndian.Uint32(sb[24:28])
	blockSize := int64(1024) << logBlkSize
	blocksPerGroup := binary.LittleEndian.Uint32(sb[32:36])
	inodesPerGroup := binary.LittleEndian.Uint32(sb[40:44])
	revLevel := binary.LittleEndian.Uint32(sb[76:80])

	inodeSize := uint16(128)
	if revLevel >= 1 {
		if isz := binary.LittleEndian.Uint16(sb[88:90]); isz >= 128 && isz <= 4096 {
			inodeSize = isz
		}
	}
	incompat := binary.LittleEndian.Uint32(sb[96:100])
	volumeLabel := strings.TrimRight(string(sb[120:136]), " \x00")

	descSize := uint16(32)
	blocksCount := blocksCountLo
	if incompat&extFeatIncompat64Bit != 0 {
		if ds := binary.LittleEndian.Uint16(sb[254:256]); ds >= 32 && ds <= 1024 {
			descSize = ds
		}
		blocksCountHi := uint64(binary.LittleEndian.Uint32(sb[336:340]))
		blocksCount |= blocksCountHi << 32
	}

	// Block group descriptor table starts immediately after the superblock's block.
	bgdBlock := int64(1)
	if blockSize == 1024 {
		bgdBlock = 2
	}
	bgdTableOff := partOff + bgdBlock*blockSize
	numGroups := uint64(inodesCount+inodesPerGroup-1) / uint64(max(inodesPerGroup, 1))
	var bgdTable []byte
	if bgdTableOff >= 0 && bgdTableOff < opts.Size && numGroups > 0 && numGroups <= 1<<20 {
		wantBytes := int64(numGroups) * int64(descSize)
		avail := opts.Size - bgdTableOff
		if wantBytes > 0 && wantBytes <= 64<<20 && avail >= 32 {
			toRead := min(wantBytes, avail)
			buf := make([]byte, toRead)
			if n, err := r.ReadAt(buf, bgdTableOff); (err == nil || err == io.EOF) && n >= 32 {
				bgdTable = buf[:n]
			}
		}
	}

	er := &extReader{
		r:              r,
		partOff:        partOff,
		size:           opts.Size,
		blockSize:      blockSize,
		inodesCount:    inodesCount,
		blocksCount:    blocksCount,
		blocksPerGroup: blocksPerGroup,
		inodesPerGroup: inodesPerGroup,
		inodeSize:      inodeSize,
		descSize:       descSize,
		incompatFlags:  incompat,
		volumeLabel:    volumeLabel,
		bgdTableOff:    bgdTableOff,
		bgdTable:       bgdTable,
		inoCacheOff:    -1,
	}

	visited := make(map[uint32]bool)
	if err := er.walkDir("", extRootInode, 0, visited, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	er.inoCacheBuf = nil
	return er, nil
}

func (er *extReader) readInode(ino uint32) (extInode, error) {
	if ino == 0 || ino > er.inodesCount {
		return extInode{}, vfs.ErrCorruptArchive
	}
	group := (ino - 1) / er.inodesPerGroup
	idx := (ino - 1) % er.inodesPerGroup

	var bgdBuf [64]byte
	var bgd []byte
	relBGDOff := int64(group) * int64(er.descSize)
	if relBGDOff >= 0 && relBGDOff+32 <= int64(len(er.bgdTable)) {
		endOff := min(relBGDOff+max(int64(er.descSize), 32), int64(len(er.bgdTable)))
		bgd = er.bgdTable[relBGDOff:endOff]
	} else {
		bgdOff := er.bgdTableOff + relBGDOff
		if bgdOff+32 > er.size {
			return extInode{}, vfs.ErrCorruptArchive
		}
		need := max(int(er.descSize), 32)
		if need <= len(bgdBuf) {
			bgd = bgdBuf[:need]
		} else {
			bgd = make([]byte, need)
		}
		if _, err := er.r.ReadAt(bgd, bgdOff); err != nil {
			return extInode{}, err
		}
	}
	inodeTableBlk := uint64(binary.LittleEndian.Uint32(bgd[8:12]))
	if er.incompatFlags&extFeatIncompat64Bit != 0 && len(bgd) >= 44 {
		inodeTableBlk |= uint64(binary.LittleEndian.Uint32(bgd[40:44])) << 32
	}

	inoOff := er.partOff + int64(inodeTableBlk)*er.blockSize + int64(idx)*int64(er.inodeSize)
	if inoOff < 0 || inoOff+128 > er.size {
		return extInode{}, vfs.ErrCorruptArchive
	}
	var rawBuf [128]byte
	var raw []byte
	blkAlign := (inoOff / er.blockSize) * er.blockSize
	inBlkOff := int(inoOff - blkAlign)
	if er.blockSize >= 1024 && er.blockSize <= 65536 && inBlkOff+128 <= int(er.blockSize) && blkAlign+er.blockSize <= er.size {
		if er.inoCacheOff != blkAlign || len(er.inoCacheBuf) != int(er.blockSize) {
			if cap(er.inoCacheBuf) < int(er.blockSize) {
				er.inoCacheBuf = make([]byte, er.blockSize)
			} else {
				er.inoCacheBuf = er.inoCacheBuf[:er.blockSize]
			}
			if _, err := er.r.ReadAt(er.inoCacheBuf, blkAlign); err != nil {
				er.inoCacheOff = -1
				return extInode{}, err
			}
			er.inoCacheOff = blkAlign
		}
		raw = er.inoCacheBuf[inBlkOff : inBlkOff+128]
	} else {
		if _, err := er.r.ReadAt(rawBuf[:], inoOff); err != nil {
			return extInode{}, err
		}
		raw = rawBuf[:]
	}

	mode := binary.LittleEndian.Uint16(raw[0:2])
	uid := int(binary.LittleEndian.Uint16(raw[2:4])) | (int(binary.LittleEndian.Uint16(raw[120:122])) << 16)
	gid := int(binary.LittleEndian.Uint16(raw[24:26])) | (int(binary.LittleEndian.Uint16(raw[122:124])) << 16)
	sizeLo := uint64(binary.LittleEndian.Uint32(raw[4:8]))
	sizeHi := uint64(binary.LittleEndian.Uint32(raw[108:112]))
	fileSize := int64(sizeLo)
	if mode&0xf000 == 0x8000 { // Regular file uses 64-bit size
		fileSize = int64(sizeLo | (sizeHi << 32))
	}
	mtime := time.Unix(int64(binary.LittleEndian.Uint32(raw[16:20])), 0).UTC()
	flags := binary.LittleEndian.Uint32(raw[32:36])

	var node extInode
	node.mode = mode
	node.uid = uid
	node.gid = gid
	node.size = fileSize
	node.mtime = mtime
	node.flags = flags
	copy(node.iBlock[:], raw[40:100])
	return node, nil
}

func (er *extReader) collectSpans(node extInode) ([]blockSpan, error) {
	if node.size <= 0 {
		return nil, nil
	}
	totalBlocks := uint64((node.size + er.blockSize - 1) / er.blockSize)
	if totalBlocks > maxBlocksRead {
		totalBlocks = maxBlocksRead
	}
	if node.flags&extFlagExtents != 0 {
		return er.collectExtentSpans(node.iBlock[:], totalBlocks)
	}
	return er.collectIndirectSpans(node.iBlock[:], totalBlocks)
}

func (er *extReader) collectExtentSpans(rootBuf []byte, totalBlocks uint64) ([]blockSpan, error) {
	type leafExt struct {
		logical   uint64
		phys      uint64
		lenBlocks uint64
	}
	var leaves []leafExt
	var walk func(buf []byte, depthGuard int) error
	walk = func(buf []byte, depthGuard int) error {
		if depthGuard > 8 || len(buf) < 12 {
			return vfs.ErrCorruptArchive
		}
		if binary.LittleEndian.Uint16(buf[0:2]) != extExtentMagic {
			return vfs.ErrCorruptArchive
		}
		entries := int(binary.LittleEndian.Uint16(buf[2:4]))
		depth := binary.LittleEndian.Uint16(buf[6:8])
		if 12+entries*12 > len(buf) {
			entries = (len(buf) - 12) / 12
		}
		for i := range entries {
			off := 12 + i*12
			if depth == 0 {
				eeBlock := uint64(binary.LittleEndian.Uint32(buf[off : off+4]))
				eeLen := uint64(binary.LittleEndian.Uint16(buf[off+4 : off+6]))
				unwritten := eeLen > 32768
				if unwritten {
					eeLen -= 32768
				}
				startHi := uint64(binary.LittleEndian.Uint16(buf[off+6 : off+8]))
				startLo := uint64(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
				phys := (startHi << 32) | startLo
				if unwritten {
					phys = 0
				}
				leaves = append(leaves, leafExt{logical: eeBlock, phys: phys, lenBlocks: eeLen})
			} else {
				leafLo := uint64(binary.LittleEndian.Uint32(buf[off+4 : off+8]))
				leafHi := uint64(binary.LittleEndian.Uint16(buf[off+8 : off+10]))
				childBlk := (leafHi << 32) | leafLo
				childOff := er.partOff + int64(childBlk)*er.blockSize
				if childOff < 0 || childOff+er.blockSize > er.size {
					return vfs.ErrCorruptArchive
				}
				childBuf := make([]byte, er.blockSize)
				if _, err := er.r.ReadAt(childBuf, childOff); err != nil {
					return err
				}
				if err := walk(childBuf, depthGuard+1); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := walk(rootBuf, 0); err != nil {
		return nil, err
	}

	var spans []blockSpan
	var cursor uint64
	for _, lf := range leaves {
		if lf.logical > cursor {
			spans = append(spans, blockSpan{physBlock: 0, lenBlocks: lf.logical - cursor})
			cursor = lf.logical
		}
		spans = append(spans, blockSpan{physBlock: lf.phys, lenBlocks: lf.lenBlocks})
		cursor = lf.logical + lf.lenBlocks
	}
	if cursor < totalBlocks {
		spans = append(spans, blockSpan{physBlock: 0, lenBlocks: totalBlocks - cursor})
	}
	return spans, nil
}

func (er *extReader) collectIndirectSpans(iBlock []byte, totalBlocks uint64) ([]blockSpan, error) {
	var spans []blockSpan
	var emitted uint64
	ptrsPerBlk := uint64(er.blockSize / 4)

	emitBlock := func(phys uint64) {
		if emitted >= totalBlocks {
			return
		}
		if len(spans) > 0 {
			last := &spans[len(spans)-1]
			if last.physBlock == 0 && phys == 0 {
				last.lenBlocks++
				emitted++
				return
			}
			if last.physBlock != 0 && phys == last.physBlock+last.lenBlocks {
				last.lenBlocks++
				emitted++
				return
			}
		}
		spans = append(spans, blockSpan{physBlock: phys, lenBlocks: 1})
		emitted++
	}

	// 12 direct block pointers
	for i := range 12 {
		if emitted >= totalBlocks {
			return spans, nil
		}
		emitBlock(uint64(binary.LittleEndian.Uint32(iBlock[i*4 : (i+1)*4])))
	}

	var walkInd func(blk uint64, level int) error
	walkInd = func(blk uint64, level int) error {
		if emitted >= totalBlocks {
			return nil
		}
		if blk == 0 {
			skip := uint64(1)
			for range level {
				skip *= ptrsPerBlk
			}
			rem := min(skip, totalBlocks-emitted)
			spans = append(spans, blockSpan{physBlock: 0, lenBlocks: rem})
			emitted += rem
			return nil
		}
		off := er.partOff + int64(blk)*er.blockSize
		if off < 0 || off+er.blockSize > er.size {
			return vfs.ErrCorruptArchive
		}
		buf := make([]byte, er.blockSize)
		if _, err := er.r.ReadAt(buf, off); err != nil {
			return err
		}
		for i := uint64(0); i < ptrsPerBlk && emitted < totalBlocks; i++ {
			next := uint64(binary.LittleEndian.Uint32(buf[i*4 : (i+1)*4]))
			if level == 1 {
				emitBlock(next)
			} else {
				if err := walkInd(next, level-1); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if emitted < totalBlocks {
		if err := walkInd(uint64(binary.LittleEndian.Uint32(iBlock[48:52])), 1); err != nil {
			return nil, err
		}
	}
	if emitted < totalBlocks {
		if err := walkInd(uint64(binary.LittleEndian.Uint32(iBlock[52:56])), 2); err != nil {
			return nil, err
		}
	}
	if emitted < totalBlocks {
		if err := walkInd(uint64(binary.LittleEndian.Uint32(iBlock[56:60])), 3); err != nil {
			return nil, err
		}
	}
	return spans, nil
}

func (er *extReader) readNodeBytes(node extInode, maxBytes int64) ([]byte, error) {
	spans, err := er.collectSpans(node)
	if err != nil {
		return nil, err
	}
	want := min(node.size, maxBytes)
	out := make([]byte, 0, want)
	rem := want
	for _, sp := range spans {
		if rem <= 0 {
			break
		}
		spanBytes := min(int64(sp.lenBlocks)*er.blockSize, rem)
		if sp.physBlock == 0 {
			out = append(out, make([]byte, spanBytes)...)
		} else {
			off := er.partOff + int64(sp.physBlock)*er.blockSize
			if off < 0 || off >= er.size {
				break
			}
			avail := min(spanBytes, er.size-off)
			buf := make([]byte, avail)
			if _, err := er.r.ReadAt(buf, off); err != nil && err != io.EOF {
				return out, err
			}
			out = append(out, buf...)
		}
		rem -= spanBytes
	}
	return out, nil
}

func (er *extReader) walkDir(prefix string, dirIno uint32, depth int, visited map[uint32]bool, onIndexed func(int)) error {
	if depth > maxDirDepth || visited[dirIno] || len(er.entries) >= maxEntriesLimit {
		return nil
	}
	visited[dirIno] = true

	dirNode, err := er.readInode(dirIno)
	if err != nil {
		return err
	}
	dirData, err := er.readNodeBytes(dirNode, 16<<20)
	if err != nil {
		return err
	}

	for pos := 0; pos+8 <= len(dirData); {
		if len(er.entries) >= maxEntriesLimit {
			break
		}
		childIno := binary.LittleEndian.Uint32(dirData[pos : pos+4])
		recLen := int(binary.LittleEndian.Uint16(dirData[pos+4 : pos+6]))
		nameLen := int(dirData[pos+6])
		if recLen < 8 || pos+recLen > len(dirData) {
			break
		}
		if childIno == 0 || nameLen == 0 || pos+8+nameLen > len(dirData) {
			pos += recLen
			continue
		}
		name := string(dirData[pos+8 : pos+8+nameLen])
		pos += recLen
		if name == "." || name == ".." {
			continue
		}

		childNode, err := er.readInode(childIno)
		if err != nil {
			continue
		}

		fullPath := name
		if prefix != "" {
			fullPath = path.Join(prefix, name)
		}
		mode := extModeToFSMode(childNode.mode)
		isDir := mode.IsDir()
		isSym := mode&fs.ModeSymlink != 0

		var linkTarget string
		fileSize := childNode.size
		if isDir {
			if !strings.HasSuffix(fullPath, "/") {
				fullPath += "/"
			}
			fileSize = 0
		} else if isSym {
			isExtentSym := childNode.flags&extFlagExtents != 0 && binary.LittleEndian.Uint16(childNode.iBlock[0:2]) == extExtentMagic
			if childNode.size > 0 && childNode.size <= 60 && !isExtentSym {
				linkTarget = string(childNode.iBlock[:childNode.size])
			} else if childNode.size > 0 && childNode.size <= 4096 {
				if rawLink, lErr := er.readNodeBytes(childNode, 4096); lErr == nil {
					linkTarget = string(rawLink)
				}
			}
			fileSize = 0
		}

		flags := vfs.EntryFlagRawUTF8
		if mode.IsRegular() && vfs.LooksLikeNestedArchive(fullPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		method := "EXT2/3"
		if childNode.flags&extFlagInlineData != 0 {
			method = "EXT4/Inline"
		} else if childNode.flags&extFlagExtents != 0 {
			method = "EXT4/Extent"
		}

		id := vfs.EntryID(len(er.entries))
		er.entries = append(er.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			LinkTarget:       linkTarget,
			UncompressedSize: fileSize,
			CompressedSize:   fileSize,
			Mode:             mode,
			ModTime:          childNode.mtime,
			UID:              childNode.uid,
			GID:              childNode.gid,
			Method:           method,
			Flags:            flags,
		})
		er.inodes = append(er.inodes, childNode)

		if onIndexed != nil && len(er.entries)&255 == 0 {
			onIndexed(len(er.entries))
		}
		if isDir {
			if err := er.walkDir(strings.TrimSuffix(fullPath, "/"), childIno, depth+1, visited, onIndexed); err != nil {
				return err
			}
		}
	}
	return nil
}

func extModeToFSMode(m uint16) fs.FileMode {
	perm := fs.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		perm |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		perm |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		perm |= fs.ModeSticky
	}
	switch m & 0xf000 {
	case 0x4000:
		return fs.ModeDir | perm
	case 0xa000:
		return fs.ModeSymlink | perm
	case 0x6000:
		return fs.ModeDevice | perm
	case 0x2000:
		return fs.ModeDevice | fs.ModeCharDevice | perm
	case 0x1000:
		return fs.ModeNamedPipe | perm
	case 0xc000:
		return fs.ModeSocket | perm
	default:
		return perm
	}
}

func (er *extReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "ext4",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (er *extReader) Comment() string { return er.volumeLabel }

func (er *extReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(er, name)
}

func (er *extReader) Entries() []vfs.Entry { return er.entries }

func (er *extReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(er.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &er.entries[id]
	if !e.Mode.IsRegular() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	node := er.inodes[id]
	if node.flags&extFlagInlineData != 0 && node.size <= int64(len(node.iBlock)) {
		return io.NopCloser(bytes.NewReader(node.iBlock[:node.size])), nil
	}
	// Fast path for contiguous single-extent files (avoids extent slice allocations).
	if node.flags&extFlagExtents != 0 && binary.LittleEndian.Uint16(node.iBlock[0:2]) == extExtentMagic {
		entries := int(binary.LittleEndian.Uint16(node.iBlock[2:4]))
		depth := binary.LittleEndian.Uint16(node.iBlock[6:8])
		if depth == 0 && entries == 1 {
			eeBlock := uint64(binary.LittleEndian.Uint32(node.iBlock[12:16]))
			eeLen := uint64(binary.LittleEndian.Uint16(node.iBlock[16:18]))
			startHi := uint64(binary.LittleEndian.Uint16(node.iBlock[18:20]))
			startLo := uint64(binary.LittleEndian.Uint32(node.iBlock[20:24]))
			phys := (startHi << 32) | startLo
			if eeBlock == 0 && eeLen <= 32768 && phys != 0 && int64(eeLen)*er.blockSize >= e.UncompressedSize {
				absOff := er.partOff + int64(phys)*er.blockSize
				if absOff >= 0 && absOff+e.UncompressedSize <= er.size {
					return io.NopCloser(io.NewSectionReader(er.r, absOff, e.UncompressedSize)), nil
				}
			}
		}
	}
	spans, err := er.collectSpans(node)
	if err != nil {
		return nil, err
	}
	return &extFileStream{
		er:    er,
		spans: spans,
		rem:   e.UncompressedSize,
	}, nil
}

type extFileStream struct {
	er      *extReader
	spans   []blockSpan
	spanIdx int
	spanOff int64
	rem     int64
}

func (s *extFileStream) Read(p []byte) (int, error) {
	if s.rem <= 0 || s.spanIdx >= len(s.spans) {
		return 0, io.EOF
	}
	sp := s.spans[s.spanIdx]
	spanLen := int64(sp.lenBlocks) * s.er.blockSize
	avail := min(spanLen-s.spanOff, s.rem)
	want := min(int64(len(p)), avail)

	var n int
	var err error
	if sp.physBlock == 0 {
		clear(p[:want])
		n = int(want)
	} else {
		absOff := s.er.partOff + int64(sp.physBlock)*s.er.blockSize + s.spanOff
		if absOff < 0 || absOff >= s.er.size {
			return 0, io.EOF
		}
		want = min(want, s.er.size-absOff)
		n, err = s.er.r.ReadAt(p[:want], absOff)
	}
	if n > 0 {
		s.rem -= int64(n)
		s.spanOff += int64(n)
		if s.spanOff >= spanLen {
			s.spanOff = 0
			s.spanIdx++
		}
	}
	if err == io.EOF && s.rem > 0 && s.spanIdx < len(s.spans) {
		err = nil
	}
	return n, err
}

func (s *extFileStream) Close() error { return nil }

func (er *extReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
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

func (er *extReader) Close() error { return nil }
