// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package squashfs implements a pure-Go random-access SquashFS v4.0 VFS driver
// supporting gzip, xz, lz4, and zstd compressed blocks and fragments.
package squashfs

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/vfs"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	sqfsMagicLE       uint32 = 0x73717368 // "hsqs"
	sqfsSuperblockLen int64  = 96
	metaBlockMaxSize  int    = 8192
	maxDirDepth       int    = 64
	maxEntriesLimit   int    = 1_000_000

	compGzip uint16 = 1
	compLZMA uint16 = 2
	compLZO  uint16 = 3
	compXZ   uint16 = 4
	compLZ4  uint16 = 5
	compZstd uint16 = 6

	inodeBasicDir  uint16 = 1
	inodeBasicFile uint16 = 2
	inodeBasicSym  uint16 = 3
	inodeExtDir    uint16 = 8
	inodeExtFile   uint16 = 9
	inodeExtSym    uint16 = 10

	invalidFrag uint32 = 0xffffffff
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, auditing, and extraction for SquashFS v4 images.
type Driver struct{}

func (Driver) ID() string { return "squashfs" }

func (Driver) Extensions() []string {
	return []string{".squashfs", ".sqfs", ".sfs", ".snap", ".appimage"}
}

func isValidSquashFSSuperblock(sb []byte, avail int64) bool {
	if len(sb) < 48 {
		return false
	}
	magic := binary.LittleEndian.Uint32(sb[0:4])
	major := binary.LittleEndian.Uint16(sb[28:30])
	minor := binary.LittleEndian.Uint16(sb[30:32])
	blkSize := binary.LittleEndian.Uint32(sb[12:16])
	compID := binary.LittleEndian.Uint16(sb[20:22])
	bytesUsed := binary.LittleEndian.Uint64(sb[40:48])
	if magic != sqfsMagicLE || major != 4 || minor != 0 {
		return false
	}
	if blkSize < 4096 || blkSize > 1<<20 || (blkSize&(blkSize-1)) != 0 {
		return false
	}
	if compID < compGzip || compID > compZstd {
		return false
	}
	return bytesUsed >= uint64(sqfsSuperblockLen) && bytesUsed <= uint64(avail)
}

// findEmbeddedSquashFSOffset detects Type-2 Linux AppImage / self-extracting ELF+SquashFS binaries.
func findEmbeddedSquashFSOffset(r io.ReaderAt, size int64, header []byte) (int64, bool) {
	if r == nil || size <= sqfsSuperblockLen || len(header) < 64 {
		return 0, false
	}
	if !bytes.HasPrefix(header, []byte{0x7f, 'E', 'L', 'F'}) {
		return 0, false
	}
	// Fast path: compute exact end of ELF binary from ELF64/ELF32 section header table.
	var elfEnd int64
	class := header[4]
	dataEnc := header[5]
	var bo binary.ByteOrder = binary.LittleEndian
	if dataEnc == 2 {
		bo = binary.BigEndian
	}
	if class == 2 && len(header) >= 64 { // ELF64
		shoff := int64(bo.Uint64(header[40:48]))
		shentsize := int64(bo.Uint16(header[58:60]))
		shnum := int64(bo.Uint16(header[60:62]))
		if shoff > 0 && shentsize > 0 && shnum > 0 {
			elfEnd = shoff + shentsize*shnum
		}
	} else if class == 1 && len(header) >= 52 { // ELF32
		shoff := int64(bo.Uint32(header[32:36]))
		shentsize := int64(bo.Uint16(header[46:48]))
		shnum := int64(bo.Uint16(header[48:50]))
		if shoff > 0 && shentsize > 0 && shnum > 0 {
			elfEnd = shoff + shentsize*shnum
		}
	}
	if elfEnd > 0 && elfEnd+sqfsSuperblockLen <= size {
		var sb [96]byte
		if n, _ := r.ReadAt(sb[:], elfEnd); n == 96 && isValidSquashFSSuperblock(sb[:], size-elfEnd) {
			return elfEnd, true
		}
	}

	// Fallback scan up to first 2 MiB for stripped/custom AppImage runtime stubs.
	scanLimit := min(size, 2<<20)
	buf := make([]byte, scanLimit)
	n, _ := r.ReadAt(buf, 0)
	buf = buf[:n]
	needle := []byte("hsqs")
	pos := 64
	for pos+int(sqfsSuperblockLen) <= len(buf) {
		idx := bytes.Index(buf[pos:], needle)
		if idx < 0 {
			break
		}
		cand := pos + idx
		if cand+int(sqfsSuperblockLen) <= len(buf) && isValidSquashFSSuperblock(buf[cand:], size-int64(cand)) {
			return int64(cand), true
		}
		pos = cand + 4
	}
	return 0, false
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 32 {
		magic := binary.LittleEndian.Uint32(p.Header[0:4])
		major := binary.LittleEndian.Uint16(p.Header[28:30])
		if magic == sqfsMagicLE && major == 4 {
			return 100
		}
	}
	if p.Source != nil {
		if _, ok := findEmbeddedSquashFSOffset(p.Source, p.Size, p.Header); ok {
			return 98
		}
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range []string{".squashfs", ".sqfs", ".sfs", ".appimage"} {
		if strings.HasSuffix(lower, ext) {
			return 30
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "squashfs",
		MinLevel:       0,
		MaxLevel:       9,
		DefaultLevel:   5,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newSquashFSWriter(ctx, w, opts)
}

type superblock struct {
	inodeCount      uint32
	modTime         uint32
	blockSize       uint32
	fragmentCount   uint32
	compressionID   uint16
	blockLog        uint16
	flags           uint16
	idCount         uint16
	versionMajor    uint16
	versionMinor    uint16
	rootInodeRef    uint64
	bytesUsed       uint64
	idTableStart    uint64
	xattrTableStart uint64
	inodeTableStart uint64
	dirTableStart   uint64
	fragTableStart  uint64
	exportStart     uint64
}

type fragEntry struct {
	start uint64
	size  uint32
}

type fileLoc struct {
	blocksStart uint64
	fileSize    uint64
	fragIdx     uint32
	fragOff     uint32
	blockSizes  []uint32
}

const sqfsFragCacheSlots = 8

type fragCacheSlot struct {
	fragIdx uint32
	valid   bool
	data    []byte
	stamp   uint64
}

type sqfsReader struct {
	r       io.ReaderAt
	size    int64
	sb      superblock
	entries []vfs.Entry
	locs    []fileLoc
	frags   []fragEntry
	ids     []uint32

	metaMu    sync.Mutex
	metaCache map[uint64]metaBlock

	fragMu    sync.Mutex
	fragClock uint64
	fragCache [sqfsFragCacheSlots]fragCacheSlot
}

type metaBlock struct {
	data    []byte
	nextOff uint64
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size < sqfsSuperblockLen {
		return nil, vfs.ErrCorruptArchive
	}
	var head [64]byte
	if n, _ := r.ReadAt(head[:], 0); n == 64 && bytes.HasPrefix(head[:], []byte{0x7f, 'E', 'L', 'F'}) {
		if off, ok := findEmbeddedSquashFSOffset(r, opts.Size, head[:]); ok {
			r = io.NewSectionReader(r, off, opts.Size-off)
			opts.Size -= off
		}
	}
	var raw [sqfsSuperblockLen]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return nil, err
	}
	sb := superblock{
		inodeCount:      binary.LittleEndian.Uint32(raw[4:8]),
		modTime:         binary.LittleEndian.Uint32(raw[8:12]),
		blockSize:       binary.LittleEndian.Uint32(raw[12:16]),
		fragmentCount:   binary.LittleEndian.Uint32(raw[16:20]),
		compressionID:   binary.LittleEndian.Uint16(raw[20:22]),
		blockLog:        binary.LittleEndian.Uint16(raw[22:24]),
		flags:           binary.LittleEndian.Uint16(raw[24:26]),
		idCount:         binary.LittleEndian.Uint16(raw[26:28]),
		versionMajor:    binary.LittleEndian.Uint16(raw[28:30]),
		versionMinor:    binary.LittleEndian.Uint16(raw[30:32]),
		rootInodeRef:    binary.LittleEndian.Uint64(raw[32:40]),
		bytesUsed:       binary.LittleEndian.Uint64(raw[40:48]),
		idTableStart:    binary.LittleEndian.Uint64(raw[48:56]),
		xattrTableStart: binary.LittleEndian.Uint64(raw[56:64]),
		inodeTableStart: binary.LittleEndian.Uint64(raw[64:72]),
		dirTableStart:   binary.LittleEndian.Uint64(raw[72:80]),
		fragTableStart:  binary.LittleEndian.Uint64(raw[80:88]),
		exportStart:     binary.LittleEndian.Uint64(raw[88:96]),
	}
	if binary.LittleEndian.Uint32(raw[0:4]) != sqfsMagicLE || sb.versionMajor != 4 {
		return nil, vfs.ErrCorruptArchive
	}
	if sb.blockSize < 4096 || sb.blockSize > 1<<20 {
		return nil, vfs.ErrCorruptArchive
	}

	sr := &sqfsReader{
		r:         r,
		size:      opts.Size,
		sb:        sb,
		metaCache: make(map[uint64]metaBlock, 64),
	}

	if err := sr.loadIDTable(); err != nil {
		return nil, err
	}
	if err := sr.loadFragmentTable(); err != nil {
		return nil, err
	}

	visited := make(map[uint64]bool)
	if err := sr.walkInode("", sb.rootInodeRef, 0, visited, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return sr, nil
}

func (sr *sqfsReader) compName() string {
	switch sr.sb.compressionID {
	case compGzip:
		return "SquashFS/Gzip"
	case compXZ:
		return "SquashFS/XZ"
	case compLZ4:
		return "SquashFS/LZ4"
	case compZstd:
		return "SquashFS/Zstd"
	case compLZMA:
		return "SquashFS/LZMA"
	case compLZO:
		return "SquashFS/LZO"
	default:
		return "SquashFS"
	}
}

const sqfsDefaultBlkBufSize = 128 << 10

var (
	sqfsZstdOnce sync.Once
	sqfsZstdDec  *zstd.Decoder
	sqfsZstdErr  error

	sqfsZeroBlock [sqfsDefaultBlkBufSize]byte

	sqfsBlkBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, sqfsDefaultBlkBufSize)
			return &b
		},
	}
	sqfsBytesReaderPool = sync.Pool{
		New: func() any { return new(bytes.Reader) },
	}
	sqfsGzipPool = sync.Pool{
		New: func() any { return new(gzip.Reader) },
	}
	sqfsZlibPool sync.Pool
)

func getSqfsZstdDecoder() (*zstd.Decoder, error) {
	sqfsZstdOnce.Do(func() {
		sqfsZstdDec, sqfsZstdErr = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
	})
	return sqfsZstdDec, sqfsZstdErr
}

func readAllLimitInto(r io.Reader, dst []byte, maxOut int) ([]byte, error) {
	if maxOut <= 0 {
		return nil, nil
	}
	if cap(dst) < maxOut {
		dst = make([]byte, 0, maxOut)
	} else {
		dst = dst[:0]
	}
	for {
		if len(dst) < maxOut {
			n, err := r.Read(dst[len(dst):maxOut])
			dst = dst[:len(dst)+n]
			if err == io.EOF {
				return dst, nil
			}
			if err != nil {
				return dst, err
			}
			continue
		}
		var probe [1]byte
		n, err := r.Read(probe[:])
		if n > 0 {
			dst = append(dst, probe[0])
			return dst, nil
		}
		if err == io.EOF || err == nil {
			return dst, nil
		}
		return dst, err
	}
}

func (sr *sqfsReader) decompressBlock(raw []byte, maxOut int) ([]byte, error) {
	var dst []byte
	if maxOut > 0 {
		dst = make([]byte, 0, maxOut)
	}
	return sr.decompressBlockInto(raw, dst, maxOut)
}

func (sr *sqfsReader) decompressBlockInto(raw []byte, dst []byte, maxOut int) ([]byte, error) {
	switch sr.sb.compressionID {
	case compGzip:
		br := sqfsBytesReaderPool.Get().(*bytes.Reader)
		br.Reset(raw)
		if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
			gr := sqfsGzipPool.Get().(*gzip.Reader)
			if err := gr.Reset(br); err != nil {
				br.Reset(nil)
				sqfsBytesReaderPool.Put(br)
				sqfsGzipPool.Put(gr)
				return nil, err
			}
			res, err := readAllLimitInto(gr, dst, maxOut)
			_ = gr.Close()
			br.Reset(nil)
			sqfsBytesReaderPool.Put(br)
			sqfsGzipPool.Put(gr)
			return res, err
		}
		var (
			zr  io.ReadCloser
			err error
		)
		if v := sqfsZlibPool.Get(); v != nil {
			zr = v.(io.ReadCloser)
			err = zr.(zlib.Resetter).Reset(br, nil)
		} else {
			zr, err = zlib.NewReader(br)
		}
		if err != nil {
			br.Reset(nil)
			sqfsBytesReaderPool.Put(br)
			return nil, err
		}
		res, rErr := readAllLimitInto(zr, dst, maxOut)
		_ = zr.Close()
		br.Reset(nil)
		sqfsBytesReaderPool.Put(br)
		sqfsZlibPool.Put(zr)
		return res, rErr
	case compLZMA:
		br := sqfsBytesReaderPool.Get().(*bytes.Reader)
		br.Reset(raw)
		lr, err := lzma.NewReader(br)
		if err != nil {
			br.Reset(nil)
			sqfsBytesReaderPool.Put(br)
			return nil, err
		}
		res, rErr := readAllLimitInto(lr, dst, maxOut)
		br.Reset(nil)
		sqfsBytesReaderPool.Put(br)
		return res, rErr
	case compZstd:
		dec, err := getSqfsZstdDecoder()
		if err != nil {
			return nil, err
		}
		return dec.DecodeAll(raw, dst[:0])
	case compXZ:
		br := sqfsBytesReaderPool.Get().(*bytes.Reader)
		br.Reset(raw)
		xr, err := uxz.NewReader(br)
		if err != nil {
			br.Reset(nil)
			sqfsBytesReaderPool.Put(br)
			return nil, err
		}
		res, rErr := readAllLimitInto(xr, dst, maxOut)
		br.Reset(nil)
		sqfsBytesReaderPool.Put(br)
		return res, rErr
	case compLZ4:
		if cap(dst) < maxOut {
			dst = make([]byte, maxOut)
		} else {
			dst = dst[:maxOut]
		}
		n, err := lz4.UncompressBlock(raw, dst)
		if err != nil {
			return nil, err
		}
		return dst[:n], nil
	default:
		return nil, fmt.Errorf("squashfs: unsupported compression codec id %d", sr.sb.compressionID)
	}
}

func (sr *sqfsReader) readMetaBlock(absOff uint64) (metaBlock, error) {
	sr.metaMu.Lock()
	if mb, ok := sr.metaCache[absOff]; ok {
		sr.metaMu.Unlock()
		return mb, nil
	}
	sr.metaMu.Unlock()

	if int64(absOff)+2 > sr.size {
		return metaBlock{}, vfs.ErrCorruptArchive
	}
	var hdr [2]byte
	if _, err := sr.r.ReadAt(hdr[:], int64(absOff)); err != nil {
		return metaBlock{}, err
	}
	word := binary.LittleEndian.Uint16(hdr[:])
	uncompressed := (word & 0x8000) != 0
	rawLen := int(word & 0x7fff)
	if rawLen == 0 || int64(absOff)+2+int64(rawLen) > sr.size {
		return metaBlock{}, vfs.ErrCorruptArchive
	}

	raw, err := vfs.ReadBytesZeroCopy(sr.r, int64(absOff)+2, int64(rawLen))
	if err != nil {
		return metaBlock{}, err
	}

	var data []byte
	if uncompressed {
		data = append([]byte(nil), raw...)
	} else {
		var err error
		data, err = sr.decompressBlock(raw, metaBlockMaxSize)
		if err != nil {
			return metaBlock{}, err
		}
	}
	mb := metaBlock{
		data:    data,
		nextOff: absOff + 2 + uint64(rawLen),
	}

	sr.metaMu.Lock()
	sr.metaCache[absOff] = mb
	sr.metaMu.Unlock()
	return mb, nil
}

// metaCursor reads seamlessly across sequential 8 KiB metadata blocks.
type metaCursor struct {
	sr     *sqfsReader
	blkOff uint64
	pos    int
}

func (mc *metaCursor) read(n int) ([]byte, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		mb, err := mc.sr.readMetaBlock(mc.blkOff)
		if err != nil {
			return nil, err
		}
		if mc.pos >= len(mb.data) {
			mc.blkOff = mb.nextOff
			mc.pos = 0
			continue
		}
		take := min(n-len(out), len(mb.data)-mc.pos)
		out = append(out, mb.data[mc.pos:mc.pos+take]...)
		mc.pos += take
		if mc.pos >= len(mb.data) {
			mc.blkOff = mb.nextOff
			mc.pos = 0
		}
	}
	return out, nil
}

func (sr *sqfsReader) loadIDTable() error {
	if sr.sb.idCount == 0 || sr.sb.idTableStart == ^uint64(0) || sr.sb.idTableStart < uint64(sqfsSuperblockLen) {
		return nil
	}
	blocks := int((uint32(sr.sb.idCount) + 2047) / 2048)
	if int64(sr.sb.idTableStart)+int64(blocks)*8 > sr.size {
		return vfs.ErrCorruptArchive
	}
	ptrBuf, err := vfs.ReadBytesZeroCopy(sr.r, int64(sr.sb.idTableStart), int64(blocks)*8)
	if err != nil {
		return err
	}

	sr.ids = make([]uint32, 0, sr.sb.idCount)
	for i := range blocks {
		blkOff := binary.LittleEndian.Uint64(ptrBuf[i*8 : (i+1)*8])
		mb, err := sr.readMetaBlock(blkOff)
		if err != nil {
			return err
		}
		for pos := 0; pos+4 <= len(mb.data) && uint16(len(sr.ids)) < sr.sb.idCount; pos += 4 {
			sr.ids = append(sr.ids, binary.LittleEndian.Uint32(mb.data[pos:pos+4]))
		}
	}
	return nil
}

func (sr *sqfsReader) lookupID(idx uint16) int {
	if int(idx) < len(sr.ids) {
		return int(sr.ids[idx])
	}
	return 0
}

func (sr *sqfsReader) loadFragmentTable() error {
	if sr.sb.fragmentCount == 0 || sr.sb.fragTableStart == ^uint64(0) {
		return nil
	}
	if sr.sb.fragmentCount > 1<<20 {
		return vfs.ErrCorruptArchive
	}
	// Each metadata block (8192B) holds 512 fragment entries (16B each).
	blocks := int((sr.sb.fragmentCount + 511) / 512)
	ptrBuf, err := vfs.ReadBytesZeroCopy(sr.r, int64(sr.sb.fragTableStart), int64(blocks)*8)
	if err != nil {
		return err
	}

	sr.frags = make([]fragEntry, 0, sr.sb.fragmentCount)
	for i := range blocks {
		blkOff := binary.LittleEndian.Uint64(ptrBuf[i*8 : (i+1)*8])
		mb, err := sr.readMetaBlock(blkOff)
		if err != nil {
			return err
		}
		for pos := 0; pos+16 <= len(mb.data) && uint32(len(sr.frags)) < sr.sb.fragmentCount; pos += 16 {
			sr.frags = append(sr.frags, fragEntry{
				start: binary.LittleEndian.Uint64(mb.data[pos : pos+8]),
				size:  binary.LittleEndian.Uint32(mb.data[pos+8 : pos+12]),
			})
		}
	}
	return nil
}

func (sr *sqfsReader) walkInode(
	entryPath string,
	inodeRef uint64,
	depth int,
	visited map[uint64]bool,
	onIndexed func(int),
) error {
	if depth > maxDirDepth || len(sr.entries) >= maxEntriesLimit {
		return nil
	}
	if visited[inodeRef] {
		return nil
	}
	visited[inodeRef] = true

	blkRel := inodeRef >> 16
	byteOff := int(inodeRef & 0xffff)
	cur := &metaCursor{
		sr:     sr,
		blkOff: sr.sb.inodeTableStart + blkRel,
		pos:    byteOff,
	}

	// Common 16-byte inode header.
	hdr, err := cur.read(16)
	if err != nil {
		return err
	}
	iType := binary.LittleEndian.Uint16(hdr[0:2])
	rawMode := binary.LittleEndian.Uint16(hdr[2:4])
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
	uid := sr.lookupID(binary.LittleEndian.Uint16(hdr[4:6]))
	gid := sr.lookupID(binary.LittleEndian.Uint16(hdr[6:8]))
	mtime := time.Unix(int64(binary.LittleEndian.Uint32(hdr[8:12])), 0).UTC()

	switch iType {
	case inodeBasicDir, inodeExtDir:
		var dirBlkStart uint32
		var dirFileSize uint32
		var dirBlkOff uint16
		if iType == inodeBasicDir {
			body, err := cur.read(16)
			if err != nil {
				return err
			}
			dirBlkStart = binary.LittleEndian.Uint32(body[0:4])
			dirFileSize = uint32(binary.LittleEndian.Uint16(body[8:10]))
			dirBlkOff = binary.LittleEndian.Uint16(body[10:12])
		} else {
			body, err := cur.read(24)
			if err != nil {
				return err
			}
			dirFileSize = binary.LittleEndian.Uint32(body[4:8])
			dirBlkStart = binary.LittleEndian.Uint32(body[8:12])
			dirBlkOff = binary.LittleEndian.Uint16(body[18:20])
		}

		if entryPath != "" {
			dirPath := entryPath
			if !strings.HasSuffix(dirPath, "/") {
				dirPath += "/"
			}
			sr.appendEntry(vfs.Entry{
				RawName: []byte(dirPath),
				Path:    dirPath,
				Mode:    fs.ModeDir | perm,
				ModTime: mtime,
				UID:     uid,
				GID:     gid,
				Method:  sr.compName(),
				Flags:   vfs.EntryFlagRawUTF8,
			}, fileLoc{})
			if onIndexed != nil && len(sr.entries)&0x3ff == 0 {
				onIndexed(len(sr.entries))
			}
		}

		// Directory entries payload length is dirFileSize - 3 (excludes "." and "..").
		if dirFileSize <= 3 {
			return nil
		}
		dirBytes := int(dirFileSize - 3)
		dCur := &metaCursor{
			sr:     sr,
			blkOff: sr.sb.dirTableStart + uint64(dirBlkStart),
			pos:    int(dirBlkOff),
		}
		consumed := 0
		for consumed < dirBytes {
			dh, err := dCur.read(12)
			if err != nil {
				return err
			}
			consumed += 12
			count := int(binary.LittleEndian.Uint32(dh[0:4])) + 1
			startBlk := binary.LittleEndian.Uint32(dh[4:8])
			for range count {
				if consumed >= dirBytes {
					break
				}
				de, err := dCur.read(8)
				if err != nil {
					return err
				}
				consumed += 8
				eOff := uint64(binary.LittleEndian.Uint16(de[0:2]))
				nameLen := int(binary.LittleEndian.Uint16(de[6:8])) + 1
				nameBytes, err := dCur.read(nameLen)
				if err != nil {
					return err
				}
				consumed += nameLen
				childName := string(nameBytes)
				if childName == "" || childName == "." || childName == ".." {
					continue
				}
				childPath := childName
				if entryPath != "" {
					childPath = path.Join(entryPath, childName)
				}
				childRef := (uint64(startBlk) << 16) | eOff
				if err := sr.walkInode(childPath, childRef, depth+1, visited, onIndexed); err != nil {
					return err
				}
			}
		}

	case inodeBasicFile, inodeExtFile:
		var loc fileLoc
		if iType == inodeBasicFile {
			body, err := cur.read(16)
			if err != nil {
				return err
			}
			loc.blocksStart = uint64(binary.LittleEndian.Uint32(body[0:4]))
			loc.fragIdx = binary.LittleEndian.Uint32(body[4:8])
			loc.fragOff = binary.LittleEndian.Uint32(body[8:12])
			loc.fileSize = uint64(binary.LittleEndian.Uint32(body[12:16]))
		} else {
			body, err := cur.read(40)
			if err != nil {
				return err
			}
			loc.blocksStart = binary.LittleEndian.Uint64(body[0:8])
			loc.fileSize = binary.LittleEndian.Uint64(body[8:16])
			loc.fragIdx = binary.LittleEndian.Uint32(body[28:32])
			loc.fragOff = binary.LittleEndian.Uint32(body[32:36])
		}

		blkSize := uint64(sr.sb.blockSize)
		var numBlocksU uint64
		if loc.fragIdx == invalidFrag {
			if loc.fileSize > ^uint64(0)-blkSize {
				return vfs.ErrCorruptArchive
			}
			numBlocksU = (loc.fileSize + blkSize - 1) / blkSize
		} else {
			numBlocksU = loc.fileSize / blkSize
		}
		maxBlocks := max(uint64(sr.size)/4, 1024)
		if maxBlocks > 4_000_000 {
			maxBlocks = 4_000_000
		}
		if numBlocksU > maxBlocks {
			return vfs.ErrCorruptArchive
		}
		numBlocks := int(numBlocksU)
		if numBlocks > 0 {
			bsRaw, err := cur.read(numBlocks * 4)
			if err != nil {
				return err
			}
			loc.blockSizes = make([]uint32, numBlocks)
			for i := range numBlocks {
				loc.blockSizes[i] = binary.LittleEndian.Uint32(bsRaw[i*4 : (i+1)*4])
			}
		}

		var compTotal int64
		for _, w := range loc.blockSizes {
			compTotal += int64(w & 0x00ffffff)
		}
		if compTotal == 0 && loc.fileSize > 0 {
			compTotal = int64(loc.fileSize)
		}

		flags := vfs.EntryFlagRawUTF8
		if vfs.LooksLikeNestedArchive(entryPath) {
			flags |= vfs.EntryFlagNestedHint
		}
		sr.appendEntry(vfs.Entry{
			RawName:          []byte(entryPath),
			Path:             entryPath,
			UncompressedSize: int64(loc.fileSize),
			CompressedSize:   compTotal,
			PhysicalOffset:   int64(loc.blocksStart),
			Mode:             perm,
			ModTime:          mtime,
			UID:              uid,
			GID:              gid,
			Method:           sr.compName(),
			Flags:            flags,
		}, loc)
		if onIndexed != nil && len(sr.entries)&0x3ff == 0 {
			onIndexed(len(sr.entries))
		}

	case inodeBasicSym, inodeExtSym:
		body, err := cur.read(8)
		if err != nil {
			return err
		}
		targetLen := int(binary.LittleEndian.Uint32(body[4:8]))
		if targetLen > 65536 {
			return vfs.ErrCorruptArchive
		}
		targetBytes, err := cur.read(targetLen)
		if err != nil {
			return err
		}
		sr.appendEntry(vfs.Entry{
			RawName:    []byte(entryPath),
			Path:       entryPath,
			Mode:       fs.ModeSymlink | perm,
			ModTime:    mtime,
			UID:        uid,
			GID:        gid,
			Method:     sr.compName(),
			Flags:      vfs.EntryFlagRawUTF8,
			LinkTarget: string(targetBytes),
		}, fileLoc{})
	}
	return nil
}

func (sr *sqfsReader) appendEntry(e vfs.Entry, loc fileLoc) {
	e.ID = vfs.EntryID(len(sr.entries))
	e.StreamID = -1
	sr.entries = append(sr.entries, e)
	sr.locs = append(sr.locs, loc)
}

func (sr *sqfsReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "squashfs",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (sr *sqfsReader) Comment() string { return "" }

func (sr *sqfsReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(sr, name)
}

func (sr *sqfsReader) Entries() []vfs.Entry { return sr.entries }

func (sr *sqfsReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(sr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &sr.entries[id]
	if e.IsDir() || e.IsSymlink() {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return &sqfsFileStream{
		sr:      sr,
		loc:     sr.locs[id],
		curOff:  sr.locs[id].blocksStart,
		remSize: sr.locs[id].fileSize,
	}, nil
}

type sqfsFileStream struct {
	sr       *sqfsReader
	loc      fileLoc
	blkIdx   int
	curOff   uint64
	remSize  uint64
	buf      []byte
	bufPos   int
	fragDone bool
	rawPtr   *[]byte
	decPtr   *[]byte
}

func (f *sqfsFileStream) Read(p []byte) (int, error) {
	if f.remSize == 0 {
		return 0, io.EOF
	}
	for f.bufPos >= len(f.buf) {
		if err := f.loadNextChunk(); err != nil {
			return 0, err
		}
	}
	n := copy(p, f.buf[f.bufPos:])
	if uint64(n) > f.remSize {
		n = int(f.remSize)
	}
	f.bufPos += n
	f.remSize -= uint64(n)
	return n, nil
}

func (f *sqfsFileStream) loadNextChunk() error {
	blkSize := int(f.sr.sb.blockSize)
	if f.blkIdx < len(f.loc.blockSizes) {
		word := f.loc.blockSizes[f.blkIdx]
		f.blkIdx++
		rawLen := int(word & 0x00ffffff)
		uncomp := (word & 0x01000000) != 0
		if rawLen == 0 {
			// Sparse zero block
			want := int(min(uint64(blkSize), f.remSize))
			if want <= len(sqfsZeroBlock) {
				f.buf = sqfsZeroBlock[:want]
			} else {
				if f.decPtr == nil {
					f.decPtr = sqfsBlkBufPool.Get().(*[]byte)
				}
				if cap(*f.decPtr) < want {
					b := make([]byte, want)
					f.decPtr = &b
				}
				b := (*f.decPtr)[:want]
				clear(b)
				f.buf = b
			}
			f.bufPos = 0
			return nil
		}
		if f.rawPtr == nil {
			f.rawPtr = sqfsBlkBufPool.Get().(*[]byte)
		}
		if cap(*f.rawPtr) < rawLen {
			b := make([]byte, rawLen)
			f.rawPtr = &b
		}
		raw := (*f.rawPtr)[:rawLen]
		if _, err := f.sr.r.ReadAt(raw, int64(f.curOff)); err != nil {
			return err
		}
		f.curOff += uint64(rawLen)
		if uncomp {
			f.buf = raw
		} else {
			if f.decPtr == nil {
				f.decPtr = sqfsBlkBufPool.Get().(*[]byte)
			}
			dec, err := f.sr.decompressBlockInto(raw, *f.decPtr, blkSize)
			if err != nil {
				return err
			}
			*f.decPtr = dec[:cap(dec)]
			f.buf = dec
		}
		f.bufPos = 0
		return nil
	}

	if !f.fragDone && f.loc.fragIdx != invalidFrag {
		f.fragDone = true
		fragData, err := f.sr.readFragment(f.loc.fragIdx)
		if err != nil {
			return err
		}
		start := int(f.loc.fragOff)
		if start > len(fragData) {
			return vfs.ErrCorruptArchive
		}
		end := min(len(fragData), start+int(f.remSize))
		f.buf = fragData[start:end]
		f.bufPos = 0
		return nil
	}
	return errors.New("squashfs: unexpected EOF in file block stream")
}

func (sr *sqfsReader) readFragment(fragIdx uint32) ([]byte, error) {
	if int(fragIdx) >= len(sr.frags) {
		return nil, vfs.ErrCorruptArchive
	}
	sr.fragMu.Lock()
	for i := range sr.fragCache {
		if sr.fragCache[i].valid && sr.fragCache[i].fragIdx == fragIdx {
			sr.fragClock++
			sr.fragCache[i].stamp = sr.fragClock
			data := sr.fragCache[i].data
			sr.fragMu.Unlock()
			return data, nil
		}
	}
	sr.fragMu.Unlock()

	fe := sr.frags[fragIdx]
	rawLen := int(fe.size & 0x00ffffff)
	uncomp := (fe.size & 0x01000000) != 0
	if rawLen <= 0 || int64(fe.start) < 0 || int64(fe.start) >= sr.size || int64(rawLen) > sr.size-int64(fe.start) {
		return nil, vfs.ErrCorruptArchive
	}
	var fragData []byte
	if uncomp {
		raw := make([]byte, rawLen)
		if _, err := sr.r.ReadAt(raw, int64(fe.start)); err != nil {
			return nil, err
		}
		fragData = raw
	} else {
		var (
			rawPtr *[]byte
			raw    []byte
		)
		if rawLen <= sqfsDefaultBlkBufSize {
			rawPtr = sqfsBlkBufPool.Get().(*[]byte)
			raw = (*rawPtr)[:rawLen]
		} else {
			raw = make([]byte, rawLen)
		}
		if _, err := sr.r.ReadAt(raw, int64(fe.start)); err != nil {
			if rawPtr != nil {
				sqfsBlkBufPool.Put(rawPtr)
			}
			return nil, err
		}
		var err error
		fragData, err = sr.decompressBlock(raw, int(sr.sb.blockSize))
		if rawPtr != nil {
			sqfsBlkBufPool.Put(rawPtr)
		}
		if err != nil {
			return nil, err
		}
	}

	sr.fragMu.Lock()
	defer sr.fragMu.Unlock()
	for i := range sr.fragCache {
		if sr.fragCache[i].valid && sr.fragCache[i].fragIdx == fragIdx {
			sr.fragClock++
			sr.fragCache[i].stamp = sr.fragClock
			return sr.fragCache[i].data, nil
		}
	}
	victim := 0
	for i := range sr.fragCache {
		if !sr.fragCache[i].valid {
			victim = i
			break
		}
		if sr.fragCache[i].stamp < sr.fragCache[victim].stamp {
			victim = i
		}
	}
	sr.fragClock++
	sr.fragCache[victim] = fragCacheSlot{
		fragIdx: fragIdx,
		valid:   true,
		data:    fragData,
		stamp:   sr.fragClock,
	}
	return fragData, nil
}

func (f *sqfsFileStream) Close() error {
	f.buf = nil
	if f.rawPtr != nil {
		if cap(*f.rawPtr) <= 256<<10 {
			sqfsBlkBufPool.Put(f.rawPtr)
		}
		f.rawPtr = nil
	}
	if f.decPtr != nil {
		if cap(*f.decPtr) <= 256<<10 {
			sqfsBlkBufPool.Put(f.decPtr)
		}
		f.decPtr = nil
	}
	return nil
}

func (sr *sqfsReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(sr.entries))
		for i := range sr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(sr.entries) {
			continue
		}
		e := &sr.entries[id]
		if e.IsDir() || e.IsSymlink() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := sr.OpenEntry(ctx, id)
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

func (sr *sqfsReader) Close() error { return nil }
