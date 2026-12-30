// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ntfs

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	ntfsSectorSize        = 512
	ntfsSPC               = 8
	ntfsClusterSize       = 4096
	ntfsMFTRecSize        = 1024
	ntfsRecordsPerCluster = ntfsClusterSize / ntfsMFTRecSize
	ntfsIndexBlockSize    = 4096
	ntfsClustersPerMFT    = 0xf6 // int8(-10) -> 1 << 10 = 1024B
	ntfsClustersPerIndex  = 1    // 1 * 4096B = 4096B

	ntfsResidentMaxBytes = 560
	ntfsFirstUserRecord  = 24
	ntfsMaxNameUnits     = 255

	ntfsSpoolSlabSize    = 512 << 10
	ntfsHybridSpoolLimit = 16 << 20
	ntfsSlackClusters    = 4

	ntfsAttrVolName    uint32 = 0x60
	ntfsAttrVolInfo    uint32 = 0x70
	ntfsAttrIndexRoot  uint32 = 0x90
	ntfsAttrIndexAlloc uint32 = 0xa0
	ntfsAttrBitmap     uint32 = 0xb0

	ntfsNSWin32    byte = 1
	ntfsNSWin32DOS byte = 3

	ntfsFileAttrReadOnly  uint32 = 0x00000001
	ntfsFileAttrHidden    uint32 = 0x00000002
	ntfsFileAttrSystem    uint32 = 0x00000004
	ntfsFileAttrDirectory uint32 = 0x00000010
	ntfsFileAttrArchive   uint32 = 0x00000020
	ntfsFileNameDirFlag   uint32 = 0x10000000

	ntfsMFTFlagInUse uint16 = 0x0001
	ntfsMFTFlagDir   uint16 = 0x0002

	ntfsIndexEntryNode uint16 = 0x0001
	ntfsIndexEntryEnd  uint16 = 0x0002

	ntfsMaxNonResRunReserve = 16
)

var (
	ntfsSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, ntfsSpoolSlabSize)
			return &b
		},
	}
	ntfsZeroBuf [64 << 10]byte

	ntfsTablesOnce     sync.Once
	ntfsUpcaseMap      [65536]uint16
	ntfsUpcaseBytes    [65536 * 2]byte
	ntfsAttrDefCluster [ntfsClusterSize]byte
	ntfsFFCluster      [ntfsClusterSize]byte
	ntfsI30NameU16     = []uint16{'$', 'I', '3', '0'}
	ntfsSDSNameU16     = []uint16{'$', 'S', 'D', 'S'}
	ntfsSDHNameU16     = []uint16{'$', 'S', 'D', 'H'}
	ntfsSIINameU16     = []uint16{'$', 'S', 'I', 'I'}
	ntfsBadNameU16     = []uint16{'$', 'B', 'a', 'd'}
)

func initNTFSStaticTables() {
	ntfsTablesOnce.Do(func() {
		for cp := 0; cp <= 0xffff; cp++ {
			up := uint16(cp)
			r := rune(cp)
			if r < 0xd800 || r > 0xdfff {
				u := unicode.ToUpper(r)
				if u >= 0 && u <= 0xffff && (u < 0xd800 || u > 0xdfff) {
					up = uint16(u)
				}
			}
			ntfsUpcaseMap[cp] = up
			binary.LittleEndian.PutUint16(ntfsUpcaseBytes[cp*2:cp*2+2], up)
		}

		for i := range ntfsFFCluster {
			ntfsFFCluster[i] = 0xff
		}

		type attrDefSpec struct {
			name    string
			aType   uint32
			colRule uint32
			flags   uint32
			minSz   uint64
			maxSz   int64
		}
		defs := []attrDefSpec{
			{"$STANDARD_INFORMATION", 0x10, 0, 0x40, 48, 72},
			{"$ATTRIBUTE_LIST", 0x20, 0, 0x80, 0, -1},
			{"$FILE_NAME", 0x30, 0, 0x42, 68, 578},
			{"$OBJECT_ID", 0x40, 0, 0x40, 0, 256},
			{"$SECURITY_DESCRIPTOR", 0x50, 0, 0x80, 0, -1},
			{"$VOLUME_NAME", 0x60, 0, 0x40, 2, 256},
			{"$VOLUME_INFORMATION", 0x70, 0, 0x40, 12, 12},
			{"$DATA", 0x80, 0, 0x00, 0, -1},
			{"$INDEX_ROOT", 0x90, 0, 0x40, 0, -1},
			{"$INDEX_ALLOCATION", 0xa0, 0, 0x80, 0, -1},
			{"$BITMAP", 0xb0, 0, 0x00, 0, -1},
			{"$REPARSE_POINT", 0xc0, 0, 0x80, 0, 16384},
			{"$EA_INFORMATION", 0xd0, 0, 0x40, 8, 8},
			{"$EA", 0xe0, 0, 0x00, 0, 65536},
			{"$LOGGED_UTILITY_STREAM", 0x100, 0, 0x80, 0, 65536},
		}
		for idx, d := range defs {
			rec := ntfsAttrDefCluster[idx*160 : (idx+1)*160]
			u := utf16.Encode([]rune(d.name))
			for j, ch := range u {
				binary.LittleEndian.PutUint16(rec[j*2:j*2+2], ch)
			}
			binary.LittleEndian.PutUint32(rec[128:132], d.aType)
			binary.LittleEndian.PutUint32(rec[132:136], 0)
			binary.LittleEndian.PutUint32(rec[136:140], d.colRule)
			binary.LittleEndian.PutUint32(rec[140:144], d.flags)
			binary.LittleEndian.PutUint64(rec[144:152], d.minSz)
			binary.LittleEndian.PutUint64(rec[152:160], uint64(d.maxSz))
		}
	})
}

func newNTFSWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if ctx == nil {
		ctx = context.Background()
	} else if err := ctx.Err(); err != nil {
		return nil, err
	}
	if w == nil {
		return nil, errors.New("ntfs: output writer is nil")
	}
	switch strings.ToLower(strings.TrimSpace(opts.CodecID)) {
	case "", "store":
	default:
		return nil, fmt.Errorf("ntfs: unsupported codec %q: %w", opts.CodecID, vfs.ErrUnsupportedFormat)
	}
	if opts.Encryption != vfs.EncryptNone {
		return nil, fmt.Errorf("ntfs: encryption is unsupported: %w", vfs.ErrUnsupportedFormat)
	}
	initNTFSStaticTables()
	now := time.Now().UTC()
	return &ntfsWriter{
		ctx: ctx,
		out: w,
		now: now,
		root: &ntfsNode{
			name:     ".",
			nameU16:  []uint16{'.'},
			isDir:    true,
			mode:     fs.ModeDir | 0o755,
			modTime:  now,
			recNum:   ntfsRootRecordNum,
			children: make(map[string]*ntfsNode),
		},
	}, nil
}

type ntfsSpool struct {
	slabs    [ntfsHybridSpoolLimit / ntfsSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *ntfsSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-ntfs-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(ntfsSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		ntfsSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *ntfsSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > ntfsHybridSpoolLimit {
		if err := s.spillToFile(); err != nil {
			return 0, err
		}
	}
	if s.spilled {
		n, err := s.tmp.Write(p)
		s.size += int64(n)
		return n, err
	}
	written := 0
	for written < len(p) {
		slabIdx := int(s.size / ntfsSpoolSlabSize)
		slabOff := int(s.size % ntfsSpoolSlabSize)
		if slabIdx >= len(s.slabs) {
			if err := s.spillToFile(); err != nil {
				return written, err
			}
			n, err := s.tmp.Write(p[written:])
			s.size += int64(n)
			return written + n, err
		}
		ptr := s.slabs[slabIdx]
		if ptr == nil {
			ptr = ntfsSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

func (s *ntfsSpool) readAt(dst []byte, off int64) error {
	if len(dst) == 0 {
		return nil
	}
	if !s.spilled {
		if off < 0 || off+int64(len(dst)) > s.size {
			return io.ErrUnexpectedEOF
		}
		pos := 0
		cur := off
		for pos < len(dst) {
			slabIdx := int(cur / ntfsSpoolSlabSize)
			slabOff := int(cur % ntfsSpoolSlabSize)
			take := min(len(dst)-pos, ntfsSpoolSlabSize-slabOff)
			copy(dst[pos:pos+take], (*s.slabs[slabIdx])[slabOff:slabOff+take])
			pos += take
			cur += int64(take)
		}
		return nil
	}
	_, err := s.tmp.ReadAt(dst, off)
	return err
}

type ntfsSpoolCursor struct {
	s   *ntfsSpool
	off int64
	buf []byte
}

func (s *ntfsSpool) openCursor() (*ntfsSpoolCursor, error) {
	var buf []byte
	if s.spilled {
		if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		buf = vfs.GetLargeBuf()
	}
	return &ntfsSpoolCursor{s: s, buf: buf}, nil
}

func (c *ntfsSpoolCursor) close() {
	if c.buf != nil {
		vfs.PutLargeBuf(c.buf)
		c.buf = nil
	}
}

func (c *ntfsSpoolCursor) skip(n int64) error {
	if n <= 0 {
		return nil
	}
	c.off += n
	if c.s.spilled {
		_, err := c.s.tmp.Seek(n, io.SeekCurrent)
		return err
	}
	return nil
}

func (c *ntfsSpoolCursor) copyTo(dst io.Writer, n int64) error {
	if n <= 0 {
		return nil
	}
	if !c.s.spilled {
		rem := n
		for rem > 0 {
			slabIdx := int(c.off / ntfsSpoolSlabSize)
			slabOff := int(c.off % ntfsSpoolSlabSize)
			take := int(min(rem, int64(ntfsSpoolSlabSize-slabOff)))
			if _, err := dst.Write((*c.s.slabs[slabIdx])[slabOff : slabOff+take]); err != nil {
				return err
			}
			c.off += int64(take)
			rem -= int64(take)
		}
		return nil
	}
	rem := n
	for rem > 0 {
		want := int(min(rem, int64(len(c.buf))))
		nr, rErr := c.s.tmp.Read(c.buf[:want])
		if nr > 0 {
			if _, wErr := dst.Write(c.buf[:nr]); wErr != nil {
				return wErr
			}
			c.off += int64(nr)
			rem -= int64(nr)
		}
		if rErr != nil {
			if rErr == io.EOF && rem == 0 {
				return nil
			}
			return rErr
		}
	}
	return nil
}

func (s *ntfsSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			ntfsSlabPool.Put(s.slabs[i])
			s.slabs[i] = nil
		}
	}
	s.numSlabs = 0
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
	s.spilled = false
	s.size = 0
}

type ntfsIndexItem struct {
	fileRef   uint64
	parentRef uint64
	name      string
	nameU16   []uint16
	nameNS    byte
	allocSize uint64
	realSize  uint64
	fnFlags   uint32
	ctimeFT   uint64
	mtimeFT   uint64
	atimeFT   uint64
}

type ntfsBTreeEntryRef struct {
	item     *ntfsIndexItem
	childVCN int64 // >= 0 when ntfsIndexEntryNode is set
}

type ntfsINDXBlockPlan struct {
	vcn         uint64
	isInternal  bool
	entries     []ntfsBTreeEntryRef
	endChildVCN int64 // >= 0 when isInternal
}

type ntfsDirBTree struct {
	isLarge        bool
	rootEntries    []ntfsBTreeEntryRef
	rootEndVCN     int64
	blocks         []ntfsINDXBlockPlan
	indxLCN        uint64
	bitmapBytes    int
	bitmapNonRes   bool
	bitmapClusters uint64
	bitmapLCN      uint64
}

type ntfsNode struct {
	name       string
	nameU16    []uint16
	isDir      bool
	mode       fs.FileMode
	modTime    time.Time
	size       int64
	spoolOff   int64
	superseded bool

	children map[string]*ntfsNode
	order    []string

	// Layout fields computed in Close().
	recNum       uint64
	parentRecNum uint64
	isResident   bool
	allocSize    uint64
	fileClusters uint64
	dataLCN      uint64
	indexItem    *ntfsIndexItem
	btree        ntfsDirBTree
}

type ntfsWriter struct {
	ctx       context.Context
	out       io.Writer
	comment   string
	now       time.Time
	spool     ntfsSpool
	root      *ntfsNode
	fileOrder []*ntfsNode
	mu        sync.Mutex
	closed    bool
	active    bool
	activeCtx context.Context
}

func (nw *ntfsWriter) SetComment(comment string) error {
	nw.mu.Lock()
	nw.comment = strings.TrimSpace(comment)
	nw.mu.Unlock()
	return nil
}

func (nw *ntfsWriter) validatePathLocked(cleanPath string, isDir bool) error {
	parts := strings.Split(cleanPath, "/")
	cur := nw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if strings.ContainsRune(seg, 0) {
			return fmt.Errorf("ntfs: filename component %q contains NUL byte", seg)
		}
		u16 := utf16.Encode([]rune(seg))
		if len(u16) > ntfsMaxNameUnits {
			return fmt.Errorf("ntfs: filename component %q exceeds %d UTF-16 code units", seg, ntfsMaxNameUnits)
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			if !cur.isDir {
				return fmt.Errorf("ntfs: parent %q is not a directory", cur.name)
			}
			// Remaining segments do not exist yet, validate their lengths only.
			for j := i + 1; j < len(parts); j++ {
				s := parts[j]
				if s == "" || s == "." {
					continue
				}
				if strings.ContainsRune(s, 0) {
					return fmt.Errorf("ntfs: filename component %q contains NUL byte", s)
				}
				if len(utf16.Encode([]rune(s))) > ntfsMaxNameUnits {
					return fmt.Errorf("ntfs: filename component %q exceeds %d UTF-16 code units", s, ntfsMaxNameUnits)
				}
			}
			return nil
		}
		if last {
			if !isDir && node.isDir && len(node.children) > 0 {
				return fmt.Errorf("ntfs: cannot replace non-empty directory %q", cleanPath)
			}
			if isDir && !node.isDir {
				return fmt.Errorf("ntfs: cannot replace file %q with directory", cleanPath)
			}
		} else if !node.isDir {
			return fmt.Errorf("ntfs: parent %q is not a directory", seg)
		}
		cur = node
	}
	return nil
}

func (nw *ntfsWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) (*ntfsNode, error) {
	parts := strings.Split(cleanPath, "/")
	cur := nw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		u16 := utf16.Encode([]rune(seg))
		if len(u16) > ntfsMaxNameUnits {
			return nil, fmt.Errorf("ntfs: filename component %q exceeds %d UTF-16 code units", seg, ntfsMaxNameUnits)
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			if !cur.isDir {
				return nil, fmt.Errorf("ntfs: parent %q is not a directory", cur.name)
			}
			node = &ntfsNode{
				name:     seg,
				nameU16:  u16,
				isDir:    !last || isDir,
				mode:     fs.ModeDir | 0o755,
				modTime:  hdr.ModTime,
				children: make(map[string]*ntfsNode),
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		} else if last {
			if !isDir && node.isDir && len(node.children) > 0 {
				return nil, fmt.Errorf("ntfs: cannot replace non-empty directory %q", cleanPath)
			}
			if isDir && !node.isDir {
				return nil, fmt.Errorf("ntfs: cannot replace file %q with directory", cleanPath)
			}
			if !isDir && !node.isDir {
				node.superseded = true
				newNode := &ntfsNode{
					name:     seg,
					nameU16:  u16,
					isDir:    false,
					children: make(map[string]*ntfsNode),
				}
				cur.children[seg] = newNode
				node = newNode
			}
		}
		if last {
			node.isDir = isDir
			node.mode = hdr.Mode
			if node.mode == 0 {
				if isDir {
					node.mode = fs.ModeDir | 0o755
				} else {
					node.mode = 0o644
				}
			}
			node.modTime = hdr.ModTime
		}
		cur = node
	}
	return cur, nil
}

func (nw *ntfsWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if err := nw.ctx.Err(); err != nil {
		return nil, err
	}
	if strings.ContainsRune(hdr.Path, 0) {
		return nil, fmt.Errorf("ntfs: path %q contains NUL byte", hdr.Path)
	}
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") || strings.HasSuffix(hdr.Path, "\\")
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")

	nw.mu.Lock()
	defer nw.mu.Unlock()
	if nw.closed {
		return nil, errors.New("ntfs: writer is closed")
	}
	if cleanPath == "" || cleanPath == "." {
		if hdr.Mode.IsDir() && !hdr.ModTime.IsZero() {
			nw.root.modTime = hdr.ModTime
		}
		return ntfsNoopCloser{}, nil
	}
	if hdr.Mode&fs.ModeSymlink != 0 {
		return ntfsNoopCloser{}, nil
	}
	if err := nw.validatePathLocked(cleanPath, isDir); err != nil {
		return nil, err
	}
	if isDir {
		if _, err := nw.ensureNodeLocked(cleanPath, true, hdr); err != nil {
			return nil, err
		}
		return ntfsNoopCloser{}, nil
	}
	if nw.active {
		return nil, errors.New("ntfs: concurrent CreateEntry streams are not supported")
	}
	nw.active = true
	nw.activeCtx = ctx
	return &ntfsEntryWriter{
		nw:        nw,
		entryCtx:  ctx,
		cleanPath: cleanPath,
		hdr:       hdr,
		startOff:  nw.spool.size,
	}, nil
}

type ntfsNoopCloser struct{}

func (ntfsNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (ntfsNoopCloser) Close() error                { return nil }

type ntfsEntryWriter struct {
	nw        *ntfsWriter
	entryCtx  context.Context
	cleanPath string
	hdr       vfs.EntryHeader
	startOff  int64
	written   int64
	closed    bool
}

func (sw *ntfsEntryWriter) Write(p []byte) (int, error) {
	if sw.closed {
		return 0, errors.New("ntfs: write to closed entry")
	}
	if sw.entryCtx != nil {
		if err := sw.entryCtx.Err(); err != nil {
			return 0, err
		}
	}
	if err := sw.nw.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := sw.nw.spool.Write(p)
	sw.written += int64(n)
	return n, err
}

func (sw *ntfsEntryWriter) Close() error {
	if sw.closed {
		return nil
	}
	sw.closed = true
	sw.nw.mu.Lock()
	defer sw.nw.mu.Unlock()
	sw.nw.active = false
	sw.nw.activeCtx = nil
	if sw.nw.closed {
		return errors.New("ntfs: writer is closed")
	}
	if sw.entryCtx != nil {
		if err := sw.entryCtx.Err(); err != nil {
			return err
		}
	}
	if err := sw.nw.ctx.Err(); err != nil {
		return err
	}
	node, err := sw.nw.ensureNodeLocked(sw.cleanPath, false, sw.hdr)
	if err != nil {
		return err
	}
	node.size = sw.written
	node.spoolOff = sw.startOff
	sw.nw.fileOrder = append(sw.nw.fileOrder, node)
	return nil
}

func (nw *ntfsWriter) Close() error {
	nw.mu.Lock()
	if nw.closed {
		nw.mu.Unlock()
		return nil
	}
	if err := nw.ctx.Err(); err != nil {
		nw.closed = true
		nw.active = false
		nw.activeCtx = nil
		nw.mu.Unlock()
		nw.spool.cleanup()
		return err
	}
	if nw.active && nw.activeCtx != nil {
		if err := nw.activeCtx.Err(); err != nil {
			nw.closed = true
			nw.active = false
			nw.activeCtx = nil
			nw.mu.Unlock()
			nw.spool.cleanup()
			return err
		}
	}
	if nw.active {
		nw.mu.Unlock()
		return errors.New("ntfs: cannot close archive while an entry stream is open")
	}
	nw.closed = true
	nw.mu.Unlock()
	defer nw.spool.cleanup()

	if nw.root.modTime.IsZero() {
		nw.root.modTime = nw.now
	}
	rootFT := timeToFiletime(nw.root.modTime)
	nowFT := timeToFiletime(nw.now)

	// 1. Collect all user nodes in deterministic BFS order and assign MFT record numbers #24+.
	var (
		allUserNodes []*ntfsNode
		allUserDirs  []*ntfsNode
	)
	sortDirChildren := func(d *ntfsNode) {
		slices.SortFunc(d.order, func(a, b string) int {
			return compareUTF16Upcase(d.children[a].nameU16, d.children[b].nameU16)
		})
	}

	sortDirChildren(nw.root)
	bfsQueue := make([]*ntfsNode, 0, len(nw.root.order))
	for _, name := range nw.root.order {
		ch := nw.root.children[name]
		ch.parentRecNum = ntfsRootRecordNum
		bfsQueue = append(bfsQueue, ch)
	}
	nextRecNum := uint64(ntfsFirstUserRecord)
	for len(bfsQueue) > 0 {
		n := bfsQueue[0]
		bfsQueue = bfsQueue[1:]
		n.recNum = nextRecNum
		nextRecNum++
		allUserNodes = append(allUserNodes, n)
		if n.isDir {
			allUserDirs = append(allUserDirs, n)
			sortDirChildren(n)
			for _, name := range n.order {
				ch := n.children[name]
				ch.parentRecNum = n.recNum
				bfsQueue = append(bfsQueue, ch)
			}
		}
	}

	// 2. Decide resident vs non-resident $DATA for every user file and create index items.
	for _, n := range allUserNodes {
		mt := n.modTime
		if mt.IsZero() {
			mt = nw.now
		}
		ft := timeToFiletime(mt)
		fnFlags := uint32(ntfsFileAttrArchive)
		if n.isDir {
			fnFlags = ntfsFileNameDirFlag
			n.isResident = true
			n.allocSize = 0
		} else {
			if n.mode != 0 && n.mode.Perm()&0o200 == 0 {
				fnFlags |= ntfsFileAttrReadOnly
			}
			fnBodyLen := 66 + len(n.nameU16)*2
			fileFixed := 56 + 96 + (24 + align8(fnBodyLen)) + 8
			if n.size <= ntfsResidentMaxBytes && fileFixed+24+align8(int(n.size)) <= ntfsMFTRecSize {
				n.isResident = true
				n.allocSize = uint64(align8(int(n.size)))
			} else {
				n.isResident = false
				n.fileClusters = uint64((n.size + ntfsClusterSize - 1) / ntfsClusterSize)
				n.allocSize = n.fileClusters * ntfsClusterSize
			}
		}
		n.indexItem = &ntfsIndexItem{
			fileRef:   mftFileRef(n.recNum),
			parentRef: mftFileRef(n.parentRecNum),
			name:      n.name,
			nameU16:   n.nameU16,
			nameNS:    ntfsNSWin32,
			allocSize: n.allocSize,
			realSize:  uint64(max(n.size, 0)),
			fnFlags:   fnFlags,
			ctimeFT:   ft,
			mtimeFT:   ft,
			atimeFT:   ft,
		}
	}

	// 3. Prepare metadata file items (#0..#11) for MFT records and Root Directory #5 $I30 index.
	type metaSpec struct {
		recNum  uint64
		name    string
		isDir   bool
		fnFlags uint32
	}
	metaSpecs := []metaSpec{
		{0, "$MFT", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{1, "$MFTMirr", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{2, "$LogFile", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{3, "$Volume", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{4, "$AttrDef", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{5, ".", true, ntfsFileNameDirFlag | ntfsFileAttrHidden | ntfsFileAttrSystem},
		{6, "$Bitmap", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{7, "$Boot", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{8, "$BadClus", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{9, "$Secure", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{10, "$UpCase", false, ntfsFileAttrHidden | ntfsFileAttrSystem},
		{11, "$Extend", true, ntfsFileNameDirFlag | ntfsFileAttrHidden | ntfsFileAttrSystem},
	}
	metaItems := make([]*ntfsIndexItem, 12)
	rootItems := make([]*ntfsIndexItem, 0, 11+len(nw.root.order))
	for _, ms := range metaSpecs {
		it := &ntfsIndexItem{
			fileRef:   mftFileRef(ms.recNum),
			parentRef: mftFileRef(ntfsRootRecordNum),
			name:      ms.name,
			nameU16:   utf16.Encode([]rune(ms.name)),
			nameNS:    ntfsNSWin32DOS,
			fnFlags:   ms.fnFlags,
			ctimeFT:   nowFT,
			mtimeFT:   nowFT,
			atimeFT:   nowFT,
		}
		metaItems[ms.recNum] = it
		if ms.recNum != ntfsRootRecordNum {
			rootItems = append(rootItems, it)
		}
	}
	for _, name := range nw.root.order {
		rootItems = append(rootItems, nw.root.children[name].indexItem)
	}
	slices.SortFunc(rootItems, func(a, b *ntfsIndexItem) int {
		return compareUTF16Upcase(a.nameU16, b.nameU16)
	})

	// 4. Plan directory $I30 B-trees (Root #5 and all user directories #24+).
	dirFixedOverhead := func(nameU16Len int) int {
		fnBodyLen := 66 + nameU16Len*2
		return 56 + 96 + (24 + align8(fnBodyLen)) + 8
	}
	// Reserve 64B ($INDEX_ROOT hdr), 24B (End-with-VCN), 72+16B ($INDEX_ALLOCATION), 72+16B (worst-case $BITMAP).
	calcDirBudgets := func(nameU16Len int) (inlineBudget, spillBudget int) {
		fixed := dirFixedOverhead(nameU16Len)
		inlineBudget = ntfsMFTRecSize - fixed - 64
		spillBudget = max(0, inlineBudget-24-(72+ntfsMaxNonResRunReserve)-(72+ntfsMaxNonResRunReserve))
		return inlineBudget, spillBudget
	}

	rootInlineBudget, rootSpillBudget := calcDirBudgets(1)
	nw.root.btree = buildDirectoryBTree(rootItems, rootInlineBudget, rootSpillBudget, dirFixedOverhead(1))
	for _, d := range allUserDirs {
		items := make([]*ntfsIndexItem, 0, len(d.order))
		for _, name := range d.order {
			items = append(items, d.children[name].indexItem)
		}
		inB, spB := calcDirBudgets(len(d.nameU16))
		d.btree = buildDirectoryBTree(items, inB, spB, dirFixedOverhead(len(d.nameU16)))
	}

	var dirIndxAndBitmapClusters uint64
	dirIndxAndBitmapClusters += uint64(len(nw.root.btree.blocks)) + nw.root.btree.bitmapClusters
	for _, d := range allUserDirs {
		dirIndxAndBitmapClusters += uint64(len(d.btree.blocks)) + d.btree.bitmapClusters
	}

	var userDataClusters uint64
	for _, fn := range nw.fileOrder {
		if !fn.superseded && !fn.isResident && fn.size > 0 {
			userDataClusters += fn.fileClusters
		}
	}

	// 5. Solve MFT size, $MFT $BITMAP residency, and $Bitmap size via fixed-point iteration.
	minRecords := uint64(ntfsFirstUserRecord + len(allUserNodes))
	mftClusters := (minRecords*ntfsMFTRecSize + ntfsClusterSize - 1) / ntfsClusterSize
	totalMFTRecords := mftClusters * ntfsRecordsPerCluster
	mftBitmapBytes := max(8, ((int(totalMFTRecords)+7)/8+7)&^7)
	// MFT #0 fixed: 56 hdr + 96 $STD_INFO + 104 $FILE_NAME("$MFT") + 80 $DATA + 8 end = 344 -> 680B left, 656B value.
	mftBitmapNonRes := mftBitmapBytes > (ntfsMFTRecSize - 344 - 24)
	var mftBitmapClusters uint64
	if mftBitmapNonRes {
		mftBitmapClusters = uint64((mftBitmapBytes + ntfsClusterSize - 1) / ntfsClusterSize)
	}

	const mftLCN uint64 = 2
	mftMirrLCN := mftLCN + mftClusters
	logLCN := mftMirrLCN + 1
	attrDefLCN := logLCN + 1
	upCaseLCN := attrDefLCN + 1
	const upCaseClusters uint64 = 32
	mftBitmapLCN := upCaseLCN + upCaseClusters
	bitmapLCN := mftBitmapLCN + mftBitmapClusters

	bitmapClusters := uint64(1)
	var usedClusters, totalClusters uint64
	var bitmapRealBytes uint64
	for {
		usedClusters = 2 + mftClusters + 1 + 1 + 1 + upCaseClusters + mftBitmapClusters + bitmapClusters + dirIndxAndBitmapClusters + userDataClusters
		totalClusters = usedClusters + ntfsSlackClusters
		bitmapRealBytes = ((totalClusters+7)/8 + 7) &^ 7
		need := (bitmapRealBytes + ntfsClusterSize - 1) / ntfsClusterSize
		if need <= bitmapClusters {
			break
		}
		bitmapClusters = need
	}

	// 6. Assign exact LCNs to all directory INDX/bitmap extents and non-resident user files.
	nextLCN := bitmapLCN + bitmapClusters
	assignDirLCNs := func(bt *ntfsDirBTree) {
		if len(bt.blocks) > 0 {
			bt.indxLCN = nextLCN
			nextLCN += uint64(len(bt.blocks))
			if bt.bitmapNonRes {
				bt.bitmapLCN = nextLCN
				nextLCN += bt.bitmapClusters
			}
		}
	}
	assignDirLCNs(&nw.root.btree)
	for _, d := range allUserDirs {
		assignDirLCNs(&d.btree)
	}
	for _, fn := range nw.fileOrder {
		if !fn.superseded && !fn.isResident && fn.size > 0 {
			fn.dataLCN = nextLCN
			nextLCN += fn.fileClusters
		}
	}

	// 7. Populate exact metafile sizes on #0..#11 items (updates both MFT and Root $I30 entries).
	metaItems[0].realSize = mftClusters * ntfsClusterSize
	metaItems[0].allocSize = mftClusters * ntfsClusterSize
	metaItems[1].realSize = ntfsClusterSize
	metaItems[1].allocSize = ntfsClusterSize
	metaItems[2].realSize = ntfsClusterSize
	metaItems[2].allocSize = ntfsClusterSize
	metaItems[4].realSize = 16 * 160
	metaItems[4].allocSize = ntfsClusterSize
	metaItems[6].realSize = bitmapRealBytes
	metaItems[6].allocSize = bitmapClusters * ntfsClusterSize
	metaItems[7].realSize = 2 * ntfsClusterSize
	metaItems[7].allocSize = 2 * ntfsClusterSize
	metaItems[10].realSize = uint64(len(ntfsUpcaseBytes))
	metaItems[10].allocSize = upCaseClusters * ntfsClusterSize
	metaItems[5].ctimeFT, metaItems[5].mtimeFT, metaItems[5].atimeFT = rootFT, rootFT, rootFT

	// Build Boot Sector & Backup Boot Sector.
	totalSectors := totalClusters*ntfsSPC + (ntfsSPC - 1)
	volSerial := uint64(nw.now.UnixNano()) ^ 0x4e54465350563331
	if volSerial == 0 {
		volSerial = 0x4e54465350563331
	}
	bootSec := buildNTFSBootSector(totalSectors, mftLCN, mftMirrLCN, volSerial)

	// 8. Stream volume sequentially:
	// [0..1] $Boot (8192B)
	if _, err := nw.out.Write(bootSec[:]); err != nil {
		return err
	}
	if err := writeNTFSZeros(nw.out, 2*ntfsClusterSize-ntfsSectorSize); err != nil {
		return err
	}

	// [2..2+mftClusters-1] $MFT (streamed 4 records per 4096B cluster; cluster 0 saved for $MFTMirr).
	var mftMirrBuf [ntfsClusterSize]byte
	var mftClusterBuf [ntfsClusterSize]byte
	var residentScratch [ntfsResidentMaxBytes]byte

	mftBitmapData := make([]byte, mftBitmapBytes)
	for r := 0; r < 12; r++ {
		mftBitmapData[r/8] |= 1 << (r % 8)
	}
	for r := ntfsFirstUserRecord; r < ntfsFirstUserRecord+len(allUserNodes); r++ {
		mftBitmapData[r/8] |= 1 << (r % 8)
	}

	volLabelU16 := truncateUTF16Units(utf16.Encode([]rune(nw.comment)), 127)

	buildMetaRecord := func(recNum uint64, rec []byte) {
		it := metaItems[recNum]
		stdFlags := it.fnFlags &^ ntfsFileNameDirFlag
		if recNum == 5 || recNum == 11 {
			stdFlags |= ntfsFileAttrDirectory
		}
		var attrs [][]byte
		attrs = append(attrs, buildNTFSStdInfoAttr(0, it.ctimeFT, it.mtimeFT, it.atimeFT, stdFlags))
		attrs = append(attrs, buildNTFSFileNameAttr(1, it))

		switch recNum {
		case 0: // $MFT
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, mftLCN, mftClusters, it.realSize, it.allocSize))
			if mftBitmapNonRes {
				attrs = append(attrs, buildNTFSNonResAttr(3, ntfsAttrBitmap, nil, mftBitmapLCN, mftBitmapClusters, uint64(len(mftBitmapData)), mftBitmapClusters*ntfsClusterSize))
			} else {
				attrs = append(attrs, buildNTFSResAttr(3, ntfsAttrBitmap, nil, mftBitmapData, 0))
			}
		case 1: // $MFTMirr
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, mftMirrLCN, 1, ntfsClusterSize, ntfsClusterSize))
		case 2: // $LogFile
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, logLCN, 1, ntfsClusterSize, ntfsClusterSize))
		case 3: // $Volume
			attrs = append(attrs, buildNTFSResAttr(2, ntfsAttrVolName, nil, utf16WordsToLE(volLabelU16), 0))
			var volInfo [12]byte
			volInfo[8] = 3 // NTFS 3.1
			volInfo[9] = 1
			attrs = append(attrs, buildNTFSResAttr(3, ntfsAttrVolInfo, nil, volInfo[:], 0))
		case 4: // $AttrDef
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, attrDefLCN, 1, it.realSize, ntfsClusterSize))
		case 5: // Root directory "."
			attrs = append(attrs, buildNTFSIndexAttrs(2, &nw.root.btree)...)
		case 6: // $Bitmap
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, bitmapLCN, bitmapClusters, bitmapRealBytes, bitmapClusters*ntfsClusterSize))
		case 7: // $Boot
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, 0, 2, 2*ntfsClusterSize, 2*ntfsClusterSize))
		case 8: // $BadClus
			attrs = append(attrs, buildNTFSResAttr(2, ntfsAttrData, nil, nil, 0))
			attrs = append(attrs, buildNTFSSparseDataAttr(3, ntfsBadNameU16, totalClusters, totalClusters*ntfsClusterSize))
		case 9: // $Secure
			attrs = append(attrs, buildNTFSResAttr(2, ntfsAttrData, ntfsSDSNameU16, nil, 0))
			attrs = append(attrs, buildNTFSResAttr(3, ntfsAttrIndexRoot, ntfsSDHNameU16, buildEmptyIndexRootBody(0, 0), 0))
			attrs = append(attrs, buildNTFSResAttr(4, ntfsAttrIndexRoot, ntfsSIINameU16, buildEmptyIndexRootBody(0, 0), 0))
		case 10: // $UpCase
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, upCaseLCN, upCaseClusters, it.realSize, it.allocSize))
		case 11: // $Extend
			attrs = append(attrs, buildNTFSResAttr(2, ntfsAttrIndexRoot, ntfsI30NameU16, buildEmptyIndexRootBody(ntfsAttrFileName, 1), 0))
		}
		flags := ntfsMFTFlagInUse
		if recNum == 5 || recNum == 11 {
			flags |= ntfsMFTFlagDir
		}
		assembleMFTRecord(rec, recNum, flags, attrs)
	}

	buildUserRecord := func(n *ntfsNode, rec []byte) error {
		it := n.indexItem
		stdFlags := it.fnFlags &^ ntfsFileNameDirFlag
		if n.isDir {
			stdFlags |= ntfsFileAttrDirectory
		}
		var attrs [][]byte
		attrs = append(attrs, buildNTFSStdInfoAttr(0, it.ctimeFT, it.mtimeFT, it.atimeFT, stdFlags))
		attrs = append(attrs, buildNTFSFileNameAttr(1, it))
		flags := ntfsMFTFlagInUse
		if n.isDir {
			flags |= ntfsMFTFlagDir
			attrs = append(attrs, buildNTFSIndexAttrs(2, &n.btree)...)
		} else if n.isResident {
			var payload []byte
			if n.size > 0 {
				payload = residentScratch[:n.size]
				if err := nw.spool.readAt(payload, n.spoolOff); err != nil {
					return err
				}
			}
			attrs = append(attrs, buildNTFSResAttr(2, ntfsAttrData, nil, payload, 0))
		} else {
			attrs = append(attrs, buildNTFSNonResAttr(2, ntfsAttrData, nil, n.dataLCN, n.fileClusters, uint64(n.size), n.allocSize))
		}
		assembleMFTRecord(rec, n.recNum, flags, attrs)
		return nil
	}

	for clus := uint64(0); clus < mftClusters; clus++ {
		if err := nw.ctx.Err(); err != nil {
			return err
		}
		clear(mftClusterBuf[:])
		for slot := uint64(0); slot < ntfsRecordsPerCluster; slot++ {
			recNum := clus*ntfsRecordsPerCluster + slot
			rec := mftClusterBuf[slot*ntfsMFTRecSize : (slot+1)*ntfsMFTRecSize]
			switch {
			case recNum < 12:
				buildMetaRecord(recNum, rec)
			case recNum >= ntfsFirstUserRecord && int(recNum-ntfsFirstUserRecord) < len(allUserNodes):
				if err := buildUserRecord(allUserNodes[recNum-ntfsFirstUserRecord], rec); err != nil {
					return err
				}
			default:
				assembleMFTRecord(rec, recNum, 0, nil)
			}
		}
		if clus == 0 {
			copy(mftMirrBuf[:], mftClusterBuf[:])
		}
		if _, err := nw.out.Write(mftClusterBuf[:]); err != nil {
			return err
		}
	}

	// $MFTMirr (1 cluster)
	if _, err := nw.out.Write(mftMirrBuf[:]); err != nil {
		return err
	}
	// $LogFile (1 cluster of 0xFF)
	if _, err := nw.out.Write(ntfsFFCluster[:]); err != nil {
		return err
	}
	// $AttrDef (1 cluster)
	if _, err := nw.out.Write(ntfsAttrDefCluster[:]); err != nil {
		return err
	}
	// $UpCase (32 clusters = 128 KiB)
	if _, err := nw.out.Write(ntfsUpcaseBytes[:]); err != nil {
		return err
	}
	// Non-resident $MFT $BITMAP (if needed)
	if mftBitmapNonRes {
		if _, err := nw.out.Write(mftBitmapData); err != nil {
			return err
		}
		pad := int64(mftBitmapClusters)*ntfsClusterSize - int64(len(mftBitmapData))
		if err := writeNTFSZeros(nw.out, pad); err != nil {
			return err
		}
	}

	// $Bitmap (bitmapClusters clusters)
	bitmapBuf := make([]byte, int(bitmapClusters)*ntfsClusterSize)
	for c := uint64(0); c < usedClusters; c++ {
		bitmapBuf[c/8] |= 1 << (c % 8)
	}
	for c := totalClusters; c < bitmapRealBytes*8; c++ {
		bitmapBuf[c/8] |= 1 << (c % 8)
	}
	if _, err := nw.out.Write(bitmapBuf); err != nil {
		return err
	}

	// Directory $INDEX_ALLOCATION INDX blocks + non-resident $I30 $BITMAP clusters.
	var indxBuf [ntfsIndexBlockSize]byte
	writeDirINDXBlocks := func(bt *ntfsDirBTree) error {
		if len(bt.blocks) == 0 {
			return nil
		}
		for i := range bt.blocks {
			if err := nw.ctx.Err(); err != nil {
				return err
			}
			renderINDXBlock(indxBuf[:], &bt.blocks[i])
			if _, err := nw.out.Write(indxBuf[:]); err != nil {
				return err
			}
		}
		if bt.bitmapNonRes {
			dirBM := make([]byte, int(bt.bitmapClusters)*ntfsClusterSize)
			for i := 0; i < len(bt.blocks); i++ {
				dirBM[i/8] |= 1 << (i % 8)
			}
			if _, err := nw.out.Write(dirBM); err != nil {
				return err
			}
		}
		return nil
	}
	if err := writeDirINDXBlocks(&nw.root.btree); err != nil {
		return err
	}
	for _, d := range allUserDirs {
		if err := writeDirINDXBlocks(&d.btree); err != nil {
			return err
		}
	}

	// Non-resident user file data clusters streamed from spool in order.
	cur, err := nw.spool.openCursor()
	if err != nil {
		return err
	}
	defer cur.close()
	for _, fn := range nw.fileOrder {
		if err := nw.ctx.Err(); err != nil {
			return err
		}
		if fn.superseded || fn.isResident || fn.size <= 0 {
			if err := cur.skip(fn.size); err != nil {
				return err
			}
			continue
		}
		if err := cur.copyTo(nw.out, fn.size); err != nil {
			return err
		}
		rem := (ntfsClusterSize - (fn.size % ntfsClusterSize)) % ntfsClusterSize
		if err := writeNTFSZeros(nw.out, rem); err != nil {
			return err
		}
	}

	// Free slack clusters + 7 zero sectors + final Backup Boot Sector.
	if err := writeNTFSZeros(nw.out, ntfsSlackClusters*ntfsClusterSize+(ntfsSPC-1)*ntfsSectorSize); err != nil {
		return err
	}
	_, err = nw.out.Write(bootSec[:])
	return err
}

func buildNTFSBootSector(totalSectors, mftLCN, mftMirrLCN, volSerial uint64) [ntfsSectorSize]byte {
	var b [ntfsSectorSize]byte
	b[0], b[1], b[2] = 0xeb, 0x52, 0x90
	copy(b[3:11], "NTFS    ")
	binary.LittleEndian.PutUint16(b[11:13], ntfsSectorSize)
	b[13] = ntfsSPC
	b[21] = 0xf8
	binary.LittleEndian.PutUint16(b[24:26], 63)
	binary.LittleEndian.PutUint16(b[26:28], 255)
	binary.LittleEndian.PutUint32(b[36:40], 0x00800080)
	binary.LittleEndian.PutUint64(b[40:48], totalSectors)
	binary.LittleEndian.PutUint64(b[48:56], mftLCN)
	binary.LittleEndian.PutUint64(b[56:64], mftMirrLCN)
	b[64] = ntfsClustersPerMFT
	b[68] = ntfsClustersPerIndex
	binary.LittleEndian.PutUint64(b[72:80], volSerial)
	b[510], b[511] = 0x55, 0xaa
	return b
}

func mftFileRef(recNum uint64) uint64 {
	return (uint64(1) << 48) | (recNum & 0x0000ffffffffffff)
}

func timeToFiletime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	sec := t.Unix() + filetimeEpochDiff
	if sec < 0 {
		return 0
	}
	return uint64(sec)*10_000_000 + uint64(t.Nanosecond()/100)
}

func align8(n int) int {
	return (n + 7) &^ 7
}

func truncateUTF16Units(u []uint16, maxUnits int) []uint16 {
	if len(u) <= maxUnits {
		return u
	}
	u = u[:maxUnits]
	if maxUnits > 0 {
		last := u[maxUnits-1]
		if last >= 0xd800 && last <= 0xdbff {
			u = u[:maxUnits-1]
		}
	}
	return u
}

func utf16WordsToLE(u []uint16) []byte {
	if len(u) == 0 {
		return nil
	}
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], c)
	}
	return out
}

func compareUTF16Upcase(a, b []uint16) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		ua := ntfsUpcaseMap[a[i]]
		ub := ntfsUpcaseMap[b[i]]
		if ua != ub {
			return cmp.Compare(ua, ub)
		}
	}
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return cmp.Compare(a[i], b[i])
		}
	}
	return 0
}

func writeNTFSZeros(w io.Writer, n int64) error {
	for n > 0 {
		chunk := min(n, int64(len(ntfsZeroBuf)))
		if _, err := w.Write(ntfsZeroBuf[:chunk]); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

func applyWriteUSAFixup(buf []byte, usaOff int, usn uint16) {
	if usn == 0 {
		usn = 1
	}
	numSectors := len(buf) / ntfsSectorSize
	binary.LittleEndian.PutUint16(buf[usaOff:usaOff+2], usn)
	for i := 1; i <= numSectors; i++ {
		secEnd := i * ntfsSectorSize
		copy(buf[usaOff+i*2:usaOff+i*2+2], buf[secEnd-2:secEnd])
		binary.LittleEndian.PutUint16(buf[secEnd-2:secEnd], usn)
	}
}

func assembleMFTRecord(rec []byte, recNum uint64, flags uint16, attrs [][]byte) {
	clear(rec)
	copy(rec[0:4], "FILE")
	binary.LittleEndian.PutUint16(rec[4:6], 48)
	binary.LittleEndian.PutUint16(rec[6:8], 3) // 1 USN + 2 sector fixups
	binary.LittleEndian.PutUint16(rec[16:18], 1)
	if flags&ntfsMFTFlagInUse != 0 {
		binary.LittleEndian.PutUint16(rec[18:20], 1)
	}
	binary.LittleEndian.PutUint16(rec[20:22], 56)
	binary.LittleEndian.PutUint16(rec[22:24], flags)
	binary.LittleEndian.PutUint32(rec[28:32], ntfsMFTRecSize)
	binary.LittleEndian.PutUint16(rec[40:42], uint16(len(attrs)))
	binary.LittleEndian.PutUint32(rec[44:48], uint32(recNum))

	pos := 56
	for _, a := range attrs {
		copy(rec[pos:], a)
		pos += len(a)
	}
	binary.LittleEndian.PutUint32(rec[pos:pos+4], ntfsAttrEnd)
	usedSize := uint32(align8(pos + 4))
	binary.LittleEndian.PutUint32(rec[24:28], usedSize)

	usn := uint16((recNum % 0xfffe) + 1)
	applyWriteUSAFixup(rec, 48, usn)
}

func buildNTFSResAttr(attrID uint16, aType uint32, nameU16 []uint16, body []byte, indexed byte) []byte {
	nameOff := 0
	if len(nameU16) > 0 {
		nameOff = 24
	}
	valOff := align8(24 + len(nameU16)*2)
	aLen := align8(valOff + len(body))
	buf := make([]byte, aLen)
	binary.LittleEndian.PutUint32(buf[0:4], aType)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(aLen))
	buf[8] = 0
	buf[9] = byte(len(nameU16))
	binary.LittleEndian.PutUint16(buf[10:12], uint16(nameOff))
	binary.LittleEndian.PutUint16(buf[14:16], attrID)
	binary.LittleEndian.PutUint32(buf[16:20], uint32(len(body)))
	binary.LittleEndian.PutUint16(buf[20:22], uint16(valOff))
	buf[22] = indexed
	for i, c := range nameU16 {
		binary.LittleEndian.PutUint16(buf[24+i*2:24+i*2+2], c)
	}
	copy(buf[valOff:], body)
	return buf
}

func buildNTFSNonResAttr(attrID uint16, aType uint32, nameU16 []uint16, startLCN, clusterCount, realSize, allocSize uint64) []byte {
	runList := encodeContiguousDataRun(startLCN, clusterCount)
	return buildNTFSNonResRawAttr(attrID, aType, nameU16, clusterCount, realSize, allocSize, realSize, runList)
}

func buildNTFSSparseDataAttr(attrID uint16, nameU16 []uint16, clusterCount, realSize uint64) []byte {
	runList := encodeSparseDataRun(clusterCount)
	return buildNTFSNonResRawAttr(attrID, ntfsAttrData, nameU16, clusterCount, realSize, 0, 0, runList)
}

func buildNTFSNonResRawAttr(attrID uint16, aType uint32, nameU16 []uint16, clusterCount, realSize, allocSize, initSize uint64, runList []byte) []byte {
	nameOff := 0
	if len(nameU16) > 0 {
		nameOff = 64
	}
	runsOff := align8(64 + len(nameU16)*2)
	aLen := align8(runsOff + len(runList))
	buf := make([]byte, aLen)
	binary.LittleEndian.PutUint32(buf[0:4], aType)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(aLen))
	buf[8] = 1
	buf[9] = byte(len(nameU16))
	binary.LittleEndian.PutUint16(buf[10:12], uint16(nameOff))
	binary.LittleEndian.PutUint16(buf[14:16], attrID)
	binary.LittleEndian.PutUint64(buf[16:24], 0)
	if clusterCount > 0 {
		binary.LittleEndian.PutUint64(buf[24:32], clusterCount-1)
	}
	binary.LittleEndian.PutUint16(buf[32:34], uint16(runsOff))
	binary.LittleEndian.PutUint64(buf[40:48], allocSize)
	binary.LittleEndian.PutUint64(buf[48:56], realSize)
	binary.LittleEndian.PutUint64(buf[56:64], initSize)
	for i, c := range nameU16 {
		binary.LittleEndian.PutUint16(buf[64+i*2:64+i*2+2], c)
	}
	copy(buf[runsOff:], runList)
	return buf
}

func encodeContiguousDataRun(startLCN, clusterCount uint64) []byte {
	if clusterCount == 0 {
		return []byte{0x00}
	}
	lenSz := unsignedByteLen(clusterCount)
	offSz := signedByteLen(int64(startLCN))
	out := make([]byte, 1+lenSz+offSz+1)
	out[0] = byte((offSz << 4) | lenSz)
	for i := range lenSz {
		out[1+i] = byte(clusterCount >> (uint(i) * 8))
	}
	uDelta := startLCN
	for i := range offSz {
		out[1+lenSz+i] = byte(uDelta >> (uint(i) * 8))
	}
	out[1+lenSz+offSz] = 0x00
	return out
}

func encodeSparseDataRun(clusterCount uint64) []byte {
	if clusterCount == 0 {
		return []byte{0x00}
	}
	lenSz := unsignedByteLen(clusterCount)
	out := make([]byte, 1+lenSz+1)
	out[0] = byte(lenSz)
	for i := range lenSz {
		out[1+i] = byte(clusterCount >> (uint(i) * 8))
	}
	out[1+lenSz] = 0x00
	return out
}

func unsignedByteLen(v uint64) int {
	n := 1
	for v >= (uint64(1) << (uint(n) * 8)) {
		if n == 8 {
			break
		}
		n++
	}
	return n
}

func signedByteLen(v int64) int {
	for n := 1; n < 8; n++ {
		shift := uint(n*8 - 1)
		minV := -(int64(1) << shift)
		maxV := (int64(1) << shift) - 1
		if v >= minV && v <= maxV {
			return n
		}
	}
	return 8
}

func buildNTFSStdInfoAttr(attrID uint16, ctimeFT, mtimeFT, atimeFT uint64, dosFlags uint32) []byte {
	var body [72]byte
	binary.LittleEndian.PutUint64(body[0:8], ctimeFT)
	binary.LittleEndian.PutUint64(body[8:16], mtimeFT)
	binary.LittleEndian.PutUint64(body[16:24], mtimeFT)
	binary.LittleEndian.PutUint64(body[24:32], atimeFT)
	binary.LittleEndian.PutUint32(body[32:36], dosFlags)
	return buildNTFSResAttr(attrID, ntfsAttrStdInfo, nil, body[:], 0)
}

func buildNTFSFileNameBody(it *ntfsIndexItem) []byte {
	body := make([]byte, 66+len(it.nameU16)*2)
	binary.LittleEndian.PutUint64(body[0:8], it.parentRef)
	binary.LittleEndian.PutUint64(body[8:16], it.ctimeFT)
	binary.LittleEndian.PutUint64(body[16:24], it.mtimeFT)
	binary.LittleEndian.PutUint64(body[24:32], it.mtimeFT)
	binary.LittleEndian.PutUint64(body[32:40], it.atimeFT)
	binary.LittleEndian.PutUint64(body[40:48], it.allocSize)
	binary.LittleEndian.PutUint64(body[48:56], it.realSize)
	binary.LittleEndian.PutUint32(body[56:60], it.fnFlags)
	body[64] = byte(len(it.nameU16))
	body[65] = it.nameNS
	for i, c := range it.nameU16 {
		binary.LittleEndian.PutUint16(body[66+i*2:66+i*2+2], c)
	}
	return body
}

func buildNTFSFileNameAttr(attrID uint16, it *ntfsIndexItem) []byte {
	return buildNTFSResAttr(attrID, ntfsAttrFileName, nil, buildNTFSFileNameBody(it), 1)
}

func leafIndexEntrySize(nameU16Len int) int {
	return align8(16 + 66 + nameU16Len*2)
}

func internalIndexEntrySize(nameU16Len int) int {
	return leafIndexEntrySize(nameU16Len) + 8
}

func buildDirectoryBTree(items []*ntfsIndexItem, rootInlineBudget, rootSpillBudget, fixedOverhead int) ntfsDirBTree {
	inlineBytes := 16
	for _, it := range items {
		inlineBytes += leafIndexEntrySize(len(it.nameU16))
	}
	if inlineBytes <= rootInlineBudget {
		refs := make([]ntfsBTreeEntryRef, len(items))
		for i, it := range items {
			refs[i] = ntfsBTreeEntryRef{item: it, childVCN: -1}
		}
		return ntfsDirBTree{
			isLarge:     false,
			rootEntries: refs,
			rootEndVCN:  -1,
		}
	}

	// Spilled directory: partition sorted items into 4096B INDX leaf blocks and multi-level B-tree nodes.
	const (
		indxUsableEntries = ntfsIndexBlockSize - 64 - 8 // leave [4088:4096] clear of entry bytes before USA
		leafBudget        = indxUsableEntries - 16      // 4008B
		internalBudget    = indxUsableEntries - 24      // 4000B
	)

	var blocks []ntfsINDXBlockPlan
	var leafVCNs []int64
	var seps []*ntfsIndexItem

	start := 0
	for start < len(items) {
		remBytes := 0
		for i := start; i < len(items); i++ {
			remBytes += leafIndexEntrySize(len(items[i].nameU16))
		}
		if remBytes <= leafBudget {
			refs := make([]ntfsBTreeEntryRef, len(items)-start)
			for i := start; i < len(items); i++ {
				refs[i-start] = ntfsBTreeEntryRef{item: items[i], childVCN: -1}
			}
			vcn := uint64(len(blocks))
			blocks = append(blocks, ntfsINDXBlockPlan{
				vcn:         vcn,
				isInternal:  false,
				entries:     refs,
				endChildVCN: -1,
			})
			leafVCNs = append(leafVCNs, int64(vcn))
			break
		}

		used := 0
		end := start
		for end <= len(items)-2 {
			sz := leafIndexEntrySize(len(items[end].nameU16))
			if used+sz > leafBudget && end > start {
				break
			}
			used += sz
			end++
		}
		refs := make([]ntfsBTreeEntryRef, end-start)
		for i := start; i < end; i++ {
			refs[i-start] = ntfsBTreeEntryRef{item: items[i], childVCN: -1}
		}
		vcn := uint64(len(blocks))
		blocks = append(blocks, ntfsINDXBlockPlan{
			vcn:         vcn,
			isInternal:  false,
			entries:     refs,
			endChildVCN: -1,
		})
		leafVCNs = append(leafVCNs, int64(vcn))
		seps = append(seps, items[end])
		start = end + 1
	}

	levelChildren := leafVCNs
	levelSeps := seps
	for {
		need := 0
		for _, s := range levelSeps {
			need += internalIndexEntrySize(len(s.nameU16))
		}
		if need <= rootSpillBudget {
			rootRefs := make([]ntfsBTreeEntryRef, len(levelSeps))
			for i, s := range levelSeps {
				rootRefs[i] = ntfsBTreeEntryRef{item: s, childVCN: levelChildren[i]}
			}
			bt := ntfsDirBTree{
				isLarge:     true,
				rootEntries: rootRefs,
				rootEndVCN:  levelChildren[len(levelChildren)-1],
				blocks:      blocks,
			}
			bt.bitmapBytes = max(8, ((len(blocks)+7)/8+7)&^7)
			// Check whether $I30 $BITMAP fits resident alongside $INDEX_ROOT and $INDEX_ALLOCATION.
			usedMFT := fixedOverhead + 32 + 32 + need + 24 + (72 + ntfsMaxNonResRunReserve)
			if usedMFT+32+bt.bitmapBytes > ntfsMFTRecSize {
				bt.bitmapNonRes = true
				bt.bitmapClusters = uint64((bt.bitmapBytes + ntfsClusterSize - 1) / ntfsClusterSize)
			}
			return bt
		}

		// Group levelSeps into internal INDX blocks.
		var nextChildren []int64
		var nextSeps []*ntfsIndexItem
		if need <= internalBudget {
			refs := make([]ntfsBTreeEntryRef, len(levelSeps))
			for i, s := range levelSeps {
				refs[i] = ntfsBTreeEntryRef{item: s, childVCN: levelChildren[i]}
			}
			vcn := uint64(len(blocks))
			blocks = append(blocks, ntfsINDXBlockPlan{
				vcn:         vcn,
				isInternal:  true,
				entries:     refs,
				endChildVCN: levelChildren[len(levelChildren)-1],
			})
			nextChildren = append(nextChildren, int64(vcn))
		} else {
			sIdx := 0
			for sIdx < len(levelSeps) {
				rem := 0
				for i := sIdx; i < len(levelSeps); i++ {
					rem += internalIndexEntrySize(len(levelSeps[i].nameU16))
				}
				if rem <= internalBudget {
					refs := make([]ntfsBTreeEntryRef, len(levelSeps)-sIdx)
					for i := sIdx; i < len(levelSeps); i++ {
						refs[i-sIdx] = ntfsBTreeEntryRef{item: levelSeps[i], childVCN: levelChildren[i]}
					}
					vcn := uint64(len(blocks))
					blocks = append(blocks, ntfsINDXBlockPlan{
						vcn:         vcn,
						isInternal:  true,
						entries:     refs,
						endChildVCN: levelChildren[len(levelChildren)-1],
					})
					nextChildren = append(nextChildren, int64(vcn))
					break
				}

				used := 0
				end := sIdx
				for end <= len(levelSeps)-2 {
					sz := internalIndexEntrySize(len(levelSeps[end].nameU16))
					if used+sz > internalBudget && end > sIdx {
						break
					}
					used += sz
					end++
				}
				refs := make([]ntfsBTreeEntryRef, end-sIdx)
				for i := sIdx; i < end; i++ {
					refs[i-sIdx] = ntfsBTreeEntryRef{item: levelSeps[i], childVCN: levelChildren[i]}
				}
				vcn := uint64(len(blocks))
				blocks = append(blocks, ntfsINDXBlockPlan{
					vcn:         vcn,
					isInternal:  true,
					entries:     refs,
					endChildVCN: levelChildren[end],
				})
				nextChildren = append(nextChildren, int64(vcn))
				nextSeps = append(nextSeps, levelSeps[end])
				sIdx = end + 1
			}
		}
		levelChildren = nextChildren
		levelSeps = nextSeps
	}
}

func serializeIndexEntries(entries []ntfsBTreeEntryRef, endChildVCN int64) []byte {
	total := 16
	if endChildVCN >= 0 {
		total = 24
	}
	for _, ref := range entries {
		if ref.childVCN >= 0 {
			total += internalIndexEntrySize(len(ref.item.nameU16))
		} else {
			total += leafIndexEntrySize(len(ref.item.nameU16))
		}
	}
	buf := make([]byte, total)
	pos := 0
	for _, ref := range entries {
		fnBody := buildNTFSFileNameBody(ref.item)
		eLen := leafIndexEntrySize(len(ref.item.nameU16))
		var eFlags uint16
		if ref.childVCN >= 0 {
			eLen += 8
			eFlags |= ntfsIndexEntryNode
		}
		ent := buf[pos : pos+eLen]
		binary.LittleEndian.PutUint64(ent[0:8], ref.item.fileRef)
		binary.LittleEndian.PutUint16(ent[8:10], uint16(eLen))
		binary.LittleEndian.PutUint16(ent[10:12], uint16(len(fnBody)))
		binary.LittleEndian.PutUint16(ent[12:14], eFlags)
		copy(ent[16:], fnBody)
		if ref.childVCN >= 0 {
			binary.LittleEndian.PutUint64(ent[eLen-8:eLen], uint64(ref.childVCN))
		}
		pos += eLen
	}
	endEnt := buf[pos:]
	eFlags := ntfsIndexEntryEnd
	if endChildVCN >= 0 {
		eFlags |= ntfsIndexEntryNode
		binary.LittleEndian.PutUint16(endEnt[8:10], 24)
		binary.LittleEndian.PutUint16(endEnt[12:14], eFlags)
		binary.LittleEndian.PutUint64(endEnt[16:24], uint64(endChildVCN))
	} else {
		binary.LittleEndian.PutUint16(endEnt[8:10], 16)
		binary.LittleEndian.PutUint16(endEnt[12:14], eFlags)
	}
	return buf
}

func buildEmptyIndexRootBody(indexedType, collation uint32) []byte {
	body := make([]byte, 32+16)
	binary.LittleEndian.PutUint32(body[0:4], indexedType)
	binary.LittleEndian.PutUint32(body[4:8], collation)
	binary.LittleEndian.PutUint32(body[8:12], ntfsIndexBlockSize)
	body[12] = ntfsClustersPerIndex
	binary.LittleEndian.PutUint32(body[16:20], 16)
	binary.LittleEndian.PutUint32(body[20:24], 32)
	binary.LittleEndian.PutUint32(body[24:28], 32)
	body[28] = 0
	binary.LittleEndian.PutUint16(body[32+8:32+10], 16)
	binary.LittleEndian.PutUint16(body[32+12:32+14], ntfsIndexEntryEnd)
	return body
}

func buildNTFSIndexAttrs(firstAttrID uint16, bt *ntfsDirBTree) [][]byte {
	entriesBytes := serializeIndexEntries(bt.rootEntries, bt.rootEndVCN)
	irBody := make([]byte, 32+len(entriesBytes))
	binary.LittleEndian.PutUint32(irBody[0:4], ntfsAttrFileName)
	binary.LittleEndian.PutUint32(irBody[4:8], 1) // COLLATION_FILE_NAME
	binary.LittleEndian.PutUint32(irBody[8:12], ntfsIndexBlockSize)
	irBody[12] = ntfsClustersPerIndex
	binary.LittleEndian.PutUint32(irBody[16:20], 16)
	binary.LittleEndian.PutUint32(irBody[20:24], uint32(16+len(entriesBytes)))
	binary.LittleEndian.PutUint32(irBody[24:28], uint32(16+len(entriesBytes)))
	if bt.isLarge {
		irBody[28] = 1
	}
	copy(irBody[32:], entriesBytes)

	out := [][]byte{buildNTFSResAttr(firstAttrID, ntfsAttrIndexRoot, ntfsI30NameU16, irBody, 0)}
	if !bt.isLarge {
		return out
	}

	indxClusters := uint64(len(bt.blocks))
	indxBytes := indxClusters * ntfsIndexBlockSize
	out = append(out, buildNTFSNonResAttr(firstAttrID+1, ntfsAttrIndexAlloc, ntfsI30NameU16, bt.indxLCN, indxClusters, indxBytes, indxBytes))

	if bt.bitmapNonRes {
		out = append(out, buildNTFSNonResAttr(firstAttrID+2, ntfsAttrBitmap, ntfsI30NameU16, bt.bitmapLCN, bt.bitmapClusters, uint64(bt.bitmapBytes), bt.bitmapClusters*ntfsClusterSize))
	} else {
		bm := make([]byte, bt.bitmapBytes)
		for i := 0; i < len(bt.blocks); i++ {
			bm[i/8] |= 1 << (i % 8)
		}
		out = append(out, buildNTFSResAttr(firstAttrID+2, ntfsAttrBitmap, ntfsI30NameU16, bm, 0))
	}
	return out
}

func renderINDXBlock(buf []byte, plan *ntfsINDXBlockPlan) {
	clear(buf)
	copy(buf[0:4], "INDX")
	binary.LittleEndian.PutUint16(buf[4:6], 40) // USA offset
	binary.LittleEndian.PutUint16(buf[6:8], 9)  // 1 USN + 8 sector fixups (4096 / 512)
	binary.LittleEndian.PutUint64(buf[16:24], plan.vcn)

	entriesBytes := serializeIndexEntries(plan.entries, plan.endChildVCN)
	const entriesOffFromNodeHdr = 64 - 24
	binary.LittleEndian.PutUint32(buf[24:28], entriesOffFromNodeHdr)
	binary.LittleEndian.PutUint32(buf[28:32], uint32(entriesOffFromNodeHdr+len(entriesBytes)))
	binary.LittleEndian.PutUint32(buf[32:36], ntfsIndexBlockSize-24)
	if plan.isInternal {
		buf[36] = 1
	}
	copy(buf[64:], entriesBytes)

	usn := uint16((plan.vcn % 0xfffe) + 1)
	applyWriteUSAFixup(buf, 40, usn)
}
