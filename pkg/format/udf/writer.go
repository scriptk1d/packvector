// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package udf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	udfInlineMaxBytes   = 2048 - 176 // 1872 bytes fit inline inside a Tag 261 File Entry sector
	udfMaxLongADLen     = 0x3ffff800 // largest sector-aligned extent length (< 1 GiB)
	udfHybridSpoolLimit = 16 << 20
	udfMVDSLBA          = 32
	udfRVDSLBA          = 48
	udfVDSSectors       = 16
	udfLVIDLBA          = 64
	udfAVDP1LBA         = 256
	udfPartStartLBA     = 257

	tagLogicalVolInteg uint16 = 9
)

func newUDFWriter(ctx context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("udf: output writer is nil")
	}
	return &udfWriter{
		ctx: ctx,
		out: w,
		now: time.Now().UTC(),
		root: &udfNode{
			isDir:    true,
			mode:     fs.ModeDir | 0o755,
			children: make(map[string]*udfNode),
		},
	}, nil
}

const udfSpoolSlabSize = 512 << 10

var (
	udfSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, udfSpoolSlabSize)
			return &b
		},
	}
	udfFIDBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, 8<<10)
			return &b
		},
	}
	udfZeroSector [udfSectorSize]byte
	udfZeroChunk  [32 * udfSectorSize]byte
	udfCRCTable   = buildUDFCRCTable()
)

func buildUDFCRCTable() [256]uint16 {
	var tbl [256]uint16
	for i := range 256 {
		crc := uint16(i) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
		tbl[i] = crc
	}
	return tbl
}

type udfSpool struct {
	slabs    [udfHybridSpoolLimit / udfSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	spilled  bool
	size     int64
}

func (s *udfSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-udf-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(udfSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		udfSlabPool.Put(s.slabs[i])
		s.slabs[i] = nil
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *udfSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > udfHybridSpoolLimit {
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
		slabIdx := int(s.size / udfSpoolSlabSize)
		slabOff := int(s.size % udfSpoolSlabSize)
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
			ptr = udfSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

func (s *udfSpool) copyRangeDirect(dst io.Writer, off, length int64) error {
	if length <= 0 {
		return nil
	}
	cur := off
	rem := length
	for rem > 0 {
		slabIdx := int(cur / udfSpoolSlabSize)
		slabOff := int(cur % udfSpoolSlabSize)
		take := int(min(rem, int64(udfSpoolSlabSize-slabOff)))
		if _, err := dst.Write((*s.slabs[slabIdx])[slabOff : slabOff+take]); err != nil {
			return err
		}
		cur += int64(take)
		rem -= int64(take)
	}
	return nil
}

func (s *udfSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			udfSlabPool.Put(s.slabs[i])
			s.slabs[i] = nil
		}
	}
	s.numSlabs = 0
	s.spilled = false
	s.size = 0
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type udfNode struct {
	name       string
	isDir      bool
	isSymlink  bool
	mode       fs.FileMode
	uid        int
	gid        int
	modTime    time.Time
	linkTarget string
	inline     []byte
	size       int64
	superseded bool
	children   map[string]*udfNode
	order      []string
	parent     *udfNode

	uniqueID   uint64
	feLBA      uint32 // partition-relative LBA of File Entry (Tag 261)
	dataLBA    uint32 // partition-relative LBA of external data/FID blocks (when not inline)
	dataBlocks uint32
	fidLen     int
	extAlloc   []byte // Tag 258 continuation extent blocks if >116 long_ads
	extLBA     uint32
}

type udfWriter struct {
	ctx       context.Context
	out       io.Writer
	comment   string
	now       time.Time
	spool     udfSpool
	root      *udfNode
	fileOrder []*udfNode // external (>1872B) regular file payloads stored sequentially in spool
	mu        sync.Mutex
	closed    bool
	active    bool
}

func (uw *udfWriter) SetComment(comment string) error {
	uw.mu.Lock()
	uw.comment = strings.TrimSpace(comment)
	uw.mu.Unlock()
	return nil
}

func (uw *udfWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) *udfNode {
	parts := strings.Split(cleanPath, "/")
	cur := uw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			node = &udfNode{
				name:     seg,
				isDir:    !last || isDir,
				mode:     fs.ModeDir | 0o755,
				modTime:  hdr.ModTime,
				children: make(map[string]*udfNode),
				parent:   cur,
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		} else if last && !isDir && !node.isDir {
			node.superseded = true
			newNode := &udfNode{
				name:     seg,
				children: make(map[string]*udfNode),
				parent:   cur,
			}
			cur.children[seg] = newNode
			node = newNode
		}
		if last {
			node.isDir = isDir
			node.isSymlink = !isDir && hdr.Mode&fs.ModeSymlink != 0
			node.mode = hdr.Mode
			if node.mode == 0 {
				if isDir {
					node.mode = fs.ModeDir | 0o755
				} else if node.isSymlink {
					node.mode = fs.ModeSymlink | 0o777
				} else {
					node.mode = 0o644
				}
			} else if node.isSymlink && node.mode.Perm() == 0 {
				node.mode |= 0o777
			}
			node.uid = hdr.UID
			node.gid = hdr.GID
			node.modTime = hdr.ModTime
			node.linkTarget = hdr.LinkTarget
		}
		cur = node
	}
	return cur
}

func (uw *udfWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/")
	isSym := hdr.Mode&fs.ModeSymlink != 0
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return udfNoopCloser{}, nil
	}

	uw.mu.Lock()
	defer uw.mu.Unlock()
	if uw.closed {
		return nil, errors.New("udf: writer is closed")
	}
	if isDir || isSym {
		node := uw.ensureNodeLocked(cleanPath, isDir, hdr)
		if isSym {
			symBytes := encodeUDFSymlinkPath(hdr.LinkTarget)
			node.inline = symBytes
			node.size = int64(len(symBytes))
			if len(symBytes) > udfInlineMaxBytes {
				// Spill unusually long symlink payloads to external spool.
				if _, err := uw.spool.Write(symBytes); err != nil {
					return nil, err
				}
				node.inline = nil
				uw.fileOrder = append(uw.fileOrder, node)
			}
		}
		return udfNoopCloser{}, nil
	}
	if uw.active {
		return nil, errors.New("udf: concurrent CreateEntry streams are not supported")
	}
	uw.active = true
	return &udfEntryWriter{
		uw:        uw,
		cleanPath: cleanPath,
		hdr:       hdr,
	}, nil
}

type udfNoopCloser struct{}

func (udfNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (udfNoopCloser) Close() error                { return nil }

type udfEntryWriter struct {
	uw        *udfWriter
	cleanPath string
	hdr       vfs.EntryHeader
	head      [udfInlineMaxBytes]byte
	headLen   int
	spilled   bool
	written   int64
	closed    bool
}

func (ew *udfEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("udf: write to closed entry")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !ew.spilled {
		if ew.headLen+len(p) <= udfInlineMaxBytes {
			copy(ew.head[ew.headLen:], p)
			ew.headLen += len(p)
			ew.written += int64(len(p))
			return len(p), nil
		}
		if ew.headLen > 0 {
			if _, err := ew.uw.spool.Write(ew.head[:ew.headLen]); err != nil {
				return 0, err
			}
		}
		ew.spilled = true
	}
	n, err := ew.uw.spool.Write(p)
	ew.written += int64(n)
	return n, err
}

func (ew *udfEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	ew.uw.mu.Lock()
	defer ew.uw.mu.Unlock()
	ew.uw.active = false
	if ew.uw.closed {
		return errors.New("udf: writer is closed")
	}
	node := ew.uw.ensureNodeLocked(ew.cleanPath, false, ew.hdr)
	node.size = ew.written
	if !ew.spilled {
		if ew.headLen > 0 {
			node.inline = slices.Clone(ew.head[:ew.headLen])
		}
	} else {
		ew.uw.fileOrder = append(ew.uw.fileOrder, node)
	}
	return nil
}

func (uw *udfWriter) Close() error {
	uw.mu.Lock()
	if uw.closed {
		uw.mu.Unlock()
		return nil
	}
	if uw.active {
		uw.mu.Unlock()
		return errors.New("udf: cannot close while an entry stream is open")
	}
	uw.closed = true
	uw.mu.Unlock()
	defer uw.spool.cleanup()

	if err := uw.ctx.Err(); err != nil {
		return err
	}

	uw.root.isDir = true
	uw.root.mode = fs.ModeDir | 0o755
	uw.root.modTime = uw.now
	uw.root.parent = uw.root
	uw.root.uniqueID = 0

	// Collect all nodes in deterministic BFS order and assign UniqueIDs (>= 16 for non-root).
	var allDirs []*udfNode
	var allFiles []*udfNode
	nextUID := uint64(16)
	queue := []*udfNode{uw.root}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		slices.Sort(d.order)
		allDirs = append(allDirs, d)
		for _, name := range d.order {
			ch := d.children[name]
			ch.uniqueID = nextUID
			nextUID++
			if ch.isDir {
				queue = append(queue, ch)
			} else {
				allFiles = append(allFiles, ch)
			}
		}
	}

	// Assign partition-relative LBAs inside Partition 0:
	// LBA 0: File Set Descriptor (FSD)
	// LBA 1..: Directory FEs
	// Next: Out-of-line Directory FID blocks (for directories exceeding 1872B inline limit)
	// Next: File & Symlink FEs
	// Next: Any Tag 258 continuation extent blocks
	// Next: External file/symlink payload blocks in fileOrder
	curPartLBA := uint32(1)
	for _, d := range allDirs {
		d.feLBA = curPartLBA
		curPartLBA++
	}
	for _, d := range allDirs {
		d.fidLen = estimateUDFFIDStreamLen(d)
		if d.fidLen > udfInlineMaxBytes {
			d.dataLBA = curPartLBA
			d.dataBlocks = uint32((d.fidLen + int(udfSectorSize) - 1) / int(udfSectorSize))
			curPartLBA += d.dataBlocks
		}
	}
	for _, f := range allFiles {
		f.feLBA = curPartLBA
		curPartLBA++
	}
	// Reserve any Tag 258 AllocExtentDesc blocks needed for files with > 117 extents.
	for _, fn := range uw.fileOrder {
		if fn.superseded || fn.size <= 0 {
			continue
		}
		fn.dataBlocks = uint32((fn.size + udfSectorSize - 1) / udfSectorSize)
		numAD := countLongADs(fn.size)
		if numAD > 117 {
			// 116 extents fit in FE + 1 continuation; each AllocExtentDesc sector holds up to 126 long_ads + 1 continuation.
			remAD := numAD - 116
			contBlocks := (remAD + 125) / 126
			fn.extLBA = curPartLBA
			curPartLBA += uint32(contBlocks)
		}
	}
	for _, fn := range uw.fileOrder {
		if fn.superseded || fn.size <= 0 {
			continue
		}
		fn.dataLBA = curPartLBA
		curPartLBA += fn.dataBlocks
	}
	partLen := curPartLBA
	totalSectors := udfPartStartLBA + partLen + 1 // +1 for trailing AVDP at last LBA

	volLabel := uw.comment
	if volLabel == "" {
		volLabel = "PACKVECTOR_UDF"
	}

	// 1. Write System Area (0..15), VRS (16..18), zero pad (19..31).
	if err := writeUDFZeroSectors(uw.out, 16); err != nil {
		return err
	}
	var secBuf [udfSectorSize]byte
	if err := writeUDFVRS(uw.out, secBuf[:]); err != nil {
		return err
	}
	if err := writeUDFZeroSectors(uw.out, 32-19); err != nil {
		return err
	}

	// 2. Write Main VDS (32..47), Reserve VDS (48..63), LVID+TD (64..65), pad (66..255), AVDP1 (256).
	vdsBuf := vfs.GetSmallBuf() // 32 KiB == udfVDSSectors * udfSectorSize
	buildUDFVDSInto(vdsBuf, udfMVDSLBA, volLabel, partLen, uw.now)
	if _, err := uw.out.Write(vdsBuf); err != nil {
		vfs.PutSmallBuf(vdsBuf)
		return err
	}
	buildUDFVDSInto(vdsBuf, udfRVDSLBA, volLabel, partLen, uw.now)
	if _, err := uw.out.Write(vdsBuf); err != nil {
		vfs.PutSmallBuf(vdsBuf)
		return err
	}
	vfs.PutSmallBuf(vdsBuf)

	buildUDFLVIDInto(secBuf[:], udfLVIDLBA, partLen, uint32(len(allFiles)), uint32(len(allDirs)), nextUID, uw.now)
	if _, err := uw.out.Write(secBuf[:]); err != nil {
		return err
	}
	clear(secBuf[:])
	stampUDFDescriptor(secBuf[:], tagTerminatingDesc, udfLVIDLBA+1, 512)
	if _, err := uw.out.Write(secBuf[:]); err != nil {
		return err
	}
	if err := writeUDFZeroSectors(uw.out, udfAVDP1LBA-(udfLVIDLBA+2)); err != nil {
		return err
	}
	buildUDFAVDPInto(secBuf[:], udfAVDP1LBA, udfMVDSLBA, udfRVDSLBA)
	if _, err := uw.out.Write(secBuf[:]); err != nil {
		return err
	}

	// 3. Write Partition 0: FSD (LBA 0).
	buildUDFFSDInto(secBuf[:], volLabel, uw.root.feLBA, uw.now)
	if _, err := uw.out.Write(secBuf[:]); err != nil {
		return err
	}

	// 4. Write Directory FEs.
	for _, d := range allDirs {
		uw.buildUDFFileEntryInto(secBuf[:], d)
		if _, err := uw.out.Write(secBuf[:]); err != nil {
			return err
		}
	}

	// 5. Write out-of-line Directory FID blocks using a pooled temporary buffer.
	fidBufPtr := udfFIDBufPool.Get().(*[]byte)
	defer func() {
		if cap(*fidBufPtr) <= udfHybridSpoolLimit {
			*fidBufPtr = (*fidBufPtr)[:0]
			udfFIDBufPool.Put(fidBufPtr)
		}
	}()
	for _, d := range allDirs {
		if d.dataBlocks == 0 {
			continue
		}
		*fidBufPtr = appendUDFFIDStream((*fidBufPtr)[:0], d)
		if err := writeUDFPaddedBlock(uw.out, *fidBufPtr, int(d.dataBlocks)*int(udfSectorSize)); err != nil {
			return err
		}
	}

	// 6. Write File & Symlink FEs.
	for _, f := range allFiles {
		uw.buildUDFFileEntryInto(secBuf[:], f)
		if _, err := uw.out.Write(secBuf[:]); err != nil {
			return err
		}
	}

	// 7. Write any Tag 258 continuation extent blocks.
	for _, fn := range uw.fileOrder {
		if !fn.superseded && len(fn.extAlloc) > 0 {
			if _, err := uw.out.Write(fn.extAlloc); err != nil {
				return err
			}
		}
	}

	// 8. Stream external file/symlink payloads from spool, padding each to 2048B sector boundary.
	if !uw.spool.spilled {
		var curOff int64
		for _, fn := range uw.fileOrder {
			if fn.superseded {
				curOff += fn.size
				continue
			}
			if fn.size <= 0 {
				continue
			}
			if err := uw.spool.copyRangeDirect(uw.out, curOff, fn.size); err != nil {
				return err
			}
			curOff += fn.size
			if rem := int(fn.size % udfSectorSize); rem != 0 {
				if _, err := uw.out.Write(udfZeroSector[:int(udfSectorSize)-rem]); err != nil {
					return err
				}
			}
		}
	} else {
		if _, err := uw.spool.tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		copyBuf := vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(copyBuf)
		for _, fn := range uw.fileOrder {
			if fn.superseded {
				if fn.size > 0 {
					if _, err := uw.spool.tmp.Seek(fn.size, io.SeekCurrent); err != nil {
						return err
					}
				}
				continue
			}
			if fn.size <= 0 {
				continue
			}
			rem := fn.size
			for rem > 0 {
				want := int(min(rem, int64(len(copyBuf))))
				n, rErr := uw.spool.tmp.Read(copyBuf[:want])
				if n > 0 {
					if _, wErr := uw.out.Write(copyBuf[:n]); wErr != nil {
						return wErr
					}
					rem -= int64(n)
				}
				if rErr != nil {
					if rErr == io.EOF && rem == 0 {
						break
					}
					if rErr == io.EOF {
						return io.ErrUnexpectedEOF
					}
					return rErr
				}
			}
			if remPad := int(fn.size % udfSectorSize); remPad != 0 {
				if _, err := uw.out.Write(udfZeroSector[:int(udfSectorSize)-remPad]); err != nil {
					return err
				}
			}
		}
	}

	// 9. Write trailing AVDP at totalSectors - 1.
	buildUDFAVDPInto(secBuf[:], totalSectors-1, udfMVDSLBA, udfRVDSLBA)
	_, err := uw.out.Write(secBuf[:])
	return err
}

func writeUDFVRS(w io.Writer, sec []byte) error {
	for _, id := range []string{"BEA01", "NSR02", "TEA01"} {
		clear(sec)
		sec[0] = 0
		copy(sec[1:6], id)
		sec[6] = 1
		if _, err := w.Write(sec); err != nil {
			return err
		}
	}
	return nil
}

func buildUDFVDSInto(vds []byte, baseLBA uint32, volLabel string, partLen uint32, now time.Time) {
	clear(vds)
	var ts [12]byte
	encodeUDFTimestampInto(ts[:], now)

	// Sector +0: Primary Volume Descriptor (Tag 1)
	pvd := vds[0*udfSectorSize : 1*udfSectorSize]
	binary.LittleEndian.PutUint32(pvd[16:20], 1) // VDSN
	binary.LittleEndian.PutUint32(pvd[20:24], 0) // PrimaryVDN
	putUDFDString(pvd[24:56], volLabel)
	binary.LittleEndian.PutUint16(pvd[56:58], 1)
	binary.LittleEndian.PutUint16(pvd[58:60], 1)
	binary.LittleEndian.PutUint16(pvd[60:62], 2)
	binary.LittleEndian.PutUint16(pvd[62:64], 3)
	binary.LittleEndian.PutUint32(pvd[64:68], 1)
	binary.LittleEndian.PutUint32(pvd[68:72], 1)
	putUDFDString(pvd[72:200], "PACKVECTOR_UDF_SET")
	putUDFCharspecCS0(pvd[200:264])
	putUDFCharspecCS0(pvd[264:328])
	putUDFRegID(pvd[344:376], "*PackVector UDF", [8]byte{0x02, 0x05})
	copy(pvd[376:388], ts[:])
	putUDFRegID(pvd[388:420], "*PackVector UDF", [8]byte{0x02, 0x05})
	binary.LittleEndian.PutUint16(pvd[488:490], 1)
	stampUDFDescriptor(pvd, tagPrimaryVolDesc, baseLBA+0, 512)

	// Sector +1: Implementation Use Volume Descriptor (Tag 4)
	iuvd := vds[1*udfSectorSize : 2*udfSectorSize]
	binary.LittleEndian.PutUint32(iuvd[16:20], 2)
	putUDFRegID(iuvd[20:52], "*UDF LV Info", [8]byte{0x02, 0x01, 0x02, 0x05})
	putUDFCharspecCS0(iuvd[52:116])
	putUDFDString(iuvd[116:244], volLabel)
	putUDFRegID(iuvd[352:384], "*PackVector UDF", [8]byte{0x02, 0x05})
	stampUDFDescriptor(iuvd, tagImplUseVolDesc, baseLBA+1, 512)

	// Sector +2: Partition Descriptor (Tag 5)
	pd := vds[2*udfSectorSize : 3*udfSectorSize]
	binary.LittleEndian.PutUint32(pd[16:20], 3)
	binary.LittleEndian.PutUint16(pd[20:22], 1) // PartitionFlags: allocated
	binary.LittleEndian.PutUint16(pd[22:24], 0) // PartitionNumber: 0
	putUDFRegID(pd[24:56], "+NSR02", [8]byte{})
	binary.LittleEndian.PutUint32(pd[184:188], 1) // AccessType: 1 (Read-Only)
	binary.LittleEndian.PutUint32(pd[188:192], udfPartStartLBA)
	binary.LittleEndian.PutUint32(pd[192:196], partLen)
	putUDFRegID(pd[196:228], "*PackVector UDF", [8]byte{0x02, 0x05})
	stampUDFDescriptor(pd, tagPartitionDesc, baseLBA+2, 512)

	// Sector +3: Logical Volume Descriptor (Tag 6)
	lvd := vds[3*udfSectorSize : 4*udfSectorSize]
	binary.LittleEndian.PutUint32(lvd[16:20], 4)
	putUDFCharspecCS0(lvd[20:84])
	putUDFDString(lvd[84:212], volLabel)
	binary.LittleEndian.PutUint32(lvd[212:216], uint32(udfSectorSize))
	putUDFRegID(lvd[216:248], "*OSTA UDF Compliant", [8]byte{0x02, 0x01, 0x00})
	// Root FSD long_ad (Partition LBA 0, PartRef 0, len 2048)
	binary.LittleEndian.PutUint32(lvd[248:252], uint32(udfSectorSize))
	binary.LittleEndian.PutUint32(lvd[252:256], 0)
	binary.LittleEndian.PutUint16(lvd[256:258], 0)
	binary.LittleEndian.PutUint32(lvd[264:268], 6) // MapTableLength
	binary.LittleEndian.PutUint32(lvd[268:272], 1) // NumPartitionMaps
	putUDFRegID(lvd[272:304], "*PackVector UDF", [8]byte{0x02, 0x05})
	binary.LittleEndian.PutUint32(lvd[432:436], 2*uint32(udfSectorSize)) // IntegritySequenceExtent len
	binary.LittleEndian.PutUint32(lvd[436:440], udfLVIDLBA)              // IntegritySequenceExtent loc
	lvd[440] = 1                                                         // Type 1 Partition Map
	lvd[441] = 6
	binary.LittleEndian.PutUint16(lvd[442:444], 1) // VolumeSequenceNumber
	binary.LittleEndian.PutUint16(lvd[444:446], 0) // PartitionNumber
	stampUDFDescriptor(lvd, tagLogicalVolDesc, baseLBA+3, 446)

	// Sector +4: Unallocated Space Descriptor (Tag 7)
	usd := vds[4*udfSectorSize : 5*udfSectorSize]
	binary.LittleEndian.PutUint32(usd[16:20], 5)
	binary.LittleEndian.PutUint32(usd[20:24], 0)
	stampUDFDescriptor(usd, tagUnallocSpaceDesc, baseLBA+4, 24)

	// Sector +5: Terminating Descriptor (Tag 8)
	td := vds[5*udfSectorSize : 6*udfSectorSize]
	stampUDFDescriptor(td, tagTerminatingDesc, baseLBA+5, 512)
}

func buildUDFLVIDInto(sec []byte, lba, partLen, numFiles, numDirs uint32, nextUID uint64, now time.Time) {
	clear(sec)
	encodeUDFTimestampInto(sec[16:28], now)
	binary.LittleEndian.PutUint32(sec[28:32], 1) // Close Integrity
	binary.LittleEndian.PutUint64(sec[40:48], nextUID)
	binary.LittleEndian.PutUint32(sec[72:76], 1)  // NumberOfPartitions
	binary.LittleEndian.PutUint32(sec[76:80], 46) // LengthOfImplementationUse
	binary.LittleEndian.PutUint32(sec[80:84], 0)  // FreeSpaceTable
	binary.LittleEndian.PutUint32(sec[84:88], partLen)
	putUDFRegID(sec[88:120], "*PackVector UDF", [8]byte{0x02, 0x05})
	binary.LittleEndian.PutUint32(sec[120:124], numFiles)
	binary.LittleEndian.PutUint32(sec[124:128], numDirs)
	binary.LittleEndian.PutUint16(sec[128:130], 0x0102)
	binary.LittleEndian.PutUint16(sec[130:132], 0x0102)
	binary.LittleEndian.PutUint16(sec[132:134], 0x0102)
	stampUDFDescriptor(sec, tagLogicalVolInteg, lba, 134)
}

func buildUDFAVDPInto(sec []byte, lba, mvdsLBA, rvdsLBA uint32) {
	clear(sec)
	binary.LittleEndian.PutUint32(sec[16:20], udfVDSSectors*uint32(udfSectorSize))
	binary.LittleEndian.PutUint32(sec[20:24], mvdsLBA)
	binary.LittleEndian.PutUint32(sec[24:28], udfVDSSectors*uint32(udfSectorSize))
	binary.LittleEndian.PutUint32(sec[28:32], rvdsLBA)
	stampUDFDescriptor(sec, tagAnchorVolDescPtr, lba, 512)
}

func buildUDFFSDInto(sec []byte, volLabel string, rootFELBA uint32, now time.Time) {
	clear(sec)
	encodeUDFTimestampInto(sec[16:28], now)
	binary.LittleEndian.PutUint16(sec[28:30], 3)
	binary.LittleEndian.PutUint16(sec[30:32], 3)
	binary.LittleEndian.PutUint32(sec[32:36], 1)
	binary.LittleEndian.PutUint32(sec[36:40], 1)
	putUDFCharspecCS0(sec[48:112])
	putUDFDString(sec[112:240], volLabel)
	putUDFCharspecCS0(sec[240:304])
	putUDFDString(sec[304:336], "PACKVECTOR_FS")
	binary.LittleEndian.PutUint32(sec[400:404], uint32(udfSectorSize))
	binary.LittleEndian.PutUint32(sec[404:408], rootFELBA)
	binary.LittleEndian.PutUint16(sec[408:410], 0)
	putUDFRegID(sec[416:448], "*OSTA UDF Compliant", [8]byte{0x02, 0x01, 0x00})
	stampUDFDescriptor(sec, tagFileSetDesc, 0, 512)
}

func ostaCS0Len(s string, maxBytes int) int {
	if s == "" || maxBytes <= 0 {
		return 0
	}
	allLatin1 := true
	runeCount := 0
	for _, r := range s {
		runeCount++
		if r > 0xff {
			allLatin1 = false
			break
		}
	}
	if allLatin1 {
		return min(1+runeCount, maxBytes)
	}
	u16Len := 0
	for _, r := range s {
		if r >= 0x10000 {
			u16Len += 2
		} else {
			u16Len++
		}
	}
	maxUnits := (maxBytes - 1) / 2
	if u16Len > maxUnits {
		u16Len = maxUnits
	}
	return 1 + u16Len*2
}

func estimateUDFFIDStreamLen(d *udfNode) int {
	total := 40 // parent ".." FID (38 + 0 + 0, padded to 4-byte boundary = 40)
	for _, name := range d.order {
		encLen := ostaCS0Len(name, 255)
		total += (38 + encLen + 3) &^ 3
	}
	return total
}

func appendUDFFIDStream(dst []byte, d *udfNode) []byte {
	need := d.fidLen
	if need <= 0 {
		need = estimateUDFFIDStreamLen(d)
	}
	start := len(dst)
	if cap(dst) < start+need {
		grown := make([]byte, start, start+need)
		copy(grown, dst)
		dst = grown
	}

	baseLBA := d.feLBA
	if d.dataBlocks > 0 {
		baseLBA = d.dataLBA
	}

	var nameBuf [256]byte
	// Parent ".." FID (chars = 0x0A: Directory | Parent, L_FI = 0).
	parent := d.parent
	if parent == nil {
		parent = d
	}
	parentTagLBA := baseLBA + uint32((len(dst)-start)/int(udfSectorSize))
	dst = appendUDFFID(dst, 0x0a, nil, parent.feLBA, uint32(udfSectorSize), parent.uniqueID, parentTagLBA)

	for _, name := range d.order {
		ch := d.children[name]
		chars := byte(0x00)
		if ch.isDir {
			chars = 0x02
		}
		enc := encodeOSTACS0Into(nameBuf[:0], name, 255)
		tagLBA := baseLBA + uint32((len(dst)-start)/int(udfSectorSize))
		dst = appendUDFFID(dst, chars, enc, ch.feLBA, uint32(udfSectorSize), ch.uniqueID, tagLBA)
	}
	return dst
}

func appendUDFFID(dst []byte, chars byte, nameEnc []byte, icbLBA, icbLen uint32, childUID uint64, tagLBA uint32) []byte {
	recLen := (38 + len(nameEnc) + 3) &^ 3
	off := len(dst)
	if cap(dst) < off+recLen {
		grown := make([]byte, off, max(off+recLen, cap(dst)*2))
		copy(grown, dst)
		dst = grown
	}
	dst = dst[:off+recLen]
	b := dst[off : off+recLen]
	clear(b)
	binary.LittleEndian.PutUint16(b[16:18], 1) // FileVersionNumber = 1
	b[18] = chars
	b[19] = byte(len(nameEnc))
	binary.LittleEndian.PutUint32(b[20:24], icbLen)
	binary.LittleEndian.PutUint32(b[24:28], icbLBA)
	binary.LittleEndian.PutUint16(b[28:30], 0) // PartRef = 0
	binary.LittleEndian.PutUint32(b[32:36], uint32(childUID))
	copy(b[38:], nameEnc)
	stampUDFDescriptor(b, tagFileIdentifier, tagLBA, recLen)
	return dst
}

func (uw *udfWriter) buildUDFFileEntryInto(sec []byte, n *udfNode) {
	clear(sec)
	binary.LittleEndian.PutUint16(sec[20:22], 4) // StrategyType = 4
	binary.LittleEndian.PutUint16(sec[24:26], 1) // MaximumNumberOfEntries = 1

	var fileType uint8 = icbFileTypeFile
	linkCnt := uint16(1)
	if n.isDir {
		fileType = icbFileTypeDir
		childDirs := 0
		for _, name := range n.order {
			if n.children[name].isDir {
				childDirs++
			}
		}
		if n == uw.root {
			linkCnt = uint16(2 + childDirs)
		} else {
			linkCnt = uint16(1 + childDirs)
		}
	} else if n.isSymlink {
		fileType = icbFileTypeSymlink
	}
	sec[27] = fileType

	binary.LittleEndian.PutUint32(sec[36:40], uint32(n.uid))
	binary.LittleEndian.PutUint32(sec[40:44], uint32(n.gid))
	binary.LittleEndian.PutUint32(sec[44:48], encodeUDFPerms(n.mode))
	binary.LittleEndian.PutUint16(sec[48:50], linkCnt)

	mt := n.modTime
	if mt.IsZero() {
		mt = uw.now
	}
	encodeUDFTimestampInto(sec[72:84], mt)
	copy(sec[84:96], sec[72:84])
	copy(sec[96:108], sec[72:84])
	binary.LittleEndian.PutUint32(sec[108:112], 1) // Checkpoint
	putUDFRegID(sec[128:160], "*PackVector UDF", [8]byte{0x02, 0x05})
	binary.LittleEndian.PutUint64(sec[160:168], n.uniqueID)

	var allocMode uint16
	var lAD uint32
	var infoLen uint64
	var blocksRec uint64

	if n.isDir {
		infoLen = uint64(n.fidLen)
		if n.fidLen <= udfInlineMaxBytes {
			allocMode = 3
			lAD = uint32(n.fidLen)
			_ = appendUDFFIDStream(sec[176:176], n)
		} else {
			allocMode = 1
			blocksRec = uint64(n.dataBlocks)
			lAD = uint32(writeLongADsInto(sec[176:], n.dataLBA, infoLen))
		}
	} else if n.size == 0 {
		allocMode = 3
		infoLen = 0
		lAD = 0
	} else if n.inline != nil {
		allocMode = 3
		infoLen = uint64(len(n.inline))
		lAD = uint32(len(n.inline))
		copy(sec[176:], n.inline)
	} else {
		allocMode = 1
		infoLen = uint64(n.size)
		blocksRec = uint64(n.dataBlocks)
		if countLongADs(n.size) <= 117 {
			lAD = uint32(writeLongADsInto(sec[176:], n.dataLBA, infoLen))
		} else {
			inlineAD, contBlocks := buildLongADsWithContinuation(n.dataLBA, infoLen, n.extLBA)
			n.extAlloc = contBlocks
			lAD = uint32(len(inlineAD))
			copy(sec[176:], inlineAD)
		}
	}

	icbFlags := allocMode
	if n.mode&fs.ModeSetuid != 0 {
		icbFlags |= 0x0200
	}
	if n.mode&fs.ModeSetgid != 0 {
		icbFlags |= 0x0400
	}
	if n.mode&fs.ModeSticky != 0 {
		icbFlags |= 0x0800
	}
	binary.LittleEndian.PutUint16(sec[34:36], icbFlags)
	binary.LittleEndian.PutUint64(sec[56:64], infoLen)
	binary.LittleEndian.PutUint64(sec[64:72], blocksRec)
	binary.LittleEndian.PutUint32(sec[172:176], lAD)
	stampUDFDescriptor(sec, tagFileEntry, n.feLBA, 176+int(lAD))
}

func countLongADs(totalLen int64) int {
	if totalLen <= 0 {
		return 0
	}
	return int((totalLen + udfMaxLongADLen - 1) / udfMaxLongADLen)
}

func writeLongADsInto(dst []byte, startLBA uint32, totalLen uint64) int {
	rem := totalLen
	curLBA := startLBA
	off := 0
	for rem > 0 {
		chunk := min(rem, uint64(udfMaxLongADLen))
		binary.LittleEndian.PutUint32(dst[off:off+4], uint32(chunk))
		binary.LittleEndian.PutUint32(dst[off+4:off+8], curLBA)
		binary.LittleEndian.PutUint16(dst[off+8:off+10], 0)
		clear(dst[off+10 : off+16])
		curLBA += uint32((chunk + uint64(udfSectorSize) - 1) / uint64(udfSectorSize))
		rem -= chunk
		off += 16
	}
	return off
}

func buildLongADsWithContinuation(startLBA uint32, totalLen uint64, contStartLBA uint32) (inlineAD []byte, contBlocks []byte) {
	type adSpec struct {
		length uint32
		lba    uint32
	}
	var ads []adSpec
	rem := totalLen
	curLBA := startLBA
	for rem > 0 {
		chunk := min(rem, uint64(udfMaxLongADLen))
		ads = append(ads, adSpec{length: uint32(chunk), lba: curLBA})
		curLBA += uint32((chunk + uint64(udfSectorSize) - 1) / uint64(udfSectorSize))
		rem -= chunk
	}
	putAD := func(dst []byte, extLen, lba uint32) {
		binary.LittleEndian.PutUint32(dst[0:4], extLen)
		binary.LittleEndian.PutUint32(dst[4:8], lba)
		binary.LittleEndian.PutUint16(dst[8:10], 0)
	}
	if len(ads) <= 117 {
		inlineAD = make([]byte, len(ads)*16)
		for i, a := range ads {
			putAD(inlineAD[i*16:(i+1)*16], a.length, a.lba)
		}
		return inlineAD, nil
	}

	// Spill beyond 116 long_ads using Tag 258 Allocation Extent Descriptors.
	inlineAD = make([]byte, 117*16)
	for i := range 116 {
		putAD(inlineAD[i*16:(i+1)*16], ads[i].length, ads[i].lba)
	}
	putAD(inlineAD[116*16:117*16], (3<<30)|uint32(udfSectorSize), contStartLBA)

	rest := ads[116:]
	var cBuf bytes.Buffer
	prevLBA := uint32(0)
	curContLBA := contStartLBA
	for len(rest) > 0 {
		sec := make([]byte, udfSectorSize)
		take := min(len(rest), 126)
		hasMore := len(rest) > take
		adSlots := take
		if hasMore {
			adSlots++
		}
		dLen := uint32(adSlots * 16)
		binary.LittleEndian.PutUint32(sec[16:20], prevLBA)
		binary.LittleEndian.PutUint32(sec[20:24], dLen)
		for i := range take {
			putAD(sec[24+i*16:24+(i+1)*16], rest[i].length, rest[i].lba)
		}
		if hasMore {
			putAD(sec[24+take*16:24+(take+1)*16], (3<<30)|uint32(udfSectorSize), curContLBA+1)
		}
		stampUDFDescriptor(sec, tagAllocExtentDesc, curContLBA, 24+int(dLen))
		cBuf.Write(sec)
		prevLBA = curContLBA
		curContLBA++
		rest = rest[take:]
	}
	return inlineAD, cBuf.Bytes()
}

func encodeUDFPerms(mode fs.FileMode) uint32 {
	p := mode.Perm()
	var perms uint32
	if p&0o400 != 0 {
		perms |= 0x1000
	}
	if p&0o200 != 0 {
		perms |= 0x0800
	}
	if p&0o100 != 0 {
		perms |= 0x0400
	}
	if p&0o040 != 0 {
		perms |= 0x0080
	}
	if p&0o020 != 0 {
		perms |= 0x0040
	}
	if p&0o010 != 0 {
		perms |= 0x0020
	}
	if p&0o004 != 0 {
		perms |= 0x0004
	}
	if p&0o002 != 0 {
		perms |= 0x0002
	}
	if p&0o001 != 0 {
		perms |= 0x0001
	}
	return perms
}

func encodeUDFSymlinkPath(target string) []byte {
	var out bytes.Buffer
	if target == "/" {
		out.Write([]byte{2, 0, 0, 0})
		return out.Bytes()
	}
	parts := strings.Split(target, "/")
	var encBuf [256]byte
	for i, seg := range parts {
		switch {
		case i == 0 && seg == "":
			out.Write([]byte{2, 0, 0, 0})
		case seg == "":
			continue
		case seg == ".":
			out.Write([]byte{4, 0, 0, 0})
		case seg == "..":
			out.Write([]byte{3, 0, 0, 0})
		default:
			enc := encodeOSTACS0Into(encBuf[:0], seg, 255)
			out.Write([]byte{5, byte(len(enc)), 0, 0})
			out.Write(enc)
		}
	}
	return out.Bytes()
}

func encodeOSTACS0Into(dst []byte, s string, maxBytes int) []byte {
	if s == "" || maxBytes <= 0 {
		return dst[:0]
	}
	allLatin1 := true
	for _, r := range s {
		if r > 0xff {
			allLatin1 = false
			break
		}
	}
	if allLatin1 {
		out := dst[:0]
		out = append(out, 8)
		for _, r := range s {
			if len(out) >= maxBytes {
				break
			}
			out = append(out, byte(r))
		}
		return out
	}
	var u16Buf [128]uint16
	u16 := u16Buf[:0]
	for _, r := range s {
		u16 = utf16.AppendRune(u16, r)
	}
	maxUnits := (maxBytes - 1) / 2
	if len(u16) > maxUnits {
		u16 = u16[:maxUnits]
	}
	need := 1 + len(u16)*2
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	dst[0] = 16
	for i, v := range u16 {
		binary.BigEndian.PutUint16(dst[1+i*2:3+i*2], v)
	}
	return dst
}

func putUDFDString(dst []byte, s string) {
	if len(dst) == 0 || s == "" {
		return
	}
	var encBuf [256]byte
	enc := encodeOSTACS0Into(encBuf[:0], s, len(dst)-1)
	if len(enc) == 0 {
		return
	}
	copy(dst[:len(dst)-1], enc)
	dst[len(dst)-1] = byte(len(enc))
}

func putUDFCharspecCS0(dst []byte) {
	dst[0] = 0
	copy(dst[1:], "OSTA Compressed Unicode")
}

func putUDFRegID(dst []byte, id string, suffix [8]byte) {
	dst[0] = 0
	copy(dst[1:24], id)
	copy(dst[24:32], suffix[:])
}

func encodeUDFTimestampInto(b []byte, t time.Time) {
	if t.IsZero() {
		t = time.Unix(0, 0).UTC()
	} else {
		t = t.UTC()
	}
	clear(b[:12])
	binary.LittleEndian.PutUint16(b[0:2], 0x1000) // Type 1 (local/UTC), offset 0 min
	binary.LittleEndian.PutUint16(b[2:4], uint16(int16(t.Year())))
	b[4] = byte(t.Month())
	b[5] = byte(t.Day())
	b[6] = byte(t.Hour())
	b[7] = byte(t.Minute())
	b[8] = byte(t.Second())
}

func stampUDFDescriptor(desc []byte, tagID uint16, tagLoc uint32, totalDescLen int) {
	if totalDescLen < 16 {
		totalDescLen = 16
	}
	if totalDescLen > len(desc) {
		totalDescLen = len(desc)
	}
	crcLen := uint16(totalDescLen - 16)
	crc := udfCRCITU(desc[16:totalDescLen])
	binary.LittleEndian.PutUint16(desc[0:2], tagID)
	binary.LittleEndian.PutUint16(desc[2:4], 2) // ECMA-167 / UDF 1.02 DescriptorVersion = 2
	desc[5] = 0
	binary.LittleEndian.PutUint16(desc[6:8], 1) // TagSerialNumber = 1
	binary.LittleEndian.PutUint16(desc[8:10], crc)
	binary.LittleEndian.PutUint16(desc[10:12], crcLen)
	binary.LittleEndian.PutUint32(desc[12:16], tagLoc)
	var sum byte
	for i := 0; i < 16; i++ {
		if i == 4 {
			continue
		}
		sum += desc[i]
	}
	desc[4] = sum
}

func udfCRCITU(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc = udfCRCTable[byte(crc>>8)^b] ^ (crc << 8)
	}
	return crc
}

func writeUDFZeroSectors(w io.Writer, count int) error {
	if count <= 0 {
		return nil
	}
	for rem := count; rem > 0; {
		take := min(rem, 32)
		if _, err := w.Write(udfZeroChunk[:take*int(udfSectorSize)]); err != nil {
			return err
		}
		rem -= take
	}
	return nil
}

func writeUDFPaddedBlock(w io.Writer, b []byte, total int) error {
	if len(b) > total {
		b = b[:total]
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	rem := total - len(b)
	for rem > 0 {
		take := min(rem, len(udfZeroChunk))
		if _, err := w.Write(udfZeroChunk[:take]); err != nil {
			return err
		}
		rem -= take
	}
	return nil
}
