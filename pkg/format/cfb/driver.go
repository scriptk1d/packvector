// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package cfb implements a pure-Go random-access Microsoft Compound File Binary Format
// (OLE2 / CFBF) VFS container driver for .msi, .msp, .doc, .xls, .ppt, and .msg containers.
package cfb

import (
	"bytes"
	"context"
	"encoding/binary"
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
	cfbHeaderSize        = 512
	freeSect      uint32 = 0xffffffff
	endOfChain    uint32 = 0xfffffffe
	fatSect       uint32 = 0xfffffffd
	difatSect     uint32 = 0xfffffffc

	dirTypeUnknown uint8 = 0
	dirTypeStorage uint8 = 1
	dirTypeStream  uint8 = 2
	dirTypeRoot    uint8 = 5

	noStream uint32 = 0xffffffff

	maxChainSteps   = 1 << 20
	maxDirDepth     = 64
	maxEntriesLimit = 500_000
)

var cfbMagic = []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, YAML security auditing, and extraction for OLE2/CFBF containers.
type Driver struct{}

func (Driver) ID() string { return "cfb" }

func (Driver) Extensions() []string {
	return []string{".msi", ".msp", ".mst", ".doc", ".xls", ".ppt", ".msg", ".ole"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= cfbHeaderSize && bytes.Equal(p.Header[:8], cfbMagic) {
		return 100
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range []string{".msi", ".msp", ".msg"} {
		if strings.HasSuffix(lower, ext) {
			return 25
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "cfb",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newCFBWriter(ctx, w, opts)
}

type dirEntry struct {
	name       string
	objType    uint8
	leftID     uint32
	rightID    uint32
	childID    uint32
	modTime    time.Time
	startSect  uint32
	streamSize int64
}

type streamLoc struct {
	startSect uint32
	size      int64
	useMini   bool
}

type cfbReader struct {
	r            io.ReaderAt
	size         int64
	sectorSize   int64
	miniSectSize int64
	miniCutoff   int64
	fat          []uint32
	miniFAT      []uint32
	miniStream   []byte
	entries      []vfs.Entry
	locs         []streamLoc
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size < cfbHeaderSize {
		return nil, vfs.ErrCorruptArchive
	}
	var hdr [cfbHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:8], cfbMagic) {
		return nil, vfs.ErrCorruptArchive
	}

	majorVer := binary.LittleEndian.Uint16(hdr[26:28])
	sectShift := binary.LittleEndian.Uint16(hdr[30:32])
	miniShift := binary.LittleEndian.Uint16(hdr[32:34])
	if sectShift < 9 || sectShift > 12 || miniShift < 4 || miniShift > 9 {
		return nil, vfs.ErrCorruptArchive
	}
	sectorSize := int64(1) << sectShift
	miniSectSize := int64(1) << miniShift

	numFATSectors := int(binary.LittleEndian.Uint32(hdr[44:48]))
	firstDirSect := binary.LittleEndian.Uint32(hdr[48:52])
	miniCutoff := int64(binary.LittleEndian.Uint32(hdr[56:60]))
	firstMiniFAT := binary.LittleEndian.Uint32(hdr[60:64])
	numMiniFAT := int(binary.LittleEndian.Uint32(hdr[64:68]))
	firstDIFAT := binary.LittleEndian.Uint32(hdr[68:72])
	numDIFAT := int(binary.LittleEndian.Uint32(hdr[72:76]))

	if numFATSectors <= 0 || numFATSectors > 65536 {
		return nil, vfs.ErrCorruptArchive
	}

	// Collect FAT sector numbers from the 109 inline header DIFAT slots + chained DIFAT sectors.
	fatSects := make([]uint32, 0, numFATSectors)
	for i := range 109 {
		if len(fatSects) >= numFATSectors {
			break
		}
		s := binary.LittleEndian.Uint32(hdr[76+i*4 : 76+(i+1)*4])
		if s == freeSect || s == endOfChain {
			break
		}
		fatSects = append(fatSects, s)
	}

	curDIFAT := firstDIFAT
	difatSeen := make(map[uint32]bool)
	entriesPerSect := int(sectorSize / 4)
	for step := 0; step < numDIFAT && len(fatSects) < numFATSectors && curDIFAT < fatSect && !difatSeen[curDIFAT]; step++ {
		difatSeen[curDIFAT] = true
		off := sectorOffset(curDIFAT, sectorSize)
		if off+sectorSize > opts.Size {
			break
		}
		buf := make([]byte, sectorSize)
		if _, err := r.ReadAt(buf, off); err != nil {
			break
		}
		for i := 0; i < entriesPerSect-1 && len(fatSects) < numFATSectors; i++ {
			s := binary.LittleEndian.Uint32(buf[i*4 : (i+1)*4])
			if s == freeSect || s == endOfChain {
				break
			}
			fatSects = append(fatSects, s)
		}
		curDIFAT = binary.LittleEndian.Uint32(buf[(entriesPerSect-1)*4 : entriesPerSect*4])
	}

	// Read full FAT table (coalescing contiguous FAT sector runs).
	fat := make([]uint32, 0, len(fatSects)*entriesPerSect)
	if len(fatSects) > 0 {
		buf := vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(buf)
		for i := 0; i < len(fatSects); {
			runStart := fatSects[i]
			runCount := 1
			for i+runCount < len(fatSects) && fatSects[i+runCount] == runStart+uint32(runCount) &&
				int64(runCount+1)*sectorSize <= int64(len(buf)) {
				runCount++
			}
			off := sectorOffset(runStart, sectorSize)
			span := int64(runCount) * sectorSize
			if off < 0 || off+span > opts.Size {
				return nil, vfs.ErrCorruptArchive
			}
			raw := buf[:span]
			if _, err := r.ReadAt(raw, off); err != nil {
				return nil, err
			}
			for j := 0; j < len(raw); j += 4 {
				fat = append(fat, binary.LittleEndian.Uint32(raw[j:j+4]))
			}
			i += runCount
		}
	}

	cr := &cfbReader{
		r:            r,
		size:         opts.Size,
		sectorSize:   sectorSize,
		miniSectSize: miniSectSize,
		miniCutoff:   miniCutoff,
		fat:          fat,
	}

	// Read MiniFAT table if present.
	if firstMiniFAT < fatSect && numMiniFAT > 0 {
		miniRaw, err := cr.readFATChain(firstMiniFAT, int64(numMiniFAT)*sectorSize)
		if err == nil && len(miniRaw) >= 4 {
			cr.miniFAT = make([]uint32, len(miniRaw)/4)
			for i := range cr.miniFAT {
				cr.miniFAT[i] = binary.LittleEndian.Uint32(miniRaw[i*4 : (i+1)*4])
			}
		}
	}

	// Read Directory Stream via FAT chain.
	dirRaw, err := cr.readFATChain(firstDirSect, 32<<20)
	if err != nil || len(dirRaw) < 128 {
		return nil, vfs.ErrCorruptArchive
	}

	numDirEnts := len(dirRaw) / 128
	dirs := make([]dirEntry, numDirEnts)
	for i := range numDirEnts {
		dirs[i] = parseDirEntry(dirRaw[i*128:(i+1)*128], majorVer)
	}
	if dirs[0].objType != dirTypeRoot {
		return nil, vfs.ErrCorruptArchive
	}

	// Load MiniStream from Root Entry's sector chain (bounded only by archive size).
	if dirs[0].streamSize > 0 && dirs[0].startSect < fatSect {
		msLimit := min(dirs[0].streamSize, opts.Size)
		if ms, mErr := cr.readFATChain(dirs[0].startSect, msLimit); mErr == nil {
			cr.miniStream = ms
		}
	}

	visited := make(map[uint32]bool)
	cr.walkRedBlackTree("", dirs, dirs[0].childID, 0, visited, opts.OnEntryIndexed)
	return cr, nil
}

func sectorOffset(sect uint32, sectorSize int64) int64 {
	return cfbHeaderSize + int64(sect)*sectorSize
}

func parseDirEntry(b []byte, majorVer uint16) dirEntry {
	nameBytesLen := int(binary.LittleEndian.Uint16(b[64:66]))
	if nameBytesLen > 64 {
		nameBytesLen = 64
	}
	var name string
	if nameBytesLen >= 2 {
		u16Count := nameBytesLen / 2
		u16 := make([]uint16, u16Count)
		for i := range u16Count {
			u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		}
		name = strings.TrimRight(string(utf16.Decode(u16)), "\x00")
	}
	// Strip leading OLE control bytes (e.g. \x01..\x05 used by MSI/Office internal streams) for readable names.
	cleanName := sanitizeOLEStreamName(name)

	var sz int64
	if majorVer >= 4 {
		sz = int64(binary.LittleEndian.Uint64(b[120:128]))
	} else {
		sz = int64(binary.LittleEndian.Uint32(b[120:124]))
	}

	ft := binary.LittleEndian.Uint64(b[108:116])
	return dirEntry{
		name:       cleanName,
		objType:    b[66],
		leftID:     binary.LittleEndian.Uint32(b[68:72]),
		rightID:    binary.LittleEndian.Uint32(b[72:76]),
		childID:    binary.LittleEndian.Uint32(b[76:80]),
		modTime:    filetimeToTime(ft),
		startSect:  binary.LittleEndian.Uint32(b[116:120]),
		streamSize: max(sz, 0),
	}
}

func sanitizeOLEStreamName(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r < 0x20 {
			continue
		}
		if r == '/' || r == '\\' {
			sb.WriteByte('_')
			continue
		}
		sb.WriteRune(r)
	}
	return strings.TrimSpace(sb.String())
}

func filetimeToTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 100ns ticks between 1601-01-01 and 1970-01-01
	if ft < epochDiff {
		return time.Time{}
	}
	nsec := int64(ft-epochDiff) * 100
	return time.Unix(0, nsec).UTC()
}

func (cr *cfbReader) readFATChain(startSect uint32, maxBytes int64) ([]byte, error) {
	if startSect >= fatSect {
		return nil, nil
	}
	var out bytes.Buffer
	seen := make(map[uint32]bool)
	cur := startSect
	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)

	for cur < fatSect && int(cur) < len(cr.fat) && len(seen) < maxChainSteps {
		if seen[cur] {
			break
		}
		seen[cur] = true
		runStart := cur
		runBytes := cr.sectorSize
		for {
			if maxBytes > 0 && int64(out.Len())+runBytes >= maxBytes {
				break
			}
			if runBytes+cr.sectorSize > int64(len(buf)) || len(seen) >= maxChainSteps {
				break
			}
			next := cr.fat[cur]
			if next != cur+1 || next >= fatSect || int(next) >= len(cr.fat) || seen[next] {
				break
			}
			seen[next] = true
			cur = next
			runBytes += cr.sectorSize
		}
		off := sectorOffset(runStart, cr.sectorSize)
		if off < 0 || off >= cr.size {
			break
		}
		toRead := min(runBytes, min(cr.size-off, int64(len(buf))))
		if maxBytes > 0 && int64(out.Len())+toRead > maxBytes {
			toRead = maxBytes - int64(out.Len())
		}
		if toRead <= 0 {
			break
		}
		n, err := cr.r.ReadAt(buf[:toRead], off)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err != nil && err != io.EOF {
			return out.Bytes(), err
		}
		if maxBytes > 0 && int64(out.Len()) >= maxBytes {
			break
		}
		cur = cr.fat[cur]
	}
	return out.Bytes(), nil
}

func (cr *cfbReader) readMiniChain(startSect uint32, size int64) []byte {
	if startSect >= fatSect || size <= 0 || len(cr.miniStream) == 0 {
		return nil
	}
	out := make([]byte, 0, size)
	seen := make(map[uint32]bool)
	cur := startSect
	for cur < fatSect && int(cur) < len(cr.miniFAT) && int64(len(out)) < size && len(seen) < maxChainSteps {
		if seen[cur] {
			break
		}
		seen[cur] = true
		off := int64(cur) * cr.miniSectSize
		if off < 0 || off >= int64(len(cr.miniStream)) {
			break
		}
		take := min(cr.miniSectSize, min(int64(len(cr.miniStream))-off, size-int64(len(out))))
		out = append(out, cr.miniStream[off:off+take]...)
		cur = cr.miniFAT[cur]
	}
	return out
}

func (cr *cfbReader) walkRedBlackTree(prefix string, dirs []dirEntry, nodeID uint32, depth int, visited map[uint32]bool, onIndexed func(int)) {
	if depth > maxDirDepth || nodeID == noStream || int(nodeID) >= len(dirs) || visited[nodeID] || len(cr.entries) >= maxEntriesLimit {
		return
	}
	visited[nodeID] = true
	d := dirs[nodeID]

	// In-order traversal of sibling RB-tree.
	cr.walkRedBlackTree(prefix, dirs, d.leftID, depth, visited, onIndexed)

	if d.name != "" && (d.objType == dirTypeStorage || d.objType == dirTypeStream) {
		fullPath := d.name
		if prefix != "" {
			fullPath = path.Join(prefix, d.name)
		}
		isDir := d.objType == dirTypeStorage
		mode := fs.FileMode(0o644)
		sz := d.streamSize
		if isDir {
			mode = fs.ModeDir | 0o755
			if !strings.HasSuffix(fullPath, "/") {
				fullPath += "/"
			}
			sz = 0
		}

		useMini := !isDir && sz > 0 && sz < cr.miniCutoff && len(cr.miniStream) > 0
		method := "OLE2/FAT"
		if useMini {
			method = "OLE2/MiniFAT"
		}
		flags := vfs.EntryFlagRawUTF8
		if !isDir && vfs.LooksLikeNestedArchive(fullPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(cr.entries))
		cr.entries = append(cr.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			UncompressedSize: sz,
			CompressedSize:   sz,
			Mode:             mode,
			ModTime:          d.modTime,
			Method:           method,
			Flags:            flags,
		})
		cr.locs = append(cr.locs, streamLoc{
			startSect: d.startSect,
			size:      sz,
			useMini:   useMini,
		})

		if onIndexed != nil && len(cr.entries)&255 == 0 {
			onIndexed(len(cr.entries))
		}
		if isDir && d.childID != noStream {
			cr.walkRedBlackTree(strings.TrimSuffix(fullPath, "/"), dirs, d.childID, depth+1, visited, onIndexed)
		}
	}

	cr.walkRedBlackTree(prefix, dirs, d.rightID, depth, visited, onIndexed)
}

func (cr *cfbReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "cfb",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (cr *cfbReader) Comment() string { return "" }

func (cr *cfbReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(cr, name)
}

func (cr *cfbReader) Entries() []vfs.Entry { return cr.entries }

var cfbReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

func (cr *cfbReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(cr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &cr.entries[id]
	if e.IsDir() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	loc := cr.locs[id]
	if loc.useMini {
		return io.NopCloser(bytes.NewReader(cr.readMiniChain(loc.startSect, loc.size))), nil
	}
	return &cfbFATStreamReader{
		cr:       cr,
		curSect:  loc.startSect,
		slowSect: loc.startSect,
		rem:      loc.size,
	}, nil
}

type cfbFATStreamReader struct {
	cr        *cfbReader
	curSect   uint32
	slowSect  uint32
	tick      bool
	finished  bool
	steps     int
	rem       int64
	extOff    int64
	extLen    int64
	rbuf      *[]byte
	rbufPos   int
	rbufLen   int
	stickyErr error
}

func (s *cfbFATStreamReader) advanceSector() bool {
	if s.steps >= maxChainSteps || s.curSect >= fatSect || int(s.curSect) >= len(s.cr.fat) {
		s.finished = true
		return false
	}
	next := s.cr.fat[s.curSect]
	if next >= fatSect || int(next) >= len(s.cr.fat) {
		s.finished = true
		return false
	}
	if s.tick && int(s.slowSect) < len(s.cr.fat) {
		s.slowSect = s.cr.fat[s.slowSect]
	}
	s.tick = !s.tick
	if next == s.slowSect {
		s.finished = true
		return false
	}
	s.curSect = next
	s.steps++
	return true
}

func (s *cfbFATStreamReader) loadExtent() bool {
	if s.finished || s.rem <= 0 || s.curSect >= fatSect || int(s.curSect) >= len(s.cr.fat) || s.steps >= maxChainSteps {
		return false
	}
	if s.steps == 0 {
		s.steps = 1
	}
	off := sectorOffset(s.curSect, s.cr.sectorSize)
	if off < 0 || off >= s.cr.size {
		s.finished = true
		return false
	}
	limit := min(s.rem, int64(1<<20))
	extBytes := min(s.rem, s.cr.sectorSize)
	advancedNext := false
	for extBytes < limit {
		prev := s.curSect
		if !s.advanceSector() {
			advancedNext = true
			break
		}
		if s.curSect != prev+1 {
			advancedNext = true
			break
		}
		extBytes = min(s.rem, extBytes+s.cr.sectorSize)
	}
	if !advancedNext {
		_ = s.advanceSector()
	}
	extBytes = min(extBytes, s.cr.size-off)
	if extBytes <= 0 {
		s.finished = true
		return false
	}
	s.extOff = off
	s.extLen = extBytes
	return true
}

func (s *cfbFATStreamReader) Read(p []byte) (int, error) {
	if s.rem <= 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if s.rbufPos < s.rbufLen {
		n := copy(p, (*s.rbuf)[s.rbufPos:s.rbufLen])
		if int64(n) > s.rem {
			n = int(s.rem)
		}
		s.rbufPos += n
		s.rem -= int64(n)
		if s.rbufPos >= s.rbufLen && s.stickyErr != nil {
			err := s.stickyErr
			s.stickyErr = nil
			return n, err
		}
		return n, nil
	}
	if s.stickyErr != nil {
		err := s.stickyErr
		s.stickyErr = nil
		return 0, err
	}
	for s.extLen <= 0 {
		if !s.loadExtent() {
			return 0, io.EOF
		}
	}

	if len(p) < 16<<10 && s.extLen > int64(len(p)) {
		if s.rbuf == nil {
			s.rbuf = cfbReadBufPool.Get().(*[]byte)
		}
		buf := *s.rbuf
		want := min(int64(len(buf)), min(s.extLen, s.rem))
		nr, err := s.cr.r.ReadAt(buf[:want], s.extOff)
		s.extOff += int64(nr)
		s.extLen -= int64(nr)
		if nr > 0 {
			n := copy(p, buf[:nr])
			if int64(n) > s.rem {
				n = int(s.rem)
			}
			s.rbufPos = n
			s.rbufLen = nr
			s.rem -= int64(n)
			if err != nil && err != io.EOF {
				if s.rbufPos >= s.rbufLen {
					return n, err
				}
				s.stickyErr = err
			}
			return n, nil
		}
		if err == io.EOF && s.rem > 0 && (s.extLen > 0 || !s.finished) {
			return 0, nil
		}
		return 0, err
	}

	want := min(int64(len(p)), min(s.extLen, s.rem))
	n, err := s.cr.r.ReadAt(p[:want], s.extOff)
	if n > 0 {
		s.extOff += int64(n)
		s.extLen -= int64(n)
		s.rem -= int64(n)
	}
	if err == io.EOF && s.rem > 0 && (s.extLen > 0 || !s.finished) {
		err = nil
	}
	return n, err
}

func (s *cfbFATStreamReader) Close() error {
	if s.rbuf != nil {
		cfbReadBufPool.Put(s.rbuf)
		s.rbuf = nil
	}
	return nil
}

func (cr *cfbReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(cr.entries))
		for i := range cr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(cr.entries) {
			continue
		}
		e := &cr.entries[id]
		if e.IsDir() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := cr.OpenEntry(ctx, id)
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

func (cr *cfbReader) Close() error {
	cr.miniStream = nil
	cr.fat = nil
	cr.miniFAT = nil
	return nil
}
