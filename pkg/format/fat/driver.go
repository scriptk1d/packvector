// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package fat implements a pure-Go random-access FAT12/FAT16/FAT32 (+ VFAT LFN)
// disk image VFS container driver for .img, .fat, .vfat, .ima, and UEFI system images.
package fat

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
	maxDirDepth     = 64
	maxEntriesLimit = 1_000_000
	maxClusterChain = 1 << 20
)

var fatReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, searching, and extraction for FAT12/FAT16/FAT32 disk images.
type Driver struct{}

func (Driver) ID() string { return "fat" }

func (Driver) Extensions() []string {
	return []string{".img", ".fat", ".vfat", ".ima", ".vhd", ".qcow2", ".vdi"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 512 && isValidFATBootSector(p.Header[:512]) {
		return 98
	}
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if wrapped != "" && sz >= 512 {
			var boot [512]byte
			if n, _ := src.ReadAt(boot[:], 0); n == 512 && isValidFATBootSector(boot[:]) {
				return 97
			}
		}
		// Check GPT & MBR partition tables (including inside VHD/simg) for a FAT/EFI partition.
		if _, ok := findPartitionFATOffset(src, sz); ok {
			return 96
		}
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range []string{".fat", ".vfat", ".ima"} {
		if strings.HasSuffix(lower, ext) {
			return 25
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "fat",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newFATWriter(ctx, w, opts)
}

func isValidFATBootSector(b []byte) bool {
	if len(b) < 512 || b[510] != 0x55 || b[511] != 0xaa {
		return false
	}
	// Jump instruction must be 0xEB xx 0x90 or 0xE9 xx xx.
	if b[0] != 0xeb && b[0] != 0xe9 {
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
	reserved := binary.LittleEndian.Uint16(b[14:16])
	numFATs := b[16]
	if reserved == 0 || numFATs == 0 || numFATs > 4 {
		return false
	}
	// Reject NTFS/exFAT which also start with 0xEB and end with 0x55AA.
	oem := string(b[3:11])
	if strings.HasPrefix(oem, "NTFS") || strings.HasPrefix(oem, "EXFAT") {
		return false
	}
	// Verify standard FAT12/16/32 filesystem type hint or valid FAT size.
	fatSz16 := binary.LittleEndian.Uint16(b[22:24])
	fatSz32 := binary.LittleEndian.Uint32(b[36:40])
	if fatSz16 == 0 && fatSz32 == 0 {
		return false
	}
	return true
}

func findPartitionFATOffset(r io.ReaderAt, totalSize int64) (int64, bool) {
	var sec [512]byte
	for _, sp := range vfs.DiscoverDiskPartitions(r, totalSize) {
		if sp.Offset+512 > totalSize {
			continue
		}
		if n, _ := r.ReadAt(sec[:], sp.Offset); n == 512 && isValidFATBootSector(sec[:]) {
			return sp.Offset, true
		}
	}
	return 0, false
}

type fatKind int

const (
	fat12 fatKind = 12
	fat16 fatKind = 16
	fat32 fatKind = 32
)

type fatFileLoc struct {
	firstCluster uint32
	size         int64
}

type fatReader struct {
	r              io.ReaderAt
	partOff        int64
	size           int64
	kind           fatKind
	bytesPerSec    int64
	secsPerCluster int64
	clusterBytes   int64
	fatStart       int64
	fatBytes       int64
	rootDirStart   int64
	rootDirBytes   int64
	dataStart      int64
	totalClusters  uint32
	rootCluster32  uint32
	volumeLabel    string
	fatTable       []byte
	entries        []vfs.Entry
	locs           []fatFileLoc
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
	var boot [512]byte
	if _, err := r.ReadAt(boot[:], 0); err != nil {
		return nil, err
	}
	partOff := int64(0)
	if !isValidFATBootSector(boot[:]) {
		off, ok := findPartitionFATOffset(r, opts.Size)
		if !ok {
			return nil, vfs.ErrCorruptArchive
		}
		if _, err := r.ReadAt(boot[:], off); err != nil || !isValidFATBootSector(boot[:]) {
			return nil, vfs.ErrCorruptArchive
		}
		partOff = off
	}

	bps := int64(binary.LittleEndian.Uint16(boot[11:13]))
	spc := int64(boot[13])
	reserved := int64(binary.LittleEndian.Uint16(boot[14:16]))
	numFATs := int64(boot[16])
	rootEntCnt := int64(binary.LittleEndian.Uint16(boot[17:19]))
	totSec16 := int64(binary.LittleEndian.Uint16(boot[19:21]))
	fatSz16 := int64(binary.LittleEndian.Uint16(boot[22:24]))
	totSec32 := int64(binary.LittleEndian.Uint32(boot[32:36]))

	totSec := totSec16
	if totSec == 0 {
		totSec = totSec32
	}
	fatSz := fatSz16
	if fatSz == 0 {
		fatSz = int64(binary.LittleEndian.Uint32(boot[36:40]))
	}
	if totSec <= 0 || fatSz <= 0 {
		return nil, vfs.ErrCorruptArchive
	}

	rootDirSectors := ((rootEntCnt * 32) + (bps - 1)) / bps
	firstDataSec := reserved + (numFATs * fatSz) + rootDirSectors
	if firstDataSec >= totSec {
		return nil, vfs.ErrCorruptArchive
	}
	dataSec := totSec - firstDataSec
	countOfClusters := uint32(dataSec / spc)

	var kind fatKind
	var label string
	var rootCluster uint32
	switch {
	case countOfClusters < 4085:
		kind = fat12
		label = strings.TrimSpace(string(boot[43:54]))
	case countOfClusters < 65525:
		kind = fat16
		label = strings.TrimSpace(string(boot[43:54]))
	default:
		kind = fat32
		rootCluster = binary.LittleEndian.Uint32(boot[44:48]) & 0x0fffffff
		label = strings.TrimSpace(string(boot[71:82]))
	}

	fatStart := partOff + reserved*bps
	fatBytes := fatSz * bps
	if fatStart+fatBytes > opts.Size || fatBytes > 256<<20 {
		return nil, vfs.ErrCorruptArchive
	}
	fatTable := make([]byte, fatBytes)
	if _, err := r.ReadAt(fatTable, fatStart); err != nil {
		return nil, err
	}

	fr := &fatReader{
		r:              r,
		partOff:        partOff,
		size:           opts.Size,
		kind:           kind,
		bytesPerSec:    bps,
		secsPerCluster: spc,
		clusterBytes:   bps * spc,
		fatStart:       fatStart,
		fatBytes:       fatBytes,
		rootDirStart:   partOff + (reserved+numFATs*fatSz)*bps,
		rootDirBytes:   rootDirSectors * bps,
		dataStart:      partOff + firstDataSec*bps,
		totalClusters:  countOfClusters,
		rootCluster32:  rootCluster,
		volumeLabel:    label,
		fatTable:       fatTable,
	}

	visited := make(map[uint32]bool)
	if kind == fat32 {
		if err := fr.walkClusterDir("", rootCluster, 0, visited, opts.OnEntryIndexed); err != nil {
			return nil, err
		}
	} else {
		if fr.rootDirStart+fr.rootDirBytes > opts.Size {
			return nil, vfs.ErrCorruptArchive
		}
		rootBuf := make([]byte, fr.rootDirBytes)
		if _, err := r.ReadAt(rootBuf, fr.rootDirStart); err != nil {
			return nil, err
		}
		if err := fr.parseDirBuffer("", rootBuf, 0, visited, opts.OnEntryIndexed); err != nil {
			return nil, err
		}
	}
	return fr, nil
}

func (fr *fatReader) nextCluster(c uint32) (uint32, bool) {
	switch fr.kind {
	case fat12:
		off := int(c + c/2)
		if off+1 >= len(fr.fatTable) {
			return 0, false
		}
		val := uint32(binary.LittleEndian.Uint16(fr.fatTable[off : off+2]))
		if c&1 == 1 {
			val >>= 4
		} else {
			val &= 0x0fff
		}
		if val >= 0x0ff8 || val < 2 {
			return 0, false
		}
		return val, true
	case fat16:
		off := int(c) * 2
		if off+2 > len(fr.fatTable) {
			return 0, false
		}
		val := uint32(binary.LittleEndian.Uint16(fr.fatTable[off : off+2]))
		if val >= 0xfff8 || val < 2 {
			return 0, false
		}
		return val, true
	default: // fat32
		off := int(c) * 4
		if off+4 > len(fr.fatTable) {
			return 0, false
		}
		val := binary.LittleEndian.Uint32(fr.fatTable[off:off+4]) & 0x0fffffff
		if val >= 0x0ffffff8 || val < 2 {
			return 0, false
		}
		return val, true
	}
}

func (fr *fatReader) clusterOffset(c uint32) int64 {
	return fr.dataStart + int64(c-2)*fr.clusterBytes
}

func (fr *fatReader) readClusterChain(startCluster uint32, maxBytes int64) ([]byte, error) {
	if startCluster < 2 {
		return nil, nil
	}
	var out bytes.Buffer
	seen := make(map[uint32]bool)
	cur := startCluster
	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)

	for cur >= 2 && cur < fr.totalClusters+2 && len(seen) < maxClusterChain {
		if seen[cur] {
			break
		}
		seen[cur] = true
		runStart := cur
		runBytes := fr.clusterBytes
		for {
			if maxBytes > 0 && int64(out.Len())+runBytes >= maxBytes {
				break
			}
			if runBytes+fr.clusterBytes > int64(len(buf)) || len(seen) >= maxClusterChain {
				break
			}
			next, ok := fr.nextCluster(cur)
			if !ok || next != cur+1 || next >= fr.totalClusters+2 || seen[next] {
				break
			}
			seen[next] = true
			cur = next
			runBytes += fr.clusterBytes
		}
		off := fr.clusterOffset(runStart)
		if off < 0 || off >= fr.size {
			break
		}
		toRead := min(runBytes, min(fr.size-off, int64(len(buf))))
		if maxBytes > 0 && int64(out.Len())+toRead > maxBytes {
			toRead = maxBytes - int64(out.Len())
		}
		if toRead <= 0 {
			break
		}
		n, err := fr.r.ReadAt(buf[:toRead], off)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err != nil && err != io.EOF {
			return out.Bytes(), err
		}
		if maxBytes > 0 && int64(out.Len()) >= maxBytes {
			break
		}
		next, ok := fr.nextCluster(cur)
		if !ok {
			break
		}
		cur = next
	}
	return out.Bytes(), nil
}

func (fr *fatReader) walkClusterDir(prefix string, startCluster uint32, depth int, visited map[uint32]bool, onIndexed func(int)) error {
	if depth > maxDirDepth || startCluster < 2 || visited[startCluster] {
		return nil
	}
	visited[startCluster] = true
	raw, err := fr.readClusterChain(startCluster, 16<<20)
	if err != nil {
		return err
	}
	return fr.parseDirBuffer(prefix, raw, depth, visited, onIndexed)
}

func (fr *fatReader) parseDirBuffer(prefix string, raw []byte, depth int, visited map[uint32]bool, onIndexed func(int)) error {
	type lfnChunk struct {
		seq      byte
		checksum byte
		text     string
	}
	var lfnParts []lfnChunk

	for pos := 0; pos+32 <= len(raw); pos += 32 {
		if len(fr.entries) >= maxEntriesLimit {
			break
		}
		ent := raw[pos : pos+32]
		if ent[0] == 0x00 {
			break // End of directory
		}
		if ent[0] == 0xe5 {
			lfnParts = nil
			continue // Deleted entry
		}
		attr := ent[11]
		if attr == 0x0f {
			// VFAT Long File Name entry (stored in reverse order before the 8.3 entry).
			seq := ent[0]
			if seq&0x40 != 0 {
				lfnParts = lfnParts[:0]
			}
			lfnParts = append(lfnParts, lfnChunk{
				seq:      seq & 0x1f,
				checksum: ent[13],
				text:     decodeLFNChunk(ent),
			})
			continue
		}
		if attr&0x08 != 0 {
			// Volume label entry
			lfnParts = nil
			continue
		}

		expectedSum := lfnShortNameChecksum(ent[0:11])
		lfnValid := len(lfnParts) > 0
		if lfnValid {
			allZeroSum := true
			for _, part := range lfnParts {
				if part.checksum != 0 {
					allZeroSum = false
					break
				}
			}
			for idx, part := range lfnParts {
				wantSeq := byte(len(lfnParts) - idx)
				if part.seq != wantSeq || (!allZeroSum && part.checksum != expectedSum) {
					lfnValid = false
					break
				}
			}
		}

		var name string
		isUTF8 := true
		if lfnValid {
			var sb strings.Builder
			for i := len(lfnParts) - 1; i >= 0; i-- {
				sb.WriteString(lfnParts[i].text)
			}
			name = strings.TrimRight(sb.String(), "\x00")
			lfnParts = nil
		} else {
			lfnParts = nil
			name = decodeShortName(ent[0:11], ent[12])
			for i := 0; i < 11; i++ {
				if ent[i] >= 0x80 || ent[i] == 0x05 {
					isUTF8 = false
					break
				}
			}
		}
		if name == "" || name == "." || name == ".." {
			continue
		}

		isDir := (attr & 0x10) != 0
		clHi := uint32(binary.LittleEndian.Uint16(ent[20:22]))
		clLo := uint32(binary.LittleEndian.Uint16(ent[26:28]))
		firstCluster := (clHi << 16) | clLo
		if fr.kind != fat32 {
			firstCluster = clLo
		}
		fileSize := int64(binary.LittleEndian.Uint32(ent[28:32]))
		modTime := dosDateTime(binary.LittleEndian.Uint16(ent[24:26]), binary.LittleEndian.Uint16(ent[22:24]))

		fullPath := name
		if prefix != "" {
			fullPath = path.Join(prefix, name)
		}
		mode := fs.FileMode(0o644)
		if attr&0x01 != 0 {
			mode = 0o444
		}
		if isDir {
			mode = fs.ModeDir | 0o755
			if !strings.HasSuffix(fullPath, "/") {
				fullPath += "/"
			}
			fileSize = 0
		}

		var flags vfs.EntryFlags
		if isUTF8 {
			flags |= vfs.EntryFlagRawUTF8
		}
		if !isDir && vfs.LooksLikeNestedArchive(fullPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(fr.entries))
		method := "FAT32"
		if fr.kind == fat16 {
			method = "FAT16"
		} else if fr.kind == fat12 {
			method = "FAT12"
		}
		var physOff int64
		if firstCluster >= 2 {
			physOff = fr.clusterOffset(firstCluster)
		}
		fr.entries = append(fr.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			UncompressedSize: fileSize,
			CompressedSize:   fileSize,
			PhysicalOffset:   physOff,
			Mode:             mode,
			ModTime:          modTime,
			Method:           method,
			Flags:            flags,
		})
		fr.locs = append(fr.locs, fatFileLoc{
			firstCluster: firstCluster,
			size:         fileSize,
		})

		if onIndexed != nil && len(fr.entries)&255 == 0 {
			onIndexed(len(fr.entries))
		}
		if isDir && firstCluster >= 2 {
			if err := fr.walkClusterDir(strings.TrimSuffix(fullPath, "/"), firstCluster, depth+1, visited, onIndexed); err != nil {
				return err
			}
		}
	}
	return nil
}

func lfnShortNameChecksum(short11 []byte) byte {
	var sum byte
	for i := 0; i < 11 && i < len(short11); i++ {
		if sum&1 != 0 {
			sum = 0x80 + (sum >> 1) + short11[i]
		} else {
			sum = (sum >> 1) + short11[i]
		}
	}
	return sum
}

func decodeLFNChunk(ent []byte) string {
	var u16 [13]uint16
	idx := 0
	for _, off := range []int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
		v := binary.LittleEndian.Uint16(ent[off : off+2])
		if v == 0x0000 || v == 0xffff {
			break
		}
		u16[idx] = v
		idx++
	}
	return string(utf16.Decode(u16[:idx]))
}

func decodeShortName(raw []byte, ntRes byte) string {
	var rawBase [8]byte
	copy(rawBase[:], raw[0:8])
	if rawBase[0] == 0x05 {
		rawBase[0] = 0xe5
	}
	base := strings.TrimRight(string(rawBase[:]), " ")
	ext := strings.TrimRight(string(raw[8:11]), " ")
	if ntRes&0x08 != 0 {
		base = strings.ToLower(base)
	}
	if ntRes&0x10 != 0 {
		ext = strings.ToLower(ext)
	}
	if ext != "" {
		return base + "." + ext
	}
	return base
}

func dosDateTime(d, t uint16) time.Time {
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

func (fr *fatReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "fat",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (fr *fatReader) Comment() string { return fr.volumeLabel }

func (fr *fatReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(fr, name)
}

func (fr *fatReader) Entries() []vfs.Entry { return fr.entries }

func (fr *fatReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(fr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &fr.entries[id]
	if e.IsDir() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	loc := fr.locs[id]
	return &fatFileStream{
		fr:       fr,
		curClus:  loc.firstCluster,
		slowClus: loc.firstCluster,
		rem:      loc.size,
	}, nil
}

type fatFileStream struct {
	fr        *fatReader
	curClus   uint32
	slowClus  uint32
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

func (s *fatFileStream) advanceCluster() bool {
	if s.steps >= maxClusterChain {
		s.finished = true
		return false
	}
	next, ok := s.fr.nextCluster(s.curClus)
	if !ok || next < 2 || next >= s.fr.totalClusters+2 {
		s.finished = true
		return false
	}
	if s.tick {
		s.slowClus, _ = s.fr.nextCluster(s.slowClus)
	}
	s.tick = !s.tick
	if next == s.slowClus {
		s.finished = true
		return false
	}
	s.curClus = next
	s.steps++
	return true
}

func (s *fatFileStream) loadExtent() bool {
	if s.finished || s.rem <= 0 || s.curClus < 2 || s.curClus >= s.fr.totalClusters+2 {
		return false
	}
	if s.steps == 0 {
		s.steps = 1
	}
	absOff := s.fr.clusterOffset(s.curClus)
	if absOff < 0 || absOff >= s.fr.size {
		s.finished = true
		return false
	}
	limit := min(s.rem, int64(1<<20))
	extBytes := min(s.rem, s.fr.clusterBytes)
	advancedNext := false
	for extBytes < limit {
		prev := s.curClus
		if !s.advanceCluster() {
			advancedNext = true
			break
		}
		if s.curClus != prev+1 {
			advancedNext = true
			break
		}
		extBytes = min(s.rem, extBytes+s.fr.clusterBytes)
	}
	if !advancedNext {
		_ = s.advanceCluster()
	}
	extBytes = min(extBytes, s.fr.size-absOff)
	if extBytes <= 0 {
		s.finished = true
		return false
	}
	s.extOff = absOff
	s.extLen = extBytes
	return true
}

func (s *fatFileStream) Read(p []byte) (int, error) {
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
			s.rbuf = fatReadBufPool.Get().(*[]byte)
		}
		buf := *s.rbuf
		want := min(int64(len(buf)), min(s.extLen, s.rem))
		nr, err := s.fr.r.ReadAt(buf[:want], s.extOff)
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
	n, err := s.fr.r.ReadAt(p[:want], s.extOff)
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

func (s *fatFileStream) Close() error {
	if s.rbuf != nil {
		fatReadBufPool.Put(s.rbuf)
		s.rbuf = nil
	}
	return nil
}

func (fr *fatReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(fr.entries))
		for i := range fr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(fr.entries) {
			continue
		}
		e := &fr.entries[id]
		if e.IsDir() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := fr.OpenEntry(ctx, id)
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

func (fr *fatReader) Close() error { return nil }
