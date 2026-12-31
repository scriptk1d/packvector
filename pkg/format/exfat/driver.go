// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package exfat implements a pure-Go random-access read-only exFAT filesystem image
// VFS container driver supporting contiguous NoFatChain streams, fragmented FAT chains,
// UTF-16LE filenames, volume labels, GPT/MBR partitions, VHD, QCOW2, DMG, and Android Sparse images.
package exfat

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	exfatEntryVolumeLabel = 0x83
	exfatEntryFile        = 0x85
	exfatEntryStreamExt   = 0xc0
	exfatEntryFileName    = 0xc1

	exfatAttrDirectory  = 0x0010
	exfatFlagNoFatChain = 0x02

	exfatMaxDirDepth     = 64
	exfatMaxEntriesLimit = 1_000_000
	exfatMaxClusterChain = 1 << 20
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements read-only mounting, browsing, auditing, and extraction for exFAT images.
type Driver struct{}

func (Driver) ID() string { return "exfat" }

func (Driver) Extensions() []string {
	return []string{".exfat", ".img", ".vhd", ".qcow2", ".vdi", ".dmg"}
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 512 && isValidExFATBootSector(p.Header[:512]) {
		return 100
	}
	if p.Source != nil {
		src, sz, wrapped := vfs.UnwrapDiskContainer(p.Source, p.Size, p.Header)
		if wrapped != "" && sz >= 512 {
			var boot [512]byte
			if n, _ := src.ReadAt(boot[:], 0); n == 512 && isValidExFATBootSector(boot[:]) {
				return 99
			}
		}
		if _, ok := findPartitionExFATOffset(src, sz); ok {
			return 97
		}
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".exfat") {
		return 30
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "exfat",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newExFATWriter(ctx, w, opts)
}

func isValidExFATBootSector(b []byte) bool {
	if len(b) < 512 || b[510] != 0x55 || b[511] != 0xaa {
		return false
	}
	if !bytes.Equal(b[3:11], []byte("EXFAT   ")) {
		return false
	}
	bpsShift := b[108]
	spcShift := b[109]
	if bpsShift < 9 || bpsShift > 12 || int(bpsShift)+int(spcShift) > 25 {
		return false
	}
	rootCluster := binary.LittleEndian.Uint32(b[96:100])
	clusterCount := binary.LittleEndian.Uint32(b[92:96])
	return rootCluster >= 2 && clusterCount >= 1
}

func findPartitionExFATOffset(r io.ReaderAt, totalSize int64) (int64, bool) {
	var sec [512]byte
	for _, sp := range vfs.DiscoverDiskPartitions(r, totalSize) {
		if sp.Offset+512 > totalSize {
			continue
		}
		if n, _ := r.ReadAt(sec[:], sp.Offset); n == 512 && isValidExFATBootSector(sec[:]) {
			return sp.Offset, true
		}
	}
	return 0, false
}

type exfatFileLoc struct {
	firstCluster uint32
	size         int64
	validDataLen int64
	noFatChain   bool
}

type exfatReader struct {
	r            io.ReaderAt
	partOff      int64
	size         int64
	bps          int64
	clusterSize  int64
	fatOff       int64
	fatBytes     int64
	heapOff      int64
	clusterCount uint32
	rootCluster  uint32
	volumeLabel  string
	entries      []vfs.Entry
	locs         []exfatFileLoc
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
	if !isValidExFATBootSector(boot[:]) {
		off, ok := findPartitionExFATOffset(r, opts.Size)
		if !ok {
			return nil, vfs.ErrCorruptArchive
		}
		if _, err := r.ReadAt(boot[:], off); err != nil || !isValidExFATBootSector(boot[:]) {
			return nil, vfs.ErrCorruptArchive
		}
		partOff = off
	}

	bpsShift := boot[108]
	spcShift := boot[109]
	bps := int64(1) << bpsShift
	clusterSize := int64(1) << (bpsShift + spcShift)

	fatSectorOff := int64(binary.LittleEndian.Uint32(boot[80:84]))
	fatSectorLen := int64(binary.LittleEndian.Uint32(boot[84:88]))
	heapSectorOff := int64(binary.LittleEndian.Uint32(boot[88:92]))
	clusterCount := binary.LittleEndian.Uint32(boot[92:96])
	rootCluster := binary.LittleEndian.Uint32(boot[96:100])

	er := &exfatReader{
		r:            r,
		partOff:      partOff,
		size:         opts.Size,
		bps:          bps,
		clusterSize:  clusterSize,
		fatOff:       partOff + fatSectorOff*bps,
		fatBytes:     fatSectorLen * bps,
		heapOff:      partOff + heapSectorOff*bps,
		clusterCount: clusterCount,
		rootCluster:  rootCluster,
	}

	visited := make(map[uint32]bool)
	if err := er.walkDir("", rootCluster, false, 0, visited, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return er, nil
}

func (er *exfatReader) clusterOffset(cluster uint32) int64 {
	return er.heapOff + int64(cluster-2)*er.clusterSize
}

func (er *exfatReader) nextCluster(cluster uint32) (uint32, bool) {
	if cluster < 2 || cluster >= er.clusterCount+2 {
		return 0, false
	}
	off := er.fatOff + int64(cluster)*4
	if off < 0 || off+4 > er.size || int64(cluster)*4+4 > er.fatBytes {
		return 0, false
	}
	var b [4]byte
	if _, err := er.r.ReadAt(b[:], off); err != nil {
		return 0, false
	}
	next := binary.LittleEndian.Uint32(b[:])
	if next < 2 || next >= 0xfffffff7 || next >= er.clusterCount+2 {
		return 0, false
	}
	return next, true
}

func (er *exfatReader) collectClusters(first uint32, sizeHint int64, noFatChain bool) []uint32 {
	if first < 2 || first >= er.clusterCount+2 {
		return nil
	}
	if noFatChain {
		if sizeHint <= 0 {
			return []uint32{first}
		}
		cnt := min((sizeHint+er.clusterSize-1)/er.clusterSize, exfatMaxClusterChain)
		out := make([]uint32, 0, min(cnt, 4096))
		for i := int64(0); i < cnt; i++ {
			c := first + uint32(i)
			if c >= er.clusterCount+2 {
				break
			}
			out = append(out, c)
		}
		return out
	}

	seen := make(map[uint32]bool, 16)
	var out []uint32
	cur := first
	for len(out) < exfatMaxClusterChain {
		if seen[cur] {
			break
		}
		seen[cur] = true
		out = append(out, cur)
		next, ok := er.nextCluster(cur)
		if !ok {
			break
		}
		cur = next
	}
	return out
}

func (er *exfatReader) readDirBytes(first uint32, noFatChain bool) ([]byte, error) {
	clusters := er.collectClusters(first, 0, noFatChain)
	if len(clusters) == 0 {
		return nil, nil
	}
	const maxDirBytes = 64 << 20
	total := min(int64(len(clusters))*er.clusterSize, maxDirBytes)
	out := make([]byte, 0, total)
	for i := 0; i < len(clusters) && int64(len(out)) < maxDirBytes; {
		runStart := clusters[i]
		runLen := int64(1)
		for i+int(runLen) < len(clusters) && clusters[i+int(runLen)] == runStart+uint32(runLen) &&
			int64(len(out))+runLen*er.clusterSize < maxDirBytes {
			runLen++
		}
		off := er.clusterOffset(runStart)
		if off < 0 || off >= er.size {
			break
		}
		want := min(runLen*er.clusterSize, er.size-off)
		want = min(want, maxDirBytes-int64(len(out)))
		startLen := len(out)
		out = out[:startLen+int(want)]
		n, err := er.r.ReadAt(out[startLen:], off)
		out = out[:startLen+n]
		if err != nil && err != io.EOF {
			return out, err
		}
		i += int(runLen)
	}
	return out, nil
}

func (er *exfatReader) walkDir(prefix string, firstCluster uint32, noFatChain bool, depth int, visited map[uint32]bool, onIndexed func(int)) error {
	if depth > exfatMaxDirDepth || visited[firstCluster] || len(er.entries) >= exfatMaxEntriesLimit {
		return nil
	}
	visited[firstCluster] = true

	raw, err := er.readDirBytes(firstCluster, noFatChain)
	if err != nil {
		return err
	}

	numSlots := len(raw) / 32
	for i := 0; i < numSlots; {
		slot := raw[i*32 : (i+1)*32]
		eType := slot[0]
		if eType == 0x00 {
			break // End of directory
		}
		if eType == exfatEntryVolumeLabel && prefix == "" && er.volumeLabel == "" {
			charCnt := min(int(slot[1]), 11)
			if charCnt > 0 {
				er.volumeLabel = decodeUTF16LE(slot[2 : 2+charCnt*2])
			}
			i++
			continue
		}
		if eType != exfatEntryFile {
			i++
			continue
		}

		secCount := int(slot[1])
		if secCount < 2 || i+secCount >= numSlots {
			i++
			continue
		}

		attrs := binary.LittleEndian.Uint16(slot[4:6])
		dosMod := binary.LittleEndian.Uint32(slot[12:16])
		mtime := parseExFATTimestamp(dosMod)

		streamSlot := raw[(i+1)*32 : (i+2)*32]
		if streamSlot[0] != exfatEntryStreamExt {
			i += secCount + 1
			continue
		}
		genFlags := streamSlot[1]
		nameLen := int(streamSlot[3])
		validDataLen := int64(binary.LittleEndian.Uint64(streamSlot[8:16]))
		firstCl := binary.LittleEndian.Uint32(streamSlot[20:24])
		dataLen := int64(binary.LittleEndian.Uint64(streamSlot[24:32]))
		if dataLen < 0 {
			dataLen = 0
		}
		if validDataLen < 0 {
			validDataLen = 0
		}
		if validDataLen > dataLen {
			validDataLen = dataLen
		}

		var nameU16 []uint16
		for s := 2; s <= secCount; s++ {
			ns := raw[(i+s)*32 : (i+s+1)*32]
			if ns[0] != exfatEntryFileName {
				continue
			}
			for k := 0; k < 15 && len(nameU16) < nameLen; k++ {
				u := binary.LittleEndian.Uint16(ns[2+k*2 : 4+k*2])
				if u == 0 {
					break
				}
				nameU16 = append(nameU16, u)
			}
		}
		i += secCount + 1

		name := string(utf16.Decode(nameU16))
		if name == "" || name == "." || name == ".." {
			continue
		}
		fullPath := name
		if prefix != "" {
			fullPath = path.Join(prefix, name)
		}

		isDir := attrs&exfatAttrDirectory != 0
		childNoFat := genFlags&exfatFlagNoFatChain != 0
		mode := fs.FileMode(0o644)
		uncomp := dataLen
		validLen := validDataLen
		method := "exFAT/FAT"
		if childNoFat {
			method = "exFAT/Contiguous"
		}
		if isDir {
			mode = fs.ModeDir | 0o755
			uncomp = 0
			validLen = 0
			method = "exFAT/Dir"
		}

		flags := vfs.EntryFlagRawUTF8
		if !isDir && vfs.LooksLikeNestedArchive(fullPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(er.entries))
		er.entries = append(er.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			UncompressedSize: uncomp,
			CompressedSize:   uncomp,
			PhysicalOffset:   er.clusterOffset(firstCl),
			ModTime:          mtime,
			Mode:             mode,
			Method:           method,
			Flags:            flags,
		})
		er.locs = append(er.locs, exfatFileLoc{
			firstCluster: firstCl,
			size:         uncomp,
			validDataLen: validLen,
			noFatChain:   childNoFat,
		})
		if onIndexed != nil && len(er.entries)&255 == 0 {
			onIndexed(len(er.entries))
		}

		if isDir && firstCl >= 2 {
			if err := er.walkDir(fullPath, firstCl, childNoFat, depth+1, visited, onIndexed); err != nil {
				return err
			}
		}
		if len(er.entries) >= exfatMaxEntriesLimit {
			return nil
		}
	}
	if depth == 0 && onIndexed != nil && len(er.entries) > 0 {
		onIndexed(len(er.entries))
	}
	return nil
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := range n {
		u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

func parseExFATTimestamp(ts uint32) time.Time {
	if ts == 0 {
		return time.Time{}
	}
	sec := int((ts & 0x1f) * 2)
	min := int((ts >> 5) & 0x3f)
	hour := int((ts >> 11) & 0x1f)
	day := max(int((ts>>16)&0x1f), 1)
	month := max(int((ts>>21)&0x0f), 1)
	year := 1980 + int((ts>>25)&0x7f)
	return time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC)
}

func (er *exfatReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "exfat",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (er *exfatReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(er, name)
}

func (er *exfatReader) Entries() []vfs.Entry { return er.entries }

func (er *exfatReader) Comment() string { return er.volumeLabel }

func (er *exfatReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(er.locs) {
		return nil, vfs.ErrEntryNotFound
	}
	loc := er.locs[id]
	if loc.size <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if loc.firstCluster < 2 {
		return &exfatZeroReader{rem: loc.size}, nil
	}
	if loc.noFatChain {
		physOff := er.clusterOffset(loc.firstCluster)
		if physOff < 0 || physOff >= er.size {
			return &exfatZeroReader{rem: loc.size}, nil
		}
		avail := er.size - physOff
		if loc.validDataLen == loc.size && loc.size <= avail {
			// Zero-alloc fast path for contiguous NoFatChain files (supports >4 GiB).
			return io.NopCloser(io.NewSectionReader(er.r, physOff, loc.size)), nil
		}
		validRead := min(loc.validDataLen, avail)
		if validRead <= 0 {
			return &exfatZeroReader{rem: loc.size}, nil
		}
		if validRead == loc.size {
			return io.NopCloser(io.NewSectionReader(er.r, physOff, loc.size)), nil
		}
		return io.NopCloser(io.MultiReader(
			io.NewSectionReader(er.r, physOff, validRead),
			&exfatZeroReader{rem: loc.size - validRead},
		)), nil
	}

	clusters := er.collectClusters(loc.firstCluster, loc.validDataLen, false)
	return &exfatClusterReader{
		er:       er,
		clusters: clusters,
		validRem: loc.validDataLen,
		rem:      loc.size,
	}, nil
}

func (er *exfatReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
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

func (er *exfatReader) Close() error { return nil }

type exfatZeroReader struct {
	rem int64
}

func (z *exfatZeroReader) Read(p []byte) (int, error) {
	if z.rem <= 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), z.rem))
	clear(p[:n])
	z.rem -= int64(n)
	return n, nil
}

func (z *exfatZeroReader) Close() error { return nil }

type exfatClusterReader struct {
	er       *exfatReader
	clusters []uint32
	idx      int
	off      int64
	validRem int64
	rem      int64
}

func (s *exfatClusterReader) Read(p []byte) (int, error) {
	if s.rem <= 0 {
		return 0, io.EOF
	}
	if s.validRem <= 0 || s.idx >= len(s.clusters) {
		n := int(min(int64(len(p)), s.rem))
		clear(p[:n])
		s.rem -= int64(n)
		return n, nil
	}
	for s.validRem > 0 && s.idx < len(s.clusters) {
		avail := min(s.er.clusterSize-s.off, s.validRem)
		if avail <= 0 {
			s.idx++
			s.off = 0
			continue
		}
		// Coalesce contiguous subsequent clusters into one ReadAt when len(p) exceeds a single cluster.
		runIdx := s.idx
		for avail < int64(len(p)) && avail < s.validRem && runIdx+1 < len(s.clusters) &&
			s.clusters[runIdx+1] == s.clusters[runIdx]+1 {
			runIdx++
			avail = min(avail+s.er.clusterSize, s.validRem)
		}
		take := int(min(int64(len(p)), avail))
		physOff := s.er.clusterOffset(s.clusters[s.idx]) + s.off
		if physOff < 0 || physOff >= s.er.size {
			clear(p[:take])
			consumed := int64(take)
			s.advanceClusters(consumed)
			return take, nil
		}
		readCap := int(min(int64(take), s.er.size-physOff))
		n, err := s.er.r.ReadAt(p[:readCap], physOff)
		if n < take && (err == nil || err == io.EOF) {
			clear(p[n:take])
			n = take
			err = nil
		}
		if n > 0 {
			s.advanceClusters(int64(n))
		}
		if err == io.EOF && n > 0 {
			return n, nil
		}
		return n, err
	}
	if s.rem > 0 {
		n := int(min(int64(len(p)), s.rem))
		clear(p[:n])
		s.rem -= int64(n)
		return n, nil
	}
	return 0, io.EOF
}

func (s *exfatClusterReader) advanceClusters(consumed int64) {
	s.validRem -= consumed
	s.rem -= consumed
	totalOff := s.off + consumed
	if totalOff < s.er.clusterSize {
		s.off = totalOff
		return
	}
	s.idx += int(totalOff / s.er.clusterSize)
	s.off = totalOff % s.er.clusterSize
}

func (s *exfatClusterReader) Close() error { return nil }
