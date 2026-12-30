// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

type mountedPartition struct {
	prefix     string
	scheme     string
	formatID   string
	size       int64
	reader     ArchiveReader
	dirEntryID EntryID
}

type partEntryRef struct {
	partIdx int
	origID  EntryID
	prefix  string
}

type multiPartitionReader struct {
	parts   []mountedPartition
	entries []Entry
	refs    []partEntryRef
	wrapped string
}

func (m *multiPartitionReader) Caps() ReaderCaps {
	return ReaderCaps{
		FormatID:        "disk",
		Topology:        TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (m *multiPartitionReader) Comment() string  { return "" }
func (m *multiPartitionReader) Entries() []Entry { return m.entries }

func (m *multiPartitionReader) Close() error {
	var firstErr error
	for _, p := range m.parts {
		if p.reader != nil {
			if err := p.reader.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (m *multiPartitionReader) Open(name string) (fs.File, error) {
	return OpenFSByPath(m, name)
}

func (m *multiPartitionReader) OpenEntry(ctx context.Context, id EntryID) (io.ReadCloser, error) {
	idx := int(id)
	if idx < 0 || idx >= len(m.refs) {
		return nil, ErrEntryNotFound
	}
	ref := m.refs[idx]
	if ref.partIdx < 0 || ref.partIdx >= len(m.parts) || m.parts[ref.partIdx].reader == nil {
		return nil, ErrEntryNotFound
	}
	return m.parts[ref.partIdx].reader.OpenEntry(ctx, ref.origID)
}

func (m *multiPartitionReader) ExtractBatch(ctx context.Context, targets []EntryID, sink EntrySink) error {
	if sink == nil {
		return fmt.Errorf("vfs/disk: nil EntrySink")
	}
	if len(targets) == 0 {
		targets = make([]EntryID, len(m.entries))
		for i := range m.entries {
			targets[i] = EntryID(i)
		}
	}
	byPart := make(map[int][]EntryID)
	var partDirs []Entry
	for _, id := range targets {
		idx := int(id)
		if idx < 0 || idx >= len(m.entries) || idx >= len(m.refs) {
			continue
		}
		ref := m.refs[idx]
		if ref.partIdx == -1 {
			partDirs = append(partDirs, m.entries[idx])
			continue
		}
		byPart[ref.partIdx] = append(byPart[ref.partIdx], ref.origID)
	}
	for i := range partDirs {
		if err := ctx.Err(); err != nil {
			return err
		}
		dirCopy := partDirs[i]
		if err := sink.ConsumeEntry(ctx, &dirCopy, bytes.NewReader(nil)); err != nil {
			return err
		}
	}
	for i := range m.parts {
		subIDs := byPart[i]
		if len(subIDs) == 0 || m.parts[i].reader == nil {
			continue
		}
		ps := &partitionPrefixSink{
			inner:  sink,
			prefix: m.parts[i].prefix,
			partID: m.parts[i].dirEntryID,
		}
		if err := m.parts[i].reader.ExtractBatch(ctx, subIDs, ps); err != nil {
			return err
		}
	}
	return nil
}

type partitionPrefixSink struct {
	inner  EntrySink
	prefix string
	partID EntryID
}

func (p *partitionPrefixSink) ConsumeEntry(ctx context.Context, entry *Entry, r io.Reader) error {
	if entry == nil {
		return nil
	}
	cp := *entry
	cp.Path = joinPartitionPath(p.prefix, entry.Path, entry.IsDir())
	return p.inner.ConsumeEntry(ctx, &cp, r)
}

func (p *partitionPrefixSink) ThreadSafe() bool {
	return p.inner.ThreadSafe()
}

func joinPartitionPath(prefix, subPath string, isDir bool) string {
	clean := strings.Trim(strings.ReplaceAll(subPath, "\\", "/"), "/")
	joined := prefix
	if clean != "" {
		joined = prefix + "/" + clean
	}
	if isDir && !strings.HasSuffix(joined, "/") {
		joined += "/"
	}
	return joined
}

func sanitizePartitionSegment(raw string) string {
	raw = strings.Map(func(r rune) rune {
		switch {
		case r == '/' || r == '\\' || r == ':' || r == 0 || r < 0x20:
			return '-'
		default:
			return r
		}
	}, strings.TrimSpace(raw))
	raw = strings.Trim(raw, ". ")
	if len(raw) > 48 {
		raw = strings.TrimSpace(raw[:48])
	}
	return raw
}

func partitionSchemeName(sp PartitionSpan) string {
	switch {
	case sp.IsGPT:
		return "GPT"
	case sp.IsAPM:
		return "APM"
	default:
		return "MBR"
	}
}

func mbrTypeShortLabel(t byte) string {
	switch t {
	case 0x01, 0x04, 0x06, 0x0b, 0x0c, 0x0e:
		return "FAT"
	case 0x07:
		return "NTFS/exFAT"
	case 0x82:
		return "Swap"
	case 0x83:
		return "Linux"
	case 0x8e:
		return "LVM"
	case 0xaf:
		return "HFS+"
	case 0xef:
		return "EFI"
	default:
		return fmt.Sprintf("Type 0x%02X", t)
	}
}

func formatPartitionLabel(idx int, sp PartitionSpan, fsID string) string {
	customName := sanitizePartitionSegment(sp.GPTName)
	if customName == "" {
		customName = sanitizePartitionSegment(sp.APMName)
	}
	typeTag := strings.ToUpper(strings.TrimSpace(fsID))
	if typeTag == "" {
		switch {
		case sp.IsAPM && sp.APMType != "":
			typeTag = sanitizePartitionSegment(sp.APMType)
		case !sp.IsGPT && !sp.IsAPM && sp.MBRType != 0:
			typeTag = mbrTypeShortLabel(sp.MBRType)
		case sp.IsGPT:
			typeTag = "GPT Unformatted"
		default:
			typeTag = "Raw Partition"
		}
	}
	if customName != "" {
		return fmt.Sprintf("Partition %d - %s (%s)", idx, customName, typeTag)
	}
	return fmt.Sprintf("Partition %d (%s)", idx, typeTag)
}

func isDirectRootArchiveOrISO(head []byte) bool {
	// Reject accidental outer probing against partition-aware filesystems; check standard container magics at offset 0.
	if len(head) >= 4 && (head[0] == 'P' && head[1] == 'K' ||
		head[0] == '7' && head[1] == 'z' ||
		head[0] == 'R' && head[1] == 'a' && head[2] == 'r' ||
		head[0] == 'M' && head[1] == 'S' && head[2] == 'C' && head[3] == 'F' ||
		head[0] == 'M' && head[1] == 'S' && head[2] == 'W' && head[3] == 'I' ||
		head[0] == 'h' && head[1] == 's' && head[2] == 'q' && head[3] == 's') {
		return true
	}
	if len(head) >= 263 && string(head[257:262]) == "ustar" {
		return true
	}
	return false
}

func tryOpenPartitionedDisk(ctx context.Context, reg *Registry, r io.ReaderAt, opts OpenOptions) (ArchiveReader, bool, error) {
	if r == nil || opts.Size < 1024 {
		return nil, false, nil
	}
	headLen := int(min(opts.Size, 4096))
	head := make([]byte, headLen)
	hn, _ := r.ReadAt(head, 0)
	head = head[:hn]
	if isDirectRootArchiveOrISO(head) {
		return nil, false, nil
	}

	diskR, diskSize, wrapped := UnwrapDiskContainer(r, opts.Size, head)
	if diskR == nil || diskSize < 1024 {
		diskR = r
		diskSize = opts.Size
	}
	spans := DiscoverDiskPartitions(diskR, diskSize)
	if len(spans) == 0 {
		return nil, false, nil
	}

	ordered := slices.Clone(spans)
	slices.SortFunc(ordered, func(a, b PartitionSpan) int {
		if a.Offset != b.Offset {
			return cmp.Compare(a.Offset, b.Offset)
		}
		return cmp.Compare(a.Size, b.Size)
	})

	type partCandidate struct {
		span   PartitionSpan
		reader ArchiveReader
		fsID   string
	}
	candidates := make([]partCandidate, 0, len(ordered))
	openedCount := 0
	for _, sp := range ordered {
		if sp.Offset <= 0 || sp.Size < 512 || sp.Offset+sp.Size > diskSize {
			continue
		}
		partR := io.NewSectionReader(diskR, sp.Offset, sp.Size)
		ar, openErr := reg.openDirectMinScore(ctx, partR, OpenOptions{
			Size:     sp.Size,
			Password: opts.Password,
		}, 50)
		if openErr == nil && ar != nil {
			openedCount++
			candidates = append(candidates, partCandidate{
				span:   sp,
				reader: ar,
				fsID:   ar.Caps().FormatID,
			})
		} else {
			candidates = append(candidates, partCandidate{
				span: sp,
			})
		}
	}

	if openedCount == 0 {
		return nil, false, nil
	}

	closeAll := func() {
		for _, c := range candidates {
			if c.reader != nil {
				_ = c.reader.Close()
			}
		}
	}

	// Support hybrid ISO/UDF + ESP disk images: if the whole disk opens directly as iso/udf, preserve it cleanly too.
	var hybridPrefix string
	var hybridISO ArchiveReader
	if diskSize >= 36864 {
		var isoSig [6]byte
		if n, _ := diskR.ReadAt(isoSig[:], 32768+1); n == 5 && string(isoSig[:5]) == "CD001" {
			if drv, ok := reg.Driver("iso"); ok {
				if isoAr, err := drv.Open(ctx, diskR, OpenOptions{Size: diskSize, Password: opts.Password}); err == nil {
					hybridISO = isoAr
					hybridPrefix = "ISO 9660"
				}
			}
		}
	}

	mpr := &multiPartitionReader{
		wrapped: wrapped,
	}
	usedPrefixes := make(map[string]bool)
	uniquePrefix := func(base string) string {
		clean := path.Clean(base)
		if clean == "." || clean == "/" {
			clean = "Partition"
		}
		if !usedPrefixes[clean] {
			usedPrefixes[clean] = true
			return clean
		}
		for n := 2; ; n++ {
			cand := fmt.Sprintf("%s #%d", clean, n)
			if !usedPrefixes[cand] {
				usedPrefixes[cand] = true
				return cand
			}
		}
	}

	appendMountedPart := func(prefix, scheme, fmtID string, partSize int64, ar ArchiveReader) {
		pIdx := len(mpr.parts)
		dirID := EntryID(len(mpr.entries))
		var rawSum int64
		if ar != nil {
			for _, se := range ar.Entries() {
				if !se.IsDir() && se.UncompressedSize > 0 {
					rawSum += se.UncompressedSize
				}
			}
		} else {
			rawSum = partSize
		}
		method := scheme
		if fmtID != "" {
			method = scheme + "/" + strings.ToUpper(fmtID)
		} else {
			method = scheme + "/Unformatted"
		}
		mpr.parts = append(mpr.parts, mountedPartition{
			prefix:     prefix,
			scheme:     scheme,
			formatID:   fmtID,
			size:       partSize,
			reader:     ar,
			dirEntryID: dirID,
		})
		mpr.entries = append(mpr.entries, Entry{
			ID:               dirID,
			StreamID:         int32(pIdx),
			RawName:          []byte(prefix),
			Path:             prefix + "/",
			UncompressedSize: rawSum,
			CompressedSize:   partSize,
			Mode:             fs.ModeDir | 0o755,
			UID:              -1,
			GID:              -1,
			Method:           method,
			Flags:            EntryFlagRawUTF8,
		})
		mpr.refs = append(mpr.refs, partEntryRef{
			partIdx: -1,
			origID:  dirID,
			prefix:  prefix,
		})

		if ar == nil {
			return
		}
		for _, se := range ar.Entries() {
			cleanSub := strings.Trim(strings.ReplaceAll(se.Path, "\\", "/"), "/")
			if cleanSub == "" {
				continue
			}
			newID := EntryID(len(mpr.entries))
			fullPath := prefix + "/" + cleanSub
			if se.IsDir() && !strings.HasSuffix(fullPath, "/") {
				fullPath += "/"
			}
			ne := se
			ne.ID = newID
			ne.StreamID = int32(pIdx)
			ne.Path = fullPath
			if len(se.RawName) > 0 {
				rawClean := bytes.Trim(bytes.ReplaceAll(se.RawName, []byte("\\"), []byte("/")), "/")
				ne.RawName = make([]byte, len(prefix)+1+len(rawClean))
				copy(ne.RawName, prefix)
				ne.RawName[len(prefix)] = '/'
				copy(ne.RawName[len(prefix)+1:], rawClean)
			} else {
				ne.RawName = []byte(fullPath)
			}
			mpr.entries = append(mpr.entries, ne)
			mpr.refs = append(mpr.refs, partEntryRef{
				partIdx: pIdx,
				origID:  se.ID,
				prefix:  prefix,
			})
			if opts.OnEntryIndexed != nil {
				opts.OnEntryIndexed(1)
			}
		}
	}

	if hybridISO != nil {
		appendMountedPart(uniquePrefix(hybridPrefix), "ISO", "iso", diskSize, hybridISO)
	}
	for i, c := range candidates {
		prefix := uniquePrefix(formatPartitionLabel(i+1, c.span, c.fsID))
		appendMountedPart(prefix, partitionSchemeName(c.span), c.fsID, c.span.Size, c.reader)
	}
	if len(mpr.parts) == 0 {
		closeAll()
		return nil, false, nil
	}
	return mpr, true, nil
}
