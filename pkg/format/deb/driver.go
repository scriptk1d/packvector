// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deb

import (
	stdtar "archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

var debArMagic = []byte("!<arch>\n")

const (
	maxDebStringTableBytes = 16 << 20
	maxDebBSDNameBytes     = 4096
	maxIPKInnerTarBytes    = 512 << 20
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements reading, writing, and extraction for Debian & OpenWrt binary packages (.deb, .udeb, .ipk)
// without importing sibling format packages by delegating inner tarballs and outer ar through vfs.DefaultRegistry.
type Driver struct{}

func (Driver) ID() string           { return "deb" }
func (Driver) Extensions() []string { return []string{".deb", ".udeb", ".ipk"} }

func hasDebExtension(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".deb") || strings.HasSuffix(lower, ".udeb") || strings.HasSuffix(lower, ".ipk")
}

func looksLikeTarWrappedDebOrIPK(p vfs.ProbeContext) bool {
	if p.Source == nil || p.Size <= 0 {
		return false
	}
	var tr *stdtar.Reader
	var closer io.Closer
	if len(p.Header) >= 263 && string(p.Header[257:262]) == "ustar" {
		tr = stdtar.NewReader(io.NewSectionReader(p.Source, 0, min(p.Size, 128<<10)))
	} else if sc, ok := codec.DefaultRegistry.Detect(p.Header, "", false); ok {
		rc, err := sc.NewReader(io.NewSectionReader(p.Source, 0, min(p.Size, 128<<10)), 1)
		if err != nil {
			return false
		}
		closer = rc
		tr = stdtar.NewReader(rc)
	} else {
		return false
	}
	if closer != nil {
		defer closer.Close()
	}

	var hasDebianBinary, hasPkgTar bool
	for range 8 {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		base := path.Base(strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "./"))
		if base == "debian-binary" {
			hasDebianBinary = true
		} else if strings.HasPrefix(base, "data.tar") || strings.HasPrefix(base, "control.tar") {
			hasPkgTar = true
		}
		if hasDebianBinary && hasPkgTar {
			return true
		}
	}
	return hasDebianBinary
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 68 && bytes.Equal(p.Header[:8], debArMagic) {
		firstMember := strings.TrimSpace(string(p.Header[8:24]))
		if strings.HasPrefix(firstMember, "debian-binary") {
			return 100
		}
		if strings.HasPrefix(firstMember, "#1/") && len(p.Header) >= 81 {
			if strings.HasPrefix(string(p.Header[68:]), "debian-binary") {
				return 100
			}
		}
	}
	if hasDebExtension(p.Name) {
		if looksLikeTarWrappedDebOrIPK(p) {
			return 99
		}
		return 50
	}
	return 0
}

type debBufferedEntrySink interface {
	ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error
}

type debPrefixSink struct {
	prefix string
	nextID *atomic.Uint64
	inner  vfs.EntrySink
}

func (s *debPrefixSink) ThreadSafe() bool { return s.inner.ThreadSafe() }

func (s *debPrefixSink) buildEntry(subEntry *vfs.Entry) (vfs.Entry, bool) {
	clean := strings.TrimPrefix(subEntry.Path, "./")
	if clean == "" || clean == "." {
		return vfs.Entry{}, false
	}
	pe := *subEntry
	pe.ID = vfs.EntryID(s.nextID.Add(1) - 1)
	if s.prefix != "" {
		pe.Path = s.prefix + clean
		pe.RawName = []byte(pe.Path)
	} else {
		pe.Path = clean
		if len(clean) != len(subEntry.Path) {
			pe.RawName = []byte(pe.Path)
		}
	}
	pe.Method = "DEB/" + subEntry.Method
	return pe, true
}

func (s *debPrefixSink) ConsumeEntry(ctx context.Context, subEntry *vfs.Entry, r io.Reader) error {
	pe, ok := s.buildEntry(subEntry)
	if !ok {
		return nil
	}
	return s.inner.ConsumeEntry(ctx, &pe, r)
}

type debBufferedPrefixSink struct {
	*debPrefixSink
	bufInner debBufferedEntrySink
}

func (s *debBufferedPrefixSink) ConsumeBufferedEntry(ctx context.Context, subEntry *vfs.Entry, payload []byte) error {
	pe, ok := s.buildEntry(subEntry)
	if !ok {
		return nil
	}
	return s.bufInner.ConsumeBufferedEntry(ctx, &pe, payload)
}

func (Driver) CanDirectExtract(_ context.Context, p vfs.ProbeContext) bool {
	return len(p.Header) >= 68 && bytes.Equal(p.Header[:8], debArMagic)
}

func (Driver) ExtractDirect(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions, sink vfs.EntrySink) error {
	members, err := scanDebMembers(r, opts.Size)
	if err != nil {
		return err
	}
	tarDrv, ok := vfs.DefaultRegistry.Driver("tar")
	if !ok {
		return vfs.ErrUnsupportedFormat
	}
	directTar, hasDirectTar := tarDrv.(vfs.DirectExtractDriver)
	bufInner, hasBufInner := sink.(debBufferedEntrySink)

	var (
		nextID    atomic.Uint64
		extracted int
	)
	for _, m := range members {
		if m.name == "debian-binary" {
			continue
		}
		prefix := ""
		if strings.HasPrefix(m.name, "control.tar") {
			prefix = "DEBIAN/"
		} else if !strings.HasPrefix(m.name, "data.tar") {
			continue
		}
		extracted++

		subSrc := io.NewSectionReader(r, m.offset, m.size)
		subOpts := vfs.OpenOptions{
			Name:        m.name,
			Size:        m.size,
			Concurrency: opts.Concurrency,
		}
		baseSink := &debPrefixSink{
			prefix: prefix,
			nextID: &nextID,
			inner:  sink,
		}
		var subSink vfs.EntrySink = baseSink
		if hasBufInner {
			subSink = &debBufferedPrefixSink{
				debPrefixSink: baseSink,
				bufInner:      bufInner,
			}
		}

		if hasDirectTar {
			var hdrBuf [512]byte
			hn, _ := subSrc.ReadAt(hdrBuf[:], 0)
			if directTar.CanDirectExtract(ctx, vfs.ProbeContext{
				Name:   m.name,
				Size:   m.size,
				Header: hdrBuf[:hn],
				Source: subSrc,
			}) {
				if err := directTar.ExtractDirect(ctx, subSrc, subOpts, subSink); err != nil {
					return err
				}
				continue
			}
		}

		subAr, err := tarDrv.Open(ctx, subSrc, subOpts)
		if err != nil {
			return err
		}
		extErr := subAr.ExtractBatch(ctx, nil, subSink)
		clErr := subAr.Close()
		if extErr != nil {
			return extErr
		}
		if clErr != nil {
			return clErr
		}
	}
	if extracted == 0 {
		return vfs.ErrUnsupportedFormat
	}
	return nil
}

type subRef struct {
	reader vfs.ArchiveReader
	subID  vfs.EntryID
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	var magic [8]byte
	n, _ := r.ReadAt(magic[:], 0)
	var (
		members []debMemberSlice
		err     error
	)
	if n == 8 && bytes.Equal(magic[:], debArMagic) {
		members, err = scanDebMembers(r, opts.Size)
	} else {
		members, err = scanTarWrappedDebMembers(ctx, r, opts.Size, opts.Concurrency)
	}
	if err != nil {
		return nil, err
	}

	var (
		subReaders []vfs.ArchiveReader
		entries    []vfs.Entry
		refs       []subRef
	)
	for _, m := range members {
		if m.name == "debian-binary" {
			continue
		}
		prefix := ""
		if strings.HasPrefix(m.name, "control.tar") {
			prefix = "DEBIAN/"
		} else if !strings.HasPrefix(m.name, "data.tar") {
			continue
		}

		subSrc := m.src
		if subSrc == nil {
			subSrc = io.NewSectionReader(r, m.offset, m.size)
		}
		subAr, err := vfs.DefaultRegistry.Open(ctx, subSrc, vfs.OpenOptions{
			Name:           m.name,
			Size:           m.size,
			Concurrency:    opts.Concurrency,
			OnEntryIndexed: opts.OnEntryIndexed,
		})
		if err != nil {
			for _, sr := range subReaders {
				_ = sr.Close()
			}
			return nil, err
		}
		subReaders = append(subReaders, subAr)
		subEntries := subAr.Entries()
		entries = slices.Grow(entries, len(subEntries))
		refs = slices.Grow(refs, len(subEntries))
		for i := range subEntries {
			se := &subEntries[i]
			clean := strings.TrimPrefix(se.Path, "./")
			if clean == "" || clean == "." {
				continue
			}
			merged := *se
			merged.ID = vfs.EntryID(len(entries))
			if prefix != "" {
				merged.Path = prefix + clean
			} else {
				merged.Path = clean
			}
			merged.RawName = []byte(merged.Path)
			merged.Method = "DEB/" + se.Method
			entries = append(entries, merged)
			refs = append(refs, subRef{reader: subAr, subID: se.ID})
		}
	}

	if len(subReaders) == 0 {
		return nil, vfs.ErrUnsupportedFormat
	}
	return &archiveReader{
		subs:    subReaders,
		entries: entries,
		refs:    refs,
	}, nil
}

type debMemberSlice struct {
	name   string
	offset int64
	size   int64
	src    io.ReaderAt
}

func scanDebMembers(r io.ReaderAt, total int64) ([]debMemberSlice, error) {
	if total < 68 {
		return nil, vfs.ErrCorruptArchive
	}
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil || !bytes.Equal(magic[:], debArMagic) {
		return nil, vfs.ErrUnsupportedFormat
	}
	var (
		out     []debMemberSlice
		gnuStrs []byte
		hdr     [60]byte
	)
	off := int64(8)
	for off+60 <= total {
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			return nil, err
		}
		if hdr[58] != '`' || hdr[59] != '\n' {
			return nil, vfs.ErrCorruptArchive
		}
		rawName := strings.TrimRight(string(hdr[0:16]), " ")
		sz, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		if err != nil || sz < 0 || sz > total-off-60 {
			return nil, vfs.ErrCorruptArchive
		}
		dataOff := off + 60
		nextOff := dataOff + sz
		if nextOff%2 != 0 {
			nextOff++
		}
		if rawName == "//" {
			if sz > maxDebStringTableBytes {
				return nil, vfs.ErrCorruptArchive
			}
			gnuStrs = make([]byte, sz)
			if _, err := r.ReadAt(gnuStrs, dataOff); err != nil && err != io.EOF {
				return nil, err
			}
			off = nextOff
			continue
		}

		name := strings.TrimSuffix(rawName, "/")
		dataSz := sz
		if strings.HasPrefix(rawName, "#1/") {
			extLen, convErr := strconv.Atoi(rawName[3:])
			if convErr != nil || extLen <= 0 || extLen > maxDebBSDNameBytes || int64(extLen) > sz {
				return nil, vfs.ErrCorruptArchive
			}
			nb := make([]byte, extLen)
			if _, err := r.ReadAt(nb, dataOff); err != nil && err != io.EOF {
				return nil, err
			}
			name = strings.TrimRight(string(nb), "\x00")
			dataOff += int64(extLen)
			dataSz -= int64(extLen)
		} else if strings.HasPrefix(rawName, "/") && len(gnuStrs) > 0 {
			idx, pErr := strconv.Atoi(rawName[1:])
			if pErr == nil && idx >= 0 && idx < len(gnuStrs) {
				end := bytes.IndexByte(gnuStrs[idx:], '\n')
				if end < 0 {
					end = len(gnuStrs) - idx
				}
				name = strings.TrimSuffix(string(gnuStrs[idx:idx+end]), "/")
			}
		}
		out = append(out, debMemberSlice{
			name:   name,
			offset: dataOff,
			size:   dataSz,
		})
		off = nextOff
	}
	return out, nil
}

func scanTarWrappedDebMembers(ctx context.Context, r io.ReaderAt, total int64, concurrency int) ([]debMemberSlice, error) {
	if total <= 0 {
		return nil, vfs.ErrUnsupportedFormat
	}
	probe := vfs.BuildProbeContext("", total, r)
	var (
		stream io.Reader
		closer io.Closer
	)
	if len(probe.Header) >= 263 && string(probe.Header[257:262]) == "ustar" {
		stream = io.NewSectionReader(r, 0, total)
	} else if sc, ok := codec.DefaultRegistry.Detect(probe.Header, "", false); ok {
		rc, err := sc.NewReader(io.NewSectionReader(r, 0, total), concurrency)
		if err != nil {
			return nil, err
		}
		stream = rc
		closer = rc
	} else {
		return nil, vfs.ErrUnsupportedFormat
	}
	if closer != nil {
		defer closer.Close()
	}

	tr := stdtar.NewReader(stream)
	var (
		out             []debMemberSlice
		hasDebianBinary bool
		hasDataTar      bool
	)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.FileInfo().IsDir() {
			continue
		}
		base := path.Base(strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "./"))
		if base == "debian-binary" {
			hasDebianBinary = true
			out = append(out, debMemberSlice{name: base})
			continue
		}
		if !strings.HasPrefix(base, "control.tar") && !strings.HasPrefix(base, "data.tar") {
			continue
		}
		if hdr.Size < 0 || hdr.Size > maxIPKInnerTarBytes {
			return nil, vfs.ErrCorruptArchive
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxIPKInnerTarBytes+1))
		if err != nil || int64(len(data)) > maxIPKInnerTarBytes {
			return nil, vfs.ErrCorruptArchive
		}
		if strings.HasPrefix(base, "data.tar") {
			hasDataTar = true
		}
		out = append(out, debMemberSlice{
			name: base,
			size: int64(len(data)),
			src:  bytes.NewReader(data),
		})
	}
	if !hasDebianBinary || !hasDataTar {
		return nil, vfs.ErrUnsupportedFormat
	}
	return out, nil
}

type archiveReader struct {
	subs    []vfs.ArchiveReader
	entries []vfs.Entry
	refs    []subRef
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:    "deb",
		Topology:    vfs.TopologySequential,
		VolumeCount: 1,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }

func (r *archiveReader) Close() error {
	var firstErr error
	for _, s := range r.subs {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.refs) {
		return nil, vfs.ErrEntryNotFound
	}
	ref := r.refs[id]
	return ref.reader.OpenEntry(ctx, ref.subID)
}

const debNoEntryID = ^vfs.EntryID(0)

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	allEntries := len(targets) == 0
	bufInner, hasBufInner := sink.(debBufferedEntrySink)

	for _, sub := range r.subs {
		subCount := len(sub.Entries())
		subToParent := make([]vfs.EntryID, subCount)
		for i := range subToParent {
			subToParent[i] = debNoEntryID
		}

		var (
			subTargets []vfs.EntryID
			matched    int
		)
		if allEntries {
			for pid, ref := range r.refs {
				if ref.reader == sub && int(ref.subID) < subCount {
					subToParent[ref.subID] = vfs.EntryID(pid)
					matched++
				}
			}
		} else {
			for _, id := range targets {
				if int(id) >= len(r.refs) {
					continue
				}
				ref := r.refs[id]
				if ref.reader == sub && int(ref.subID) < subCount {
					if subToParent[ref.subID] == debNoEntryID {
						subTargets = append(subTargets, ref.subID)
						matched++
					}
					subToParent[ref.subID] = id
				}
			}
		}
		if matched == 0 {
			continue
		}

		base := &debRemapSink{
			parentEntries: r.entries,
			subToParent:   subToParent,
			inner:         sink,
		}
		var proxy vfs.EntrySink = base
		if hasBufInner {
			proxy = &debBufferedRemapSink{
				debRemapSink: base,
				bufInner:     bufInner,
			}
		}
		if err := sub.ExtractBatch(ctx, subTargets, proxy); err != nil {
			return err
		}
	}
	return nil
}

type debRemapSink struct {
	parentEntries []vfs.Entry
	subToParent   []vfs.EntryID
	inner         vfs.EntrySink
}

func (s *debRemapSink) ThreadSafe() bool { return s.inner.ThreadSafe() }

func (s *debRemapSink) lookup(subID vfs.EntryID) (vfs.Entry, bool) {
	if int(subID) >= len(s.subToParent) {
		return vfs.Entry{}, false
	}
	pid := s.subToParent[subID]
	if pid == debNoEntryID {
		return vfs.Entry{}, false
	}
	return s.parentEntries[pid], true
}

func (s *debRemapSink) ConsumeEntry(ctx context.Context, subEntry *vfs.Entry, r io.Reader) error {
	pe, ok := s.lookup(subEntry.ID)
	if !ok {
		return nil
	}
	return s.inner.ConsumeEntry(ctx, &pe, r)
}

type debBufferedRemapSink struct {
	*debRemapSink
	bufInner debBufferedEntrySink
}

func (s *debBufferedRemapSink) ConsumeBufferedEntry(ctx context.Context, subEntry *vfs.Entry, payload []byte) error {
	pe, ok := s.lookup(subEntry.ID)
	if !ok {
		return nil
	}
	return s.bufInner.ConsumeBufferedEntry(ctx, &pe, payload)
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "deb",
		MinLevel:       0,
		MaxLevel:       9,
		DefaultLevel:   3,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newDebWriter(ctx, w, opts)
}
