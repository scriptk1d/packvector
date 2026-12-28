// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deb

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

var debArMagic = []byte("!<arch>\n")

func init() {
	vfs.Register(Driver{})
}

// Driver implements read and extraction for Debian binary packages (.deb, .udeb, .ipk)
// without importing sibling format packages by delegating inner tarballs through vfs.DefaultRegistry.
type Driver struct{}

func (Driver) ID() string           { return "deb" }
func (Driver) Extensions() []string { return []string{".deb", ".udeb", ".ipk"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 84 && bytes.Equal(p.Header[:8], debArMagic) {
		firstMember := strings.TrimSpace(string(p.Header[8:24]))
		if strings.HasPrefix(firstMember, "debian-binary") {
			return 100
		}
	}
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".deb") || strings.HasSuffix(lower, ".udeb") {
		return 50
	}
	return 0
}

type subRef struct {
	reader vfs.ArchiveReader
	subID  vfs.EntryID
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	slices, err := scanDebMembers(r, opts.Size)
	if err != nil {
		return nil, err
	}

	var (
		subReaders []vfs.ArchiveReader
		entries    []vfs.Entry
		refs       []subRef
	)
	for _, m := range slices {
		if m.name == "debian-binary" {
			continue
		}
		prefix := ""
		if strings.HasPrefix(m.name, "control.tar") {
			prefix = "DEBIAN/"
		} else if !strings.HasPrefix(m.name, "data.tar") {
			continue
		}

		sec := io.NewSectionReader(r, m.offset, m.size)
		subAr, err := vfs.DefaultRegistry.Open(ctx, sec, vfs.OpenOptions{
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
		for _, se := range subAr.Entries() {
			clean := strings.TrimPrefix(se.Path, "./")
			if clean == "" || clean == "." {
				continue
			}
			merged := se
			merged.ID = vfs.EntryID(len(entries))
			merged.Path = prefix + clean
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
}

func scanDebMembers(r io.ReaderAt, total int64) ([]debMemberSlice, error) {
	if total < 68 {
		return nil, vfs.ErrCorruptArchive
	}
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil || !bytes.Equal(magic[:], debArMagic) {
		return nil, vfs.ErrUnsupportedFormat
	}
	var out []debMemberSlice
	var hdr [60]byte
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
		if err != nil || sz < 0 || off+60+sz > total {
			return nil, vfs.ErrCorruptArchive
		}
		name := strings.TrimSuffix(rawName, "/")
		dataOff := off + 60
		dataSz := sz
		if strings.HasPrefix(rawName, "#1/") {
			extLen, _ := strconv.Atoi(rawName[3:])
			if extLen > 0 && int64(extLen) <= sz {
				nb := make([]byte, extLen)
				_, _ = r.ReadAt(nb, dataOff)
				name = strings.TrimRight(string(nb), "\x00")
				dataOff += int64(extLen)
				dataSz -= int64(extLen)
			}
		}
		out = append(out, debMemberSlice{
			name:   name,
			offset: dataOff,
			size:   dataSz,
		})
		off += 60 + sz
		if off%2 != 0 {
			off++
		}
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

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	byReader := make(map[vfs.ArchiveReader]map[vfs.EntryID]vfs.EntryID)
	for _, id := range targets {
		if int(id) >= len(r.refs) {
			continue
		}
		ref := r.refs[id]
		if byReader[ref.reader] == nil {
			byReader[ref.reader] = make(map[vfs.EntryID]vfs.EntryID)
		}
		byReader[ref.reader][ref.subID] = id
	}

	for _, sub := range r.subs {
		mapping := byReader[sub]
		if len(mapping) == 0 {
			continue
		}
		subTargets := make([]vfs.EntryID, 0, len(mapping))
		for sid := range mapping {
			subTargets = append(subTargets, sid)
		}
		proxy := &debRemapSink{
			parentEntries: r.entries,
			subToParent:   mapping,
			inner:         sink,
		}
		if err := sub.ExtractBatch(ctx, subTargets, proxy); err != nil {
			return err
		}
	}
	return nil
}

type debRemapSink struct {
	parentEntries []vfs.Entry
	subToParent   map[vfs.EntryID]vfs.EntryID
	inner         vfs.EntrySink
}

func (s *debRemapSink) ThreadSafe() bool { return s.inner.ThreadSafe() }

func (s *debRemapSink) ConsumeEntry(ctx context.Context, subEntry *vfs.Entry, r io.Reader) error {
	pid, ok := s.subToParent[subEntry.ID]
	if !ok {
		return nil
	}
	pe := s.parentEntries[pid]
	return s.inner.ConsumeEntry(ctx, &pe, r)
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) { return vfs.WriterCaps{}, false }

func (Driver) Create(_ context.Context, _ io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return nil, vfs.ErrReadOnlyFormat
}
