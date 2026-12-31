// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nwaples/rardecode/v2"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

var (
	rar4Magic = []byte{'R', 'a', 'r', '!', 0x1A, 0x07, 0x00}
	rar5Magic = []byte{'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00}
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go read and extraction for RAR4 and RAR5 archives without proprietary unRAR code.
type Driver struct{}

func (Driver) ID() string           { return "rar" }
func (Driver) Extensions() []string { return []string{".rar", ".cbr"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 8 && bytes.Equal(p.Header[:8], rar5Magic) {
		return 100
	}
	if len(p.Header) >= 7 && bytes.Equal(p.Header[:7], rar4Magic) {
		return 100
	}
	if len(p.Header) > 8 && (bytes.Contains(p.Header, rar5Magic) || bytes.Contains(p.Header, rar4Magic)) {
		return 88
	}
	if p.Source != nil && vfs.LooksLikeExecutableStub(p) {
		if findRarSFXOffset(p.Source, p.Size) > 0 {
			return 88
		}
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".rar") {
		return 45
	}
	return 0
}

func findRarSFXOffset(r io.ReaderAt, size int64) int64 {
	if off := vfs.FindSignatureInPrefix(r, size, rar5Magic, vfs.DefaultSFXScanLimit); off >= 0 {
		return off
	}
	return vfs.FindSignatureInPrefix(r, size, rar4Magic, vfs.DefaultSFXScanLimit)
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	src := r
	totalSize := opts.Size
	isSFX := false

	var head [8]byte
	if n, _ := r.ReadAt(head[:], 0); n >= 7 {
		if !(n >= 8 && bytes.Equal(head[:8], rar5Magic)) && !bytes.Equal(head[:7], rar4Magic) {
			if sfxOff := findRarSFXOffset(r, opts.Size); sfxOff > 0 {
				src = io.NewSectionReader(r, sfxOff, opts.Size-sfxOff)
				totalSize = opts.Size - sfxOff
				isSFX = true
			}
		}
	}

	ar := &archiveReader{
		src:      src,
		size:     totalSize,
		archName: opts.Name,
		pwdProv:  opts.Password,
		volumes:  opts.Volumes,
		isSFX:    isSFX,
		volCount: 1,
	}
	if err := ar.indexEntries(ctx, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return ar, nil
}

type archiveReader struct {
	src           io.ReaderAt
	size          int64
	archName      string
	pwdProv       vfs.PasswordProvider
	volumes       vfs.VolumeOpener
	pwdMu         sync.Mutex
	activePwd     string
	headerCrypted bool
	hasSolid      bool
	isSFX         bool
	volCount      int
	entries       []vfs.Entry
}

// rarVolumeFS adapts primary r.src + vfs.VolumeOpener into an fs.FS for rardecode multi-volume
// (.part1.rar/.part2.rar and .rar/.r00/.r01) stitching.
type rarVolumeFS struct {
	primaryName string
	primarySrc  io.ReaderAt
	primarySize int64
	volumes     vfs.VolumeOpener
	mu          sync.Mutex
	seen        map[string]struct{}
}

func newRarVolumeFS(archName string, src io.ReaderAt, size int64, volumes vfs.VolumeOpener) *rarVolumeFS {
	base := path.Base(strings.ReplaceAll(archName, "\\", "/"))
	if base == "" || base == "." || base == "/" {
		base = "archive.rar"
	}
	return &rarVolumeFS{
		primaryName: base,
		primarySrc:  src,
		primarySize: size,
		volumes:     volumes,
		seen:        make(map[string]struct{}),
	}
}

func (f *rarVolumeFS) volumeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return max(len(f.seen), 1)
}

func (f *rarVolumeFS) Open(name string) (fs.File, error) {
	base := path.Base(strings.ReplaceAll(name, "\\", "/"))
	if strings.EqualFold(base, f.primaryName) {
		f.mu.Lock()
		f.seen[strings.ToLower(f.primaryName)] = struct{}{}
		f.mu.Unlock()
		return &rarVolumeFile{
			name:          f.primaryName,
			SectionReader: io.NewSectionReader(f.primarySrc, 0, f.primarySize),
			size:          f.primarySize,
		}, nil
	}
	if f.volumes == nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	vp, err := f.volumes.OpenVolume(base)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	f.mu.Lock()
	f.seen[strings.ToLower(base)] = struct{}{}
	f.mu.Unlock()
	return &rarVolumeFile{
		name:          base,
		SectionReader: io.NewSectionReader(vp.Reader, 0, vp.Size),
		closer:        vp.Closer,
		size:          vp.Size,
	}, nil
}

type rarVolumeFile struct {
	name string
	*io.SectionReader
	closer io.Closer
	size   int64
}

func (vf *rarVolumeFile) Stat() (fs.FileInfo, error) {
	return rarVolFileInfo{name: vf.name, size: vf.size}, nil
}

func (vf *rarVolumeFile) Close() error {
	if vf.closer != nil {
		return vf.closer.Close()
	}
	return nil
}

type rarVolFileInfo struct {
	name string
	size int64
}

func (fi rarVolFileInfo) Name() string       { return fi.name }
func (fi rarVolFileInfo) Size() int64        { return fi.size }
func (fi rarVolFileInfo) Mode() fs.FileMode  { return 0o444 }
func (fi rarVolFileInfo) ModTime() time.Time { return time.Time{} }
func (fi rarVolFileInfo) IsDir() bool        { return false }
func (fi rarVolFileInfo) Sys() any           { return nil }

func (r *archiveReader) newDecoder(pwd string) (*rardecode.Reader, io.Closer, *rarVolumeFS, error) {
	var rOpts []rardecode.Option
	if pwd != "" {
		rOpts = append(rOpts, rardecode.Password(pwd))
	}
	if r.volumes != nil && r.archName != "" {
		vfsAdapter := newRarVolumeFS(r.archName, r.src, r.size, r.volumes)
		rOpts = append(rOpts, rardecode.FileSystem(vfsAdapter))
		rc, err := rardecode.OpenReader(vfsAdapter.primaryName, rOpts...)
		if err != nil {
			return nil, nil, vfsAdapter, err
		}
		return &rc.Reader, rc, vfsAdapter, nil
	}
	dec, err := rardecode.NewReader(io.NewSectionReader(r.src, 0, r.size), rOpts...)
	if err != nil {
		return nil, nil, nil, err
	}
	return dec, io.NopCloser(nil), nil, nil
}

func (r *archiveReader) indexEntries(ctx context.Context, onIndexed func(int)) error {
	dec, closer, volFS, err := r.newDecoder(r.getActivePwd())
	if err != nil {
		if isRarPasswordErr(err) {
			r.headerCrypted = true
			if r.pwdProv == nil {
				return vfs.ErrPasswordRequired
			}
			return r.retryIndexWithPassword(ctx)
		}
		return err
	}
	defer closer.Close()

	var list []vfs.Entry
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := dec.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if isRarPasswordErr(err) {
				r.headerCrypted = true
				if r.pwdProv == nil {
					return vfs.ErrPasswordRequired
				}
				return r.retryIndexWithPassword(ctx)
			}
			return err
		}
		list = append(list, rarHeaderToEntry(vfs.EntryID(len(list)), hdr))
		if onIndexed != nil && len(list)&255 == 0 {
			onIndexed(len(list))
		}
		if hdr.Solid {
			r.hasSolid = true
		}
		if hdr.HeaderEncrypted {
			r.headerCrypted = true
		}
	}
	if volFS != nil {
		r.volCount = volFS.volumeCount()
		if r.volCount > 1 {
			for i := range list {
				list[i].Flags |= vfs.EntryFlagMultiVolume
			}
		}
	}
	if onIndexed != nil && len(list) > 0 {
		onIndexed(len(list))
	}
	r.entries = list
	return nil
}

func (r *archiveReader) retryIndexWithPassword(ctx context.Context) error {
	for attempt := 1; attempt <= 32; attempt++ {
		pwdBytes, err := r.pwdProv(ctx, vfs.PasswordRequest{
			ArchiveName: r.archName,
			Scope:       vfs.PasswordForHeader,
			Attempt:     attempt,
		})
		if err != nil {
			return err
		}
		cand := string(pwdBytes)
		clear(pwdBytes)

		dec, closer, volFS, err := r.newDecoder(cand)
		if err != nil {
			continue
		}
		var list []vfs.Entry
		var failed bool
		for {
			hdr, nErr := dec.Next()
			if errors.Is(nErr, io.EOF) {
				break
			}
			if nErr != nil {
				failed = true
				break
			}
			list = append(list, rarHeaderToEntry(vfs.EntryID(len(list)), hdr))
			if hdr.Solid {
				r.hasSolid = true
			}
		}
		_ = closer.Close()
		if !failed {
			if volFS != nil {
				r.volCount = volFS.volumeCount()
				if r.volCount > 1 {
					for i := range list {
						list[i].Flags |= vfs.EntryFlagMultiVolume
					}
				}
			}
			r.setActivePwd(cand)
			r.entries = list
			return nil
		}
	}
	return vfs.ErrInvalidPassword
}

func (r *archiveReader) getActivePwd() string {
	r.pwdMu.Lock()
	defer r.pwdMu.Unlock()
	return r.activePwd
}

func (r *archiveReader) setActivePwd(p string) {
	r.pwdMu.Lock()
	r.activePwd = p
	r.pwdMu.Unlock()
}

func rarHeaderToEntry(id vfs.EntryID, hdr *rardecode.FileHeader) vfs.Entry {
	var flags vfs.EntryFlags = vfs.EntryFlagRawUTF8
	if hdr.Encrypted {
		flags |= vfs.EntryFlagEncrypted
	}
	if hdr.HeaderEncrypted {
		flags |= vfs.EntryFlagHeaderCrypt | vfs.EntryFlagEncrypted
	}
	if hdr.Solid {
		flags |= vfs.EntryFlagSolid
	}
	cleanName := strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "/")
	mode := hdr.Mode()
	if !mode.IsDir() && vfs.LooksLikeNestedArchive(cleanName) {
		flags |= vfs.EntryFlagNestedHint
	}
	uncomp := hdr.UnPackedSize
	if hdr.UnKnownSize {
		uncomp = -1
	}
	uid, gid := -1, -1
	if hdr.UnixOwnerUserID != nil {
		uid = int(*hdr.UnixOwnerUserID)
	}
	if hdr.UnixOwnerGroupID != nil {
		gid = int(*hdr.UnixOwnerGroupID)
	}
	method := "RAR5"
	if hdr.Version < 5 {
		method = "RAR4"
	}
	return vfs.Entry{
		ID:               id,
		StreamID:         0,
		RawName:          []byte(hdr.Name),
		Path:             cleanName,
		LinkTarget:       hdr.LinkTarget,
		UncompressedSize: uncomp,
		CompressedSize:   hdr.PackedSize,
		PhysicalOffset:   int64(id),
		ModTime:          hdr.ModificationTime,
		Mode:             mode,
		UID:              uid,
		GID:              gid,
		Method:           method,
		Flags:            flags,
	}
}

func isRarPasswordErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, rardecode.ErrBadPassword) || strings.Contains(strings.ToLower(err.Error()), "password")
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	topo := vfs.TopologySequential
	if r.hasSolid {
		topo = vfs.TopologySolidStream
	}
	vc := max(r.volCount, 1)
	return vfs.ReaderCaps{
		FormatID:        "rar",
		Topology:        topo,
		HeaderEncrypted: r.headerCrypted,
		IsMultiVolume:   vc > 1,
		IsSFX:           r.isSFX,
		VolumeCount:     vc,
		SupportsFastIdx: false,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

type rarEntryReadCloser struct {
	io.Reader
	closer io.Closer
}

func (c *rarEntryReadCloser) Close() error {
	if c.closer != nil {
		return c.closer.Close()
	}
	return nil
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	entry := r.entries[id]
	if err := r.ensureEntryPassword(ctx, entry); err != nil {
		return nil, err
	}

	maxAttempts := 1
	if entry.Flags&vfs.EntryFlagEncrypted != 0 && r.pwdProv != nil {
		maxAttempts = 32
	}

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			pwdBytes, pErr := r.pwdProv(ctx, vfs.PasswordRequest{
				ArchiveName: r.archName,
				EntryPath:   entry.Path,
				Scope:       vfs.PasswordForEntry,
				Attempt:     attempt,
			})
			if pErr != nil {
				return nil, pErr
			}
			r.setActivePwd(string(pwdBytes))
			clear(pwdBytes)
		}

		dec, closer, _, err := r.newDecoder(r.getActivePwd())
		if err != nil {
			if isRarPasswordErr(err) && attempt < maxAttempts {
				r.setActivePwd("")
				continue
			}
			if isRarPasswordErr(err) {
				return nil, vfs.ErrInvalidPassword
			}
			return nil, err
		}

		var cur vfs.EntryID
		var seekErr error
		for {
			if err := ctx.Err(); err != nil {
				_ = closer.Close()
				return nil, err
			}
			_, seekErr = dec.Next()
			if seekErr != nil {
				break
			}
			if cur == id {
				return &rarEntryReadCloser{Reader: dec, closer: closer}, nil
			}
			cur++
		}
		_ = closer.Close()
		if isRarPasswordErr(seekErr) {
			r.setActivePwd("")
			if attempt < maxAttempts {
				continue
			}
			return nil, vfs.ErrInvalidPassword
		}
		return nil, seekErr
	}
	return nil, vfs.ErrInvalidPassword
}

func (r *archiveReader) ensureEntryPassword(ctx context.Context, e vfs.Entry) error {
	if e.Flags&vfs.EntryFlagEncrypted == 0 || r.getActivePwd() != "" {
		return nil
	}
	if r.pwdProv == nil {
		return vfs.ErrPasswordRequired
	}
	for attempt := 1; attempt <= 32; attempt++ {
		sec, err := r.pwdProv(ctx, vfs.PasswordRequest{
			ArchiveName: r.archName,
			EntryPath:   e.Path,
			Scope:       vfs.PasswordForEntry,
			Attempt:     attempt,
		})
		if err != nil {
			return err
		}
		if len(sec) == 0 {
			continue
		}
		r.setActivePwd(string(sec))
		clear(sec)
		return nil
	}
	return vfs.ErrInvalidPassword
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	for _, e := range r.entries {
		if e.Flags&vfs.EntryFlagEncrypted != 0 {
			if err := r.ensureEntryPassword(ctx, e); err != nil {
				return err
			}
			break
		}
	}

	wantAll := len(targets) == 0
	var sorted []vfs.EntryID
	if !wantAll {
		sorted = slices.Clone(targets)
		slices.Sort(sorted)
	}

	dec, closer, _, err := r.newDecoder(r.getActivePwd())
	if err != nil {
		return err
	}
	defer closer.Close()

	var (
		curID vfs.EntryID
		pos   int
	)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !wantAll && pos >= len(sorted) {
			break
		}
		_, err := dec.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if isRarPasswordErr(err) {
				return vfs.ErrInvalidPassword
			}
			return err
		}

		matched := wantAll
		if !wantAll {
			for pos < len(sorted) && sorted[pos] < curID {
				pos++
			}
			if pos < len(sorted) && sorted[pos] == curID {
				matched = true
				pos++
			}
		}

		if matched && int(curID) < len(r.entries) {
			entry := r.entries[curID]
			var payload io.Reader
			if !entry.IsDir() && entry.LinkTarget == "" {
				payload = dec
			}
			if err := sink.ConsumeEntry(ctx, &entry, payload); err != nil {
				if isRarPasswordErr(err) {
					return vfs.ErrInvalidPassword
				}
				return err
			}
		}
		curID++
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) { return vfs.WriterCaps{}, false }

func (Driver) Create(_ context.Context, _ io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return nil, vfs.ErrReadOnlyFormat
}
