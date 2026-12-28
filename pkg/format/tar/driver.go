// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package tar

import (
	stdtar "archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func init() {
	vfs.Register(Driver{})
}

var compoundExtToCodec = []struct {
	ext     string
	codecID string
}{
	{".tar.zst", "zstd"},
	{".tar.zstd", "zstd"},
	{".tzst", "zstd"},
	{".tar.gz", "gzip"},
	{".tgz", "gzip"},
	{".tar.xz", "xz"},
	{".txz", "xz"},
	{".tar.lzma", "lzma"},
	{".tlz", "lzma"},
	{".tar.bz2", "bzip2"},
	{".tbz2", "bzip2"},
	{".tbz", "bzip2"},
	{".tar.lz4", "lz4"},
	{".tar.br", "brotli"},
	{".tar.s2", "s2"},
	{".tar.sz", "s2"},
}

// Driver implements POSIX/PAX/GNU TAR containers optionally wrapped in any registered StreamCodec.
type Driver struct{}

func (Driver) ID() string { return "tar" }

func (Driver) Extensions() []string {
	out := []string{".tar"}
	for _, item := range compoundExtToCodec {
		out = append(out, item.ext)
	}
	return out
}

func hasTarMagic(header []byte) bool {
	// POSIX ustar magic sits at byte offset 257 ("ustar\x00" or "ustar  \x00").
	return len(header) >= 263 && string(header[257:262]) == "ustar"
}

func matchCompoundTarExt(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, item := range compoundExtToCodec {
		if strings.HasSuffix(lower, item.ext) {
			return item.codecID, true
		}
	}
	if strings.HasSuffix(lower, ".tar") {
		return "", true
	}
	return "", false
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if hasTarMagic(p.Header) {
		return 100
	}
	if cid, ok := matchCompoundTarExt(p.Name); ok {
		if cid == "" {
			return 55
		}
		if c, exists := codec.Get(cid); exists && c.MatchMagic(p.Header) {
			return 98
		}
		return 85
	}
	// Even without a .tar.* suffix, peek inside recognized compressed streams to check for an inner ustar block.
	if c, ok := codec.DefaultRegistry.Detect(p.Header, "", false); ok && p.Source != nil && p.Size > 0 {
		rc, err := c.NewReader(io.NewSectionReader(p.Source, 0, min(p.Size, 64<<10)), 1)
		if err == nil {
			var inner [512]byte
			n, _ := io.ReadFull(rc, inner[:])
			_ = rc.Close()
			if hasTarMagic(inner[:n]) {
				return 96
			}
		}
	}
	return 0
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	var streamCodec codec.StreamCodec
	if !hasTarMagic(probe.Header) {
		if cid, ok := matchCompoundTarExt(opts.Name); ok && cid != "" {
			if c, exists := codec.Get(cid); exists && (len(probe.Header) == 0 || c.MatchMagic(probe.Header) || cid == "brotli" || cid == "lzma") {
				streamCodec = c
			}
		}
		if streamCodec == nil {
			if c, ok := codec.DefaultRegistry.Detect(probe.Header, opts.Name, false); ok {
				streamCodec = c
			}
		}
	}

	ar := &archiveReader{
		src:         r,
		size:        opts.Size,
		streamCodec: streamCodec,
		concurrency: opts.Concurrency,
	}
	if err := ar.indexEntries(ctx, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return ar, nil
}

type archiveReader struct {
	src         io.ReaderAt
	size        int64
	streamCodec codec.StreamCodec
	concurrency int
	entries     []vfs.Entry
}

func (r *archiveReader) newTarStream() (*stdtar.Reader, io.Closer, error) {
	sec := io.NewSectionReader(r.src, 0, r.size)
	if r.streamCodec == nil {
		return stdtar.NewReader(sec), io.NopCloser(sec), nil
	}
	rc, err := r.streamCodec.NewReader(sec, r.concurrency)
	if err != nil {
		return nil, nil, err
	}
	return stdtar.NewReader(rc), rc, nil
}

func (r *archiveReader) indexEntries(ctx context.Context, onIndexed func(int)) error {
	tr, closer, err := r.newTarStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	method := "Tar/Store"
	if r.streamCodec != nil {
		method = "Tar/" + strings.ToUpper(r.streamCodec.ID())
	}

	var list []vfs.Entry
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == stdtar.TypeXGlobalHeader || hdr.Typeflag == stdtar.TypeXHeader {
			continue
		}

		mode := hdr.FileInfo().Mode()
		cleanName := strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "/")
		flags := vfs.EntryFlagRawUTF8
		if hdr.Format == stdtar.FormatUSTAR || hdr.Format == stdtar.FormatGNU {
			// Legacy GNU/USTAR headers might hold non-UTF8 bytes when PAX records are absent.
			flags = 0
		}
		if !mode.IsDir() && vfs.LooksLikeNestedArchive(cleanName) {
			flags |= vfs.EntryFlagNestedHint
		}

		var xattrs map[string][]byte
		if len(hdr.PAXRecords) > 0 {
			for k, v := range hdr.PAXRecords {
				if after, ok := strings.CutPrefix(k, "SCHILY.xattr."); ok {
					if xattrs == nil {
						xattrs = make(map[string][]byte)
					}
					xattrs[after] = []byte(v)
				}
			}
		}

		list = append(list, vfs.Entry{
			ID:               vfs.EntryID(len(list)),
			StreamID:         0,
			RawName:          []byte(hdr.Name),
			Path:             cleanName,
			LinkTarget:       hdr.Linkname,
			UncompressedSize: hdr.Size,
			CompressedSize:   -1,
			PhysicalOffset:   int64(len(list)),
			ModTime:          hdr.ModTime,
			Mode:             mode,
			UID:              hdr.Uid,
			GID:              hdr.Gid,
			Method:           method,
			Flags:            flags,
			Xattrs:           xattrs,
		})
		if onIndexed != nil && len(list)&255 == 0 {
			onIndexed(len(list))
		}
	}
	if onIndexed != nil && len(list) > 0 {
		onIndexed(len(list))
	}
	r.entries = list
	return nil
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	fid := "tar"
	if r.streamCodec != nil {
		fid = "tar." + r.streamCodec.ID()
	}
	return vfs.ReaderCaps{
		FormatID:        fid,
		Topology:        vfs.TopologySequential,
		VolumeCount:     1,
		SupportsFastIdx: false,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	tr, closer, err := r.newTarStream()
	if err != nil {
		return nil, err
	}
	var cur vfs.EntryID
	for {
		if err := ctx.Err(); err != nil {
			_ = closer.Close()
			return nil, err
		}
		hdr, err := tr.Next()
		if err != nil {
			_ = closer.Close()
			if errors.Is(err, io.EOF) {
				return nil, vfs.ErrEntryNotFound
			}
			return nil, err
		}
		if hdr.Typeflag == stdtar.TypeXGlobalHeader || hdr.Typeflag == stdtar.TypeXHeader {
			continue
		}
		if cur == id {
			return &tarEntryReadCloser{Reader: tr, Closer: closer}, nil
		}
		cur++
	}
}

type tarEntryReadCloser struct {
	io.Reader
	io.Closer
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	wantAll := len(targets) == 0
	var sortedTargets []vfs.EntryID
	if !wantAll {
		sortedTargets = slices.Clone(targets)
		slices.Sort(sortedTargets)
	}

	tr, closer, err := r.newTarStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	var (
		curID     vfs.EntryID
		targetPos int
	)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !wantAll && targetPos >= len(sortedTargets) {
			break
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == stdtar.TypeXGlobalHeader || hdr.Typeflag == stdtar.TypeXHeader {
			continue
		}

		matched := wantAll
		if !wantAll {
			for targetPos < len(sortedTargets) && sortedTargets[targetPos] < curID {
				targetPos++
			}
			if targetPos < len(sortedTargets) && sortedTargets[targetPos] == curID {
				matched = true
				targetPos++
			}
		}

		if matched && int(curID) < len(r.entries) {
			entry := r.entries[curID]
			var payload io.Reader
			if entry.Mode.IsRegular() {
				payload = tr
			}
			if err := sink.ConsumeEntry(ctx, &entry, payload); err != nil {
				return err
			}
		}
		curID++
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:           "tar",
		MinLevel:           0,
		MaxLevel:           9,
		DefaultLevel:       3,
		SupportsEncryption: false,
		SupportsSplitVol:   true,
		PreservesPOSIX:     true,
	}, true
}

func (Driver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	var codecCloser io.WriteCloser
	dst := w
	if opts.CodecID != "" && !strings.EqualFold(opts.CodecID, "store") && !strings.EqualFold(opts.CodecID, "none") {
		c, ok := codec.Get(strings.ToLower(opts.CodecID))
		if !ok {
			return nil, vfs.ErrUnsupportedFormat
		}
		cw, err := c.NewWriter(w, codec.Options{
			Level:       opts.Level,
			Concurrency: opts.Concurrency,
		})
		if err != nil {
			return nil, err
		}
		codecCloser = cw
		dst = cw
	}
	return &archiveWriter{
		tw:          stdtar.NewWriter(dst),
		codecCloser: codecCloser,
	}, nil
}

type archiveWriter struct {
	tw          *stdtar.Writer
	codecCloser io.WriteCloser
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	th := &stdtar.Header{
		Name:    cleanPath,
		ModTime: hdr.ModTime,
		Mode:    int64(hdr.Mode.Perm()),
		Uid:     max(hdr.UID, 0),
		Gid:     max(hdr.GID, 0),
		Format:  stdtar.FormatPAX,
	}
	switch {
	case hdr.Mode.IsDir():
		th.Typeflag = stdtar.TypeDir
		if !strings.HasSuffix(th.Name, "/") {
			th.Name += "/"
		}
	case hdr.Mode&fs.ModeSymlink != 0:
		th.Typeflag = stdtar.TypeSymlink
		th.Linkname = hdr.LinkTarget
	case hdr.LinkTarget != "":
		th.Typeflag = stdtar.TypeLink
		th.Linkname = hdr.LinkTarget
	default:
		th.Typeflag = stdtar.TypeReg
		th.Size = hdr.UncompressedSize
	}

	if len(hdr.Xattrs) > 0 {
		th.PAXRecords = make(map[string]string, len(hdr.Xattrs))
		for k, v := range hdr.Xattrs {
			th.PAXRecords["SCHILY.xattr."+k] = string(v)
		}
	}

	if err := w.tw.WriteHeader(th); err != nil {
		return nil, err
	}
	if th.Typeflag != stdtar.TypeReg {
		return nopTarEntryCloser{io.Discard}, nil
	}
	return nopTarEntryCloser{w.tw}, nil
}

func (w *archiveWriter) Close() error {
	err1 := w.tw.Close()
	var err2 error
	if w.codecCloser != nil {
		err2 = w.codecCloser.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

type nopTarEntryCloser struct{ io.Writer }

func (nopTarEntryCloser) Close() error {
	return nil
}

var _ = bytes.MinRead
