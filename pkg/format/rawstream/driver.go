// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rawstream

import (
	"context"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func init() {
	vfs.Register(Driver{})
}

// Driver wraps standalone single-file compressed streams (.zst, .gz, .xz, .lz4, .bz2, .br, .lzma, .s2)
// into a single-entry ArchiveReader and ArchiveWriter when no outer container (such as .tar.*) is present.
type Driver struct{}

func (Driver) ID() string { return "rawstream" }

func (Driver) Extensions() []string {
	return []string{".zst", ".zstd", ".gz", ".gzip", ".xz", ".lzma", ".lz4", ".bz2", ".bzip2", ".br", ".s2", ".sz", ".snappy"}
}

func isCompoundContainerName(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{".tar.", ".cpio.", ".tgz", ".tzst", ".txz", ".tbz"} {
		if strings.Contains(lower, prefix) || strings.HasSuffix(lower, prefix) {
			return true
		}
	}
	return false
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if isCompoundContainerName(p.Name) {
		return 0
	}
	if _, ok := codec.DefaultRegistry.Detect(p.Header, p.Name, true); ok {
		// Lower priority than tar/cpio magic inspection (96..100) so .tar.zst without extension still prefers tar.
		return 70
	}
	return 0
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	sc, ok := codec.DefaultRegistry.Detect(probe.Header, opts.Name, true)
	if !ok {
		return nil, vfs.ErrUnsupportedFormat
	}

	innerName := deriveDecompressedName(opts.Name, sc)
	flags := vfs.EntryFlagRawUTF8
	if vfs.LooksLikeNestedArchive(innerName) {
		flags |= vfs.EntryFlagNestedHint
	}

	entry := vfs.Entry{
		ID:               0,
		StreamID:         0,
		RawName:          []byte(innerName),
		Path:             innerName,
		UncompressedSize: -1,
		CompressedSize:   opts.Size,
		PhysicalOffset:   0,
		ModTime:          time.Now(),
		Mode:             0o644,
		UID:              -1,
		GID:              -1,
		Method:           strings.ToUpper(sc.ID()),
		Flags:            flags,
	}

	return &archiveReader{
		src:         r,
		size:        opts.Size,
		streamCodec: sc,
		concurrency: opts.Concurrency,
		entries:     []vfs.Entry{entry},
	}, nil
}

func deriveDecompressedName(archiveName string, sc codec.StreamCodec) string {
	base := path.Base(strings.ReplaceAll(archiveName, "\\", "/"))
	if base == "" || base == "." || base == "/" {
		return "payload.bin"
	}
	lower := strings.ToLower(base)
	for _, ext := range sc.Extensions() {
		if strings.HasSuffix(lower, ext) && len(base) > len(ext) {
			return base[:len(base)-len(ext)]
		}
	}
	return base + ".out"
}

type archiveReader struct {
	src         io.ReaderAt
	size        int64
	streamCodec codec.StreamCodec
	concurrency int
	entries     []vfs.Entry
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        r.streamCodec.ID(),
		Topology:        vfs.TopologySequential,
		VolumeCount:     1,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if id != 0 {
		return nil, vfs.ErrEntryNotFound
	}
	if raCodec, ok := r.streamCodec.(codec.RandomAccessStreamCodec); ok && r.concurrency != 1 {
		return raCodec.NewReaderAt(r.src, r.size, r.concurrency)
	}
	return r.streamCodec.NewReader(io.NewSectionReader(r.src, 0, r.size), r.concurrency)
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) > 0 && targets[0] != 0 {
		return nil
	}
	rc, err := r.OpenEntry(ctx, 0)
	if err != nil {
		return err
	}
	defer rc.Close()
	e := r.entries[0]
	return sink.ConsumeEntry(ctx, &e, rc)
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "rawstream",
		MinLevel:     1,
		MaxLevel:     9,
		DefaultLevel: 3,
	}, true
}

func (Driver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	cid := strings.ToLower(opts.CodecID)
	if cid == "" {
		cid = "zstd"
	}
	sc, ok := codec.Get(cid)
	if !ok {
		return nil, vfs.ErrUnsupportedFormat
	}
	cw, err := sc.NewWriter(w, codec.Options{
		Level:       opts.Level,
		Concurrency: opts.Concurrency,
	})
	if err != nil {
		return nil, err
	}
	return &rawStreamWriter{cw: cw}, nil
}

type rawStreamWriter struct {
	cw      io.WriteCloser
	written bool
}

func (w *rawStreamWriter) SetComment(_ string) error { return nil }

func (w *rawStreamWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if hdr.Mode.IsDir() || w.written {
		return nopRawCloser{io.Discard}, nil
	}
	w.written = true
	return nopRawCloser{w.cw}, nil
}

func (w *rawStreamWriter) Close() error {
	return w.cw.Close()
}

type nopRawCloser struct{ io.Writer }

func (nopRawCloser) Close() error { return nil }
