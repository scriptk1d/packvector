// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cpio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	newcMagic     = "070701"
	crcMagic      = "070702"
	newcHeaderLen = 110
	trailerName   = "TRAILER!!!"
)

func init() {
	vfs.Register(Driver{})
}

var cpioCompoundExts = []struct {
	ext     string
	codecID string
}{
	{".cpio.zst", "zstd"},
	{".cpio.gz", "gzip"},
	{".cpio.xz", "xz"},
	{".cpio.lz4", "lz4"},
	{".cpio.bz2", "bzip2"},
}

// Driver implements pure-Go SVR4 newc/crc CPIO reading and writing (used by Linux initramfs and RPM payloads).
type Driver struct{}

func (Driver) ID() string { return "cpio" }

func (Driver) Extensions() []string {
	out := []string{".cpio"}
	for _, item := range cpioCompoundExts {
		out = append(out, item.ext)
	}
	return out
}

func hasCPIOMagic(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	s := string(b[:6])
	return s == newcMagic || s == crcMagic
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if hasCPIOMagic(p.Header) {
		return 100
	}
	lower := strings.ToLower(p.Name)
	for _, item := range cpioCompoundExts {
		if strings.HasSuffix(lower, item.ext) {
			return 92
		}
	}
	if strings.HasSuffix(lower, ".cpio") {
		return 60
	}
	return 0
}

func resolveCPIOStreamCodec(p vfs.ProbeContext) codec.StreamCodec {
	if hasCPIOMagic(p.Header) {
		return nil
	}
	if c, ok := codec.DefaultRegistry.Detect(p.Header, p.Name, false); ok {
		return c
	}
	return nil
}

func (Driver) CanDirectExtract(_ context.Context, p vfs.ProbeContext) bool {
	return resolveCPIOStreamCodec(p) != nil
}

func (Driver) ExtractDirect(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions, sink vfs.EntrySink) error {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	sc := resolveCPIOStreamCodec(probe)
	if sc == nil {
		return vfs.ErrUnsupportedFormat
	}
	ar := &archiveReader{
		src:         r,
		size:        opts.Size,
		streamCodec: sc,
		concurrency: opts.Concurrency,
	}
	sr, closer, err := ar.openStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	method := "CPIO/" + strings.ToUpper(sc.ID())
	var curID vfs.EntryID
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, isEnd, err := readNextCPIOHeader(sr)
		if errors.Is(err, io.EOF) || isEnd {
			break
		}
		if err != nil {
			return err
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(hdr.name, "\\", "/"), "./"), "/")
		dataPad := align4(hdr.filesize) - hdr.filesize
		if clean == "" || clean == "." {
			if hdr.filesize+dataPad > 0 {
				if _, err := io.CopyN(io.Discard, sr, hdr.filesize+dataPad); err != nil {
					return err
				}
			}
			continue
		}

		mode := cpioModeToFSMode(hdr.mode)
		var linkTarget string
		uncomp := hdr.filesize
		if mode&fs.ModeSymlink != 0 {
			uncomp = 0
			if hdr.filesize > 0 && hdr.filesize <= 4096 {
				tb := make([]byte, hdr.filesize)
				if _, err := io.ReadFull(sr, tb); err != nil {
					return err
				}
				linkTarget = string(tb)
			} else if hdr.filesize > 0 {
				if _, err := io.CopyN(io.Discard, sr, hdr.filesize); err != nil {
					return err
				}
			}
		}

		flags := vfs.EntryFlagRawUTF8
		if !mode.IsDir() && vfs.LooksLikeNestedArchive(clean) {
			flags |= vfs.EntryFlagNestedHint
		}
		entry := vfs.Entry{
			ID:               curID,
			StreamID:         0,
			RawName:          []byte(hdr.name),
			Path:             clean,
			LinkTarget:       linkTarget,
			UncompressedSize: uncomp,
			CompressedSize:   -1,
			PhysicalOffset:   int64(curID),
			ModTime:          time.Unix(hdr.mtime, 0),
			Mode:             mode,
			UID:              hdr.uid,
			GID:              hdr.gid,
			Method:           method,
			Flags:            flags,
		}

		if entry.Mode.IsRegular() {
			lim := &countingLimitReader{r: sr, rem: hdr.filesize}
			if err := sink.ConsumeEntry(ctx, &entry, lim); err != nil {
				return err
			}
			if lim.rem > 0 {
				if _, err := io.CopyN(io.Discard, sr, lim.rem); err != nil {
					return err
				}
			}
		} else {
			if mode&fs.ModeSymlink == 0 && hdr.filesize > 0 {
				if _, err := io.CopyN(io.Discard, sr, hdr.filesize); err != nil {
					return err
				}
			}
			if err := sink.ConsumeEntry(ctx, &entry, nil); err != nil {
				return err
			}
		}
		if dataPad > 0 {
			if _, err := io.CopyN(io.Discard, sr, dataPad); err != nil {
				return err
			}
		}
		curID++
	}
	return nil
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	sc := resolveCPIOStreamCodec(probe)
	ar := &archiveReader{
		src:         r,
		size:        opts.Size,
		streamCodec: sc,
		concurrency: opts.Concurrency,
	}
	if err := ar.indexEntries(ctx, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return ar, nil
}

type cpioHeader struct {
	mode     uint32
	uid      int
	gid      int
	mtime    int64
	filesize int64
	name     string
}

func readNextCPIOHeader(r io.Reader) (cpioHeader, bool, error) {
	var raw [newcHeaderLen]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return cpioHeader{}, false, err
	}
	magic := string(raw[0:6])
	if magic != newcMagic && magic != crcMagic {
		return cpioHeader{}, false, vfs.ErrCorruptArchive
	}
	parseHex := func(start, end int) (uint64, error) {
		return strconv.ParseUint(string(raw[start:end]), 16, 64)
	}
	mode, err := parseHex(14, 22)
	if err != nil {
		return cpioHeader{}, false, vfs.ErrCorruptArchive
	}
	uid, _ := parseHex(22, 30)
	gid, _ := parseHex(30, 38)
	mtime, _ := parseHex(46, 54)
	filesize, err := parseHex(54, 62)
	if err != nil {
		return cpioHeader{}, false, vfs.ErrCorruptArchive
	}
	namesize, err := parseHex(94, 102)
	if err != nil || namesize == 0 || namesize > 65536 {
		return cpioHeader{}, false, vfs.ErrCorruptArchive
	}

	namePad := align4(newcHeaderLen+int64(namesize)) - (newcHeaderLen + int64(namesize))
	nameBuf := make([]byte, int64(namesize)+namePad)
	if _, err := io.ReadFull(r, nameBuf); err != nil {
		return cpioHeader{}, false, err
	}
	name := strings.TrimRight(string(nameBuf[:namesize]), "\x00")
	if name == trailerName {
		return cpioHeader{}, true, nil
	}
	return cpioHeader{
		mode:     uint32(mode),
		uid:      int(uid),
		gid:      int(gid),
		mtime:    int64(mtime),
		filesize: int64(filesize),
		name:     name,
	}, false, nil
}

func align4(n int64) int64 {
	rem := n % 4
	if rem == 0 {
		return n
	}
	return n + (4 - rem)
}

func cpioModeToFSMode(raw uint32) fs.FileMode {
	perm := fs.FileMode(raw & 0o777)
	switch raw & 0o170000 {
	case 0o040000:
		return perm | fs.ModeDir
	case 0o120000:
		return perm | fs.ModeSymlink
	case 0o100000:
		return perm
	default:
		return perm | fs.ModeIrregular
	}
}

type archiveReader struct {
	src         io.ReaderAt
	size        int64
	streamCodec codec.StreamCodec
	concurrency int
	entries     []vfs.Entry
}

func (r *archiveReader) openStream() (io.Reader, io.Closer, error) {
	if r.streamCodec == nil {
		sec := io.NewSectionReader(r.src, 0, r.size)
		return sec, io.NopCloser(sec), nil
	}
	if raCodec, ok := r.streamCodec.(codec.RandomAccessStreamCodec); ok && r.concurrency != 1 {
		rc, err := raCodec.NewReaderAt(r.src, r.size, r.concurrency)
		if err != nil {
			return nil, nil, err
		}
		return rc, rc, nil
	}
	sec := io.NewSectionReader(r.src, 0, r.size)
	rc, err := r.streamCodec.NewReader(sec, r.concurrency)
	if err != nil {
		return nil, nil, err
	}
	return rc, rc, nil
}

func (r *archiveReader) indexEntries(ctx context.Context, onIndexed func(int)) error {
	sr, closer, err := r.openStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	method := "CPIO/newc"
	if r.streamCodec != nil {
		method = "CPIO/" + strings.ToUpper(r.streamCodec.ID())
	}

	var list []vfs.Entry
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, isEnd, err := readNextCPIOHeader(sr)
		if errors.Is(err, io.EOF) || isEnd {
			break
		}
		if err != nil {
			return err
		}

		mode := cpioModeToFSMode(hdr.mode)
		var linkTarget string
		dataPad := align4(hdr.filesize) - hdr.filesize
		if mode&fs.ModeSymlink != 0 && hdr.filesize > 0 && hdr.filesize <= 4096 {
			tb := make([]byte, hdr.filesize)
			if _, err := io.ReadFull(sr, tb); err != nil {
				return err
			}
			linkTarget = string(tb)
			if dataPad > 0 {
				_, _ = io.CopyN(io.Discard, sr, dataPad)
			}
		} else if hdr.filesize+dataPad > 0 {
			if _, err := io.CopyN(io.Discard, sr, hdr.filesize+dataPad); err != nil {
				return err
			}
		}

		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(hdr.name, "\\", "/"), "./"), "/")
		if clean == "" || clean == "." {
			continue
		}
		flags := vfs.EntryFlagRawUTF8
		if !mode.IsDir() && vfs.LooksLikeNestedArchive(clean) {
			flags |= vfs.EntryFlagNestedHint
		}
		uncomp := hdr.filesize
		if mode&fs.ModeSymlink != 0 {
			uncomp = 0
		}
		list = append(list, vfs.Entry{
			ID:               vfs.EntryID(len(list)),
			StreamID:         0,
			RawName:          []byte(hdr.name),
			Path:             clean,
			LinkTarget:       linkTarget,
			UncompressedSize: uncomp,
			CompressedSize:   -1,
			PhysicalOffset:   int64(len(list)),
			ModTime:          time.Unix(hdr.mtime, 0),
			Mode:             mode,
			UID:              hdr.uid,
			GID:              hdr.gid,
			Method:           method,
			Flags:            flags,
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
	fid := "cpio"
	if r.streamCodec != nil {
		fid = "cpio." + r.streamCodec.ID()
	}
	return vfs.ReaderCaps{
		FormatID:    fid,
		Topology:    vfs.TopologySequential,
		VolumeCount: 1,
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
	sr, closer, err := r.openStream()
	if err != nil {
		return nil, err
	}
	var cur vfs.EntryID
	for {
		if err := ctx.Err(); err != nil {
			_ = closer.Close()
			return nil, err
		}
		hdr, isEnd, err := readNextCPIOHeader(sr)
		if err != nil || isEnd {
			_ = closer.Close()
			return nil, vfs.ErrEntryNotFound
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(hdr.name, "\\", "/"), "./"), "/")
		if clean == "" || clean == "." {
			skip := align4(hdr.filesize)
			if skip > 0 {
				_, _ = io.CopyN(io.Discard, sr, skip)
			}
			continue
		}
		if cur == id {
			return &cpioLimitCloser{
				Reader: io.LimitReader(sr, hdr.filesize),
				Closer: closer,
			}, nil
		}
		skip := align4(hdr.filesize)
		if skip > 0 {
			if _, err := io.CopyN(io.Discard, sr, skip); err != nil {
				_ = closer.Close()
				return nil, err
			}
		}
		cur++
	}
}

type cpioLimitCloser struct {
	io.Reader
	io.Closer
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	wantAll := len(targets) == 0
	var sorted []vfs.EntryID
	if !wantAll {
		sorted = slices.Clone(targets)
		slices.Sort(sorted)
	}

	sr, closer, err := r.openStream()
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
		hdr, isEnd, err := readNextCPIOHeader(sr)
		if errors.Is(err, io.EOF) || isEnd {
			break
		}
		if err != nil {
			return err
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(hdr.name, "\\", "/"), "./"), "/")
		if clean == "" || clean == "." {
			skip := align4(hdr.filesize)
			if skip > 0 {
				_, _ = io.CopyN(io.Discard, sr, skip)
			}
			continue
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

		dataPad := align4(hdr.filesize) - hdr.filesize
		if matched && int(curID) < len(r.entries) {
			entry := r.entries[curID]
			if entry.Mode.IsRegular() {
				lim := &countingLimitReader{r: sr, rem: hdr.filesize}
				if err := sink.ConsumeEntry(ctx, &entry, lim); err != nil {
					return err
				}
				if lim.rem > 0 {
					_, _ = io.CopyN(io.Discard, sr, lim.rem)
				}
			} else {
				if hdr.filesize > 0 {
					_, _ = io.CopyN(io.Discard, sr, hdr.filesize)
				}
				if err := sink.ConsumeEntry(ctx, &entry, nil); err != nil {
					return err
				}
			}
			if dataPad > 0 {
				_, _ = io.CopyN(io.Discard, sr, dataPad)
			}
		} else if hdr.filesize+dataPad > 0 {
			if _, err := io.CopyN(io.Discard, sr, hdr.filesize+dataPad); err != nil {
				return err
			}
		}
		curID++
	}
	return nil
}

type countingLimitReader struct {
	r   io.Reader
	rem int64
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.rem <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > c.rem {
		p = p[:c.rem]
	}
	n, err := c.r.Read(p)
	c.rem -= int64(n)
	return n, err
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "cpio",
		MinLevel:       0,
		MaxLevel:       9,
		DefaultLevel:   3,
		PreservesPOSIX: true,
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
		cw, err := c.NewWriter(w, codec.Options{Level: opts.Level, Concurrency: opts.Concurrency})
		if err != nil {
			return nil, err
		}
		codecCloser = cw
		dst = cw
	}
	return &archiveWriter{w: dst, codecCloser: codecCloser, ino: 1}, nil
}

type archiveWriter struct {
	w           io.Writer
	codecCloser io.WriteCloser
	ino         uint32
	cur         *cpioEntryBuffer
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.cur != nil {
		if err := w.cur.Close(); err != nil {
			return nil, err
		}
		w.cur = nil
	}
	w.ino++
	eb := &cpioEntryBuffer{w: w.w, ino: w.ino, hdr: hdr}
	w.cur = eb
	return eb, nil
}

func (w *archiveWriter) Close() error {
	if w.cur != nil {
		if err := w.cur.Close(); err != nil {
			return err
		}
		w.cur = nil
	}
	// Emit CPIO TRAILER!!! sentinel block.
	if err := writeCPIORecord(w.w, 0, 0, 0, 0, 1, 0, trailerName, nil); err != nil {
		return err
	}
	if w.codecCloser != nil {
		return w.codecCloser.Close()
	}
	return nil
}

type cpioEntryBuffer struct {
	w      io.Writer
	ino    uint32
	hdr    vfs.EntryHeader
	buf    bytes.Buffer
	closed bool
}

func (e *cpioEntryBuffer) Write(p []byte) (int, error) { return e.buf.Write(p) }

func (e *cpioEntryBuffer) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true

	name := strings.TrimPrefix(strings.ReplaceAll(e.hdr.Path, "\\", "/"), "/")
	perm := uint32(e.hdr.Mode.Perm())
	if perm == 0 {
		perm = 0o644
	}
	var rawMode uint32
	var payload []byte
	nlink := uint32(1)
	switch {
	case e.hdr.Mode.IsDir():
		rawMode = 0o040000 | perm
		nlink = 2
	case e.hdr.Mode&fs.ModeSymlink != 0:
		rawMode = 0o120000 | 0o777
		payload = []byte(e.hdr.LinkTarget)
	default:
		rawMode = 0o100000 | perm
		payload = e.buf.Bytes()
	}
	mtime := uint32(max(e.hdr.ModTime.Unix(), 0))
	return writeCPIORecord(e.w, e.ino, rawMode, uint32(max(e.hdr.UID, 0)), uint32(max(e.hdr.GID, 0)), nlink, mtime, name, payload)
}

func writeCPIORecord(w io.Writer, ino, mode, uid, gid, nlink, mtime uint32, name string, payload []byte) error {
	nameBytes := append([]byte(name), 0)
	hdr := fmt.Sprintf("%s%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		newcMagic, ino, mode, uid, gid, nlink, mtime, uint32(len(payload)),
		0, 0, 0, 0, uint32(len(nameBytes)), 0)
	if _, err := io.WriteString(w, hdr); err != nil {
		return err
	}
	if _, err := w.Write(nameBytes); err != nil {
		return err
	}
	var zeroPad [4]byte
	if pad := align4(newcHeaderLen+int64(len(nameBytes))) - (newcHeaderLen + int64(len(nameBytes))); pad > 0 {
		if _, err := w.Write(zeroPad[:pad]); err != nil {
			return err
		}
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
		if pad := align4(int64(len(payload))) - int64(len(payload)); pad > 0 {
			if _, err := w.Write(zeroPad[:pad]); err != nil {
				return err
			}
		}
	}
	return nil
}
