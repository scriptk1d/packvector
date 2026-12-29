// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cpio

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	newcMagic     = "070701"
	crcMagic      = "070702"
	odcMagic      = "070707"
	newcHeaderLen = 110
	odcHeaderLen  = 76
	trailerName   = "TRAILER!!!"
)

func init() {
	vfs.Register(Driver{})
}

var cpioBufioPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, 256<<10) },
}

var cpioCompoundExts = []struct {
	ext     string
	codecID string
}{
	{".cpio.zst", "zstd"},
	{".cpio.zstd", "zstd"},
	{".cpio.gz", "gzip"},
	{".cpio.gzip", "gzip"},
	{".cpio.xz", "xz"},
	{".cpio.lzma", "lzma"},
	{".cpio.lz4", "lz4"},
	{".cpio.bz2", "bzip2"},
	{".cpio.bzip2", "bzip2"},
	{".cpio.br", "brotli"},
	{".cpio.s2", "s2"},
	{".cpio.pbzx", "pbzx"},
}

// Driver implements pure-Go SVR4 newc/crc and POSIX odc CPIO reading and writing
// (used by Linux initramfs, RPM payloads, and macOS .pkg Payload archives).
type Driver struct{}

func (Driver) ID() string { return "cpio" }

func (Driver) Extensions() []string {
	out := []string{".cpio"}
	for _, item := range cpioCompoundExts {
		out = append(out, item.ext)
	}
	return out
}

func isHexDigits(b []byte) bool {
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isOctalDigits(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '7' {
			return false
		}
	}
	return true
}

func hasCPIOMagic(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	s := string(b[:6])
	switch s {
	case newcMagic, crcMagic:
		if len(b) >= 14 && !isHexDigits(b[6:14]) {
			return false
		}
		return true
	case odcMagic:
		if len(b) >= 12 && !isOctalDigits(b[6:12]) {
			return false
		}
		return true
	default:
		return false
	}
}

func matchCompoundCPIOExt(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, item := range cpioCompoundExts {
		if strings.HasSuffix(lower, item.ext) {
			return item.codecID, true
		}
	}
	if strings.HasSuffix(lower, ".cpio") {
		return "", true
	}
	return "", false
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if hasCPIOMagic(p.Header) {
		return 100
	}
	if cid, ok := matchCompoundCPIOExt(p.Name); ok {
		if cid == "" {
			return 60
		}
		if c, exists := codec.Get(cid); exists && c.MatchMagic(p.Header) {
			return 98
		}
		return 92
	}
	if c, ok := codec.DefaultRegistry.Detect(p.Header, "", false); ok && p.Source != nil && p.Size > 0 {
		rc, err := c.NewReader(io.NewSectionReader(p.Source, 0, min(p.Size, 64<<10)), 1)
		if err == nil {
			var inner [512]byte
			n, _ := io.ReadFull(rc, inner[:])
			_ = rc.Close()
			if hasCPIOMagic(inner[:n]) {
				return 96
			}
		}
	}
	return 0
}

func resolveCPIOStreamCodec(p vfs.ProbeContext) codec.StreamCodec {
	if hasCPIOMagic(p.Header) {
		return nil
	}
	if cid, ok := matchCompoundCPIOExt(p.Name); ok && cid != "" {
		if c, exists := codec.Get(cid); exists && (len(p.Header) == 0 || c.MatchMagic(p.Header) || cid == "brotli" || cid == "lzma") {
			return c
		}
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
	sr, closer, err := ar.openCompressedStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	scanner := &cpioScanner{r: sr}
	method := "CPIO/" + strings.ToUpper(sc.ID())
	var curID vfs.EntryID
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, isEnd, err := scanner.nextHeader()
		if errors.Is(err, io.EOF) || isEnd {
			break
		}
		if err != nil {
			return err
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(hdr.name, "\\", "/"), "./"), "/")
		if clean == "" || clean == "." {
			if hdr.filesize+hdr.dataPad > 0 {
				if _, err := io.CopyN(io.Discard, sr, hdr.filesize+hdr.dataPad); err != nil {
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
		if hdr.dataPad > 0 {
			if _, err := io.CopyN(io.Discard, sr, hdr.dataPad); err != nil {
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

type cpioByteReadReader interface {
	io.Reader
	io.ByteReader
}

type cpioHeader struct {
	mode     uint32
	uid      int
	gid      int
	mtime    int64
	filesize int64
	dataPad  int64
	name     string
	variant  string
}

type cpioScanner struct {
	r           cpioByteReadReader
	seenTrailer bool
}

func (s *cpioScanner) skipBytes(n int64) error {
	if n <= 0 {
		return nil
	}
	if sk, ok := s.r.(io.Seeker); ok {
		_, err := sk.Seek(n, io.SeekCurrent)
		return err
	}
	_, err := io.CopyN(io.Discard, s.r, n)
	return err
}

func (s *cpioScanner) nextHeader() (cpioHeader, bool, error) {
	var magicBuf [6]byte
	for {
		if s.seenTrailer {
			// Linux initramfs images frequently concatenate multiple CPIO archives
			// separated by NUL alignment padding after TRAILER!!!.
			var firstNonZero byte
			found := false
			for {
				b, err := s.r.ReadByte()
				if errors.Is(err, io.EOF) {
					return cpioHeader{}, true, nil
				}
				if err != nil {
					return cpioHeader{}, false, err
				}
				if b != 0 {
					firstNonZero = b
					found = true
					break
				}
			}
			if !found {
				return cpioHeader{}, true, nil
			}
			magicBuf[0] = firstNonZero
			if _, err := io.ReadFull(s.r, magicBuf[1:6]); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return cpioHeader{}, true, nil
				}
				return cpioHeader{}, false, err
			}
			m := string(magicBuf[:])
			if m != newcMagic && m != crcMagic && m != odcMagic {
				return cpioHeader{}, true, nil
			}
		} else {
			if _, err := io.ReadFull(s.r, magicBuf[:]); err != nil {
				if errors.Is(err, io.EOF) {
					return cpioHeader{}, true, nil
				}
				return cpioHeader{}, false, err
			}
		}

		magic := string(magicBuf[:])
		var hdr cpioHeader
		switch magic {
		case newcMagic, crcMagic:
			var rest [newcHeaderLen - 6]byte
			if _, err := io.ReadFull(s.r, rest[:]); err != nil {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			parseHex := func(start, end int) (uint64, error) {
				return strconv.ParseUint(string(rest[start-6:end-6]), 16, 64)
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
			if _, err := io.ReadFull(s.r, nameBuf); err != nil {
				return cpioHeader{}, false, err
			}
			variant := "CPIO/newc"
			if magic == crcMagic {
				variant = "CPIO/crc"
			}
			hdr = cpioHeader{
				mode:     uint32(mode),
				uid:      int(uid),
				gid:      int(gid),
				mtime:    int64(mtime),
				filesize: int64(filesize),
				dataPad:  align4(int64(filesize)) - int64(filesize),
				name:     strings.TrimRight(string(nameBuf[:namesize]), "\x00"),
				variant:  variant,
			}

		case odcMagic:
			var rest [odcHeaderLen - 6]byte
			if _, err := io.ReadFull(s.r, rest[:]); err != nil {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			parseOct := func(start, end int) (uint64, error) {
				return strconv.ParseUint(strings.TrimSpace(string(rest[start-6:end-6])), 8, 64)
			}
			mode, err := parseOct(18, 24)
			if err != nil {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			uid, _ := parseOct(24, 30)
			gid, _ := parseOct(30, 36)
			mtime, _ := parseOct(48, 59)
			namesize, err := parseOct(59, 65)
			if err != nil || namesize == 0 || namesize > 65536 {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			filesize, err := parseOct(65, 76)
			if err != nil {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}

			nameBuf := make([]byte, namesize)
			if _, err := io.ReadFull(s.r, nameBuf); err != nil {
				return cpioHeader{}, false, err
			}
			hdr = cpioHeader{
				mode:     uint32(mode),
				uid:      int(uid),
				gid:      int(gid),
				mtime:    int64(mtime),
				filesize: int64(filesize),
				dataPad:  0, // POSIX odc has no 4-byte alignment padding
				name:     strings.TrimRight(string(nameBuf), "\x00"),
				variant:  "CPIO/odc",
			}

		default:
			return cpioHeader{}, false, vfs.ErrCorruptArchive
		}

		if hdr.name == trailerName {
			if err := s.skipBytes(hdr.filesize + hdr.dataPad); err != nil {
				return cpioHeader{}, false, err
			}
			s.seenTrailer = true
			continue
		}
		s.seenTrailer = false
		return hdr, false, nil
	}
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
	if raw&0o4000 != 0 {
		perm |= fs.ModeSetuid
	}
	if raw&0o2000 != 0 {
		perm |= fs.ModeSetgid
	}
	if raw&0o1000 != 0 {
		perm |= fs.ModeSticky
	}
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

type cpioBufferedReadSeeker struct {
	src    io.ReaderAt
	size   int64
	pos    int64
	buf    []byte
	bufOff int64
	bufLen int
}

func newCPIOBufferedReadSeeker(src io.ReaderAt, size int64) *cpioBufferedReadSeeker {
	return &cpioBufferedReadSeeker{
		src:    src,
		size:   size,
		buf:    vfs.GetLargeBuf(),
		bufOff: -1,
	}
}

func (b *cpioBufferedReadSeeker) release() {
	if b.buf != nil {
		vfs.PutLargeBuf(b.buf)
		b.buf = nil
	}
}

func (b *cpioBufferedReadSeeker) Pos() int64 { return b.pos }

func (b *cpioBufferedReadSeeker) ReadByte() (byte, error) {
	if b.pos >= b.size {
		return 0, io.EOF
	}
	if b.bufOff >= 0 && b.pos >= b.bufOff && b.pos < b.bufOff+int64(b.bufLen) {
		ch := b.buf[b.pos-b.bufOff]
		b.pos++
		return ch, nil
	}
	var one [1]byte
	n, err := b.Read(one[:])
	if n == 1 {
		return one[0], nil
	}
	if err == nil {
		err = io.EOF
	}
	return 0, err
}

func (b *cpioBufferedReadSeeker) Read(p []byte) (int, error) {
	if b.pos >= b.size {
		return 0, io.EOF
	}
	if b.bufOff >= 0 && b.pos >= b.bufOff && b.pos < b.bufOff+int64(b.bufLen) {
		rel := int(b.pos - b.bufOff)
		n := copy(p, b.buf[rel:b.bufLen])
		b.pos += int64(n)
		return n, nil
	}
	rem := b.size - b.pos
	if int64(len(p)) >= int64(len(b.buf)) {
		toRead := min(int64(len(p)), rem)
		n, err := b.src.ReadAt(p[:toRead], b.pos)
		b.pos += int64(n)
		if n > 0 && errors.Is(err, io.EOF) && b.pos < b.size {
			err = nil
		}
		return n, err
	}
	fillMax := min(int64(len(b.buf)), rem)
	n, err := b.src.ReadAt(b.buf[:fillMax], b.pos)
	if n > 0 {
		b.bufOff = b.pos
		b.bufLen = n
		copied := copy(p, b.buf[:n])
		b.pos += int64(copied)
		return copied, nil
	}
	if err == nil {
		err = io.EOF
	}
	return 0, err
}

func (b *cpioBufferedReadSeeker) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = b.pos + offset
	case io.SeekEnd:
		next = b.size + offset
	default:
		return b.pos, errors.New("cpio: invalid seek whence")
	}
	if next < 0 {
		return b.pos, errors.New("cpio: negative seek offset")
	}
	if next > b.size {
		return b.pos, io.ErrUnexpectedEOF
	}
	b.pos = next
	return b.pos, nil
}

type pooledCPIOBufCloser struct {
	br     *bufio.Reader
	closer io.Closer
}

func (p *pooledCPIOBufCloser) Close() error {
	var err error
	if p.closer != nil {
		err = p.closer.Close()
		p.closer = nil
	}
	if p.br != nil {
		p.br.Reset(nil)
		cpioBufioPool.Put(p.br)
		p.br = nil
	}
	return err
}

type archiveReader struct {
	src         io.ReaderAt
	size        int64
	streamCodec codec.StreamCodec
	concurrency int
	entries     []vfs.Entry
}

func (r *archiveReader) openCompressedStream() (*bufio.Reader, io.Closer, error) {
	var rc io.ReadCloser
	var err error
	if raCodec, ok := r.streamCodec.(codec.RandomAccessStreamCodec); ok && r.concurrency != 1 {
		rc, err = raCodec.NewReaderAt(r.src, r.size, r.concurrency)
	} else {
		sec := io.NewSectionReader(r.src, 0, r.size)
		rc, err = r.streamCodec.NewReader(sec, r.concurrency)
	}
	if err != nil {
		return nil, nil, err
	}
	br := cpioBufioPool.Get().(*bufio.Reader)
	br.Reset(rc)
	return br, &pooledCPIOBufCloser{br: br, closer: rc}, nil
}

func (r *archiveReader) indexEntries(ctx context.Context, onIndexed func(int)) error {
	var (
		scanner *cpioScanner
		rawRS   *cpioBufferedReadSeeker
		cleanup func()
	)
	if r.streamCodec == nil {
		rawRS = newCPIOBufferedReadSeeker(r.src, r.size)
		scanner = &cpioScanner{r: rawRS}
		cleanup = rawRS.release
	} else {
		br, closer, err := r.openCompressedStream()
		if err != nil {
			return err
		}
		scanner = &cpioScanner{r: br}
		cleanup = func() { _ = closer.Close() }
	}
	defer cleanup()

	var list []vfs.Entry
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, isEnd, err := scanner.nextHeader()
		if errors.Is(err, io.EOF) || isEnd {
			break
		}
		if err != nil {
			return err
		}

		var dataOffset int64
		if rawRS != nil {
			dataOffset = rawRS.Pos()
			if dataOffset+hdr.filesize > r.size {
				return vfs.ErrCorruptArchive
			}
		}

		mode := cpioModeToFSMode(hdr.mode)
		var linkTarget string
		if mode&fs.ModeSymlink != 0 && hdr.filesize > 0 && hdr.filesize <= 4096 {
			tb := make([]byte, hdr.filesize)
			if _, err := io.ReadFull(scanner.r, tb); err != nil {
				return err
			}
			linkTarget = string(tb)
			if err := scanner.skipBytes(hdr.dataPad); err != nil {
				return err
			}
		} else if err := scanner.skipBytes(hdr.filesize + hdr.dataPad); err != nil {
			return err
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

		method := hdr.variant
		compSize := uncomp
		physOff := dataOffset
		if r.streamCodec != nil {
			method = "CPIO/" + strings.ToUpper(r.streamCodec.ID())
			compSize = -1
			physOff = int64(len(list))
		}

		list = append(list, vfs.Entry{
			ID:               vfs.EntryID(len(list)),
			StreamID:         0,
			RawName:          []byte(hdr.name),
			Path:             clean,
			LinkTarget:       linkTarget,
			UncompressedSize: uncomp,
			CompressedSize:   compSize,
			PhysicalOffset:   physOff,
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
	if r.streamCodec == nil {
		return vfs.ReaderCaps{
			FormatID:        "cpio",
			Topology:        vfs.TopologyRandomAccess,
			VolumeCount:     1,
			SupportsFastIdx: true,
		}
	}
	return vfs.ReaderCaps{
		FormatID:    "cpio." + r.streamCodec.ID(),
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
	e := &r.entries[id]
	if !e.Mode.IsRegular() || e.UncompressedSize <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if r.streamCodec == nil {
		return io.NopCloser(io.NewSectionReader(r.src, e.PhysicalOffset, e.UncompressedSize)), nil
	}

	br, closer, err := r.openCompressedStream()
	if err != nil {
		return nil, err
	}
	scanner := &cpioScanner{r: br}
	var cur vfs.EntryID
	for {
		if err := ctx.Err(); err != nil {
			_ = closer.Close()
			return nil, err
		}
		hdr, isEnd, err := scanner.nextHeader()
		if err != nil || isEnd {
			_ = closer.Close()
			return nil, vfs.ErrEntryNotFound
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(hdr.name, "\\", "/"), "./"), "/")
		if clean == "" || clean == "." {
			_ = scanner.skipBytes(hdr.filesize + hdr.dataPad)
			continue
		}
		if cur == id {
			return &cpioLimitCloser{
				Reader: io.LimitReader(br, hdr.filesize),
				Closer: closer,
			}, nil
		}
		if err := scanner.skipBytes(hdr.filesize + hdr.dataPad); err != nil {
			_ = closer.Close()
			return nil, err
		}
		cur++
	}
}

type cpioLimitCloser struct {
	io.Reader
	io.Closer
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if r.streamCodec == nil {
		if len(targets) == 0 {
			targets = make([]vfs.EntryID, len(r.entries))
			for i := range r.entries {
				targets[i] = vfs.EntryID(i)
			}
		}
		for _, id := range targets {
			if err := ctx.Err(); err != nil {
				return err
			}
			if int(id) >= len(r.entries) {
				continue
			}
			e := r.entries[id]
			if !e.Mode.IsRegular() || e.UncompressedSize <= 0 {
				if err := sink.ConsumeEntry(ctx, &e, nil); err != nil {
					return err
				}
				continue
			}
			sec := io.NewSectionReader(r.src, e.PhysicalOffset, e.UncompressedSize)
			if err := sink.ConsumeEntry(ctx, &e, sec); err != nil {
				return err
			}
		}
		return nil
	}

	wantAll := len(targets) == 0
	var sorted []vfs.EntryID
	if !wantAll {
		sorted = slices.Clone(targets)
		slices.Sort(sorted)
	}

	br, closer, err := r.openCompressedStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	scanner := &cpioScanner{r: br}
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
		hdr, isEnd, err := scanner.nextHeader()
		if errors.Is(err, io.EOF) || isEnd {
			break
		}
		if err != nil {
			return err
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(hdr.name, "\\", "/"), "./"), "/")
		if clean == "" || clean == "." {
			_ = scanner.skipBytes(hdr.filesize + hdr.dataPad)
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

		if matched && int(curID) < len(r.entries) {
			entry := r.entries[curID]
			if entry.Mode.IsRegular() {
				lim := &countingLimitReader{r: br, rem: hdr.filesize}
				if err := sink.ConsumeEntry(ctx, &entry, lim); err != nil {
					return err
				}
				if lim.rem > 0 {
					_ = scanner.skipBytes(lim.rem)
				}
			} else {
				if hdr.filesize > 0 {
					_ = scanner.skipBytes(hdr.filesize)
				}
				if err := sink.ConsumeEntry(ctx, &entry, nil); err != nil {
					return err
				}
			}
			if hdr.dataPad > 0 {
				_ = scanner.skipBytes(hdr.dataPad)
			}
		} else if err := scanner.skipBytes(hdr.filesize + hdr.dataPad); err != nil {
			return err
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
