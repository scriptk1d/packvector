// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cpio

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	newcMagic         = "070701"
	crcMagic          = "070702"
	odcMagic          = "070707"
	newcHeaderLen     = 110
	odcHeaderLen      = 76
	trailerName       = "TRAILER!!!"
	cpioSlabSize      = 512 << 10
	cpioSpoolMemCap   = 16 << 20
	cpioSpoolMaxSlabs = cpioSpoolMemCap / cpioSlabSize
)

func init() {
	vfs.Register(Driver{})
}

var cpioBufioPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, 256<<10) },
}

var cpioSlabPool = sync.Pool{
	New: func() any { return new([cpioSlabSize]byte) },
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
	{".cpio.lz", "lzip"},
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
	bSink, hasBufSink := sink.(cpioBufferedEntrySink)
	var copyBuf []byte
	if hasBufSink {
		copyBuf = vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(copyBuf)
	}
	var linkScratch [512]byte
	var lim countingLimitReader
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
		clean := cleanCPIOPath(hdr.name)
		if clean == "" || clean == "." {
			if err := scanner.skipBytes(hdr.filesize + hdr.dataPad); err != nil {
				return err
			}
			continue
		}

		mode := cpioModeToFSMode(hdr.mode)
		var linkTarget string
		uncomp := hdr.filesize
		if mode&fs.ModeSymlink != 0 {
			uncomp = 0
			if hdr.filesize > 0 && hdr.filesize <= 4096 {
				var tb []byte
				if int(hdr.filesize) <= len(linkScratch) {
					tb = linkScratch[:hdr.filesize]
				} else {
					tb = make([]byte, hdr.filesize)
				}
				if _, err := io.ReadFull(sr, tb); err != nil {
					return err
				}
				linkTarget = string(tb)
			} else if hdr.filesize > 0 {
				if err := scanner.skipBytes(hdr.filesize); err != nil {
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
			if hasBufSink && hdr.filesize <= int64(len(copyBuf)) {
				payload := copyBuf[:hdr.filesize]
				if hdr.filesize > 0 {
					if _, err := io.ReadFull(sr, payload); err != nil {
						return err
					}
				}
				if err := bSink.ConsumeBufferedEntry(ctx, &entry, payload); err != nil {
					return err
				}
			} else {
				lim = countingLimitReader{r: sr, rem: hdr.filesize}
				if err := sink.ConsumeEntry(ctx, &entry, &lim); err != nil {
					return err
				}
				if lim.rem > 0 {
					if err := scanner.skipBytes(lim.rem); err != nil {
						return err
					}
				}
			}
		} else {
			if mode&fs.ModeSymlink == 0 && hdr.filesize > 0 {
				if err := scanner.skipBytes(hdr.filesize); err != nil {
					return err
				}
			}
			if err := sink.ConsumeEntry(ctx, &entry, nil); err != nil {
				return err
			}
		}
		if hdr.dataPad > 0 {
			if err := scanner.skipBytes(hdr.dataPad); err != nil {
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

type cpioBufferedEntrySink interface {
	ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error
}

func cleanCPIOPath(name string) string {
	if strings.IndexByte(name, '\\') < 0 && !strings.HasPrefix(name, "./") && !strings.HasPrefix(name, "/") {
		return name
	}
	return strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./"), "/")
}

func parseCPIOHexUint64(b []byte) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | d
	}
	return v, true
}

func parseCPIOOctalUint64(b []byte) (uint64, bool) {
	i := 0
	j := len(b)
	for i < j && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\t' || b[j-1] == '\n' || b[j-1] == '\r') {
		j--
	}
	if i == j {
		return 0, false
	}
	var v uint64
	for k := i; k < j; k++ {
		c := b[k]
		if c < '0' || c > '7' || v > (^uint64(0)>>3) {
			return 0, false
		}
		v = (v << 3) | uint64(c-'0')
	}
	return v, true
}

type cpioByteReadReader interface {
	io.Reader
	io.ByteReader
	Peek(n int) ([]byte, error)
	Discard(n int) (int, error)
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
	nameScratch [512]byte
}

func (s *cpioScanner) skipBytes(n int64) error {
	if n <= 0 {
		return nil
	}
	if sk, ok := s.r.(io.Seeker); ok {
		_, err := sk.Seek(n, io.SeekCurrent)
		return err
	}
	for n > 0 {
		step := int(min(n, 1<<30))
		d, err := s.r.Discard(step)
		n -= int64(d)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *cpioScanner) nextHeader() (cpioHeader, bool, error) {
	var magicBuf [6]byte
	for {
		if s.seenTrailer {
			// Linux initramfs images frequently concatenate multiple CPIO archives
			// separated by NUL alignment padding after TRAILER!!!.
			found := false
			for {
				chunk, err := s.r.Peek(256)
				idx := -1
				for i, b := range chunk {
					if b != 0 {
						idx = i
						break
					}
				}
				if idx >= 0 {
					if idx > 0 {
						_, _ = s.r.Discard(idx)
					}
					found = true
					break
				}
				if len(chunk) > 0 {
					_, _ = s.r.Discard(len(chunk))
				}
				if errors.Is(err, io.EOF) {
					return cpioHeader{}, true, nil
				}
				if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
					return cpioHeader{}, false, err
				}
			}
			if !found {
				return cpioHeader{}, true, nil
			}
			if _, err := io.ReadFull(s.r, magicBuf[:]); err != nil {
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
			mode, ok := parseCPIOHexUint64(rest[14-6 : 22-6])
			if !ok {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			uid, _ := parseCPIOHexUint64(rest[22-6 : 30-6])
			gid, _ := parseCPIOHexUint64(rest[30-6 : 38-6])
			mtime, _ := parseCPIOHexUint64(rest[46-6 : 54-6])
			filesize, ok := parseCPIOHexUint64(rest[54-6 : 62-6])
			if !ok {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			namesize, ok := parseCPIOHexUint64(rest[94-6 : 102-6])
			if !ok || namesize == 0 || namesize > 65536 {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}

			namePad := align4(newcHeaderLen+int64(namesize)) - (newcHeaderLen + int64(namesize))
			totalName := int(namesize) + int(namePad)
			var nameBuf []byte
			if totalName <= len(s.nameScratch) {
				nameBuf = s.nameScratch[:totalName]
			} else {
				nameBuf = make([]byte, totalName)
			}
			if _, err := io.ReadFull(s.r, nameBuf); err != nil {
				return cpioHeader{}, false, err
			}
			end := int(namesize)
			for end > 0 && nameBuf[end-1] == 0 {
				end--
			}
			variant := "CPIO/newc"
			if magic == crcMagic {
				variant = "CPIO/crc"
			}
			if string(nameBuf[:end]) == trailerName {
				if err := s.skipBytes(int64(filesize) + align4(int64(filesize)) - int64(filesize)); err != nil {
					return cpioHeader{}, false, err
				}
				s.seenTrailer = true
				continue
			}
			hdr = cpioHeader{
				mode:     uint32(mode),
				uid:      int(uid),
				gid:      int(gid),
				mtime:    int64(mtime),
				filesize: int64(filesize),
				dataPad:  align4(int64(filesize)) - int64(filesize),
				name:     string(nameBuf[:end]),
				variant:  variant,
			}

		case odcMagic:
			var rest [odcHeaderLen - 6]byte
			if _, err := io.ReadFull(s.r, rest[:]); err != nil {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			mode, ok := parseCPIOOctalUint64(rest[18-6 : 24-6])
			if !ok {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			uid, _ := parseCPIOOctalUint64(rest[24-6 : 30-6])
			gid, _ := parseCPIOOctalUint64(rest[30-6 : 36-6])
			mtime, _ := parseCPIOOctalUint64(rest[48-6 : 59-6])
			namesize, ok := parseCPIOOctalUint64(rest[59-6 : 65-6])
			if !ok || namesize == 0 || namesize > 65536 {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}
			filesize, ok := parseCPIOOctalUint64(rest[65-6 : 76-6])
			if !ok {
				return cpioHeader{}, false, vfs.ErrCorruptArchive
			}

			var nameBuf []byte
			if int(namesize) <= len(s.nameScratch) {
				nameBuf = s.nameScratch[:namesize]
			} else {
				nameBuf = make([]byte, namesize)
			}
			if _, err := io.ReadFull(s.r, nameBuf); err != nil {
				return cpioHeader{}, false, err
			}
			end := int(namesize)
			for end > 0 && nameBuf[end-1] == 0 {
				end--
			}
			if string(nameBuf[:end]) == trailerName {
				if err := s.skipBytes(int64(filesize)); err != nil {
					return cpioHeader{}, false, err
				}
				s.seenTrailer = true
				continue
			}
			hdr = cpioHeader{
				mode:     uint32(mode),
				uid:      int(uid),
				gid:      int(gid),
				mtime:    int64(mtime),
				filesize: int64(filesize),
				dataPad:  0, // POSIX odc has no 4-byte alignment padding
				name:     string(nameBuf[:end]),
				variant:  "CPIO/odc",
			}

		default:
			return cpioHeader{}, false, vfs.ErrCorruptArchive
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

func (b *cpioBufferedReadSeeker) Discard(n int) (int, error) {
	if n <= 0 {
		return 0, nil
	}
	rem := b.size - b.pos
	if rem <= 0 {
		return 0, io.EOF
	}
	if int64(n) >= rem {
		b.pos = b.size
		return int(rem), io.EOF
	}
	b.pos += int64(n)
	return n, nil
}

func (b *cpioBufferedReadSeeker) Peek(n int) ([]byte, error) {
	if n < 0 {
		return nil, bufio.ErrNegativeCount
	}
	if n > len(b.buf) {
		return nil, bufio.ErrBufferFull
	}
	rem := b.size - b.pos
	if rem <= 0 {
		return nil, io.EOF
	}
	want := min(int64(n), rem)
	if b.bufOff >= 0 && b.pos >= b.bufOff {
		avail := b.bufOff + int64(b.bufLen) - b.pos
		if avail >= want {
			rel := int(b.pos - b.bufOff)
			if want < int64(n) {
				return b.buf[rel : rel+int(want)], io.EOF
			}
			return b.buf[rel : rel+int(want)], nil
		}
	}
	fillMax := min(int64(len(b.buf)), rem)
	readTotal := 0
	var readErr error
	for int64(readTotal) < fillMax {
		nr, err := b.src.ReadAt(b.buf[readTotal:fillMax], b.pos+int64(readTotal))
		readTotal += nr
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
		if nr == 0 {
			break
		}
	}
	if readTotal > 0 {
		b.bufOff = b.pos
		b.bufLen = readTotal
	}
	if readErr != nil && int64(readTotal) < want {
		return b.buf[:readTotal], readErr
	}
	take := min(readTotal, n)
	if take < n {
		return b.buf[:take], io.EOF
	}
	return b.buf[:take], nil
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
	var linkScratch [512]byte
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
			var tb []byte
			if int(hdr.filesize) <= len(linkScratch) {
				tb = linkScratch[:hdr.filesize]
			} else {
				tb = make([]byte, hdr.filesize)
			}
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

		clean := cleanCPIOPath(hdr.name)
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
		clean := cleanCPIOPath(hdr.name)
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

func readAtFull(src io.ReaderAt, dst []byte, off int64) error {
	done := 0
	for done < len(dst) {
		n, err := src.ReadAt(dst[done:], off+int64(done))
		done += n
		if err != nil {
			if errors.Is(err, io.EOF) && done == len(dst) {
				return nil
			}
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	bSink, hasBufSink := sink.(cpioBufferedEntrySink)
	if r.streamCodec == nil {
		var copyBuf []byte
		if hasBufSink {
			copyBuf = vfs.GetSmallBuf()
			defer vfs.PutSmallBuf(copyBuf)
		}
		count := len(targets)
		if count == 0 {
			count = len(r.entries)
		}
		for i := 0; i < count; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			id := vfs.EntryID(i)
			if len(targets) > 0 {
				id = targets[i]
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
			if hasBufSink && e.UncompressedSize <= int64(len(copyBuf)) {
				payload := copyBuf[:e.UncompressedSize]
				if err := readAtFull(r.src, payload, e.PhysicalOffset); err != nil {
					return err
				}
				if err := bSink.ConsumeBufferedEntry(ctx, &e, payload); err != nil {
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

	var copyBuf []byte
	if hasBufSink {
		copyBuf = vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(copyBuf)
	}
	scanner := &cpioScanner{r: br}
	var (
		curID vfs.EntryID
		pos   int
		lim   countingLimitReader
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
		clean := cleanCPIOPath(hdr.name)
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
				if hasBufSink && hdr.filesize <= int64(len(copyBuf)) {
					payload := copyBuf[:hdr.filesize]
					if hdr.filesize > 0 {
						if _, err := io.ReadFull(br, payload); err != nil {
							return err
						}
					}
					if err := bSink.ConsumeBufferedEntry(ctx, &entry, payload); err != nil {
						return err
					}
				} else {
					lim = countingLimitReader{r: br, rem: hdr.filesize}
					if err := sink.ConsumeEntry(ctx, &entry, &lim); err != nil {
						return err
					}
					if lim.rem > 0 {
						_ = scanner.skipBytes(lim.rem)
					}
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

var _ vfs.BatchArchiveWriter = (*archiveWriter)(nil)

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
	return &archiveWriter{w: dst, codecCloser: codecCloser, ino: 1, concurrency: opts.Concurrency}, nil
}

type archiveWriter struct {
	w           io.Writer
	codecCloser io.WriteCloser
	ino         uint32
	concurrency int
	cur         *cpioEntryBuffer
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.cur != nil {
		err := w.cur.Close()
		w.cur.resetForPool()
		cpioEntryBufPool.Put(w.cur)
		w.cur = nil
		if err != nil {
			return nil, err
		}
	}
	w.ino++
	eb := cpioEntryBufPool.Get().(*cpioEntryBuffer)
	eb.w = w.w
	eb.ino = w.ino
	eb.hdr = hdr
	eb.closed = false
	w.cur = eb
	return eb, nil
}

type cpioBatchResult struct {
	idx   int
	hdr   vfs.EntryHeader
	spool cpioSpool
	err   error
}

var cpioBatchResultPool = sync.Pool{
	New: func() any { return new(cpioBatchResult) },
}

func (r *cpioBatchResult) cleanupAndPut() {
	r.spool.cleanup()
	r.hdr = vfs.EntryHeader{}
	r.err = nil
	cpioBatchResultPool.Put(r)
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if w.cur != nil {
		err := w.cur.Close()
		w.cur.resetForPool()
		cpioEntryBufPool.Put(w.cur)
		w.cur = nil
		if err != nil {
			return err
		}
	}
	copySlab := cpioSlabPool.Get().(*[cpioSlabSize]byte)
	defer cpioSlabPool.Put(copySlab)

	workers := min(max(w.concurrency, 1), 4)
	if workers <= 1 {
		var spool cpioSpool
		defer spool.cleanup()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case it, ok := <-items:
				if !ok {
					return nil
				}
				spool.cleanup()
				if !it.Header.Mode.IsDir() && it.Header.Mode&fs.ModeSymlink == 0 && it.Open != nil {
					rc, err := it.Open(ctx)
					if err != nil {
						return err
					}
					readErr := spool.readFrom(rc)
					closeErr := rc.Close()
					if readErr != nil {
						return readErr
					}
					if closeErr != nil {
						return closeErr
					}
				}
				w.ino++
				rawSize, err := writeCPIOEntry(w.w, w.ino, it.Header, "", &spool, copySlab[:])
				spool.cleanup()
				if err != nil {
					return err
				}
				if onBytes != nil {
					onBytes(rawSize, 0)
				}
			}
		}
	}

	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()

	resCh := make(chan *cpioBatchResult, workers)
	var (
		pullMu   sync.Mutex
		nextIdx  int
		errMu    sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	setFirstErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		} else if errors.Is(firstErr, context.Canceled) && !errors.Is(err, context.Canceled) {
			firstErr = err
		}
		errMu.Unlock()
		cancelWorkers()
	}

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				pullMu.Lock()
				var (
					it  vfs.BatchItem
					ok  bool
					idx int
				)
				select {
				case <-workerCtx.Done():
					pullMu.Unlock()
					return
				case it, ok = <-items:
					if !ok {
						pullMu.Unlock()
						return
					}
					idx = nextIdx
					nextIdx++
					pullMu.Unlock()
				}

				res := cpioBatchResultPool.Get().(*cpioBatchResult)
				res.idx = idx
				res.hdr = it.Header
				res.err = nil

				if !it.Header.Mode.IsDir() && it.Header.Mode&fs.ModeSymlink == 0 && it.Open != nil {
					rc, err := it.Open(workerCtx)
					if err != nil {
						res.err = err
						setFirstErr(err)
					} else {
						readErr := res.spool.readFrom(rc)
						closeErr := rc.Close()
						if readErr != nil {
							res.err = readErr
							setFirstErr(readErr)
						} else if closeErr != nil {
							res.err = closeErr
							setFirstErr(closeErr)
						}
					}
				}

				select {
				case resCh <- res:
				case <-workerCtx.Done():
					res.cleanupAndPut()
					return
				}
			}
		}()
	}

	go func() {
		wg.Wait()
		close(resCh)
	}()

	pending := make(map[int]*cpioBatchResult, workers*2)
	defer func() {
		for _, r := range pending {
			r.cleanupAndPut()
		}
	}()

	expectIdx := 0
	var writeErr error
	for res := range resCh {
		if writeErr != nil {
			res.cleanupAndPut()
			continue
		}
		if res.err != nil {
			setFirstErr(res.err)
			res.cleanupAndPut()
			writeErr = res.err
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			res.cleanupAndPut()
			cancelWorkers()
			writeErr = ctxErr
			continue
		}
		pending[res.idx] = res
		for {
			cur, ok := pending[expectIdx]
			if !ok {
				break
			}
			delete(pending, expectIdx)
			expectIdx++

			w.ino++
			rawSize, err := writeCPIOEntry(w.w, w.ino, cur.hdr, "", &cur.spool, copySlab[:])
			cur.cleanupAndPut()
			if err != nil {
				setFirstErr(err)
				writeErr = err
				break
			}
			if onBytes != nil {
				onBytes(rawSize, 0)
			}
		}
	}

	errMu.Lock()
	fErr := firstErr
	errMu.Unlock()
	if writeErr != nil {
		if fErr != nil && !errors.Is(fErr, context.Canceled) {
			return fErr
		}
		return writeErr
	}
	if fErr != nil {
		return fErr
	}
	return ctx.Err()
}

func (w *archiveWriter) Close() error {
	if w.cur != nil {
		err := w.cur.Close()
		w.cur.resetForPool()
		cpioEntryBufPool.Put(w.cur)
		w.cur = nil
		if err != nil {
			return err
		}
	}
	// Emit CPIO TRAILER!!! sentinel block.
	if err := writeCPIORecord(w.w, 0, 0, 0, 0, 1, 0, trailerName, "", nil, nil); err != nil {
		return err
	}
	if w.codecCloser != nil {
		return w.codecCloser.Close()
	}
	return nil
}

type cpioSpool struct {
	slabs    [cpioSpoolMaxSlabs]*[cpioSlabSize]byte
	numSlabs int
	lastLen  int
	total    int64
	tmpFile  *os.File
	tmpPath  string
}

func (s *cpioSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	origLen := len(p)
	if s.tmpFile == nil && s.total+int64(len(p)) > cpioSpoolMemCap {
		if err := s.spillToDisk(); err != nil {
			return 0, err
		}
	}
	if s.tmpFile != nil {
		n, err := s.tmpFile.Write(p)
		s.total += int64(n)
		return n, err
	}
	for len(p) > 0 {
		if s.numSlabs == 0 || s.lastLen == cpioSlabSize {
			slab := cpioSlabPool.Get().(*[cpioSlabSize]byte)
			s.slabs[s.numSlabs] = slab
			s.numSlabs++
			s.lastLen = 0
		}
		cur := s.slabs[s.numSlabs-1]
		n := copy(cur[s.lastLen:], p)
		s.lastLen += n
		s.total += int64(n)
		p = p[n:]
	}
	return origLen, nil
}

func (s *cpioSpool) readFrom(r io.Reader) error {
	for s.tmpFile == nil {
		if s.total >= cpioSpoolMemCap {
			buf := vfs.GetSmallBuf()
			n, err := r.Read(buf)
			if n > 0 {
				if spillErr := s.spillToDisk(); spillErr != nil {
					vfs.PutSmallBuf(buf)
					return spillErr
				}
				if _, wErr := s.tmpFile.Write(buf[:n]); wErr != nil {
					vfs.PutSmallBuf(buf)
					return wErr
				}
				s.total += int64(n)
				if err == nil {
					copied, cErr := io.CopyBuffer(s.tmpFile, r, buf)
					s.total += copied
					vfs.PutSmallBuf(buf)
					return cErr
				}
				vfs.PutSmallBuf(buf)
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			vfs.PutSmallBuf(buf)
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			continue
		}

		if s.numSlabs == 0 || s.lastLen == cpioSlabSize {
			slab := cpioSlabPool.Get().(*[cpioSlabSize]byte)
			s.slabs[s.numSlabs] = slab
			s.numSlabs++
			s.lastLen = 0
		}
		cur := s.slabs[s.numSlabs-1]
		n, err := r.Read(cur[s.lastLen:])
		if n > 0 {
			s.lastLen += n
			s.total += int64(n)
		}
		if err != nil {
			if s.numSlabs > 0 && s.lastLen == 0 {
				cpioSlabPool.Put(s.slabs[s.numSlabs-1])
				s.slabs[s.numSlabs-1] = nil
				s.numSlabs--
				if s.numSlabs > 0 {
					s.lastLen = cpioSlabSize
				}
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
	return nil
}

func (s *cpioSpool) spillToDisk() error {
	f, err := os.CreateTemp("", "packvector-cpio-*")
	if err != nil {
		return err
	}
	s.tmpFile = f
	s.tmpPath = f.Name()
	for i := 0; i < s.numSlabs; i++ {
		end := cpioSlabSize
		if i == s.numSlabs-1 {
			end = s.lastLen
		}
		slab := s.slabs[i]
		s.slabs[i] = nil
		if end > 0 {
			_, wErr := f.Write(slab[:end])
			cpioSlabPool.Put(slab)
			if wErr != nil {
				for j := i + 1; j < s.numSlabs; j++ {
					if s.slabs[j] != nil {
						cpioSlabPool.Put(s.slabs[j])
						s.slabs[j] = nil
					}
				}
				s.numSlabs = 0
				s.lastLen = 0
				return wErr
			}
		} else {
			cpioSlabPool.Put(slab)
		}
	}
	s.numSlabs = 0
	s.lastLen = 0
	return nil
}

func (s *cpioSpool) writeTo(w io.Writer, copyBuf []byte) error {
	if s.total <= 0 {
		return nil
	}
	if s.tmpFile != nil {
		if _, err := s.tmpFile.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if len(copyBuf) == 0 {
			slab := cpioSlabPool.Get().(*[cpioSlabSize]byte)
			defer cpioSlabPool.Put(slab)
			copyBuf = slab[:]
		}
		_, err := io.CopyBuffer(w, s.tmpFile, copyBuf)
		return err
	}
	for i := 0; i < s.numSlabs; i++ {
		end := cpioSlabSize
		if i == s.numSlabs-1 {
			end = s.lastLen
		}
		if end > 0 {
			if _, err := w.Write(s.slabs[i][:end]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *cpioSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			cpioSlabPool.Put(s.slabs[i])
			s.slabs[i] = nil
		}
	}
	s.numSlabs = 0
	s.lastLen = 0
	s.total = 0
	if s.tmpFile != nil {
		_ = s.tmpFile.Close()
		s.tmpFile = nil
	}
	if s.tmpPath != "" {
		_ = os.Remove(s.tmpPath)
		s.tmpPath = ""
	}
}

type cpioEntryBuffer struct {
	w      io.Writer
	ino    uint32
	hdr    vfs.EntryHeader
	spool  cpioSpool
	closed bool
}

var cpioEntryBufPool = sync.Pool{
	New: func() any { return new(cpioEntryBuffer) },
}

func (e *cpioEntryBuffer) resetForPool() {
	e.spool.cleanup()
	e.w = nil
	e.ino = 0
	e.hdr = vfs.EntryHeader{}
	e.closed = false
}

func (e *cpioEntryBuffer) Write(p []byte) (int, error) { return e.spool.Write(p) }

func (e *cpioEntryBuffer) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	defer e.spool.cleanup()
	_, err := writeCPIOEntry(e.w, e.ino, e.hdr, "", &e.spool, nil)
	return err
}

func cleanCPIOWritePath(p string) string {
	if strings.IndexByte(p, '\\') < 0 {
		return strings.TrimPrefix(p, "/")
	}
	return strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "/")
}

func writeCPIOEntry(w io.Writer, ino uint32, hdr vfs.EntryHeader, _ string, spool *cpioSpool, copyBuf []byte) (int64, error) {
	name := cleanCPIOWritePath(hdr.Path)
	perm := uint32(hdr.Mode.Perm())
	if perm == 0 {
		perm = 0o644
	}
	var (
		rawMode    uint32
		linkTarget string
		dataSpool  *cpioSpool
		rawDelta   int64
	)
	nlink := uint32(1)
	switch {
	case hdr.Mode.IsDir():
		rawMode = 0o040000 | perm
		nlink = 2
	case hdr.Mode&fs.ModeSymlink != 0:
		rawMode = 0o120000 | 0o777
		linkTarget = hdr.LinkTarget
	default:
		rawMode = 0o100000 | perm
		dataSpool = spool
		if spool != nil {
			rawDelta = spool.total
		}
	}
	mtime := uint32(max(hdr.ModTime.Unix(), 0))
	if err := writeCPIORecord(w, ino, rawMode, uint32(max(hdr.UID, 0)), uint32(max(hdr.GID, 0)), nlink, mtime, name, linkTarget, dataSpool, copyBuf); err != nil {
		return 0, err
	}
	return rawDelta, nil
}

const cpioHexUpper = "0123456789ABCDEF"

func putCPIOHex8(dst []byte, v uint32) {
	_ = dst[7]
	dst[0] = cpioHexUpper[(v>>28)&0xf]
	dst[1] = cpioHexUpper[(v>>24)&0xf]
	dst[2] = cpioHexUpper[(v>>20)&0xf]
	dst[3] = cpioHexUpper[(v>>16)&0xf]
	dst[4] = cpioHexUpper[(v>>12)&0xf]
	dst[5] = cpioHexUpper[(v>>8)&0xf]
	dst[6] = cpioHexUpper[(v>>4)&0xf]
	dst[7] = cpioHexUpper[v&0xf]
}

func writeCPIORecord(w io.Writer, ino, mode, uid, gid, nlink, mtime uint32, name, linkTarget string, spool *cpioSpool, copyBuf []byte) error {
	var dataLen int64
	if linkTarget != "" {
		dataLen = int64(len(linkTarget))
	} else if spool != nil {
		dataLen = spool.total
	}
	if dataLen > math.MaxUint32 {
		return errors.New("cpio: entry payload exceeds newc 4 GiB limit")
	}

	nameFieldLen := len(name) + 1
	namePad := int(align4(newcHeaderLen+int64(nameFieldLen)) - (newcHeaderLen + int64(nameFieldLen)))
	totalHdr := newcHeaderLen + nameFieldLen + namePad

	var hdrBuf [512]byte
	copy(hdrBuf[0:6], newcMagic)
	putCPIOHex8(hdrBuf[6:14], ino)
	putCPIOHex8(hdrBuf[14:22], mode)
	putCPIOHex8(hdrBuf[22:30], uid)
	putCPIOHex8(hdrBuf[30:38], gid)
	putCPIOHex8(hdrBuf[38:46], nlink)
	putCPIOHex8(hdrBuf[46:54], mtime)
	putCPIOHex8(hdrBuf[54:62], uint32(dataLen))
	copy(hdrBuf[62:94], "00000000000000000000000000000000")
	putCPIOHex8(hdrBuf[94:102], uint32(nameFieldLen))
	copy(hdrBuf[102:110], "00000000")

	if totalHdr <= len(hdrBuf) {
		copy(hdrBuf[newcHeaderLen:], name)
		clear(hdrBuf[newcHeaderLen+len(name) : totalHdr])
		if _, err := w.Write(hdrBuf[:totalHdr]); err != nil {
			return err
		}
	} else {
		if _, err := w.Write(hdrBuf[:newcHeaderLen]); err != nil {
			return err
		}
		if _, err := io.WriteString(w, name); err != nil {
			return err
		}
		var padBuf [4]byte
		if _, err := w.Write(padBuf[:1+namePad]); err != nil {
			return err
		}
	}

	if linkTarget != "" {
		if _, err := io.WriteString(w, linkTarget); err != nil {
			return err
		}
	} else if spool != nil && spool.total > 0 {
		if err := spool.writeTo(w, copyBuf); err != nil {
			return err
		}
	}

	if dataLen > 0 {
		if dataPad := align4(dataLen) - dataLen; dataPad > 0 {
			var zeroPad [4]byte
			if _, err := w.Write(zeroPad[:dataPad]); err != nil {
				return err
			}
		}
	}
	return nil
}
