// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package tar

import (
	stdtar "archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	tarArenaCacheMaxTotal = 32 << 20 // 32 MiB contiguous preview arena for compressed .tar.* streams
	tarArenaCacheMaxEntry = 256 << 10
	tarLastEntryCacheMax  = 8 << 20
)

func init() {
	vfs.Register(Driver{})
}

var (
	bufioReader1MPool = sync.Pool{
		New: func() any { return bufio.NewReaderSize(nil, 1<<20) },
	}
	bufioWriter1MPool = sync.Pool{
		New: func() any { return bufio.NewWriterSize(nil, 1<<20) },
	}
)

var tarCompoundExts = []struct {
	ext     string
	codecID string
}{
	{".tar.zst", "zstd"},
	{".tar.zstd", "zstd"},
	{".tzst", "zstd"},
	{".tar.gz", "gzip"},
	{".tar.gzip", "gzip"},
	{".tgz", "gzip"},
	{".tar.xz", "xz"},
	{".txz", "xz"},
	{".tar.lzma", "lzma"},
	{".tlz", "lzma"},
	{".tar.bz2", "bzip2"},
	{".tar.bzip2", "bzip2"},
	{".tbz2", "bzip2"},
	{".tbz", "bzip2"},
	{".tar.lz4", "lz4"},
	{".tar.br", "brotli"},
	{".tar.s2", "s2"},
	{".tar.sz", "s2"},
	{".tar.z", "compress"},
	{".taz", "compress"},
}

// Driver implements POSIX/PAX/GNU TAR containers optionally wrapped in any registered StreamCodec.
type Driver struct{}

func (Driver) ID() string { return "tar" }

func (Driver) Extensions() []string {
	out := []string{".tar"}
	for _, item := range tarCompoundExts {
		out = append(out, item.ext)
	}
	return out
}

func hasTarMagic(header []byte) bool {
	return len(header) >= 263 && string(header[257:262]) == "ustar"
}

func matchCompoundTarExt(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, item := range tarCompoundExts {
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

func resolveStreamCodec(p vfs.ProbeContext) codec.StreamCodec {
	if hasTarMagic(p.Header) {
		return nil
	}
	if cid, ok := matchCompoundTarExt(p.Name); ok && cid != "" {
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
	return resolveStreamCodec(p) != nil
}

func (Driver) ExtractDirect(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions, sink vfs.EntrySink) error {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	sc := resolveStreamCodec(probe)
	if sc == nil {
		return vfs.ErrUnsupportedFormat
	}

	ar := &archiveReader{
		src:         r,
		size:        opts.Size,
		streamCodec: sc,
		concurrency: opts.Concurrency,
	}
	tr, closer, err := ar.newCompressedTarStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	method := "Tar/" + strings.ToUpper(sc.ID())
	var curID vfs.EntryID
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

		entry := tarHeaderToEntry(curID, hdr, method, int64(curID), -1)
		var payload io.Reader
		if entry.Mode.IsRegular() && !entry.IsHardlink() {
			payload = tr
		}
		if err := sink.ConsumeEntry(ctx, &entry, payload); err != nil {
			return err
		}
		curID++
	}
	return nil
}

func tarHeaderToEntry(id vfs.EntryID, hdr *stdtar.Header, method string, physOff, compSize int64) vfs.Entry {
	mode := hdr.FileInfo().Mode()
	cleanName := strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "/")
	flags := vfs.EntryFlagRawUTF8
	if hdr.Format == stdtar.FormatUSTAR || hdr.Format == stdtar.FormatGNU {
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

	return vfs.Entry{
		ID:               id,
		StreamID:         0,
		RawName:          []byte(hdr.Name),
		Path:             cleanName,
		LinkTarget:       hdr.Linkname,
		UncompressedSize: hdr.Size,
		CompressedSize:   compSize,
		PhysicalOffset:   physOff,
		ModTime:          hdr.ModTime,
		Mode:             mode,
		UID:              hdr.Uid,
		GID:              hdr.Gid,
		Method:           method,
		Flags:            flags,
		Xattrs:           xattrs,
	}
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	streamCodec := resolveStreamCodec(probe)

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

// bufferedReadSeeker wraps io.ReaderAt with a 256 KiB read-ahead window while implementing io.ReadSeeker
// and tracking the exact byte offset Pos() inside uncompressed .tar containers.
// Small header reads hit RAM with zero syscalls, while large file skips jump in O(1) without reading payload bytes!
type bufferedReadSeeker struct {
	src                 io.ReaderAt
	size                int64
	pos                 int64
	buf                 []byte
	bufOff              int64
	bufLen              int
	firstAlignedReadOff int64
}

func newBufferedReadSeeker(src io.ReaderAt, size int64) *bufferedReadSeeker {
	return &bufferedReadSeeker{
		src:                 src,
		size:                size,
		buf:                 vfs.GetLargeBuf(), // 1 MiB pooled buffer
		bufOff:              -1,
		firstAlignedReadOff: -1,
	}
}

func (b *bufferedReadSeeker) release() {
	if b.buf != nil {
		vfs.PutLargeBuf(b.buf)
		b.buf = nil
	}
}

func (b *bufferedReadSeeker) Pos() int64 { return b.pos }

func (b *bufferedReadSeeker) resetHeaderCapture() { b.firstAlignedReadOff = -1 }

func (b *bufferedReadSeeker) Read(p []byte) (int, error) {
	if b.pos >= b.size {
		return 0, io.EOF
	}
	if b.firstAlignedReadOff < 0 && len(p) == 512 && (b.pos&511) == 0 {
		b.firstAlignedReadOff = b.pos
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

func (b *bufferedReadSeeker) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = b.pos + offset
	case io.SeekEnd:
		next = b.size + offset
	default:
		return b.pos, errors.New("tar: invalid seek whence")
	}
	if next < 0 {
		return b.pos, errors.New("tar: negative seek offset")
	}
	b.pos = min(next, b.size)
	return b.pos, nil
}

func isSparseTarHeader(hdr *stdtar.Header) bool {
	if hdr.Typeflag == stdtar.TypeGNUSparse {
		return true
	}
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}

func normalizeTarRelPath(p string) string {
	return strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "./"), "/")
}

type archiveReader struct {
	src         io.ReaderAt
	size        int64
	streamCodec codec.StreamCodec
	concurrency int
	entries     []vfs.Entry

	// sparseHeaderOff stores the exact header block start offset for GNU & PAX sparse entries
	// inside uncompressed .tar archives so stdtar.NewReader reconstructs sparse holes accurately.
	sparseHeaderOff map[vfs.EntryID]int64

	// Contiguous arena cache populated during indexEntries for compressed .tar.* archives
	// so GUI preview & random reads of small files hit RAM in O(1) instead of re-decompressing from byte 0.
	cacheArena []byte
	cacheSpans map[vfs.EntryID][2]int

	lastMu      sync.Mutex
	lastID      vfs.EntryID
	lastValid   bool
	lastPayload []byte
}

type pooledStreamCloser struct {
	br     *bufio.Reader
	closer io.Closer
}

func (p *pooledStreamCloser) Close() error {
	err := p.closer.Close()
	if p.br != nil {
		p.br.Reset(nil)
		bufioReader1MPool.Put(p.br)
		p.br = nil
	}
	return err
}

func (r *archiveReader) newCompressedTarStream() (*stdtar.Reader, io.Closer, error) {
	if raCodec, ok := r.streamCodec.(codec.RandomAccessStreamCodec); ok && r.concurrency != 1 {
		rc, err := raCodec.NewReaderAt(r.src, r.size, r.concurrency)
		if err != nil {
			return nil, nil, err
		}
		return stdtar.NewReader(rc), rc, nil
	}
	sec := io.NewSectionReader(r.src, 0, r.size)
	br := bufioReader1MPool.Get().(*bufio.Reader)
	br.Reset(sec)
	rc, err := r.streamCodec.NewReader(br, r.concurrency)
	if err != nil {
		br.Reset(nil)
		bufioReader1MPool.Put(br)
		return nil, nil, err
	}
	return stdtar.NewReader(rc), &pooledStreamCloser{br: br, closer: rc}, nil
}

func (r *archiveReader) indexEntries(ctx context.Context, onIndexed func(int)) error {
	var (
		tr    *stdtar.Reader
		rawRS *bufferedReadSeeker
		close func()
	)
	if r.streamCodec == nil {
		rawRS = newBufferedReadSeeker(r.src, r.size)
		tr = stdtar.NewReader(rawRS)
		close = rawRS.release
	} else {
		ctr, closer, err := r.newCompressedTarStream()
		if err != nil {
			return err
		}
		tr = ctr
		close = func() { _ = closer.Close() }
	}
	defer close()

	method := "Tar/Store"
	if r.streamCodec != nil {
		method = "Tar/" + strings.ToUpper(r.streamCodec.ID())
	}

	var list []vfs.Entry
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if rawRS != nil {
			rawRS.resetHeaderCapture()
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

		id := vfs.EntryID(len(list))
		physOff := int64(len(list))
		var compSize int64 = -1
		if rawRS != nil {
			if isSparseTarHeader(hdr) && rawRS.firstAlignedReadOff >= 0 {
				if r.sparseHeaderOff == nil {
					r.sparseHeaderOff = make(map[vfs.EntryID]int64)
				}
				r.sparseHeaderOff[id] = rawRS.firstAlignedReadOff
				physOff = rawRS.firstAlignedReadOff
			} else {
				// Exact payload byte offset inside uncompressed .tar for O(1) random-access parallel extraction!
				physOff = rawRS.Pos()
				compSize = hdr.Size
			}
		}

		entry := tarHeaderToEntry(id, hdr, method, physOff, compSize)
		list = append(list, entry)

		// Capture small regular files into our contiguous 32 MiB arena during the initial compressed scan
		// (tr.Next() would otherwise decompress and discard these exact bytes!).
		if r.streamCodec != nil && entry.Mode.IsRegular() && !entry.IsHardlink() && hdr.Size >= 0 && hdr.Size <= tarArenaCacheMaxEntry {
			need := int(hdr.Size)
			if len(r.cacheArena)+need <= tarArenaCacheMaxTotal {
				if r.cacheSpans == nil {
					r.cacheSpans = make(map[vfs.EntryID][2]int, 256)
				}
				start := len(r.cacheArena)
				if need > 0 {
					r.cacheArena = append(r.cacheArena, make([]byte, need)...)
					if n, rErr := io.ReadFull(tr, r.cacheArena[start:start+need]); rErr == nil && n == need {
						r.cacheSpans[id] = [2]int{start, need}
					} else {
						r.cacheArena = r.cacheArena[:start]
					}
				} else {
					r.cacheSpans[id] = [2]int{start, 0}
				}
			}
		}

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
		// Uncompressed .tar has exact PhysicalOffset per entry -> full multi-core random-access extraction & O(1) preview!
		return vfs.ReaderCaps{
			FormatID:        "tar",
			Topology:        vfs.TopologyRandomAccess,
			VolumeCount:     1,
			SupportsFastIdx: true,
		}
	}
	return vfs.ReaderCaps{
		FormatID:        "tar." + r.streamCodec.ID(),
		Topology:        vfs.TopologySequential,
		VolumeCount:     1,
		SupportsFastIdx: false,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error {
	r.cacheArena = nil
	r.cacheSpans = nil
	r.sparseHeaderOff = nil
	r.lastMu.Lock()
	r.lastPayload = nil
	r.lastValid = false
	r.lastMu.Unlock()
	return nil
}

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) resolveHardlinkTarget(id vfs.EntryID) (vfs.EntryID, bool) {
	cur := id
	for range 8 {
		if int(cur) >= len(r.entries) {
			return 0, false
		}
		e := &r.entries[cur]
		if !e.IsHardlink() {
			return cur, true
		}
		want := normalizeTarRelPath(e.LinkTarget)
		if want == "" {
			return 0, false
		}
		found := -1
		for i := range r.entries {
			if vfs.EntryID(i) == cur {
				continue
			}
			if normalizeTarRelPath(r.entries[i].Path) == want {
				found = i
				if !r.entries[i].IsHardlink() {
					break
				}
			}
		}
		if found < 0 {
			return 0, false
		}
		cur = vfs.EntryID(found)
	}
	return 0, false
}

func (r *archiveReader) openUncompressedSparseEntry(hdrOff int64) (io.ReadCloser, error) {
	if hdrOff < 0 || hdrOff >= r.size {
		return nil, vfs.ErrCorruptArchive
	}
	sec := io.NewSectionReader(r.src, hdrOff, r.size-hdrOff)
	tr := stdtar.NewReader(sec)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == stdtar.TypeXGlobalHeader || hdr.Typeflag == stdtar.TypeXHeader {
			continue
		}
		return io.NopCloser(tr), nil
	}
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	if r.entries[id].IsHardlink() {
		targetID, ok := r.resolveHardlinkTarget(id)
		if !ok {
			return nil, vfs.ErrEntryNotFound
		}
		id = targetID
	}

	// O(1) direct random-access slice for uncompressed .tar (with stdtar sparse decoding for GNU/PAX sparse entries)!
	if r.streamCodec == nil {
		e := &r.entries[id]
		if !e.Mode.IsRegular() || e.UncompressedSize <= 0 {
			return io.NopCloser(strings.NewReader("")), nil
		}
		if hdrOff, isSparse := r.sparseHeaderOff[id]; isSparse {
			return r.openUncompressedSparseEntry(hdrOff)
		}
		return io.NopCloser(io.NewSectionReader(r.src, e.PhysicalOffset, e.UncompressedSize)), nil
	}

	// O(1) contiguous RAM hit for small files cached during initial stream indexing!
	if span, ok := r.cacheSpans[id]; ok {
		return io.NopCloser(bytes.NewReader(r.cacheArena[span[0] : span[0]+span[1]])), nil
	}

	// 1-slot LRU hit for recently previewed larger files (e.g. toggling Text <-> Hex).
	r.lastMu.Lock()
	if r.lastValid && r.lastID == id {
		data := r.lastPayload
		r.lastMu.Unlock()
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	r.lastMu.Unlock()

	tr, closer, err := r.newCompressedTarStream()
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
			if hdr.Size >= 0 && hdr.Size <= tarLastEntryCacheMax {
				data, rErr := io.ReadAll(tr)
				_ = closer.Close()
				if rErr != nil {
					return nil, rErr
				}
				r.lastMu.Lock()
				r.lastID = id
				r.lastValid = true
				r.lastPayload = data
				r.lastMu.Unlock()
				return io.NopCloser(bytes.NewReader(data)), nil
			}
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
	// Fast buffered sequential pass for uncompressed .tar when ExtractBatch is called directly
	if r.streamCodec == nil {
		if len(targets) == 0 {
			targets = make([]vfs.EntryID, len(r.entries))
			for i := range r.entries {
				targets[i] = vfs.EntryID(i)
			}
		}
		rs := newBufferedReadSeeker(r.src, r.size)
		defer rs.release()
		for _, id := range targets {
			if err := ctx.Err(); err != nil {
				return err
			}
			if int(id) >= len(r.entries) {
				continue
			}
			e := r.entries[id]
			if !e.Mode.IsRegular() || e.IsHardlink() || e.UncompressedSize <= 0 {
				var payload io.Reader
				if e.Mode.IsRegular() && !e.IsHardlink() && e.UncompressedSize == 0 {
					payload = bytes.NewReader(nil)
				}
				if err := sink.ConsumeEntry(ctx, &e, payload); err != nil {
					return err
				}
				continue
			}
			if hdrOff, isSparse := r.sparseHeaderOff[id]; isSparse {
				rc, err := r.openUncompressedSparseEntry(hdrOff)
				if err != nil {
					return err
				}
				cErr := sink.ConsumeEntry(ctx, &e, rc)
				_ = rc.Close()
				if cErr != nil {
					return cErr
				}
				continue
			}
			_, _ = rs.Seek(e.PhysicalOffset, io.SeekStart)
			if err := sink.ConsumeEntry(ctx, &e, io.LimitReader(rs, e.UncompressedSize)); err != nil {
				return err
			}
		}
		return nil
	}

	wantAll := len(targets) == 0
	var sortedTargets []vfs.EntryID
	if !wantAll {
		sortedTargets = slices.Clone(targets)
		slices.Sort(sortedTargets)
	}

	tr, closer, err := r.newCompressedTarStream()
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
			if entry.Mode.IsRegular() && !entry.IsHardlink() {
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
	outerBuf := bufioWriter1MPool.Get().(*bufio.Writer)
	outerBuf.Reset(w)

	var codecCloser io.WriteCloser
	var innerBuf *bufio.Writer
	dst := io.Writer(outerBuf)

	if opts.CodecID != "" && !strings.EqualFold(opts.CodecID, "store") && !strings.EqualFold(opts.CodecID, "none") {
		c, ok := codec.Get(strings.ToLower(opts.CodecID))
		if !ok {
			outerBuf.Reset(nil)
			bufioWriter1MPool.Put(outerBuf)
			return nil, vfs.ErrUnsupportedFormat
		}
		cw, err := c.NewWriter(outerBuf, codec.Options{
			Level:       opts.Level,
			Concurrency: opts.Concurrency,
			SizeHint:    opts.SizeHint,
		})
		if err != nil {
			outerBuf.Reset(nil)
			bufioWriter1MPool.Put(outerBuf)
			return nil, err
		}
		codecCloser = cw
		// Coalesce 512-byte TAR headers into 1 MiB blocks before feeding the stream compressor!
		innerBuf = bufioWriter1MPool.Get().(*bufio.Writer)
		innerBuf.Reset(cw)
		dst = innerBuf
	}

	return &archiveWriter{
		tw:          stdtar.NewWriter(dst),
		innerBuf:    innerBuf,
		codecCloser: codecCloser,
		outerBuf:    outerBuf,
	}, nil
}

type archiveWriter struct {
	tw          *stdtar.Writer
	innerBuf    *bufio.Writer
	codecCloser io.WriteCloser
	outerBuf    *bufio.Writer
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
	var errInner error
	if w.innerBuf != nil {
		errInner = w.innerBuf.Flush()
		w.innerBuf.Reset(nil)
		bufioWriter1MPool.Put(w.innerBuf)
		w.innerBuf = nil
	}
	var errCodec error
	if w.codecCloser != nil {
		errCodec = w.codecCloser.Close()
	}
	var errOuter error
	if w.outerBuf != nil {
		errOuter = w.outerBuf.Flush()
		w.outerBuf.Reset(nil)
		bufioWriter1MPool.Put(w.outerBuf)
		w.outerBuf = nil
	}
	for _, err := range []error{err1, errInner, errCodec, errOuter} {
		if err != nil {
			return err
		}
	}
	return nil
}

type nopTarEntryCloser struct{ io.Writer }

func (nopTarEntryCloser) Close() error {
	return nil
}
