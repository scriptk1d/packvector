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
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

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
	{".tar.lz", "lzip"},
	{".tar.lzma", "lzma"},
	{".tlz", "lzma"},
	{".tar.bz2", "bzip2"},
	{".tar.bzip2", "bzip2"},
	{".tbz2", "bzip2"},
	{".tbz", "bzip2"},
	{".tar.lz4", "lz4"},
	{".tar.lzo", "lzo"},
	{".tzo", "lzo"},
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

type tarBufferedEntrySink interface {
	ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error
}

const tarBufferedExtractMax = 1 << 20

type tarExtractJob struct {
	entry vfs.Entry
	buf   []byte
	n     int
}

func cleanTarEntryPath(name string) string {
	if strings.IndexByte(name, '\\') >= 0 {
		name = strings.ReplaceAll(name, "\\", "/")
	}
	return strings.TrimPrefix(name, "/")
}

func (Driver) CanDirectExtract(_ context.Context, p vfs.ProbeContext) bool {
	return resolveStreamCodec(p) != nil
}

func (Driver) ExtractDirect(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions, sink vfs.EntrySink) error {
	var hdrBuf [512]byte
	n, _ := r.ReadAt(hdrBuf[:], 0)
	probe := vfs.ProbeContext{
		Name:   opts.Name,
		Size:   opts.Size,
		Header: hdrBuf[:n],
		Source: r,
	}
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
	return extractTarStream(ctx, tr, method, nil, nil, sink)
}

func extractTarStream(ctx context.Context, tr *stdtar.Reader, method string, entries []vfs.Entry, sortedTargets []vfs.EntryID, sink vfs.EntrySink) error {
	wantAll := sortedTargets == nil
	bSink, hasBufSink := sink.(tarBufferedEntrySink)
	parallelSink := hasBufSink && sink.ThreadSafe()

	var (
		workerCtx     context.Context
		cancelWorkers context.CancelFunc
		jobCh         chan tarExtractJob
		workersWg     sync.WaitGroup
		pending       sync.WaitGroup
		errOnce       sync.Once
		workerErr     error
		chClosed      bool
		syncBuf       []byte
	)
	if parallelSink {
		workerCtx, cancelWorkers = context.WithCancel(ctx)
	} else {
		workerCtx = ctx
	}

	setWorkerErr := func(err error) {
		if err != nil {
			errOnce.Do(func() {
				workerErr = err
				if cancelWorkers != nil {
					cancelWorkers()
				}
			})
		}
	}
	ensureWorkers := func() {
		if jobCh != nil {
			return
		}
		workers := min(max(runtime.NumCPU(), 2), 8)
		jobCh = make(chan tarExtractJob, workers*4)
		for range workers {
			workersWg.Add(1)
			go func() {
				defer workersWg.Done()
				for job := range jobCh {
					var err error
					if workerCtx.Err() != nil {
						err = workerCtx.Err()
					} else {
						err = bSink.ConsumeBufferedEntry(workerCtx, &job.entry, job.buf[:job.n])
					}
					if job.buf != nil {
						vfs.PutLargeBuf(job.buf)
					}
					if err != nil {
						setWorkerErr(err)
					}
					pending.Done()
				}
			}()
		}
	}
	drainWorkers := func() error {
		if jobCh == nil {
			return workerErr
		}
		pending.Wait()
		return workerErr
	}
	closeAll := func() {
		if jobCh != nil && !chClosed {
			chClosed = true
			close(jobCh)
			workersWg.Wait()
		}
	}
	defer func() {
		if cancelWorkers != nil {
			cancelWorkers()
		}
		closeAll()
		if syncBuf != nil {
			vfs.PutLargeBuf(syncBuf)
		}
	}()

	var (
		curID     vfs.EntryID
		targetPos int
	)
	for {
		if err := workerCtx.Err(); err != nil {
			if workerErr != nil {
				return workerErr
			}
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

		if matched && (entries == nil || int(curID) < len(entries)) {
			var entry vfs.Entry
			if entries != nil {
				entry = entries[curID]
			} else {
				entry = tarHeaderToEntry(curID, hdr, method, int64(curID), -1)
			}

			isReg := entry.Mode.IsRegular() && !entry.IsHardlink()
			if hasBufSink && isReg && hdr.Size >= 0 && hdr.Size <= tarBufferedExtractMax {
				n := int(hdr.Size)
				if parallelSink {
					var buf []byte
					if n > 0 {
						buf = vfs.GetLargeBuf()
						if _, rErr := io.ReadFull(tr, buf[:n]); rErr != nil {
							vfs.PutLargeBuf(buf)
							return rErr
						}
					}
					ensureWorkers()
					pending.Add(1)
					select {
					case jobCh <- tarExtractJob{entry: entry, buf: buf, n: n}:
					case <-workerCtx.Done():
						if buf != nil {
							vfs.PutLargeBuf(buf)
						}
						pending.Done()
						if workerErr != nil {
							return workerErr
						}
						return workerCtx.Err()
					}
				} else {
					var payload []byte
					if n > 0 {
						if syncBuf == nil {
							syncBuf = vfs.GetLargeBuf()
						}
						if _, rErr := io.ReadFull(tr, syncBuf[:n]); rErr != nil {
							return rErr
						}
						payload = syncBuf[:n]
					}
					if err := bSink.ConsumeBufferedEntry(ctx, &entry, payload); err != nil {
						return err
					}
				}
			} else {
				if parallelSink && (entry.IsHardlink() || entry.Mode&fs.ModeSymlink != 0 || (entry.Mode.IsDir() && entry.Mode.Perm()&0o200 == 0) || (isReg && (hdr.Size > tarBufferedExtractMax || hdr.Size < 0))) {
					if err := drainWorkers(); err != nil {
						return err
					}
				}
				var payload io.Reader
				if isReg {
					payload = tr
				}
				if err := sink.ConsumeEntry(workerCtx, &entry, payload); err != nil {
					return err
				}
			}
		}
		curID++
	}
	if err := drainWorkers(); err != nil {
		return err
	}
	closeAll()
	return workerErr
}

func tarHeaderToEntry(id vfs.EntryID, hdr *stdtar.Header, method string, physOff, compSize int64) vfs.Entry {
	mode := hdr.FileInfo().Mode()
	cleanName := cleanTarEntryPath(hdr.Name)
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
	sc := &pooledStreamCloser{br: br, closer: rc}
	if r.concurrency != 1 && r.size >= 1<<20 {
		ra := newAsyncReadAheadReader(rc, sc)
		return stdtar.NewReader(ra), ra, nil
	}
	return stdtar.NewReader(rc), sc, nil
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
					r.cacheArena = slices.Grow(r.cacheArena, need)
					r.cacheArena = r.cacheArena[:start+need]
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

func (r *archiveReader) canServeBatchFromCache(targets []vfs.EntryID) bool {
	if len(r.cacheSpans) == 0 {
		return false
	}
	if len(targets) == 0 {
		for i := range r.entries {
			e := &r.entries[i]
			if e.Mode.IsRegular() && !e.IsHardlink() {
				if _, ok := r.cacheSpans[e.ID]; !ok {
					return false
				}
			}
		}
		return true
	}
	for _, id := range targets {
		if int(id) >= len(r.entries) {
			continue
		}
		e := &r.entries[id]
		if e.Mode.IsRegular() && !e.IsHardlink() {
			if _, ok := r.cacheSpans[e.ID]; !ok {
				return false
			}
		}
	}
	return true
}

func (r *archiveReader) extractBatchFromCache(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	bSink, hasBuf := sink.(tarBufferedEntrySink)
	allEntries := len(targets) == 0
	count := len(targets)
	if allEntries {
		count = len(r.entries)
	}

	if hasBuf && sink.ThreadSafe() && count > 1 {
		workerCtx, cancelWorkers := context.WithCancel(ctx)
		defer cancelWorkers()
		workers := min(max(runtime.NumCPU(), 2), 8)
		type cacheJob struct {
			entry vfs.Entry
			data  []byte
		}
		jobCh := make(chan cacheJob, workers*4)
		var (
			workersWg sync.WaitGroup
			pending   sync.WaitGroup
			errOnce   sync.Once
			workerErr error
			chClosed  bool
		)
		setErr := func(err error) {
			if err != nil {
				errOnce.Do(func() {
					workerErr = err
					cancelWorkers()
				})
			}
		}
		for range workers {
			workersWg.Add(1)
			go func() {
				defer workersWg.Done()
				for job := range jobCh {
					if workerCtx.Err() != nil {
						setErr(workerCtx.Err())
					} else if err := bSink.ConsumeBufferedEntry(workerCtx, &job.entry, job.data); err != nil {
						setErr(err)
					}
					pending.Done()
				}
			}()
		}
		closeAll := func() {
			if !chClosed {
				chClosed = true
				close(jobCh)
				workersWg.Wait()
			}
		}
		defer func() {
			cancelWorkers()
			closeAll()
		}()

		for i := range count {
			if workerCtx.Err() != nil {
				break
			}
			id := vfs.EntryID(i)
			if !allEntries {
				id = targets[i]
			}
			if int(id) >= len(r.entries) {
				continue
			}
			e := r.entries[id]
			if e.Mode.IsRegular() && !e.IsHardlink() {
				span := r.cacheSpans[e.ID]
				pending.Add(1)
				select {
				case jobCh <- cacheJob{entry: e, data: r.cacheArena[span[0] : span[0]+span[1]]}:
				case <-workerCtx.Done():
					pending.Done()
				}
				continue
			}
			if e.IsHardlink() || e.Mode&fs.ModeSymlink != 0 || (e.Mode.IsDir() && e.Mode.Perm()&0o200 == 0) {
				pending.Wait()
				if workerErr != nil {
					return workerErr
				}
			}
			if err := sink.ConsumeEntry(workerCtx, &e, nil); err != nil {
				return err
			}
		}
		pending.Wait()
		closeAll()
		if workerErr != nil {
			return workerErr
		}
		return ctx.Err()
	}

	for i := range count {
		if err := ctx.Err(); err != nil {
			return err
		}
		id := vfs.EntryID(i)
		if !allEntries {
			id = targets[i]
		}
		if int(id) >= len(r.entries) {
			continue
		}
		e := r.entries[id]
		if e.Mode.IsRegular() && !e.IsHardlink() {
			span := r.cacheSpans[e.ID]
			data := r.cacheArena[span[0] : span[0]+span[1]]
			if hasBuf {
				if err := bSink.ConsumeBufferedEntry(ctx, &e, data); err != nil {
					return err
				}
			} else {
				if err := sink.ConsumeEntry(ctx, &e, bytes.NewReader(data)); err != nil {
					return err
				}
			}
			continue
		}
		if err := sink.ConsumeEntry(ctx, &e, nil); err != nil {
			return err
		}
	}
	return nil
}

func (r *archiveReader) extractUncompressedBatchParallel(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink, bSink tarBufferedEntrySink) error {
	allEntries := len(targets) == 0
	count := len(targets)
	if allEntries {
		count = len(r.entries)
	}

	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()
	workers := min(max(runtime.NumCPU(), 2), 8)
	jobCh := make(chan tarExtractJob, workers*4)
	var (
		workersWg sync.WaitGroup
		pending   sync.WaitGroup
		errOnce   sync.Once
		workerErr error
		chClosed  bool
	)
	setErr := func(err error) {
		if err != nil {
			errOnce.Do(func() {
				workerErr = err
				cancelWorkers()
			})
		}
	}
	for range workers {
		workersWg.Add(1)
		go func() {
			defer workersWg.Done()
			for job := range jobCh {
				var err error
				if workerCtx.Err() != nil {
					err = workerCtx.Err()
				} else {
					if job.n > 0 {
						job.buf = vfs.GetLargeBuf()
						if err = readFullAt(r.src, job.buf[:job.n], job.entry.PhysicalOffset); err == nil {
							err = bSink.ConsumeBufferedEntry(workerCtx, &job.entry, job.buf[:job.n])
						}
						vfs.PutLargeBuf(job.buf)
					} else {
						err = bSink.ConsumeBufferedEntry(workerCtx, &job.entry, nil)
					}
				}
				if err != nil {
					setErr(err)
				}
				pending.Done()
			}
		}()
	}
	closeAll := func() {
		if !chClosed {
			chClosed = true
			close(jobCh)
			workersWg.Wait()
		}
	}
	defer func() {
		cancelWorkers()
		closeAll()
	}()

	for i := range count {
		if workerCtx.Err() != nil {
			break
		}
		id := vfs.EntryID(i)
		if !allEntries {
			id = targets[i]
		}
		if int(id) >= len(r.entries) {
			continue
		}
		e := r.entries[id]
		isReg := e.Mode.IsRegular() && !e.IsHardlink()
		_, isSparse := r.sparseHeaderOff[id]
		if isReg && !isSparse && e.UncompressedSize >= 0 && e.UncompressedSize <= tarBufferedExtractMax {
			pending.Add(1)
			select {
			case jobCh <- tarExtractJob{entry: e, n: int(e.UncompressedSize)}:
			case <-workerCtx.Done():
				pending.Done()
			}
			continue
		}
		if e.IsHardlink() || e.Mode&fs.ModeSymlink != 0 || (e.Mode.IsDir() && e.Mode.Perm()&0o200 == 0) || isSparse || (isReg && (e.UncompressedSize > tarBufferedExtractMax || e.UncompressedSize < 0)) {
			pending.Wait()
			if workerErr != nil {
				return workerErr
			}
		}
		if !isReg || e.UncompressedSize <= 0 {
			var payload io.Reader
			if isReg && e.UncompressedSize == 0 {
				payload = bytes.NewReader(nil)
			}
			if err := sink.ConsumeEntry(workerCtx, &e, payload); err != nil {
				return err
			}
			continue
		}
		if hdrOff, sp := r.sparseHeaderOff[id]; sp {
			rc, err := r.openUncompressedSparseEntry(hdrOff)
			if err != nil {
				return err
			}
			cErr := sink.ConsumeEntry(workerCtx, &e, rc)
			_ = rc.Close()
			if cErr != nil {
				return cErr
			}
			continue
		}
		if err := sink.ConsumeEntry(workerCtx, &e, io.NewSectionReader(r.src, e.PhysicalOffset, e.UncompressedSize)); err != nil {
			return err
		}
	}
	pending.Wait()
	closeAll()
	if workerErr != nil {
		return workerErr
	}
	return ctx.Err()
}

func readFullAt(r io.ReaderAt, p []byte, off int64) error {
	for len(p) > 0 {
		n, err := r.ReadAt(p, off)
		p = p[n:]
		off += int64(n)
		if err != nil {
			if errors.Is(err, io.EOF) && len(p) == 0 {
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
	// Fast buffered pass for uncompressed .tar when ExtractBatch is called directly
	if r.streamCodec == nil {
		allEntries := len(targets) == 0
		count := len(targets)
		if allEntries {
			count = len(r.entries)
		}
		if bSink, hasBuf := sink.(tarBufferedEntrySink); hasBuf && sink.ThreadSafe() && count > 1 {
			return r.extractUncompressedBatchParallel(ctx, targets, sink, bSink)
		}

		bSink, hasBuf := sink.(tarBufferedEntrySink)
		var syncBuf []byte
		defer func() {
			if syncBuf != nil {
				vfs.PutLargeBuf(syncBuf)
			}
		}()
		rs := newBufferedReadSeeker(r.src, r.size)
		defer rs.release()
		for i := range count {
			if err := ctx.Err(); err != nil {
				return err
			}
			id := vfs.EntryID(i)
			if !allEntries {
				id = targets[i]
			}
			if int(id) >= len(r.entries) {
				continue
			}
			e := r.entries[id]
			if !e.Mode.IsRegular() || e.IsHardlink() || e.UncompressedSize <= 0 {
				var payload io.Reader
				if e.Mode.IsRegular() && !e.IsHardlink() && e.UncompressedSize == 0 {
					if hasBuf {
						if err := bSink.ConsumeBufferedEntry(ctx, &e, nil); err != nil {
							return err
						}
						continue
					}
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
			if hasBuf && e.UncompressedSize <= tarBufferedExtractMax {
				if syncBuf == nil {
					syncBuf = vfs.GetLargeBuf()
				}
				n := int(e.UncompressedSize)
				if _, err := io.ReadFull(rs, syncBuf[:n]); err != nil {
					return err
				}
				if err := bSink.ConsumeBufferedEntry(ctx, &e, syncBuf[:n]); err != nil {
					return err
				}
				continue
			}
			if err := sink.ConsumeEntry(ctx, &e, io.LimitReader(rs, e.UncompressedSize)); err != nil {
				return err
			}
		}
		return nil
	}

	if r.canServeBatchFromCache(targets) {
		return r.extractBatchFromCache(ctx, targets, sink)
	}

	var sortedTargets []vfs.EntryID
	if len(targets) > 0 {
		sortedTargets = slices.Clone(targets)
		slices.Sort(sortedTargets)
	}

	tr, closer, err := r.newCompressedTarStream()
	if err != nil {
		return err
	}
	defer closer.Close()

	return extractTarStream(ctx, tr, "", r.entries, sortedTargets, sink)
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

	aw := &archiveWriter{
		tw:            stdtar.NewWriter(dst),
		innerBuf:      innerBuf,
		codecCloser:   codecCloser,
		outerBuf:      outerBuf,
		discardCloser: nopTarEntryCloser{io.Discard},
	}
	aw.regCloser = nopTarEntryCloser{aw.tw}
	return aw, nil
}

type archiveWriter struct {
	tw            *stdtar.Writer
	innerBuf      *bufio.Writer
	codecCloser   io.WriteCloser
	outerBuf      *bufio.Writer
	th            stdtar.Header
	regCloser     io.WriteCloser
	discardCloser io.WriteCloser
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func isTarASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] == 0 {
			return false
		}
	}
	return true
}

func fillTarHeader(th *stdtar.Header, hdr vfs.EntryHeader) {
	cleanPath := cleanTarEntryPath(hdr.Path)
	uid := max(hdr.UID, 0)
	gid := max(hdr.GID, 0)
	*th = stdtar.Header{
		Name:    cleanPath,
		ModTime: hdr.ModTime,
		Mode:    int64(hdr.Mode.Perm()),
		Uid:     uid,
		Gid:     gid,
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
		return
	}

	// Use compact single-block USTAR headers whenever metadata fits cleanly,
	// avoiding 1 KiB PAX extended header + map allocation per entry on large small-file trees.
	sec := hdr.ModTime.Unix()
	if len(th.Name) <= 100 && len(th.Linkname) <= 100 &&
		isTarASCII(th.Name) && isTarASCII(th.Linkname) &&
		th.Size >= 0 && th.Size < (1<<33) &&
		uid <= 0o7777777 && gid <= 0o7777777 &&
		(hdr.ModTime.IsZero() || (sec >= 0 && sec < (1<<33))) {
		th.ModTime = hdr.ModTime.Truncate(time.Second)
		th.Format = stdtar.FormatUSTAR
	}
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	fillTarHeader(&w.th, hdr)
	if err := w.tw.WriteHeader(&w.th); err != nil {
		return nil, err
	}
	if w.th.Typeflag != stdtar.TypeReg {
		return w.discardCloser, nil
	}
	return w.regCloser, nil
}

const (
	tarMicroBatchMaxItems = 32
	tarMicroBatchMaxBytes = 1 << 20
)

type tarBatchEntry struct {
	item vfs.BatchItem
	off  int
	n    int
}

type tarWriteJob struct {
	entries []tarBatchEntry
	item    vfs.BatchItem
	buf     []byte
	err     error
	stream  bool
	done    chan struct{}
}

var tarWriteJobPool = sync.Pool{
	New: func() any {
		return &tarWriteJob{
			entries: make([]tarBatchEntry, 0, tarMicroBatchMaxItems),
			done:    make(chan struct{}, 1),
		}
	},
}

func (j *tarWriteJob) resetAndPut() {
	if j.buf != nil {
		vfs.PutLargeBuf(j.buf)
		j.buf = nil
	}
	clear(j.entries)
	j.entries = j.entries[:0]
	j.item = vfs.BatchItem{}
	j.err = nil
	j.stream = false
	tarWriteJobPool.Put(j)
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	workers := min(max(runtime.NumCPU(), 2), 8)
	queueCap := workers * 4

	batchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	workCh := make(chan *tarWriteJob, queueCap)
	orderedCh := make(chan *tarWriteJob, queueCap)

	var workersWg sync.WaitGroup
	for range workers {
		workersWg.Add(1)
		go func() {
			defer workersWg.Done()
			for job := range workCh {
				if batchCtx.Err() != nil {
					job.err = batchCtx.Err()
					job.done <- struct{}{}
					continue
				}
				buf := vfs.GetLargeBuf()
				off := 0
				var readErr error
				for i := range job.entries {
					e := &job.entries[i]
					if batchCtx.Err() != nil {
						readErr = batchCtx.Err()
						break
					}
					rc, err := e.item.Open(batchCtx)
					if err != nil {
						readErr = err
						break
					}
					sz := int(e.item.Header.UncompressedSize)
					n, rErr := io.ReadFull(rc, buf[off:off+sz])
					cErr := rc.Close()
					if rErr != nil {
						readErr = rErr
						break
					}
					if cErr != nil {
						readErr = cErr
						break
					}
					e.off = off
					e.n = n
					off += n
				}
				if readErr != nil {
					vfs.PutLargeBuf(buf)
					job.err = readErr
				} else {
					job.buf = buf
				}
				job.done <- struct{}{}
			}
		}()
	}

	var feederWg sync.WaitGroup
	feederWg.Add(1)
	go func() {
		defer func() {
			close(workCh)
			close(orderedCh)
			feederWg.Done()
		}()
		var (
			curJob   *tarWriteJob
			curBytes int
		)
		flushCur := func() bool {
			if curJob == nil {
				return true
			}
			job := curJob
			curJob = nil
			curBytes = 0
			select {
			case orderedCh <- job:
			case <-batchCtx.Done():
				job.resetAndPut()
				return false
			}
			workCh <- job
			return true
		}
		defer func() {
			if curJob != nil {
				curJob.resetAndPut()
			}
		}()

		for {
			var (
				item vfs.BatchItem
				ok   bool
			)
			select {
			case item, ok = <-items:
				if !ok {
					_ = flushCur()
					return
				}
			case <-batchCtx.Done():
				return
			}

			hdr := item.Header
			isSmallReg := hdr.Mode.IsRegular() && hdr.LinkTarget == "" && hdr.UncompressedSize > 0 && hdr.UncompressedSize <= tarBufferedExtractMax && item.Open != nil
			if isSmallReg {
				sz := int(hdr.UncompressedSize)
				if curJob != nil && (len(curJob.entries) >= tarMicroBatchMaxItems || curBytes+sz > tarMicroBatchMaxBytes) {
					if !flushCur() {
						return
					}
				}
				if curJob == nil {
					curJob = tarWriteJobPool.Get().(*tarWriteJob)
					curJob.stream = false
				}
				curJob.entries = append(curJob.entries, tarBatchEntry{item: item})
				curBytes += sz
				if len(curJob.entries) >= tarMicroBatchMaxItems || curBytes >= tarMicroBatchMaxBytes {
					if !flushCur() {
						return
					}
				}
				continue
			}

			if !flushCur() {
				return
			}
			job := tarWriteJobPool.Get().(*tarWriteJob)
			job.item = item
			job.stream = true
			select {
			case orderedCh <- job:
			case <-batchCtx.Done():
				job.resetAndPut()
				return
			}
		}
	}()

	var (
		copyBuf  []byte
		firstErr error
	)
	defer func() {
		if copyBuf != nil {
			vfs.PutLargeBuf(copyBuf)
		}
	}()

	for job := range orderedCh {
		if !job.stream {
			<-job.done
		}
		if firstErr != nil {
			job.resetAndPut()
			continue
		}
		if err := batchCtx.Err(); err != nil {
			firstErr = err
			job.resetAndPut()
			cancel()
			continue
		}
		if !job.stream {
			if job.err != nil {
				firstErr = job.err
				job.resetAndPut()
				cancel()
				continue
			}
			var batchBytes int64
			for i := range job.entries {
				e := &job.entries[i]
				fillTarHeader(&w.th, e.item.Header)
				w.th.Size = int64(e.n)
				if err := w.tw.WriteHeader(&w.th); err != nil {
					firstErr = err
					cancel()
					break
				}
				if _, wErr := w.tw.Write(job.buf[e.off : e.off+e.n]); wErr != nil {
					firstErr = wErr
					cancel()
					break
				}
				batchBytes += int64(e.n)
			}
			job.resetAndPut()
			if firstErr == nil && onBytes != nil && batchBytes > 0 {
				onBytes(batchBytes, 0)
			}
			continue
		}

		item := job.item
		job.resetAndPut()

		fillTarHeader(&w.th, item.Header)
		if err := w.tw.WriteHeader(&w.th); err != nil {
			firstErr = err
			cancel()
			continue
		}
		if w.th.Typeflag == stdtar.TypeReg && item.Header.UncompressedSize != 0 && item.Open != nil {
			rc, err := item.Open(batchCtx)
			if err != nil {
				firstErr = err
				cancel()
				continue
			}
			if copyBuf == nil {
				copyBuf = vfs.GetLargeBuf()
			}
			written, cpErr := io.CopyBuffer(w.tw, rc, copyBuf)
			clErr := rc.Close()
			if cpErr != nil {
				firstErr = cpErr
				cancel()
				continue
			}
			if clErr != nil {
				firstErr = clErr
				cancel()
				continue
			}
			if onBytes != nil && written > 0 {
				onBytes(written, 0)
			}
		}
	}

	feederWg.Wait()
	workersWg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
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
