// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

var arMagic = []byte("!<arch>\n")

const (
	arHeaderSize          = 60
	maxArStringTableBytes = 16 << 20
	maxArBSDNameBytes     = 4096
	arSlabSize            = 512 << 10
	arSpoolMemCap         = 16 << 20
	arSpoolMaxSlabs       = arSpoolMemCap / arSlabSize
)

func init() {
	vfs.Register(Driver{})
}

var arSlabPool = sync.Pool{
	New: func() any { return new([arSlabSize]byte) },
}

// Driver implements pure-Go reading and writing for Unix AR archives (.ar, .a).
type Driver struct{}

func (Driver) ID() string           { return "ar" }
func (Driver) Extensions() []string { return []string{".ar", ".a"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".deb") || strings.HasSuffix(lower, ".udeb") || strings.HasSuffix(lower, ".ipk") {
		// Defer .deb/.udeb/.ipk packages to the specialized deb driver even though they share !<arch>\n.
		return 0
	}
	if len(p.Header) >= len(arMagic) && bytes.Equal(p.Header[:len(arMagic)], arMagic) {
		return 92
	}
	if strings.HasSuffix(lower, ".ar") || strings.HasSuffix(lower, ".a") {
		return 35
	}
	return 0
}

type arMember struct {
	entry      vfs.Entry
	dataOffset int64
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	members, err := parseArArchive(r, opts.Size)
	if err != nil {
		return nil, err
	}
	entries := make([]vfs.Entry, len(members))
	offsets := make([]int64, len(members))
	for i, m := range members {
		entries[i] = m.entry
		offsets[i] = m.dataOffset
	}
	return &archiveReader{
		src:     r,
		entries: entries,
		offsets: offsets,
	}, nil
}

func trimASCIISpaces(b []byte) []byte {
	i := 0
	j := len(b)
	for i < j && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\t' || b[j-1] == '\n' || b[j-1] == '\r') {
		j--
	}
	return b[i:j]
}

func parseArDecInt64(b []byte) (int64, bool) {
	b = trimASCIISpaces(b)
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	if b[0] == '-' {
		neg = true
		b = b[1:]
	} else if b[0] == '+' {
		b = b[1:]
	}
	if len(b) == 0 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		if v > (^(uint64(0) >> 1) / 10) {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
	}
	if neg {
		return -int64(v), true
	}
	if v > uint64(1<<63-1) {
		return 0, false
	}
	return int64(v), true
}

func parseArOctUint64(b []byte) (uint64, bool) {
	b = trimASCIISpaces(b)
	if len(b) == 0 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		if c < '0' || c > '7' || v > (^uint64(0)>>3) {
			return 0, false
		}
		v = (v << 3) | uint64(c-'0')
	}
	return v, true
}

func cleanArPath(name string) string {
	if strings.IndexByte(name, '\\') < 0 && !strings.HasPrefix(name, "/") {
		return name
	}
	return strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "/")
}

func parseArArchive(r io.ReaderAt, totalSize int64) ([]arMember, error) {
	if totalSize < int64(len(arMagic)) {
		return nil, vfs.ErrCorruptArchive
	}
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(magic[:], arMagic) {
		return nil, vfs.ErrUnsupportedFormat
	}

	var (
		off         = int64(len(arMagic))
		gnuStrs     []byte
		members     []arMember
		hdrBuf      [arHeaderSize]byte
		nameScratch [512]byte
	)
	for off+arHeaderSize <= totalSize {
		if _, err := r.ReadAt(hdrBuf[:], off); err != nil {
			return nil, err
		}
		if hdrBuf[58] != '`' || hdrBuf[59] != '\n' {
			return nil, vfs.ErrCorruptArchive
		}
		nameEnd := 16
		for nameEnd > 0 && hdrBuf[nameEnd-1] == ' ' {
			nameEnd--
		}
		rawNameBytes := hdrBuf[:nameEnd]

		mtimeSec, _ := parseArDecInt64(hdrBuf[16:28])
		uid64, _ := parseArDecInt64(hdrBuf[28:34])
		gid64, _ := parseArDecInt64(hdrBuf[34:40])
		modeOct, _ := parseArOctUint64(hdrBuf[40:48])
		bodySize, ok := parseArDecInt64(hdrBuf[48:58])
		if !ok || bodySize < 0 || bodySize > totalSize-off-arHeaderSize {
			return nil, vfs.ErrCorruptArchive
		}

		dataStart := off + arHeaderSize
		nextOff := dataStart + bodySize
		if nextOff%2 != 0 {
			nextOff++
		}

		// Skip symbol table "/" and capture GNU extended filename table "//".
		rawNameStr := string(rawNameBytes)
		if rawNameStr == "/" || rawNameStr == "/SYM64/" {
			off = nextOff
			continue
		}
		if rawNameStr == "//" {
			if bodySize > maxArStringTableBytes {
				return nil, vfs.ErrCorruptArchive
			}
			gnuStrs = make([]byte, bodySize)
			if _, err := r.ReadAt(gnuStrs, dataStart); err != nil && err != io.EOF {
				return nil, err
			}
			off = nextOff
			continue
		}

		var name string
		actualOffset := dataStart
		actualSize := bodySize

		if len(rawNameBytes) >= 3 && rawNameBytes[0] == '#' && rawNameBytes[1] == '1' && rawNameBytes[2] == '/' {
			// BSD extended filename stored inline before payload.
			extLen64, ok := parseArDecInt64(rawNameBytes[3:])
			extLen := int(extLen64)
			if !ok || extLen64 <= 0 || extLen64 > maxArBSDNameBytes || extLen64 > bodySize {
				return nil, vfs.ErrCorruptArchive
			}
			var nb []byte
			if extLen <= len(nameScratch) {
				nb = nameScratch[:extLen]
			} else {
				nb = make([]byte, extLen)
			}
			if _, err := r.ReadAt(nb, dataStart); err != nil && err != io.EOF {
				return nil, err
			}
			nEnd := extLen
			for nEnd > 0 && nb[nEnd-1] == 0 {
				nEnd--
			}
			name = string(nb[:nEnd])
			actualOffset += int64(extLen)
			actualSize -= int64(extLen)
		} else if len(rawNameBytes) >= 1 && rawNameBytes[0] == '/' && len(gnuStrs) > 0 {
			idx64, ok := parseArDecInt64(rawNameBytes[1:])
			idx := int(idx64)
			if ok && idx64 >= 0 && idx < len(gnuStrs) {
				end := bytes.IndexByte(gnuStrs[idx:], '\n')
				if end < 0 {
					end = len(gnuStrs) - idx
				}
				entryBytes := gnuStrs[idx : idx+end]
				if len(entryBytes) > 0 && entryBytes[len(entryBytes)-1] == '/' {
					entryBytes = entryBytes[:len(entryBytes)-1]
				}
				name = string(entryBytes)
			} else {
				name = rawNameStr
			}
		} else {
			if nameEnd > 0 && rawNameBytes[nameEnd-1] == '/' {
				name = string(rawNameBytes[:nameEnd-1])
			} else {
				name = rawNameStr
			}
		}

		cleanName := cleanArPath(name)
		mode := fs.FileMode(modeOct & 0o777)
		if mode == 0 {
			mode = 0o644
		}
		flags := vfs.EntryFlagRawUTF8
		if vfs.LooksLikeNestedArchive(cleanName) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(members))
		members = append(members, arMember{
			dataOffset: actualOffset,
			entry: vfs.Entry{
				ID:               id,
				StreamID:         -1,
				RawName:          []byte(name),
				Path:             cleanName,
				UncompressedSize: actualSize,
				CompressedSize:   actualSize,
				PhysicalOffset:   actualOffset,
				ModTime:          time.Unix(mtimeSec, 0),
				Mode:             mode,
				UID:              int(uid64),
				GID:              int(gid64),
				Method:           "AR/Store",
				Flags:            flags,
			},
		})
		off = nextOff
	}
	return members, nil
}

type archiveReader struct {
	src     io.ReaderAt
	entries []vfs.Entry
	offsets []int64
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "ar",
		Topology:        vfs.TopologyRandomAccess,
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
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := r.entries[id]
	return io.NopCloser(io.NewSectionReader(r.src, r.offsets[id], e.UncompressedSize)), nil
}

type arBufferedEntrySink interface {
	ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error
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
	bSink, hasBufSink := sink.(arBufferedEntrySink)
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
		if e.UncompressedSize <= 0 {
			if hasBufSink {
				if err := bSink.ConsumeBufferedEntry(ctx, &e, nil); err != nil {
					return err
				}
			} else if err := sink.ConsumeEntry(ctx, &e, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if hasBufSink && e.UncompressedSize <= int64(len(copyBuf)) {
			payload := copyBuf[:e.UncompressedSize]
			if err := readAtFull(r.src, payload, r.offsets[id]); err != nil {
				return err
			}
			if err := bSink.ConsumeBufferedEntry(ctx, &e, payload); err != nil {
				return err
			}
			continue
		}
		sec := io.NewSectionReader(r.src, r.offsets[id], e.UncompressedSize)
		if err := sink.ConsumeEntry(ctx, &e, sec); err != nil {
			return err
		}
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "ar",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

var _ vfs.BatchArchiveWriter = (*archiveWriter)(nil)

func (Driver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if _, err := w.Write(arMagic); err != nil {
		return nil, err
	}
	return &archiveWriter{w: w, concurrency: opts.Concurrency}, nil
}

type archiveWriter struct {
	w           io.Writer
	concurrency int
	cur         *arEntryBuffer
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.cur != nil {
		err := w.cur.Close()
		w.cur.resetForPool()
		arEntryBufPool.Put(w.cur)
		w.cur = nil
		if err != nil {
			return nil, err
		}
	}
	if hdr.Mode.IsDir() {
		return nopCloser{io.Discard}, nil
	}
	eb := arEntryBufPool.Get().(*arEntryBuffer)
	eb.w = w.w
	eb.hdr = hdr
	eb.closed = false
	w.cur = eb
	return eb, nil
}

type arBatchResult struct {
	idx   int
	hdr   vfs.EntryHeader
	spool arSpool
	err   error
}

var arBatchResultPool = sync.Pool{
	New: func() any { return new(arBatchResult) },
}

func (r *arBatchResult) cleanupAndPut() {
	r.spool.cleanup()
	r.hdr = vfs.EntryHeader{}
	r.err = nil
	arBatchResultPool.Put(r)
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if w.cur != nil {
		err := w.cur.Close()
		w.cur.resetForPool()
		arEntryBufPool.Put(w.cur)
		w.cur = nil
		if err != nil {
			return err
		}
	}
	copySlab := arSlabPool.Get().(*[arSlabSize]byte)
	defer arSlabPool.Put(copySlab)

	workers := min(max(w.concurrency, 1), 4)
	if workers <= 1 {
		var spool arSpool
		defer spool.cleanup()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case it, ok := <-items:
				if !ok {
					return nil
				}
				if it.Header.Mode.IsDir() {
					if onBytes != nil {
						onBytes(0, 0)
					}
					continue
				}
				spool.cleanup()
				if it.Open != nil {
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
				rawSize := spool.total
				err := writeArEntry(w.w, it.Header, &spool, copySlab[:])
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

	resCh := make(chan *arBatchResult, workers)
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

				res := arBatchResultPool.Get().(*arBatchResult)
				res.idx = idx
				res.hdr = it.Header
				res.err = nil

				if !it.Header.Mode.IsDir() && it.Open != nil {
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

	pending := make(map[int]*arBatchResult, workers*2)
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

			if cur.hdr.Mode.IsDir() {
				cur.cleanupAndPut()
				if onBytes != nil {
					onBytes(0, 0)
				}
				continue
			}
			rawSize := cur.spool.total
			err := writeArEntry(w.w, cur.hdr, &cur.spool, copySlab[:])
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
		arEntryBufPool.Put(w.cur)
		w.cur = nil
		return err
	}
	return nil
}

type arSpool struct {
	slabs    [arSpoolMaxSlabs]*[arSlabSize]byte
	numSlabs int
	lastLen  int
	total    int64
	tmpFile  *os.File
	tmpPath  string
}

func (s *arSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	origLen := len(p)
	if s.tmpFile == nil && s.total+int64(len(p)) > arSpoolMemCap {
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
		if s.numSlabs == 0 || s.lastLen == arSlabSize {
			slab := arSlabPool.Get().(*[arSlabSize]byte)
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

func (s *arSpool) readFrom(r io.Reader) error {
	for s.tmpFile == nil {
		if s.total >= arSpoolMemCap {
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

		if s.numSlabs == 0 || s.lastLen == arSlabSize {
			slab := arSlabPool.Get().(*[arSlabSize]byte)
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
				arSlabPool.Put(s.slabs[s.numSlabs-1])
				s.slabs[s.numSlabs-1] = nil
				s.numSlabs--
				if s.numSlabs > 0 {
					s.lastLen = arSlabSize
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

func (s *arSpool) spillToDisk() error {
	f, err := os.CreateTemp("", "packvector-ar-*")
	if err != nil {
		return err
	}
	s.tmpFile = f
	s.tmpPath = f.Name()
	for i := 0; i < s.numSlabs; i++ {
		end := arSlabSize
		if i == s.numSlabs-1 {
			end = s.lastLen
		}
		slab := s.slabs[i]
		s.slabs[i] = nil
		if end > 0 {
			_, wErr := f.Write(slab[:end])
			arSlabPool.Put(slab)
			if wErr != nil {
				for j := i + 1; j < s.numSlabs; j++ {
					if s.slabs[j] != nil {
						arSlabPool.Put(s.slabs[j])
						s.slabs[j] = nil
					}
				}
				s.numSlabs = 0
				s.lastLen = 0
				return wErr
			}
		} else {
			arSlabPool.Put(slab)
		}
	}
	s.numSlabs = 0
	s.lastLen = 0
	return nil
}

func (s *arSpool) writeTo(w io.Writer, copyBuf []byte) error {
	if s.total <= 0 {
		return nil
	}
	if s.tmpFile != nil {
		if _, err := s.tmpFile.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if len(copyBuf) == 0 {
			slab := arSlabPool.Get().(*[arSlabSize]byte)
			defer arSlabPool.Put(slab)
			copyBuf = slab[:]
		}
		_, err := io.CopyBuffer(w, s.tmpFile, copyBuf)
		return err
	}
	for i := 0; i < s.numSlabs; i++ {
		end := arSlabSize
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

func (s *arSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			arSlabPool.Put(s.slabs[i])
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

type arEntryBuffer struct {
	w      io.Writer
	hdr    vfs.EntryHeader
	spool  arSpool
	closed bool
}

var arEntryBufPool = sync.Pool{
	New: func() any { return new(arEntryBuffer) },
}

func (e *arEntryBuffer) resetForPool() {
	e.spool.cleanup()
	e.w = nil
	e.hdr = vfs.EntryHeader{}
	e.closed = false
}

func (e *arEntryBuffer) Write(p []byte) (int, error) {
	return e.spool.Write(p)
}

func (e *arEntryBuffer) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	defer e.spool.cleanup()
	return writeArEntry(e.w, e.hdr, &e.spool, nil)
}

func putArDecLeft(dst []byte, v int64) {
	var tmp [24]byte
	i := len(tmp)
	neg := v < 0
	uv := uint64(v)
	if neg {
		uv = uint64(-v)
	}
	if uv == 0 {
		i--
		tmp[i] = '0'
	} else {
		for uv > 0 {
			i--
			tmp[i] = byte('0' + uv%10)
			uv /= 10
		}
	}
	if neg {
		i--
		tmp[i] = '-'
	}
	n := copy(dst, tmp[i:])
	for n < len(dst) {
		dst[n] = ' '
		n++
	}
}

func writeArEntry(w io.Writer, hdr vfs.EntryHeader, spool *arSpool, copyBuf []byte) error {
	name := cleanArPath(hdr.Path)
	extLen := 0
	if len(name) > 15 || strings.IndexByte(name, ' ') >= 0 {
		extLen = len(name) + (len(name) & 1)
	}

	mtime := hdr.ModTime.Unix()
	if hdr.ModTime.IsZero() {
		mtime = time.Now().Unix()
	}
	mode := uint32(hdr.Mode.Perm())
	if mode == 0 {
		mode = 0o644
	}
	uid := max(hdr.UID, 0)
	gid := max(hdr.GID, 0)
	payloadLen := int64(0)
	if spool != nil {
		payloadLen = spool.total
	}
	totalLen := int64(extLen) + payloadLen
	if totalLen > 9999999999 {
		return errors.New("ar: entry size exceeds 10-digit header limit")
	}

	var outBuf [512]byte
	hdrBytes := outBuf[:arHeaderSize]
	if extLen == 0 {
		n := copy(hdrBytes[:16], name)
		if n < 16 {
			hdrBytes[n] = '/'
			n++
		}
		for n < 16 {
			hdrBytes[n] = ' '
			n++
		}
	} else {
		hdrBytes[0] = '#'
		hdrBytes[1] = '1'
		hdrBytes[2] = '/'
		putArDecLeft(hdrBytes[3:16], int64(extLen))
	}
	putArDecLeft(hdrBytes[16:28], mtime)
	putArDecLeft(hdrBytes[28:34], int64(uid))
	putArDecLeft(hdrBytes[34:40], int64(gid))
	hdrBytes[40] = '1'
	hdrBytes[41] = '0'
	hdrBytes[42] = '0'
	hdrBytes[43] = byte('0' + ((mode >> 9) & 7))
	hdrBytes[44] = byte('0' + ((mode >> 6) & 7))
	hdrBytes[45] = byte('0' + ((mode >> 3) & 7))
	hdrBytes[46] = byte('0' + (mode & 7))
	hdrBytes[47] = ' '
	putArDecLeft(hdrBytes[48:58], totalLen)
	hdrBytes[58] = '`'
	hdrBytes[59] = '\n'

	if extLen > 0 && arHeaderSize+extLen <= len(outBuf) {
		copy(outBuf[arHeaderSize:], name)
		if len(name)&1 != 0 {
			outBuf[arHeaderSize+len(name)] = 0
		}
		if _, err := w.Write(outBuf[:arHeaderSize+extLen]); err != nil {
			return err
		}
	} else {
		if _, err := w.Write(hdrBytes); err != nil {
			return err
		}
		if extLen > 0 {
			if _, err := io.WriteString(w, name); err != nil {
				return err
			}
			if len(name)&1 != 0 {
				var z [1]byte
				if _, err := w.Write(z[:]); err != nil {
					return err
				}
			}
		}
	}

	if payloadLen > 0 {
		if err := spool.writeTo(w, copyBuf); err != nil {
			return err
		}
	}
	if totalLen%2 != 0 {
		var pad [1]byte
		pad[0] = '\n'
		if _, err := w.Write(pad[:]); err != nil {
			return err
		}
	}
	return nil
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
