// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xar

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"time"

	dsbz2 "github.com/dsnet/compress/bzip2"
	"github.com/scriptk1d/packvector/pkg/vfs"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	xarHybridSpoolLimit  = 16 << 20
	xarBatchBufPoolLimit = 8 << 20
	xarTOCChecksumSHA1   = uint32(1)
	xarTOCDigestLen      = 20

	xarEncZlib  = "application/x-gzip"
	xarEncXZ    = "application/x-xz"
	xarEncBzip2 = "application/x-bzip2"
	xarEncStore = "application/octet-stream"
)

var (
	xarZlibPools  [10]sync.Pool
	xarBzip2Pools [10]sync.Pool

	xarBufPool = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}

	xarSHA1Pool = sync.Pool{
		New: func() any {
			return sha1.New()
		},
	}
)

func acquireXARBuf() *bytes.Buffer {
	b := xarBufPool.Get().(*bytes.Buffer)
	b.Reset()
	return b
}

func releaseXARBuf(b *bytes.Buffer) {
	if b == nil {
		return
	}
	if b.Cap() > xarHybridSpoolLimit {
		return
	}
	b.Reset()
	xarBufPool.Put(b)
}

func acquireXARSHA1() hash.Hash {
	h := xarSHA1Pool.Get().(hash.Hash)
	h.Reset()
	return h
}

func releaseXARSHA1(h hash.Hash) {
	if h == nil {
		return
	}
	h.Reset()
	xarSHA1Pool.Put(h)
}

func xarZlibPoolIndex(level int) (idx, normLevel int) {
	if level == zlib.DefaultCompression || level <= 0 || level > 9 {
		return 6, 6
	}
	return level, level
}

func acquireXARZlibWriter(dst io.Writer, level int) (*zlib.Writer, int, error) {
	idx, norm := xarZlibPoolIndex(level)
	if zw, _ := xarZlibPools[idx].Get().(*zlib.Writer); zw != nil {
		zw.Reset(dst)
		return zw, idx, nil
	}
	zw, err := zlib.NewWriterLevel(dst, norm)
	return zw, idx, err
}

func releaseXARZlibWriter(zw *zlib.Writer, idx int) {
	if zw == nil {
		return
	}
	zw.Reset(io.Discard)
	if idx >= 0 && idx < len(xarZlibPools) {
		xarZlibPools[idx].Put(zw)
	}
}

func acquireXARBzip2Writer(dst io.Writer, level int) (*dsbz2.Writer, int, error) {
	if level <= 0 || level > 9 {
		level = dsbz2.DefaultCompression
	}
	if bw, _ := xarBzip2Pools[level].Get().(*dsbz2.Writer); bw != nil {
		if err := bw.Reset(dst); err == nil {
			return bw, level, nil
		}
	}
	bw, err := dsbz2.NewWriter(dst, &dsbz2.WriterConfig{Level: level})
	return bw, level, err
}

func releaseXARBzip2Writer(bw *dsbz2.Writer, idx int) {
	if bw == nil {
		return
	}
	if err := bw.Reset(io.Discard); err != nil {
		return
	}
	if idx >= 0 && idx < len(xarBzip2Pools) {
		xarBzip2Pools[idx].Put(bw)
	}
}

func newXARWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	} else {
		ctx = context.Background()
	}
	if w == nil {
		return nil, errors.New("xar: output writer is nil")
	}

	var defaultEnc string
	switch strings.ToLower(strings.TrimSpace(opts.CodecID)) {
	case "", "zlib", "gzip", "deflate":
		defaultEnc = xarEncZlib
	case "xz":
		defaultEnc = xarEncXZ
	case "bzip2", "bz2":
		defaultEnc = xarEncBzip2
	case "store", "none", "copy":
		defaultEnc = xarEncStore
	default:
		return nil, fmt.Errorf("xar: unsupported codec %q: %w", opts.CodecID, vfs.ErrUnsupportedFormat)
	}

	zlibLevel := opts.Level
	if zlibLevel <= 0 || zlibLevel > 9 {
		zlibLevel = zlib.DefaultCompression
	}
	bzip2Level := opts.Level
	if bzip2Level <= 0 || bzip2Level > 9 {
		bzip2Level = dsbz2.DefaultCompression
	}
	xzDictCap := 4 << 20
	if opts.Level > 0 && opts.Level <= 3 {
		xzDictCap = 2 << 20
	} else if opts.Level >= 7 {
		xzDictCap = 8 << 20
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	return &xarWriter{
		ctx:        ctx,
		out:        w,
		now:        time.Now().UTC(),
		defaultEnc: defaultEnc,
		zlibLevel:  zlibLevel,
		bzip2Level: bzip2Level,
		xzDictCap:  xzDictCap,
		workers:    workers,
		root: &xarNode{
			kind:     "directory",
			mode:     fs.ModeDir | 0o755,
			children: make(map[string]*xarNode),
		},
	}, nil
}

type xarPayloadSpool struct {
	mem     *bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *xarPayloadSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled {
		if s.mem == nil {
			s.mem = acquireXARBuf()
		}
		if s.mem.Len()+len(p) > xarHybridSpoolLimit {
			f, err := os.CreateTemp("", "packvector-xar-*.spool")
			if err != nil {
				return 0, err
			}
			if s.mem.Len() > 0 {
				if _, err := io.Copy(f, s.mem); err != nil {
					_ = f.Close()
					_ = os.Remove(f.Name())
					return 0, err
				}
			}
			releaseXARBuf(s.mem)
			s.mem = nil
			s.tmp = f
			s.spilled = true
		}
	}
	var (
		n   int
		err error
	)
	if s.spilled {
		n, err = s.tmp.Write(p)
	} else {
		n, err = s.mem.Write(p)
	}
	s.size += int64(n)
	return n, err
}

func (s *xarPayloadSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
	if !s.spilled {
		if s.mem == nil || s.mem.Len() == 0 {
			return nil
		}
		_, err := dst.Write(s.mem.Bytes())
		return err
	}
	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.CopyBuffer(dst, s.tmp, buf)
	return err
}

func (s *xarPayloadSpool) cleanup() {
	if s.mem != nil {
		releaseXARBuf(s.mem)
		s.mem = nil
	}
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type xarCompDestWriter struct {
	dst     io.Writer
	hash    hash.Hash
	counted int64
}

func (d *xarCompDestWriter) Write(p []byte) (int, error) {
	n, err := d.dst.Write(p)
	if n > 0 {
		_, _ = d.hash.Write(p[:n])
		d.counted += int64(n)
	}
	return n, err
}

type xarNode struct {
	name          string
	kind          string
	mode          fs.FileMode
	uid           int
	gid           int
	modTime       time.Time
	linkTarget    string
	heapOffset    int64
	rawSize       int64
	compSize      int64
	encoding      string
	extractedSHA1 [20]byte
	archivedSHA1  [20]byte
	children      map[string]*xarNode
	order         []string
}

type xarWriter struct {
	ctx         context.Context
	out         io.Writer
	now         time.Time
	defaultEnc  string
	zlibLevel   int
	bzip2Level  int
	xzDictCap   int
	workers     int
	spool       xarPayloadSpool
	root        *xarNode
	mu          sync.Mutex
	active      *xarEntryWriter
	batchActive bool
	closed      bool
}

func (xw *xarWriter) SetComment(_ string) error { return nil }

func (xw *xarWriter) ensureNodeLocked(cleanPath, kind string, hdr vfs.EntryHeader) *xarNode {
	parts := strings.Split(cleanPath, "/")
	cur := xw.root
	modTime := hdr.ModTime
	if modTime.IsZero() {
		modTime = xw.now
	}
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			nodeKind := "directory"
			if last {
				nodeKind = kind
			}
			nodeMode := normalizeXARMode(hdr.Mode, nodeKind)
			node = &xarNode{
				name:     seg,
				kind:     nodeKind,
				mode:     nodeMode,
				uid:      max(hdr.UID, 0),
				gid:      max(hdr.GID, 0),
				modTime:  modTime,
				children: make(map[string]*xarNode),
			}
			if !last {
				node.uid = 0
				node.gid = 0
				node.mode = fs.ModeDir | 0o755
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		}
		if last {
			node.kind = kind
			node.mode = normalizeXARMode(hdr.Mode, kind)
			node.uid = max(hdr.UID, 0)
			node.gid = max(hdr.GID, 0)
			node.modTime = modTime
			node.linkTarget = hdr.LinkTarget
		}
		cur = node
	}
	return cur
}

func normalizeXARMode(mode fs.FileMode, kind string) fs.FileMode {
	perm := mode.Perm()
	switch kind {
	case "directory":
		if perm == 0 {
			perm = 0o755
		}
		return fs.ModeDir | perm
	case "symlink":
		if perm == 0 {
			perm = 0o777
		}
		return fs.ModeSymlink | perm
	default:
		if perm == 0 {
			perm = 0o644
		}
		return perm
	}
}

func (xw *xarWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	return xw.createEntry(ctx, hdr, false)
}

func (xw *xarWriter) createEntry(ctx context.Context, hdr vfs.EntryHeader, fromBatch bool) (io.WriteCloser, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	slashPath := strings.ReplaceAll(hdr.Path, "\\", "/")
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(slashPath, "/")
	cleanPath := strings.Trim(path.Clean("/"+slashPath), "/")
	if cleanPath == "" || cleanPath == "." {
		return xarNoopCloser{}, nil
	}

	xw.mu.Lock()
	defer xw.mu.Unlock()
	if xw.closed {
		return nil, errors.New("xar: writer is closed")
	}
	if xw.active != nil || (!fromBatch && xw.batchActive) {
		return nil, errors.New("xar: concurrent CreateEntry streams are not supported")
	}

	if hdr.Mode&fs.ModeSymlink != 0 {
		xw.ensureNodeLocked(cleanPath, "symlink", hdr)
		return xarNoopCloser{}, nil
	}
	if isDir {
		xw.ensureNodeLocked(cleanPath, "directory", hdr)
		return xarNoopCloser{}, nil
	}

	enc := xw.defaultEnc
	if hdr.ForceStore {
		enc = xarEncStore
	}
	ew := &xarEntryWriter{
		xw:         xw,
		cleanPath:  cleanPath,
		hdr:        hdr,
		enc:        enc,
		heapOffset: xarTOCDigestLen + xw.spool.size,
	}
	xw.active = ew
	return ew, nil
}

type xarNoopCloser struct{}

func (xarNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (xarNoopCloser) Close() error                { return nil }

type xarEntryWriter struct {
	xw           *xarWriter
	cleanPath    string
	hdr          vfs.EntryHeader
	enc          string
	heapOffset   int64
	rawSize      int64
	extractedSHA hash.Hash
	archivedSHA  hash.Hash
	compDest     xarCompDestWriter
	compW        io.WriteCloser
	zlibW        *zlib.Writer
	zlibIdx      int
	bz2W         *dsbz2.Writer
	bz2Idx       int
	writeErr     error
	failed       bool
	closed       bool
}

func (ew *xarEntryWriter) initCompressor() error {
	ew.extractedSHA = acquireXARSHA1()
	ew.archivedSHA = acquireXARSHA1()
	ew.compDest = xarCompDestWriter{
		dst:  &ew.xw.spool,
		hash: ew.archivedSHA,
	}
	dest := &ew.compDest
	switch ew.enc {
	case xarEncZlib:
		zw, idx, err := acquireXARZlibWriter(dest, ew.xw.zlibLevel)
		if err != nil {
			releaseXARSHA1(ew.extractedSHA)
			releaseXARSHA1(ew.archivedSHA)
			ew.extractedSHA = nil
			ew.archivedSHA = nil
			return err
		}
		ew.zlibW = zw
		ew.zlibIdx = idx
		ew.compW = zw
	case xarEncBzip2:
		bw, idx, err := acquireXARBzip2Writer(dest, ew.xw.bzip2Level)
		if err != nil {
			releaseXARSHA1(ew.extractedSHA)
			releaseXARSHA1(ew.archivedSHA)
			ew.extractedSHA = nil
			ew.archivedSHA = nil
			return err
		}
		ew.bz2W = bw
		ew.bz2Idx = idx
		ew.compW = bw
	case xarEncXZ:
		cfg := uxz.WriterConfig{
			DictCap: ew.xw.xzDictCap,
			Matcher: lzma.HashTable4,
		}
		xw, err := cfg.NewWriter(dest)
		if err != nil {
			releaseXARSHA1(ew.extractedSHA)
			releaseXARSHA1(ew.archivedSHA)
			ew.extractedSHA = nil
			ew.archivedSHA = nil
			return err
		}
		ew.compW = xw
	default:
		ew.compW = xarNoopWriteCloser{dest}
	}
	return nil
}

type xarNoopWriteCloser struct {
	io.Writer
}

func (xarNoopWriteCloser) Close() error { return nil }

func (ew *xarEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("xar: write to closed entry")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ew.compW == nil {
		if err := ew.initCompressor(); err != nil {
			ew.failed = true
			ew.writeErr = err
			return 0, err
		}
	}
	_, _ = ew.extractedSHA.Write(p)
	n, err := ew.compW.Write(p)
	ew.rawSize += int64(n)
	if err != nil {
		ew.failed = true
		if ew.writeErr == nil {
			ew.writeErr = err
		}
	}
	return n, err
}

func (ew *xarEntryWriter) releaseResources(compOK bool) {
	if compOK {
		if ew.zlibW != nil {
			releaseXARZlibWriter(ew.zlibW, ew.zlibIdx)
		}
		if ew.bz2W != nil {
			releaseXARBzip2Writer(ew.bz2W, ew.bz2Idx)
		}
	}
	ew.zlibW = nil
	ew.bz2W = nil
	ew.compW = nil
	if ew.extractedSHA != nil {
		releaseXARSHA1(ew.extractedSHA)
		ew.extractedSHA = nil
	}
	if ew.archivedSHA != nil {
		releaseXARSHA1(ew.archivedSHA)
		ew.archivedSHA = nil
	}
}

func (ew *xarEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true

	var compErr error
	if ew.compW != nil {
		compErr = ew.compW.Close()
		if compErr != nil {
			ew.failed = true
		}
	}

	var extSum, arcSum [20]byte
	if !ew.failed && ew.rawSize > 0 && ew.extractedSHA != nil && ew.archivedSHA != nil {
		ew.extractedSHA.Sum(extSum[:0])
		ew.archivedSHA.Sum(arcSum[:0])
	}
	compSize := ew.compDest.counted
	ew.releaseResources(!ew.failed)

	ew.xw.mu.Lock()
	defer ew.xw.mu.Unlock()
	if ew.xw.active == ew {
		ew.xw.active = nil
	}
	if ew.failed {
		if compErr != nil {
			return compErr
		}
		return ew.writeErr
	}
	if ew.xw.closed {
		return errors.New("xar: writer is closed")
	}

	node := ew.xw.ensureNodeLocked(ew.cleanPath, "file", ew.hdr)
	node.heapOffset = ew.heapOffset
	node.rawSize = ew.rawSize
	if ew.rawSize == 0 {
		emptyDigest := sha1.Sum(nil)
		node.encoding = xarEncStore
		node.compSize = 0
		node.extractedSHA1 = emptyDigest
		node.archivedSHA1 = emptyDigest
		return nil
	}

	node.encoding = ew.enc
	node.compSize = compSize
	node.extractedSHA1 = extSum
	node.archivedSHA1 = arcSum
	return nil
}

type xarBatchSpool struct {
	mem     *bytes.Buffer
	tmp     *os.File
	limit   int
	spilled bool
}

func (s *xarBatchSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.mem.Len()+len(p) > s.limit {
		f, err := os.CreateTemp("", "packvector-xar-batch-*.spool")
		if err != nil {
			return 0, err
		}
		if s.mem.Len() > 0 {
			if _, err := io.Copy(f, s.mem); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
		}
		releaseXARBuf(s.mem)
		s.mem = nil
		s.tmp = f
		s.spilled = true
	}
	if s.spilled {
		return s.tmp.Write(p)
	}
	return s.mem.Write(p)
}

func (s *xarBatchSpool) cleanup() {
	if s.mem != nil {
		releaseXARBuf(s.mem)
		s.mem = nil
	}
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type xarBatchResult struct {
	item          vfs.BatchItem
	cleanPath     string
	kind          string
	rawSize       int64
	compSize      int64
	encoding      string
	extractedSHA1 [20]byte
	archivedSHA1  [20]byte
	memBuf        *bytes.Buffer
	tmpFile       *os.File
	err           error
}

func (r *xarBatchResult) cleanup() {
	if r.memBuf != nil {
		releaseXARBuf(r.memBuf)
		r.memBuf = nil
	}
	if r.tmpFile != nil {
		name := r.tmpFile.Name()
		_ = r.tmpFile.Close()
		_ = os.Remove(name)
		r.tmpFile = nil
	}
}

func (xw *xarWriter) compressBatchItem(ctx context.Context, it vfs.BatchItem, cleanPath string, spoolLimit int) xarBatchResult {
	res := xarBatchResult{
		item:      it,
		cleanPath: cleanPath,
		kind:      "file",
	}

	rc, err := it.Open(ctx)
	if err != nil {
		res.err = err
		return res
	}
	defer rc.Close()

	copyBuf := vfs.GetSmallBuf()
	defer vfs.PutSmallBuf(copyBuf)

	// Read the first non-empty chunk before initializing compressor or hashes so
	// 0-byte regular files match CreateEntry (store encoding, empty SHA-1, 0 heap bytes).
	var firstN int
	for {
		if err := ctx.Err(); err != nil {
			res.err = err
			return res
		}
		n, rErr := rc.Read(copyBuf)
		if n > 0 {
			firstN = n
			break
		}
		if rErr != nil {
			if rErr == io.EOF {
				emptyDigest := sha1.Sum(nil)
				res.encoding = xarEncStore
				res.extractedSHA1 = emptyDigest
				res.archivedSHA1 = emptyDigest
				return res
			}
			res.err = rErr
			return res
		}
	}

	enc := xw.defaultEnc
	if it.Header.ForceStore {
		enc = xarEncStore
	}

	extractedSHA := acquireXARSHA1()
	defer releaseXARSHA1(extractedSHA)
	archivedSHA := acquireXARSHA1()
	defer releaseXARSHA1(archivedSHA)

	spool := &xarBatchSpool{
		mem:   acquireXARBuf(),
		limit: spoolLimit,
	}
	compDest := xarCompDestWriter{
		dst:  spool,
		hash: archivedSHA,
	}

	var (
		compW   io.WriteCloser
		zlibW   *zlib.Writer
		zlibIdx int
		bz2W    *dsbz2.Writer
		bz2Idx  int
	)
	switch enc {
	case xarEncZlib:
		zw, idx, zErr := acquireXARZlibWriter(&compDest, xw.zlibLevel)
		if zErr != nil {
			spool.cleanup()
			res.err = zErr
			return res
		}
		zlibW = zw
		zlibIdx = idx
		compW = zw
	case xarEncBzip2:
		bw, idx, bErr := acquireXARBzip2Writer(&compDest, xw.bzip2Level)
		if bErr != nil {
			spool.cleanup()
			res.err = bErr
			return res
		}
		bz2W = bw
		bz2Idx = idx
		compW = bw
	case xarEncXZ:
		cfg := uxz.WriterConfig{
			DictCap: xw.xzDictCap,
			Matcher: lzma.HashTable4,
		}
		xwComp, xErr := cfg.NewWriter(&compDest)
		if xErr != nil {
			spool.cleanup()
			res.err = xErr
			return res
		}
		compW = xwComp
	default:
		compW = xarNoopWriteCloser{&compDest}
	}

	var rawTotal int64
	writeChunk := func(chunk []byte) error {
		_, _ = extractedSHA.Write(chunk)
		nw, wErr := compW.Write(chunk)
		rawTotal += int64(nw)
		return wErr
	}

	if wErr := writeChunk(copyBuf[:firstN]); wErr != nil {
		_ = compW.Close()
		spool.cleanup()
		res.err = wErr
		return res
	}

	for {
		if err := ctx.Err(); err != nil {
			_ = compW.Close()
			spool.cleanup()
			res.err = err
			return res
		}
		n, rErr := rc.Read(copyBuf)
		if n > 0 {
			if wErr := writeChunk(copyBuf[:n]); wErr != nil {
				_ = compW.Close()
				spool.cleanup()
				res.err = wErr
				return res
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			_ = compW.Close()
			spool.cleanup()
			res.err = rErr
			return res
		}
	}

	if cErr := compW.Close(); cErr != nil {
		spool.cleanup()
		res.err = cErr
		return res
	}
	if zlibW != nil {
		releaseXARZlibWriter(zlibW, zlibIdx)
	}
	if bz2W != nil {
		releaseXARBzip2Writer(bz2W, bz2Idx)
	}

	res.rawSize = rawTotal
	res.compSize = compDest.counted
	res.encoding = enc
	extractedSHA.Sum(res.extractedSHA1[:0])
	archivedSHA.Sum(res.archivedSHA1[:0])
	res.memBuf = spool.mem
	res.tmpFile = spool.tmp
	return res
}

// WriteBatch compresses regular files and computes dual SHA-1 checksums concurrently
// across CPU cores, then appends heap payloads and TOC entries in deterministic order.
func (xw *xarWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = xw.ctx
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	xw.mu.Lock()
	if xw.closed {
		xw.mu.Unlock()
		return errors.New("xar: writer is closed")
	}
	if xw.active != nil || xw.batchActive {
		xw.mu.Unlock()
		return errors.New("xar: concurrent WriteBatch or CreateEntry is not supported")
	}
	xw.batchActive = true
	xw.mu.Unlock()

	defer func() {
		xw.mu.Lock()
		xw.batchActive = false
		xw.mu.Unlock()
	}()

	if xw.workers <= 1 {
		return xw.writeBatchSequential(ctx, items, onBytes)
	}

	workers := xw.workers
	window := max(workers*2, 4)
	spoolLimit := clampXARBatchSpoolLimit(window)

	type batchTask struct {
		item      vfs.BatchItem
		cleanPath string
		resCh     chan xarBatchResult
	}

	taskCh := make(chan batchTask, window)
	orderedResults := make(chan (<-chan xarBatchResult), window)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var feederWg sync.WaitGroup
	var workersWg sync.WaitGroup

	feederWg.Add(1)
	go func() {
		defer feederWg.Done()
		defer close(taskCh)
		defer close(orderedResults)
		for {
			var it vfs.BatchItem
			var ok bool
			select {
			case <-runCtx.Done():
				return
			case it, ok = <-items:
				if !ok {
					return
				}
			}

			slashPath := strings.ReplaceAll(it.Header.Path, "\\", "/")
			isDir := it.Header.Mode.IsDir() || strings.HasSuffix(slashPath, "/")
			cleanPath := strings.Trim(path.Clean("/"+slashPath), "/")

			resCh := make(chan xarBatchResult, 1)
			if cleanPath == "" || cleanPath == "." {
				resCh <- xarBatchResult{item: it, kind: "noop"}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}
			if it.Header.Mode&fs.ModeSymlink != 0 {
				resCh <- xarBatchResult{item: it, cleanPath: cleanPath, kind: "symlink"}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}
			if isDir {
				resCh <- xarBatchResult{item: it, cleanPath: cleanPath, kind: "directory"}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}
			if it.Open == nil {
				emptyDigest := sha1.Sum(nil)
				resCh <- xarBatchResult{
					item:          it,
					cleanPath:     cleanPath,
					kind:          "file",
					encoding:      xarEncStore,
					extractedSHA1: emptyDigest,
					archivedSHA1:  emptyDigest,
				}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}

			task := batchTask{
				item:      it,
				cleanPath: cleanPath,
				resCh:     resCh,
			}
			select {
			case <-runCtx.Done():
				return
			case taskCh <- task:
			}
			select {
			case <-runCtx.Done():
				return
			case orderedResults <- resCh:
			}
		}
	}()

	workersWg.Add(workers)
	for range workers {
		go func() {
			defer workersWg.Done()
			for task := range taskCh {
				if runCtx.Err() != nil {
					task.resCh <- xarBatchResult{err: runCtx.Err()}
					continue
				}
				res := xw.compressBatchItem(runCtx, task.item, task.cleanPath, spoolLimit)
				if res.err != nil {
					cancel()
				}
				task.resCh <- res
			}
		}()
	}

	var commitErr error
	var abandonedResCh <-chan xarBatchResult
	for resCh := range orderedResults {
		var res xarBatchResult
		var got bool
		select {
		case <-runCtx.Done():
			select {
			case res, got = <-resCh:
			default:
				abandonedResCh = resCh
				if commitErr == nil {
					commitErr = runCtx.Err()
				}
			}
		case res, got = <-resCh:
		}
		if !got {
			if abandonedResCh == nil {
				abandonedResCh = resCh
			}
			if commitErr == nil {
				commitErr = runCtx.Err()
			}
			break
		}
		if commitErr != nil {
			res.cleanup()
			break
		}
		if res.err != nil {
			res.cleanup()
			commitErr = res.err
			cancel()
			break
		}

		switch res.kind {
		case "noop":
			if onBytes != nil {
				onBytes(0, 0)
			}
		case "symlink", "directory":
			xw.mu.Lock()
			xw.ensureNodeLocked(res.cleanPath, res.kind, res.item.Header)
			xw.mu.Unlock()
			if onBytes != nil {
				onBytes(0, 0)
			}
		default:
			xw.mu.Lock()
			heapOff := xarTOCDigestLen + xw.spool.size
			var writeErr error
			if res.rawSize > 0 {
				if res.tmpFile != nil {
					if _, sErr := res.tmpFile.Seek(0, io.SeekStart); sErr != nil {
						writeErr = sErr
					} else {
						cpBuf := vfs.GetLargeBuf()
						_, writeErr = io.CopyBuffer(&xw.spool, res.tmpFile, cpBuf)
						vfs.PutLargeBuf(cpBuf)
					}
				} else if res.memBuf != nil && res.memBuf.Len() > 0 {
					_, writeErr = xw.spool.Write(res.memBuf.Bytes())
				}
			}
			res.cleanup()
			if writeErr != nil {
				xw.mu.Unlock()
				commitErr = writeErr
				cancel()
				break
			}
			node := xw.ensureNodeLocked(res.cleanPath, "file", res.item.Header)
			node.heapOffset = heapOff
			node.rawSize = res.rawSize
			node.compSize = res.compSize
			node.encoding = res.encoding
			node.extractedSHA1 = res.extractedSHA1
			node.archivedSHA1 = res.archivedSHA1
			xw.mu.Unlock()
			if onBytes != nil {
				onBytes(res.rawSize, res.compSize)
			}
		}
		if commitErr != nil {
			break
		}
	}

	cancel()
	feederWg.Wait()
	workersWg.Wait()

	if abandonedResCh != nil {
		select {
		case res := <-abandonedResCh:
			res.cleanup()
		default:
		}
	}
	for resCh := range orderedResults {
		select {
		case res := <-resCh:
			res.cleanup()
		default:
		}
	}

	return commitErr
}

func clampXARBatchSpoolLimit(window int) int {
	limit := (256 << 20) / max(window, 1)
	if limit > xarBatchBufPoolLimit {
		limit = xarBatchBufPoolLimit
	}
	if limit < 1<<20 {
		limit = 1 << 20
	}
	return limit
}

func (xw *xarWriter) writeBatchSequential(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	copyBuf := vfs.GetSmallBuf()
	defer vfs.PutSmallBuf(copyBuf)

	for {
		var it vfs.BatchItem
		var ok bool
		select {
		case <-ctx.Done():
			return ctx.Err()
		case it, ok = <-items:
			if !ok {
				return nil
			}
		}

		slashPath := strings.ReplaceAll(it.Header.Path, "\\", "/")
		isDir := it.Header.Mode.IsDir() || strings.HasSuffix(slashPath, "/")
		cleanPath := strings.Trim(path.Clean("/"+slashPath), "/")
		if cleanPath == "" || cleanPath == "." {
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}

		if it.Header.Mode&fs.ModeSymlink != 0 {
			xw.mu.Lock()
			xw.ensureNodeLocked(cleanPath, "symlink", it.Header)
			xw.mu.Unlock()
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}
		if isDir {
			xw.mu.Lock()
			xw.ensureNodeLocked(cleanPath, "directory", it.Header)
			xw.mu.Unlock()
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}

		if it.Open == nil {
			emptyDigest := sha1.Sum(nil)
			xw.mu.Lock()
			heapOff := xarTOCDigestLen + xw.spool.size
			node := xw.ensureNodeLocked(cleanPath, "file", it.Header)
			node.heapOffset = heapOff
			node.rawSize = 0
			node.compSize = 0
			node.encoding = xarEncStore
			node.extractedSHA1 = emptyDigest
			node.archivedSHA1 = emptyDigest
			xw.mu.Unlock()
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}

		ewIface, err := xw.createEntry(ctx, it.Header, true)
		if err != nil {
			return err
		}
		ew := ewIface.(*xarEntryWriter)
		rc, oErr := it.Open(ctx)
		if oErr != nil {
			_ = ew.Close()
			return oErr
		}
		_, cpErr := io.CopyBuffer(ew, rc, copyBuf)
		_ = rc.Close()
		clErr := ew.Close()
		if cpErr != nil {
			return cpErr
		}
		if clErr != nil {
			return clErr
		}
		if onBytes != nil {
			onBytes(ew.rawSize, ew.compDest.counted)
		}
	}
}

func (xw *xarWriter) Close() error {
	xw.mu.Lock()
	if xw.closed {
		xw.mu.Unlock()
		return nil
	}
	if xw.batchActive {
		xw.mu.Unlock()
		return errors.New("xar: cannot close archive while WriteBatch is active")
	}
	active := xw.active
	xw.mu.Unlock()

	if active != nil {
		if err := active.Close(); err != nil {
			xw.mu.Lock()
			xw.closed = true
			xw.mu.Unlock()
			xw.spool.cleanup()
			return err
		}
	}

	xw.mu.Lock()
	if xw.closed {
		xw.mu.Unlock()
		return nil
	}
	xw.closed = true
	xw.mu.Unlock()
	defer xw.spool.cleanup()

	if err := xw.ctx.Err(); err != nil {
		return err
	}

	tocBuf := acquireXARBuf()
	defer releaseXARBuf(tocBuf)
	xw.buildTOCV1XMLInto(tocBuf)
	tocXML := tocBuf.Bytes()

	tocComp := acquireXARBuf()
	defer releaseXARBuf(tocComp)
	zt, idx, err := acquireXARZlibWriter(tocComp, xw.zlibLevel)
	if err != nil {
		return err
	}
	if _, err := zt.Write(tocXML); err != nil {
		_ = zt.Close()
		return err
	}
	if err := zt.Close(); err != nil {
		return err
	}
	releaseXARZlibWriter(zt, idx)

	tocCompBytes := tocComp.Bytes()
	tocDigest := sha1.Sum(tocCompBytes)

	var hdr [xarHeaderMinLen]byte
	copy(hdr[0:4], xarMagic)
	binary.BigEndian.PutUint16(hdr[4:6], xarHeaderMinLen)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(len(tocCompBytes)))
	binary.BigEndian.PutUint64(hdr[16:24], uint64(len(tocXML)))
	binary.BigEndian.PutUint32(hdr[24:28], xarTOCChecksumSHA1)

	if _, err := xw.out.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := xw.out.Write(tocCompBytes); err != nil {
		return err
	}
	if _, err := xw.out.Write(tocDigest[:]); err != nil {
		return err
	}
	return xw.spool.copyTo(xw.out)
}

func (xw *xarWriter) buildTOCV1XMLInto(b *bytes.Buffer) {
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<xar>\n  <toc>\n")
	fmt.Fprintf(b, "    <creation-time>%s</creation-time>\n", xw.now.UTC().Format(time.RFC3339))
	fmt.Fprintf(b, "    <checksum style=\"sha1\">\n      <offset>0</offset>\n      <size>%d</size>\n    </checksum>\n", xarTOCDigestLen)

	var hexBuf [40]byte
	nextID := 1
	var writeNode func(n *xarNode, depth int)
	writeIndent := func(depth int) {
		for range depth {
			b.WriteString("  ")
		}
	}
	writeNode = func(n *xarNode, depth int) {
		id := nextID
		nextID++
		writeIndent(depth)
		fmt.Fprintf(b, "<file id=\"%d\">\n", id)
		writeIndent(depth + 1)
		b.WriteString("<name>")
		_ = xml.EscapeText(b, []byte(n.name))
		b.WriteString("</name>\n")
		writeIndent(depth + 1)
		fmt.Fprintf(b, "<type>%s</type>\n", n.kind)
		writeIndent(depth + 1)
		fmt.Fprintf(b, "<mode>%04o</mode>\n", uint32(n.mode.Perm()))
		writeIndent(depth + 1)
		fmt.Fprintf(b, "<uid>%d</uid>\n", n.uid)
		writeIndent(depth + 1)
		fmt.Fprintf(b, "<gid>%d</gid>\n", n.gid)
		writeIndent(depth + 1)
		fmt.Fprintf(b, "<mtime>%s</mtime>\n", n.modTime.UTC().Format(time.RFC3339))

		switch n.kind {
		case "symlink":
			writeIndent(depth + 1)
			b.WriteString("<link>")
			_ = xml.EscapeText(b, []byte(n.linkTarget))
			b.WriteString("</link>\n")
		case "file":
			writeIndent(depth + 1)
			b.WriteString("<data>\n")
			writeIndent(depth + 2)
			fmt.Fprintf(b, "<length>%d</length>\n", n.compSize)
			writeIndent(depth + 2)
			fmt.Fprintf(b, "<offset>%d</offset>\n", n.heapOffset)
			writeIndent(depth + 2)
			fmt.Fprintf(b, "<size>%d</size>\n", n.rawSize)
			writeIndent(depth + 2)
			fmt.Fprintf(b, "<encoding style=\"%s\"/>\n", n.encoding)
			writeIndent(depth + 2)
			b.WriteString("<extracted-checksum style=\"sha1\">")
			hex.Encode(hexBuf[:], n.extractedSHA1[:])
			b.Write(hexBuf[:])
			b.WriteString("</extracted-checksum>\n")
			writeIndent(depth + 2)
			b.WriteString("<archived-checksum style=\"sha1\">")
			hex.Encode(hexBuf[:], n.archivedSHA1[:])
			b.Write(hexBuf[:])
			b.WriteString("</archived-checksum>\n")
			writeIndent(depth + 1)
			b.WriteString("</data>\n")
		case "directory":
			for _, name := range n.order {
				writeNode(n.children[name], depth+1)
			}
		}
		writeIndent(depth)
		b.WriteString("</file>\n")
	}

	for _, name := range xw.root.order {
		writeNode(xw.root.children[name], 2)
	}
	b.WriteString("  </toc>\n</xar>\n")
}
