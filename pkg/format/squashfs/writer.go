// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package squashfs

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/vfs"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	sqfsDefaultBlockSize uint32 = 131072 // 128 KiB
	sqfsBlockLog         uint16 = 17
	sqfsHybridSpoolLimit int64  = 16 << 20
	sqfsTailAlign        int64  = 4096
	sqfsBlockBufCap      int    = int(sqfsDefaultBlockSize) + 4096

	sqfsUncompDataBit uint32 = 1 << 24
	sqfsUncompMetaBit uint16 = 0x8000

	sqfsFlagUncompInodes uint16 = 0x0001
	sqfsFlagUncompData   uint16 = 0x0002
	sqfsFlagUncompFrags  uint16 = 0x0008
	sqfsFlagNoFrags      uint16 = 0x0010
	sqfsFlagNoXattrs     uint16 = 0x0200
	sqfsFlagCompOpts     uint16 = 0x0400
	sqfsFlagUncompIDs    uint16 = 0x0800

	sqfsLZ4CompOptsLen int64 = 10 // 2B meta header + 8B LZ4 options
)

var (
	sqfsZlibPools [10]sync.Pool
	sqfsZstdPools [10]sync.Pool
	sqfsCompPools [7][10]sync.Pool

	sqfsBlockPool = sync.Pool{
		New: func() any {
			b := make([]byte, sqfsBlockBufCap)
			return &b
		},
	}
)

func getSqfsBlockBuf() []byte {
	bp := sqfsBlockPool.Get().(*[]byte)
	return (*bp)[:0]
}

func putSqfsBlockBuf(b []byte) {
	if cap(b) < sqfsBlockBufCap || cap(b) > sqfsBlockBufCap*2 {
		return
	}
	full := b[:sqfsBlockBufCap]
	sqfsBlockPool.Put(&full)
}

func acquireSqfsZlibWriter(dst io.Writer, level int) (*zlib.Writer, int, error) {
	if level < 0 || level > 9 {
		level = 5
	}
	if zw, _ := sqfsZlibPools[level].Get().(*zlib.Writer); zw != nil {
		zw.Reset(dst)
		return zw, level, nil
	}
	zw, err := zlib.NewWriterLevel(dst, level)
	return zw, level, err
}

func releaseSqfsZlibWriter(zw *zlib.Writer, level int) {
	if zw == nil {
		return
	}
	zw.Reset(io.Discard)
	if level >= 0 && level < len(sqfsZlibPools) {
		sqfsZlibPools[level].Put(zw)
	}
}

func sqfsZstdLevel(level int) zstd.EncoderLevel {
	switch {
	case level <= 2:
		return zstd.SpeedFastest
	case level <= 5:
		return zstd.SpeedDefault
	case level <= 8:
		return zstd.SpeedBetterCompression
	default:
		return zstd.SpeedBestCompression
	}
}

func acquireSqfsZstdEncoder(level int) (*zstd.Encoder, error) {
	if level >= 1 && level < len(sqfsZstdPools) {
		if enc, _ := sqfsZstdPools[level].Get().(*zstd.Encoder); enc != nil {
			return enc, nil
		}
	}
	return zstd.NewWriter(
		nil,
		zstd.WithEncoderLevel(sqfsZstdLevel(level)),
		zstd.WithEncoderConcurrency(1),
		zstd.WithLowerEncoderMem(true),
		zstd.WithWindowSize(int(sqfsDefaultBlockSize)),
	)
}

func releaseSqfsZstdEncoder(enc *zstd.Encoder, level int) {
	if enc == nil {
		return
	}
	if level >= 1 && level < len(sqfsZstdPools) {
		sqfsZstdPools[level].Put(enc)
		return
	}
	_ = enc.Close()
}

type sqfsSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *sqfsSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && int64(s.mem.Len())+int64(len(p)) > sqfsHybridSpoolLimit {
		f, err := os.CreateTemp("", "packvector-sqfs-*.spool")
		if err != nil {
			return 0, err
		}
		if s.mem.Len() > 0 {
			if _, err := io.Copy(f, &s.mem); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			s.mem.Reset()
		}
		s.tmp = f
		s.spilled = true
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

func (s *sqfsSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)
	if !s.spilled {
		_, err := io.CopyBuffer(dst, &s.mem, buf)
		return err
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.CopyBuffer(dst, s.tmp, buf)
	return err
}

func (s *sqfsSpool) cleanup() {
	s.mem.Reset()
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type sqfsSliceWriter struct {
	b []byte
}

func (w *sqfsSliceWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	return len(p), nil
}

type sqfsCompressor struct {
	compID  uint16
	level   int
	zstdEnc *zstd.Encoder
	lz4Norm lz4.Compressor
	lz4HC   lz4.CompressorHC
	xzCfg   uxz.WriterConfig
	sliceW  sqfsSliceWriter
	scratch []byte
}

func newSquashFSCompressor(compID uint16, level int) (*sqfsCompressor, error) {
	sc := &sqfsCompressor{
		compID: compID,
		level:  level,
	}
	if level <= 0 {
		return sc, nil
	}
	switch compID {
	case compGzip:
	case compZstd:
		enc, err := acquireSqfsZstdEncoder(level)
		if err != nil {
			return nil, err
		}
		sc.zstdEnc = enc
	case compXZ:
		sc.xzCfg = uxz.WriterConfig{
			CheckSum: uxz.CRC32,
			DictCap:  int(sqfsDefaultBlockSize),
			Matcher:  lzma.HashTable4,
		}
		if err := sc.xzCfg.Verify(); err != nil {
			return nil, err
		}
	case compLZ4:
		if level > 3 {
			sc.lz4HC.Level = lz4.CompressionLevel(level)
		}
	default:
		return nil, fmt.Errorf("squashfs: unsupported compression codec id %d", compID)
	}
	return sc, nil
}

func acquireSqfsCompressor(compID uint16, level int) (*sqfsCompressor, error) {
	if int(compID) < len(sqfsCompPools) && level >= 0 && level < len(sqfsCompPools[0]) {
		if sc, _ := sqfsCompPools[compID][level].Get().(*sqfsCompressor); sc != nil {
			if compID == compZstd && level > 0 && sc.zstdEnc == nil {
				enc, err := acquireSqfsZstdEncoder(level)
				if err != nil {
					return nil, err
				}
				sc.zstdEnc = enc
			}
			return sc, nil
		}
	}
	return newSquashFSCompressor(compID, level)
}

func releaseSqfsCompressor(sc *sqfsCompressor) {
	if sc == nil {
		return
	}
	sc.close()
	sc.sliceW.b = nil
	if cap(sc.scratch) > sqfsBlockBufCap*2 {
		sc.scratch = nil
	} else {
		sc.scratch = sc.scratch[:0]
	}
	if int(sc.compID) < len(sqfsCompPools) && sc.level >= 0 && sc.level < len(sqfsCompPools[0]) {
		sqfsCompPools[sc.compID][sc.level].Put(sc)
	}
}

func (sc *sqfsCompressor) close() {
	if sc.zstdEnc != nil {
		releaseSqfsZstdEncoder(sc.zstdEnc, sc.level)
		sc.zstdEnc = nil
	}
}

// compressInto writes compressed bytes into dst[:0] and returns the stored slice
// (either raw if uncompressed/incompressible, or a subslice of dst) and whether
// the uncompressed flag should be set.
func (sc *sqfsCompressor) compressInto(raw []byte, forceStore bool, dst []byte) ([]byte, bool, error) {
	if forceStore || sc.level <= 0 || len(raw) == 0 {
		return raw, true, nil
	}
	switch sc.compID {
	case compGzip:
		sc.sliceW.b = dst[:0]
		zw, lvl, err := acquireSqfsZlibWriter(&sc.sliceW, sc.level)
		if err != nil {
			sc.sliceW.b = nil
			return nil, false, err
		}
		_, wErr := zw.Write(raw)
		cErr := zw.Close()
		out := sc.sliceW.b
		sc.sliceW.b = nil
		if wErr != nil {
			return nil, false, wErr
		}
		if cErr != nil {
			return nil, false, cErr
		}
		releaseSqfsZlibWriter(zw, lvl)
		if len(out) >= len(raw) {
			return raw, true, nil
		}
		return out, false, nil

	case compZstd:
		out := sc.zstdEnc.EncodeAll(raw, dst[:0])
		if len(out) == 0 || len(out) >= len(raw) {
			return raw, true, nil
		}
		return out, false, nil

	case compXZ:
		sc.sliceW.b = dst[:0]
		xw, err := sc.xzCfg.NewWriter(&sc.sliceW)
		if err != nil {
			sc.sliceW.b = nil
			return nil, false, err
		}
		if _, err := xw.Write(raw); err != nil {
			_ = xw.Close()
			sc.sliceW.b = nil
			return nil, false, err
		}
		if err := xw.Close(); err != nil {
			sc.sliceW.b = nil
			return nil, false, err
		}
		out := sc.sliceW.b
		sc.sliceW.b = nil
		if len(out) >= len(raw) {
			return raw, true, nil
		}
		return out, false, nil

	case compLZ4:
		if cap(dst) < len(raw) {
			dst = make([]byte, len(raw))
		}
		outBuf := dst[:len(raw)]
		var (
			n   int
			err error
		)
		if sc.level <= 3 {
			n, err = sc.lz4Norm.CompressBlock(raw, outBuf)
		} else {
			n, err = sc.lz4HC.CompressBlock(raw, outBuf)
		}
		if err != nil || n <= 0 || n >= len(raw) {
			return raw, true, nil
		}
		return outBuf[:n], false, nil

	default:
		return raw, true, nil
	}
}

// compress returns the stored bytes (backed by sc.scratch or raw) and whether the uncompressed flag should be set.
func (sc *sqfsCompressor) compress(raw []byte, forceStore bool) ([]byte, bool, error) {
	if forceStore || sc.level <= 0 || len(raw) == 0 {
		return raw, true, nil
	}
	if cap(sc.scratch) < len(raw)+4096 {
		sc.scratch = make([]byte, 0, max(len(raw)+4096, sqfsBlockBufCap))
	}
	out, uncomp, err := sc.compressInto(raw, forceStore, sc.scratch[:0])
	if err != nil {
		return nil, false, err
	}
	if !uncomp && cap(out) > cap(sc.scratch) {
		sc.scratch = out[:0]
	}
	return out, uncomp, nil
}

type sqfsMetaWriter struct {
	comp      *sqfsCompressor
	raw       [metaBlockMaxSize]byte
	rawLen    int
	buf       bytes.Buffer
	blockOffs []uint32
}

func (mw *sqfsMetaWriter) pos() (blkRel uint32, byteOff uint16) {
	return uint32(mw.buf.Len()), uint16(mw.rawLen)
}

func (mw *sqfsMetaWriter) write(p []byte) error {
	for len(p) > 0 {
		take := min(len(p), metaBlockMaxSize-mw.rawLen)
		copy(mw.raw[mw.rawLen:], p[:take])
		mw.rawLen += take
		p = p[take:]
		if mw.rawLen == metaBlockMaxSize {
			if err := mw.flushBlock(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (mw *sqfsMetaWriter) flushBlock() error {
	if mw.rawLen == 0 {
		return nil
	}
	mw.blockOffs = append(mw.blockOffs, uint32(mw.buf.Len()))
	stored, uncomp, err := mw.comp.compress(mw.raw[:mw.rawLen], false)
	if err != nil {
		return err
	}
	word := uint16(len(stored))
	if uncomp {
		word |= sqfsUncompMetaBit
	}
	var hdr [2]byte
	binary.LittleEndian.PutUint16(hdr[:], word)
	mw.buf.Write(hdr[:])
	mw.buf.Write(stored)
	mw.rawLen = 0
	return nil
}

type sqfsNode struct {
	name       string
	isDir      bool
	isSym      bool
	mode       fs.FileMode
	modTime    time.Time
	uid        int
	gid        int
	linkTarget string

	blocksStart uint64
	fileSize    uint64
	blockSizes  []uint32

	children map[string]*sqfsNode
	order    []string

	ino          uint32
	inodeBlkRel  uint32
	inodeByteOff uint16
}

type sqfsWriter struct {
	ctx       context.Context
	rawOut    io.Writer
	seekOut   io.WriteSeeker
	seekBase  int64
	spool     *sqfsSpool
	dataSink  io.Writer
	dataStart uint64
	dataPos   uint64

	compID  uint16
	level   int
	workers int
	comp    *sqfsCompressor
	now     time.Time
	root    *sqfsNode

	mu          sync.Mutex
	closed      bool
	active      bool
	batchActive bool
}

func parseSquashFSCodec(codecID string, level int) (uint16, int, error) {
	norm := strings.ToLower(strings.TrimSpace(codecID))
	switch norm {
	case "", "gzip", "zlib", "deflate":
		return compGzip, clampSqfsLevel(level), nil
	case "zstd", "zst":
		return compZstd, clampSqfsLevel(level), nil
	case "xz", "lzma2":
		return compXZ, clampSqfsLevel(level), nil
	case "lz4":
		return compLZ4, clampSqfsLevel(level), nil
	case "store", "none":
		return compGzip, 0, nil
	default:
		return 0, 0, fmt.Errorf("%w: squashfs codec %q", vfs.ErrUnsupportedFormat, codecID)
	}
}

func clampSqfsLevel(level int) int {
	if level < 0 {
		return 5
	}
	if level > 9 {
		return 9
	}
	return level
}

func newSquashFSWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if ctx == nil {
		ctx = context.Background()
	} else if err := ctx.Err(); err != nil {
		return nil, err
	}
	if w == nil {
		return nil, errors.New("squashfs: output writer is nil")
	}
	compID, level, err := parseSquashFSCodec(opts.CodecID, opts.Level)
	if err != nil {
		return nil, err
	}
	comp, err := acquireSqfsCompressor(compID, level)
	if err != nil {
		return nil, err
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	now := time.Now().UTC()
	dataStart := uint64(sqfsSuperblockLen)
	if compID == compLZ4 {
		dataStart += uint64(sqfsLZ4CompOptsLen)
	}

	sw := &sqfsWriter{
		ctx:       ctx,
		rawOut:    w,
		dataStart: dataStart,
		dataPos:   dataStart,
		compID:    compID,
		level:     level,
		workers:   workers,
		comp:      comp,
		now:       now,
		root: &sqfsNode{
			isDir:    true,
			mode:     fs.ModeDir | 0o755,
			modTime:  now,
			children: make(map[string]*sqfsNode),
		},
	}

	if ws, ok := w.(io.WriteSeeker); ok {
		if base, sErr := ws.Seek(0, io.SeekCurrent); sErr == nil {
			placeholder := make([]byte, dataStart)
			if _, wErr := ws.Write(placeholder); wErr != nil {
				releaseSqfsCompressor(comp)
				return nil, wErr
			}
			sw.seekOut = ws
			sw.seekBase = base
			sw.dataSink = ws
			return sw, nil
		}
	}

	sw.spool = &sqfsSpool{}
	sw.dataSink = sw.spool
	return sw, nil
}

func (sw *sqfsWriter) SetComment(_ string) error { return nil }

func normalizeSqfsEntryMode(hdr vfs.EntryHeader, isDir, isSym bool) fs.FileMode {
	if hdr.Mode == 0 {
		if isDir {
			return fs.ModeDir | 0o755
		}
		if isSym {
			return fs.ModeSymlink | 0o777
		}
		return 0o644
	}
	m := hdr.Mode
	if isDir {
		m |= fs.ModeDir
	}
	if isSym {
		m |= fs.ModeSymlink
		if m.Perm() == 0 {
			m |= 0o777
		}
	}
	return m
}

func encodeSqfsPOSIXMode(m fs.FileMode) uint16 {
	raw := uint16(m.Perm())
	if m&fs.ModeSetuid != 0 {
		raw |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		raw |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		raw |= 0o1000
	}
	return raw
}

func encodeSqfsUnixTime(t time.Time) uint32 {
	if t.IsZero() {
		return 0
	}
	sec := t.Unix()
	if sec < 0 {
		return 0
	}
	if sec > int64(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(sec)
}

func (sw *sqfsWriter) ensureNodeLocked(cleanPath string, isDir, isSym bool, hdr vfs.EntryHeader) (*sqfsNode, error) {
	parts := strings.Split(cleanPath, "/")
	cur := sw.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if len(seg) > 256 {
			return nil, fmt.Errorf("squashfs: filename component %q exceeds 256 bytes", seg)
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			if !cur.isDir {
				return nil, fmt.Errorf("squashfs: parent %q is not a directory", cur.name)
			}
			node = &sqfsNode{
				name:     seg,
				isDir:    !last || isDir,
				isSym:    last && isSym,
				children: make(map[string]*sqfsNode),
			}
			if !last {
				node.mode = fs.ModeDir | 0o755
				node.modTime = hdr.ModTime
				if node.modTime.IsZero() {
					node.modTime = sw.now
				}
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		}
		if last {
			if !isDir && node.isDir && len(node.children) > 0 {
				return nil, fmt.Errorf("squashfs: cannot replace non-empty directory %q", cleanPath)
			}
			node.isDir = isDir
			node.isSym = isSym
			node.mode = normalizeSqfsEntryMode(hdr, isDir, isSym)
			node.modTime = hdr.ModTime
			node.uid = max(hdr.UID, 0)
			node.gid = max(hdr.GID, 0)
			if isSym {
				node.linkTarget = hdr.LinkTarget
				node.fileSize = 0
				node.blockSizes = nil
				node.blocksStart = 0
			}
		}
		cur = node
	}
	return cur, nil
}

func validateSqfsPath(cleanPath string) error {
	for _, seg := range strings.Split(cleanPath, "/") {
		if len(seg) > 256 {
			return fmt.Errorf("squashfs: filename component %q exceeds 256 bytes", seg)
		}
	}
	return nil
}

func (sw *sqfsWriter) updateRootLocked(hdr vfs.EntryHeader) {
	if hdr.Mode.IsDir() {
		sw.root.mode = normalizeSqfsEntryMode(hdr, true, false)
		if !hdr.ModTime.IsZero() {
			sw.root.modTime = hdr.ModTime
		}
		sw.root.uid = max(hdr.UID, 0)
		sw.root.gid = max(hdr.GID, 0)
	}
}

func (sw *sqfsWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if ctx == nil {
		ctx = sw.ctx
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")

	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed {
		return nil, errors.New("squashfs: writer is closed")
	}
	if sw.batchActive {
		return nil, errors.New("squashfs: cannot call CreateEntry while WriteBatch is active")
	}

	if cleanPath == "" || cleanPath == "." {
		sw.updateRootLocked(hdr)
		return sqfsNoopCloser{}, nil
	}

	isDir := hdr.Mode.IsDir()
	isSym := !isDir && hdr.Mode&fs.ModeSymlink != 0
	if isDir || isSym {
		if _, err := sw.ensureNodeLocked(cleanPath, isDir, isSym, hdr); err != nil {
			return nil, err
		}
		return sqfsNoopCloser{}, nil
	}

	if sw.active {
		return nil, errors.New("squashfs: concurrent CreateEntry streams are not supported")
	}
	if err := validateSqfsPath(cleanPath); err != nil {
		return nil, err
	}
	sw.active = true
	return &sqfsEntryWriter{
		sw:         sw,
		cleanPath:  cleanPath,
		hdr:        hdr,
		forceStore: hdr.ForceStore,
	}, nil
}

type sqfsNoopCloser struct{}

func (sqfsNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (sqfsNoopCloser) Close() error                { return nil }

type sqfsBlockTask struct {
	raw   []byte
	resCh chan sqfsBlockResult
}

type sqfsBlockResult struct {
	outBuf []byte
	outLen int
	uncomp bool
	err    error
}

type sqfsBlockPipeline struct {
	ctx            context.Context
	cancel         context.CancelFunc
	taskCh         chan sqfsBlockTask
	orderedResults chan (<-chan sqfsBlockResult)
	workerWg       sync.WaitGroup
	collectorDone  chan struct{}

	errMu    sync.Mutex
	firstErr error
	closed   bool
}

func (p *sqfsBlockPipeline) getErr() error {
	p.errMu.Lock()
	err := p.firstErr
	p.errMu.Unlock()
	return err
}

func (p *sqfsBlockPipeline) setErr(err error) {
	if err == nil {
		return
	}
	p.errMu.Lock()
	if p.firstErr == nil {
		p.firstErr = err
	}
	p.errMu.Unlock()
}

func compressSqfsBlockPooled(sc *sqfsCompressor, raw []byte, forceStore bool) sqfsBlockResult {
	if forceStore || sc.level <= 0 || len(raw) == 0 {
		return sqfsBlockResult{outBuf: raw, outLen: len(raw), uncomp: true}
	}
	dst := getSqfsBlockBuf()
	out, uncomp, err := sc.compressInto(raw, forceStore, dst)
	if err != nil {
		putSqfsBlockBuf(raw)
		putSqfsBlockBuf(dst)
		return sqfsBlockResult{err: err}
	}
	if uncomp {
		putSqfsBlockBuf(dst)
		return sqfsBlockResult{outBuf: raw, outLen: len(raw), uncomp: true}
	}
	putSqfsBlockBuf(raw)
	return sqfsBlockResult{outBuf: out, outLen: len(out), uncomp: false}
}

func newSqfsBlockPipeline(
	parentCtx context.Context,
	workers int,
	compID uint16,
	level int,
	forceStore bool,
	commitFn func(stored []byte, uncomp bool) error,
) *sqfsBlockPipeline {
	runCtx, cancel := context.WithCancel(parentCtx)
	window := max(workers*2, 4)
	p := &sqfsBlockPipeline{
		ctx:            runCtx,
		cancel:         cancel,
		taskCh:         make(chan sqfsBlockTask, window),
		orderedResults: make(chan (<-chan sqfsBlockResult), window),
		collectorDone:  make(chan struct{}),
	}

	p.workerWg.Add(workers)
	for range workers {
		go func() {
			defer p.workerWg.Done()
			sc, err := acquireSqfsCompressor(compID, level)
			if err != nil {
				p.setErr(err)
				p.cancel()
				for task := range p.taskCh {
					putSqfsBlockBuf(task.raw)
					task.resCh <- sqfsBlockResult{err: err}
				}
				return
			}
			defer releaseSqfsCompressor(sc)

			for task := range p.taskCh {
				if runCtx.Err() != nil {
					putSqfsBlockBuf(task.raw)
					task.resCh <- sqfsBlockResult{err: runCtx.Err()}
					continue
				}
				task.resCh <- compressSqfsBlockPooled(sc, task.raw, forceStore)
			}
		}()
	}

	go func() {
		defer close(p.collectorDone)
		for resCh := range p.orderedResults {
			res := <-resCh
			if p.getErr() != nil {
				if res.outBuf != nil {
					putSqfsBlockBuf(res.outBuf)
				}
				continue
			}
			if res.err != nil {
				p.setErr(res.err)
				p.cancel()
				if res.outBuf != nil {
					putSqfsBlockBuf(res.outBuf)
				}
				continue
			}
			err := commitFn(res.outBuf[:res.outLen], res.uncomp)
			putSqfsBlockBuf(res.outBuf)
			if err != nil {
				p.setErr(err)
				p.cancel()
			}
		}
	}()

	return p
}

func (p *sqfsBlockPipeline) submit(raw []byte) error {
	if err := p.getErr(); err != nil {
		putSqfsBlockBuf(raw)
		return err
	}
	if err := p.ctx.Err(); err != nil {
		putSqfsBlockBuf(raw)
		return err
	}
	resCh := make(chan sqfsBlockResult, 1)
	task := sqfsBlockTask{raw: raw, resCh: resCh}
	select {
	case <-p.ctx.Done():
		putSqfsBlockBuf(raw)
		if err := p.getErr(); err != nil {
			return err
		}
		return p.ctx.Err()
	case p.taskCh <- task:
	}
	select {
	case <-p.ctx.Done():
		if err := p.getErr(); err != nil {
			return err
		}
		return p.ctx.Err()
	case p.orderedResults <- resCh:
	}
	return nil
}

func (p *sqfsBlockPipeline) finish() error {
	if !p.closed {
		p.closed = true
		close(p.taskCh)
		close(p.orderedResults)
	}
	p.workerWg.Wait()
	<-p.collectorDone
	return p.getErr()
}

type sqfsEntryWriter struct {
	sw         *sqfsWriter
	cleanPath  string
	hdr        vfs.EntryHeader
	forceStore bool
	buf        []byte
	pending    []byte
	startOff   uint64
	blockSizes []uint32
	written    uint64
	writeErr   error
	closed     bool
	pipe       *sqfsBlockPipeline
}

func (ew *sqfsEntryWriter) commitBlock(stored []byte, uncomp bool) error {
	if len(ew.blockSizes) == 0 {
		ew.startOff = ew.sw.dataPos
	}
	if _, err := ew.sw.dataSink.Write(stored); err != nil {
		return err
	}
	ew.sw.dataPos += uint64(len(stored))
	word := uint32(len(stored))
	if uncomp {
		word |= sqfsUncompDataBit
	}
	ew.blockSizes = append(ew.blockSizes, word)
	return nil
}

func (ew *sqfsEntryWriter) flushBlockSeq(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	stored, uncomp, err := ew.sw.comp.compress(raw, ew.forceStore)
	if err != nil {
		return err
	}
	return ew.commitBlock(stored, uncomp)
}

func (ew *sqfsEntryWriter) startPipeline() error {
	ew.pipe = newSqfsBlockPipeline(ew.sw.ctx, ew.sw.workers, ew.sw.compID, ew.sw.level, ew.forceStore, ew.commitBlock)
	if ew.pending != nil {
		pending := ew.pending
		ew.pending = nil
		if err := ew.pipe.submit(pending); err != nil {
			return err
		}
	}
	return nil
}

func (ew *sqfsEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("squashfs: write to closed entry")
	}
	if ew.writeErr != nil {
		return 0, ew.writeErr
	}
	if err := ew.sw.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ew.pipe != nil {
		if err := ew.pipe.getErr(); err != nil {
			ew.writeErr = err
			return 0, err
		}
	}
	if ew.pending != nil && ew.pipe == nil {
		if err := ew.startPipeline(); err != nil {
			ew.writeErr = err
			return 0, err
		}
	}
	if ew.buf == nil {
		ew.buf = getSqfsBlockBuf()[:0]
	}

	total := 0
	for len(p) > 0 {
		space := int(sqfsDefaultBlockSize) - len(ew.buf)
		take := min(space, len(p))
		ew.buf = append(ew.buf, p[:take]...)
		p = p[take:]
		total += take
		ew.written += uint64(take)
		if len(ew.buf) == int(sqfsDefaultBlockSize) {
			if ew.sw.workers <= 1 {
				if err := ew.flushBlockSeq(ew.buf); err != nil {
					ew.writeErr = err
					return total, err
				}
				ew.buf = ew.buf[:0]
			} else if ew.pipe == nil && len(p) == 0 {
				ew.pending = ew.buf
				ew.buf = nil
			} else {
				if ew.pipe == nil {
					if err := ew.startPipeline(); err != nil {
						ew.writeErr = err
						return total, err
					}
				}
				full := ew.buf
				ew.buf = nil
				if err := ew.pipe.submit(full); err != nil {
					ew.writeErr = err
					return total, err
				}
				if len(p) > 0 {
					ew.buf = getSqfsBlockBuf()[:0]
				}
			}
		}
	}
	return total, nil
}

func (ew *sqfsEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true

	var pipeErr error
	if ew.pipe != nil {
		var subErr error
		if ew.writeErr == nil && len(ew.buf) > 0 {
			tail := ew.buf
			ew.buf = nil
			subErr = ew.pipe.submit(tail)
		} else if ew.buf != nil {
			putSqfsBlockBuf(ew.buf)
			ew.buf = nil
		}
		if ew.pending != nil {
			putSqfsBlockBuf(ew.pending)
			ew.pending = nil
		}
		pipeErr = ew.pipe.finish()
		if pipeErr == nil {
			pipeErr = subErr
		}
	}

	sw := ew.sw
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.active = false
	if ew.writeErr != nil {
		if ew.buf != nil {
			putSqfsBlockBuf(ew.buf)
			ew.buf = nil
		}
		if ew.pending != nil {
			putSqfsBlockBuf(ew.pending)
			ew.pending = nil
		}
		return ew.writeErr
	}
	if sw.closed {
		if ew.buf != nil {
			putSqfsBlockBuf(ew.buf)
			ew.buf = nil
		}
		if ew.pending != nil {
			putSqfsBlockBuf(ew.pending)
			ew.pending = nil
		}
		return errors.New("squashfs: writer is closed")
	}

	if ew.pipe != nil {
		if pipeErr != nil {
			return pipeErr
		}
	} else {
		if ew.pending != nil {
			err := ew.flushBlockSeq(ew.pending)
			putSqfsBlockBuf(ew.pending)
			ew.pending = nil
			if err != nil {
				if ew.buf != nil {
					putSqfsBlockBuf(ew.buf)
					ew.buf = nil
				}
				return err
			}
		}
		if len(ew.buf) > 0 {
			err := ew.flushBlockSeq(ew.buf)
			putSqfsBlockBuf(ew.buf)
			ew.buf = nil
			if err != nil {
				return err
			}
		} else if ew.buf != nil {
			putSqfsBlockBuf(ew.buf)
			ew.buf = nil
		}
	}

	node, err := sw.ensureNodeLocked(ew.cleanPath, false, false, ew.hdr)
	if err != nil {
		return err
	}
	node.blocksStart = ew.startOff
	node.fileSize = ew.written
	node.blockSizes = ew.blockSizes
	return nil
}

func readFullOrEOF(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

// WriteBatch compresses regular file 128 KiB blocks concurrently across CPU cores
// when Concurrency > 1 and commits entries and blocks in deterministic order.
func (sw *sqfsWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = sw.ctx
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	sw.mu.Lock()
	if sw.closed {
		sw.mu.Unlock()
		return errors.New("squashfs: writer is closed")
	}
	if sw.active || sw.batchActive {
		sw.mu.Unlock()
		return errors.New("squashfs: concurrent WriteBatch or CreateEntry is not supported")
	}
	sw.batchActive = true
	sw.mu.Unlock()

	defer func() {
		sw.mu.Lock()
		sw.batchActive = false
		sw.mu.Unlock()
	}()

	if sw.workers <= 1 {
		return sw.writeBatchSequential(ctx, items, onBytes)
	}

	type batchBlockTask struct {
		raw        []byte
		forceStore bool
		resCh      chan sqfsBlockResult
	}
	type batchEntrySlot struct {
		item      vfs.BatchItem
		cleanPath string
		isRoot    bool
		isDir     bool
		isSym     bool
		metaOnly  bool
		readyCh   chan struct{}
		blocksCh  chan (<-chan sqfsBlockResult)
		singleRes sqfsBlockResult
		hasSingle bool
		rawSize   int64
		err       error
	}

	workers := sw.workers
	window := max(workers*2, 4)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	openerCh := make(chan *batchEntrySlot, window)
	orderedEntries := make(chan *batchEntrySlot, window)
	blockTaskCh := make(chan batchBlockTask, window)

	var feederWg sync.WaitGroup
	var openersWg sync.WaitGroup
	var blockWorkersWg sync.WaitGroup

	// Stage 1: feeder reads items in exact arrival order.
	feederWg.Add(1)
	go func() {
		defer feederWg.Done()
		defer close(openerCh)
		defer close(orderedEntries)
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
			cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(it.Header.Path, "\\", "/")), "/")
			if cleanPath == "" || cleanPath == "." {
				slot := &batchEntrySlot{item: it, cleanPath: cleanPath, isRoot: true, metaOnly: true}
				select {
				case <-runCtx.Done():
					return
				case orderedEntries <- slot:
				}
				continue
			}
			if err := validateSqfsPath(cleanPath); err != nil {
				slot := &batchEntrySlot{item: it, cleanPath: cleanPath, metaOnly: true, err: err}
				select {
				case <-runCtx.Done():
					return
				case orderedEntries <- slot:
				}
				return
			}
			isDir := it.Header.Mode.IsDir()
			isSym := !isDir && it.Header.Mode&fs.ModeSymlink != 0
			if isDir || isSym || it.Open == nil {
				slot := &batchEntrySlot{
					item:      it,
					cleanPath: cleanPath,
					isDir:     isDir,
					isSym:     isSym,
					metaOnly:  true,
				}
				select {
				case <-runCtx.Done():
					return
				case orderedEntries <- slot:
				}
				continue
			}

			slot := &batchEntrySlot{
				item:      it,
				cleanPath: cleanPath,
				readyCh:   make(chan struct{}),
			}
			select {
			case <-runCtx.Done():
				return
			case openerCh <- slot:
			}
			select {
			case <-runCtx.Done():
				return
			case orderedEntries <- slot:
			}
		}
	}()

	// Stage 2: openers read files into 128 KiB blocks (compressing <= 128 KiB single-block files inline).
	openersWg.Add(workers)
	for range workers {
		go func() {
			defer openersWg.Done()
			sc, scErr := acquireSqfsCompressor(sw.compID, sw.level)
			if scErr != nil {
				cancel()
				for slot := range openerCh {
					slot.err = scErr
					close(slot.readyCh)
				}
				return
			}
			defer releaseSqfsCompressor(sc)

			for slot := range openerCh {
				if runCtx.Err() != nil {
					slot.err = runCtx.Err()
					close(slot.readyCh)
					continue
				}
				rc, oErr := slot.item.Open(runCtx)
				if oErr != nil {
					slot.err = oErr
					close(slot.readyCh)
					cancel()
					continue
				}

				buf0 := getSqfsBlockBuf()[:int(sqfsDefaultBlockSize)]
				n0, rErr := readFullOrEOF(rc, buf0)
				if rErr != nil {
					_ = rc.Close()
					putSqfsBlockBuf(buf0)
					slot.err = rErr
					close(slot.readyCh)
					cancel()
					continue
				}
				if n0 == 0 {
					_ = rc.Close()
					putSqfsBlockBuf(buf0)
					slot.rawSize = 0
					close(slot.readyCh)
					continue
				}
				if n0 < int(sqfsDefaultBlockSize) {
					_ = rc.Close()
					slot.rawSize = int64(n0)
					slot.hasSingle = true
					slot.singleRes = compressSqfsBlockPooled(sc, buf0[:n0], slot.item.Header.ForceStore)
					close(slot.readyCh)
					continue
				}

				buf1 := getSqfsBlockBuf()[:int(sqfsDefaultBlockSize)]
				n1, rErr1 := readFullOrEOF(rc, buf1)
				if rErr1 != nil {
					_ = rc.Close()
					putSqfsBlockBuf(buf0)
					putSqfsBlockBuf(buf1)
					slot.err = rErr1
					close(slot.readyCh)
					cancel()
					continue
				}
				if n1 == 0 {
					_ = rc.Close()
					putSqfsBlockBuf(buf1)
					slot.rawSize = int64(n0)
					slot.hasSingle = true
					slot.singleRes = compressSqfsBlockPooled(sc, buf0[:n0], slot.item.Header.ForceStore)
					close(slot.readyCh)
					continue
				}

				// Multi-block file: stream 128 KiB blocks across blockWorkers.
				slot.blocksCh = make(chan (<-chan sqfsBlockResult), window)
				close(slot.readyCh)

				var rawTotal int64
				submitRaw := func(raw []byte) bool {
					rawTotal += int64(len(raw))
					resCh := make(chan sqfsBlockResult, 1)
					task := batchBlockTask{
						raw:        raw,
						forceStore: slot.item.Header.ForceStore,
						resCh:      resCh,
					}
					select {
					case <-runCtx.Done():
						putSqfsBlockBuf(raw)
						slot.err = runCtx.Err()
						return false
					case blockTaskCh <- task:
					}
					select {
					case <-runCtx.Done():
						slot.err = runCtx.Err()
						return false
					case slot.blocksCh <- resCh:
					}
					return true
				}

				if !submitRaw(buf0[:n0]) {
					putSqfsBlockBuf(buf1)
					_ = rc.Close()
					slot.rawSize = rawTotal
					close(slot.blocksCh)
					continue
				}
				if !submitRaw(buf1[:n1]) {
					_ = rc.Close()
					slot.rawSize = rawTotal
					close(slot.blocksCh)
					continue
				}
				if n1 == int(sqfsDefaultBlockSize) {
					for {
						buf := getSqfsBlockBuf()[:int(sqfsDefaultBlockSize)]
						n, err := readFullOrEOF(rc, buf)
						if err != nil {
							putSqfsBlockBuf(buf)
							slot.err = err
							cancel()
							break
						}
						if n == 0 {
							putSqfsBlockBuf(buf)
							break
						}
						if !submitRaw(buf[:n]) {
							break
						}
						if n < int(sqfsDefaultBlockSize) {
							break
						}
					}
				}
				_ = rc.Close()
				slot.rawSize = rawTotal
				close(slot.blocksCh)
			}
		}()
	}

	// Stage 3: blockWorkers compress multi-block 128 KiB chunks in parallel.
	blockWorkersWg.Add(workers)
	for range workers {
		go func() {
			defer blockWorkersWg.Done()
			sc, scErr := acquireSqfsCompressor(sw.compID, sw.level)
			if scErr != nil {
				cancel()
				for task := range blockTaskCh {
					putSqfsBlockBuf(task.raw)
					task.resCh <- sqfsBlockResult{err: scErr}
				}
				return
			}
			defer releaseSqfsCompressor(sc)

			for task := range blockTaskCh {
				if runCtx.Err() != nil {
					putSqfsBlockBuf(task.raw)
					task.resCh <- sqfsBlockResult{err: runCtx.Err()}
					continue
				}
				task.resCh <- compressSqfsBlockPooled(sc, task.raw, task.forceStore)
			}
		}()
	}

	go func() {
		openersWg.Wait()
		close(blockTaskCh)
	}()

	// Stage 4: committer writes blocks and registers nodes in strict deterministic order.
	var commitErr error
	var brokenSlot *batchEntrySlot

	for slot := range orderedEntries {
		if slot.metaOnly {
			if slot.err != nil {
				commitErr = slot.err
				cancel()
				break
			}
			sw.mu.Lock()
			if slot.isRoot {
				sw.updateRootLocked(slot.item.Header)
			} else {
				_, nErr := sw.ensureNodeLocked(slot.cleanPath, slot.isDir, slot.isSym, slot.item.Header)
				if nErr != nil {
					commitErr = nErr
				}
			}
			sw.mu.Unlock()
			if commitErr != nil {
				cancel()
				break
			}
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}

		<-slot.readyCh
		if slot.blocksCh == nil && slot.err != nil {
			if slot.hasSingle && slot.singleRes.outBuf != nil {
				putSqfsBlockBuf(slot.singleRes.outBuf)
			}
			commitErr = slot.err
			cancel()
			break
		}

		var (
			startOff   uint64
			blockSizes []uint32
			compTotal  int64
		)

		writeCommittedBlock := func(stored []byte, uncomp bool) error {
			if len(blockSizes) == 0 {
				startOff = sw.dataPos
			}
			if _, wErr := sw.dataSink.Write(stored); wErr != nil {
				return wErr
			}
			sw.dataPos += uint64(len(stored))
			compTotal += int64(len(stored))
			word := uint32(len(stored))
			if uncomp {
				word |= sqfsUncompDataBit
			}
			blockSizes = append(blockSizes, word)
			return nil
		}

		if slot.blocksCh == nil {
			if slot.hasSingle {
				res := slot.singleRes
				if res.err != nil {
					if res.outBuf != nil {
						putSqfsBlockBuf(res.outBuf)
					}
					commitErr = res.err
					cancel()
					break
				}
				wErr := writeCommittedBlock(res.outBuf[:res.outLen], res.uncomp)
				putSqfsBlockBuf(res.outBuf)
				if wErr != nil {
					commitErr = wErr
					cancel()
					break
				}
			}
		} else {
			for resCh := range slot.blocksCh {
				res := <-resCh
				if commitErr != nil {
					if res.outBuf != nil {
						putSqfsBlockBuf(res.outBuf)
					}
					continue
				}
				if res.err != nil {
					if res.outBuf != nil {
						putSqfsBlockBuf(res.outBuf)
					}
					commitErr = res.err
					cancel()
					continue
				}
				wErr := writeCommittedBlock(res.outBuf[:res.outLen], res.uncomp)
				putSqfsBlockBuf(res.outBuf)
				if wErr != nil {
					commitErr = wErr
					cancel()
				}
			}
			if commitErr == nil && slot.err != nil {
				commitErr = slot.err
				cancel()
			}
			if commitErr != nil {
				brokenSlot = slot
				break
			}
		}

		sw.mu.Lock()
		node, nErr := sw.ensureNodeLocked(slot.cleanPath, false, false, slot.item.Header)
		if nErr == nil {
			node.blocksStart = startOff
			node.fileSize = uint64(slot.rawSize)
			node.blockSizes = blockSizes
		}
		sw.mu.Unlock()
		if nErr != nil {
			commitErr = nErr
			cancel()
			break
		}
		if onBytes != nil {
			onBytes(slot.rawSize, compTotal)
		}
	}

	cancel()
	feederWg.Wait()
	openersWg.Wait()
	blockWorkersWg.Wait()

	cleanupSlot := func(s *batchEntrySlot) {
		if s == nil || s.metaOnly {
			return
		}
		<-s.readyCh
		if s.hasSingle && s.singleRes.outBuf != nil {
			putSqfsBlockBuf(s.singleRes.outBuf)
			s.singleRes.outBuf = nil
		}
		if s.blocksCh != nil {
			for resCh := range s.blocksCh {
				select {
				case res := <-resCh:
					if res.outBuf != nil {
						putSqfsBlockBuf(res.outBuf)
					}
				default:
				}
			}
		}
	}
	cleanupSlot(brokenSlot)
	for slot := range orderedEntries {
		cleanupSlot(slot)
	}

	return commitErr
}

func (sw *sqfsWriter) writeBatchSequential(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	buf := getSqfsBlockBuf()[:int(sqfsDefaultBlockSize)]
	defer putSqfsBlockBuf(buf)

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

		cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(it.Header.Path, "\\", "/")), "/")
		if cleanPath == "" || cleanPath == "." {
			sw.mu.Lock()
			sw.updateRootLocked(it.Header)
			sw.mu.Unlock()
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}
		if err := validateSqfsPath(cleanPath); err != nil {
			return err
		}

		isDir := it.Header.Mode.IsDir()
		isSym := !isDir && it.Header.Mode&fs.ModeSymlink != 0
		if isDir || isSym || it.Open == nil {
			sw.mu.Lock()
			_, err := sw.ensureNodeLocked(cleanPath, isDir, isSym, it.Header)
			sw.mu.Unlock()
			if err != nil {
				return err
			}
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}

		rc, err := it.Open(ctx)
		if err != nil {
			return err
		}
		var (
			startOff   uint64
			blockSizes []uint32
			rawTotal   int64
			compTotal  int64
		)
		for {
			if err := ctx.Err(); err != nil {
				_ = rc.Close()
				return err
			}
			n, rErr := readFullOrEOF(rc, buf)
			if rErr != nil {
				_ = rc.Close()
				return rErr
			}
			if n == 0 {
				break
			}
			rawTotal += int64(n)
			stored, uncomp, cErr := sw.comp.compress(buf[:n], it.Header.ForceStore)
			if cErr != nil {
				_ = rc.Close()
				return cErr
			}
			if len(blockSizes) == 0 {
				startOff = sw.dataPos
			}
			if _, wErr := sw.dataSink.Write(stored); wErr != nil {
				_ = rc.Close()
				return wErr
			}
			sw.dataPos += uint64(len(stored))
			compTotal += int64(len(stored))
			word := uint32(len(stored))
			if uncomp {
				word |= sqfsUncompDataBit
			}
			blockSizes = append(blockSizes, word)
			if n < int(sqfsDefaultBlockSize) {
				break
			}
		}
		_ = rc.Close()

		sw.mu.Lock()
		node, nErr := sw.ensureNodeLocked(cleanPath, false, false, it.Header)
		if nErr == nil {
			node.blocksStart = startOff
			node.fileSize = uint64(rawTotal)
			node.blockSizes = blockSizes
		}
		sw.mu.Unlock()
		if nErr != nil {
			return nErr
		}
		if onBytes != nil {
			onBytes(rawTotal, compTotal)
		}
	}
}

type sqfsIDTable struct {
	ids   []uint32
	index map[uint32]uint16
}

func newSqfsIDTable() *sqfsIDTable {
	return &sqfsIDTable{
		index: make(map[uint32]uint16),
	}
}

func (t *sqfsIDTable) intern(id int) uint16 {
	u := uint32(max(id, 0))
	if idx, ok := t.index[u]; ok {
		return idx
	}
	if len(t.ids) >= 65535 {
		return 0
	}
	idx := uint16(len(t.ids))
	t.ids = append(t.ids, u)
	t.index[u] = idx
	return idx
}

func (sw *sqfsWriter) Close() error {
	sw.mu.Lock()
	if sw.closed {
		sw.mu.Unlock()
		return nil
	}
	if sw.active || sw.batchActive {
		sw.mu.Unlock()
		return errors.New("squashfs: cannot close archive while entry stream is still open")
	}
	sw.closed = true
	sw.mu.Unlock()

	defer func() {
		releaseSqfsCompressor(sw.comp)
		sw.comp = nil
		if sw.spool != nil {
			sw.spool.cleanup()
		}
	}()

	// 1. Sort all directories ASCIIbetically and assign BFS 1-based inode numbers + deduplicate UIDs/GIDs.
	idTab := newSqfsIDTable()
	var allNodes []*sqfsNode
	queue := []*sqfsNode{sw.root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		n.ino = uint32(len(allNodes) + 1)
		allNodes = append(allNodes, n)
		idTab.intern(n.uid)
		idTab.intern(n.gid)
		if n.isDir {
			slices.Sort(n.order)
			for _, name := range n.order {
				queue = append(queue, n.children[name])
			}
		}
	}

	inodeMW := &sqfsMetaWriter{comp: sw.comp}
	dirMW := &sqfsMetaWriter{comp: sw.comp}

	writeCommonInode := func(buf []byte, iType uint16, n *sqfsNode) {
		binary.LittleEndian.PutUint16(buf[0:2], iType)
		binary.LittleEndian.PutUint16(buf[2:4], encodeSqfsPOSIXMode(n.mode))
		binary.LittleEndian.PutUint16(buf[4:6], idTab.intern(n.uid))
		binary.LittleEndian.PutUint16(buf[6:8], idTab.intern(n.gid))
		binary.LittleEndian.PutUint32(buf[8:12], encodeSqfsUnixTime(n.modTime))
		binary.LittleEndian.PutUint32(buf[12:16], n.ino)
	}

	var dirBuf bytes.Buffer
	var bsScratch []byte
	var emitNode func(n *sqfsNode, parentIno uint32) error
	emitNode = func(n *sqfsNode, parentIno uint32) error {
		switch {
		case n.isDir:
			for _, name := range n.order {
				if err := emitNode(n.children[name], n.ino); err != nil {
					return err
				}
			}

			var dirStartBlk uint32
			var dirBlkOff uint16
			var dirPayloadBytes uint32

			if len(n.order) > 0 {
				dirStartBlk, dirBlkOff = dirMW.pos()
				dirBuf.Reset()
				i := 0
				for i < len(n.order) {
					first := n.children[n.order[i]]
					runBlk := first.inodeBlkRel
					refIno := first.ino
					j := i + 1
					for j < len(n.order) && j-i < 256 {
						cand := n.children[n.order[j]]
						if cand.inodeBlkRel != runBlk {
							break
						}
						delta := int64(cand.ino) - int64(refIno)
						if delta < -32768 || delta > 32767 {
							break
						}
						j++
					}

					var dh [12]byte
					binary.LittleEndian.PutUint32(dh[0:4], uint32(j-i-1))
					binary.LittleEndian.PutUint32(dh[4:8], runBlk)
					binary.LittleEndian.PutUint32(dh[8:12], refIno)
					dirBuf.Write(dh[:])

					for k := i; k < j; k++ {
						ch := n.children[n.order[k]]
						var typ uint16 = inodeBasicFile
						if ch.isDir {
							typ = inodeBasicDir
						} else if ch.isSym {
							typ = inodeBasicSym
						}
						var de [8]byte
						binary.LittleEndian.PutUint16(de[0:2], ch.inodeByteOff)
						binary.LittleEndian.PutUint16(de[2:4], uint16(int16(int64(ch.ino)-int64(refIno))))
						binary.LittleEndian.PutUint16(de[4:6], typ)
						binary.LittleEndian.PutUint16(de[6:8], uint16(len(ch.name)-1))
						dirBuf.Write(de[:])
						dirBuf.WriteString(ch.name)
					}
					i = j
				}
				dirPayloadBytes = uint32(dirBuf.Len())
				if err := dirMW.write(dirBuf.Bytes()); err != nil {
					return err
				}
			}

			n.inodeBlkRel, n.inodeByteOff = inodeMW.pos()
			dirFileSize := dirPayloadBytes + 3
			nlink := uint32(2 + len(n.order))
			if dirFileSize <= 0xffff {
				var raw [32]byte
				writeCommonInode(raw[0:16], inodeBasicDir, n)
				binary.LittleEndian.PutUint32(raw[16:20], dirStartBlk)
				binary.LittleEndian.PutUint32(raw[20:24], nlink)
				binary.LittleEndian.PutUint16(raw[24:26], uint16(dirFileSize))
				binary.LittleEndian.PutUint16(raw[26:28], dirBlkOff)
				binary.LittleEndian.PutUint32(raw[28:32], parentIno)
				return inodeMW.write(raw[:])
			}
			var raw [40]byte
			writeCommonInode(raw[0:16], inodeExtDir, n)
			binary.LittleEndian.PutUint32(raw[16:20], nlink)
			binary.LittleEndian.PutUint32(raw[20:24], dirFileSize)
			binary.LittleEndian.PutUint32(raw[24:28], dirStartBlk)
			binary.LittleEndian.PutUint32(raw[28:32], parentIno)
			binary.LittleEndian.PutUint16(raw[32:34], 0) // index_count
			binary.LittleEndian.PutUint16(raw[34:36], dirBlkOff)
			binary.LittleEndian.PutUint32(raw[36:40], invalidFrag) // xattr_index
			return inodeMW.write(raw[:])

		case n.isSym:
			n.inodeBlkRel, n.inodeByteOff = inodeMW.pos()
			var raw [24]byte
			writeCommonInode(raw[0:16], inodeBasicSym, n)
			binary.LittleEndian.PutUint32(raw[16:20], 1)
			binary.LittleEndian.PutUint32(raw[20:24], uint32(len(n.linkTarget)))
			if err := inodeMW.write(raw[:]); err != nil {
				return err
			}
			return inodeMW.write([]byte(n.linkTarget))

		default:
			n.inodeBlkRel, n.inodeByteOff = inodeMW.pos()
			if n.blocksStart <= 0xffffffff && n.fileSize <= 0xffffffff {
				var raw [32]byte
				writeCommonInode(raw[0:16], inodeBasicFile, n)
				binary.LittleEndian.PutUint32(raw[16:20], uint32(n.blocksStart))
				binary.LittleEndian.PutUint32(raw[20:24], invalidFrag)
				binary.LittleEndian.PutUint32(raw[24:28], 0)
				binary.LittleEndian.PutUint32(raw[28:32], uint32(n.fileSize))
				if err := inodeMW.write(raw[:]); err != nil {
					return err
				}
			} else {
				var raw [56]byte
				writeCommonInode(raw[0:16], inodeExtFile, n)
				binary.LittleEndian.PutUint64(raw[16:24], n.blocksStart)
				binary.LittleEndian.PutUint64(raw[24:32], n.fileSize)
				binary.LittleEndian.PutUint64(raw[32:40], 0) // sparse
				binary.LittleEndian.PutUint32(raw[40:44], 1) // nlink
				binary.LittleEndian.PutUint32(raw[44:48], invalidFrag)
				binary.LittleEndian.PutUint32(raw[48:52], 0)
				binary.LittleEndian.PutUint32(raw[52:56], invalidFrag) // xattr_index
				if err := inodeMW.write(raw[:]); err != nil {
					return err
				}
			}
			if len(n.blockSizes) > 0 {
				need := len(n.blockSizes) * 4
				if cap(bsScratch) < need {
					bsScratch = make([]byte, need)
				}
				bs := bsScratch[:need]
				for i, w := range n.blockSizes {
					binary.LittleEndian.PutUint32(bs[i*4:(i+1)*4], w)
				}
				return inodeMW.write(bs)
			}
			return nil
		}
	}

	if err := emitNode(sw.root, 0); err != nil {
		return err
	}
	if err := inodeMW.flushBlock(); err != nil {
		return err
	}
	if err := dirMW.flushBlock(); err != nil {
		return err
	}

	// Build ID table metadata blocks.
	idMW := &sqfsMetaWriter{comp: sw.comp}
	idRaw := make([]byte, len(idTab.ids)*4)
	for i, id := range idTab.ids {
		binary.LittleEndian.PutUint32(idRaw[i*4:(i+1)*4], id)
	}
	if err := idMW.write(idRaw); err != nil {
		return err
	}
	if err := idMW.flushBlock(); err != nil {
		return err
	}

	inodeTableStart := sw.dataPos
	dirTableStart := inodeTableStart + uint64(inodeMW.buf.Len())
	idMetaStart := dirTableStart + uint64(dirMW.buf.Len())
	idTableStart := idMetaStart + uint64(idMW.buf.Len())
	bytesUsed := idTableStart + uint64(len(idMW.blockOffs)*8)

	idPtrs := make([]byte, len(idMW.blockOffs)*8)
	for i, rel := range idMW.blockOffs {
		binary.LittleEndian.PutUint64(idPtrs[i*8:(i+1)*8], idMetaStart+uint64(rel))
	}

	flags := sqfsFlagNoFrags | sqfsFlagNoXattrs
	if sw.level == 0 {
		flags |= sqfsFlagUncompInodes | sqfsFlagUncompData | sqfsFlagUncompFrags | sqfsFlagUncompIDs
	}
	if sw.compID == compLZ4 {
		flags |= sqfsFlagCompOpts
	}

	rootRef := (uint64(sw.root.inodeBlkRel) << 16) | uint64(sw.root.inodeByteOff)

	var sb [sqfsSuperblockLen]byte
	binary.LittleEndian.PutUint32(sb[0:4], sqfsMagicLE)
	binary.LittleEndian.PutUint32(sb[4:8], uint32(len(allNodes)))
	binary.LittleEndian.PutUint32(sb[8:12], encodeSqfsUnixTime(sw.now))
	binary.LittleEndian.PutUint32(sb[12:16], sqfsDefaultBlockSize)
	binary.LittleEndian.PutUint32(sb[16:20], 0)
	binary.LittleEndian.PutUint16(sb[20:22], sw.compID)
	binary.LittleEndian.PutUint16(sb[22:24], sqfsBlockLog)
	binary.LittleEndian.PutUint16(sb[24:26], flags)
	binary.LittleEndian.PutUint16(sb[26:28], uint16(len(idTab.ids)))
	binary.LittleEndian.PutUint16(sb[28:30], 4)
	binary.LittleEndian.PutUint16(sb[30:32], 0)
	binary.LittleEndian.PutUint64(sb[32:40], rootRef)
	binary.LittleEndian.PutUint64(sb[40:48], bytesUsed)
	binary.LittleEndian.PutUint64(sb[48:56], idTableStart)
	binary.LittleEndian.PutUint64(sb[56:64], ^uint64(0))
	binary.LittleEndian.PutUint64(sb[64:72], inodeTableStart)
	binary.LittleEndian.PutUint64(sb[72:80], dirTableStart)
	binary.LittleEndian.PutUint64(sb[80:88], ^uint64(0))
	binary.LittleEndian.PutUint64(sb[88:96], ^uint64(0))

	var lz4Opts [sqfsLZ4CompOptsLen]byte
	if sw.compID == compLZ4 {
		binary.LittleEndian.PutUint16(lz4Opts[0:2], uint16(8)|sqfsUncompMetaBit)
		binary.LittleEndian.PutUint32(lz4Opts[2:6], 1) // LZ4_LEGACY / v1
		if sw.level > 3 {
			binary.LittleEndian.PutUint32(lz4Opts[6:10], 1) // LZ4_HC
		}
	}

	tailPad := int((sqfsTailAlign - int64(bytesUsed%uint64(sqfsTailAlign))) % sqfsTailAlign)
	var zeroPad [sqfsTailAlign]byte

	if sw.seekOut != nil {
		if _, err := sw.seekOut.Write(inodeMW.buf.Bytes()); err != nil {
			return err
		}
		if _, err := sw.seekOut.Write(dirMW.buf.Bytes()); err != nil {
			return err
		}
		if _, err := sw.seekOut.Write(idMW.buf.Bytes()); err != nil {
			return err
		}
		if _, err := sw.seekOut.Write(idPtrs); err != nil {
			return err
		}
		if tailPad > 0 {
			if _, err := sw.seekOut.Write(zeroPad[:tailPad]); err != nil {
				return err
			}
		}
		endPos, err := sw.seekOut.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		if _, err := sw.seekOut.Seek(sw.seekBase, io.SeekStart); err != nil {
			return err
		}
		if _, err := sw.seekOut.Write(sb[:]); err != nil {
			return err
		}
		if sw.compID == compLZ4 {
			if _, err := sw.seekOut.Write(lz4Opts[:]); err != nil {
				return err
			}
		}
		_, err = sw.seekOut.Seek(endPos, io.SeekStart)
		return err
	}

	if _, err := sw.rawOut.Write(sb[:]); err != nil {
		return err
	}
	if sw.compID == compLZ4 {
		if _, err := sw.rawOut.Write(lz4Opts[:]); err != nil {
			return err
		}
	}
	if err := sw.spool.copyTo(sw.rawOut); err != nil {
		return err
	}
	if _, err := sw.rawOut.Write(inodeMW.buf.Bytes()); err != nil {
		return err
	}
	if _, err := sw.rawOut.Write(dirMW.buf.Bytes()); err != nil {
		return err
	}
	if _, err := sw.rawOut.Write(idMW.buf.Bytes()); err != nil {
		return err
	}
	if _, err := sw.rawOut.Write(idPtrs); err != nil {
		return err
	}
	if tailPad > 0 {
		if _, err := sw.rawOut.Write(zeroPad[:tailPad]); err != nil {
			return err
		}
	}
	return nil
}
