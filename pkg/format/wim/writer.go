// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wim

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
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
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const wimHybridLimit = 16 << 20

var (
	wimSpoolPool = sync.Pool{
		New: func() any {
			return &wimSpool{}
		},
	}
	wimEntryBufPool = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}
	wimChunkResPool = sync.Pool{
		New: func() any {
			b := new(bytes.Buffer)
			b.Grow(36 << 10)
			return b
		},
	}
)

func getWIMSpool() *wimSpool {
	s := wimSpoolPool.Get().(*wimSpool)
	s.mem.Reset()
	s.tmp = nil
	s.spilled = false
	s.n = 0
	return s
}

func putWIMSpool(s *wimSpool) {
	if s == nil {
		return
	}
	s.cleanup()
	if s.mem.Cap() <= wimHybridLimit {
		wimSpoolPool.Put(s)
	}
}

func getWIMEntryBuf() *bytes.Buffer {
	b := wimEntryBufPool.Get().(*bytes.Buffer)
	b.Reset()
	return b
}

func putWIMEntryBuf(b *bytes.Buffer) {
	if b == nil {
		return
	}
	b.Reset()
	if b.Cap() <= (8 << 20) {
		wimEntryBufPool.Put(b)
	}
}

func getWIMChunkRes() *bytes.Buffer {
	b := wimChunkResPool.Get().(*bytes.Buffer)
	b.Reset()
	return b
}

func putWIMChunkRes(b *bytes.Buffer) {
	if b == nil {
		return
	}
	b.Reset()
	if b.Cap() <= (128 << 10) {
		wimChunkResPool.Put(b)
	}
}

type wimSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	n       int64
}

func (s *wimSpool) Write(p []byte) (int, error) {
	if !s.spilled && s.mem.Len()+len(p) > wimHybridLimit {
		f, err := os.CreateTemp("", "packvector-wim-*.spool")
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
	s.n += int64(n)
	return n, err
}

func (s *wimSpool) copyTo(dst io.Writer) error {
	if !s.spilled {
		_, err := dst.Write(s.mem.Bytes())
		return err
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	buf := vfs.GetLargeBuf()
	_, err := io.CopyBuffer(dst, s.tmp, buf)
	vfs.PutLargeBuf(buf)
	return err
}

func (s *wimSpool) cleanup() {
	s.mem.Reset()
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type wimWriterNode struct {
	name     string
	isDir    bool
	modTime  time.Time
	mode     fs.FileMode
	hash     [20]byte
	children map[string]*wimWriterNode
	order    []string
}

type wimWriter struct {
	ctx         context.Context
	rawOut      io.Writer
	seekOut     io.WriteSeeker
	seekBase    int64
	spool       *wimSpool
	dataSink    io.Writer
	offsetPos   int64
	compress    bool
	concurrency int
	chunkSize   int
	flags       uint32
	comment     string
	guid        [16]byte
	root        *wimWriterNode
	resEntries  []wimResEntry
	byHash      map[[20]byte]int
	mu          sync.Mutex
	closed      bool
	batchActive bool
}

var _ vfs.BatchArchiveWriter = (*wimWriter)(nil)

func newWIMWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (*wimWriter, error) {
	if w == nil {
		return nil, errors.New("wim: output writer is nil")
	}
	compress := opts.Level != 0 && !strings.EqualFold(opts.CodecID, "store") && !strings.EqualFold(opts.CodecID, "none")
	flags := uint32(wimFlagReadOnly)
	if compress {
		flags |= wimFlagCompress | wimFlagXPRESS
	}

	var guid [16]byte
	_, _ = io.ReadFull(rand.Reader, guid[:])

	ww := &wimWriter{
		ctx:         ctx,
		rawOut:      w,
		compress:    compress,
		concurrency: opts.Concurrency,
		chunkSize:   int(wimDefaultChunk),
		flags:       flags,
		guid:        guid,
		root: &wimWriterNode{
			isDir:    true,
			children: make(map[string]*wimWriterNode),
		},
		byHash: make(map[[20]byte]int),
	}

	if ws, ok := w.(io.WriteSeeker); ok {
		base, err := ws.Seek(0, io.SeekCurrent)
		if err == nil {
			var placeholder [wimHeaderSize]byte
			if _, wErr := ws.Write(placeholder[:]); wErr != nil {
				return nil, wErr
			}
			ww.seekOut = ws
			ww.seekBase = base
			ww.dataSink = ws
			ww.offsetPos = wimHeaderSize
			return ww, nil
		}
	}

	ww.spool = getWIMSpool()
	ww.dataSink = ww.spool
	ww.offsetPos = wimHeaderSize
	return ww, nil
}

func (ww *wimWriter) SetComment(comment string) error {
	ww.mu.Lock()
	ww.comment = comment
	ww.mu.Unlock()
	return nil
}

func (ww *wimWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) *wimWriterNode {
	parts := strings.Split(cleanPath, "/")
	cur := ww.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			node = &wimWriterNode{
				name:     seg,
				isDir:    !last || isDir,
				children: make(map[string]*wimWriterNode),
			}
			if !last {
				node.mode = fs.ModeDir | 0o755
				node.modTime = hdr.ModTime
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		}
		if last {
			node.isDir = isDir
			node.mode = hdr.Mode
			node.modTime = hdr.ModTime
		}
		cur = node
	}
	return cur
}

func (ww *wimWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return wimNoopCloser{}, nil
	}

	ww.mu.Lock()
	if ww.closed {
		ww.mu.Unlock()
		return nil, errors.New("wim: writer is closed")
	}
	if ww.batchActive {
		ww.mu.Unlock()
		return nil, errors.New("wim: concurrent WriteBatch and CreateEntry streams are not supported")
	}
	if hdr.Mode.IsDir() {
		ww.ensureNodeLocked(cleanPath, true, hdr)
		ww.mu.Unlock()
		return wimNoopCloser{}, nil
	}
	ww.mu.Unlock()

	rawBuf := getWIMEntryBuf()
	if hdr.UncompressedSize > 0 {
		rawBuf.Grow(int(min(hdr.UncompressedSize, 8<<20)))
	}
	ew := &wimEntryWriter{
		ww:        ww,
		cleanPath: cleanPath,
		hdr:       hdr,
		rawBuf:    rawBuf,
	}
	return ew, nil
}

type wimNoopCloser struct{}

func (wimNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (wimNoopCloser) Close() error                { return nil }

type wimEntryWriter struct {
	ww        *wimWriter
	cleanPath string
	hdr       vfs.EntryHeader
	sha       hash.Hash
	rawBuf    *bytes.Buffer
	tmpSpool  *os.File
	spilled   bool
	rawSize   int64
	closed    bool
}

func (ew *wimEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("wim: write to closed entry")
	}
	if len(p) == 0 {
		return 0, nil
	}
	ew.rawSize += int64(len(p))
	if !ew.spilled && ew.rawBuf.Len()+len(p) > (8<<20) {
		f, err := os.CreateTemp("", "packvector-wim-entry-*.tmp")
		if err != nil {
			return 0, err
		}
		ew.sha = sha1.New()
		if ew.rawBuf.Len() > 0 {
			b := ew.rawBuf.Bytes()
			_, _ = ew.sha.Write(b)
			if _, err := f.Write(b); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			putWIMEntryBuf(ew.rawBuf)
			ew.rawBuf = nil
		}
		ew.tmpSpool = f
		ew.spilled = true
	}
	if ew.spilled {
		_, _ = ew.sha.Write(p)
		return ew.tmpSpool.Write(p)
	}
	return ew.rawBuf.Write(p)
}

func (ew *wimEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	if ew.tmpSpool != nil {
		defer func() {
			name := ew.tmpSpool.Name()
			_ = ew.tmpSpool.Close()
			_ = os.Remove(name)
		}()
	} else if ew.rawBuf != nil {
		defer func() {
			putWIMEntryBuf(ew.rawBuf)
			ew.rawBuf = nil
		}()
	}

	var digest [20]byte
	if ew.rawSize > 0 {
		if ew.spilled {
			copy(digest[:], ew.sha.Sum(nil))
		} else {
			digest = sha1.Sum(ew.rawBuf.Bytes())
		}
	}

	ew.ww.mu.Lock()
	defer ew.ww.mu.Unlock()
	if ew.ww.closed {
		return errors.New("wim: writer is closed")
	}
	node := ew.ww.ensureNodeLocked(ew.cleanPath, false, ew.hdr)
	node.hash = digest

	if ew.rawSize == 0 {
		return nil
	}
	if idx, exists := ew.ww.byHash[digest]; exists {
		ew.ww.resEntries[idx].refCount++
		return nil
	}

	var (
		short wimResShort
		err   error
	)
	if !ew.spilled {
		short, err = ew.ww.writeResourceBytes(ew.rawBuf.Bytes(), 0)
	} else {
		if _, err = ew.tmpSpool.Seek(0, io.SeekStart); err != nil {
			return err
		}
		short, err = ew.ww.writeResourceFromReader(ew.tmpSpool, ew.rawSize, 0)
	}
	if err != nil {
		return err
	}
	idx := len(ew.ww.resEntries)
	ew.ww.resEntries = append(ew.ww.resEntries, wimResEntry{
		short:    short,
		partNum:  1,
		refCount: 1,
		hash:     digest,
	})
	ew.ww.byHash[digest] = idx
	return nil
}

type wimBatchSlot struct {
	skip      bool
	isDir     bool
	cleanPath string
	hdr       vfs.EntryHeader
	digest    [20]byte
	raw       *wimSpool
	comp      *wimSpool
	resFlags  byte
	origSize  int64
	err       error
}

func (ww *wimWriter) encodeBatchItem(ctx context.Context, it vfs.BatchItem) wimBatchSlot {
	if err := ctx.Err(); err != nil {
		return wimBatchSlot{err: err}
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(it.Header.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return wimBatchSlot{skip: true}
	}
	if it.Header.Mode.IsDir() {
		return wimBatchSlot{
			isDir:     true,
			cleanPath: cleanPath,
			hdr:       it.Header,
		}
	}

	raw := getWIMSpool()
	var sha hash.Hash
	if it.Open != nil {
		rc, err := it.Open(ctx)
		if err != nil {
			putWIMSpool(raw)
			return wimBatchSlot{err: err}
		}
		if it.Header.UncompressedSize > 0 {
			raw.mem.Grow(int(min(it.Header.UncompressedSize, int64(wimHybridLimit))))
		}
		large := it.Header.UncompressedSize >= (256 << 10)
		var buf []byte
		if large {
			buf = vfs.GetLargeBuf()
		} else {
			buf = vfs.GetSmallBuf()
		}
		var readErr error
		for {
			if ctx.Err() != nil {
				readErr = ctx.Err()
				break
			}
			n, rErr := rc.Read(buf)
			if n > 0 {
				if raw.spilled && sha == nil {
					sha = sha1.New()
					if raw.mem.Len() > 0 {
						_, _ = sha.Write(raw.mem.Bytes())
					}
				}
				if _, wErr := raw.Write(buf[:n]); wErr != nil {
					readErr = wErr
					break
				}
				if raw.spilled && sha != nil {
					_, _ = sha.Write(buf[:n])
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				readErr = rErr
				break
			}
		}
		if large {
			vfs.PutLargeBuf(buf)
		} else {
			vfs.PutSmallBuf(buf)
		}
		_ = rc.Close()
		if readErr != nil {
			putWIMSpool(raw)
			return wimBatchSlot{err: readErr}
		}
	}

	origSize := raw.n
	var digest [20]byte
	if origSize > 0 {
		if raw.spilled {
			if sha == nil {
				// Unexpected spilled path without incremental sha: hash sequentially.
				sha = sha1.New()
				_, _ = raw.tmp.Seek(0, io.SeekStart)
				buf := vfs.GetLargeBuf()
				_, _ = io.CopyBuffer(sha, raw.tmp, buf)
				vfs.PutLargeBuf(buf)
			}
			copy(digest[:], sha.Sum(nil))
		} else {
			digest = sha1.Sum(raw.mem.Bytes())
		}
	}

	if origSize == 0 || !ww.compress || raw.spilled {
		return wimBatchSlot{
			cleanPath: cleanPath,
			hdr:       it.Header,
			digest:    digest,
			raw:       raw,
			origSize:  origSize,
		}
	}

	src := raw.mem.Bytes()
	numChunks := (len(src) + ww.chunkSize - 1) / ww.chunkSize
	if numChunks <= 1 {
		st := getXpressEncodeState()
		comp := compressXPRESSWithState(st, src)
		if comp != nil && len(comp) < len(src) {
			compSpool := getWIMSpool()
			compSpool.mem.Grow(len(comp))
			_, _ = compSpool.Write(comp)
			putXpressEncodeState(st)
			putWIMSpool(raw)
			return wimBatchSlot{
				cleanPath: cleanPath,
				hdr:       it.Header,
				digest:    digest,
				comp:      compSpool,
				resFlags:  wimResFlagComp,
				origSize:  origSize,
			}
		}
		putXpressEncodeState(st)
		return wimBatchSlot{
			cleanPath: cleanPath,
			hdr:       it.Header,
			digest:    digest,
			raw:       raw,
			origSize:  origSize,
		}
	}

	// Pre-compress multi-chunk in-memory entry sequentially inside worker into compSpool.
	compSpool := getWIMSpool()
	entrySize := 4
	if origSize > (1 << 32) {
		entrySize = 8
	}
	tableBytes := (numChunks - 1) * entrySize
	compSpool.mem.Grow(min(max(len(src)/2+tableBytes, 4096), int(wimHybridLimit)))
	var stackTbl [1024]byte
	var tbl []byte
	if tableBytes <= len(stackTbl) {
		tbl = stackTbl[:tableBytes]
	} else {
		tbl = make([]byte, tableBytes)
	}
	if _, err := compSpool.Write(tbl); err != nil {
		putWIMSpool(compSpool)
		putWIMSpool(raw)
		return wimBatchSlot{err: err}
	}

	st := getXpressEncodeState()
	var cum int64
	for i := range numChunks {
		off := i * ww.chunkSize
		end := min(off+ww.chunkSize, len(src))
		chunk := src[off:end]
		comp := compressXPRESSWithState(st, chunk)
		if comp == nil {
			comp = chunk
		}
		if _, err := compSpool.Write(comp); err != nil {
			putXpressEncodeState(st)
			putWIMSpool(compSpool)
			putWIMSpool(raw)
			return wimBatchSlot{err: err}
		}
		if i < numChunks-1 {
			cum += int64(len(comp))
			if entrySize == 4 {
				binary.LittleEndian.PutUint32(tbl[i*4:i*4+4], uint32(cum))
			} else {
				binary.LittleEndian.PutUint64(tbl[i*8:i*8+8], uint64(cum))
			}
		}
	}
	putXpressEncodeState(st)

	if compSpool.n < origSize && !compSpool.spilled {
		copy(compSpool.mem.Bytes()[:tableBytes], tbl)
		putWIMSpool(raw)
		return wimBatchSlot{
			cleanPath: cleanPath,
			hdr:       it.Header,
			digest:    digest,
			comp:      compSpool,
			resFlags:  wimResFlagComp,
			origSize:  origSize,
		}
	}
	putWIMSpool(compSpool)
	return wimBatchSlot{
		cleanPath: cleanPath,
		hdr:       it.Header,
		digest:    digest,
		raw:       raw,
		origSize:  origSize,
	}
}

func (ww *wimWriter) commitBatchSlot(slot wimBatchSlot, onBytes func(rawDelta, compDelta int64)) error {
	defer func() {
		if slot.raw != nil {
			putWIMSpool(slot.raw)
		}
		if slot.comp != nil {
			putWIMSpool(slot.comp)
		}
	}()
	if slot.err != nil {
		return slot.err
	}
	if slot.skip {
		return nil
	}

	ww.mu.Lock()
	if ww.closed {
		ww.mu.Unlock()
		return errors.New("wim: writer is closed")
	}
	node := ww.ensureNodeLocked(slot.cleanPath, slot.isDir, slot.hdr)
	if slot.isDir {
		ww.mu.Unlock()
		return nil
	}
	node.hash = slot.digest

	if slot.origSize == 0 {
		ww.mu.Unlock()
		return nil
	}
	if idx, exists := ww.byHash[slot.digest]; exists {
		ww.resEntries[idx].refCount++
		ww.mu.Unlock()
		if onBytes != nil {
			onBytes(slot.origSize, 0)
		}
		return nil
	}

	var short wimResShort
	if slot.comp != nil {
		startOff := ww.offsetPos
		if err := slot.comp.copyTo(ww.dataSink); err != nil {
			ww.mu.Unlock()
			return err
		}
		ww.offsetPos += slot.comp.n
		short = wimResShort{
			size:     slot.comp.n,
			flags:    slot.resFlags,
			offset:   startOff,
			origSize: slot.origSize,
		}
	} else if slot.raw != nil && !slot.raw.spilled {
		var err error
		short, err = ww.writeResourceBytes(slot.raw.mem.Bytes(), 0)
		if err != nil {
			ww.mu.Unlock()
			return err
		}
	} else if slot.raw != nil {
		if _, err := slot.raw.tmp.Seek(0, io.SeekStart); err != nil {
			ww.mu.Unlock()
			return err
		}
		var err error
		short, err = ww.writeResourceFromReader(slot.raw.tmp, slot.origSize, 0)
		if err != nil {
			ww.mu.Unlock()
			return err
		}
	}

	idx := len(ww.resEntries)
	ww.resEntries = append(ww.resEntries, wimResEntry{
		short:    short,
		partNum:  1,
		refCount: 1,
		hash:     slot.digest,
	})
	ww.byHash[slot.digest] = idx
	ww.mu.Unlock()

	if onBytes != nil {
		onBytes(slot.origSize, short.size)
	}
	return nil
}

// WriteBatch compresses queued entries across concurrent workers while preserving
// deterministic SHA-1 single-instance deduplication and directory metadata ordering.
func (ww *wimWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	ww.mu.Lock()
	if ww.closed {
		ww.mu.Unlock()
		return errors.New("wim: writer is closed")
	}
	if ww.batchActive {
		ww.mu.Unlock()
		return errors.New("wim: concurrent WriteBatch operations are not supported")
	}
	ww.batchActive = true
	ww.mu.Unlock()

	defer func() {
		ww.mu.Lock()
		ww.batchActive = false
		ww.mu.Unlock()
	}()

	workers := ww.concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	if workers == 1 {
		for it := range items {
			slot := ww.encodeBatchItem(ctx, it)
			if err := ww.commitBatchSlot(slot, onBytes); err != nil {
				return err
			}
		}
		return nil
	}

	type wimBatchJob struct {
		item  vfs.BatchItem
		resCh chan wimBatchSlot
	}
	window := max(workers*2, 4)
	taskCh := make(chan wimBatchJob, window)
	orderedResults := make(chan (<-chan wimBatchSlot), window)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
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
			resCh := make(chan wimBatchSlot, 1)
			select {
			case <-runCtx.Done():
				return
			case orderedResults <- resCh:
			}
			select {
			case <-runCtx.Done():
				close(resCh)
				return
			case taskCh <- wimBatchJob{item: it, resCh: resCh}:
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for job := range taskCh {
				if runCtx.Err() != nil {
					close(job.resCh)
					continue
				}
				job.resCh <- ww.encodeBatchItem(runCtx, job.item)
			}
		}()
	}

	var firstErr error
	for resCh := range orderedResults {
		slot, ok := <-resCh
		if !ok {
			if firstErr == nil {
				firstErr = runCtx.Err()
			}
			continue
		}
		if firstErr != nil {
			putWIMSpool(slot.raw)
			putWIMSpool(slot.comp)
			continue
		}
		if err := ww.commitBatchSlot(slot, onBytes); err != nil {
			firstErr = err
			cancel()
		}
	}
	wg.Wait()
	return firstErr
}

func getWIMChunkBuf(chunkSize int) ([]byte, bool) {
	if chunkSize <= vfs.SmallBufSize {
		return vfs.GetSmallBuf()[:chunkSize], true
	}
	return make([]byte, chunkSize), false
}

func putWIMChunkBuf(b []byte, pooled bool) {
	if pooled {
		vfs.PutSmallBuf(b)
	}
}

func (ww *wimWriter) writeResourceBytes(src []byte, baseResFlags byte) (wimResShort, error) {
	origSize := int64(len(src))
	if origSize == 0 {
		return wimResShort{flags: baseResFlags, offset: ww.offsetPos}, nil
	}
	if !ww.compress {
		startOff := ww.offsetPos
		if _, err := ww.dataSink.Write(src); err != nil {
			return wimResShort{}, err
		}
		ww.offsetPos += origSize
		return wimResShort{
			size:     origSize,
			flags:    baseResFlags,
			offset:   startOff,
			origSize: origSize,
		}, nil
	}

	numChunks := (len(src) + ww.chunkSize - 1) / ww.chunkSize
	if numChunks <= 1 {
		st := getXpressEncodeState()
		comp := compressXPRESSWithState(st, src)
		payload := comp
		resFlags := baseResFlags | wimResFlagComp
		if payload == nil {
			payload = src
			resFlags = baseResFlags
		}
		startOff := ww.offsetPos
		_, wErr := ww.dataSink.Write(payload)
		putXpressEncodeState(st)
		if wErr != nil {
			return wimResShort{}, wErr
		}
		ww.offsetPos += int64(len(payload))
		return wimResShort{
			size:     int64(len(payload)),
			flags:    resFlags,
			offset:   startOff,
			origSize: origSize,
		}, nil
	}

	entrySize := 4
	if origSize > (1 << 32) {
		entrySize = 8
	}

	maxWorkers := max(runtime.GOMAXPROCS(0), 1)
	workers := maxWorkers
	if ww.concurrency > 0 {
		workers = min(ww.concurrency, maxWorkers)
	}
	if workers > numChunks {
		workers = numChunks
	}

	chunkBufs := make([]*bytes.Buffer, numChunks)
	chunkSlices := make([][]byte, numChunks)
	releaseBufs := func() {
		for _, b := range chunkBufs {
			if b != nil {
				putWIMChunkRes(b)
			}
		}
	}

	if workers <= 1 {
		st := getXpressEncodeState()
		for i := range numChunks {
			off := i * ww.chunkSize
			end := min(off+ww.chunkSize, len(src))
			raw := src[off:end]
			comp := compressXPRESSWithState(st, raw)
			if comp == nil {
				chunkSlices[i] = raw
			} else {
				cb := getWIMChunkRes()
				cb.Write(comp)
				chunkBufs[i] = cb
				chunkSlices[i] = cb.Bytes()
			}
		}
		putXpressEncodeState(st)
	} else {
		var next atomic.Int64
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				st := getXpressEncodeState()
				defer putXpressEncodeState(st)
				for {
					i := int(next.Add(1) - 1)
					if i >= numChunks {
						return
					}
					off := i * ww.chunkSize
					end := min(off+ww.chunkSize, len(src))
					raw := src[off:end]
					comp := compressXPRESSWithState(st, raw)
					if comp == nil {
						chunkSlices[i] = raw
					} else {
						cb := getWIMChunkRes()
						cb.Write(comp)
						chunkBufs[i] = cb
						chunkSlices[i] = cb.Bytes()
					}
				}
			}()
		}
		wg.Wait()
	}

	tableBytes := max(0, (numChunks-1)*entrySize)
	var totalComp int64
	for _, c := range chunkSlices {
		totalComp += int64(len(c))
	}
	totalResSize := int64(tableBytes) + totalComp

	if totalResSize >= origSize {
		releaseBufs()
		startOff := ww.offsetPos
		if _, err := ww.dataSink.Write(src); err != nil {
			return wimResShort{}, err
		}
		ww.offsetPos += origSize
		return wimResShort{
			size:     origSize,
			flags:    baseResFlags,
			offset:   startOff,
			origSize: origSize,
		}, nil
	}

	startOff := ww.offsetPos
	var stackTbl [1024]byte
	var tbl []byte
	if tableBytes <= len(stackTbl) {
		tbl = stackTbl[:tableBytes]
	} else {
		tbl = make([]byte, tableBytes)
	}
	var cum int64
	for i := range max(0, numChunks-1) {
		cum += int64(len(chunkSlices[i]))
		if entrySize == 4 {
			binary.LittleEndian.PutUint32(tbl[i*4:i*4+4], uint32(cum))
		} else {
			binary.LittleEndian.PutUint64(tbl[i*8:i*8+8], uint64(cum))
		}
	}
	if len(tbl) > 0 {
		if _, err := ww.dataSink.Write(tbl); err != nil {
			releaseBufs()
			return wimResShort{}, err
		}
	}
	for _, c := range chunkSlices {
		if _, err := ww.dataSink.Write(c); err != nil {
			releaseBufs()
			return wimResShort{}, err
		}
	}
	releaseBufs()
	ww.offsetPos += totalResSize
	return wimResShort{
		size:     totalResSize,
		flags:    baseResFlags | wimResFlagComp,
		offset:   startOff,
		origSize: origSize,
	}, nil
}

func (ww *wimWriter) writeResourceFromReader(r io.Reader, origSize int64, baseResFlags byte) (wimResShort, error) {
	if origSize == 0 {
		return wimResShort{flags: baseResFlags, offset: ww.offsetPos}, nil
	}
	if !ww.compress {
		startOff := ww.offsetPos
		buf := vfs.GetLargeBuf()
		written, err := io.CopyBuffer(ww.dataSink, r, buf)
		vfs.PutLargeBuf(buf)
		if err != nil {
			return wimResShort{}, err
		}
		ww.offsetPos += written
		return wimResShort{
			size:     written,
			flags:    baseResFlags,
			offset:   startOff,
			origSize: origSize,
		}, nil
	}

	numChunks := int((origSize + int64(ww.chunkSize) - 1) / int64(ww.chunkSize))
	entrySize := 4
	if origSize > (1 << 32) {
		entrySize = 8
	}

	// Single-chunk fast path: sequential with zero goroutines and zero intermediate output clone.
	if numChunks <= 1 {
		rawChunk, pooled := getWIMChunkBuf(ww.chunkSize)
		n, err := io.ReadFull(r, rawChunk)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			putWIMChunkBuf(rawChunk, pooled)
			return wimResShort{}, err
		}
		if n == 0 {
			putWIMChunkBuf(rawChunk, pooled)
			return wimResShort{flags: baseResFlags, offset: ww.offsetPos}, nil
		}
		st := getXpressEncodeState()
		comp := compressXPRESSWithState(st, rawChunk[:n])
		payload := comp
		resFlags := baseResFlags | wimResFlagComp
		if payload == nil {
			payload = rawChunk[:n]
			resFlags = baseResFlags
		}
		startOff := ww.offsetPos
		if _, wErr := ww.dataSink.Write(payload); wErr != nil {
			putXpressEncodeState(st)
			putWIMChunkBuf(rawChunk, pooled)
			return wimResShort{}, wErr
		}
		putXpressEncodeState(st)
		putWIMChunkBuf(rawChunk, pooled)
		ww.offsetPos += int64(len(payload))
		return wimResShort{
			size:     int64(len(payload)),
			flags:    resFlags,
			offset:   startOff,
			origSize: origSize,
		}, nil
	}

	maxWorkers := max(runtime.GOMAXPROCS(0), 1)
	workers := maxWorkers
	if ww.concurrency > 0 {
		workers = min(ww.concurrency, maxWorkers)
	}
	if workers > numChunks {
		workers = numChunks
	}

	chunkBufs := make([]*bytes.Buffer, numChunks)
	releaseBufs := func() {
		for _, b := range chunkBufs {
			if b != nil {
				putWIMChunkRes(b)
			}
		}
	}
	actualChunks := 0

	if workers <= 1 {
		rawChunk, pooled := getWIMChunkBuf(ww.chunkSize)
		st := getXpressEncodeState()
		var bytesRead int64
		var readErr error
		for bytesRead < origSize && actualChunks < numChunks {
			want := ww.chunkSize
			if rem := origSize - bytesRead; rem < int64(want) {
				want = int(rem)
			}
			n, err := io.ReadFull(r, rawChunk[:want])
			if n > 0 {
				comp := compressXPRESSWithState(st, rawChunk[:n])
				if comp == nil {
					comp = rawChunk[:n]
				}
				cb := getWIMChunkRes()
				cb.Write(comp)
				chunkBufs[actualChunks] = cb
				actualChunks++
				bytesRead += int64(n)
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			if err != nil {
				readErr = err
				break
			}
		}
		putXpressEncodeState(st)
		putWIMChunkBuf(rawChunk, pooled)
		if readErr != nil {
			releaseBufs()
			return wimResShort{}, readErr
		}
	} else {
		type wimChunkJob struct {
			idx    int
			raw    []byte
			pooled bool
		}
		jobsCh := make(chan wimChunkJob, workers*2)
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				st := getXpressEncodeState()
				defer putXpressEncodeState(st)
				for job := range jobsCh {
					comp := compressXPRESSWithState(st, job.raw)
					if comp == nil {
						comp = job.raw
					}
					cb := getWIMChunkRes()
					cb.Write(comp)
					chunkBufs[job.idx] = cb
					putWIMChunkBuf(job.raw, job.pooled)
				}
			}()
		}

		var readErr error
		var bytesRead int64
		for bytesRead < origSize && actualChunks < numChunks {
			want := ww.chunkSize
			if rem := origSize - bytesRead; rem < int64(want) {
				want = int(rem)
			}
			rawChunk, pooled := getWIMChunkBuf(ww.chunkSize)
			n, err := io.ReadFull(r, rawChunk[:want])
			if n > 0 {
				jobsCh <- wimChunkJob{idx: actualChunks, raw: rawChunk[:n], pooled: pooled}
				actualChunks++
				bytesRead += int64(n)
			} else {
				putWIMChunkBuf(rawChunk, pooled)
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			if err != nil {
				readErr = err
				break
			}
		}
		close(jobsCh)
		wg.Wait()
		if readErr != nil {
			releaseBufs()
			return wimResShort{}, readErr
		}
	}

	if actualChunks == 0 {
		return wimResShort{flags: baseResFlags, offset: ww.offsetPos}, nil
	}
	chunkBufs = chunkBufs[:actualChunks]
	numChunks = actualChunks
	tableBytes := max(0, (numChunks-1)*entrySize)

	var totalComp int64
	for _, cb := range chunkBufs {
		totalComp += int64(cb.Len())
	}
	totalResSize := int64(tableBytes) + totalComp

	if totalResSize >= origSize {
		if rs, ok := r.(io.Seeker); ok {
			if _, sErr := rs.Seek(0, io.SeekStart); sErr == nil {
				releaseBufs()
				startOff := ww.offsetPos
				buf := vfs.GetLargeBuf()
				written, cErr := io.CopyBuffer(ww.dataSink, r, buf)
				vfs.PutLargeBuf(buf)
				if cErr != nil {
					return wimResShort{}, cErr
				}
				ww.offsetPos += written
				return wimResShort{
					size:     written,
					flags:    baseResFlags,
					offset:   startOff,
					origSize: origSize,
				}, nil
			}
		}
	}

	startOff := ww.offsetPos
	var stackTbl [1024]byte
	var tbl []byte
	if tableBytes <= len(stackTbl) {
		tbl = stackTbl[:tableBytes]
	} else {
		tbl = make([]byte, tableBytes)
	}
	var cum int64
	for i := range max(0, numChunks-1) {
		cum += int64(chunkBufs[i].Len())
		if entrySize == 4 {
			binary.LittleEndian.PutUint32(tbl[i*4:i*4+4], uint32(cum))
		} else {
			binary.LittleEndian.PutUint64(tbl[i*8:i*8+8], uint64(cum))
		}
	}
	if len(tbl) > 0 {
		if _, err := ww.dataSink.Write(tbl); err != nil {
			releaseBufs()
			return wimResShort{}, err
		}
	}
	for _, cb := range chunkBufs {
		if _, err := ww.dataSink.Write(cb.Bytes()); err != nil {
			releaseBufs()
			return wimResShort{}, err
		}
	}
	releaseBufs()
	ww.offsetPos += totalResSize
	return wimResShort{
		size:     totalResSize,
		flags:    baseResFlags | wimResFlagComp,
		offset:   startOff,
		origSize: origSize,
	}, nil
}

func (ww *wimWriter) Close() error {
	ww.mu.Lock()
	if ww.closed {
		ww.mu.Unlock()
		return nil
	}
	ww.closed = true
	if ww.spool != nil {
		defer func() {
			putWIMSpool(ww.spool)
			ww.spool = nil
		}()
	}

	// 1. Serialize Metadata Resource (Image #1 DIRENTRY tree)
	metaBytes := serializeWIMMetadata(ww.root)
	metaHash := sha1.Sum(metaBytes)
	metaRes, err := ww.writeResourceFromReader(bytes.NewReader(metaBytes), int64(len(metaBytes)), wimResFlagMeta)
	if err != nil {
		ww.mu.Unlock()
		return err
	}
	ww.resEntries = append(ww.resEntries, wimResEntry{
		short:    metaRes,
		partNum:  1,
		refCount: 1,
		hash:     metaHash,
	})

	// 2. Serialize Lookup Table (OffsetTable) uncompressed (matching Windows DISM/wimlib default)
	var tblBuf bytes.Buffer
	var entryBuf [wimResEntryLen]byte
	for _, re := range ww.resEntries {
		marshalResShort(entryBuf[0:24], re.short)
		binary.LittleEndian.PutUint16(entryBuf[24:26], re.partNum)
		binary.LittleEndian.PutUint32(entryBuf[26:30], re.refCount)
		copy(entryBuf[30:50], re.hash[:])
		tblBuf.Write(entryBuf[:])
	}
	tblOff := ww.offsetPos
	tblBytes := tblBuf.Bytes()
	if len(tblBytes) > 0 {
		if _, err := ww.dataSink.Write(tblBytes); err != nil {
			ww.mu.Unlock()
			return err
		}
		ww.offsetPos += int64(len(tblBytes))
	}
	tblRes := wimResShort{
		size:     int64(len(tblBytes)),
		offset:   tblOff,
		origSize: int64(len(tblBytes)),
	}

	// 3. Serialize UTF-16LE XML Data
	xmlStr := fmt.Sprintf("<WIM><TOTALBYTES>%d</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>PackVector Image</NAME>", ww.offsetPos)
	if ww.comment != "" {
		safeCmt := strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;").Replace(ww.comment)
		xmlStr += "<DESCRIPTION>" + safeCmt + "</DESCRIPTION>"
	}
	xmlStr += "</IMAGE></WIM>"
	xmlUTF16 := encodeUTF16LE(xmlStr)
	xmlOff := ww.offsetPos
	if _, err := ww.dataSink.Write(xmlUTF16); err != nil {
		ww.mu.Unlock()
		return err
	}
	ww.offsetPos += int64(len(xmlUTF16))
	xmlRes := wimResShort{
		size:     int64(len(xmlUTF16)),
		offset:   xmlOff,
		origSize: int64(len(xmlUTF16)),
	}

	// 4. Build 208-byte WIM Header
	var hdr [wimHeaderSize]byte
	copy(hdr[0:8], wimMagic)
	binary.LittleEndian.PutUint32(hdr[8:12], wimHeaderSize)
	binary.LittleEndian.PutUint32(hdr[12:16], 0x00010d00)
	binary.LittleEndian.PutUint32(hdr[16:20], ww.flags)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(ww.chunkSize))
	copy(hdr[24:40], ww.guid[:])
	binary.LittleEndian.PutUint16(hdr[40:42], 1)
	binary.LittleEndian.PutUint16(hdr[42:44], 1)
	binary.LittleEndian.PutUint32(hdr[44:48], 1) // ImageCount = 1
	marshalResShort(hdr[48:72], tblRes)
	marshalResShort(hdr[72:96], xmlRes)

	if ww.seekOut != nil {
		endPos, err := ww.seekOut.Seek(0, io.SeekCurrent)
		if err != nil {
			ww.mu.Unlock()
			return err
		}
		if _, err := ww.seekOut.Seek(ww.seekBase, io.SeekStart); err != nil {
			ww.mu.Unlock()
			return err
		}
		if _, err := ww.seekOut.Write(hdr[:]); err != nil {
			ww.mu.Unlock()
			return err
		}
		_, err = ww.seekOut.Seek(endPos, io.SeekStart)
		ww.mu.Unlock()
		return err
	}

	bw := bufio.NewWriterSize(ww.rawOut, 256<<10)
	if _, err := bw.Write(hdr[:]); err != nil {
		ww.mu.Unlock()
		return err
	}
	if err := ww.spool.copyTo(bw); err != nil {
		ww.mu.Unlock()
		return err
	}
	err = bw.Flush()
	ww.mu.Unlock()
	return err
}

func serializeWIMMetadata(root *wimWriterNode) []byte {
	var buf bytes.Buffer
	// Security Block Header (8 bytes: TotalLength=8, NumEntries=0)
	var sec [8]byte
	binary.LittleEndian.PutUint32(sec[0:4], 8)
	binary.LittleEndian.PutUint32(sec[4:8], 0)
	buf.Write(sec[:])

	// First pass / placeholder + post-order directory emission with patched SubdirOffsets:
	type pendingDir struct {
		subdirOffPatch int
		children       []*wimWriterNode
	}

	var writeNode func(n *wimWriterNode) int
	writeNode = func(n *wimWriterNode) int {
		var nameBytes []byte
		nameLen := 0
		if n.name != "" {
			rawName := encodeUTF16LE(n.name)
			nameLen = len(rawName)
			nameBytes = append(rawName, 0, 0)
		}
		totalLen := ((wimDirMinLen + len(nameBytes)) + 7) &^ 7
		rec := make([]byte, totalLen)
		binary.LittleEndian.PutUint64(rec[0:8], uint64(totalLen))
		var attribs uint32 = 0x20
		if n.isDir {
			attribs = 0x10
		} else if n.mode != 0 && n.mode.Perm()&0o200 == 0 {
			attribs |= 0x01
		}
		binary.LittleEndian.PutUint32(rec[8:12], attribs)
		binary.LittleEndian.PutUint32(rec[12:16], 0xffffffff)
		ft := uint64(timeToWinFiletime(n.modTime))
		binary.LittleEndian.PutUint64(rec[40:48], ft)
		binary.LittleEndian.PutUint64(rec[48:56], ft)
		binary.LittleEndian.PutUint64(rec[56:64], ft)
		copy(rec[64:84], n.hash[:])
		binary.LittleEndian.PutUint16(rec[100:102], uint16(nameLen))
		if len(nameBytes) > 0 {
			copy(rec[wimDirMinLen:], nameBytes)
		}
		off := buf.Len()
		buf.Write(rec)
		return off + 16 // Offset of SubdirOffset uint64 field
	}

	var emitDir func(children []*wimWriterNode) uint64
	emitDir = func(children []*wimWriterNode) uint64 {
		startOff := uint64(buf.Len())
		var subPatches []pendingDir
		for _, ch := range children {
			patchPos := writeNode(ch)
			if ch.isDir && len(ch.order) > 0 {
				subChildren := make([]*wimWriterNode, 0, len(ch.order))
				for _, cname := range ch.order {
					subChildren = append(subChildren, ch.children[cname])
				}
				subPatches = append(subPatches, pendingDir{
					subdirOffPatch: patchPos,
					children:       subChildren,
				})
			}
		}
		var zeroEnd [8]byte
		buf.Write(zeroEnd[:])

		for _, sp := range subPatches {
			childOff := emitDir(sp.children)
			raw := buf.Bytes()
			binary.LittleEndian.PutUint64(raw[sp.subdirOffPatch:sp.subdirOffPatch+8], childOff)
		}
		return startOff
	}

	rootPatch := writeNode(root)
	var rootEnd [8]byte
	buf.Write(rootEnd[:])

	rootChildren := make([]*wimWriterNode, 0, len(root.order))
	for _, name := range root.order {
		rootChildren = append(rootChildren, root.children[name])
	}
	if len(rootChildren) > 0 {
		childOff := emitDir(rootChildren)
		raw := buf.Bytes()
		binary.LittleEndian.PutUint64(raw[rootPatch:rootPatch+8], childOff)
	}
	return buf.Bytes()
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}
