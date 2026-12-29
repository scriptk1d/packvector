// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xz

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"runtime"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	xzStreamHeaderLen         = 12
	xzStreamFooterLen         = 12
	maxParallelXZBlockOut     = 48 << 20
	maxParallelXZInFlightMem  = 192 << 20
	maxXZIndexBytes           = 16 << 20
	maxXZStreamPaddingDiscard = 1 << 20
)

var (
	xzMagic       = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}
	xzFooterMagic = []byte{'Y', 'Z'}
)

func init() {
	codec.Register(XZDriver{})
	codec.Register(LZMADriver{})
}

// XZDriver implements pure-Go multi-core XZ compression (XZ 1.0.4 multi-stream/block)
// and true multi-core parallel XZ decompression over io.ReaderAt via XZ Index parsing.
type XZDriver struct{}

func (XZDriver) ID() string           { return "xz" }
func (XZDriver) Extensions() []string { return []string{".xz"} }

func (XZDriver) MatchMagic(header []byte) bool {
	return len(header) >= 6 && bytes.Equal(header[:6], xzMagic)
}

func (XZDriver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	if _, ok := r.(io.ByteReader); !ok {
		r = bufio.NewReaderSize(r, 256<<10)
	}
	xr, err := uxz.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(xr), nil
}

// NewReaderAt parses XZ 1.0.4 Stream Footers and Indexes from the end of r in O(streams) time
// and decodes independent blocks/streams concurrently across CPU cores.
// Single-block or non-standard streams fall back seamlessly to buffered sequential decoding.
func (XZDriver) NewReaderAt(r io.ReaderAt, size int64, concurrency int) (io.ReadCloser, error) {
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if workers > 1 && size >= xzStreamHeaderLen+xzStreamFooterLen {
		blocks, ok := parseXZBlockIndex(r, size)
		if ok && len(blocks) > 1 {
			return newParallelXZReader(r, blocks, workers), nil
		}
	}
	xr, err := uxz.NewReader(bufio.NewReaderSize(io.NewSectionReader(r, 0, size), 256<<10))
	if err != nil {
		return nil, err
	}
	return io.NopCloser(xr), nil
}

func xzLevelParams(level int) (blockSize int, cfg uxz.WriterConfig) {
	// Always use O(1) HashTable4 (ulikunitz/xz's BinaryTree is unbalanced and degrades to O(N^2) on zero/repeated runs).
	switch {
	case level > 0 && level <= 3:
		return 2 << 20, uxz.WriterConfig{
			DictCap: 2 << 20,
			Matcher: lzma.HashTable4,
		}
	case level >= 7:
		return 8 << 20, uxz.WriterConfig{
			DictCap: 8 << 20,
			Matcher: lzma.HashTable4,
		}
	default:
		// Balanced default (levels 0, 4..6): 4 MiB dictionary & 4 MiB parallel blocks.
		return 4 << 20, uxz.WriterConfig{
			DictCap: 4 << 20,
			Matcher: lzma.HashTable4,
		}
	}
}

func (XZDriver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	blockSize, cfg := xzLevelParams(opts.Level)
	if workers <= 1 {
		return cfg.NewWriter(w)
	}
	return newParallelXZWriter(w, workers, blockSize, cfg), nil
}

type xzChunkResult struct {
	data []byte
	err  error
}

type xzWorkTask struct {
	raw   []byte
	resCh chan xzChunkResult
}

const maxParallelXZWriteWindow = 16

type parallelXZWriter struct {
	dst        io.Writer
	blockSize  int
	curBuf     []byte
	tasks      chan xzWorkTask
	results    chan (<-chan xzChunkResult)
	workerWG   sync.WaitGroup
	writerDone chan error
	errMu      sync.Mutex
	firstErr   error
	wroteAny   bool
	closed     bool
}

func (p *parallelXZWriter) setErr(err error) {
	if err == nil {
		return
	}
	p.errMu.Lock()
	if p.firstErr == nil {
		p.firstErr = err
	}
	p.errMu.Unlock()
}

func (p *parallelXZWriter) getErr() error {
	p.errMu.Lock()
	err := p.firstErr
	p.errMu.Unlock()
	return err
}

func newParallelXZWriter(dst io.Writer, workers, blockSize int, cfg uxz.WriterConfig) *parallelXZWriter {
	window := min(max(workers*2, 4), maxParallelXZWriteWindow)
	pw := &parallelXZWriter{
		dst:        dst,
		blockSize:  blockSize,
		curBuf:     make([]byte, 0, blockSize),
		tasks:      make(chan xzWorkTask, window),
		results:    make(chan (<-chan xzChunkResult), window),
		writerDone: make(chan error, 1),
	}

	pw.workerWG.Add(workers)
	for range workers {
		go func() {
			defer pw.workerWG.Done()
			localCfg := cfg
			for t := range pw.tasks {
				if prevErr := pw.getErr(); prevErr != nil {
					t.resCh <- xzChunkResult{err: prevErr}
					continue
				}
				var out bytes.Buffer
				out.Grow(max(len(t.raw)/3, 256))
				xw, err := localCfg.NewWriter(&out)
				if err == nil {
					_, err = xw.Write(t.raw)
					if cErr := xw.Close(); err == nil {
						err = cErr
					}
				}
				if err != nil {
					pw.setErr(err)
				}
				t.resCh <- xzChunkResult{data: out.Bytes(), err: err}
			}
		}()
	}

	go func() {
		var firstErr error
		for resCh := range pw.results {
			res := <-resCh
			if firstErr != nil {
				continue
			}
			if res.err != nil {
				firstErr = res.err
				pw.setErr(firstErr)
				continue
			}
			if _, wErr := pw.dst.Write(res.data); wErr != nil {
				firstErr = wErr
				pw.setErr(firstErr)
			}
		}
		pw.writerDone <- firstErr
	}()

	return pw
}

func (p *parallelXZWriter) submitChunk(chunk []byte) {
	p.wroteAny = true
	resCh := make(chan xzChunkResult, 1)
	p.results <- resCh
	p.tasks <- xzWorkTask{raw: chunk, resCh: resCh}
}

func (p *parallelXZWriter) Write(b []byte) (int, error) {
	if err := p.getErr(); err != nil {
		return 0, err
	}
	written := 0
	for len(b) > 0 {
		if err := p.getErr(); err != nil {
			return written, err
		}
		space := p.blockSize - len(p.curBuf)
		take := min(space, len(b))
		p.curBuf = append(p.curBuf, b[:take]...)
		b = b[take:]
		written += take
		if len(p.curBuf) == p.blockSize {
			chunk := p.curBuf
			p.curBuf = make([]byte, 0, p.blockSize)
			p.submitChunk(chunk)
		}
	}
	return written, p.getErr()
}

func (p *parallelXZWriter) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	if p.getErr() == nil && (len(p.curBuf) > 0 || !p.wroteAny) {
		chunk := p.curBuf
		p.curBuf = nil
		p.submitChunk(chunk)
	}
	close(p.tasks)
	p.workerWG.Wait()
	close(p.results)
	return <-p.writerDone
}

// --- XZ 1.0.4 Backward Index Parser & Multi-Core Parallel Block Decoder ---

type xzBlockSpan struct {
	streamHeader [xzStreamHeaderLen]byte
	streamFlags  [2]byte
	blockOffset  int64
	paddedSize   int64
	unpaddedSize uint64
	uncompSize   uint64
	// When wholeStream is true, the single-block stream is already self-contained at [streamOffset, streamLen).
	wholeStream  bool
	streamOffset int64
	streamLen    int64
}

func decodeXZVarint(b []byte) (val uint64, n int, ok bool) {
	for i := 0; i < len(b) && i < 9; i++ {
		c := b[i]
		val |= uint64(c&0x7F) << (uint(i) * 7)
		if c&0x80 == 0 {
			return val, i + 1, true
		}
	}
	return 0, 0, false
}

func appendXZVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func parseXZBlockIndex(r io.ReaderAt, size int64) ([]xzBlockSpan, bool) {
	if size < xzStreamHeaderLen+xzStreamFooterLen || size%4 != 0 {
		return nil, false
	}

	type streamBlocks struct {
		blocks []xzBlockSpan
	}
	var streamsRev []streamBlocks

	pos := size
	var footer [xzStreamFooterLen]byte
	var header [xzStreamHeaderLen]byte
	var padWord [4]byte

	for pos > 0 {
		// Skip optional 4-byte NUL stream padding words.
		padSkipped := int64(0)
		for pos >= 4 && padSkipped <= maxXZStreamPaddingDiscard {
			if _, err := r.ReadAt(padWord[:], pos-4); err != nil {
				return nil, false
			}
			if padWord != [4]byte{} {
				break
			}
			pos -= 4
			padSkipped += 4
		}
		if pos == 0 {
			break
		}
		if pos < xzStreamHeaderLen+xzStreamFooterLen {
			return nil, false
		}

		footerOff := pos - xzStreamFooterLen
		if _, err := r.ReadAt(footer[:], footerOff); err != nil {
			return nil, false
		}
		if footer[10] != xzFooterMagic[0] || footer[11] != xzFooterMagic[1] {
			return nil, false
		}
		storedCRC := binary.LittleEndian.Uint32(footer[0:4])
		if crc32.ChecksumIEEE(footer[4:10]) != storedCRC {
			return nil, false
		}
		if footer[8] != 0x00 || footer[9]&0xF0 != 0x00 {
			return nil, false
		}
		backSize := (int64(binary.LittleEndian.Uint32(footer[4:8])) + 1) * 4
		if backSize < 8 || backSize > maxXZIndexBytes || backSize > footerOff-xzStreamHeaderLen {
			return nil, false
		}

		indexOff := footerOff - backSize
		indexBuf := make([]byte, backSize)
		if _, err := r.ReadAt(indexBuf, indexOff); err != nil {
			return nil, false
		}
		if indexBuf[0] != 0x00 {
			return nil, false
		}
		idxCRC := binary.LittleEndian.Uint32(indexBuf[len(indexBuf)-4:])
		if crc32.ChecksumIEEE(indexBuf[:len(indexBuf)-4]) != idxCRC {
			return nil, false
		}

		body := indexBuf[1 : len(indexBuf)-4]
		numRecs, consumed, ok := decodeXZVarint(body)
		if !ok || numRecs > 1<<20 {
			return nil, false
		}
		body = body[consumed:]

		type rec struct {
			unpadded uint64
			uncomp   uint64
			padded   int64
		}
		recs := make([]rec, 0, numRecs)
		var totalBlocksBytes int64
		for range numRecs {
			up, n1, ok1 := decodeXZVarint(body)
			if !ok1 || up < 5 {
				return nil, false
			}
			body = body[n1:]
			uc, n2, ok2 := decodeXZVarint(body)
			if !ok2 {
				return nil, false
			}
			body = body[n2:]
			padded := int64((up + 3) &^ 3)
			if padded < 0 || totalBlocksBytes > indexOff-xzStreamHeaderLen-padded {
				return nil, false
			}
			totalBlocksBytes += padded
			recs = append(recs, rec{unpadded: up, uncomp: uc, padded: padded})
		}
		// Remaining bytes in body must be 0..3 NUL index padding bytes.
		if len(body) > 3 {
			return nil, false
		}
		for _, b := range body {
			if b != 0 {
				return nil, false
			}
		}

		headerOff := indexOff - totalBlocksBytes - xzStreamHeaderLen
		if headerOff < 0 {
			return nil, false
		}
		if _, err := r.ReadAt(header[:], headerOff); err != nil {
			return nil, false
		}
		if !bytes.Equal(header[:6], xzMagic) {
			return nil, false
		}
		if header[6] != footer[8] || header[7] != footer[9] {
			return nil, false
		}
		hdrCRC := binary.LittleEndian.Uint32(header[8:12])
		if crc32.ChecksumIEEE(header[6:8]) != hdrCRC {
			return nil, false
		}

		streamLen := pos - headerOff
		sb := make([]xzBlockSpan, 0, len(recs))
		curOff := headerOff + xzStreamHeaderLen
		for _, rc := range recs {
			span := xzBlockSpan{
				streamHeader: header,
				streamFlags:  [2]byte{header[6], header[7]},
				blockOffset:  curOff,
				paddedSize:   rc.padded,
				unpaddedSize: rc.unpadded,
				uncompSize:   rc.uncomp,
			}
			if len(recs) == 1 {
				span.wholeStream = true
				span.streamOffset = headerOff
				span.streamLen = streamLen
			}
			sb = append(sb, span)
			curOff += rc.padded
		}
		if curOff != indexOff {
			return nil, false
		}

		streamsRev = append(streamsRev, streamBlocks{blocks: sb})
		pos = headerOff
	}

	if len(streamsRev) == 0 {
		return nil, false
	}

	totalBlocks := 0
	for i := range streamsRev {
		totalBlocks += len(streamsRev[i].blocks)
	}
	ordered := make([]xzBlockSpan, 0, totalBlocks)
	for i := len(streamsRev) - 1; i >= 0; i-- {
		ordered = append(ordered, streamsRev[i].blocks...)
	}
	return ordered, true
}

func buildSingleBlockXZReader(r io.ReaderAt, span xzBlockSpan, bufferWhole bool) (io.Reader, error) {
	if span.wholeStream {
		if bufferWhole && span.streamLen > 0 && span.streamLen <= maxParallelXZBlockOut {
			buf := make([]byte, span.streamLen)
			if _, err := io.ReadFull(io.NewSectionReader(r, span.streamOffset, span.streamLen), buf); err != nil {
				return nil, err
			}
			return bytes.NewReader(buf), nil
		}
		return bufio.NewReaderSize(io.NewSectionReader(r, span.streamOffset, span.streamLen), 256<<10), nil
	}

	// Build a minimal XZ-1.0.4 valid Index + Footer for this single self-contained block.
	idx := make([]byte, 0, 32)
	idx = append(idx, 0x00) // Index Indicator
	idx = appendXZVarint(idx, 1)
	idx = appendXZVarint(idx, span.unpaddedSize)
	idx = appendXZVarint(idx, span.uncompSize)
	for len(idx)%4 != 0 {
		idx = append(idx, 0x00)
	}
	idxCRC := crc32.ChecksumIEEE(idx)
	idx = binary.LittleEndian.AppendUint32(idx, idxCRC)

	backSize := uint32(len(idx)/4 - 1)
	var footBody [6]byte
	binary.LittleEndian.PutUint32(footBody[0:4], backSize)
	footBody[4] = span.streamFlags[0]
	footBody[5] = span.streamFlags[1]
	footCRC := crc32.ChecksumIEEE(footBody[:])

	trailer := make([]byte, 0, len(idx)+xzStreamFooterLen)
	trailer = append(trailer, idx...)
	trailer = binary.LittleEndian.AppendUint32(trailer, footCRC)
	trailer = append(trailer, footBody[:]...)
	trailer = append(trailer, xzFooterMagic[0], xzFooterMagic[1])

	if bufferWhole && span.paddedSize > 0 && span.paddedSize <= maxParallelXZBlockOut {
		// Assemble header + compressed block + synthetic trailer in one contiguous bytes.Reader
		// so ulikunitz/xz's ByteReader range decoder runs at pure RAM speed with a single ReadAt syscall.
		buf := make([]byte, xzStreamHeaderLen+span.paddedSize+int64(len(trailer)))
		copy(buf[:xzStreamHeaderLen], span.streamHeader[:])
		if _, err := io.ReadFull(io.NewSectionReader(r, span.blockOffset, span.paddedSize), buf[xzStreamHeaderLen:xzStreamHeaderLen+span.paddedSize]); err != nil {
			return nil, err
		}
		copy(buf[xzStreamHeaderLen+span.paddedSize:], trailer)
		return bytes.NewReader(buf), nil
	}

	hdrCopy := span.streamHeader
	return bufio.NewReaderSize(io.MultiReader(
		bytes.NewReader(hdrCopy[:]),
		io.NewSectionReader(r, span.blockOffset, span.paddedSize),
		bytes.NewReader(trailer),
	), 256<<10), nil
}

type decodedXZBlock struct {
	data     []byte
	budget   int64
	streamRC io.Reader // non-nil for oversized blocks (> maxParallelXZBlockOut) streamed lazily
	err      error
}

type parallelXZReader struct {
	ctx          context.Context
	cancel       context.CancelFunc
	results      chan (<-chan decodedXZBlock)
	producerDone chan struct{}
	wg           sync.WaitGroup
	memCond      *sync.Cond
	memUsed      int64
	curData      []byte
	curBudget    int64
	curStream    io.Reader
	eof          bool
	err          error
	closeOnce    sync.Once
}

func newParallelXZReader(r io.ReaderAt, blocks []xzBlockSpan, workers int) *parallelXZReader {
	ctx, cancel := context.WithCancel(context.Background())
	workerCount := min(workers, len(blocks))
	window := max(workerCount*2, 4)

	type decodeTask struct {
		span   xzBlockSpan
		budget int64
		resCh  chan decodedXZBlock
	}

	pr := &parallelXZReader{
		ctx:          ctx,
		cancel:       cancel,
		results:      make(chan (<-chan decodedXZBlock), window),
		producerDone: make(chan struct{}),
		memCond:      sync.NewCond(&sync.Mutex{}),
	}
	context.AfterFunc(ctx, func() {
		pr.memCond.L.Lock()
		pr.memCond.Broadcast()
		pr.memCond.L.Unlock()
	})

	tasks := make(chan decodeTask, window)

	go func() {
		defer close(pr.producerDone)
		defer close(tasks)
		defer close(pr.results)
		for _, sp := range blocks {
			if ctx.Err() != nil {
				return
			}
			resCh := make(chan decodedXZBlock, 1)
			if sp.uncompSize > maxParallelXZBlockOut {
				// Oversized block: avoid buffering whole payload in memory; stream on demand in Read().
				streamR, sErr := buildSingleBlockXZReader(r, sp, false)
				resCh <- decodedXZBlock{streamRC: streamR, err: sErr}
				select {
				case <-ctx.Done():
					return
				case pr.results <- resCh:
				}
				continue
			}

			budget := max(int64(sp.uncompSize), 64<<10)
			if !pr.acquireMem(budget) {
				return
			}
			select {
			case <-ctx.Done():
				pr.releaseMem(budget)
				return
			case tasks <- decodeTask{span: sp, budget: budget, resCh: resCh}:
			}
			select {
			case <-ctx.Done():
				return
			case pr.results <- resCh:
			}
		}
	}()

	pr.wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer pr.wg.Done()
			for t := range tasks {
				if ctx.Err() != nil {
					pr.releaseMem(t.budget)
					close(t.resCh)
					continue
				}
				blkReader, bErr := buildSingleBlockXZReader(r, t.span, true)
				if bErr != nil {
					t.resCh <- decodedXZBlock{budget: t.budget, err: bErr}
					continue
				}
				xr, err := uxz.NewReader(blkReader)
				if err != nil {
					t.resCh <- decodedXZBlock{budget: t.budget, err: err}
					continue
				}
				out := make([]byte, t.span.uncompSize)
				n, rErr := io.ReadFull(xr, out)
				if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
					rErr = nil
				}
				if rErr != nil {
					t.resCh <- decodedXZBlock{budget: t.budget, err: rErr}
					continue
				}
				// Verify exact EOF and trailing XZ stream CRC checksum.
				var probe [1]byte
				if extra, eErr := xr.Read(probe[:]); extra > 0 || (eErr != nil && !errors.Is(eErr, io.EOF)) {
					if eErr == nil {
						eErr = errors.New("xz: block uncompressed size mismatch")
					}
					t.resCh <- decodedXZBlock{budget: t.budget, err: eErr}
					continue
				}
				t.resCh <- decodedXZBlock{data: out[:n], budget: t.budget}
			}
		}()
	}

	return pr
}

func (p *parallelXZReader) acquireMem(need int64) bool {
	p.memCond.L.Lock()
	defer p.memCond.L.Unlock()
	for p.memUsed > 0 && p.memUsed+need > maxParallelXZInFlightMem {
		if p.ctx.Err() != nil {
			return false
		}
		p.memCond.Wait()
	}
	if p.ctx.Err() != nil {
		return false
	}
	p.memUsed += need
	return true
}

func (p *parallelXZReader) releaseMem(n int64) {
	if n <= 0 {
		return
	}
	p.memCond.L.Lock()
	p.memUsed = max(p.memUsed-n, 0)
	p.memCond.Broadcast()
	p.memCond.L.Unlock()
}

func (p *parallelXZReader) Read(dst []byte) (int, error) {
	for {
		if len(p.curData) > 0 {
			n := copy(dst, p.curData)
			p.curData = p.curData[n:]
			if len(p.curData) == 0 && p.curBudget > 0 {
				p.releaseMem(p.curBudget)
				p.curBudget = 0
			}
			return n, nil
		}
		if p.curStream != nil {
			n, err := p.curStream.Read(dst)
			if errors.Is(err, io.EOF) {
				p.curStream = nil
				if n > 0 {
					return n, nil
				}
				continue
			}
			if err != nil {
				p.curStream = nil
				p.err = err
				p.cancel()
				p.memCond.L.Lock()
				p.memCond.Broadcast()
				p.memCond.L.Unlock()
			}
			return n, err
		}
		if p.err != nil {
			return 0, p.err
		}
		if p.eof {
			return 0, io.EOF
		}

		resCh, ok := <-p.results
		if !ok {
			p.eof = true
			return 0, io.EOF
		}
		blk, got := <-resCh
		if !got {
			p.eof = true
			return 0, context.Canceled
		}
		if blk.err != nil {
			p.releaseMem(blk.budget)
			p.err = blk.err
			p.cancel()
			p.memCond.L.Lock()
			p.memCond.Broadcast()
			p.memCond.L.Unlock()
			return 0, blk.err
		}
		if blk.streamRC != nil {
			xr, err := uxz.NewReader(blk.streamRC)
			if err != nil {
				p.err = err
				p.cancel()
				p.memCond.L.Lock()
				p.memCond.Broadcast()
				p.memCond.L.Unlock()
				return 0, err
			}
			p.curStream = xr
			continue
		}
		if len(blk.data) == 0 {
			p.releaseMem(blk.budget)
			continue
		}
		p.curData = blk.data
		p.curBudget = blk.budget
	}
}

func (p *parallelXZReader) Close() error {
	p.closeOnce.Do(func() {
		p.cancel()
		p.memCond.L.Lock()
		p.memCond.Broadcast()
		p.memCond.L.Unlock()
		if p.curBudget > 0 {
			p.releaseMem(p.curBudget)
			p.curBudget = 0
		}
		p.curData = nil
		p.curStream = nil
		<-p.producerDone
		p.wg.Wait()
	})
	return nil
}

// LZMADriver implements classic standalone .lzma stream compression and decompression.
type LZMADriver struct{}

func (LZMADriver) ID() string           { return "lzma" }
func (LZMADriver) Extensions() []string { return []string{".lzma"} }

func isValidLZMADictSize(d uint32) bool {
	if d < 4096 || d > 256<<20 {
		return false
	}
	if d&(d-1) == 0 {
		return true
	}
	if d%3 == 0 {
		q := d / 3
		return q&(q-1) == 0
	}
	return false
}

// MatchMagic validates the 13-byte classic LZMA-Alone header plus the leading 0x00 range-coder byte.
func (LZMADriver) MatchMagic(header []byte) bool {
	if len(header) < 14 {
		return false
	}
	if header[0] >= 225 {
		return false
	}
	dictSize := binary.LittleEndian.Uint32(header[1:5])
	if !isValidLZMADictSize(dictSize) {
		return false
	}
	uncomp := binary.LittleEndian.Uint64(header[5:13])
	if uncomp != ^uint64(0) && (uncomp == 0 || uncomp > 256<<30) {
		return false
	}
	return header[13] == 0x00
}

func (LZMADriver) NewReader(r io.Reader, _ int) (io.ReadCloser, error) {
	if _, ok := r.(io.ByteReader); !ok {
		r = bufio.NewReaderSize(r, 256<<10)
	}
	lr, err := lzma.ReaderConfig{DictCap: 128 << 20}.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(lr), nil
}

func (LZMADriver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	var dictCap int
	switch {
	case opts.Level > 0 && opts.Level <= 3:
		dictCap = 1 << 20
	case opts.Level >= 7:
		dictCap = 16 << 20
	default:
		dictCap = 4 << 20
	}
	return lzma.WriterConfig{
		DictCap: dictCap,
		Matcher: lzma.HashTable4,
	}.NewWriter(w)
}
