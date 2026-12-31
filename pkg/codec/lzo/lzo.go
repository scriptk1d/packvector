// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzo

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"runtime"
	"sync"

	"github.com/scriptk1d/packvector/pkg/codec"
)

var (
	// Standard 9-byte LZOP file magic header.
	lzopMagic = []byte{0x89, 'L', 'Z', 'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a}

	errLZONilReader    = errors.New("codec/lzo: nil reader")
	errLZONilWriter    = errors.New("codec/lzo: nil writer")
	errLZOInvalidMagic = errors.New("codec/lzo: invalid lzop magic")
	errLZOHeaderCRC    = errors.New("codec/lzo: header checksum mismatch")
	errLZOBlockCRC     = errors.New("codec/lzo: block checksum mismatch")
	errLZOBlockSize    = errors.New("codec/lzo: block size exceeds safety limit")
	errLZOMethod       = errors.New("codec/lzo: unsupported compression method")
)

const (
	lzopVersion       uint16 = 0x1040
	lzopLibVersion    uint16 = 0x20a0
	lzopVersionNeeded uint16 = 0x0940
	lzopMethodLZO1X1  uint8  = 1

	lzopFlagAdler32D    uint32 = 0x00000001
	lzopFlagAdler32C    uint32 = 0x00000002
	lzopFlagExtraField  uint32 = 0x00000040
	lzopFlagCRC32D      uint32 = 0x00000100
	lzopFlagCRC32C      uint32 = 0x00000200
	lzopFlagHeaderCRC32 uint32 = 0x00001000
	lzopFlagOSUnix      uint32 = 0x03000000

	lzopDefaultBlockSize = 256 << 10 // 256 KiB standard LZOP block
	lzopMaxBlockSize     = 64 << 20  // 64 MiB defensive cap
)

var (
	lzoDictPool = sync.Pool{
		New: func() any { return new([lzo1xHashSize]uint32) },
	}
	lzoRawBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, lzopDefaultBlockSize)
			return &b
		},
	}
	lzoCompBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, lzopDefaultBlockSize+lzopDefaultBlockSize/16+64)
			return &b
		},
	}
)

func init() {
	codec.Register(Driver{})
}

// Driver implements pure-Go LZOP (.lzo) framed LZO1X-1 stream compression and decompression.
type Driver struct{}

func (Driver) ID() string           { return "lzo" }
func (Driver) Extensions() []string { return []string{".lzo", ".lzop"} }

func (Driver) MatchMagic(header []byte) bool {
	return len(header) >= len(lzopMagic) && bytes.Equal(header[:len(lzopMagic)], lzopMagic)
}

func (Driver) NewReader(r io.Reader, concurrency int) (io.ReadCloser, error) {
	if r == nil {
		return nil, errLZONilReader
	}
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	workers = min(workers, 16)
	lr := &lzopReader{
		br:      bufio.NewReaderSize(r, 64<<10),
		workers: workers,
	}
	if err := lr.readHeader(); err != nil {
		return nil, err
	}
	if workers > 1 {
		lr.startParallel()
	}
	return lr, nil
}

func (Driver) NewWriter(w io.Writer, opts codec.Options) (io.WriteCloser, error) {
	if w == nil {
		return nil, errLZONilWriter
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	workers = min(workers, 16)
	lvl := opts.Level
	if lvl <= 0 || lvl > 9 {
		lvl = 5
	}
	lw := &lzopWriter{
		bw:      bufio.NewWriterSize(w, 256<<10),
		workers: workers,
		level:   uint8(lvl),
	}
	if err := lw.writeHeader(); err != nil {
		return nil, err
	}
	return lw, nil
}

type lzopDecJob struct {
	uncompLen  uint32
	compLen    uint32
	wantAdlerD uint32
	wantCRC32D uint32
	wantAdlerC uint32
	wantCRC32C uint32
	rawIn      []byte
	inBufPtr   *[]byte
	rawOut     []byte
	outBufPtr  *[]byte
	err        error
	eof        bool
	done       chan struct{}
}

type lzopReader struct {
	br      *bufio.Reader
	flags   uint32
	workers int
	buf     []byte
	bufPtr  *[]byte
	pos     int
	eof     bool
	rawIn   []byte
	rawOut  []byte

	// Parallel decoding pipeline (active when workers > 1).
	parallel   bool
	orderedCh  chan *lzopDecJob
	stopCh     chan struct{}
	stopOnce   sync.Once
	producerWg sync.WaitGroup
}

func (r *lzopReader) readHeader() error {
	var magic [9]byte
	if _, err := io.ReadFull(r.br, magic[:]); err != nil {
		return err
	}
	if !bytes.Equal(magic[:], lzopMagic) {
		return errLZOInvalidMagic
	}

	var hdrBuf bytes.Buffer
	tee := io.TeeReader(r.br, &hdrBuf)

	var fixed [12]byte
	if _, err := io.ReadFull(tee, fixed[:]); err != nil {
		return err
	}
	ver := binary.BigEndian.Uint16(fixed[0:2])
	method := fixed[6]
	if method != lzopMethodLZO1X1 && method != 2 && method != 3 {
		return fmt.Errorf("%w: %d", errLZOMethod, method)
	}
	flags := binary.BigEndian.Uint32(fixed[8:12])
	r.flags = flags

	// Optional filter field (4 bytes).
	if flags&0x00000800 != 0 {
		var flt [4]byte
		if _, err := io.ReadFull(tee, flt[:]); err != nil {
			return err
		}
	}

	// mode (4) + mtime_low (4) + optional mtime_high (4 if ver >= 0x0940) + nameLen (1)
	metaLen := 9
	if ver >= 0x0940 {
		metaLen = 13
	}
	var meta [13]byte
	if _, err := io.ReadFull(tee, meta[:metaLen]); err != nil {
		return err
	}
	nameLen := int(meta[metaLen-1])
	if nameLen > 0 {
		nameBuf := make([]byte, nameLen)
		if _, err := io.ReadFull(tee, nameBuf); err != nil {
			return err
		}
	}

	var wantSumBuf [4]byte
	if _, err := io.ReadFull(r.br, wantSumBuf[:]); err != nil {
		return err
	}
	wantSum := binary.BigEndian.Uint32(wantSumBuf[:])
	var gotSum uint32
	if flags&lzopFlagHeaderCRC32 != 0 {
		gotSum = crc32.ChecksumIEEE(hdrBuf.Bytes())
	} else {
		gotSum = adler32.Checksum(hdrBuf.Bytes())
	}
	if gotSum != wantSum {
		return errLZOHeaderCRC
	}

	// Skip optional extra field if present.
	if flags&lzopFlagExtraField != 0 {
		var exLenBuf [4]byte
		if _, err := io.ReadFull(r.br, exLenBuf[:]); err != nil {
			return err
		}
		exLen := int64(binary.BigEndian.Uint32(exLenBuf[:]))
		if exLen > 1<<20 {
			return errLZOBlockSize
		}
		if _, err := io.CopyN(io.Discard, r.br, exLen+4); err != nil {
			return err
		}
	}
	return nil
}

func (r *lzopReader) nextBlock() error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
		return err
	}
	uncompLen := binary.BigEndian.Uint32(lenBuf[:])
	if uncompLen == 0 {
		r.eof = true
		return io.EOF
	}
	if uncompLen > lzopMaxBlockSize {
		return errLZOBlockSize
	}

	if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
		return err
	}
	compLen := binary.BigEndian.Uint32(lenBuf[:])
	if compLen == 0 || compLen > uncompLen || compLen > lzopMaxBlockSize {
		return errLZOBlockSize
	}

	var wantAdlerD, wantCRC32D, wantAdlerC, wantCRC32C uint32
	if r.flags&lzopFlagAdler32D != 0 {
		if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
			return err
		}
		wantAdlerD = binary.BigEndian.Uint32(lenBuf[:])
	}
	if r.flags&lzopFlagCRC32D != 0 {
		if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
			return err
		}
		wantCRC32D = binary.BigEndian.Uint32(lenBuf[:])
	}
	if compLen < uncompLen {
		if r.flags&lzopFlagAdler32C != 0 {
			if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
				return err
			}
			wantAdlerC = binary.BigEndian.Uint32(lenBuf[:])
		}
		if r.flags&lzopFlagCRC32C != 0 {
			if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
				return err
			}
			wantCRC32C = binary.BigEndian.Uint32(lenBuf[:])
		}
	}

	if cap(r.rawOut) < int(uncompLen) {
		r.rawOut = make([]byte, uncompLen)
	} else {
		r.rawOut = r.rawOut[:uncompLen]
	}

	if compLen == uncompLen {
		if _, err := io.ReadFull(r.br, r.rawOut); err != nil {
			return err
		}
	} else {
		if cap(r.rawIn) < int(compLen) {
			r.rawIn = make([]byte, compLen)
		} else {
			r.rawIn = r.rawIn[:compLen]
		}
		if _, err := io.ReadFull(r.br, r.rawIn); err != nil {
			return err
		}
		if r.flags&lzopFlagAdler32C != 0 && adler32.Checksum(r.rawIn) != wantAdlerC {
			return errLZOBlockCRC
		}
		if r.flags&lzopFlagCRC32C != 0 && crc32.ChecksumIEEE(r.rawIn) != wantCRC32C {
			return errLZOBlockCRC
		}
		decN, err := decompressLZO1X(r.rawIn, r.rawOut)
		if err != nil {
			return err
		}
		if decN != int(uncompLen) {
			return errLZOOutputOverrun
		}
	}

	if r.flags&lzopFlagAdler32D != 0 && adler32.Checksum(r.rawOut) != wantAdlerD {
		return errLZOBlockCRC
	}
	if r.flags&lzopFlagCRC32D != 0 && crc32.ChecksumIEEE(r.rawOut) != wantCRC32D {
		return errLZOBlockCRC
	}

	r.buf = r.rawOut
	r.pos = 0
	return nil
}

func (r *lzopReader) releaseCurBuf() {
	if r.bufPtr != nil {
		lzoRawBufPool.Put(r.bufPtr)
		r.bufPtr = nil
	}
	r.buf = nil
	r.pos = 0
}

func (r *lzopReader) readBlockJob() *lzopDecJob {
	job := &lzopDecJob{done: make(chan struct{}, 1)}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
		job.err = err
		return job
	}
	uncompLen := binary.BigEndian.Uint32(lenBuf[:])
	if uncompLen == 0 {
		job.eof = true
		return job
	}
	if uncompLen > lzopMaxBlockSize {
		job.err = errLZOBlockSize
		return job
	}
	if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
		job.err = err
		return job
	}
	compLen := binary.BigEndian.Uint32(lenBuf[:])
	if compLen == 0 || compLen > uncompLen || compLen > lzopMaxBlockSize {
		job.err = errLZOBlockSize
		return job
	}
	job.uncompLen = uncompLen
	job.compLen = compLen

	if r.flags&lzopFlagAdler32D != 0 {
		if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
			job.err = err
			return job
		}
		job.wantAdlerD = binary.BigEndian.Uint32(lenBuf[:])
	}
	if r.flags&lzopFlagCRC32D != 0 {
		if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
			job.err = err
			return job
		}
		job.wantCRC32D = binary.BigEndian.Uint32(lenBuf[:])
	}
	if compLen < uncompLen {
		if r.flags&lzopFlagAdler32C != 0 {
			if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
				job.err = err
				return job
			}
			job.wantAdlerC = binary.BigEndian.Uint32(lenBuf[:])
		}
		if r.flags&lzopFlagCRC32C != 0 {
			if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
				job.err = err
				return job
			}
			job.wantCRC32C = binary.BigEndian.Uint32(lenBuf[:])
		}
	}

	if compLen == uncompLen {
		if int(uncompLen) <= lzopDefaultBlockSize {
			bp := lzoRawBufPool.Get().(*[]byte)
			job.outBufPtr = bp
			job.rawOut = (*bp)[:uncompLen]
		} else {
			job.rawOut = make([]byte, uncompLen)
		}
		if _, err := io.ReadFull(r.br, job.rawOut); err != nil {
			job.err = err
		}
		return job
	}

	if int(compLen) <= lzopDefaultBlockSize+lzopDefaultBlockSize/16+64 {
		bp := lzoCompBufPool.Get().(*[]byte)
		job.inBufPtr = bp
		job.rawIn = (*bp)[:compLen]
	} else {
		job.rawIn = make([]byte, compLen)
	}
	if _, err := io.ReadFull(r.br, job.rawIn); err != nil {
		job.err = err
	}
	return job
}

func (r *lzopReader) decodeBlockJob(job *lzopDecJob) {
	if job.err != nil || job.eof {
		return
	}
	if job.compLen < job.uncompLen {
		if r.flags&lzopFlagAdler32C != 0 && adler32.Checksum(job.rawIn) != job.wantAdlerC {
			job.err = errLZOBlockCRC
			return
		}
		if r.flags&lzopFlagCRC32C != 0 && crc32.ChecksumIEEE(job.rawIn) != job.wantCRC32C {
			job.err = errLZOBlockCRC
			return
		}
		if int(job.uncompLen) <= lzopDefaultBlockSize {
			bp := lzoRawBufPool.Get().(*[]byte)
			job.outBufPtr = bp
			job.rawOut = (*bp)[:job.uncompLen]
		} else {
			job.rawOut = make([]byte, job.uncompLen)
		}
		decN, err := decompressLZO1X(job.rawIn, job.rawOut)
		if job.inBufPtr != nil {
			lzoCompBufPool.Put(job.inBufPtr)
			job.inBufPtr = nil
		}
		job.rawIn = nil
		if err != nil {
			job.err = err
			return
		}
		if decN != int(job.uncompLen) {
			job.err = errLZOOutputOverrun
			return
		}
	}
	if r.flags&lzopFlagAdler32D != 0 && adler32.Checksum(job.rawOut) != job.wantAdlerD {
		job.err = errLZOBlockCRC
		return
	}
	if r.flags&lzopFlagCRC32D != 0 && crc32.ChecksumIEEE(job.rawOut) != job.wantCRC32D {
		job.err = errLZOBlockCRC
		return
	}
}

func (r *lzopReader) startParallel() {
	r.parallel = true
	queueCap := r.workers * 2
	r.orderedCh = make(chan *lzopDecJob, queueCap)
	r.stopCh = make(chan struct{})
	workCh := make(chan *lzopDecJob, queueCap)

	var workersWg sync.WaitGroup
	for range r.workers {
		workersWg.Add(1)
		go func() {
			defer workersWg.Done()
			for job := range workCh {
				r.decodeBlockJob(job)
				job.done <- struct{}{}
			}
		}()
	}

	r.producerWg.Add(1)
	go func() {
		defer func() {
			close(workCh)
			workersWg.Wait()
			close(r.orderedCh)
			r.producerWg.Done()
		}()
		for {
			select {
			case <-r.stopCh:
				return
			default:
			}
			job := r.readBlockJob()
			if job.eof || job.err != nil {
				job.done <- struct{}{}
				select {
				case r.orderedCh <- job:
				case <-r.stopCh:
				}
				return
			}
			select {
			case r.orderedCh <- job:
			case <-r.stopCh:
				if job.inBufPtr != nil {
					lzoCompBufPool.Put(job.inBufPtr)
				}
				if job.outBufPtr != nil {
					lzoRawBufPool.Put(job.outBufPtr)
				}
				return
			}
			select {
			case workCh <- job:
			case <-r.stopCh:
				job.done <- struct{}{}
				return
			}
		}
	}()
}

func (r *lzopReader) nextParallelBlock() error {
	r.releaseCurBuf()
	job, ok := <-r.orderedCh
	if !ok {
		r.eof = true
		return io.EOF
	}
	<-job.done
	if job.inBufPtr != nil {
		lzoCompBufPool.Put(job.inBufPtr)
		job.inBufPtr = nil
	}
	if job.eof {
		r.eof = true
		return io.EOF
	}
	if job.err != nil {
		if job.outBufPtr != nil {
			lzoRawBufPool.Put(job.outBufPtr)
		}
		return job.err
	}
	r.buf = job.rawOut
	r.bufPtr = job.outBufPtr
	r.pos = 0
	return nil
}

func (r *lzopReader) Read(p []byte) (int, error) {
	if r.eof {
		return 0, io.EOF
	}
	if r.pos >= len(r.buf) {
		var err error
		if r.parallel {
			err = r.nextParallelBlock()
		} else {
			err = r.nextBlock()
		}
		if err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf[r.pos:])
	r.pos += n
	return n, nil
}

func (r *lzopReader) Close() error {
	if r.parallel {
		r.stopOnce.Do(func() { close(r.stopCh) })
		for job := range r.orderedCh {
			<-job.done
			if job.inBufPtr != nil {
				lzoCompBufPool.Put(job.inBufPtr)
			}
			if job.outBufPtr != nil {
				lzoRawBufPool.Put(job.outBufPtr)
			}
		}
		r.producerWg.Wait()
	}
	r.releaseCurBuf()
	return nil
}

type lzoBlockResult struct {
	rawLen  uint32
	compPtr *[]byte
	adler   uint32
	stored  bool
}

type lzoBlockTask struct {
	rawPtr *[]byte
	resCh  chan lzoBlockResult
}

type lzopWriter struct {
	bw         *bufio.Writer
	workers    int
	level      uint8
	curPtr     *[]byte
	started    bool
	tasks      chan lzoBlockTask
	results    chan (<-chan lzoBlockResult)
	workerWG   sync.WaitGroup
	writerDone chan error
	closed     bool
}

func (w *lzopWriter) writeHeader() error {
	flags := lzopFlagAdler32D | lzopFlagOSUnix
	var hdr [25]byte
	binary.BigEndian.PutUint16(hdr[0:2], lzopVersion)
	binary.BigEndian.PutUint16(hdr[2:4], lzopLibVersion)
	binary.BigEndian.PutUint16(hdr[4:6], lzopVersionNeeded)
	hdr[6] = lzopMethodLZO1X1
	hdr[7] = w.level
	binary.BigEndian.PutUint32(hdr[8:12], flags)
	binary.BigEndian.PutUint32(hdr[12:16], 0o100644) // mode
	// mtime_low (16:20), mtime_high (20:24), name_len (24) = 0

	var sum [4]byte
	binary.BigEndian.PutUint32(sum[:], adler32.Checksum(hdr[:]))

	if _, err := w.bw.Write(lzopMagic); err != nil {
		return err
	}
	if _, err := w.bw.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.bw.Write(sum[:])
	return err
}

func (w *lzopWriter) ensureParallel() {
	if w.started || w.workers <= 1 {
		return
	}
	w.started = true
	win := min(max(w.workers*2, 4), 32)
	w.tasks = make(chan lzoBlockTask, win)
	w.results = make(chan (<-chan lzoBlockResult), win)
	w.writerDone = make(chan error, 1)

	w.workerWG.Add(w.workers)
	for range w.workers {
		go func() {
			defer w.workerWG.Done()
			dict := lzoDictPool.Get().(*[lzo1xHashSize]uint32)
			defer lzoDictPool.Put(dict)
			for task := range w.tasks {
				raw := *task.rawPtr
				sum := adler32.Checksum(raw)
				compPtr := lzoCompBufPool.Get().(*[]byte)
				comp := compressLZO1X(raw, (*compPtr)[:0], dict)
				stored := len(comp) >= len(raw)
				if stored {
					comp = append(comp[:0], raw...)
				}
				*compPtr = comp
				*task.rawPtr = raw[:0]
				lzoRawBufPool.Put(task.rawPtr)
				task.resCh <- lzoBlockResult{
					rawLen:  uint32(len(raw)),
					compPtr: compPtr,
					adler:   sum,
					stored:  stored,
				}
			}
		}()
	}

	go func() {
		var hdr [12]byte
		var writeErr error
		for resCh := range w.results {
			res := <-resCh
			if writeErr == nil {
				comp := *res.compPtr
				binary.BigEndian.PutUint32(hdr[0:4], res.rawLen)
				binary.BigEndian.PutUint32(hdr[4:8], uint32(len(comp)))
				binary.BigEndian.PutUint32(hdr[8:12], res.adler)
				if _, err := w.bw.Write(hdr[:]); err != nil {
					writeErr = err
				} else if _, err := w.bw.Write(comp); err != nil {
					writeErr = err
				}
			}
			*res.compPtr = (*res.compPtr)[:0]
			lzoCompBufPool.Put(res.compPtr)
		}
		w.writerDone <- writeErr
	}()
}

func (w *lzopWriter) flushBlock(rawPtr *[]byte) error {
	if w.workers <= 1 {
		raw := *rawPtr
		sum := adler32.Checksum(raw)
		dict := lzoDictPool.Get().(*[lzo1xHashSize]uint32)
		compPtr := lzoCompBufPool.Get().(*[]byte)
		comp := compressLZO1X(raw, (*compPtr)[:0], dict)
		lzoDictPool.Put(dict)
		payload := comp
		if len(comp) >= len(raw) {
			payload = raw
		}
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(raw)))
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
		binary.BigEndian.PutUint32(hdr[8:12], sum)
		_, err := w.bw.Write(hdr[:])
		if err == nil {
			_, err = w.bw.Write(payload)
		}
		*compPtr = comp[:0]
		lzoCompBufPool.Put(compPtr)
		*rawPtr = raw[:0]
		lzoRawBufPool.Put(rawPtr)
		return err
	}

	w.ensureParallel()
	resCh := make(chan lzoBlockResult, 1)
	w.results <- resCh
	w.tasks <- lzoBlockTask{rawPtr: rawPtr, resCh: resCh}
	return nil
}

func (w *lzopWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	total := len(p)
	for len(p) > 0 {
		if w.curPtr == nil {
			ptr := lzoRawBufPool.Get().(*[]byte)
			*ptr = (*ptr)[:0]
			w.curPtr = ptr
		}
		cur := *w.curPtr
		space := lzopDefaultBlockSize - len(cur)
		take := min(len(p), space)
		cur = append(cur, p[:take]...)
		*w.curPtr = cur
		p = p[take:]
		if len(cur) == lzopDefaultBlockSize {
			ptr := w.curPtr
			w.curPtr = nil
			if err := w.flushBlock(ptr); err != nil {
				return total - len(p), err
			}
		}
	}
	return total, nil
}

func (w *lzopWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	var firstErr error
	if w.curPtr != nil {
		ptr := w.curPtr
		w.curPtr = nil
		if len(*ptr) > 0 {
			firstErr = w.flushBlock(ptr)
		} else {
			lzoRawBufPool.Put(ptr)
		}
	}
	if w.started {
		close(w.tasks)
		w.workerWG.Wait()
		close(w.results)
		if err := <-w.writerDone; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return firstErr
	}
	// End-of-stream marker: uncompressed_size = 0 (4 zero bytes).
	var eofMark [4]byte
	if _, err := w.bw.Write(eofMark[:]); err != nil {
		return err
	}
	return w.bw.Flush()
}
