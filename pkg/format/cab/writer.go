// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cab

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/flate"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	cabChunkSize   = 32768
	cabHybridLimit = 16 << 20
)

var (
	cabFlatePools [10]sync.Pool
	cabBufPool    = sync.Pool{
		New: func() any {
			b := new(bytes.Buffer)
			b.Grow(cabChunkSize + 64)
			return b
		},
	}
	cabSpoolPool = sync.Pool{
		New: func() any {
			return &cabSpool{}
		},
	}
)

func acquireCABFlateWriter(dst io.Writer, level int) (*flate.Writer, error) {
	if level >= 1 && level < len(cabFlatePools) {
		if fw, _ := cabFlatePools[level].Get().(*flate.Writer); fw != nil {
			fw.Reset(dst)
			return fw, nil
		}
	}
	return flate.NewWriter(dst, level)
}

func releaseCABFlateWriter(fw *flate.Writer, level int) {
	if fw == nil {
		return
	}
	fw.Reset(io.Discard)
	if level >= 1 && level < len(cabFlatePools) {
		cabFlatePools[level].Put(fw)
	}
}

func getCABBuf() *bytes.Buffer {
	b := cabBufPool.Get().(*bytes.Buffer)
	b.Reset()
	return b
}

func putCABBuf(b *bytes.Buffer) {
	if b == nil || b.Cap() > (256<<10) {
		return
	}
	b.Reset()
	cabBufPool.Put(b)
}

func getCABSpool() *cabSpool {
	s := cabSpoolPool.Get().(*cabSpool)
	s.mem.Reset()
	s.tmp = nil
	s.spilled = false
	s.size = 0
	return s
}

func putCABSpool(s *cabSpool) {
	if s == nil {
		return
	}
	s.cleanup()
	if s.mem.Cap() <= cabHybridLimit {
		cabSpoolPool.Put(s)
	}
}

func newCABWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("cab: output writer is nil")
	}
	compType := uint16(compMSZIP)
	level := opts.Level
	if level == 0 || strings.EqualFold(opts.CodecID, "store") || strings.EqualFold(opts.CodecID, "none") {
		compType = compNone
		level = 0
	} else if level < 1 || level > 9 {
		level = flate.BestCompression
	}
	return &cabWriter{
		ctx:         ctx,
		out:         w,
		compType:    compType,
		level:       level,
		concurrency: opts.Concurrency,
		spool:       getCABSpool(),
	}, nil
}

type cabSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *cabSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.mem.Len()+len(p) > cabHybridLimit {
		f, err := os.CreateTemp("", "packvector-cab-*.spool")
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

func (s *cabSpool) openReader() (io.Reader, error) {
	if !s.spilled {
		return bytes.NewReader(s.mem.Bytes()), nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.tmp, nil
}

func (s *cabSpool) cleanup() {
	s.mem.Reset()
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type cabWrittenFile struct {
	name      string
	folderOff uint32
	size      uint32
	modTime   time.Time
	attribs   uint16
}

type cabWriter struct {
	ctx         context.Context
	out         io.Writer
	compType    uint16
	level       int
	concurrency int
	spool       *cabSpool
	files       []cabWrittenFile
	mu          sync.Mutex
	closed      bool
	active      bool
	batchActive bool
}

var _ vfs.BatchArchiveWriter = (*cabWriter)(nil)

func (cw *cabWriter) SetComment(string) error { return nil }

func (cw *cabWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." || hdr.Mode.IsDir() || hdr.Mode&fs.ModeSymlink != 0 {
		// CAB containers represent files relative to folder root; directories are implicit in paths.
		return cabNoopCloser{}, nil
	}

	cw.mu.Lock()
	if cw.closed {
		cw.mu.Unlock()
		return nil, errors.New("cab: writer is closed")
	}
	if cw.active || cw.batchActive {
		cw.mu.Unlock()
		return nil, errors.New("cab: concurrent CreateEntry streams are not supported")
	}
	cw.active = true
	if !cw.spool.spilled && hdr.UncompressedSize > 0 && cw.spool.size+hdr.UncompressedSize <= cabHybridLimit {
		cw.spool.mem.Grow(int(hdr.UncompressedSize))
	}
	startOff := uint32(cw.spool.size)
	cw.mu.Unlock()

	return &cabEntryWriter{
		cw:        cw,
		cleanPath: cleanPath,
		hdr:       hdr,
		startOff:  startOff,
	}, nil
}

type cabNoopCloser struct{}

func (cabNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (cabNoopCloser) Close() error                { return nil }

type cabEntryWriter struct {
	cw        *cabWriter
	cleanPath string
	hdr       vfs.EntryHeader
	startOff  uint32
	written   uint32
	closed    bool
}

func (ew *cabEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("cab: write to closed entry")
	}
	n, err := ew.cw.spool.Write(p)
	ew.written += uint32(n)
	return n, err
}

func (ew *cabEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	ew.cw.mu.Lock()
	defer ew.cw.mu.Unlock()
	ew.cw.active = false
	if ew.cw.closed {
		return errors.New("cab: writer is closed")
	}

	cabPath := strings.ReplaceAll(ew.cleanPath, "/", "\\")
	attribs := uint16(0x0020) // FILE_ATTRIBUTE_ARCHIVE
	if ew.hdr.Mode != 0 && ew.hdr.Mode.Perm()&0o200 == 0 {
		attribs |= 0x0001 // READONLY
	}
	for i := 0; i < len(cabPath); i++ {
		if cabPath[i] >= 0x80 {
			attribs |= attribUTF8
			break
		}
	}

	ew.cw.files = append(ew.cw.files, cabWrittenFile{
		name:      cabPath,
		folderOff: ew.startOff,
		size:      ew.written,
		modTime:   ew.hdr.ModTime,
		attribs:   attribs,
	})
	return nil
}

func writeCABBlock(dst *cabSpool, payload []byte, rawLen int) error {
	var cfDataHdr [8]byte
	binary.LittleEndian.PutUint16(cfDataHdr[4:6], uint16(len(payload)))
	binary.LittleEndian.PutUint16(cfDataHdr[6:8], uint16(rawLen))
	csum := cabDataChecksum(payload, cabDataChecksum(cfDataHdr[4:8], 0))
	binary.LittleEndian.PutUint32(cfDataHdr[0:4], csum)
	if _, err := dst.Write(cfDataHdr[:]); err != nil {
		return err
	}
	_, err := dst.Write(payload)
	return err
}

type cabBatchSlot struct {
	skip    bool
	cabPath string
	attribs uint16
	modTime time.Time
	payload *cabSpool
	err     error
}

func (cw *cabWriter) readBatchItem(ctx context.Context, it vfs.BatchItem) cabBatchSlot {
	if err := ctx.Err(); err != nil {
		return cabBatchSlot{err: err}
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(it.Header.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." || it.Header.Mode.IsDir() || it.Header.Mode&fs.ModeSymlink != 0 {
		return cabBatchSlot{skip: true}
	}

	raw := getCABSpool()
	if it.Open != nil {
		rc, err := it.Open(ctx)
		if err != nil {
			putCABSpool(raw)
			return cabBatchSlot{err: err}
		}
		if it.Header.UncompressedSize > 0 {
			raw.mem.Grow(int(min(it.Header.UncompressedSize, int64(cabHybridLimit))))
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
				if _, wErr := raw.Write(buf[:n]); wErr != nil {
					readErr = wErr
					break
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
			putCABSpool(raw)
			return cabBatchSlot{err: readErr}
		}
	}

	cabPath := strings.ReplaceAll(cleanPath, "/", "\\")
	attribs := uint16(0x0020)
	if it.Header.Mode != 0 && it.Header.Mode.Perm()&0o200 == 0 {
		attribs |= 0x0001
	}
	for i := 0; i < len(cabPath); i++ {
		if cabPath[i] >= 0x80 {
			attribs |= attribUTF8
			break
		}
	}
	return cabBatchSlot{
		cabPath: cabPath,
		attribs: attribs,
		modTime: it.Header.ModTime,
		payload: raw,
	}
}

// WriteBatch concurrently ingests queued entries into the solid CAB folder spool
// deterministically in input order.
func (cw *cabWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	cw.mu.Lock()
	if cw.closed {
		cw.mu.Unlock()
		return errors.New("cab: writer is closed")
	}
	if cw.active || cw.batchActive {
		cw.mu.Unlock()
		return errors.New("cab: concurrent WriteBatch and CreateEntry streams are not supported")
	}
	cw.batchActive = true
	cw.mu.Unlock()

	defer func() {
		cw.mu.Lock()
		cw.batchActive = false
		cw.mu.Unlock()
	}()

	workers := cw.concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	if workers == 1 {
		for it := range items {
			slot := cw.readBatchItem(ctx, it)
			err := cw.commitBatchSlot(slot, onBytes)
			if err != nil {
				return err
			}
		}
		return nil
	}

	type cabItemJob struct {
		item  vfs.BatchItem
		resCh chan cabBatchSlot
	}
	window := max(workers*2, 4)
	taskCh := make(chan cabItemJob, window)
	orderedResults := make(chan (<-chan cabBatchSlot), window)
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
			resCh := make(chan cabBatchSlot, 1)
			select {
			case <-runCtx.Done():
				return
			case orderedResults <- resCh:
			}
			select {
			case <-runCtx.Done():
				close(resCh)
				return
			case taskCh <- cabItemJob{item: it, resCh: resCh}:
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
				job.resCh <- cw.readBatchItem(runCtx, job.item)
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
			putCABSpool(slot.payload)
			continue
		}
		if err := cw.commitBatchSlot(slot, onBytes); err != nil {
			firstErr = err
			cancel()
		}
	}
	wg.Wait()
	return firstErr
}

func (cw *cabWriter) commitBatchSlot(slot cabBatchSlot, onBytes func(rawDelta, compDelta int64)) error {
	if slot.payload != nil {
		defer putCABSpool(slot.payload)
	}
	if slot.err != nil {
		return slot.err
	}
	if slot.skip {
		return nil
	}

	startOff := uint32(cw.spool.size)
	size := slot.payload.size
	if !slot.payload.spilled {
		b := slot.payload.mem.Bytes()
		if len(b) > 0 {
			if _, err := cw.spool.Write(b); err != nil {
				return err
			}
		}
	} else if size > 0 {
		if _, err := slot.payload.tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		copyBuf := vfs.GetLargeBuf()
		_, err := io.CopyBuffer(cw.spool, slot.payload.tmp, copyBuf)
		vfs.PutLargeBuf(copyBuf)
		if err != nil {
			return err
		}
	}

	cw.files = append(cw.files, cabWrittenFile{
		name:      slot.cabPath,
		folderOff: startOff,
		size:      uint32(size),
		modTime:   slot.modTime,
		attribs:   slot.attribs,
	})
	if onBytes != nil && size > 0 {
		onBytes(size, size)
	}
	return nil
}

func (cw *cabWriter) compressFolderBlocks(srcReader io.Reader, dst *cabSpool) (uint16, error) {
	if cw.spool.size == 0 {
		return 0, nil
	}
	numBlocks := int((cw.spool.size + cabChunkSize - 1) / cabChunkSize)
	if numBlocks > 0xFFFF {
		return 0, errors.New("cab: folder exceeds 65535 CFDATA blocks")
	}

	if !cw.spool.spilled && cw.compType == compNone {
		src := cw.spool.mem.Bytes()
		dst.mem.Grow(min(len(src)+numBlocks*8, cabHybridLimit))
		var cCFData uint16
		for off := 0; off < len(src); off += cabChunkSize {
			end := min(off+cabChunkSize, len(src))
			if err := writeCABBlock(dst, src[off:end], end-off); err != nil {
				return 0, err
			}
			cCFData++
		}
		return cCFData, nil
	}

	if cw.compType == compNone {
		rawBuf := vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(rawBuf)
		var cCFData uint16
		for {
			n, rErr := io.ReadFull(srcReader, rawBuf)
			if n > 0 {
				if err := writeCABBlock(dst, rawBuf[:n], n); err != nil {
					return 0, err
				}
				cCFData++
			}
			if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
				break
			}
			if rErr != nil {
				return 0, rErr
			}
		}
		return cCFData, nil
	}

	// Maximum/ultra mode (level >= 7): keep cross-block dictionary dependency via flate.NewWriterDict.
	if cw.level >= 7 {
		fb := getCABBuf()
		defer putCABBuf(fb)
		if !cw.spool.spilled {
			src := cw.spool.mem.Bytes()
			dst.mem.Grow(min(max(len(src)/2, 4096), cabHybridLimit))
			var prevDict []byte
			var cCFData uint16
			for off := 0; off < len(src); off += cabChunkSize {
				end := min(off+cabChunkSize, len(src))
				chunk := src[off:end]
				fb.Reset()
				fb.WriteString("CK")
				if len(prevDict) == 0 {
					fw, fErr := acquireCABFlateWriter(fb, cw.level)
					if fErr != nil {
						return 0, fErr
					}
					_, wErr := fw.Write(chunk)
					cErr := fw.Close()
					releaseCABFlateWriter(fw, cw.level)
					if wErr != nil {
						return 0, wErr
					}
					if cErr != nil {
						return 0, cErr
					}
				} else {
					fw, fErr := flate.NewWriterDict(fb, cw.level, prevDict)
					if fErr != nil {
						return 0, fErr
					}
					if _, wErr := fw.Write(chunk); wErr != nil {
						return 0, wErr
					}
					if cErr := fw.Close(); cErr != nil {
						return 0, cErr
					}
				}
				if err := writeCABBlock(dst, fb.Bytes(), len(chunk)); err != nil {
					return 0, err
				}
				prevDict = chunk
				cCFData++
			}
			return cCFData, nil
		}

		rawBuf := vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(rawBuf)
		prevDict := make([]byte, 0, cabChunkSize)
		var cCFData uint16
		for {
			n, rErr := io.ReadFull(srcReader, rawBuf)
			if n > 0 {
				chunk := rawBuf[:n]
				fb.Reset()
				fb.WriteString("CK")
				if len(prevDict) == 0 {
					fw, fErr := acquireCABFlateWriter(fb, cw.level)
					if fErr != nil {
						return 0, fErr
					}
					_, wErr := fw.Write(chunk)
					cErr := fw.Close()
					releaseCABFlateWriter(fw, cw.level)
					if wErr != nil {
						return 0, wErr
					}
					if cErr != nil {
						return 0, cErr
					}
				} else {
					fw, fErr := flate.NewWriterDict(fb, cw.level, prevDict)
					if fErr != nil {
						return 0, fErr
					}
					if _, wErr := fw.Write(chunk); wErr != nil {
						return 0, wErr
					}
					if cErr := fw.Close(); cErr != nil {
						return 0, cErr
					}
				}
				if err := writeCABBlock(dst, fb.Bytes(), n); err != nil {
					return 0, err
				}
				prevDict = append(prevDict[:0], chunk...)
				cCFData++
			}
			if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
				break
			}
			if rErr != nil {
				return 0, rErr
			}
		}
		return cCFData, nil
	}

	// Fast/balanced MSZIP mode (level <= 6): independent 32 KiB blocks with pooled flate.Writers.
	workers := cw.concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	if workers > numBlocks {
		workers = numBlocks
	}

	if workers <= 1 || numBlocks < 2 {
		fb := getCABBuf()
		defer putCABBuf(fb)
		fw, err := acquireCABFlateWriter(io.Discard, cw.level)
		if err != nil {
			return 0, err
		}
		defer releaseCABFlateWriter(fw, cw.level)

		var cCFData uint16
		if !cw.spool.spilled {
			src := cw.spool.mem.Bytes()
			dst.mem.Grow(min(max(len(src)/2, 4096), cabHybridLimit))
			for off := 0; off < len(src); off += cabChunkSize {
				end := min(off+cabChunkSize, len(src))
				chunk := src[off:end]
				fb.Reset()
				fb.WriteString("CK")
				fw.Reset(fb)
				if _, wErr := fw.Write(chunk); wErr != nil {
					return 0, wErr
				}
				if cErr := fw.Close(); cErr != nil {
					return 0, cErr
				}
				if err := writeCABBlock(dst, fb.Bytes(), len(chunk)); err != nil {
					return 0, err
				}
				cCFData++
			}
			return cCFData, nil
		}

		rawBuf := vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(rawBuf)
		for {
			n, rErr := io.ReadFull(srcReader, rawBuf)
			if n > 0 {
				fb.Reset()
				fb.WriteString("CK")
				fw.Reset(fb)
				if _, wErr := fw.Write(rawBuf[:n]); wErr != nil {
					return 0, wErr
				}
				if cErr := fw.Close(); cErr != nil {
					return 0, cErr
				}
				if err := writeCABBlock(dst, fb.Bytes(), n); err != nil {
					return 0, err
				}
				cCFData++
			}
			if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
				break
			}
			if rErr != nil {
				return 0, rErr
			}
		}
		return cCFData, nil
	}

	// Zero-copy parallel batch compression when uncompressed spool sits contiguously in memory.
	if !cw.spool.spilled {
		src := cw.spool.mem.Bytes()
		dst.mem.Grow(min(max(len(src)/2, 4096), cabHybridLimit))
		type cabBlockSlot struct {
			buf *bytes.Buffer
			hdr [8]byte
			err error
		}
		batchCap := min(numBlocks, max(workers*8, 16))
		slots := make([]cabBlockSlot, batchCap)
		var cCFData uint16
		baseCtx := cw.ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}

		for baseBlk := 0; baseBlk < numBlocks; baseBlk += batchCap {
			if err := baseCtx.Err(); err != nil {
				return 0, err
			}
			cnt := min(batchCap, numBlocks-baseBlk)
			var next atomic.Int64
			var wg sync.WaitGroup
			wCnt := min(workers, cnt)
			wg.Add(wCnt)
			for range wCnt {
				go func() {
					defer wg.Done()
					fw, fErr := acquireCABFlateWriter(io.Discard, cw.level)
					if fErr == nil {
						defer releaseCABFlateWriter(fw, cw.level)
					}
					for {
						if baseCtx.Err() != nil {
							return
						}
						k := int(next.Add(1) - 1)
						if k >= cnt {
							return
						}
						if fErr != nil {
							slots[k].err = fErr
							continue
						}
						blkIdx := baseBlk + k
						off := blkIdx * cabChunkSize
						end := min(off+cabChunkSize, len(src))
						chunk := src[off:end]
						fb := getCABBuf()
						fb.WriteString("CK")
						fw.Reset(fb)
						if _, wErr := fw.Write(chunk); wErr != nil {
							putCABBuf(fb)
							slots[k].err = wErr
							continue
						}
						if cErr := fw.Close(); cErr != nil {
							putCABBuf(fb)
							slots[k].err = cErr
							continue
						}
						payload := fb.Bytes()
						var hdr [8]byte
						binary.LittleEndian.PutUint16(hdr[4:6], uint16(len(payload)))
						binary.LittleEndian.PutUint16(hdr[6:8], uint16(len(chunk)))
						csum := cabDataChecksum(payload, cabDataChecksum(hdr[4:8], 0))
						binary.LittleEndian.PutUint32(hdr[0:4], csum)
						slots[k] = cabBlockSlot{buf: fb, hdr: hdr}
					}
				}()
			}
			wg.Wait()
			var writeErr error
			for k := 0; k < cnt; k++ {
				sl := slots[k]
				if writeErr == nil {
					if sl.err != nil {
						writeErr = sl.err
					} else if _, wErr := dst.Write(sl.hdr[:]); wErr != nil {
						writeErr = wErr
					} else if _, wErr := dst.Write(sl.buf.Bytes()); wErr != nil {
						writeErr = wErr
					} else {
						cCFData++
					}
				}
				putCABBuf(sl.buf)
				slots[k] = cabBlockSlot{}
			}
			if writeErr != nil {
				return 0, writeErr
			}
			if err := baseCtx.Err(); err != nil {
				return 0, err
			}
		}
		return cCFData, nil
	}

	type cabBlockResult struct {
		buf *bytes.Buffer
		hdr [8]byte
		err error
	}
	type cabBlockTask struct {
		raw   []byte
		resCh chan cabBlockResult
	}

	window := max(workers*2, 4)
	taskCh := make(chan cabBlockTask, window)
	orderedResults := make(chan (<-chan cabBlockResult), window)

	baseCtx := cw.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	runCtx, cancel := context.WithCancel(baseCtx)
	defer cancel()

	var prodErrMu sync.Mutex
	var prodErr error
	setProdErr := func(err error) {
		if err == nil {
			return
		}
		prodErrMu.Lock()
		if prodErr == nil {
			prodErr = err
		}
		prodErrMu.Unlock()
	}

	go func() {
		defer close(taskCh)
		defer close(orderedResults)
		for {
			if runCtx.Err() != nil {
				setProdErr(runCtx.Err())
				return
			}
			rawBuf := vfs.GetSmallBuf()
			n, rErr := io.ReadFull(srcReader, rawBuf)
			if n > 0 {
				resCh := make(chan cabBlockResult, 1)
				select {
				case <-runCtx.Done():
					vfs.PutSmallBuf(rawBuf)
					setProdErr(runCtx.Err())
					return
				case orderedResults <- resCh:
				}
				select {
				case <-runCtx.Done():
					vfs.PutSmallBuf(rawBuf)
					close(resCh)
					setProdErr(runCtx.Err())
					return
				case taskCh <- cabBlockTask{raw: rawBuf[:n], resCh: resCh}:
				}
			} else {
				vfs.PutSmallBuf(rawBuf)
			}
			if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
				return
			}
			if rErr != nil {
				setProdErr(rErr)
				cancel()
				return
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			fw, fErr := acquireCABFlateWriter(io.Discard, cw.level)
			if fErr == nil {
				defer releaseCABFlateWriter(fw, cw.level)
			}
			for task := range taskCh {
				if runCtx.Err() != nil {
					vfs.PutSmallBuf(task.raw)
					close(task.resCh)
					continue
				}
				if fErr != nil {
					vfs.PutSmallBuf(task.raw)
					task.resCh <- cabBlockResult{err: fErr}
					cancel()
					continue
				}
				fb := getCABBuf()
				fb.WriteString("CK")
				fw.Reset(fb)
				_, wErr := fw.Write(task.raw)
				cErr := fw.Close()
				rawLen := len(task.raw)
				vfs.PutSmallBuf(task.raw)
				if wErr != nil {
					putCABBuf(fb)
					task.resCh <- cabBlockResult{err: wErr}
					cancel()
					continue
				}
				if cErr != nil {
					putCABBuf(fb)
					task.resCh <- cabBlockResult{err: cErr}
					cancel()
					continue
				}
				payload := fb.Bytes()
				var hdr [8]byte
				binary.LittleEndian.PutUint16(hdr[4:6], uint16(len(payload)))
				binary.LittleEndian.PutUint16(hdr[6:8], uint16(rawLen))
				csum := cabDataChecksum(payload, cabDataChecksum(hdr[4:8], 0))
				binary.LittleEndian.PutUint32(hdr[0:4], csum)
				task.resCh <- cabBlockResult{buf: fb, hdr: hdr}
			}
		}()
	}

	var cCFData uint16
	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		if firstErr == nil {
			firstErr = err
		} else if baseCtx.Err() == nil && errors.Is(firstErr, context.Canceled) && !errors.Is(err, context.Canceled) {
			firstErr = err
		}
	}
	for resCh := range orderedResults {
		res, ok := <-resCh
		if !ok {
			recordErr(runCtx.Err())
			continue
		}
		if firstErr != nil {
			recordErr(res.err)
			putCABBuf(res.buf)
			continue
		}
		if res.err != nil {
			putCABBuf(res.buf)
			recordErr(res.err)
			cancel()
			continue
		}
		if _, wErr := dst.Write(res.hdr[:]); wErr != nil {
			putCABBuf(res.buf)
			recordErr(wErr)
			cancel()
			continue
		}
		if _, wErr := dst.Write(res.buf.Bytes()); wErr != nil {
			putCABBuf(res.buf)
			recordErr(wErr)
			cancel()
			continue
		}
		putCABBuf(res.buf)
		cCFData++
	}
	wg.Wait()
	prodErrMu.Lock()
	recordErr(prodErr)
	prodErrMu.Unlock()
	if firstErr != nil {
		return 0, firstErr
	}
	return cCFData, nil
}

func (cw *cabWriter) Close() error {
	cw.mu.Lock()
	if cw.closed {
		cw.mu.Unlock()
		return nil
	}
	cw.closed = true
	cw.mu.Unlock()
	defer func() {
		putCABSpool(cw.spool)
		cw.spool = nil
	}()

	if len(cw.files) > 0xFFFF {
		return errors.New("cab: too many entries for single cabinet (>65535)")
	}

	// Build CFFILE table.
	var cfFilesBuf bytes.Buffer
	cfFilesBuf.Grow(len(cw.files) * 32)
	for _, f := range cw.files {
		var rec [16]byte
		binary.LittleEndian.PutUint32(rec[0:4], f.size)
		binary.LittleEndian.PutUint32(rec[4:8], f.folderOff)
		binary.LittleEndian.PutUint16(rec[8:10], 0) // iFolder 0
		dosDate, dosTime := toCABDOSTime(f.modTime)
		binary.LittleEndian.PutUint16(rec[10:12], dosDate)
		binary.LittleEndian.PutUint16(rec[12:14], dosTime)
		binary.LittleEndian.PutUint16(rec[14:16], f.attribs)
		cfFilesBuf.Write(rec[:])
		cfFilesBuf.WriteString(f.name)
		cfFilesBuf.WriteByte(0)
	}

	// Compress folder stream into 32 KiB CFDATA blocks via pooled hybrid spool.
	dataBlocksSpool := getCABSpool()
	defer putCABSpool(dataBlocksSpool)

	var srcReader io.Reader
	if cw.spool.spilled {
		var err error
		srcReader, err = cw.spool.openReader()
		if err != nil {
			return err
		}
	}

	cCFData, err := cw.compressFolderBlocks(srcReader, dataBlocksSpool)
	if err != nil {
		return err
	}

	coffFiles := uint32(36 + 8)
	coffCabStart := coffFiles + uint32(cfFilesBuf.Len())
	cbCabinet := coffCabStart + uint32(dataBlocksSpool.size)

	var cfHeader [36]byte
	copy(cfHeader[0:4], cabMagic)
	binary.LittleEndian.PutUint32(cfHeader[8:12], cbCabinet)
	binary.LittleEndian.PutUint32(cfHeader[16:20], coffFiles)
	cfHeader[24] = 3                                  // versionMinor
	cfHeader[25] = 1                                  // versionMajor
	binary.LittleEndian.PutUint16(cfHeader[26:28], 1) // cFolders
	binary.LittleEndian.PutUint16(cfHeader[28:30], uint16(len(cw.files)))
	binary.LittleEndian.PutUint16(cfHeader[32:34], 1234) // setID
	binary.LittleEndian.PutUint16(cfHeader[34:36], 0)    // iCabinet

	var cfFolder [8]byte
	binary.LittleEndian.PutUint32(cfFolder[0:4], coffCabStart)
	binary.LittleEndian.PutUint16(cfFolder[4:6], cCFData)
	binary.LittleEndian.PutUint16(cfFolder[6:8], cw.compType)

	if _, err := cw.out.Write(cfHeader[:]); err != nil {
		return err
	}
	if _, err := cw.out.Write(cfFolder[:]); err != nil {
		return err
	}
	if _, err := cw.out.Write(cfFilesBuf.Bytes()); err != nil {
		return err
	}
	if !dataBlocksSpool.spilled {
		if dataBlocksSpool.size == 0 {
			return nil
		}
		_, err = cw.out.Write(dataBlocksSpool.mem.Bytes())
		return err
	}
	dr, err := dataBlocksSpool.openReader()
	if err != nil {
		return err
	}
	copyBuf := vfs.GetLargeBuf()
	_, err = io.CopyBuffer(cw.out, dr, copyBuf)
	vfs.PutLargeBuf(copyBuf)
	return err
}

func toCABDOSTime(t time.Time) (uint16, uint16) {
	if t.IsZero() {
		return 0, 0
	}
	u := t.UTC()
	year := max(1980, min(2107, u.Year())) - 1980
	d := uint16((year << 9) | (int(u.Month()) << 5) | u.Day())
	tm := uint16((u.Hour() << 11) | (u.Minute() << 5) | (u.Second() >> 1))
	return d, tm
}

func cabDataChecksum(b []byte, seed uint32) uint32 {
	csum := seed
	i := 0
	for i+16 <= len(b) {
		csum ^= binary.LittleEndian.Uint32(b[i:i+4]) ^
			binary.LittleEndian.Uint32(b[i+4:i+8]) ^
			binary.LittleEndian.Uint32(b[i+8:i+12]) ^
			binary.LittleEndian.Uint32(b[i+12:i+16])
		i += 16
	}
	for i+4 <= len(b) {
		csum ^= binary.LittleEndian.Uint32(b[i : i+4])
		i += 4
	}
	var tail uint32
	for ; i < len(b); i++ {
		tail = (tail << 8) | uint32(b[i])
	}
	return csum ^ tail
}
