// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package arj

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math/bits"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	arjHybridSpoolLimit = 16 << 20
	arjFileTypeBinary   = 0
	arjFileTypeMain     = 2
	arjFlagPathSym      = 0x10

	arjMaxEncDist   = 26624 // Compatible with both standard ARJ (26624B) and 32 KiB decoders
	arjMaxMatch     = 256
	arjBlockTokens  = 16384
	arjHashBits     = 15
	arjHashSize     = 1 << arjHashBits
	arjHashMask     = arjHashSize - 1
	arjChunkSize    = 65536
	arjWinStepAlign = 32768
)

func newARJWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("arj: output writer is nil")
	}
	cid := strings.ToLower(strings.TrimSpace(opts.CodecID))
	level := opts.Level
	storeOnly := false

	switch cid {
	case "store", "none", "copy", "m0", "method0", "0":
		storeOnly = true
		level = 0
	case "", "arj", "m1", "method1", "1":
		if level == 0 {
			storeOnly = true
		} else if level < 0 || level > 9 {
			level = 5
		}
	default:
		return nil, fmt.Errorf("%w: unsupported arj codec %q", vfs.ErrUnsupportedFormat, opts.CodecID)
	}

	return &arjWriter{
		ctx:         ctx,
		out:         w,
		storeOnly:   storeOnly,
		level:       level,
		concurrency: opts.Concurrency,
		createdAt:   time.Now().UTC(),
		entries:     getARJSpool(),
	}, nil
}

type arjSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

var arjSpoolPool = sync.Pool{
	New: func() any {
		return &arjSpool{}
	},
}

func getARJSpool() *arjSpool {
	s := arjSpoolPool.Get().(*arjSpool)
	s.mem.Reset()
	s.tmp = nil
	s.spilled = false
	s.size = 0
	return s
}

func putARJSpool(s *arjSpool) {
	if s == nil {
		return
	}
	s.cleanup()
	if s.mem.Cap() <= arjHybridSpoolLimit {
		arjSpoolPool.Put(s)
	}
}

func (s *arjSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.mem.Len()+len(p) > arjHybridSpoolLimit {
		f, err := os.CreateTemp("", "packvector-arj-*.spool")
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

func (s *arjSpool) openReader() (io.Reader, error) {
	if !s.spilled {
		return bytes.NewReader(s.mem.Bytes()), nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.tmp, nil
}

func (s *arjSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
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

func (s *arjSpool) cleanup() {
	s.mem.Reset()
	s.size = 0
	s.spilled = false
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type arjWriter struct {
	ctx         context.Context
	out         io.Writer
	storeOnly   bool
	level       int
	concurrency int
	comment     string
	createdAt   time.Time
	entries     *arjSpool
	mu          sync.Mutex
	closed      bool
	active      *arjEntryWriter
	batchActive bool
}

var _ vfs.BatchArchiveWriter = (*arjWriter)(nil)

func (aw *arjWriter) SetComment(comment string) error {
	aw.mu.Lock()
	defer aw.mu.Unlock()
	if aw.closed {
		return errors.New("arj: writer is closed")
	}
	aw.comment = comment
	return nil
}

func (aw *arjWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rawNorm := strings.ReplaceAll(hdr.Path, "\\", "/")
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(rawNorm, "/")
	cleanPath := strings.Trim(path.Clean("/"+rawNorm), "/")
	if cleanPath == "" || cleanPath == "." {
		return arjNoopCloser{}, nil
	}

	aw.mu.Lock()
	defer aw.mu.Unlock()
	if aw.closed {
		return nil, errors.New("arj: writer is closed")
	}
	if aw.active != nil || aw.batchActive {
		return nil, errors.New("arj: concurrent CreateEntry streams are not supported")
	}

	if isDir {
		dirName := cleanPath
		if !strings.HasSuffix(dirName, "/") {
			dirName += "/"
		}
		perm := uint16(hdr.Mode.Perm())
		if perm == 0 && hdr.Mode&fs.ModePerm == 0 {
			perm = 0o755
		}
		rawMode := uint16(0x4000) | perm
		hdrBytes, err := buildARJBlockHeader(0, arjFileTypeDir, arjFlagPathSym, dirName, "", toARJDOSTime(hdr.ModTime), 0, 0, 0, rawMode)
		if err != nil {
			return nil, err
		}
		if _, err := aw.entries.Write(hdrBytes); err != nil {
			return nil, err
		}
		return arjNoopCloser{}, nil
	}

	raw := getARJSpool()
	if hdr.UncompressedSize > 0 {
		raw.mem.Grow(int(min(hdr.UncompressedSize, int64(arjHybridSpoolLimit))))
	}
	ew := &arjEntryWriter{
		aw:        aw,
		cleanPath: cleanPath,
		hdr:       hdr,
		raw:       raw,
	}
	aw.active = ew
	return ew, nil
}

type arjBatchSlot struct {
	skip     bool
	hdrBytes []byte
	payload  *arjSpool
	rawSize  int64
	compSize int64
	err      error
}

func (aw *arjWriter) encodeBatchItem(ctx context.Context, it vfs.BatchItem) arjBatchSlot {
	if err := ctx.Err(); err != nil {
		return arjBatchSlot{err: err}
	}
	rawNorm := strings.ReplaceAll(it.Header.Path, "\\", "/")
	isDir := it.Header.Mode.IsDir() || strings.HasSuffix(rawNorm, "/")
	cleanPath := strings.Trim(path.Clean("/"+rawNorm), "/")
	if cleanPath == "" || cleanPath == "." {
		return arjBatchSlot{skip: true}
	}
	if isDir {
		dirName := cleanPath
		if !strings.HasSuffix(dirName, "/") {
			dirName += "/"
		}
		perm := uint16(it.Header.Mode.Perm())
		if perm == 0 && it.Header.Mode&fs.ModePerm == 0 {
			perm = 0o755
		}
		rawMode := uint16(0x4000) | perm
		hdrBytes, err := buildARJBlockHeader(0, arjFileTypeDir, arjFlagPathSym, dirName, "", toARJDOSTime(it.Header.ModTime), 0, 0, 0, rawMode)
		if err != nil {
			return arjBatchSlot{err: err}
		}
		return arjBatchSlot{hdrBytes: hdrBytes}
	}

	raw := getARJSpool()
	var crc32Val uint32
	if it.Open != nil {
		rc, err := it.Open(ctx)
		if err != nil {
			putARJSpool(raw)
			return arjBatchSlot{err: err}
		}
		if it.Header.UncompressedSize > 0 {
			raw.mem.Grow(int(min(it.Header.UncompressedSize, int64(arjHybridSpoolLimit))))
		}
		var buf []byte
		large := it.Header.UncompressedSize >= (256 << 10)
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
				crc32Val = crc32.Update(crc32Val, crc32.IEEETable, buf[:n])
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
			putARJSpool(raw)
			return arjBatchSlot{err: readErr}
		}
	}

	if raw.size > 0xffffffff {
		putARJSpool(raw)
		return arjBatchSlot{err: fmt.Errorf("arj: entry %q exceeds 4 GiB ARJ size limit", cleanPath)}
	}
	origSize := uint32(raw.size)

	perm := uint16(it.Header.Mode.Perm())
	if perm == 0 && it.Header.Mode == 0 {
		perm = 0o644
	}
	rawMode := uint16(0o100000) | perm
	if it.Header.Mode&fs.ModeSymlink != 0 {
		rawMode = 0xa000 | perm
	}
	dosTS := toARJDOSTime(it.Header.ModTime)

	method := uint8(0)
	payload := raw
	if !aw.storeOnly && !it.Header.ForceStore && origSize > 0 {
		compSpool := getARJSpool()
		compSpool.mem.Grow(int(min(max(raw.size/2, 4096), int64(arjHybridSpoolLimit))))
		if !raw.spilled {
			if err := encodeARJMethod1Bytes(raw.mem.Bytes(), compSpool, aw.level); err != nil {
				putARJSpool(compSpool)
				putARJSpool(raw)
				return arjBatchSlot{err: err}
			}
		} else {
			srcReader, err := raw.openReader()
			if err != nil {
				putARJSpool(compSpool)
				putARJSpool(raw)
				return arjBatchSlot{err: err}
			}
			if err := encodeARJMethod1(srcReader, compSpool, aw.level); err != nil {
				putARJSpool(compSpool)
				putARJSpool(raw)
				return arjBatchSlot{err: err}
			}
		}
		if compSpool.size < raw.size {
			method = 1
			payload = compSpool
			putARJSpool(raw)
		} else {
			putARJSpool(compSpool)
		}
	}

	compSize := uint32(payload.size)
	hdrBytes, err := buildARJBlockHeader(method, arjFileTypeBinary, arjFlagPathSym, cleanPath, "", dosTS, compSize, origSize, crc32Val, rawMode)
	if err != nil {
		putARJSpool(payload)
		return arjBatchSlot{err: err}
	}
	return arjBatchSlot{
		hdrBytes: hdrBytes,
		payload:  payload,
		rawSize:  int64(origSize),
		compSize: int64(compSize),
	}
}

func (aw *arjWriter) commitBatchSlot(slot arjBatchSlot, onBytes func(rawDelta, compDelta int64)) error {
	if slot.payload != nil {
		defer putARJSpool(slot.payload)
	}
	if slot.err != nil {
		return slot.err
	}
	if slot.skip {
		return nil
	}
	if _, err := aw.entries.Write(slot.hdrBytes); err != nil {
		return err
	}
	if slot.payload != nil && slot.payload.size > 0 {
		if err := slot.payload.copyTo(aw.entries); err != nil {
			return err
		}
	}
	if onBytes != nil {
		onBytes(slot.rawSize, slot.compSize)
	}
	return nil
}

// WriteBatch compresses queued BatchItem payloads concurrently across bounded workers
// and emits ARJ block headers and payloads deterministically in input order.
func (aw *arjWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	aw.mu.Lock()
	if aw.closed {
		aw.mu.Unlock()
		return errors.New("arj: writer is closed")
	}
	if aw.active != nil || aw.batchActive {
		aw.mu.Unlock()
		return errors.New("arj: concurrent WriteBatch and CreateEntry streams are not supported")
	}
	aw.batchActive = true
	aw.mu.Unlock()

	defer func() {
		aw.mu.Lock()
		aw.batchActive = false
		aw.mu.Unlock()
	}()

	workers := aw.concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	if workers <= 1 {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case it, ok := <-items:
				if !ok {
					return nil
				}
				slot := aw.encodeBatchItem(ctx, it)
				if err := aw.commitBatchSlot(slot, onBytes); err != nil {
					return err
				}
			}
		}
	}

	type arjBatchTask struct {
		item  vfs.BatchItem
		resCh chan arjBatchSlot
	}

	window := max(workers*2, 4)
	taskCh := make(chan arjBatchTask, window)
	orderedResults := make(chan (<-chan arjBatchSlot), window)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		defer close(taskCh)
		defer close(orderedResults)
		for {
			select {
			case <-runCtx.Done():
				return
			case it, ok := <-items:
				if !ok {
					return
				}
				resCh := make(chan arjBatchSlot, 1)
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				select {
				case <-runCtx.Done():
					close(resCh)
					return
				case taskCh <- arjBatchTask{item: it, resCh: resCh}:
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for task := range taskCh {
				if runCtx.Err() != nil {
					close(task.resCh)
					continue
				}
				slot := aw.encodeBatchItem(runCtx, task.item)
				if slot.err != nil {
					cancel()
				}
				task.resCh <- slot
			}
		}()
	}

	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		if firstErr == nil {
			firstErr = err
		} else if ctx.Err() == nil && errors.Is(firstErr, context.Canceled) && !errors.Is(err, context.Canceled) {
			firstErr = err
		}
	}
	for resCh := range orderedResults {
		slot, ok := <-resCh
		if !ok {
			recordErr(runCtx.Err())
			continue
		}
		if firstErr != nil {
			recordErr(slot.err)
			putARJSpool(slot.payload)
			continue
		}
		if err := aw.commitBatchSlot(slot, onBytes); err != nil {
			recordErr(err)
			cancel()
		}
	}
	wg.Wait()
	return firstErr
}

func (aw *arjWriter) Close() error {
	aw.mu.Lock()
	if aw.closed {
		aw.mu.Unlock()
		return nil
	}
	active := aw.active
	aw.active = nil
	aw.closed = true
	comment := aw.comment
	aw.mu.Unlock()

	defer func() {
		putARJSpool(aw.entries)
		aw.entries = nil
	}()
	if active != nil {
		active.raw.cleanup()
		return errors.New("arj: closed while entry stream still open")
	}

	const mainArchiveName = "archive.arj"
	maxComment := arjMaxBasicHdr - 30 - len(mainArchiveName) - 2
	if len(comment) > maxComment {
		comment = comment[:maxComment]
	}
	mainHdr, err := buildARJBlockHeader(0, arjFileTypeMain, 0, mainArchiveName, comment, toARJDOSTime(aw.createdAt), 0, 0, 0, 0)
	if err != nil {
		return err
	}
	if _, err := aw.out.Write(mainHdr); err != nil {
		return err
	}
	if err := aw.entries.copyTo(aw.out); err != nil {
		return err
	}
	_, err = aw.out.Write([]byte{arjMagic0, arjMagic1, 0x00, 0x00})
	return err
}

type arjNoopCloser struct{}

func (arjNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (arjNoopCloser) Close() error                { return nil }

type arjEntryWriter struct {
	aw        *arjWriter
	cleanPath string
	hdr       vfs.EntryHeader
	raw       *arjSpool
	crc32Val  uint32
	closed    bool
}

func (ew *arjEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("arj: write to closed entry")
	}
	if err := ew.aw.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := ew.raw.Write(p)
	if n > 0 {
		ew.crc32Val = crc32.Update(ew.crc32Val, crc32.IEEETable, p[:n])
	}
	return n, err
}

func (ew *arjEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true

	awClosed := false
	ew.aw.mu.Lock()
	if ew.aw.active == ew {
		ew.aw.active = nil
	}
	if ew.aw.closed {
		awClosed = true
	}
	ew.aw.mu.Unlock()
	if awClosed {
		ew.raw.cleanup()
		return errors.New("arj: writer is closed")
	}
	defer putARJSpool(ew.raw)

	if ew.raw.size > 0xffffffff {
		return fmt.Errorf("arj: entry %q exceeds 4 GiB ARJ size limit", ew.cleanPath)
	}
	origSize := uint32(ew.raw.size)

	perm := uint16(ew.hdr.Mode.Perm())
	if perm == 0 && ew.hdr.Mode == 0 {
		perm = 0o644
	}
	rawMode := uint16(0o100000) | perm
	if ew.hdr.Mode&fs.ModeSymlink != 0 {
		rawMode = 0xa000 | perm
	}
	dosTS := toARJDOSTime(ew.hdr.ModTime)

	var (
		method    uint8
		compSpool *arjSpool
		payload   = ew.raw
	)

	if !ew.aw.storeOnly && !ew.hdr.ForceStore && origSize > 0 {
		compSpool = getARJSpool()
		defer putARJSpool(compSpool)
		compSpool.mem.Grow(int(min(max(ew.raw.size/2, 4096), int64(arjHybridSpoolLimit))))
		if !ew.raw.spilled {
			if err := encodeARJMethod1Bytes(ew.raw.mem.Bytes(), compSpool, ew.aw.level); err != nil {
				return err
			}
		} else {
			srcReader, err := ew.raw.openReader()
			if err != nil {
				return err
			}
			if err := encodeARJMethod1(srcReader, compSpool, ew.aw.level); err != nil {
				return err
			}
		}
		if compSpool.size < ew.raw.size {
			method = 1
			payload = compSpool
		}
	}

	hdrBytes, err := buildARJBlockHeader(method, arjFileTypeBinary, arjFlagPathSym, ew.cleanPath, "", dosTS, uint32(payload.size), origSize, ew.crc32Val, rawMode)
	if err != nil {
		return err
	}

	ew.aw.mu.Lock()
	defer ew.aw.mu.Unlock()
	if ew.aw.closed {
		return errors.New("arj: writer is closed")
	}
	if _, err := ew.aw.entries.Write(hdrBytes); err != nil {
		return err
	}
	return payload.copyTo(ew.aw.entries)
}

func buildARJBlockHeader(method, fileType, flags uint8, name, comment string, dosTS, compSize, origSize, fileCRC uint32, rawMode uint16) ([]byte, error) {
	basicSize := 30 + len(name) + 1 + len(comment) + 1
	if basicSize > arjMaxBasicHdr {
		return nil, fmt.Errorf("arj: header for %q exceeds %d bytes", name, arjMaxBasicHdr)
	}
	out := make([]byte, 4+basicSize+4+2)
	out[0] = arjMagic0
	out[1] = arjMagic1
	binary.LittleEndian.PutUint16(out[2:4], uint16(basicSize))

	basic := out[4 : 4+basicSize]
	basic[0] = 30 // firstHdrSize
	basic[1] = 11 // archiverVer
	basic[2] = 1  // minExtractVer
	basic[3] = 2  // hostOS = UNIX
	basic[4] = flags
	basic[5] = method
	basic[6] = fileType
	basic[7] = 0 // reserved
	binary.LittleEndian.PutUint32(basic[8:12], dosTS)
	binary.LittleEndian.PutUint32(basic[12:16], compSize)
	binary.LittleEndian.PutUint32(basic[16:20], origSize)
	binary.LittleEndian.PutUint32(basic[20:24], fileCRC)
	binary.LittleEndian.PutUint16(basic[24:26], 0) // fileSpecPos
	binary.LittleEndian.PutUint16(basic[26:28], rawMode)
	binary.LittleEndian.PutUint16(basic[28:30], 0) // hostData

	off := 30
	copy(basic[off:], name)
	off += len(name)
	basic[off] = 0
	off++
	copy(basic[off:], comment)
	off += len(comment)
	basic[off] = 0

	hdrCRC := crc32.ChecksumIEEE(basic)
	binary.LittleEndian.PutUint32(out[4+basicSize:4+basicSize+4], hdrCRC)
	// out[4+basicSize+4 : 4+basicSize+6] is 0x0000 (no extended headers).
	return out, nil
}

func toARJDOSTime(tm time.Time) uint32 {
	if tm.IsZero() {
		return 0
	}
	u := tm.UTC()
	year := max(1980, min(2107, u.Year())) - 1980
	d := uint16((year << 9) | (int(u.Month()) << 5) | u.Day())
	t := uint16((u.Hour() << 11) | (u.Minute() << 5) | (u.Second() >> 1))
	return (uint32(d) << 16) | uint32(t)
}

// --- Pure-Go ARJ Method 1 Encoder (32 KiB Ring / 26624-byte LZSS + Length-Limited Canonical Huffman) ---

type arjBitWriter struct {
	dst    io.Writer
	buf    [4096]byte
	bufPos int
	acc    uint64
	bitCnt uint8
	err    error
}

func (w *arjBitWriter) reset(dst io.Writer) {
	w.dst = dst
	w.bufPos = 0
	w.acc = 0
	w.bitCnt = 0
	w.err = nil
}

func (w *arjBitWriter) writeBits(val uint32, n uint8) {
	if w.err != nil || n == 0 {
		return
	}
	if n < 32 {
		val &= (uint32(1) << n) - 1
	}
	w.acc = (w.acc << n) | uint64(val)
	w.bitCnt += n
	for w.bitCnt >= 32 {
		w.bitCnt -= 32
		binary.BigEndian.PutUint32(w.buf[w.bufPos:w.bufPos+4], uint32(w.acc>>w.bitCnt))
		w.bufPos += 4
		if w.bufPos == len(w.buf) {
			_, w.err = w.dst.Write(w.buf[:])
			w.bufPos = 0
			if w.err != nil {
				return
			}
		}
	}
}

func (w *arjBitWriter) flush() error {
	if w.err != nil {
		return w.err
	}
	if w.bitCnt == 0 {
		w.acc = 0
	} else {
		w.acc &= (uint64(1) << w.bitCnt) - 1
	}
	for w.bitCnt >= 8 {
		w.bitCnt -= 8
		w.buf[w.bufPos] = byte(w.acc >> w.bitCnt)
		w.bufPos++
	}
	if w.bitCnt > 0 {
		w.buf[w.bufPos] = byte(w.acc << (8 - w.bitCnt))
		w.bufPos++
		w.bitCnt = 0
		w.acc = 0
	}
	if w.bufPos > 0 {
		_, w.err = w.dst.Write(w.buf[:w.bufPos])
		w.bufPos = 0
	}
	return w.err
}

type arjPMNode struct {
	weight uint64
	sym    int16
	left   int32
	right  int32
}

type arjLeafEntry struct {
	sym    int16
	weight uint64
}

type arjPMScratch struct {
	leaves []arjLeafEntry
	nodes  []arjPMNode
	prev   []int32
	pkgs   []int32
	cur    []int32
	stack  []int32
}

type arjHuffTable struct {
	lengths  []uint8
	codes    []uint32
	isConst  bool
	constSym int
}

type arjToken struct {
	litOrLen uint16
	dist     uint16
	isMatch  bool
}

type arjTToken struct {
	sym       uint8
	extra     uint16
	extraBits uint8
}

type arjEncodeState struct {
	bw      arjBitWriter
	head    [arjHashSize]int32
	prev    [arjDicSize]int32
	bias    int32
	win     [arjDicSize + arjChunkSize + arjMaxMatch]byte
	tokens  []arjToken
	tTokens []arjTToken
	cFreq   [arjCTreeSyms]uint32
	pFreq   [arjPTreeSyms]uint32
	tFreq   [arjTTreeSyms]uint32
	cTree   arjHuffTable
	pTree   arjHuffTable
	tTree   arjHuffTable
	pm      arjPMScratch
}

var arjStatePool = sync.Pool{
	New: func() any {
		return &arjEncodeState{
			bias:    1,
			tokens:  make([]arjToken, 0, arjBlockTokens),
			tTokens: make([]arjTToken, 0, arjCTreeSyms),
			cTree: arjHuffTable{
				lengths: make([]uint8, arjCTreeSyms),
				codes:   make([]uint32, arjCTreeSyms),
			},
			pTree: arjHuffTable{
				lengths: make([]uint8, arjPTreeSyms),
				codes:   make([]uint32, arjPTreeSyms),
			},
			tTree: arjHuffTable{
				lengths: make([]uint8, arjTTreeSyms),
				codes:   make([]uint32, arjTTreeSyms),
			},
			pm: arjPMScratch{
				leaves: make([]arjLeafEntry, 0, arjCTreeSyms),
				nodes:  make([]arjPMNode, 0, arjCTreeSyms*4),
				prev:   make([]int32, 0, arjCTreeSyms*2),
				pkgs:   make([]int32, 0, arjCTreeSyms),
				cur:    make([]int32, 0, arjCTreeSyms*2),
				stack:  make([]int32, 0, 64),
			},
		}
	},
}

func getARJEncodeState() *arjEncodeState {
	return arjStatePool.Get().(*arjEncodeState)
}

func putARJEncodeState(st *arjEncodeState) {
	if st == nil {
		return
	}
	st.bw.dst = nil
	arjStatePool.Put(st)
}

func buildARJCanonicalHuffInto(pm *arjPMScratch, freqs []uint32, maxBits int, dst *arjHuffTable) {
	lengths := dst.lengths[:len(freqs)]
	codes := dst.codes[:len(freqs)]
	clear(lengths)
	clear(codes)
	dst.isConst = false
	dst.constSym = 0

	leaves := pm.leaves[:0]
	for sym, f := range freqs {
		if f > 0 {
			leaves = append(leaves, arjLeafEntry{sym: int16(sym), weight: uint64(f)})
		}
	}
	if len(leaves) == 0 {
		dst.isConst = true
		dst.constSym = 0
		pm.leaves = leaves
		return
	}
	if len(leaves) == 1 {
		dst.isConst = true
		dst.constSym = int(leaves[0].sym)
		pm.leaves = leaves
		return
	}

	slices.SortFunc(leaves, func(a, b arjLeafEntry) int {
		if a.weight != b.weight {
			return cmp.Compare(a.weight, b.weight)
		}
		return cmp.Compare(a.sym, b.sym)
	})

	m := len(leaves)
	nodes := pm.nodes[:0]
	prev := pm.prev[:0]
	for _, lf := range leaves {
		id := int32(len(nodes))
		nodes = append(nodes, arjPMNode{weight: lf.weight, sym: lf.sym, left: -1, right: -1})
		prev = append(prev, id)
	}

	pkgs := pm.pkgs[:0]
	cur := pm.cur[:0]
	for lvl := 2; lvl <= maxBits; lvl++ {
		pkgs = pkgs[:0]
		for i := 0; i+1 < len(prev); i += 2 {
			lID, rID := prev[i], prev[i+1]
			pID := int32(len(nodes))
			nodes = append(nodes, arjPMNode{
				weight: nodes[lID].weight + nodes[rID].weight,
				sym:    -1,
				left:   lID,
				right:  rID,
			})
			pkgs = append(pkgs, pID)
		}

		cur = cur[:0]
		li, pi := 0, 0
		for li < m && pi < len(pkgs) {
			if leaves[li].weight <= nodes[pkgs[pi]].weight {
				id := int32(len(nodes))
				nodes = append(nodes, arjPMNode{weight: leaves[li].weight, sym: leaves[li].sym, left: -1, right: -1})
				cur = append(cur, id)
				li++
			} else {
				cur = append(cur, pkgs[pi])
				pi++
			}
		}
		for li < m {
			id := int32(len(nodes))
			nodes = append(nodes, arjPMNode{weight: leaves[li].weight, sym: leaves[li].sym, left: -1, right: -1})
			cur = append(cur, id)
			li++
		}
		for pi < len(pkgs) {
			cur = append(cur, pkgs[pi])
			pi++
		}
		prev, cur = cur, prev
	}

	take := min(2*m-2, len(prev))
	stack := pm.stack[:0]
	for _, rootID := range prev[:take] {
		stack = append(stack[:0], rootID)
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			nd := nodes[id]
			if nd.sym >= 0 {
				lengths[nd.sym]++
			} else {
				stack = append(stack, nd.left, nd.right)
			}
		}
	}

	pm.leaves = leaves
	pm.nodes = nodes
	pm.prev = prev
	pm.pkgs = pkgs
	pm.cur = cur
	pm.stack = stack

	var count [arjHuffMax + 1]int
	maxUsed := 0
	for _, l := range lengths {
		if l > 0 {
			count[l]++
			if int(l) > maxUsed {
				maxUsed = int(l)
			}
		}
	}
	var nextCode [arjHuffMax + 1]uint32
	var code uint32
	for b := 1; b <= maxUsed; b++ {
		code = (code + uint32(count[b-1])) << 1
		nextCode[b] = code
	}
	for sym, l := range lengths {
		if l > 0 {
			codes[sym] = nextCode[l]
			nextCode[l]++
		}
	}
}

func arjDistCode(dist int) int {
	if dist <= 1 {
		return dist
	}
	return bits.Len(uint(dist))
}

func writeARJPTTree(bw *arjBitWriter, ht *arjHuffTable, nn int, nBit uint8, special int) {
	if ht.isConst {
		bw.writeBits(0, nBit)
		bw.writeBits(uint32(ht.constSym), nBit)
		return
	}
	n := 0
	for i := nn - 1; i >= 0; i-- {
		if ht.lengths[i] > 0 {
			n = i + 1
			break
		}
	}
	if n == 0 {
		bw.writeBits(0, nBit)
		bw.writeBits(0, nBit)
		return
	}
	bw.writeBits(uint32(n), nBit)
	for i := 0; i < n; {
		c := int(ht.lengths[i])
		if c < 7 {
			bw.writeBits(uint32(c), 3)
		} else {
			bw.writeBits(7, 3)
			for range c - 7 {
				bw.writeBits(1, 1)
			}
			bw.writeBits(0, 1)
		}
		i++
		if i == special {
			skip := 0
			for skip < 3 && i+skip < n && ht.lengths[i+skip] == 0 {
				skip++
			}
			bw.writeBits(uint32(skip), 2)
			i += skip
		}
	}
}

func flushARJBlockWithState(st *arjEncodeState) {
	tokens := st.tokens
	if len(tokens) == 0 {
		return
	}
	bw := &st.bw

	clear(st.cFreq[:])
	clear(st.pFreq[:])
	for _, tk := range tokens {
		if !tk.isMatch {
			st.cFreq[tk.litOrLen]++
		} else {
			st.cFreq[256+int(tk.litOrLen)-arjMatchThres]++
			st.pFreq[arjDistCode(int(tk.dist))]++
		}
	}

	buildARJCanonicalHuffInto(&st.pm, st.cFreq[:], arjHuffMax, &st.cTree)
	buildARJCanonicalHuffInto(&st.pm, st.pFreq[:], arjHuffMax, &st.pTree)

	bw.writeBits(uint32(len(tokens)), 16)

	if st.cTree.isConst {
		bw.writeBits(0, 5)
		bw.writeBits(0, 5)
		bw.writeBits(0, 9)
		bw.writeBits(uint32(st.cTree.constSym), 9)
	} else {
		nC := 0
		for i := arjCTreeSyms - 1; i >= 0; i-- {
			if st.cTree.lengths[i] > 0 {
				nC = i + 1
				break
			}
		}

		tTokens := st.tTokens[:0]
		clear(st.tFreq[:])
		for i := 0; i < nC; {
			l := st.cTree.lengths[i]
			if l > 0 {
				sym := uint8(l + 2)
				tTokens = append(tTokens, arjTToken{sym: sym})
				st.tFreq[sym]++
				i++
				continue
			}
			z := 0
			for i+z < nC && st.cTree.lengths[i+z] == 0 {
				z++
			}
			i += z
			for z > 0 {
				switch {
				case z >= 20:
					take := min(z, 531)
					tTokens = append(tTokens, arjTToken{sym: 2, extra: uint16(take - 20), extraBits: 9})
					st.tFreq[2]++
					z -= take
				case z >= 3:
					take := min(z, 18)
					tTokens = append(tTokens, arjTToken{sym: 1, extra: uint16(take - 3), extraBits: 4})
					st.tFreq[1]++
					z -= take
				default:
					tTokens = append(tTokens, arjTToken{sym: 0})
					st.tFreq[0]++
					z--
				}
			}
		}
		st.tTokens = tTokens

		buildARJCanonicalHuffInto(&st.pm, st.tFreq[:], arjHuffMax, &st.tTree)
		writeARJPTTree(bw, &st.tTree, arjTTreeSyms, 5, 3)

		bw.writeBits(uint32(nC), 9)
		for _, tt := range tTokens {
			if !st.tTree.isConst {
				bw.writeBits(st.tTree.codes[tt.sym], st.tTree.lengths[tt.sym])
			}
			if tt.extraBits > 0 {
				bw.writeBits(uint32(tt.extra), tt.extraBits)
			}
		}
	}

	writeARJPTTree(bw, &st.pTree, arjPTreeSyms, 5, -1)

	if bw.err != nil {
		return
	}
	cCodes := st.cTree.codes
	cLens := st.cTree.lengths
	pCodes := st.pTree.codes
	pLens := st.pTree.lengths
	cConst := st.cTree.isConst
	pConst := st.pTree.isConst
	acc := bw.acc
	bitCnt := bw.bitCnt
	bufPos := bw.bufPos
	buf := &bw.buf

	for _, tk := range tokens {
		if !tk.isMatch {
			if !cConst {
				n := cLens[tk.litOrLen]
				acc = (acc << n) | uint64(cCodes[tk.litOrLen])
				bitCnt += n
				if bitCnt >= 32 {
					bitCnt -= 32
					binary.BigEndian.PutUint32(buf[bufPos:bufPos+4], uint32(acc>>bitCnt))
					bufPos += 4
					if bufPos == len(buf) {
						_, bw.err = bw.dst.Write(buf[:])
						bufPos = 0
						if bw.err != nil {
							bw.acc, bw.bitCnt, bw.bufPos = acc, bitCnt, bufPos
							return
						}
					}
				}
			}
			continue
		}
		sym := 256 + int(tk.litOrLen) - arjMatchThres
		if !cConst {
			n := cLens[sym]
			acc = (acc << n) | uint64(cCodes[sym])
			bitCnt += n
			if bitCnt >= 32 {
				bitCnt -= 32
				binary.BigEndian.PutUint32(buf[bufPos:bufPos+4], uint32(acc>>bitCnt))
				bufPos += 4
				if bufPos == len(buf) {
					_, bw.err = bw.dst.Write(buf[:])
					bufPos = 0
					if bw.err != nil {
						bw.acc, bw.bitCnt, bw.bufPos = acc, bitCnt, bufPos
						return
					}
				}
			}
		}
		dist := int(tk.dist)
		var j int
		if dist <= 1 {
			j = dist
		} else {
			j = bits.Len(uint(dist))
		}
		if !pConst {
			n := pLens[j]
			acc = (acc << n) | uint64(pCodes[j])
			bitCnt += n
			if bitCnt >= 32 {
				bitCnt -= 32
				binary.BigEndian.PutUint32(buf[bufPos:bufPos+4], uint32(acc>>bitCnt))
				bufPos += 4
				if bufPos == len(buf) {
					_, bw.err = bw.dst.Write(buf[:])
					bufPos = 0
					if bw.err != nil {
						bw.acc, bw.bitCnt, bw.bufPos = acc, bitCnt, bufPos
						return
					}
				}
			}
		}
		if j >= 2 {
			eb := uint8(j - 1)
			extra := uint64(dist) & ((uint64(1) << eb) - 1)
			acc = (acc << eb) | extra
			bitCnt += eb
			if bitCnt >= 32 {
				bitCnt -= 32
				binary.BigEndian.PutUint32(buf[bufPos:bufPos+4], uint32(acc>>bitCnt))
				bufPos += 4
				if bufPos == len(buf) {
					_, bw.err = bw.dst.Write(buf[:])
					bufPos = 0
					if bw.err != nil {
						bw.acc, bw.bitCnt, bw.bufPos = acc, bitCnt, bufPos
						return
					}
				}
			}
		}
	}
	bw.acc, bw.bitCnt, bw.bufPos = acc, bitCnt, bufPos
}

func arjSearchChain(src []byte, prev *[arjDicSize]int32, p, maxLen, chainLimit int, cand, bias, minCand int32) (bestLen, bestDist int) {
	pSlice := src[p : p+maxLen]
	for steps := 0; cand >= minCand && steps < chainLimit; steps++ {
		c := int(cand - bias)
		if bestLen == 0 || (src[c+bestLen] == pSlice[bestLen] && src[c] == pSlice[0]) {
			cSlice := src[c : c+maxLen]
			mLen := 0
			for mLen < maxLen {
				if mLen+8 <= maxLen {
					diff := binary.LittleEndian.Uint64(cSlice[mLen:]) ^ binary.LittleEndian.Uint64(pSlice[mLen:])
					if diff != 0 {
						mLen += bits.TrailingZeros64(diff) >> 3
						break
					}
					mLen += 8
					continue
				}
				if cSlice[mLen] != pSlice[mLen] {
					break
				}
				mLen++
			}
			if mLen >= arjMatchThres && mLen > bestLen {
				bestLen = mLen
				bestDist = p - c - 1
				if bestLen == maxLen {
					break
				}
			}
		}
		nextCand := prev[c&arjDicMask]
		if nextCand >= cand {
			break
		}
		cand = nextCand
	}
	return bestLen, bestDist
}

func encodeARJMethod1Bytes(src []byte, dst io.Writer, level int) error {
	st := getARJEncodeState()
	defer putARJEncodeState(st)
	return encodeARJMethod1BytesWithState(st, src, dst, level)
}

func encodeARJMethod1BytesWithState(st *arjEncodeState, src []byte, dst io.Writer, level int) error {
	st.bw.reset(dst)
	n := len(src)
	if n == 0 {
		return st.bw.flush()
	}

	chainLimit := 1 << min(max(level, 1)+1, 10)
	useLazy := level >= 4

	if st.bias <= 0 || int64(st.bias)+int64(n) > (1<<30) {
		clear(st.head[:])
		clear(st.prev[:])
		st.bias = 1
	}
	bias := st.bias
	st.bias += int32(n)

	head := &st.head
	prev := &st.prev
	tokens := st.tokens[:0]
	insertedUpTo := 0
	hashLimit := n - 2
	pos := 0

	for pos < n {
		var mLen, mDist int
		maxLen := min(arjMaxMatch, n-pos)
		if maxLen >= arjMatchThres {
			insEnd := min(pos+1, hashLimit)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & arjHashMask
				prev[p&arjDicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			minCand := bias + int32(max(0, pos-arjMaxEncDist))
			mLen, mDist = arjSearchChain(src, prev, pos, maxLen, chainLimit, prev[pos&arjDicMask], bias, minCand)
		}

		if mLen >= arjMatchThres {
			if useLazy && mLen < arjMaxMatch && pos+1+arjMatchThres <= n {
				p1 := pos + 1
				maxLen2 := min(arjMaxMatch, n-p1)
				insEnd := min(p1+1, hashLimit)
				for insertedUpTo < insEnd {
					p := insertedUpTo
					h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & arjHashMask
					prev[p&arjDicMask] = head[h]
					head[h] = bias + int32(p)
					insertedUpTo++
				}
				minCand2 := bias + int32(max(0, p1-arjMaxEncDist))
				mLen2, _ := arjSearchChain(src, prev, p1, maxLen2, chainLimit, prev[p1&arjDicMask], bias, minCand2)
				if mLen2 >= mLen+2 || (mLen < 16 && mLen2 > mLen) {
					tokens = append(tokens, arjToken{litOrLen: uint16(src[pos])})
					pos++
					if len(tokens) == arjBlockTokens {
						st.tokens = tokens
						flushARJBlockWithState(st)
						tokens = tokens[:0]
						if st.bw.err != nil {
							st.tokens = tokens
							return st.bw.err
						}
					}
					continue
				}
			}
			tokens = append(tokens, arjToken{
				litOrLen: uint16(mLen),
				dist:     uint16(mDist),
				isMatch:  true,
			})
			insEnd := min(pos+mLen, hashLimit)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & arjHashMask
				prev[p&arjDicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos += mLen
		} else {
			tokens = append(tokens, arjToken{litOrLen: uint16(src[pos])})
			insEnd := min(pos+1, hashLimit)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & arjHashMask
				prev[p&arjDicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos++
		}

		if len(tokens) == arjBlockTokens {
			st.tokens = tokens
			flushARJBlockWithState(st)
			tokens = tokens[:0]
			if st.bw.err != nil {
				st.tokens = tokens
				return st.bw.err
			}
		}
	}

	if len(tokens) > 0 {
		st.tokens = tokens
		flushARJBlockWithState(st)
		tokens = tokens[:0]
	}
	st.tokens = tokens
	return st.bw.flush()
}

func encodeARJMethod1(r io.Reader, dst io.Writer, level int) error {
	st := getARJEncodeState()
	defer putARJEncodeState(st)
	return encodeARJMethod1WithState(st, r, dst, level)
}

func arjFillWindow(st *arjEncodeState, r io.Reader, pos, winEnd, insertedUpTo int, eof bool, bias int32) (int, int, int, bool, error) {
	if eof {
		return pos, winEnd, insertedUpTo, true, nil
	}
	win := st.win[:]
	if pos >= arjDicSize+arjChunkSize {
		// Shift by an exact multiple of arjDicSize (32768) so (p - shift) & arjDicMask == p & arjDicMask.
		shift := ((pos - arjDicSize) / arjWinStepAlign) * arjWinStepAlign
		copy(win, win[shift:winEnd])
		pos -= shift
		winEnd -= shift
		insertedUpTo -= shift
		if insertedUpTo < 0 {
			insertedUpTo = 0
		}
		s32 := int32(shift)
		thresh := bias + s32
		for i, v := range st.head {
			if v >= thresh {
				st.head[i] = v - s32
			} else {
				st.head[i] = 0
			}
		}
		for i, v := range st.prev {
			if v >= thresh {
				st.prev[i] = v - s32
			} else {
				st.prev[i] = 0
			}
		}
	}
	for winEnd < len(win) && !eof {
		n, err := r.Read(win[winEnd:])
		winEnd += n
		if err == io.EOF {
			eof = true
			break
		}
		if err != nil {
			return pos, winEnd, insertedUpTo, eof, err
		}
	}
	return pos, winEnd, insertedUpTo, eof, nil
}

func encodeARJMethod1WithState(st *arjEncodeState, r io.Reader, dst io.Writer, level int) error {
	st.bw.reset(dst)

	chainLimit := 1 << min(max(level, 1)+1, 10)
	useLazy := level >= 4

	if st.bias <= 0 || int64(st.bias)+int64(len(st.win)) > (1<<30) {
		clear(st.head[:])
		clear(st.prev[:])
		st.bias = 1
	}
	bias := st.bias
	st.bias += int32(len(st.win))

	win := st.win[:]
	head := &st.head
	prev := &st.prev
	winEnd := 0
	pos := 0
	insertedUpTo := 0
	eof := false
	var err error

	tokens := st.tokens[:0]
	pos, winEnd, insertedUpTo, eof, err = arjFillWindow(st, r, pos, winEnd, insertedUpTo, eof, bias)
	if err != nil {
		return err
	}

	for pos < winEnd {
		if !eof && winEnd-pos < arjMaxMatch+2 {
			pos, winEnd, insertedUpTo, eof, err = arjFillWindow(st, r, pos, winEnd, insertedUpTo, eof, bias)
			if err != nil {
				return err
			}
		}

		var mLen, mDist int
		maxLen := min(arjMaxMatch, winEnd-pos)
		if maxLen >= arjMatchThres {
			insEnd := min(pos+1, winEnd-2)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & arjHashMask
				prev[p&arjDicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			minCand := bias + int32(max(0, pos-arjMaxEncDist))
			mLen, mDist = arjSearchChain(win[:winEnd], prev, pos, maxLen, chainLimit, prev[pos&arjDicMask], bias, minCand)
		}

		if mLen >= arjMatchThres {
			if useLazy && mLen < arjMaxMatch && pos+1+arjMatchThres <= winEnd {
				p1 := pos + 1
				maxLen2 := min(arjMaxMatch, winEnd-p1)
				insEnd := min(p1+1, winEnd-2)
				for insertedUpTo < insEnd {
					p := insertedUpTo
					h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & arjHashMask
					prev[p&arjDicMask] = head[h]
					head[h] = bias + int32(p)
					insertedUpTo++
				}
				minCand2 := bias + int32(max(0, p1-arjMaxEncDist))
				mLen2, _ := arjSearchChain(win[:winEnd], prev, p1, maxLen2, chainLimit, prev[p1&arjDicMask], bias, minCand2)
				if mLen2 >= mLen+2 || (mLen < 16 && mLen2 > mLen) {
					tokens = append(tokens, arjToken{litOrLen: uint16(win[pos])})
					pos++
					if len(tokens) == arjBlockTokens {
						st.tokens = tokens
						flushARJBlockWithState(st)
						tokens = tokens[:0]
						if st.bw.err != nil {
							st.tokens = tokens
							return st.bw.err
						}
					}
					continue
				}
			}
			tokens = append(tokens, arjToken{
				litOrLen: uint16(mLen),
				dist:     uint16(mDist),
				isMatch:  true,
			})
			insEnd := min(pos+mLen, winEnd-2)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & arjHashMask
				prev[p&arjDicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos += mLen
		} else {
			tokens = append(tokens, arjToken{litOrLen: uint16(win[pos])})
			insEnd := min(pos+1, winEnd-2)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & arjHashMask
				prev[p&arjDicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos++
		}

		if len(tokens) == arjBlockTokens {
			st.tokens = tokens
			flushARJBlockWithState(st)
			tokens = tokens[:0]
			if st.bw.err != nil {
				st.tokens = tokens
				return st.bw.err
			}
		}
	}

	if len(tokens) > 0 {
		st.tokens = tokens
		flushARJBlockWithState(st)
		tokens = tokens[:0]
	}
	st.tokens = tokens
	return st.bw.flush()
}
