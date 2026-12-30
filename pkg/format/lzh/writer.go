// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzh

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	lzhHybridSpoolLimit = 16 << 20
	lh5DicBits          = 13
	lh5DicSize          = 1 << lh5DicBits // 8192
	lh5DicMask          = lh5DicSize - 1
	lh5MaxMatch         = 256
	lh5MinMatch         = 3
	lh5BlockTokens      = 16384
	lh5HashBits         = 15
	lh5HashSize         = 1 << lh5HashBits
	lh5HashMask         = lh5HashSize - 1
	lh5ChunkSize        = 65536
	lh5NP               = 14
	lh5PBit             = 4
)

func newLZHWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("lzh: output writer is nil")
	}
	cid := strings.ToLower(strings.TrimSpace(opts.CodecID))
	level := opts.Level
	storeOnly := false

	switch cid {
	case "store", "none", "copy", "lh0", "-lh0-":
		storeOnly = true
		level = 0
	case "", "lzh", "lha", "lh5", "-lh5-":
		if level == 0 {
			storeOnly = true
		} else if level < 0 || level > 9 {
			level = 5
		}
	default:
		return nil, fmt.Errorf("%w: unsupported lzh codec %q", vfs.ErrUnsupportedFormat, opts.CodecID)
	}

	return &lzhWriter{
		ctx:         ctx,
		out:         w,
		storeOnly:   storeOnly,
		level:       level,
		concurrency: opts.Concurrency,
	}, nil
}

type lzhSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

var lzhSpoolPool = sync.Pool{
	New: func() any {
		return &lzhSpool{}
	},
}

func getLZHSpool() *lzhSpool {
	s := lzhSpoolPool.Get().(*lzhSpool)
	s.mem.Reset()
	s.tmp = nil
	s.spilled = false
	s.size = 0
	return s
}

func putLZHSpool(s *lzhSpool) {
	if s == nil {
		return
	}
	s.cleanup()
	if s.mem.Cap() <= lzhHybridSpoolLimit {
		lzhSpoolPool.Put(s)
	}
}

func (s *lzhSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.mem.Len()+len(p) > lzhHybridSpoolLimit {
		f, err := os.CreateTemp("", "packvector-lzh-*.spool")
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

func (s *lzhSpool) openReader() (io.Reader, error) {
	if !s.spilled {
		return bytes.NewReader(s.mem.Bytes()), nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.tmp, nil
}

func (s *lzhSpool) copyTo(dst io.Writer) error {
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

func (s *lzhSpool) cleanup() {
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

type lzhWriter struct {
	ctx         context.Context
	out         io.Writer
	storeOnly   bool
	level       int
	concurrency int
	mu          sync.Mutex
	closed      bool
	active      *lzhEntryWriter
	batchActive bool
}

var _ vfs.BatchArchiveWriter = (*lzhWriter)(nil)

func (lw *lzhWriter) SetComment(string) error { return nil }

func (lw *lzhWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rawNorm := strings.ReplaceAll(hdr.Path, "\\", "/")
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(rawNorm, "/")
	cleanPath := strings.Trim(path.Clean("/"+rawNorm), "/")
	if cleanPath == "" || cleanPath == "." {
		return lzhNoopCloser{}, nil
	}

	lw.mu.Lock()
	defer lw.mu.Unlock()
	if lw.closed {
		return nil, errors.New("lzh: writer is closed")
	}
	if lw.active != nil || lw.batchActive {
		return nil, errors.New("lzh: concurrent CreateEntry streams are not supported")
	}

	if isDir {
		if err := lw.writeEntryHeaderAndPayload("-lhd-", cleanPath, true, hdr, 0, 0, 0, nil); err != nil {
			return nil, err
		}
		return lzhNoopCloser{}, nil
	}

	raw := getLZHSpool()
	if hdr.UncompressedSize > 0 {
		raw.mem.Grow(int(min(hdr.UncompressedSize, int64(lzhHybridSpoolLimit))))
	}
	ew := &lzhEntryWriter{
		lw:        lw,
		cleanPath: cleanPath,
		hdr:       hdr,
		raw:       raw,
	}
	lw.active = ew
	return ew, nil
}

type lzhBatchSlot struct {
	skip     bool
	hdrBytes []byte
	payload  *lzhSpool
	rawSize  int64
	compSize int64
	err      error
}

func (lw *lzhWriter) encodeBatchItem(ctx context.Context, it vfs.BatchItem) lzhBatchSlot {
	if err := ctx.Err(); err != nil {
		return lzhBatchSlot{err: err}
	}
	rawNorm := strings.ReplaceAll(it.Header.Path, "\\", "/")
	isDir := it.Header.Mode.IsDir() || strings.HasSuffix(rawNorm, "/")
	cleanPath := strings.Trim(path.Clean("/"+rawNorm), "/")
	if cleanPath == "" || cleanPath == "." {
		return lzhBatchSlot{skip: true}
	}
	if isDir {
		hdrBytes, err := buildLZHLevel2Header("-lhd-", cleanPath, true, it.Header, 0, 0, 0)
		if err != nil {
			return lzhBatchSlot{err: err}
		}
		return lzhBatchSlot{hdrBytes: hdrBytes}
	}

	raw := getLZHSpool()
	var crc16Val uint16
	if it.Open != nil {
		rc, err := it.Open(ctx)
		if err != nil {
			putLZHSpool(raw)
			return lzhBatchSlot{err: err}
		}
		if it.Header.UncompressedSize > 0 {
			raw.mem.Grow(int(min(it.Header.UncompressedSize, int64(lzhHybridSpoolLimit))))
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
				crc16Val = updateCRC16(crc16Val, buf[:n])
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
			putLZHSpool(raw)
			return lzhBatchSlot{err: readErr}
		}
	}

	if raw.size > 0xffffffff {
		putLZHSpool(raw)
		return lzhBatchSlot{err: fmt.Errorf("lzh: entry %q exceeds 4 GiB Level 2 size limit", cleanPath)}
	}
	origSize := uint32(raw.size)

	if lw.storeOnly || it.Header.ForceStore || origSize == 0 {
		hdrBytes, err := buildLZHLevel2Header("-lh0-", cleanPath, false, it.Header, origSize, origSize, crc16Val)
		if err != nil {
			putLZHSpool(raw)
			return lzhBatchSlot{err: err}
		}
		return lzhBatchSlot{
			hdrBytes: hdrBytes,
			payload:  raw,
			rawSize:  int64(origSize),
			compSize: int64(origSize),
		}
	}

	compSpool := getLZHSpool()
	compSpool.mem.Grow(int(min(max(raw.size/2, 4096), int64(lzhHybridSpoolLimit))))
	if !raw.spilled {
		if err := encodeLH5Bytes(raw.mem.Bytes(), compSpool, lw.level); err != nil {
			putLZHSpool(compSpool)
			putLZHSpool(raw)
			return lzhBatchSlot{err: err}
		}
	} else {
		srcReader, err := raw.openReader()
		if err != nil {
			putLZHSpool(compSpool)
			putLZHSpool(raw)
			return lzhBatchSlot{err: err}
		}
		if err := encodeLH5(srcReader, compSpool, lw.level); err != nil {
			putLZHSpool(compSpool)
			putLZHSpool(raw)
			return lzhBatchSlot{err: err}
		}
	}

	method := "-lh0-"
	payload := raw
	compSize := origSize
	if compSpool.size < raw.size {
		method = "-lh5-"
		payload = compSpool
		compSize = uint32(compSpool.size)
		putLZHSpool(raw)
	} else {
		putLZHSpool(compSpool)
	}

	hdrBytes, err := buildLZHLevel2Header(method, cleanPath, false, it.Header, compSize, origSize, crc16Val)
	if err != nil {
		putLZHSpool(payload)
		return lzhBatchSlot{err: err}
	}
	return lzhBatchSlot{
		hdrBytes: hdrBytes,
		payload:  payload,
		rawSize:  int64(origSize),
		compSize: int64(compSize),
	}
}

func (lw *lzhWriter) commitBatchSlot(slot lzhBatchSlot, onBytes func(rawDelta, compDelta int64)) error {
	if slot.payload != nil {
		defer putLZHSpool(slot.payload)
	}
	if slot.err != nil {
		return slot.err
	}
	if slot.skip {
		return nil
	}
	if _, err := lw.out.Write(slot.hdrBytes); err != nil {
		return err
	}
	if slot.payload != nil && slot.payload.size > 0 {
		if err := slot.payload.copyTo(lw.out); err != nil {
			return err
		}
	}
	if onBytes != nil {
		onBytes(slot.rawSize, slot.compSize)
	}
	return nil
}

// WriteBatch compresses queued BatchItem payloads concurrently across bounded workers
// and emits LZH Level 2 headers and payloads deterministically in input order.
func (lw *lzhWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	lw.mu.Lock()
	if lw.closed {
		lw.mu.Unlock()
		return errors.New("lzh: writer is closed")
	}
	if lw.active != nil || lw.batchActive {
		lw.mu.Unlock()
		return errors.New("lzh: concurrent WriteBatch and CreateEntry streams are not supported")
	}
	lw.batchActive = true
	lw.mu.Unlock()

	defer func() {
		lw.mu.Lock()
		lw.batchActive = false
		lw.mu.Unlock()
	}()

	workers := lw.concurrency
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
				slot := lw.encodeBatchItem(ctx, it)
				if err := lw.commitBatchSlot(slot, onBytes); err != nil {
					return err
				}
			}
		}
	}

	type lzhBatchTask struct {
		item  vfs.BatchItem
		resCh chan lzhBatchSlot
	}

	window := max(workers*2, 4)
	taskCh := make(chan lzhBatchTask, window)
	orderedResults := make(chan (<-chan lzhBatchSlot), window)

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
				resCh := make(chan lzhBatchSlot, 1)
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				select {
				case <-runCtx.Done():
					close(resCh)
					return
				case taskCh <- lzhBatchTask{item: it, resCh: resCh}:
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
				slot := lw.encodeBatchItem(runCtx, task.item)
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
			putLZHSpool(slot.payload)
			continue
		}
		if err := lw.commitBatchSlot(slot, onBytes); err != nil {
			recordErr(err)
			cancel()
		}
	}
	wg.Wait()
	return firstErr
}

func (lw *lzhWriter) Close() error {
	lw.mu.Lock()
	if lw.closed {
		lw.mu.Unlock()
		return nil
	}
	active := lw.active
	lw.active = nil
	lw.closed = true
	lw.mu.Unlock()

	if active != nil {
		active.raw.cleanup()
		return errors.New("lzh: closed while entry stream still open")
	}

	// Standard LHA end-of-archive marker (single 0x00 byte).
	_, err := lw.out.Write([]byte{0x00})
	return err
}

func (lw *lzhWriter) writeEntryHeaderAndPayload(method, cleanPath string, isDir bool, hdr vfs.EntryHeader, compSize, origSize uint32, crc16Val uint16, payload *lzhSpool) error {
	hdrBytes, err := buildLZHLevel2Header(method, cleanPath, isDir, hdr, compSize, origSize, crc16Val)
	if err != nil {
		return err
	}
	if _, err := lw.out.Write(hdrBytes); err != nil {
		return err
	}
	if payload != nil && payload.size > 0 {
		return payload.copyTo(lw.out)
	}
	return nil
}

type lzhNoopCloser struct{}

func (lzhNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (lzhNoopCloser) Close() error                { return nil }

type lzhEntryWriter struct {
	lw        *lzhWriter
	cleanPath string
	hdr       vfs.EntryHeader
	raw       *lzhSpool
	crc16     uint16
	closed    bool
}

func (ew *lzhEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("lzh: write to closed entry")
	}
	if err := ew.lw.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := ew.raw.Write(p)
	if n > 0 {
		ew.crc16 = updateCRC16(ew.crc16, p[:n])
	}
	return n, err
}

func (ew *lzhEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true

	ew.lw.mu.Lock()
	if ew.lw.active == ew {
		ew.lw.active = nil
	}
	if ew.lw.closed {
		ew.lw.mu.Unlock()
		ew.raw.cleanup()
		return errors.New("lzh: writer is closed")
	}
	ew.lw.mu.Unlock()
	defer putLZHSpool(ew.raw)

	if ew.raw.size > 0xffffffff {
		return fmt.Errorf("lzh: entry %q exceeds 4 GiB Level 2 size limit", ew.cleanPath)
	}
	origSize := uint32(ew.raw.size)

	if ew.lw.storeOnly || ew.hdr.ForceStore || origSize == 0 {
		return ew.lw.writeEntryHeaderAndPayload("-lh0-", ew.cleanPath, false, ew.hdr, origSize, origSize, ew.crc16, ew.raw)
	}

	compSpool := getLZHSpool()
	defer putLZHSpool(compSpool)
	compSpool.mem.Grow(int(min(max(ew.raw.size/2, 4096), int64(lzhHybridSpoolLimit))))

	if !ew.raw.spilled {
		if err := encodeLH5Bytes(ew.raw.mem.Bytes(), compSpool, ew.lw.level); err != nil {
			return err
		}
	} else {
		srcReader, err := ew.raw.openReader()
		if err != nil {
			return err
		}
		if err := encodeLH5(srcReader, compSpool, ew.lw.level); err != nil {
			return err
		}
	}

	if compSpool.size < ew.raw.size {
		return ew.lw.writeEntryHeaderAndPayload("-lh5-", ew.cleanPath, false, ew.hdr, uint32(compSpool.size), origSize, ew.crc16, compSpool)
	}
	return ew.lw.writeEntryHeaderAndPayload("-lh0-", ew.cleanPath, false, ew.hdr, origSize, origSize, ew.crc16, ew.raw)
}

type lzhExtHeader struct {
	typ  byte
	body []byte
}

func buildLZHLevel2Header(method, cleanPath string, isDir bool, hdr vfs.EntryHeader, compSize, origSize uint32, crc16Val uint16) ([]byte, error) {
	ts := uint32(0)
	modTime := hdr.ModTime
	if modTime.IsZero() {
		modTime = time.Now().UTC()
	}
	if u := modTime.Unix(); u > 0 {
		ts = uint32(u)
	}

	perm := uint16(hdr.Mode.Perm())
	var unixMode uint16
	if isDir {
		if perm == 0 && hdr.Mode&fs.ModePerm == 0 {
			perm = 0o755
		}
		unixMode = 0x4000 | perm
		origSize = 0
		compSize = 0
		crc16Val = 0
	} else {
		if perm == 0 && hdr.Mode == 0 {
			perm = 0o644
		}
		unixMode = 0x8000 | perm
		if hdr.Mode&fs.ModeSymlink != 0 {
			unixMode = 0xa000 | perm
		}
	}

	var dirBytes, fileBytes []byte
	if isDir {
		dirBytes = append([]byte(strings.ReplaceAll(cleanPath, "/", "\xff")), 0xff)
	} else {
		dirPart, baseName := path.Split(cleanPath)
		dirPart = strings.TrimSuffix(dirPart, "/")
		if dirPart != "" {
			dirBytes = append([]byte(strings.ReplaceAll(dirPart, "/", "\xff")), 0xff)
		}
		fileBytes = []byte(baseName)
	}

	assemble := func(includeLegacy bool) ([]byte, int) {
		var exts []lzhExtHeader
		// 0x00 Common Header (2-byte header CRC-16 placeholder).
		exts = append(exts, lzhExtHeader{typ: 0x00, body: make([]byte, 2)})

		if includeLegacy {
			if len(fileBytes) > 0 {
				exts = append(exts, lzhExtHeader{typ: 0x01, body: fileBytes})
			}
			if len(dirBytes) > 0 {
				exts = append(exts, lzhExtHeader{typ: 0x02, body: dirBytes})
			}
		}
		if len(fileBytes) > 0 {
			exts = append(exts, lzhExtHeader{typ: 0x44, body: fileBytes})
		}
		if len(dirBytes) > 0 {
			exts = append(exts, lzhExtHeader{typ: 0x45, body: dirBytes})
		}

		var modeBody [2]byte
		binary.LittleEndian.PutUint16(modeBody[:], unixMode)
		exts = append(exts, lzhExtHeader{typ: 0x50, body: modeBody[:]})

		var uidGidBody [4]byte
		binary.LittleEndian.PutUint16(uidGidBody[0:2], uint16(max(0, min(hdr.GID, 0xffff))))
		binary.LittleEndian.PutUint16(uidGidBody[2:4], uint16(max(0, min(hdr.UID, 0xffff))))
		exts = append(exts, lzhExtHeader{typ: 0x51, body: uidGidBody[:]})

		var tsBody [4]byte
		binary.LittleEndian.PutUint32(tsBody[:], ts)
		exts = append(exts, lzhExtHeader{typ: 0x54, body: tsBody[:]})

		totalHdr := 26
		for _, ex := range exts {
			totalHdr += 1 + len(ex.body) + 2
		}

		buf := make([]byte, totalHdr)
		binary.LittleEndian.PutUint16(buf[0:2], uint16(totalHdr))
		copy(buf[2:7], method)
		binary.LittleEndian.PutUint32(buf[7:11], compSize)
		binary.LittleEndian.PutUint32(buf[11:15], origSize)
		binary.LittleEndian.PutUint32(buf[15:19], ts)
		if isDir {
			buf[19] = 0x00
		} else {
			buf[19] = 0x20
		}
		buf[20] = 2 // Level 2
		binary.LittleEndian.PutUint16(buf[21:23], crc16Val)
		buf[23] = 'U' // UNIX
		firstExtSize := 1 + len(exts[0].body) + 2
		binary.LittleEndian.PutUint16(buf[24:26], uint16(firstExtSize))

		off := 26
		for i, ex := range exts {
			buf[off] = ex.typ
			copy(buf[off+1:], ex.body)
			nextSize := uint16(0)
			if i+1 < len(exts) {
				nextSize = uint16(1 + len(exts[i+1].body) + 2)
			}
			nextOff := off + 1 + len(ex.body)
			binary.LittleEndian.PutUint16(buf[nextOff:nextOff+2], nextSize)
			off = nextOff + 2
		}
		return buf, totalHdr
	}

	buf, totalHdr := assemble(true)
	if totalHdr > 0xffff {
		buf, totalHdr = assemble(false)
	}
	if totalHdr > 0xffff {
		return nil, fmt.Errorf("lzh: header for %q exceeds 64 KiB Level 2 limit", cleanPath)
	}

	// Compute Level 2 header CRC-16 with the 0x00 CRC field (at bytes 27..28) initially zeroed.
	hdrCRC := updateCRC16(0, buf)
	binary.LittleEndian.PutUint16(buf[27:29], hdrCRC)
	return buf, nil
}

// --- Pure-Go LHA -lh5- Encoder (8 KiB LZSS + Length-Limited Canonical Huffman) ---

type lh5BitWriter struct {
	dst    io.Writer
	buf    [4096]byte
	bufPos int
	acc    uint64
	bitCnt uint8
	err    error
}

func (w *lh5BitWriter) reset(dst io.Writer) {
	w.dst = dst
	w.bufPos = 0
	w.acc = 0
	w.bitCnt = 0
	w.err = nil
}

func (w *lh5BitWriter) writeBits(val uint32, n uint8) {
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

func (w *lh5BitWriter) flush() error {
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

type pmNode struct {
	weight uint64
	sym    int16 // >= 0 for leaf, -1 for package
	left   int32
	right  int32
}

type lh5LeafEntry struct {
	sym    int16
	weight uint64
}

type lh5PMScratch struct {
	leaves []lh5LeafEntry
	nodes  []pmNode
	prev   []int32
	pkgs   []int32
	cur    []int32
	stack  []int32
}

type lh5HuffTable struct {
	lengths  []uint8
	codes    []uint32
	isConst  bool
	constSym int
}

type lh5Token struct {
	litOrLen uint16 // literal byte (0..255) or matchLen (3..256)
	dist     uint16 // distance - 1 (0..8191)
	isMatch  bool
}

type lh5TToken struct {
	sym       uint8
	extra     uint16
	extraBits uint8
}

type lh5EncodeState struct {
	bw      lh5BitWriter
	head    [lh5HashSize]int32
	prev    [lh5DicSize]int32
	bias    int32
	win     [lh5DicSize + lh5ChunkSize + lh5MaxMatch]byte
	tokens  []lh5Token
	tTokens []lh5TToken
	cFreq   [cTreeSymbols]uint32
	pFreq   [lh5NP]uint32
	tFreq   [tTreeSymbols]uint32
	cTree   lh5HuffTable
	pTree   lh5HuffTable
	tTree   lh5HuffTable
	pm      lh5PMScratch
}

var lh5StatePool = sync.Pool{
	New: func() any {
		return &lh5EncodeState{
			bias:    1,
			tokens:  make([]lh5Token, 0, lh5BlockTokens),
			tTokens: make([]lh5TToken, 0, cTreeSymbols),
			cTree: lh5HuffTable{
				lengths: make([]uint8, cTreeSymbols),
				codes:   make([]uint32, cTreeSymbols),
			},
			pTree: lh5HuffTable{
				lengths: make([]uint8, lh5NP),
				codes:   make([]uint32, lh5NP),
			},
			tTree: lh5HuffTable{
				lengths: make([]uint8, tTreeSymbols),
				codes:   make([]uint32, tTreeSymbols),
			},
			pm: lh5PMScratch{
				leaves: make([]lh5LeafEntry, 0, cTreeSymbols),
				nodes:  make([]pmNode, 0, cTreeSymbols*4),
				prev:   make([]int32, 0, cTreeSymbols*2),
				pkgs:   make([]int32, 0, cTreeSymbols),
				cur:    make([]int32, 0, cTreeSymbols*2),
				stack:  make([]int32, 0, 64),
			},
		}
	},
}

func getLH5EncodeState() *lh5EncodeState {
	return lh5StatePool.Get().(*lh5EncodeState)
}

func putLH5EncodeState(st *lh5EncodeState) {
	if st == nil {
		return
	}
	st.bw.dst = nil
	lh5StatePool.Put(st)
}

// buildLH5CanonicalHuffInto computes optimal length-limited (<= maxBits) canonical Huffman codes
// using the Package-Merge algorithm with pooled scratch buffers.
func buildLH5CanonicalHuffInto(pm *lh5PMScratch, freqs []uint32, maxBits int, dst *lh5HuffTable) {
	lengths := dst.lengths[:len(freqs)]
	codes := dst.codes[:len(freqs)]
	clear(lengths)
	clear(codes)
	dst.isConst = false
	dst.constSym = 0

	leaves := pm.leaves[:0]
	for sym, f := range freqs {
		if f > 0 {
			leaves = append(leaves, lh5LeafEntry{sym: int16(sym), weight: uint64(f)})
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

	slices.SortFunc(leaves, func(a, b lh5LeafEntry) int {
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
		nodes = append(nodes, pmNode{weight: lf.weight, sym: lf.sym, left: -1, right: -1})
		prev = append(prev, id)
	}

	pkgs := pm.pkgs[:0]
	cur := pm.cur[:0]
	for lvl := 2; lvl <= maxBits; lvl++ {
		pkgs = pkgs[:0]
		for i := 0; i+1 < len(prev); i += 2 {
			lID, rID := prev[i], prev[i+1]
			pID := int32(len(nodes))
			nodes = append(nodes, pmNode{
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
				nodes = append(nodes, pmNode{weight: leaves[li].weight, sym: leaves[li].sym, left: -1, right: -1})
				cur = append(cur, id)
				li++
			} else {
				cur = append(cur, pkgs[pi])
				pi++
			}
		}
		for li < m {
			id := int32(len(nodes))
			nodes = append(nodes, pmNode{weight: leaves[li].weight, sym: leaves[li].sym, left: -1, right: -1})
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

	var count [huffMaxBits + 1]int
	maxUsed := 0
	for _, l := range lengths {
		if l > 0 {
			count[l]++
			if int(l) > maxUsed {
				maxUsed = int(l)
			}
		}
	}
	var nextCode [huffMaxBits + 1]uint32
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

func lh5DistCode(dist int) int {
	if dist <= 1 {
		return dist
	}
	return bits.Len(uint(dist))
}

func writeLH5PTTree(bw *lh5BitWriter, ht *lh5HuffTable, nn int, nBit uint8, special int) {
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

func flushLH5BlockWithState(st *lh5EncodeState) {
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
			st.cFreq[256+int(tk.litOrLen)-lh5MinMatch]++
			st.pFreq[lh5DistCode(int(tk.dist))]++
		}
	}

	buildLH5CanonicalHuffInto(&st.pm, st.cFreq[:], huffMaxBits, &st.cTree)
	buildLH5CanonicalHuffInto(&st.pm, st.pFreq[:], huffMaxBits, &st.pTree)

	bw.writeBits(uint32(len(tokens)), 16)

	if st.cTree.isConst {
		bw.writeBits(0, 5)
		bw.writeBits(0, 5)
		bw.writeBits(0, 9)
		bw.writeBits(uint32(st.cTree.constSym), 9)
	} else {
		nC := 0
		for i := cTreeSymbols - 1; i >= 0; i-- {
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
				tTokens = append(tTokens, lh5TToken{sym: sym})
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
					tTokens = append(tTokens, lh5TToken{sym: 2, extra: uint16(take - 20), extraBits: 9})
					st.tFreq[2]++
					z -= take
				case z >= 3:
					take := min(z, 18)
					tTokens = append(tTokens, lh5TToken{sym: 1, extra: uint16(take - 3), extraBits: 4})
					st.tFreq[1]++
					z -= take
				default:
					tTokens = append(tTokens, lh5TToken{sym: 0})
					st.tFreq[0]++
					z--
				}
			}
		}
		st.tTokens = tTokens

		buildLH5CanonicalHuffInto(&st.pm, st.tFreq[:], huffMaxBits, &st.tTree)
		writeLH5PTTree(bw, &st.tTree, tTreeSymbols, 5, 3)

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

	writeLH5PTTree(bw, &st.pTree, lh5NP, lh5PBit, -1)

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
		sym := 256 + int(tk.litOrLen) - lh5MinMatch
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

func lh5SearchChain(src []byte, prev *[lh5DicSize]int32, p, maxLen int, chainLimit int, cand, bias, minCand int32) (bestLen, bestDist int) {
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
			if mLen >= lh5MinMatch && mLen > bestLen {
				bestLen = mLen
				bestDist = p - c - 1
				if bestLen == maxLen {
					break
				}
			}
		}
		nextCand := prev[c&lh5DicMask]
		if nextCand >= cand {
			break
		}
		cand = nextCand
	}
	return bestLen, bestDist
}

func encodeLH5Bytes(src []byte, dst io.Writer, level int) error {
	st := getLH5EncodeState()
	defer putLH5EncodeState(st)
	return encodeLH5BytesWithState(st, src, dst, level)
}

func encodeLH5BytesWithState(st *lh5EncodeState, src []byte, dst io.Writer, level int) error {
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
		maxLen := min(lh5MaxMatch, n-pos)
		if maxLen >= lh5MinMatch {
			insEnd := min(pos+1, hashLimit)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & lh5HashMask
				prev[p&lh5DicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			minCand := bias + int32(max(0, pos-lh5DicSize+1))
			mLen, mDist = lh5SearchChain(src, prev, pos, maxLen, chainLimit, prev[pos&lh5DicMask], bias, minCand)
		}

		if mLen >= lh5MinMatch {
			if useLazy && mLen < lh5MaxMatch && pos+1+lh5MinMatch <= n {
				p1 := pos + 1
				maxLen2 := min(lh5MaxMatch, n-p1)
				insEnd := min(p1+1, hashLimit)
				for insertedUpTo < insEnd {
					p := insertedUpTo
					h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & lh5HashMask
					prev[p&lh5DicMask] = head[h]
					head[h] = bias + int32(p)
					insertedUpTo++
				}
				minCand2 := bias + int32(max(0, p1-lh5DicSize+1))
				mLen2, _ := lh5SearchChain(src, prev, p1, maxLen2, chainLimit, prev[p1&lh5DicMask], bias, minCand2)
				if mLen2 >= mLen+2 || (mLen < 16 && mLen2 > mLen) {
					tokens = append(tokens, lh5Token{litOrLen: uint16(src[pos])})
					pos++
					if len(tokens) == lh5BlockTokens {
						st.tokens = tokens
						flushLH5BlockWithState(st)
						tokens = tokens[:0]
						if st.bw.err != nil {
							st.tokens = tokens
							return st.bw.err
						}
					}
					continue
				}
			}
			tokens = append(tokens, lh5Token{
				litOrLen: uint16(mLen),
				dist:     uint16(mDist),
				isMatch:  true,
			})
			insEnd := min(pos+mLen, hashLimit)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & lh5HashMask
				prev[p&lh5DicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos += mLen
		} else {
			tokens = append(tokens, lh5Token{litOrLen: uint16(src[pos])})
			insEnd := min(pos+1, hashLimit)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(src[p]) << 10) ^ (uint32(src[p+1]) << 5) ^ uint32(src[p+2])) & lh5HashMask
				prev[p&lh5DicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos++
		}

		if len(tokens) == lh5BlockTokens {
			st.tokens = tokens
			flushLH5BlockWithState(st)
			tokens = tokens[:0]
			if st.bw.err != nil {
				st.tokens = tokens
				return st.bw.err
			}
		}
	}

	if len(tokens) > 0 {
		st.tokens = tokens
		flushLH5BlockWithState(st)
		tokens = tokens[:0]
	}
	st.tokens = tokens
	return st.bw.flush()
}

func encodeLH5(r io.Reader, dst io.Writer, level int) error {
	st := getLH5EncodeState()
	defer putLH5EncodeState(st)
	return encodeLH5WithState(st, r, dst, level)
}

func lh5FillWindow(st *lh5EncodeState, r io.Reader, pos, winEnd, insertedUpTo int, eof bool, bias int32) (int, int, int, bool, error) {
	if eof {
		return pos, winEnd, insertedUpTo, true, nil
	}
	win := st.win[:]
	if pos >= lh5DicSize+lh5ChunkSize {
		shift := ((pos - lh5DicSize) / lh5DicSize) * lh5DicSize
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

func encodeLH5WithState(st *lh5EncodeState, r io.Reader, dst io.Writer, level int) error {
	st.bw.reset(dst)

	chainLimit := 1 << min(max(level, 1)+1, 10) // level 1->4, 5->64, 9->1024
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
	pos, winEnd, insertedUpTo, eof, err = lh5FillWindow(st, r, pos, winEnd, insertedUpTo, eof, bias)
	if err != nil {
		return err
	}

	for pos < winEnd {
		if !eof && winEnd-pos < lh5MaxMatch+2 {
			pos, winEnd, insertedUpTo, eof, err = lh5FillWindow(st, r, pos, winEnd, insertedUpTo, eof, bias)
			if err != nil {
				return err
			}
		}

		var mLen, mDist int
		maxLen := min(lh5MaxMatch, winEnd-pos)
		if maxLen >= lh5MinMatch {
			insEnd := min(pos+1, winEnd-2)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & lh5HashMask
				prev[p&lh5DicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			minCand := bias + int32(max(0, pos-lh5DicSize+1))
			mLen, mDist = lh5SearchChain(win[:winEnd], prev, pos, maxLen, chainLimit, prev[pos&lh5DicMask], bias, minCand)
		}

		if mLen >= lh5MinMatch {
			if useLazy && mLen < lh5MaxMatch && pos+1+lh5MinMatch <= winEnd {
				p1 := pos + 1
				maxLen2 := min(lh5MaxMatch, winEnd-p1)
				insEnd := min(p1+1, winEnd-2)
				for insertedUpTo < insEnd {
					p := insertedUpTo
					h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & lh5HashMask
					prev[p&lh5DicMask] = head[h]
					head[h] = bias + int32(p)
					insertedUpTo++
				}
				minCand2 := bias + int32(max(0, p1-lh5DicSize+1))
				mLen2, _ := lh5SearchChain(win[:winEnd], prev, p1, maxLen2, chainLimit, prev[p1&lh5DicMask], bias, minCand2)
				if mLen2 >= mLen+2 || (mLen < 16 && mLen2 > mLen) {
					tokens = append(tokens, lh5Token{litOrLen: uint16(win[pos])})
					pos++
					if len(tokens) == lh5BlockTokens {
						st.tokens = tokens
						flushLH5BlockWithState(st)
						tokens = tokens[:0]
						if st.bw.err != nil {
							st.tokens = tokens
							return st.bw.err
						}
					}
					continue
				}
			}
			tokens = append(tokens, lh5Token{
				litOrLen: uint16(mLen),
				dist:     uint16(mDist),
				isMatch:  true,
			})
			insEnd := min(pos+mLen, winEnd-2)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & lh5HashMask
				prev[p&lh5DicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos += mLen
		} else {
			tokens = append(tokens, lh5Token{litOrLen: uint16(win[pos])})
			insEnd := min(pos+1, winEnd-2)
			for insertedUpTo < insEnd {
				p := insertedUpTo
				h := ((uint32(win[p]) << 10) ^ (uint32(win[p+1]) << 5) ^ uint32(win[p+2])) & lh5HashMask
				prev[p&lh5DicMask] = head[h]
				head[h] = bias + int32(p)
				insertedUpTo++
			}
			pos++
		}

		if len(tokens) == lh5BlockTokens {
			st.tokens = tokens
			flushLH5BlockWithState(st)
			tokens = tokens[:0]
			if st.bw.err != nil {
				st.tokens = tokens
				return st.bw.err
			}
		}
	}

	if len(tokens) > 0 {
		st.tokens = tokens
		flushLH5BlockWithState(st)
		tokens = tokens[:0]
	}
	st.tokens = tokens
	return st.bw.flush()
}
