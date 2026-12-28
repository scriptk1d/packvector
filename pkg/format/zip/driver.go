// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"runtime"
	"strings"
	"sync"

	"github.com/klauspost/compress/flate"
	kpzip "github.com/klauspost/compress/zip"
	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	eagerOffsetThreshold = 512
	parallelRawMaxBytes  = 8 << 20
)

var (
	zipLocalMagic = []byte{'P', 'K', 0x03, 0x04}
	zipEmptyMagic = []byte{'P', 'K', 0x05, 0x06}
	zipSplitMagic = []byte{'P', 'K', 0x07, 0x08}

	zstdDecPool = sync.Pool{
		New: func() any {
			dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
			if err != nil {
				return nil
			}
			return dec
		},
	}

	zstdEncFastPool = sync.Pool{
		New: func() any {
			enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
			return enc
		},
	}

	flateDecPool    sync.Pool
	flateEncPools   [10]sync.Pool
	zipOutBuf1MPool = sync.Pool{
		New: func() any { return bufio.NewWriterSize(nil, 1<<20) },
	}
)

type pooledFlateReader struct {
	rc io.ReadCloser
}

func (p *pooledFlateReader) Read(b []byte) (int, error) {
	return p.rc.Read(b)
}

func (p *pooledFlateReader) Close() error {
	var err error
	if p.rc != nil {
		err = p.rc.Close()
		flateDecPool.Put(p.rc)
		p.rc = nil
	}
	return err
}

func acquireFlateWriter(dst io.Writer, lvl int) (*flate.Writer, int, error) {
	if lvl < flate.HuffmanOnly || lvl > flate.BestCompression {
		lvl = flate.DefaultCompression
	}
	idx := max(lvl, 0)
	if idx < len(flateEncPools) {
		if fw, _ := flateEncPools[idx].Get().(*flate.Writer); fw != nil {
			fw.Reset(dst)
			return fw, idx, nil
		}
	}
	fw, err := flate.NewWriter(dst, lvl)
	return fw, idx, err
}

func releaseFlateWriter(fw *flate.Writer, idx int) {
	if fw == nil {
		return
	}
	fw.Reset(io.Discard)
	if idx >= 0 && idx < len(flateEncPools) {
		flateEncPools[idx].Put(fw)
	}
}

type pooledFlateWriteCloser struct {
	fw  *flate.Writer
	idx int
}

func (p *pooledFlateWriteCloser) Write(b []byte) (int, error) {
	return p.fw.Write(b)
}

func (p *pooledFlateWriteCloser) Close() error {
	if p.fw == nil {
		return nil
	}
	err := p.fw.Close()
	releaseFlateWriter(p.fw, p.idx)
	p.fw = nil
	return err
}

type pooledZstdReader struct {
	dec *zstd.Decoder
}

func (p *pooledZstdReader) Read(b []byte) (int, error) {
	return p.dec.Read(b)
}

func (p *pooledZstdReader) Close() error {
	if p.dec != nil {
		_ = p.dec.Reset(nil)
		zstdDecPool.Put(p.dec)
		p.dec = nil
	}
	return nil
}

func init() {
	kpzip.RegisterDecompressor(MethodZstd, func(r io.Reader) io.ReadCloser {
		if pooled, _ := zstdDecPool.Get().(*zstd.Decoder); pooled != nil {
			if err := pooled.Reset(r); err == nil {
				return &pooledZstdReader{dec: pooled}
			}
			pooled.Close()
		}
		dec, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return errReadCloser{err: err}
		}
		return dec.IOReadCloser()
	})
	kpzip.RegisterCompressor(MethodZstd, func(w io.Writer) (io.WriteCloser, error) {
		return zstd.NewWriter(w, zstd.WithEncoderConcurrency(1))
	})
	vfs.Register(Driver{})
}

type errReadCloser struct{ err error }

func (e errReadCloser) Read(_ []byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error               { return nil }

// Driver implements full reading and writing for ZIP/ZIP64 containers (including JAR, WHL, APK).
type Driver struct{}

func (Driver) ID() string { return "zip" }

func (Driver) Extensions() []string {
	return []string{".zip", ".jar", ".whl", ".apk", ".ipa", ".xpi", ".nupkg"}
}

func (d Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 4 {
		sig := p.Header[:4]
		if bytes.Equal(sig, zipLocalMagic) || bytes.Equal(sig, zipEmptyMagic) || bytes.Equal(sig, zipSplitMagic) {
			return 100
		}
	}
	if len(p.Trailer) >= 22 && bytes.Contains(p.Trailer, zipEmptyMagic) {
		return 95
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range d.Extensions() {
		if strings.HasSuffix(lower, ext) {
			return 40
		}
	}
	return 0
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	zr, err := kpzip.NewReader(r, opts.Size)
	if err != nil {
		return nil, err
	}

	n := len(zr.File)
	entries := make([]vfs.Entry, n)
	resolveOffsetsEagerly := n <= eagerOffsetThreshold

	populateSlice := func(lo, hi int) {
		for i := lo; i < hi; i++ {
			zf := zr.File[i]
			off := int64(i)
			if resolveOffsetsEagerly {
				if actualOff, oErr := zf.DataOffset(); oErr == nil {
					off = actualOff
				}
			}
			flags := vfs.EntryFlagHasCRC32
			if !zf.NonUTF8 {
				flags |= vfs.EntryFlagRawUTF8
			}
			methodLabel := formatZipMethod(zf)
			if zf.Flags&flagEncrypted != 0 || zf.Method == MethodWinZipAES {
				flags |= vfs.EntryFlagEncrypted
			}
			cleanName := strings.TrimPrefix(strings.ReplaceAll(zf.Name, "\\", "/"), "/")
			if !zf.Mode().IsDir() && vfs.LooksLikeNestedArchive(cleanName) {
				flags |= vfs.EntryFlagNestedHint
			}
			entries[i] = vfs.Entry{
				ID:               vfs.EntryID(i),
				StreamID:         -1,
				RawName:          []byte(zf.Name),
				Path:             cleanName,
				UncompressedSize: int64(zf.UncompressedSize64),
				CompressedSize:   int64(zf.CompressedSize64),
				PhysicalOffset:   off,
				ModTime:          zf.Modified,
				Mode:             zf.Mode(),
				UID:              -1,
				GID:              -1,
				CRC32:            zf.CRC32,
				Method:           methodLabel,
				Flags:            flags,
			}
		}
	}

	workers := max(runtime.GOMAXPROCS(0), 1)
	if n < 2048 || workers <= 1 {
		populateSlice(0, n)
	} else {
		chunkSize := (n + workers - 1) / workers
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			lo := w * chunkSize
			if lo >= n {
				break
			}
			hi := min(lo+chunkSize, n)
			wg.Add(1)
			go func(a, b int) {
				defer wg.Done()
				populateSlice(a, b)
			}(lo, hi)
		}
		wg.Wait()
	}
	if opts.OnEntryIndexed != nil && n > 0 {
		opts.OnEntryIndexed(n)
	}

	return &archiveReader{
		zr:       zr,
		entries:  entries,
		archName: opts.Name,
		pwdProv:  opts.Password,
	}, nil
}

func formatZipMethod(zf *kpzip.File) string {
	if zf.Method == MethodWinZipAES {
		if ae, ok := ParseWinZipExtra(zf.Extra); ok {
			bits := 256
			if ae.Strength == AES128 {
				bits = 128
			} else if ae.Strength == AES192 {
				bits = 192
			}
			return fmt.Sprintf("AES-%d/%s", bits, methodCodeName(ae.ActualMethod))
		}
		return "AES/WinZip"
	}
	if zf.Flags&flagEncrypted != 0 {
		return "ZipCrypto/" + methodCodeName(zf.Method)
	}
	return methodCodeName(zf.Method)
}

func methodCodeName(m uint16) string {
	switch m {
	case MethodStore:
		return "Store"
	case MethodDeflate:
		return "Deflate"
	case MethodZstd:
		return "Zstd"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

type archiveReader struct {
	zr        *kpzip.Reader
	entries   []vfs.Entry
	archName  string
	pwdProv   vfs.PasswordProvider
	pwdMu     sync.Mutex
	cachedPwd []byte
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "zip",
		Topology:        vfs.TopologyRandomAccess,
		HeaderEncrypted: false,
		VolumeCount:     1,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return r.zr.Comment }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { clear(r.cachedPwd); return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.zr.File) {
		return nil, vfs.ErrEntryNotFound
	}
	zf := r.zr.File[id]
	entry := &r.entries[id]

	if entry.IsSymlink() && entry.LinkTarget == "" {
		rc, err := r.openZipFileStream(ctx, zf)
		if err != nil {
			return nil, err
		}
		targetBytes, err := io.ReadAll(io.LimitReader(rc, 4096))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		entry.LinkTarget = string(targetBytes)
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	return r.openZipFileStream(ctx, zf)
}

func (r *archiveReader) openZipFileStream(ctx context.Context, zf *kpzip.File) (io.ReadCloser, error) {
	isWinZipAES := zf.Method == MethodWinZipAES
	isLegacyCrypt := !isWinZipAES && (zf.Flags&flagEncrypted != 0)
	if !isWinZipAES && !isLegacyCrypt {
		return zf.Open()
	}

	for attempt := 1; attempt <= 3; attempt++ {
		pwd, err := r.resolvePassword(ctx, zf.Name, attempt)
		if err != nil {
			return nil, err
		}
		var rc io.ReadCloser
		if isWinZipAES {
			rc, err = OpenWinZipAES(zf, pwd)
		} else {
			rc, err = OpenLegacyZipCrypto(zf, pwd)
		}
		if err == nil {
			return rc, nil
		}
		if err != vfs.ErrInvalidPassword && !strings.Contains(err.Error(), vfs.ErrInvalidPassword.Error()) {
			return nil, err
		}
		r.clearCachedPassword()
		if r.pwdProv == nil {
			return nil, vfs.ErrInvalidPassword
		}
	}
	return nil, vfs.ErrInvalidPassword
}

func (r *archiveReader) resolvePassword(ctx context.Context, entryPath string, attempt int) ([]byte, error) {
	r.pwdMu.Lock()
	defer r.pwdMu.Unlock()
	if attempt == 1 && len(r.cachedPwd) > 0 {
		return bytes.Clone(r.cachedPwd), nil
	}
	if r.pwdProv == nil {
		return nil, vfs.ErrPasswordRequired
	}
	sec, err := r.pwdProv(ctx, vfs.PasswordRequest{
		ArchiveName: r.archName,
		EntryPath:   entryPath,
		Scope:       vfs.PasswordForEntry,
		Attempt:     attempt,
	})
	if err != nil {
		return nil, err
	}
	if len(sec) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	r.cachedPwd = bytes.Clone(sec)
	return sec, nil
}

func (r *archiveReader) clearCachedPassword() {
	r.pwdMu.Lock()
	clear(r.cachedPwd)
	r.cachedPwd = nil
	r.pwdMu.Unlock()
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(r.entries) {
			continue
		}
		e := r.entries[id]
		if e.IsDir() {
			if err := sink.ConsumeEntry(ctx, &e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := r.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		// Refresh e in case symlink LinkTarget was populated during OpenEntry.
		e = r.entries[id]
		if e.IsSymlink() {
			_ = rc.Close()
			if err := sink.ConsumeEntry(ctx, &e, nil); err != nil {
				return err
			}
			continue
		}
		err = sink.ConsumeEntry(ctx, &e, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:           "zip",
		MinLevel:           0,
		MaxLevel:           9,
		DefaultLevel:       6,
		SupportsEncryption: true,
		SupportsSplitVol:   true,
		PreservesPOSIX:     true,
	}, true
}

func (Driver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	bw := zipOutBuf1MPool.Get().(*bufio.Writer)
	bw.Reset(w)
	zw := kpzip.NewWriter(bw)
	lvl := opts.Level
	if lvl < flate.HuffmanOnly || lvl > flate.BestCompression {
		lvl = flate.DefaultCompression
	}
	zw.RegisterCompressor(MethodDeflate, func(out io.Writer) (io.WriteCloser, error) {
		fw, idx, err := acquireFlateWriter(out, lvl)
		if err != nil {
			return nil, err
		}
		return &pooledFlateWriteCloser{fw: fw, idx: idx}, nil
	})
	zw.RegisterCompressor(MethodZstd, func(out io.Writer) (io.WriteCloser, error) {
		encLvl := zstd.SpeedDefault
		if lvl >= 7 {
			encLvl = zstd.SpeedBetterCompression
		} else if lvl > 0 && lvl <= 2 {
			encLvl = zstd.SpeedFastest
		}
		encWorkers := opts.Concurrency
		if encWorkers <= 0 {
			encWorkers = max(runtime.GOMAXPROCS(0), 1)
		}
		return zstd.NewWriter(out, zstd.WithEncoderLevel(encLvl), zstd.WithEncoderConcurrency(encWorkers))
	})

	method := MethodDeflate
	if strings.EqualFold(opts.CodecID, "zstd") {
		method = MethodZstd
	} else if strings.EqualFold(opts.CodecID, "store") || opts.Level == 0 {
		method = MethodStore
	}

	return &archiveWriter{
		zw:     zw,
		bw:     bw,
		opts:   opts,
		method: method,
		level:  lvl,
		pwd:    bytes.Clone(opts.Password),
	}, nil
}

type archiveWriter struct {
	zw     *kpzip.Writer
	bw     *bufio.Writer
	opts   vfs.WriteOptions
	method uint16
	level  int
	pwd    []byte
}

func (w *archiveWriter) SetComment(comment string) error {
	return w.zw.SetComment(comment)
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(cleanPath, "/")
	if isDir && !strings.HasSuffix(cleanPath, "/") {
		cleanPath += "/"
	}

	fh := &kpzip.FileHeader{
		Name:     cleanPath,
		Modified: hdr.ModTime,
	}
	if hdr.Mode != 0 {
		fh.SetMode(hdr.Mode)
	}

	if isDir {
		fh.Method = MethodStore
		ew, err := w.zw.CreateHeader(fh)
		if err != nil {
			return nil, err
		}
		return nopWriteCloser{ew}, nil
	}

	if hdr.Mode&fs.ModeSymlink != 0 && hdr.LinkTarget != "" {
		fh.Method = MethodStore
		ew, err := w.zw.CreateHeader(fh)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(ew, hdr.LinkTarget); err != nil {
			return nil, err
		}
		return nopWriteCloser{io.Discard}, nil
	}

	chosenMethod := w.method
	if hdr.ForceStore || vfs.IsIncompressibleExt(cleanPath) {
		chosenMethod = MethodStore
	}
	fh.Method = chosenMethod

	if w.opts.Encryption == vfs.EncryptAES256 && len(w.pwd) > 0 {
		return CreateWinZipAES(w.zw, fh, w.pwd, AES256, w.level)
	}

	ew, err := w.zw.CreateHeader(fh)
	if err != nil {
		return nil, err
	}
	return nopWriteCloser{ew}, nil
}

func (w *archiveWriter) Close() error {
	clear(w.pwd)
	err1 := w.zw.Close()
	var err2 error
	if w.bw != nil {
		err2 = w.bw.Flush()
		w.bw.Reset(nil)
		zipOutBuf1MPool.Put(w.bw)
		w.bw = nil
	}
	if err1 != nil {
		return err1
	}
	return err2
}

type compressedBatchSlot struct {
	item     vfs.BatchItem
	canRaw   bool
	rawLen   uint64
	crc      uint32
	method   uint16
	compData []byte
	err      error
}

// WriteBatch compresses regular files (<= 8 MiB, unencrypted) concurrently across GOMAXPROCS workers
// and commits them sequentially into the ZIP stream via CreateRaw.
func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	workers := max(runtime.GOMAXPROCS(0), 1)
	if w.opts.Concurrency > 0 {
		workers = w.opts.Concurrency
	}

	type indexedTask struct {
		item  vfs.BatchItem
		resCh chan compressedBatchSlot
	}

	window := max(workers*2, 4)
	taskCh := make(chan indexedTask, window)
	orderedResults := make(chan (<-chan compressedBatchSlot), window)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		defer close(taskCh)
		defer close(orderedResults)
		for it := range items {
			resCh := make(chan compressedBatchSlot, 1)
			select {
			case <-runCtx.Done():
				return
			case orderedResults <- resCh:
			}
			select {
			case <-runCtx.Done():
				return
			case taskCh <- indexedTask{item: it, resCh: resCh}:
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
					return
				}
				task.resCh <- w.compressBatchItem(runCtx, task.item)
			}
		}()
	}

	var commitErr error
	for resCh := range orderedResults {
		var slot compressedBatchSlot
		select {
		case <-runCtx.Done():
			commitErr = runCtx.Err()
		case slot = <-resCh:
		}
		if commitErr != nil {
			break
		}
		if slot.err != nil {
			commitErr = slot.err
			cancel()
			break
		}
		if slot.canRaw {
			if err := w.commitRawSlot(slot, onBytes); err != nil {
				commitErr = err
				cancel()
				break
			}
			continue
		}
		if err := w.commitStreamingSlot(runCtx, slot.item, onBytes); err != nil {
			commitErr = err
			cancel()
			break
		}
	}

	cancel()
	wg.Wait()
	return commitErr
}

func (w *archiveWriter) compressBatchItem(ctx context.Context, it vfs.BatchItem) compressedBatchSlot {
	hdr := it.Header
	if !hdr.Mode.IsRegular() || it.Open == nil || hdr.UncompressedSize < 0 || hdr.UncompressedSize > parallelRawMaxBytes ||
		(w.opts.Encryption == vfs.EncryptAES256 && len(w.pwd) > 0) {
		return compressedBatchSlot{item: it, canRaw: false}
	}

	rc, err := it.Open(ctx)
	if err != nil {
		return compressedBatchSlot{item: it, err: err}
	}
	rawBytes, rErr := io.ReadAll(io.LimitReader(rc, parallelRawMaxBytes+1))
	_ = rc.Close()
	if rErr != nil {
		return compressedBatchSlot{item: it, err: rErr}
	}
	if len(rawBytes) > parallelRawMaxBytes {
		return compressedBatchSlot{item: it, canRaw: false}
	}

	crc := crc32.ChecksumIEEE(rawBytes)
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	chosenMethod := w.method
	if hdr.ForceStore || vfs.IsIncompressibleExt(cleanPath) || len(rawBytes) == 0 {
		chosenMethod = MethodStore
	}

	if chosenMethod == MethodStore {
		return compressedBatchSlot{
			item:     it,
			canRaw:   true,
			rawLen:   uint64(len(rawBytes)),
			crc:      crc,
			method:   MethodStore,
			compData: rawBytes,
		}
	}

	var compBuf bytes.Buffer
	compBuf.Grow(max(len(rawBytes)/2, 64))

	switch chosenMethod {
	case MethodZstd:
		var enc *zstd.Encoder
		if w.level >= 3 && w.level <= 6 {
			enc, _ = zstdEncFastPool.Get().(*zstd.Encoder)
		}
		if enc != nil {
			enc.Reset(&compBuf)
			_, wErr := enc.Write(rawBytes)
			cErr := enc.Close()
			zstdEncFastPool.Put(enc)
			if wErr != nil {
				return compressedBatchSlot{item: it, err: wErr}
			}
			if cErr != nil {
				return compressedBatchSlot{item: it, err: cErr}
			}
		} else {
			encLvl := zstd.SpeedDefault
			if w.level >= 7 {
				encLvl = zstd.SpeedBetterCompression
			} else if w.level > 0 && w.level <= 2 {
				encLvl = zstd.SpeedFastest
			}
			zw, err := zstd.NewWriter(&compBuf, zstd.WithEncoderLevel(encLvl), zstd.WithEncoderConcurrency(1))
			if err != nil {
				return compressedBatchSlot{item: it, err: err}
			}
			if _, err := zw.Write(rawBytes); err != nil {
				_ = zw.Close()
				return compressedBatchSlot{item: it, err: err}
			}
			if err := zw.Close(); err != nil {
				return compressedBatchSlot{item: it, err: err}
			}
		}

	default:
		fw, idx, err := acquireFlateWriter(&compBuf, w.level)
		if err != nil {
			return compressedBatchSlot{item: it, err: err}
		}
		_, wErr := fw.Write(rawBytes)
		cErr := fw.Close()
		releaseFlateWriter(fw, idx)
		if wErr != nil {
			return compressedBatchSlot{item: it, err: wErr}
		}
		if cErr != nil {
			return compressedBatchSlot{item: it, err: cErr}
		}
	}

	// If compressed payload is not smaller than raw, store uncompressed automatically!
	if compBuf.Len() >= len(rawBytes) {
		return compressedBatchSlot{
			item:     it,
			canRaw:   true,
			rawLen:   uint64(len(rawBytes)),
			crc:      crc,
			method:   MethodStore,
			compData: rawBytes,
		}
	}

	return compressedBatchSlot{
		item:     it,
		canRaw:   true,
		rawLen:   uint64(len(rawBytes)),
		crc:      crc,
		method:   chosenMethod,
		compData: compBuf.Bytes(),
	}
}

func (w *archiveWriter) commitRawSlot(slot compressedBatchSlot, onBytes func(rawDelta, compDelta int64)) error {
	hdr := slot.item.Header
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	fh := &kpzip.FileHeader{
		Name:               cleanPath,
		Modified:           hdr.ModTime,
		Method:             slot.method,
		CRC32:              slot.crc,
		CompressedSize64:   uint64(len(slot.compData)),
		UncompressedSize64: slot.rawLen,
	}
	if hdr.Mode != 0 {
		fh.SetMode(hdr.Mode)
	}
	rw, err := w.zw.CreateRaw(fh)
	if err != nil {
		return err
	}
	if len(slot.compData) > 0 {
		if _, err := rw.Write(slot.compData); err != nil {
			return err
		}
	}
	if onBytes != nil {
		onBytes(int64(slot.rawLen), int64(len(slot.compData)))
	}
	return nil
}

func (w *archiveWriter) commitStreamingSlot(ctx context.Context, it vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	ew, err := w.CreateEntry(ctx, it.Header)
	if err != nil {
		return err
	}
	var rawN int64
	if it.Header.Mode.IsRegular() && it.Open != nil {
		rc, oErr := it.Open(ctx)
		if oErr != nil {
			_ = ew.Close()
			return oErr
		}
		buf := vfs.GetLargeBuf()
		n, cpErr := io.CopyBuffer(ew, rc, buf)
		vfs.PutLargeBuf(buf)
		_ = rc.Close()
		rawN = n
		if cpErr != nil {
			_ = ew.Close()
			return cpErr
		}
	}
	if err := ew.Close(); err != nil {
		return err
	}
	if onBytes != nil {
		onBytes(rawN, 0)
	}
	return nil
}
