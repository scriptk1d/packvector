// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const debHybridSpoolLimit = 16 << 20

const defaultDebControlContent = "Package: packvector-package\n" +
	"Version: 0.1.0\n" +
	"Section: misc\n" +
	"Priority: optional\n" +
	"Architecture: all\n" +
	"Maintainer: PackVector <packvector@example.invalid>\n" +
	"Description: Debian binary package created by PackVector\n"

var debMemBufPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

func newDebWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	} else {
		ctx = context.Background()
	}
	if w == nil {
		return nil, errors.New("deb: output writer is nil")
	}

	var tarCodec, tarExt string
	switch strings.ToLower(strings.TrimSpace(opts.CodecID)) {
	case "", "zstd", "zst":
		tarCodec = "zstd"
		tarExt = ".zst"
	case "gzip", "gz":
		tarCodec = "gzip"
		tarExt = ".gz"
	case "xz":
		tarCodec = "xz"
		tarExt = ".xz"
	case "store", "none", "copy":
		tarCodec = ""
		tarExt = ""
	default:
		return nil, fmt.Errorf("deb: unsupported codec %q: %w", opts.CodecID, vfs.ErrUnsupportedFormat)
	}

	arDrv, ok := vfs.DefaultRegistry.Driver("ar")
	if !ok {
		return nil, fmt.Errorf("deb: ar driver unavailable: %w", vfs.ErrUnsupportedFormat)
	}
	if _, writable := arDrv.WriterCaps(); !writable {
		return nil, fmt.Errorf("deb: ar driver is read-only: %w", vfs.ErrUnsupportedFormat)
	}

	level := opts.Level
	if level <= 0 && tarCodec != "" {
		level = 3
	}
	dataTarOpts := vfs.WriteOptions{
		CodecID:     tarCodec,
		Level:       level,
		Concurrency: opts.Concurrency,
		SizeHint:    opts.SizeHint,
	}
	ctrlTarOpts := vfs.WriteOptions{
		CodecID:     tarCodec,
		Level:       level,
		Concurrency: 1,
		SizeHint:    8 << 10,
	}

	dw := &debWriter{
		ctx:         ctx,
		out:         w,
		now:         time.Now().UTC(),
		tarExt:      tarExt,
		ctrlTarOpts: ctrlTarOpts,
	}

	var err error
	dw.dataTar, err = vfs.DefaultRegistry.Create(ctx, "tar", &dw.dataSpool, dataTarOpts)
	if err != nil {
		dw.dataSpool.cleanup()
		return nil, err
	}
	return dw, nil
}

type debHybridSpool struct {
	mem     *bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *debHybridSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled {
		curLen := 0
		if s.mem != nil {
			curLen = s.mem.Len()
		}
		if curLen+len(p) > debHybridSpoolLimit {
			f, err := os.CreateTemp("", "packvector-deb-*.spool")
			if err != nil {
				return 0, err
			}
			if s.mem != nil && s.mem.Len() > 0 {
				if _, err := f.Write(s.mem.Bytes()); err != nil {
					_ = f.Close()
					_ = os.Remove(f.Name())
					return 0, err
				}
			}
			if s.mem != nil {
				if s.mem.Cap() <= debHybridSpoolLimit {
					s.mem.Reset()
					debMemBufPool.Put(s.mem)
				}
				s.mem = nil
			}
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
		if s.mem == nil {
			s.mem = debMemBufPool.Get().(*bytes.Buffer)
			s.mem.Reset()
		}
		n, err = s.mem.Write(p)
	}
	s.size += int64(n)
	return n, err
}

func (s *debHybridSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
	if !s.spilled {
		if s.mem != nil && s.mem.Len() > 0 {
			_, err := dst.Write(s.mem.Bytes())
			return err
		}
		return nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	buf := vfs.GetLargeBuf()
	_, err := io.CopyBuffer(dst, s.tmp, buf)
	vfs.PutLargeBuf(buf)
	return err
}

func (s *debHybridSpool) cleanup() {
	if s.mem != nil {
		if s.mem.Cap() <= debHybridSpoolLimit {
			s.mem.Reset()
			debMemBufPool.Put(s.mem)
		}
		s.mem = nil
	}
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
	s.spilled = false
	s.size = 0
}

type debWriter struct {
	ctx         context.Context
	out         io.Writer
	now         time.Time
	tarExt      string
	ctrlTarOpts vfs.WriteOptions
	ctrlSpool   debHybridSpool
	dataSpool   debHybridSpool
	ctrlTar     vfs.ArchiveWriter
	dataTar     vfs.ArchiveWriter
	hasControl  bool
	mu          sync.Mutex
	active      io.Closer
	closed      bool
}

func (dw *debWriter) ensureCtrlTar() error {
	if dw.ctrlTar != nil {
		return nil
	}
	tw, err := vfs.DefaultRegistry.Create(dw.ctx, "tar", &dw.ctrlSpool, dw.ctrlTarOpts)
	if err != nil {
		return err
	}
	dw.ctrlTar = tw
	return nil
}

func (dw *debWriter) SetComment(_ string) error { return nil }

func normalizeDebEntryHeader(hdr vfs.EntryHeader, now time.Time) (subHdr vfs.EntryHeader, isControlEntry bool, skip bool) {
	rawSlash := hdr.Path
	if strings.IndexByte(rawSlash, '\\') >= 0 {
		rawSlash = strings.ReplaceAll(rawSlash, "\\", "/")
	}
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(rawSlash, "/")
	clean := strings.Trim(path.Clean("/"+rawSlash), "/")
	if clean == "" || clean == "." || clean == "DEBIAN" {
		return vfs.EntryHeader{}, false, true
	}

	subPath := clean
	if strings.HasPrefix(clean, "DEBIAN/") {
		subPath = strings.TrimPrefix(clean, "DEBIAN/")
		if subPath == "" || subPath == "." {
			return vfs.EntryHeader{}, false, true
		}
		isControlEntry = true
	}

	subHdr = hdr
	subHdr.Path = subPath
	if isDir && !subHdr.Mode.IsDir() {
		subHdr.Mode |= fs.ModeDir
	}
	if subHdr.Mode.Perm() == 0 {
		switch {
		case subHdr.Mode.IsDir():
			subHdr.Mode |= 0o755
		case subHdr.Mode&fs.ModeSymlink != 0:
			subHdr.Mode |= 0o777
		default:
			subHdr.Mode |= 0o644
		}
	}
	if subHdr.ModTime.IsZero() {
		subHdr.ModTime = now
	}
	return subHdr, isControlEntry, false
}

func (dw *debWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	subHdr, isControlEntry, skip := normalizeDebEntryHeader(hdr, dw.now)
	if skip {
		return debNoopCloser{}, nil
	}

	dw.mu.Lock()
	defer dw.mu.Unlock()
	if dw.closed {
		return nil, errors.New("deb: writer is closed")
	}
	if dw.active != nil {
		return nil, errors.New("deb: concurrent CreateEntry streams are not supported")
	}

	targetTar := dw.dataTar
	if isControlEntry {
		if err := dw.ensureCtrlTar(); err != nil {
			return nil, err
		}
		targetTar = dw.ctrlTar
	}

	if !subHdr.Mode.IsRegular() || subHdr.LinkTarget != "" {
		ew, err := targetTar.CreateEntry(ctx, subHdr)
		if err != nil {
			return nil, err
		}
		if err := ew.Close(); err != nil {
			return nil, err
		}
		return debNoopCloser{}, nil
	}

	isControlFile := isControlEntry && subHdr.Path == "control"
	if subHdr.UncompressedSize > 0 {
		ew, err := targetTar.CreateEntry(ctx, subHdr)
		if err != nil {
			return nil, err
		}
		dw.active = &debDirectEntryWriter{
			dw:            dw,
			inner:         ew,
			isControlFile: isControlFile,
		}
		return dw.active.(io.WriteCloser), nil
	}

	bufEW := &debBufferedEntryWriter{
		dw:            dw,
		ctx:           ctx,
		target:        targetTar,
		hdr:           subHdr,
		isControlFile: isControlFile,
	}
	dw.active = bufEW
	return bufEW, nil
}

type debNoopCloser struct{}

func (debNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (debNoopCloser) Close() error                { return nil }

type debDirectEntryWriter struct {
	dw            *debWriter
	inner         io.WriteCloser
	isControlFile bool
	failed        bool
	closed        bool
}

func (ew *debDirectEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("deb: write to closed entry")
	}
	n, err := ew.inner.Write(p)
	if err != nil {
		ew.failed = true
	}
	return n, err
}

func (ew *debDirectEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	err := ew.inner.Close()
	ew.dw.mu.Lock()
	if ew.dw.active == ew {
		ew.dw.active = nil
	}
	if err == nil && !ew.failed && ew.isControlFile {
		ew.dw.hasControl = true
	}
	ew.dw.mu.Unlock()
	return err
}

type debBufferedEntryWriter struct {
	dw            *debWriter
	ctx           context.Context
	target        vfs.ArchiveWriter
	hdr           vfs.EntryHeader
	spool         debHybridSpool
	isControlFile bool
	failed        bool
	closed        bool
}

func (ew *debBufferedEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("deb: write to closed entry")
	}
	n, err := ew.spool.Write(p)
	if err != nil {
		ew.failed = true
	}
	return n, err
}

func (ew *debBufferedEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	defer ew.spool.cleanup()

	clearActive := func(markControl bool) {
		ew.dw.mu.Lock()
		if ew.dw.active == ew {
			ew.dw.active = nil
		}
		if markControl && ew.isControlFile {
			ew.dw.hasControl = true
		}
		ew.dw.mu.Unlock()
	}

	if ew.failed {
		clearActive(false)
		return errors.New("deb: buffered entry write failed")
	}

	ew.hdr.UncompressedSize = ew.spool.size
	tw, err := ew.target.CreateEntry(ew.ctx, ew.hdr)
	if err != nil {
		clearActive(false)
		return err
	}
	if ew.spool.size > 0 {
		if cpErr := ew.spool.copyTo(tw); cpErr != nil {
			_ = tw.Close()
			clearActive(false)
			return cpErr
		}
	}
	if clErr := tw.Close(); clErr != nil {
		clearActive(false)
		return clErr
	}
	clearActive(true)
	return nil
}

func (dw *debWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	dw.mu.Lock()
	if dw.closed {
		dw.mu.Unlock()
		return errors.New("deb: writer is closed")
	}
	if dw.active != nil {
		dw.mu.Unlock()
		return errors.New("deb: concurrent entry streams are active")
	}
	dw.mu.Unlock()

	dataBW, hasDataBW := dw.dataTar.(vfs.BatchArchiveWriter)
	if !hasDataBW {
		copyBuf := vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(copyBuf)
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case item, ok := <-items:
				if !ok {
					return nil
				}
				ew, err := dw.CreateEntry(ctx, item.Header)
				if err != nil {
					return err
				}
				if item.Header.Mode.IsRegular() && item.Header.LinkTarget == "" && item.Header.UncompressedSize != 0 && item.Open != nil {
					rc, err := item.Open(ctx)
					if err != nil {
						_ = ew.Close()
						return err
					}
					n, cpErr := io.CopyBuffer(ew, rc, copyBuf)
					clErr := rc.Close()
					if cpErr != nil {
						_ = ew.Close()
						return cpErr
					}
					if clErr != nil {
						_ = ew.Close()
						return clErr
					}
					if onBytes != nil && n > 0 {
						onBytes(n, 0)
					}
				}
				if err := ew.Close(); err != nil {
					return err
				}
			}
		}
	}

	batchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	dataCh := make(chan vfs.BatchItem, 32)
	dataErrCh := make(chan error, 1)
	go func() {
		dataErrCh <- dataBW.WriteBatch(batchCtx, dataCh, onBytes)
	}()

	var (
		copyBuf   []byte
		ctrlErr   error
		ctrlBytes int64
	)
	defer func() {
		if copyBuf != nil {
			vfs.PutLargeBuf(copyBuf)
		}
	}()

loop:
	for {
		var (
			item vfs.BatchItem
			ok   bool
		)
		select {
		case item, ok = <-items:
			if !ok {
				break loop
			}
		case <-batchCtx.Done():
			break loop
		}

		subHdr, isControlEntry, skip := normalizeDebEntryHeader(item.Header, dw.now)
		if skip {
			continue
		}
		if !isControlEntry {
			item.Header = subHdr
			select {
			case dataCh <- item:
			case <-batchCtx.Done():
				break loop
			}
			continue
		}

		if err := dw.ensureCtrlTar(); err != nil {
			ctrlErr = err
			cancel()
			break
		}
		ew, err := dw.ctrlTar.CreateEntry(batchCtx, subHdr)
		if err != nil {
			ctrlErr = err
			cancel()
			break
		}
		if subHdr.Mode.IsRegular() && subHdr.LinkTarget == "" && subHdr.UncompressedSize != 0 && item.Open != nil {
			rc, err := item.Open(batchCtx)
			if err != nil {
				_ = ew.Close()
				ctrlErr = err
				cancel()
				break
			}
			if copyBuf == nil {
				copyBuf = vfs.GetLargeBuf()
			}
			n, cpErr := io.CopyBuffer(ew, rc, copyBuf)
			clErr := rc.Close()
			if cpErr != nil {
				_ = ew.Close()
				ctrlErr = cpErr
				cancel()
				break
			}
			if clErr != nil {
				_ = ew.Close()
				ctrlErr = clErr
				cancel()
				break
			}
			ctrlBytes += n
		}
		if err := ew.Close(); err != nil {
			ctrlErr = err
			cancel()
			break
		}
		if subHdr.Path == "control" {
			dw.mu.Lock()
			dw.hasControl = true
			dw.mu.Unlock()
		}
	}

	close(dataCh)
	dataErr := <-dataErrCh
	if ctrlErr != nil {
		return ctrlErr
	}
	if dataErr != nil {
		return dataErr
	}
	if onBytes != nil && ctrlBytes > 0 {
		onBytes(ctrlBytes, 0)
	}
	return ctx.Err()
}

func formatDebArHeader(hdr *[60]byte, name string, mtime int64, size int64) {
	for i := range hdr {
		hdr[i] = ' '
	}
	n := copy(hdr[:15], name)
	hdr[n] = '/'
	if mtime < 0 {
		mtime = 0
	}
	var num [24]byte
	copy(hdr[16:28], strconv.AppendInt(num[:0], mtime, 10))
	hdr[28] = '0'
	hdr[34] = '0'
	copy(hdr[40:48], "100644")
	copy(hdr[48:58], strconv.AppendInt(num[:0], size, 10))
	hdr[58] = '`'
	hdr[59] = '\n'
}

func writeDebArMember(w io.Writer, name string, mtime int64, s *debHybridSpool) error {
	var hdr [60]byte
	formatDebArHeader(&hdr, name, mtime, s.size)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if err := s.copyTo(w); err != nil {
		return err
	}
	if s.size&1 != 0 {
		var pad = [1]byte{'\n'}
		if _, err := w.Write(pad[:]); err != nil {
			return err
		}
	}
	return nil
}

func (dw *debWriter) Close() error {
	dw.mu.Lock()
	if dw.closed {
		dw.mu.Unlock()
		return nil
	}
	active := dw.active
	dw.mu.Unlock()

	var activeErr error
	if active != nil {
		activeErr = active.Close()
	}

	dw.mu.Lock()
	if dw.closed {
		dw.mu.Unlock()
		return nil
	}
	dw.closed = true
	hasControl := dw.hasControl
	dw.mu.Unlock()

	defer dw.ctrlSpool.cleanup()
	defer dw.dataSpool.cleanup()

	if activeErr != nil {
		if dw.ctrlTar != nil {
			_ = dw.ctrlTar.Close()
		}
		_ = dw.dataTar.Close()
		return activeErr
	}
	if err := dw.ctx.Err(); err != nil {
		if dw.ctrlTar != nil {
			_ = dw.ctrlTar.Close()
		}
		_ = dw.dataTar.Close()
		return err
	}

	if !hasControl {
		if err := dw.ensureCtrlTar(); err != nil {
			_ = dw.dataTar.Close()
			return err
		}
		ctrlBytes := []byte(defaultDebControlContent)
		cw, err := dw.ctrlTar.CreateEntry(dw.ctx, vfs.EntryHeader{
			Path:             "control",
			UncompressedSize: int64(len(ctrlBytes)),
			ModTime:          dw.now,
			Mode:             0o644,
		})
		if err != nil {
			_ = dw.ctrlTar.Close()
			_ = dw.dataTar.Close()
			return err
		}
		if _, err := cw.Write(ctrlBytes); err != nil {
			_ = cw.Close()
			_ = dw.ctrlTar.Close()
			_ = dw.dataTar.Close()
			return err
		}
		if err := cw.Close(); err != nil {
			_ = dw.ctrlTar.Close()
			_ = dw.dataTar.Close()
			return err
		}
	}

	if dw.ctrlTar != nil {
		if err := dw.ctrlTar.Close(); err != nil {
			_ = dw.dataTar.Close()
			return err
		}
	}
	if err := dw.dataTar.Close(); err != nil {
		return err
	}

	mtime := dw.now.Unix()
	var lead [72]byte
	copy(lead[:8], "!<arch>\n")
	var debBinHdr [60]byte
	formatDebArHeader(&debBinHdr, "debian-binary", mtime, 4)
	copy(lead[8:68], debBinHdr[:])
	copy(lead[68:72], "2.0\n")
	if _, err := dw.out.Write(lead[:]); err != nil {
		return err
	}
	if err := writeDebArMember(dw.out, "control.tar"+dw.tarExt, mtime, &dw.ctrlSpool); err != nil {
		return err
	}
	return writeDebArMember(dw.out, "data.tar"+dw.tarExt, mtime, &dw.dataSpool)
}
