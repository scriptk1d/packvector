// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bsa

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const bsaMemSpoolLimit = 32 << 20

type bsaSpool struct {
	mem     bytes.Buffer
	chunks  [][]byte
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *bsaSpool) spillToTemp() error {
	f, err := os.CreateTemp("", "packvector-bsa-*.spool")
	if err != nil {
		return err
	}
	for _, ch := range s.chunks {
		if _, err := f.Write(ch); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return err
		}
	}
	s.chunks = nil
	if s.mem.Len() > 0 {
		if _, err := io.Copy(f, &s.mem); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return err
		}
		s.mem.Reset()
	}
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *bsaSpool) WriteOwned(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if !s.spilled && s.size+int64(len(p)) > bsaMemSpoolLimit {
		if err := s.spillToTemp(); err != nil {
			return err
		}
	}
	if s.spilled {
		n, err := s.tmp.Write(p)
		s.size += int64(n)
		return err
	}
	if s.mem.Len() > 0 {
		s.chunks = append(s.chunks, bytes.Clone(s.mem.Bytes()))
		s.mem.Reset()
	}
	s.chunks = append(s.chunks, p)
	s.size += int64(len(p))
	return nil
}

func (s *bsaSpool) copyTo(dst io.Writer) error {
	if !s.spilled {
		for _, ch := range s.chunks {
			if _, err := dst.Write(ch); err != nil {
				return err
			}
		}
		if s.mem.Len() > 0 {
			if _, err := dst.Write(s.mem.Bytes()); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(dst, s.tmp)
	return err
}

func (s *bsaSpool) cleanup() {
	s.mem.Reset()
	s.chunks = nil
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type bsaWrittenFile struct {
	dir        string
	name       string
	hash       uint64
	spoolOff   int64
	packedSize uint32
	compressed bool
}

type archiveWriter struct {
	dst      io.Writer
	level    int
	compress bool
	spool    bsaSpool
	files    []bsaWrittenFile
	closed   bool
}

func (Driver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("bsa: nil writer")
	}
	lvl := opts.Level
	if lvl < 0 {
		lvl = 0
	}
	if lvl > 9 {
		lvl = 9
	}
	return &archiveWriter{
		dst:      w,
		level:    lvl,
		compress: lvl > 0,
	}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func encodeBSAPayload(raw []byte, compress bool, level int) ([]byte, bool, error) {
	if !compress || len(raw) < 32 {
		return raw, false, nil
	}
	var buf bytes.Buffer
	buf.Grow(4 + len(raw)/2)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(raw)))
	buf.Write(sz[:])
	zw, err := zlib.NewWriterLevel(&buf, level)
	if err != nil {
		return nil, false, err
	}
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return nil, false, err
	}
	if err := zw.Close(); err != nil {
		return nil, false, err
	}
	if buf.Len() >= len(raw) {
		return raw, false, nil
	}
	return buf.Bytes(), true, nil
}

func splitBSADirAndFile(clean string) (string, string) {
	dir := path.Dir(clean)
	base := path.Base(clean)
	if dir == "." || dir == "/" {
		dir = ""
	}
	dir = strings.ReplaceAll(dir, "/", "\\")
	return dir, base
}

func bsaFileHash(base string) uint64 {
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	return bsaHash(stem, ext)
}

func (w *archiveWriter) appendPayload(clean string, payload []byte, compressed bool) error {
	dir, base := splitBSADirAndFile(clean)
	off := w.spool.size
	if err := w.spool.WriteOwned(payload); err != nil {
		return err
	}
	w.files = append(w.files, bsaWrittenFile{
		dir:        dir,
		name:       base,
		hash:       bsaFileHash(base),
		spoolOff:   off,
		packedSize: uint32(len(payload)),
		compressed: compressed,
	})
	return nil
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("bsa: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	clean, ok := sanitizeBSAPath(hdr.Path)
	if !ok {
		return nopWriteCloser{}, nil
	}
	return &bsaEntryWriter{w: w, clean: clean}, nil
}

type bsaEntryWriter struct {
	w      *archiveWriter
	clean  string
	buf    bytes.Buffer
	closed bool
}

func (e *bsaEntryWriter) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("bsa: entry writer closed")
	}
	return e.buf.Write(p)
}

func (e *bsaEntryWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	payload, comp, err := encodeBSAPayload(e.buf.Bytes(), e.w.compress, e.w.level)
	if err != nil {
		return err
	}
	return e.w.appendPayload(e.clean, payload, comp)
}

type bsaBatchJob struct {
	seq  int
	item vfs.BatchItem
}

type bsaBatchResult struct {
	seq        int
	clean      string
	rawLen     int64
	payload    []byte
	compressed bool
	err        error
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	workers := min(max(runtime.GOMAXPROCS(0), 1), 8)
	jobs := make(chan bsaBatchJob, workers*2)
	results := make(chan bsaBatchResult, workers*2)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				it := job.item
				if it.Header.Mode.IsDir() || strings.HasSuffix(it.Header.Path, "/") || !it.Header.Mode.IsRegular() {
					results <- bsaBatchResult{seq: job.seq}
					continue
				}
				clean, ok := sanitizeBSAPath(it.Header.Path)
				if !ok {
					results <- bsaBatchResult{seq: job.seq}
					continue
				}
				var raw []byte
				if it.Open != nil {
					rc, err := it.Open(ctx)
					if err != nil {
						results <- bsaBatchResult{seq: job.seq, err: err}
						continue
					}
					var rErr error
					raw, rErr = io.ReadAll(rc)
					_ = rc.Close()
					if rErr != nil {
						results <- bsaBatchResult{seq: job.seq, err: rErr}
						continue
					}
				}
				payload, comp, err := encodeBSAPayload(raw, w.compress, w.level)
				if err != nil {
					results <- bsaBatchResult{seq: job.seq, err: err}
					continue
				}
				results <- bsaBatchResult{
					seq:        job.seq,
					clean:      clean,
					rawLen:     int64(len(raw)),
					payload:    payload,
					compressed: comp,
				}
			}
		}()
	}

	go func() {
		seq := 0
		for it := range items {
			if ctx.Err() != nil {
				break
			}
			jobs <- bsaBatchJob{seq: seq, item: it}
			seq++
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	pending := make(map[int]bsaBatchResult)
	nextSeq := 0
	var firstErr error
	for res := range results {
		pending[res.seq] = res
		for {
			cur, ok := pending[nextSeq]
			if !ok {
				break
			}
			delete(pending, nextSeq)
			nextSeq++
			if firstErr != nil {
				continue
			}
			if cur.err != nil {
				firstErr = cur.err
				continue
			}
			if cur.clean == "" {
				continue
			}
			if err := w.appendPayload(cur.clean, cur.payload, cur.compressed); err != nil {
				firstErr = err
				continue
			}
			if onBytes != nil && (cur.rawLen > 0 || len(cur.payload) > 0) {
				onBytes(cur.rawLen, int64(len(cur.payload)))
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	defer w.spool.cleanup()

	type folderGroup struct {
		dir   string
		hash  uint64
		files []bsaWrittenFile
	}
	folderMap := make(map[string]*folderGroup)
	for _, f := range w.files {
		key := strings.ToLower(f.dir)
		fg, ok := folderMap[key]
		if !ok {
			fg = &folderGroup{
				dir:  f.dir,
				hash: bsaHash(f.dir, ""),
			}
			folderMap[key] = fg
		}
		fg.files = append(fg.files, f)
	}

	groups := make([]*folderGroup, 0, len(folderMap))
	for _, fg := range folderMap {
		slices.SortFunc(fg.files, func(a, b bsaWrittenFile) int {
			if a.hash < b.hash {
				return -1
			}
			if a.hash > b.hash {
				return 1
			}
			return strings.Compare(a.name, b.name)
		})
		groups = append(groups, fg)
	}
	slices.SortFunc(groups, func(a, b *folderGroup) int {
		if a.hash < b.hash {
			return -1
		}
		if a.hash > b.hash {
			return 1
		}
		return strings.Compare(a.dir, b.dir)
	})

	var totalFolderNameLen uint32
	var totalFileNameLen uint32
	var fileCount uint32
	for _, fg := range groups {
		totalFolderNameLen += uint32(len(fg.dir) + 1) // includes null terminator
		fileCount += uint32(len(fg.files))
		for _, f := range fg.files {
			totalFileNameLen += uint32(len(f.name) + 1)
		}
	}

	folderCount := uint32(len(groups))
	folderTableSize := uint32(folderCount) * 16
	fileRecordBlockSize := uint32(folderCount) + totalFolderNameLen + fileCount*16
	dataStartOffset := uint32(bsaHeaderSize) + folderTableSize + fileRecordBlockSize + totalFileNameLen

	archFlags := bsaFlagIncludeDirNames | bsaFlagIncludeFileNames
	if w.compress {
		archFlags |= bsaFlagCompressed
	}

	var hdr [36]byte
	binary.LittleEndian.PutUint32(hdr[0:4], bsaMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], bsaVersion104)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(bsaHeaderSize))
	binary.LittleEndian.PutUint32(hdr[12:16], archFlags)
	binary.LittleEndian.PutUint32(hdr[16:20], folderCount)
	binary.LittleEndian.PutUint32(hdr[20:24], fileCount)
	binary.LittleEndian.PutUint32(hdr[24:28], totalFolderNameLen)
	binary.LittleEndian.PutUint32(hdr[28:32], totalFileNameLen)
	binary.LittleEndian.PutUint32(hdr[32:36], 0) // FileFlags

	bw := bufio.NewWriterSize(w.dst, 256<<10)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}

	// Write Folder Records (v104: 16 bytes each).
	// Offset in v104 includes totalFileNameLen per Bethesda spec.
	curBlockOff := uint32(bsaHeaderSize) + folderTableSize + totalFileNameLen
	var rec16 [16]byte
	for _, fg := range groups {
		binary.LittleEndian.PutUint64(rec16[0:8], fg.hash)
		binary.LittleEndian.PutUint32(rec16[8:12], uint32(len(fg.files)))
		binary.LittleEndian.PutUint32(rec16[12:16], curBlockOff)
		if _, err := bw.Write(rec16[:]); err != nil {
			return err
		}
		curBlockOff += 1 + uint32(len(fg.dir)+1) + uint32(len(fg.files))*16
	}

	// Write File Record Blocks.
	for _, fg := range groups {
		dirLenWithNull := len(fg.dir) + 1
		if dirLenWithNull > 255 {
			return errors.New("bsa: folder name exceeds 254 bytes")
		}
		if err := bw.WriteByte(byte(dirLenWithNull)); err != nil {
			return err
		}
		if _, err := bw.WriteString(fg.dir); err != nil {
			return err
		}
		if err := bw.WriteByte(0); err != nil {
			return err
		}
		for _, f := range fg.files {
			szField := f.packedSize & bsaSizeMask
			if f.compressed != w.compress {
				szField |= bsaSizeCompressToggle
			}
			binary.LittleEndian.PutUint64(rec16[0:8], f.hash)
			binary.LittleEndian.PutUint32(rec16[8:12], szField)
			binary.LittleEndian.PutUint32(rec16[12:16], dataStartOffset+uint32(f.spoolOff))
			if _, err := bw.Write(rec16[:]); err != nil {
				return err
			}
		}
	}

	// Write File Name Block.
	for _, fg := range groups {
		for _, f := range fg.files {
			if _, err := bw.WriteString(f.name); err != nil {
				return err
			}
			if err := bw.WriteByte(0); err != nil {
				return err
			}
		}
	}

	// Write File Data Block.
	if err := w.spool.copyTo(bw); err != nil {
		return err
	}
	return bw.Flush()
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
