// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package big

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const bigMemSpoolLimit = 32 << 20

type bigSpool struct {
	mem     bytes.Buffer
	chunks  [][]byte
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *bigSpool) spillToTemp() error {
	f, err := os.CreateTemp("", "packvector-big-*.spool")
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

func (s *bigSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > bigMemSpoolLimit {
		if err := s.spillToTemp(); err != nil {
			return 0, err
		}
	}
	if s.spilled {
		n, err := s.tmp.Write(p)
		s.size += int64(n)
		return n, err
	}
	n, err := s.mem.Write(p)
	s.size += int64(n)
	return n, err
}

func (s *bigSpool) WriteOwned(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if !s.spilled && s.size+int64(len(p)) > bigMemSpoolLimit {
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

func (s *bigSpool) copyTo(dst io.Writer) error {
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

func (s *bigSpool) cleanup() {
	s.mem.Reset()
	s.chunks = nil
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type bigWrittenEntry struct {
	name     string
	spoolOff int64
	length   int64
}

type archiveWriter struct {
	dst     io.Writer
	spool   bigSpool
	entries []bigWrittenEntry
	closed  bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("big: nil writer")
	}
	return &archiveWriter{dst: w}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("big: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	clean, ok := sanitizeBIGPath(hdr.Path)
	if !ok {
		return nopWriteCloser{}, nil
	}
	eaName := strings.ReplaceAll(clean, "/", "\\")
	idx := len(w.entries)
	w.entries = append(w.entries, bigWrittenEntry{
		name:     eaName,
		spoolOff: w.spool.size,
	})
	return &bigEntryWriter{w: w, idx: idx}, nil
}

type bigEntryWriter struct {
	w      *archiveWriter
	idx    int
	closed bool
}

func (e *bigEntryWriter) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("big: entry writer closed")
	}
	n, err := e.w.spool.Write(p)
	e.w.entries[e.idx].length += int64(n)
	return n, err
}

func (e *bigEntryWriter) Close() error {
	e.closed = true
	return nil
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	for it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if it.Header.Mode.IsDir() || strings.HasSuffix(it.Header.Path, "/") || !it.Header.Mode.IsRegular() {
			continue
		}
		clean, ok := sanitizeBIGPath(it.Header.Path)
		if !ok {
			continue
		}
		eaName := strings.ReplaceAll(clean, "/", "\\")
		off := w.spool.size
		var data []byte
		if it.Open != nil {
			rc, err := it.Open(ctx)
			if err != nil {
				return err
			}
			var rErr error
			data, rErr = io.ReadAll(rc)
			_ = rc.Close()
			if rErr != nil {
				return rErr
			}
			if len(data) > 0 {
				if err := w.spool.WriteOwned(data); err != nil {
					return err
				}
			}
		}
		w.entries = append(w.entries, bigWrittenEntry{
			name:     eaName,
			spoolOff: off,
			length:   int64(len(data)),
		})
		if onBytes != nil && len(data) > 0 {
			onBytes(int64(len(data)), int64(len(data)))
		}
	}
	return nil
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	defer w.spool.cleanup()

	var indexSize int64
	for _, e := range w.entries {
		indexSize += 8 + int64(len(e.name)) + 1
	}
	headerSize := bigHeaderSize + indexSize
	totalSize := headerSize + w.spool.size
	if totalSize > int64(^uint32(0)) {
		return errors.New("big: archive exceeds 4 GiB BIGF format limit")
	}

	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], bigMagicF)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(totalSize))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(w.entries)))
	binary.BigEndian.PutUint32(hdr[12:16], uint32(headerSize))

	bw := bufio.NewWriterSize(w.dst, 256<<10)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}

	var rec8 [8]byte
	for _, e := range w.entries {
		binary.BigEndian.PutUint32(rec8[0:4], uint32(headerSize+e.spoolOff))
		binary.BigEndian.PutUint32(rec8[4:8], uint32(e.length))
		if _, err := bw.Write(rec8[:]); err != nil {
			return err
		}
		if _, err := bw.WriteString(e.name); err != nil {
			return err
		}
		if err := bw.WriteByte(0); err != nil {
			return err
		}
	}

	if err := w.spool.copyTo(bw); err != nil {
		return err
	}
	return bw.Flush()
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
