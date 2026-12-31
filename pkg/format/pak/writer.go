// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pak

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type pakWriteFile struct {
	path string
	data []byte
}

type archiveWriter struct {
	dst    io.Writer
	files  []*pakWriteFile
	closed bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("pak: nil writer")
	}
	return &archiveWriter{dst: w}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func cleanPAKPath(rawPath string) (string, error) {
	clean := strings.Trim(strings.ReplaceAll(rawPath, "\\", "/"), "/")
	clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
	if clean == "" || clean == "." {
		return "", nil
	}
	if len(clean) > pakNameMax {
		return "", fmt.Errorf("pak: path %q exceeds %d-byte PACK name limit", clean, pakNameMax)
	}
	return clean, nil
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("pak: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	clean, err := cleanPAKPath(hdr.Path)
	if err != nil {
		return nil, err
	}
	if clean == "" {
		return nopWriteCloser{}, nil
	}
	wf := &pakWriteFile{path: clean}
	w.files = append(w.files, wf)
	eb := &pakEntryBuf{file: wf}
	if hdr.UncompressedSize > 0 && hdr.UncompressedSize <= 64<<20 {
		eb.buf.Grow(int(hdr.UncompressedSize))
	}
	return eb, nil
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	for it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if it.Header.Mode.IsDir() || strings.HasSuffix(it.Header.Path, "/") || !it.Header.Mode.IsRegular() {
			continue
		}
		clean, err := cleanPAKPath(it.Header.Path)
		if err != nil {
			return err
		}
		if clean == "" {
			continue
		}
		var data []byte
		if it.Open != nil {
			rc, err := it.Open(ctx)
			if err != nil {
				return err
			}
			if it.Header.UncompressedSize > 0 && it.Header.UncompressedSize <= 64<<20 {
				buf := make([]byte, it.Header.UncompressedSize)
				n, rErr := io.ReadFull(rc, buf)
				_ = rc.Close()
				if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
					return rErr
				}
				data = buf[:n]
			} else {
				var rErr error
				data, rErr = io.ReadAll(rc)
				_ = rc.Close()
				if rErr != nil {
					return rErr
				}
			}
		}
		w.files = append(w.files, &pakWriteFile{path: clean, data: data})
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

	slices.SortFunc(w.files, func(a, b *pakWriteFile) int {
		return cmp.Compare(a.path, b.path)
	})

	var dataTotal uint64 = pakHeaderSize
	for _, f := range w.files {
		dataTotal += uint64(len(f.data))
	}
	dirSize := uint64(len(w.files)) * pakEntrySize
	if dataTotal+dirSize > 0xFFFFFFFF {
		return errors.New("pak: archive exceeds 4 GiB PACK format limit")
	}

	var hdr [pakHeaderSize]byte
	copy(hdr[0:4], pakMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(dataTotal))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(dirSize))

	bw := bufio.NewWriterSize(w.dst, 64*1024)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	for _, f := range w.files {
		if len(f.data) > 0 {
			if _, err := bw.Write(f.data); err != nil {
				return err
			}
		}
	}

	var rec [pakEntrySize]byte
	var off uint32 = pakHeaderSize
	for _, f := range w.files {
		clear(rec[:])
		copy(rec[:pakNameMax], f.path)
		binary.LittleEndian.PutUint32(rec[56:60], off)
		binary.LittleEndian.PutUint32(rec[60:64], uint32(len(f.data)))
		if _, err := bw.Write(rec[:]); err != nil {
			return err
		}
		off += uint32(len(f.data))
	}
	return bw.Flush()
}

type pakEntryBuf struct {
	file *pakWriteFile
	buf  bytes.Buffer
}

func (e *pakEntryBuf) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *pakEntryBuf) Close() error {
	e.file.data = e.buf.Bytes()
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
