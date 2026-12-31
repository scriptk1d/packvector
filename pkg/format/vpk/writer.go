// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vpk

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type vpkWriteFile struct {
	ext  string
	dir  string
	name string
	crc  uint32
	data []byte
}

type archiveWriter struct {
	dst    io.Writer
	files  []*vpkWriteFile
	closed bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("vpk: nil writer")
	}
	return &archiveWriter{dst: w}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func splitVPKPath(rawPath string) (ext, dir, name string, ok bool) {
	clean := strings.Trim(strings.ReplaceAll(rawPath, "\\", "/"), "/")
	clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
	if clean == "" || clean == "." {
		return "", "", "", false
	}
	d := path.Dir(clean)
	base := path.Base(clean)
	if base == "" || base == "." || base == ".." {
		return "", "", "", false
	}
	if d == "." || d == "/" || d == "" {
		dir = " "
	} else {
		dir = d
	}
	if dot := strings.LastIndexByte(base, '.'); dot > 0 && dot+1 < len(base) {
		name = base[:dot]
		ext = base[dot+1:]
	} else {
		name = base
		ext = " "
	}
	return ext, dir, name, true
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("vpk: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	ext, dir, name, ok := splitVPKPath(hdr.Path)
	if !ok {
		return nopWriteCloser{}, nil
	}
	wf := &vpkWriteFile{ext: ext, dir: dir, name: name}
	w.files = append(w.files, wf)
	eb := &vpkEntryBuf{file: wf}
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
		ext, dir, name, ok := splitVPKPath(it.Header.Path)
		if !ok {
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
		wf := &vpkWriteFile{
			ext:  ext,
			dir:  dir,
			name: name,
			crc:  crc32.ChecksumIEEE(data),
			data: data,
		}
		w.files = append(w.files, wf)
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

	slices.SortFunc(w.files, func(a, b *vpkWriteFile) int {
		if c := cmp.Compare(a.ext, b.ext); c != 0 {
			return c
		}
		if c := cmp.Compare(a.dir, b.dir); c != 0 {
			return c
		}
		return cmp.Compare(a.name, b.name)
	})

	var tree bytes.Buffer
	var dataOffset uint32
	var entryMeta [18]byte

	for i := 0; i < len(w.files); {
		curExt := w.files[i].ext
		tree.WriteString(curExt)
		tree.WriteByte(0)

		for i < len(w.files) && w.files[i].ext == curExt {
			curDir := w.files[i].dir
			tree.WriteString(curDir)
			tree.WriteByte(0)

			for i < len(w.files) && w.files[i].ext == curExt && w.files[i].dir == curDir {
				f := w.files[i]
				tree.WriteString(f.name)
				tree.WriteByte(0)

				binary.LittleEndian.PutUint32(entryMeta[0:4], f.crc)
				binary.LittleEndian.PutUint16(entryMeta[4:6], 0)
				binary.LittleEndian.PutUint16(entryMeta[6:8], vpkInlineArchiveIndex)
				binary.LittleEndian.PutUint32(entryMeta[8:12], dataOffset)
				binary.LittleEndian.PutUint32(entryMeta[12:16], uint32(len(f.data)))
				binary.LittleEndian.PutUint16(entryMeta[16:18], vpkEntryTerminator)
				tree.Write(entryMeta[:])

				dataOffset += uint32(len(f.data))
				i++
			}
			tree.WriteByte(0) // end of directory
		}
		tree.WriteByte(0) // end of extension
	}
	tree.WriteByte(0) // end of tree

	var hdr [28]byte
	binary.LittleEndian.PutUint32(hdr[0:4], vpkMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], 2)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(tree.Len()))
	binary.LittleEndian.PutUint32(hdr[12:16], dataOffset)

	bw := bufio.NewWriterSize(w.dst, 64*1024)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := bw.Write(tree.Bytes()); err != nil {
		return err
	}
	for _, f := range w.files {
		if len(f.data) > 0 {
			if _, err := bw.Write(f.data); err != nil {
				return err
			}
		}
	}
	return bw.Flush()
}

type vpkEntryBuf struct {
	file *vpkWriteFile
	buf  bytes.Buffer
}

func (e *vpkEntryBuf) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *vpkEntryBuf) Close() error {
	e.file.data = e.buf.Bytes()
	e.file.crc = crc32.ChecksumIEEE(e.file.data)
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
