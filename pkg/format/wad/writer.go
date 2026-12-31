// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wad

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type wadLump struct {
	name string
	data []byte
}

type archiveWriter struct {
	dst    io.Writer
	lumps  []*wadLump
	closed bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("wad: nil writer")
	}
	return &archiveWriter{dst: w}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func wadLumpName(rawPath string) string {
	clean := strings.Trim(strings.ReplaceAll(rawPath, "\\", "/"), "/")
	base := path.Base(clean)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	if len(base) > 16 {
		base = base[:16]
	}
	return base
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("wad: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	name := wadLumpName(hdr.Path)
	if name == "" {
		return nopWriteCloser{}, nil
	}
	lump := &wadLump{name: name}
	w.lumps = append(w.lumps, lump)
	eb := &wadEntryBuf{lump: lump}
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
		name := wadLumpName(it.Header.Path)
		if name == "" {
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
		w.lumps = append(w.lumps, &wadLump{name: name, data: data})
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

	var dataTotal uint64 = wadHeaderSize
	for _, l := range w.lumps {
		dataTotal += uint64(len(l.data))
	}
	dirSize := uint64(len(w.lumps)) * 32
	if dataTotal+dirSize > 0xFFFFFFFF {
		return errors.New("wad: archive exceeds 4 GiB WAD3 limit")
	}

	var hdr [wadHeaderSize]byte
	copy(hdr[0:4], "WAD3")
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(w.lumps)))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(dataTotal))

	bw := bufio.NewWriterSize(w.dst, 64*1024)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	for _, l := range w.lumps {
		if len(l.data) > 0 {
			if _, err := bw.Write(l.data); err != nil {
				return err
			}
		}
	}

	var rec [32]byte
	var off uint32 = wadHeaderSize
	for _, l := range w.lumps {
		clear(rec[:])
		sz := uint32(len(l.data))
		binary.LittleEndian.PutUint32(rec[0:4], off)
		binary.LittleEndian.PutUint32(rec[4:8], sz)
		binary.LittleEndian.PutUint32(rec[8:12], sz)
		rec[12] = 0x43 // standard WAD3 data/texture lump type
		copy(rec[16:32], l.name)
		if _, err := bw.Write(rec[:]); err != nil {
			return err
		}
		off += sz
	}
	return bw.Flush()
}

type wadEntryBuf struct {
	lump *wadLump
	buf  bytes.Buffer
}

func (e *wadEntryBuf) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *wadEntryBuf) Close() error {
	e.lump.data = e.buf.Bytes()
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
