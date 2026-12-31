// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mar

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math"
	"path"
	"slices"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type marWriteFile struct {
	name  string
	flags uint32
	data  []byte
}

type archiveWriter struct {
	dst    io.Writer
	files  []*marWriteFile
	closed bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("mar: nil writer")
	}
	return &archiveWriter{dst: w}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func normalizeMARWritePath(rawPath string) (string, bool) {
	clean := strings.Trim(strings.ReplaceAll(rawPath, "\\", "/"), "/")
	clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
	if clean == "" || clean == "." {
		return "", false
	}
	return clean, true
}

func modeToMARFlags(m fs.FileMode) uint32 {
	perm := uint32(m.Perm())
	if perm == 0 {
		perm = 0o644
	}
	return perm
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("mar: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	name, ok := normalizeMARWritePath(hdr.Path)
	if !ok {
		return nopWriteCloser{}, nil
	}
	wf := &marWriteFile{
		name:  name,
		flags: modeToMARFlags(hdr.Mode),
	}
	w.files = append(w.files, wf)
	eb := &marEntryBuf{file: wf}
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
		name, ok := normalizeMARWritePath(it.Header.Path)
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
		w.files = append(w.files, &marWriteFile{
			name:  name,
			flags: modeToMARFlags(it.Header.Mode),
			data:  data,
		})
		if onBytes != nil {
			n := int64(len(data))
			onBytes(n, n)
		}
	}
	return nil
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	slices.SortFunc(w.files, func(a, b *marWriteFile) int {
		return cmp.Compare(a.name, b.name)
	})

	// Compute total payload size and validate 32-bit MAR offset limits.
	curOff := uint64(marHeaderSize)
	offsets := make([]uint32, len(w.files))
	indexSize := uint64(0)
	for i, f := range w.files {
		if curOff > math.MaxUint32 || uint64(len(f.data)) > math.MaxUint32 {
			return errors.New("mar: archive exceeds 4 GiB offset limit")
		}
		offsets[i] = uint32(curOff)
		curOff += uint64(len(f.data))
		indexSize += 12 + uint64(len(f.name)) + 1
	}
	if curOff > math.MaxUint32 || indexSize > math.MaxUint32 {
		return errors.New("mar: index offset or size exceeds 4 GiB limit")
	}

	bw := bufio.NewWriterSize(w.dst, 256<<10)

	// Write 8-byte MAR1 header.
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], marMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(curOff))
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}

	// Write payloads.
	for _, f := range w.files {
		if len(f.data) > 0 {
			if _, err := bw.Write(f.data); err != nil {
				return err
			}
		}
	}

	// Write index size + index entries.
	var szBuf [4]byte
	binary.BigEndian.PutUint32(szBuf[:], uint32(indexSize))
	if _, err := bw.Write(szBuf[:]); err != nil {
		return err
	}

	var entHdr [12]byte
	for i, f := range w.files {
		binary.BigEndian.PutUint32(entHdr[0:4], offsets[i])
		binary.BigEndian.PutUint32(entHdr[4:8], uint32(len(f.data)))
		binary.BigEndian.PutUint32(entHdr[8:12], f.flags)
		if _, err := bw.Write(entHdr[:]); err != nil {
			return err
		}
		if _, err := bw.WriteString(f.name); err != nil {
			return err
		}
		if err := bw.WriteByte(0); err != nil {
			return err
		}
	}

	return bw.Flush()
}

type marEntryBuf struct {
	file   *marWriteFile
	buf    bytes.Buffer
	closed bool
}

func (e *marEntryBuf) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *marEntryBuf) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	e.file.data = e.buf.Bytes()
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
