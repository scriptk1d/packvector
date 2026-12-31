// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pck

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"io"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type pckWriteFile struct {
	resPath string
	data    []byte
	md5     [16]byte
}

type archiveWriter struct {
	dst    io.Writer
	files  []*pckWriteFile
	closed bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("pck: nil writer")
	}
	return &archiveWriter{dst: w}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func normalizePCKWritePath(rawPath string) (string, bool) {
	clean := strings.Trim(strings.ReplaceAll(rawPath, "\\", "/"), "/")
	clean = strings.TrimPrefix(clean, "res://")
	clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
	if clean == "" || clean == "." {
		return "", false
	}
	return "res://" + clean, true
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("pck: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	resPath, ok := normalizePCKWritePath(hdr.Path)
	if !ok {
		return nopWriteCloser{}, nil
	}
	wf := &pckWriteFile{resPath: resPath}
	w.files = append(w.files, wf)
	eb := &pckEntryBuf{file: wf}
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
		resPath, ok := normalizePCKWritePath(it.Header.Path)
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
		w.files = append(w.files, &pckWriteFile{
			resPath: resPath,
			data:    data,
		})
		if onBytes != nil {
			n := int64(len(data))
			onBytes(n, n)
		}
	}
	return nil
}

func paddedPCKPathLen(s string) int {
	n := len(s)
	if rem := n & 3; rem != 0 {
		n += 4 - rem
	}
	return n
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	slices.SortFunc(w.files, func(a, b *pckWriteFile) int {
		return cmp.Compare(a.resPath, b.resPath)
	})

	// Compute MD5 checksums in parallel for entries that were loaded via WriteBatch.
	workers := min(max(runtime.GOMAXPROCS(0), 1), len(w.files))
	if workers > 1 && len(w.files) >= 4 {
		var wg sync.WaitGroup
		jobs := make(chan *pckWriteFile, workers*2)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for f := range jobs {
					f.md5 = md5.Sum(f.data)
				}
			}()
		}
		for _, f := range w.files {
			jobs <- f
		}
		close(jobs)
		wg.Wait()
	} else {
		for _, f := range w.files {
			f.md5 = md5.Sum(f.data)
		}
	}

	// Calculate directory size and 16-byte aligned fileBase for Godot PCK v2.
	dirSize := int64(0)
	for _, f := range w.files {
		dirSize += 4 + int64(paddedPCKPathLen(f.resPath)) + 36
	}
	rawDataStart := pckV2HeaderSize + dirSize
	fileBase := (rawDataStart + 15) &^ 15
	padBytes := int(fileBase - rawDataStart)

	bw := bufio.NewWriterSize(w.dst, 256<<10)

	// Write 100-byte Godot PCK v2 header (engine 4.3.0).
	var hdr [100]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pckMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], 2)  // packVersion = 2
	binary.LittleEndian.PutUint32(hdr[8:12], 4) // major
	binary.LittleEndian.PutUint32(hdr[12:16], 3)
	binary.LittleEndian.PutUint32(hdr[16:20], 0)
	binary.LittleEndian.PutUint32(hdr[20:24], 0) // flags = 0
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(fileBase))
	binary.LittleEndian.PutUint32(hdr[96:100], uint32(len(w.files)))
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}

	// Write directory entries.
	var metaBuf [36]byte
	var zeroPad [16]byte
	relOff := uint64(0)
	for _, f := range w.files {
		pLen := paddedPCKPathLen(f.resPath)
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(pLen))
		if _, err := bw.Write(lenBuf[:]); err != nil {
			return err
		}
		if _, err := bw.WriteString(f.resPath); err != nil {
			return err
		}
		if pad := pLen - len(f.resPath); pad > 0 {
			if _, err := bw.Write(zeroPad[:pad]); err != nil {
				return err
			}
		}
		binary.LittleEndian.PutUint64(metaBuf[0:8], relOff)
		binary.LittleEndian.PutUint64(metaBuf[8:16], uint64(len(f.data)))
		copy(metaBuf[16:32], f.md5[:])
		binary.LittleEndian.PutUint32(metaBuf[32:36], 0) // entryFlags = 0
		if _, err := bw.Write(metaBuf[:]); err != nil {
			return err
		}
		relOff += uint64(len(f.data))
	}

	if padBytes > 0 {
		if _, err := bw.Write(zeroPad[:padBytes]); err != nil {
			return err
		}
	}

	// Stream file payloads.
	for _, f := range w.files {
		if len(f.data) > 0 {
			if _, err := bw.Write(f.data); err != nil {
				return err
			}
		}
	}
	return bw.Flush()
}

type pckEntryBuf struct {
	file   *pckWriteFile
	buf    bytes.Buffer
	closed bool
}

func (e *pckEntryBuf) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *pckEntryBuf) Close() error {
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
