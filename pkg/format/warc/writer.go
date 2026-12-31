// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package warc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type archiveWriter struct {
	bw          *bufio.Writer
	wroteInfo   bool
	recordSeq   uint64
	closed      bool
	copyScratch []byte
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("warc: nil writer")
	}
	return &archiveWriter{
		bw:          bufio.NewWriterSize(w, 64*1024),
		copyScratch: make([]byte, 32*1024),
	}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) nextUUID() string {
	w.recordSeq++
	return fmt.Sprintf("<urn:uuid:00000000-0000-4000-8000-%012x>", w.recordSeq)
}

func (w *archiveWriter) ensureWarcInfo() error {
	if w.wroteInfo {
		return nil
	}
	w.wroteInfo = true
	body := "software: PackVector\r\nformat: WARC File Format 1.1\r\n"
	dateStr := time.Now().UTC().Format(time.RFC3339)
	_, err := fmt.Fprintf(w.bw,
		"WARC/1.1\r\nWARC-Type: warcinfo\r\nWARC-Date: %s\r\nWARC-Record-ID: %s\r\nContent-Type: application/warc-fields\r\nContent-Length: %d\r\n\r\n%s\r\n\r\n",
		dateStr, w.nextUUID(), len(body), body,
	)
	return err
}

func (w *archiveWriter) writeRecordHeader(cleanPath string, modTime time.Time, contentLen int64) error {
	if err := w.ensureWarcInfo(); err != nil {
		return err
	}
	if modTime.IsZero() {
		modTime = time.Now().UTC()
	} else {
		modTime = modTime.UTC()
	}
	_, err := fmt.Fprintf(w.bw,
		"WARC/1.1\r\nWARC-Type: resource\r\nWARC-Target-URI: file:///%s\r\nWARC-Date: %s\r\nWARC-Record-ID: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n",
		cleanPath, modTime.Format(time.RFC3339), w.nextUUID(), contentLen,
	)
	return err
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("warc: writer closed")
	}
	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		return nopWriteCloser{}, nil
	}
	clean := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if clean == "" || clean == "." {
		return nopWriteCloser{}, nil
	}
	if hdr.UncompressedSize >= 0 {
		if err := w.writeRecordHeader(clean, hdr.ModTime, hdr.UncompressedSize); err != nil {
			return nil, err
		}
		return &warcDirectEntryWriter{bw: w.bw, expected: hdr.UncompressedSize}, nil
	}
	return &warcBufferedEntryWriter{w: w, cleanPath: clean, modTime: hdr.ModTime}, nil
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	for it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if it.Header.Mode.IsDir() || strings.HasSuffix(it.Header.Path, "/") || !it.Header.Mode.IsRegular() {
			continue
		}
		clean := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(it.Header.Path, "\\", "/")), "/")
		if clean == "" || clean == "." {
			continue
		}
		if it.Open == nil || it.Header.UncompressedSize == 0 {
			if err := w.writeRecordHeader(clean, it.Header.ModTime, 0); err != nil {
				return err
			}
			if _, err := w.bw.WriteString("\r\n\r\n"); err != nil {
				return err
			}
			continue
		}
		rc, err := it.Open(ctx)
		if err != nil {
			return err
		}
		if it.Header.UncompressedSize > 0 {
			if err := w.writeRecordHeader(clean, it.Header.ModTime, it.Header.UncompressedSize); err != nil {
				_ = rc.Close()
				return err
			}
			n, copyErr := io.CopyBuffer(w.bw, io.LimitReader(rc, it.Header.UncompressedSize), w.copyScratch)
			_ = rc.Close()
			if copyErr != nil {
				return copyErr
			}
			if n < it.Header.UncompressedSize {
				// Pad with zeros if source shrank to preserve Content-Length framing.
				rem := it.Header.UncompressedSize - n
				var zeros [4096]byte
				for rem > 0 {
					step := min(rem, int64(len(zeros)))
					if _, wErr := w.bw.Write(zeros[:step]); wErr != nil {
						return wErr
					}
					rem -= step
				}
			}
			if _, err := w.bw.WriteString("\r\n\r\n"); err != nil {
				return err
			}
			if onBytes != nil && n > 0 {
				onBytes(n, n)
			}
		} else {
			data, rErr := io.ReadAll(rc)
			_ = rc.Close()
			if rErr != nil {
				return rErr
			}
			if err := w.writeRecordHeader(clean, it.Header.ModTime, int64(len(data))); err != nil {
				return err
			}
			if len(data) > 0 {
				if _, err := w.bw.Write(data); err != nil {
					return err
				}
			}
			if _, err := w.bw.WriteString("\r\n\r\n"); err != nil {
				return err
			}
			if onBytes != nil && len(data) > 0 {
				onBytes(int64(len(data)), int64(len(data)))
			}
		}
	}
	return nil
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.ensureWarcInfo(); err != nil {
		return err
	}
	return w.bw.Flush()
}

type warcDirectEntryWriter struct {
	bw       *bufio.Writer
	expected int64
	written  int64
	closed   bool
}

func (e *warcDirectEntryWriter) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("warc: entry writer closed")
	}
	if e.expected >= 0 && e.written+int64(len(p)) > e.expected {
		return 0, fmt.Errorf("warc: write exceeds declared Content-Length %d", e.expected)
	}
	n, err := e.bw.Write(p)
	e.written += int64(n)
	return n, err
}

func (e *warcDirectEntryWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	if e.expected >= 0 && e.written != e.expected {
		return fmt.Errorf("warc: entry truncated: wrote %d bytes, expected %d", e.written, e.expected)
	}
	_, err := e.bw.WriteString("\r\n\r\n")
	return err
}

type warcBufferedEntryWriter struct {
	w         *archiveWriter
	cleanPath string
	modTime   time.Time
	buf       bytes.Buffer
	closed    bool
}

func (e *warcBufferedEntryWriter) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *warcBufferedEntryWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	data := e.buf.Bytes()
	if err := e.w.writeRecordHeader(e.cleanPath, e.modTime, int64(len(data))); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, err := e.w.bw.Write(data); err != nil {
			return err
		}
	}
	_, err := e.w.bw.WriteString("\r\n\r\n")
	return err
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
