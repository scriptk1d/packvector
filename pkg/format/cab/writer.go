// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cab

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	cabChunkSize   = 32768
	cabHybridLimit = 16 << 20
)

func newCABWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("cab: output writer is nil")
	}
	compType := uint16(compMSZIP)
	level := opts.Level
	if level == 0 || strings.EqualFold(opts.CodecID, "store") || strings.EqualFold(opts.CodecID, "none") {
		compType = compNone
		level = 0
	} else if level < 1 || level > 9 {
		level = flate.BestCompression
	}
	return &cabWriter{
		ctx:      ctx,
		out:      w,
		compType: compType,
		level:    level,
		spool:    &cabSpool{},
	}, nil
}

type cabSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *cabSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.mem.Len()+len(p) > cabHybridLimit {
		f, err := os.CreateTemp("", "packvector-cab-*.spool")
		if err != nil {
			return 0, err
		}
		if s.mem.Len() > 0 {
			if _, err := io.Copy(f, &s.mem); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			s.mem.Reset()
		}
		s.tmp = f
		s.spilled = true
	}
	var (
		n   int
		err error
	)
	if s.spilled {
		n, err = s.tmp.Write(p)
	} else {
		n, err = s.mem.Write(p)
	}
	s.size += int64(n)
	return n, err
}

func (s *cabSpool) openReader() (io.Reader, error) {
	if !s.spilled {
		return bytes.NewReader(s.mem.Bytes()), nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.tmp, nil
}

func (s *cabSpool) cleanup() {
	s.mem.Reset()
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type cabWrittenFile struct {
	name      string
	folderOff uint32
	size      uint32
	modTime   time.Time
	attribs   uint16
}

type cabWriter struct {
	ctx      context.Context
	out      io.Writer
	compType uint16
	level    int
	spool    *cabSpool
	files    []cabWrittenFile
	mu       sync.Mutex
	closed   bool
	active   bool
}

func (cw *cabWriter) SetComment(string) error { return nil }

func (cw *cabWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." || hdr.Mode.IsDir() || hdr.Mode&fs.ModeSymlink != 0 {
		// CAB containers represent files relative to folder root; directories are implicit in paths.
		return cabNoopCloser{}, nil
	}

	cw.mu.Lock()
	if cw.closed {
		cw.mu.Unlock()
		return nil, errors.New("cab: writer is closed")
	}
	if cw.active {
		cw.mu.Unlock()
		return nil, errors.New("cab: concurrent CreateEntry streams are not supported")
	}
	cw.active = true
	startOff := uint32(cw.spool.size)
	cw.mu.Unlock()

	return &cabEntryWriter{
		cw:        cw,
		cleanPath: cleanPath,
		hdr:       hdr,
		startOff:  startOff,
	}, nil
}

type cabNoopCloser struct{}

func (cabNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (cabNoopCloser) Close() error                { return nil }

type cabEntryWriter struct {
	cw        *cabWriter
	cleanPath string
	hdr       vfs.EntryHeader
	startOff  uint32
	written   uint32
	closed    bool
}

func (ew *cabEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("cab: write to closed entry")
	}
	n, err := ew.cw.spool.Write(p)
	ew.written += uint32(n)
	return n, err
}

func (ew *cabEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	ew.cw.mu.Lock()
	defer ew.cw.mu.Unlock()
	ew.cw.active = false
	if ew.cw.closed {
		return errors.New("cab: writer is closed")
	}

	cabPath := strings.ReplaceAll(ew.cleanPath, "/", "\\")
	attribs := uint16(0x0020) // FILE_ATTRIBUTE_ARCHIVE
	if ew.hdr.Mode != 0 && ew.hdr.Mode.Perm()&0o200 == 0 {
		attribs |= 0x0001 // READONLY
	}
	for i := 0; i < len(cabPath); i++ {
		if cabPath[i] >= 0x80 {
			attribs |= attribUTF8
			break
		}
	}

	ew.cw.files = append(ew.cw.files, cabWrittenFile{
		name:      cabPath,
		folderOff: ew.startOff,
		size:      ew.written,
		modTime:   ew.hdr.ModTime,
		attribs:   attribs,
	})
	return nil
}

func (cw *cabWriter) Close() error {
	cw.mu.Lock()
	if cw.closed {
		cw.mu.Unlock()
		return nil
	}
	cw.closed = true
	cw.mu.Unlock()
	defer cw.spool.cleanup()

	if len(cw.files) > 0xFFFF {
		return errors.New("cab: too many entries for single cabinet (>65535)")
	}

	// Build CFFILE table.
	var cfFilesBuf bytes.Buffer
	for _, f := range cw.files {
		var rec [16]byte
		binary.LittleEndian.PutUint32(rec[0:4], f.size)
		binary.LittleEndian.PutUint32(rec[4:8], f.folderOff)
		binary.LittleEndian.PutUint16(rec[8:10], 0) // iFolder 0
		dosDate, dosTime := toCABDOSTime(f.modTime)
		binary.LittleEndian.PutUint16(rec[10:12], dosDate)
		binary.LittleEndian.PutUint16(rec[12:14], dosTime)
		binary.LittleEndian.PutUint16(rec[14:16], f.attribs)
		cfFilesBuf.Write(rec[:])
		cfFilesBuf.WriteString(f.name)
		cfFilesBuf.WriteByte(0)
	}

	// Compress folder stream into 32 KiB CFDATA blocks via hybrid spool.
	dataBlocksSpool := &cabSpool{}
	defer dataBlocksSpool.cleanup()

	srcReader, err := cw.spool.openReader()
	if err != nil {
		return err
	}

	var cCFData uint16
	rawBuf := make([]byte, cabChunkSize)
	var prevDict []byte
	for {
		n, rErr := io.ReadFull(srcReader, rawBuf)
		if n > 0 {
			chunk := rawBuf[:n]
			var payload []byte
			if cw.compType == compNone {
				payload = chunk
			} else {
				var fb bytes.Buffer
				fb.WriteString("CK")
				fw, fErr := flate.NewWriterDict(&fb, cw.level, prevDict)
				if fErr != nil {
					return fErr
				}
				if _, wErr := fw.Write(chunk); wErr != nil {
					return wErr
				}
				if cErr := fw.Close(); cErr != nil {
					return cErr
				}
				payload = fb.Bytes()
				prevDict = append(prevDict[:0], chunk...)
			}
			var cfDataHdr [8]byte
			binary.LittleEndian.PutUint16(cfDataHdr[4:6], uint16(len(payload)))
			binary.LittleEndian.PutUint16(cfDataHdr[6:8], uint16(n))
			csum := cabDataChecksum(payload, cabDataChecksum(cfDataHdr[4:8], 0))
			binary.LittleEndian.PutUint32(cfDataHdr[0:4], csum)

			if _, wErr := dataBlocksSpool.Write(cfDataHdr[:]); wErr != nil {
				return wErr
			}
			if _, wErr := dataBlocksSpool.Write(payload); wErr != nil {
				return wErr
			}
			cCFData++
		}
		if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
			break
		}
		if rErr != nil {
			return rErr
		}
	}

	coffFiles := uint32(36 + 8)
	coffCabStart := coffFiles + uint32(cfFilesBuf.Len())
	cbCabinet := coffCabStart + uint32(dataBlocksSpool.size)

	var cfHeader [36]byte
	copy(cfHeader[0:4], cabMagic)
	binary.LittleEndian.PutUint32(cfHeader[8:12], cbCabinet)
	binary.LittleEndian.PutUint32(cfHeader[16:20], coffFiles)
	cfHeader[24] = 3                                  // versionMinor
	cfHeader[25] = 1                                  // versionMajor
	binary.LittleEndian.PutUint16(cfHeader[26:28], 1) // cFolders
	binary.LittleEndian.PutUint16(cfHeader[28:30], uint16(len(cw.files)))
	binary.LittleEndian.PutUint16(cfHeader[32:34], 1234) // setID
	binary.LittleEndian.PutUint16(cfHeader[34:36], 0)    // iCabinet

	var cfFolder [8]byte
	binary.LittleEndian.PutUint32(cfFolder[0:4], coffCabStart)
	binary.LittleEndian.PutUint16(cfFolder[4:6], cCFData)
	binary.LittleEndian.PutUint16(cfFolder[6:8], cw.compType)

	if _, err := cw.out.Write(cfHeader[:]); err != nil {
		return err
	}
	if _, err := cw.out.Write(cfFolder[:]); err != nil {
		return err
	}
	if _, err := cw.out.Write(cfFilesBuf.Bytes()); err != nil {
		return err
	}
	dr, err := dataBlocksSpool.openReader()
	if err != nil {
		return err
	}
	_, err = io.CopyBuffer(cw.out, dr, make([]byte, 256<<10))
	return err
}

func toCABDOSTime(t time.Time) (uint16, uint16) {
	if t.IsZero() {
		return 0, 0
	}
	u := t.UTC()
	year := max(1980, min(2107, u.Year())) - 1980
	d := uint16((year << 9) | (int(u.Month()) << 5) | u.Day())
	tm := uint16((u.Hour() << 11) | (u.Minute() << 5) | (u.Second() >> 1))
	return d, tm
}

func cabDataChecksum(b []byte, seed uint32) uint32 {
	csum := seed
	i := 0
	for i+4 <= len(b) {
		csum ^= binary.LittleEndian.Uint32(b[i : i+4])
		i += 4
	}
	var tail uint32
	for ; i < len(b); i++ {
		tail = (tail << 8) | uint32(b[i])
	}
	return csum ^ tail
}
