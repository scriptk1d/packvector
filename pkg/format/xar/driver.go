// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package xar implements a pure-Go random-access XAR / macOS .pkg (eXtensible ARchive)
// VFS container driver supporting store, zlib/gzip, bzip2, and xz/lzma heap payloads.
package xar

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	xarHeaderMinLen = 28
	maxTOCBytes     = 64 << 20
	maxEntriesLimit = 1_000_000
)

var (
	xarMagic = []byte{'x', 'a', 'r', '!'}
	xzMagic  = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements reading, browsing, auditing, extraction, and creation for XAR and macOS .pkg archives.
type Driver struct{}

func (Driver) ID() string { return "xar" }

func (Driver) Extensions() []string { return []string{".xar", ".pkg"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= xarHeaderMinLen && bytes.Equal(p.Header[0:4], xarMagic) {
		return 100
	}
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".xar") || strings.HasSuffix(lower, ".pkg") {
		return 30
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "xar",
		MinLevel:       0,
		MaxLevel:       9,
		DefaultLevel:   6,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newXARWriter(ctx, w, opts)
}

type xmlXAR struct {
	TOC xmlTOC `xml:"toc"`
}

type xmlTOC struct {
	Files []xmlFile `xml:"file"`
}

type xmlFile struct {
	Name     string    `xml:"name"`
	Type     string    `xml:"type"`
	Mode     string    `xml:"mode"`
	MTime    string    `xml:"mtime"`
	Link     string    `xml:"link"`
	Data     *xmlData  `xml:"data"`
	Children []xmlFile `xml:"file"`
}

type xmlData struct {
	Length   int64       `xml:"length"`
	Offset   int64       `xml:"offset"`
	Size     int64       `xml:"size"`
	Encoding xmlEncoding `xml:"encoding"`
}

type xmlEncoding struct {
	Style string `xml:"style,attr"`
}

type xarLoc struct {
	offset   int64
	compLen  int64
	encoding string
}

type xarReader struct {
	r          io.ReaderAt
	size       int64
	heapOffset int64
	entries    []vfs.Entry
	locs       []xarLoc
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if opts.Size < xarHeaderMinLen {
		return nil, vfs.ErrCorruptArchive
	}
	var hdr [xarHeaderMinLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:4], xarMagic) {
		return nil, vfs.ErrCorruptArchive
	}

	hdrSizeU := uint64(binary.BigEndian.Uint16(hdr[4:6]))
	tocCompLenU := binary.BigEndian.Uint64(hdr[8:16])
	tocUncompLenU := binary.BigEndian.Uint64(hdr[16:24])
	sizeU := uint64(opts.Size)
	if hdrSizeU < xarHeaderMinLen || tocCompLenU == 0 ||
		tocCompLenU > sizeU || hdrSizeU > sizeU-tocCompLenU ||
		tocUncompLenU > maxTOCBytes {
		return nil, vfs.ErrCorruptArchive
	}
	hdrSize := int64(hdrSizeU)
	tocCompLen := int64(tocCompLenU)

	zr, err := zlib.NewReader(io.NewSectionReader(r, hdrSize, tocCompLen))
	if err != nil {
		return nil, vfs.ErrCorruptArchive
	}
	tocXML, err := io.ReadAll(io.LimitReader(zr, maxTOCBytes+1))
	_ = zr.Close()
	if err != nil || len(tocXML) > maxTOCBytes {
		return nil, vfs.ErrCorruptArchive
	}

	var parsed xmlXAR
	if err := xml.Unmarshal(tocXML, &parsed); err != nil {
		return nil, fmt.Errorf("xar: parse TOC XML: %w", err)
	}

	xr := &xarReader{
		r:          r,
		size:       opts.Size,
		heapOffset: hdrSize + tocCompLen,
	}
	xr.walkFiles("", parsed.TOC.Files, 0, opts.OnEntryIndexed)
	return xr, nil
}

func (xr *xarReader) walkFiles(prefix string, files []xmlFile, depth int, onIndexed func(int)) {
	if depth > 64 {
		return
	}
	for i := range files {
		if len(xr.entries) >= maxEntriesLimit {
			return
		}
		f := &files[i]
		name := strings.TrimSpace(f.Name)
		if name == "" || name == "." || name == ".." {
			continue
		}
		fullPath := name
		if prefix != "" {
			fullPath = path.Join(prefix, name)
		}

		kind := strings.ToLower(strings.TrimSpace(f.Type))
		perm := fs.FileMode(0o644)
		if kind == "directory" {
			perm = 0o755
		}
		if f.Mode != "" {
			if parsed, err := strconv.ParseUint(strings.TrimSpace(f.Mode), 8, 32); err == nil && parsed != 0 {
				perm = fs.FileMode(parsed & 0o777)
			}
		}

		var mode fs.FileMode
		switch kind {
		case "directory":
			mode = fs.ModeDir | perm
			if !strings.HasSuffix(fullPath, "/") {
				fullPath += "/"
			}
		case "symlink":
			mode = fs.ModeSymlink | perm
		default:
			mode = perm
		}

		var modTime time.Time
		if f.MTime != "" {
			if tm, err := time.Parse(time.RFC3339, strings.TrimSpace(f.MTime)); err == nil {
				modTime = tm.UTC()
			}
		}

		var (
			uncompSize int64
			compSize   int64
			loc        xarLoc
			method     = "XAR/Store"
		)
		if f.Data != nil {
			uncompSize = f.Data.Size
			compSize = f.Data.Length
			enc := strings.ToLower(strings.TrimSpace(f.Data.Encoding.Style))
			loc = xarLoc{
				offset:   f.Data.Offset,
				compLen:  f.Data.Length,
				encoding: enc,
			}
			method = formatXARMethod(enc)
		}

		flags := vfs.EntryFlagRawUTF8
		if mode.IsRegular() && vfs.LooksLikeNestedArchive(fullPath) {
			flags |= vfs.EntryFlagNestedHint
		}

		physOff := int64(0)
		if loc.offset >= 0 && loc.offset <= xr.size-xr.heapOffset {
			physOff = xr.heapOffset + loc.offset
		}

		id := vfs.EntryID(len(xr.entries))
		xr.entries = append(xr.entries, vfs.Entry{
			ID:               id,
			StreamID:         -1,
			RawName:          []byte(fullPath),
			Path:             fullPath,
			LinkTarget:       strings.TrimSpace(f.Link),
			UncompressedSize: uncompSize,
			CompressedSize:   compSize,
			PhysicalOffset:   physOff,
			Mode:             mode,
			ModTime:          modTime,
			Method:           method,
			Flags:            flags,
		})
		xr.locs = append(xr.locs, loc)

		if onIndexed != nil && len(xr.entries)&255 == 0 {
			onIndexed(len(xr.entries))
		}
		if len(f.Children) > 0 {
			xr.walkFiles(strings.TrimSuffix(fullPath, "/"), f.Children, depth+1, onIndexed)
		}
	}
}

func formatXARMethod(style string) string {
	switch {
	case strings.Contains(style, "gzip"):
		return "XAR/Zlib"
	case strings.Contains(style, "bzip2"):
		return "XAR/Bzip2"
	case strings.Contains(style, "xz"):
		return "XAR/XZ"
	case strings.Contains(style, "lzma"):
		return "XAR/LZMA"
	default:
		return "XAR/Store"
	}
}

func (xr *xarReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "xar",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (xr *xarReader) Comment() string { return "" }

func (xr *xarReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(xr, name)
}

func (xr *xarReader) Entries() []vfs.Entry { return xr.entries }

func (xr *xarReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(xr.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &xr.entries[id]
	if e.IsDir() || e.IsSymlink() {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	loc := xr.locs[id]
	if loc.offset < 0 || loc.compLen < 0 || loc.offset > xr.size-xr.heapOffset {
		return nil, vfs.ErrCorruptArchive
	}
	absOff := xr.heapOffset + loc.offset
	if loc.compLen > xr.size-absOff {
		return nil, vfs.ErrCorruptArchive
	}
	sec := io.NewSectionReader(xr.r, absOff, loc.compLen)

	switch {
	case strings.Contains(loc.encoding, "gzip"):
		// XAR labels zlib streams as "application/x-gzip", though some tools emit real gzip headers (1f 8b).
		var magic [2]byte
		_, _ = sec.ReadAt(magic[:], 0)
		if magic[0] == 0x1f && magic[1] == 0x8b {
			return gzip.NewReader(sec)
		}
		return zlib.NewReader(sec)
	case strings.Contains(loc.encoding, "bzip2"):
		return io.NopCloser(bzip2.NewReader(sec)), nil
	case strings.Contains(loc.encoding, "xz"), strings.Contains(loc.encoding, "lzma"):
		var magic [6]byte
		n, _ := sec.ReadAt(magic[:], 0)
		if n == 6 && bytes.Equal(magic[:], xzMagic) {
			r, err := uxz.NewReader(sec)
			if err != nil {
				return nil, err
			}
			return io.NopCloser(r), nil
		}
		lr, err := lzma.NewReader(sec)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(lr), nil
	default:
		return io.NopCloser(sec), nil
	}
}

func (xr *xarReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(xr.entries))
		for i := range xr.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(xr.entries) {
			continue
		}
		e := &xr.entries[id]
		if e.IsDir() || e.IsSymlink() {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := xr.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		cErr := sink.ConsumeEntry(ctx, e, rc)
		_ = rc.Close()
		if cErr != nil {
			return cErr
		}
	}
	return nil
}

func (xr *xarReader) Close() error { return nil }
