// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

var arMagic = []byte("!<arch>\n")

const (
	arHeaderSize          = 60
	maxArStringTableBytes = 16 << 20
	maxArBSDNameBytes     = 4096
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Unix AR archives (.ar, .a).
type Driver struct{}

func (Driver) ID() string           { return "ar" }
func (Driver) Extensions() []string { return []string{".ar", ".a"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".deb") || strings.HasSuffix(lower, ".udeb") || strings.HasSuffix(lower, ".ipk") {
		// Defer .deb/.udeb/.ipk packages to the specialized deb driver even though they share !<arch>\n.
		return 0
	}
	if len(p.Header) >= len(arMagic) && bytes.Equal(p.Header[:len(arMagic)], arMagic) {
		return 92
	}
	if strings.HasSuffix(lower, ".ar") || strings.HasSuffix(lower, ".a") {
		return 35
	}
	return 0
}

type arMember struct {
	entry      vfs.Entry
	dataOffset int64
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	members, err := parseArArchive(r, opts.Size)
	if err != nil {
		return nil, err
	}
	entries := make([]vfs.Entry, len(members))
	offsets := make([]int64, len(members))
	for i, m := range members {
		entries[i] = m.entry
		offsets[i] = m.dataOffset
	}
	return &archiveReader{
		src:     r,
		entries: entries,
		offsets: offsets,
	}, nil
}

func parseArArchive(r io.ReaderAt, totalSize int64) ([]arMember, error) {
	if totalSize < int64(len(arMagic)) {
		return nil, vfs.ErrCorruptArchive
	}
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(magic[:], arMagic) {
		return nil, vfs.ErrUnsupportedFormat
	}

	var (
		off     = int64(len(arMagic))
		gnuStrs []byte
		members []arMember
		hdrBuf  [arHeaderSize]byte
	)
	for off+arHeaderSize <= totalSize {
		if _, err := r.ReadAt(hdrBuf[:], off); err != nil {
			return nil, err
		}
		if hdrBuf[58] != '`' || hdrBuf[59] != '\n' {
			return nil, vfs.ErrCorruptArchive
		}
		rawName := strings.TrimRight(string(hdrBuf[0:16]), " ")
		mtimeSec, _ := strconv.ParseInt(strings.TrimSpace(string(hdrBuf[16:28])), 10, 64)
		uid, _ := strconv.Atoi(strings.TrimSpace(string(hdrBuf[28:34])))
		gid, _ := strconv.Atoi(strings.TrimSpace(string(hdrBuf[34:40])))
		modeOct, _ := strconv.ParseUint(strings.TrimSpace(string(hdrBuf[40:48])), 8, 32)
		bodySize, err := strconv.ParseInt(strings.TrimSpace(string(hdrBuf[48:58])), 10, 64)
		if err != nil || bodySize < 0 || bodySize > totalSize-off-arHeaderSize {
			return nil, vfs.ErrCorruptArchive
		}

		dataStart := off + arHeaderSize
		nextOff := dataStart + bodySize
		if nextOff%2 != 0 {
			nextOff++
		}

		// Skip symbol table "/" and capture GNU extended filename table "//".
		if rawName == "/" || rawName == "/SYM64/" {
			off = nextOff
			continue
		}
		if rawName == "//" {
			if bodySize > maxArStringTableBytes {
				return nil, vfs.ErrCorruptArchive
			}
			gnuStrs = make([]byte, bodySize)
			if _, err := r.ReadAt(gnuStrs, dataStart); err != nil && err != io.EOF {
				return nil, err
			}
			off = nextOff
			continue
		}

		name := rawName
		actualOffset := dataStart
		actualSize := bodySize

		if strings.HasPrefix(rawName, "#1/") {
			// BSD extended filename stored inline before payload.
			extLen, convErr := strconv.Atoi(rawName[3:])
			if convErr != nil || extLen <= 0 || extLen > maxArBSDNameBytes || int64(extLen) > bodySize {
				return nil, vfs.ErrCorruptArchive
			}
			nb := make([]byte, extLen)
			if _, err := r.ReadAt(nb, dataStart); err != nil && err != io.EOF {
				return nil, err
			}
			name = strings.TrimRight(string(nb), "\x00")
			actualOffset += int64(extLen)
			actualSize -= int64(extLen)
		} else if strings.HasPrefix(rawName, "/") && len(gnuStrs) > 0 {
			idx, pErr := strconv.Atoi(rawName[1:])
			if pErr == nil && idx >= 0 && idx < len(gnuStrs) {
				end := bytes.IndexByte(gnuStrs[idx:], '\n')
				if end < 0 {
					end = len(gnuStrs) - idx
				}
				name = strings.TrimSuffix(string(gnuStrs[idx:idx+end]), "/")
			}
		} else {
			name = strings.TrimSuffix(rawName, "/")
		}

		cleanName := strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "/")
		mode := fs.FileMode(modeOct & 0o777)
		if mode == 0 {
			mode = 0o644
		}
		flags := vfs.EntryFlagRawUTF8
		if vfs.LooksLikeNestedArchive(cleanName) {
			flags |= vfs.EntryFlagNestedHint
		}

		id := vfs.EntryID(len(members))
		members = append(members, arMember{
			dataOffset: actualOffset,
			entry: vfs.Entry{
				ID:               id,
				StreamID:         -1,
				RawName:          []byte(name),
				Path:             cleanName,
				UncompressedSize: actualSize,
				CompressedSize:   actualSize,
				PhysicalOffset:   actualOffset,
				ModTime:          time.Unix(mtimeSec, 0),
				Mode:             mode,
				UID:              uid,
				GID:              gid,
				Method:           "AR/Store",
				Flags:            flags,
			},
		})
		off = nextOff
	}
	return members, nil
}

type archiveReader struct {
	src     io.ReaderAt
	entries []vfs.Entry
	offsets []int64
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "ar",
		Topology:        vfs.TopologyRandomAccess,
		VolumeCount:     1,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := r.entries[id]
	return io.NopCloser(io.NewSectionReader(r.src, r.offsets[id], e.UncompressedSize)), nil
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(r.entries) {
			continue
		}
		e := r.entries[id]
		rc, err := r.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		err = sink.ConsumeEntry(ctx, &e, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "ar",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if _, err := w.Write(arMagic); err != nil {
		return nil, err
	}
	return &archiveWriter{w: w}, nil
}

type archiveWriter struct {
	w   io.Writer
	cur *arEntryBuffer
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.cur != nil {
		if err := w.cur.Close(); err != nil {
			return nil, err
		}
		w.cur = nil
	}
	if hdr.Mode.IsDir() {
		return nopCloser{io.Discard}, nil
	}
	eb := &arEntryBuffer{w: w.w, hdr: hdr}
	w.cur = eb
	return eb, nil
}

func (w *archiveWriter) Close() error {
	if w.cur != nil {
		err := w.cur.Close()
		w.cur = nil
		return err
	}
	return nil
}

type arEntryBuffer struct {
	w      io.Writer
	hdr    vfs.EntryHeader
	buf    bytes.Buffer
	closed bool
}

func (e *arEntryBuffer) Write(p []byte) (int, error) {
	return e.buf.Write(p)
}

func (e *arEntryBuffer) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true

	name := strings.TrimPrefix(strings.ReplaceAll(e.hdr.Path, "\\", "/"), "/")
	payload := e.buf.Bytes()
	var nameField string
	var prefix []byte
	if len(name) <= 15 && !strings.Contains(name, " ") {
		nameField = name + "/"
	} else {
		prefix = []byte(name)
		if len(prefix)%2 != 0 {
			prefix = append(prefix, 0)
		}
		nameField = fmt.Sprintf("#1/%d", len(prefix))
	}

	mtime := e.hdr.ModTime.Unix()
	if e.hdr.ModTime.IsZero() {
		mtime = time.Now().Unix()
	}
	mode := uint32(e.hdr.Mode.Perm())
	if mode == 0 {
		mode = 0o644
	}
	uid := max(e.hdr.UID, 0)
	gid := max(e.hdr.GID, 0)
	totalLen := int64(len(prefix) + len(payload))

	hdrLine := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n",
		nameField, mtime, uid, gid, fmt.Sprintf("100%04o", mode), totalLen)
	if _, err := io.WriteString(e.w, hdrLine); err != nil {
		return err
	}
	if len(prefix) > 0 {
		if _, err := e.w.Write(prefix); err != nil {
			return err
		}
	}
	if _, err := e.w.Write(payload); err != nil {
		return err
	}
	if totalLen%2 != 0 {
		if _, err := e.w.Write([]byte{'\n'}); err != nil {
			return err
		}
	}
	return nil
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
