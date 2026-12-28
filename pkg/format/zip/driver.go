// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync"

	"github.com/klauspost/compress/flate"
	kpzip "github.com/klauspost/compress/zip"
	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/void/pkg/vfs"
)

var (
	zipLocalMagic = []byte{'P', 'K', 0x03, 0x04}
	zipEmptyMagic = []byte{'P', 'K', 0x05, 0x06}
	zipSplitMagic = []byte{'P', 'K', 0x07, 0x08}
)

func init() {
	kpzip.RegisterDecompressor(MethodZstd, func(r io.Reader) io.ReadCloser {
		dec, err := zstd.NewReader(r)
		if err != nil {
			return errReadCloser{err: err}
		}
		return dec.IOReadCloser()
	})
	kpzip.RegisterCompressor(MethodZstd, func(w io.Writer) (io.WriteCloser, error) {
		return zstd.NewWriter(w, zstd.WithEncoderConcurrency(1))
	})
	vfs.Register(Driver{})
}

type errReadCloser struct{ err error }

func (e errReadCloser) Read(_ []byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error               { return nil }

// Driver implements full reading and writing for ZIP/ZIP64 containers (including JAR, WHL, APK).
type Driver struct{}

func (Driver) ID() string { return "zip" }

func (Driver) Extensions() []string {
	return []string{".zip", ".jar", ".whl", ".apk", ".ipa", ".xpi", ".nupkg"}
}

func (d Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 4 {
		sig := p.Header[:4]
		if bytes.Equal(sig, zipLocalMagic) || bytes.Equal(sig, zipEmptyMagic) || bytes.Equal(sig, zipSplitMagic) {
			return 100
		}
	}
	if len(p.Trailer) >= 22 && bytes.Contains(p.Trailer, zipEmptyMagic) {
		return 95
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range d.Extensions() {
		if strings.HasSuffix(lower, ext) {
			return 40
		}
	}
	return 0
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	zr, err := kpzip.NewReader(r, opts.Size)
	if err != nil {
		return nil, err
	}

	entries := make([]vfs.Entry, len(zr.File))
	for i, zf := range zr.File {
		off, _ := zf.DataOffset()
		flags := vfs.EntryFlagHasCRC32
		if !zf.NonUTF8 {
			flags |= vfs.EntryFlagRawUTF8
		}
		methodLabel := formatZipMethod(zf)
		if zf.Flags&flagEncrypted != 0 || zf.Method == MethodWinZipAES {
			flags |= vfs.EntryFlagEncrypted
		}
		cleanName := strings.TrimPrefix(strings.ReplaceAll(zf.Name, "\\", "/"), "/")
		if !zf.Mode().IsDir() && vfs.LooksLikeNestedArchive(cleanName) {
			flags |= vfs.EntryFlagNestedHint
		}
		entries[i] = vfs.Entry{
			ID:               vfs.EntryID(i),
			StreamID:         -1,
			RawName:          []byte(zf.Name),
			Path:             cleanName,
			UncompressedSize: int64(zf.UncompressedSize64),
			CompressedSize:   int64(zf.CompressedSize64),
			PhysicalOffset:   off,
			ModTime:          zf.Modified,
			Mode:             zf.Mode(),
			UID:              -1,
			GID:              -1,
			CRC32:            zf.CRC32,
			Method:           methodLabel,
			Flags:            flags,
		}
	}

	return &archiveReader{
		zr:       zr,
		entries:  entries,
		archName: opts.Name,
		pwdProv:  opts.Password,
	}, nil
}

func formatZipMethod(zf *kpzip.File) string {
	if zf.Method == MethodWinZipAES {
		if ae, ok := ParseWinZipExtra(zf.Extra); ok {
			bits := 256
			if ae.Strength == AES128 {
				bits = 128
			} else if ae.Strength == AES192 {
				bits = 192
			}
			return fmt.Sprintf("AES-%d/%s", bits, methodCodeName(ae.ActualMethod))
		}
		return "AES/WinZip"
	}
	if zf.Flags&flagEncrypted != 0 {
		return "ZipCrypto/" + methodCodeName(zf.Method)
	}
	return methodCodeName(zf.Method)
}

func methodCodeName(m uint16) string {
	switch m {
	case MethodStore:
		return "Store"
	case MethodDeflate:
		return "Deflate"
	case MethodZstd:
		return "Zstd"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

type archiveReader struct {
	zr        *kpzip.Reader
	entries   []vfs.Entry
	archName  string
	pwdProv   vfs.PasswordProvider
	pwdMu     sync.Mutex
	cachedPwd []byte
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "zip",
		Topology:        vfs.TopologyRandomAccess,
		HeaderEncrypted: false,
		VolumeCount:     1,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return r.zr.Comment }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { clear(r.cachedPwd); return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.zr.File) {
		return nil, vfs.ErrEntryNotFound
	}
	zf := r.zr.File[id]
	entry := &r.entries[id]

	if entry.IsSymlink() && entry.LinkTarget == "" {
		rc, err := r.openZipFileStream(ctx, zf)
		if err != nil {
			return nil, err
		}
		targetBytes, err := io.ReadAll(io.LimitReader(rc, 4096))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		entry.LinkTarget = string(targetBytes)
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	return r.openZipFileStream(ctx, zf)
}

func (r *archiveReader) openZipFileStream(ctx context.Context, zf *kpzip.File) (io.ReadCloser, error) {
	isWinZipAES := zf.Method == MethodWinZipAES
	isLegacyCrypt := !isWinZipAES && (zf.Flags&flagEncrypted != 0)
	if !isWinZipAES && !isLegacyCrypt {
		return zf.Open()
	}

	for attempt := 1; attempt <= 3; attempt++ {
		pwd, err := r.resolvePassword(ctx, zf.Name, attempt)
		if err != nil {
			return nil, err
		}
		var rc io.ReadCloser
		if isWinZipAES {
			rc, err = OpenWinZipAES(zf, pwd)
		} else {
			rc, err = OpenLegacyZipCrypto(zf, pwd)
		}
		if err == nil {
			return rc, nil
		}
		if err != vfs.ErrInvalidPassword && !strings.Contains(err.Error(), vfs.ErrInvalidPassword.Error()) {
			return nil, err
		}
		r.clearCachedPassword()
		if r.pwdProv == nil {
			return nil, vfs.ErrInvalidPassword
		}
	}
	return nil, vfs.ErrInvalidPassword
}

func (r *archiveReader) resolvePassword(ctx context.Context, entryPath string, attempt int) ([]byte, error) {
	r.pwdMu.Lock()
	defer r.pwdMu.Unlock()
	if attempt == 1 && len(r.cachedPwd) > 0 {
		return bytes.Clone(r.cachedPwd), nil
	}
	if r.pwdProv == nil {
		return nil, vfs.ErrPasswordRequired
	}
	sec, err := r.pwdProv(ctx, vfs.PasswordRequest{
		ArchiveName: r.archName,
		EntryPath:   entryPath,
		Scope:       vfs.PasswordForEntry,
		Attempt:     attempt,
	})
	if err != nil {
		return nil, err
	}
	if len(sec) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	r.cachedPwd = bytes.Clone(sec)
	return sec, nil
}

func (r *archiveReader) clearCachedPassword() {
	r.pwdMu.Lock()
	clear(r.cachedPwd)
	r.cachedPwd = nil
	r.pwdMu.Unlock()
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
		if e.IsDir() {
			if err := sink.ConsumeEntry(ctx, &e, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := r.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		// Refresh e in case symlink LinkTarget was populated during OpenEntry.
		e = r.entries[id]
		if e.IsSymlink() {
			_ = rc.Close()
			if err := sink.ConsumeEntry(ctx, &e, nil); err != nil {
				return err
			}
			continue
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
		FormatID:           "zip",
		MinLevel:           0,
		MaxLevel:           9,
		DefaultLevel:       6,
		SupportsEncryption: true,
		SupportsSplitVol:   true,
		PreservesPOSIX:     true,
	}, true
}

func (Driver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	zw := kpzip.NewWriter(w)
	lvl := opts.Level
	if lvl < flate.HuffmanOnly || lvl > flate.BestCompression {
		lvl = flate.DefaultCompression
	}
	zw.RegisterCompressor(MethodDeflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, lvl)
	})
	zw.RegisterCompressor(MethodZstd, func(out io.Writer) (io.WriteCloser, error) {
		encLvl := zstd.SpeedDefault
		if lvl >= 7 {
			encLvl = zstd.SpeedBetterCompression
		} else if lvl > 0 && lvl <= 2 {
			encLvl = zstd.SpeedFastest
		}
		return zstd.NewWriter(out, zstd.WithEncoderLevel(encLvl), zstd.WithEncoderConcurrency(1))
	})

	method := MethodDeflate
	if strings.EqualFold(opts.CodecID, "zstd") {
		method = MethodZstd
	} else if strings.EqualFold(opts.CodecID, "store") || opts.Level == 0 {
		method = MethodStore
	}

	return &archiveWriter{
		zw:     zw,
		opts:   opts,
		method: method,
		level:  lvl,
		pwd:    bytes.Clone(opts.Password),
	}, nil
}

type archiveWriter struct {
	zw     *kpzip.Writer
	opts   vfs.WriteOptions
	method uint16
	level  int
	pwd    []byte
}

func (w *archiveWriter) SetComment(comment string) error {
	return w.zw.SetComment(comment)
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	isDir := hdr.Mode.IsDir() || strings.HasSuffix(cleanPath, "/")
	if isDir && !strings.HasSuffix(cleanPath, "/") {
		cleanPath += "/"
	}

	fh := &kpzip.FileHeader{
		Name:     cleanPath,
		Modified: hdr.ModTime,
	}
	if hdr.Mode != 0 {
		fh.SetMode(hdr.Mode)
	}

	if isDir {
		fh.Method = MethodStore
		ew, err := w.zw.CreateHeader(fh)
		if err != nil {
			return nil, err
		}
		return nopWriteCloser{ew}, nil
	}

	if hdr.Mode&fs.ModeSymlink != 0 && hdr.LinkTarget != "" {
		fh.Method = MethodStore
		ew, err := w.zw.CreateHeader(fh)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(ew, hdr.LinkTarget); err != nil {
			return nil, err
		}
		return nopWriteCloser{io.Discard}, nil
	}

	chosenMethod := w.method
	if hdr.ForceStore || vfs.IsIncompressibleExt(cleanPath) {
		chosenMethod = MethodStore
	}
	fh.Method = chosenMethod

	if w.opts.Encryption == vfs.EncryptAES256 && len(w.pwd) > 0 {
		return CreateWinZipAES(w.zw, fh, w.pwd, AES256, w.level)
	}

	ew, err := w.zw.CreateHeader(fh)
	if err != nil {
		return nil, err
	}
	return nopWriteCloser{ew}, nil
}

func (w *archiveWriter) Close() error {
	clear(w.pwd)
	return w.zw.Close()
}
