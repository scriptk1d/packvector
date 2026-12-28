// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"strings"

	"github.com/bodgit/sevenzip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

var sevenzMagic = []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go read and batch extraction for 7-Zip (.7z, .7z.001, SFX) archives.
type Driver struct{}

func (Driver) ID() string { return "7z" }

func (Driver) Extensions() []string { return []string{".7z", ".7z.001"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 6 && bytes.Equal(p.Header[:6], sevenzMagic) {
		return 100
	}
	// Check for self-extracting (SFX) executables embedding a 7z header within the leading buffer or up to 1 MiB.
	if len(p.Header) > 6 && bytes.Contains(p.Header, sevenzMagic) {
		return 88
	}
	if p.Source != nil && vfs.LooksLikeExecutableStub(p) {
		if vfs.FindSignatureInPrefix(p.Source, p.Size, sevenzMagic, vfs.DefaultSFXScanLimit) > 0 {
			return 88
		}
	}
	lower := strings.ToLower(p.Name)
	if strings.HasSuffix(lower, ".7z") || strings.HasSuffix(lower, ".7z.001") {
		return 45
	}
	return 0
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	src := r
	totalSize := opts.Size
	var multiCloser io.Closer
	volCount := 1
	isSFX := false

	// Automatically stitch .7z.001, .7z.002, ... when a VolumeOpener is available.
	if strings.HasSuffix(strings.ToLower(opts.Name), ".001") && opts.Volumes != nil {
		base := opts.Name[:len(opts.Name)-4]
		parts := []vfs.VolumePart{{Name: opts.Name, Reader: r, Size: opts.Size}}
		for seq := 2; seq < 10000; seq++ {
			nextName := fmt.Sprintf("%s.%03d", base, seq)
			vp, err := opts.Volumes.OpenVolume(nextName)
			if err != nil {
				break
			}
			parts = append(parts, vp)
		}
		if len(parts) > 1 {
			mv := vfs.NewMultiVolumeReaderAt(parts)
			src = mv
			totalSize = mv.TotalSize()
			multiCloser = mv
			volCount = mv.VolumeCount()
		}
	}

	// Detect SFX stub prefix and slice directly to the embedded 7z signature.
	var head [6]byte
	if n, _ := src.ReadAt(head[:], 0); n == 6 && !bytes.Equal(head[:], sevenzMagic) {
		if sfxOff := vfs.FindSignatureInPrefix(src, totalSize, sevenzMagic, vfs.DefaultSFXScanLimit); sfxOff > 0 {
			src = io.NewSectionReader(src, sfxOff, totalSize-sfxOff)
			totalSize -= sfxOff
			isSFX = true
		}
	}

	var (
		szReader      *sevenzip.Reader
		headerCrypted bool
		activePwd     string
	)
	r0, err := sevenzip.NewReader(src, totalSize)
	if err == nil {
		szReader = r0
	} else {
		var rErr *sevenzip.ReadError
		isEnc := errors.As(err, &rErr) && rErr.Encrypted
		if !isEnc && !strings.Contains(strings.ToLower(err.Error()), "encrypt") && !strings.Contains(strings.ToLower(err.Error()), "password") {
			if multiCloser != nil {
				_ = multiCloser.Close()
			}
			return nil, err
		}
		headerCrypted = true
		if opts.Password == nil {
			if multiCloser != nil {
				_ = multiCloser.Close()
			}
			return nil, vfs.ErrPasswordRequired
		}
		for attempt := 1; attempt <= 3; attempt++ {
			pwdBytes, pErr := opts.Password(ctx, vfs.PasswordRequest{
				ArchiveName: opts.Name,
				Scope:       vfs.PasswordForHeader,
				Attempt:     attempt,
			})
			if pErr != nil {
				if multiCloser != nil {
					_ = multiCloser.Close()
				}
				return nil, pErr
			}
			activePwd = string(pwdBytes)
			clear(pwdBytes)
			rTry, tryErr := sevenzip.NewReaderWithPassword(src, totalSize, activePwd)
			if tryErr == nil {
				szReader = rTry
				break
			}
		}
		if szReader == nil {
			if multiCloser != nil {
				_ = multiCloser.Close()
			}
			return nil, vfs.ErrInvalidPassword
		}
	}

	entries := buildSevenZipEntries(szReader, headerCrypted, volCount > 1)
	if opts.OnEntryIndexed != nil && len(entries) > 0 {
		opts.OnEntryIndexed(len(entries))
	}
	return &archiveReader{
		src:           src,
		size:          totalSize,
		sz:            szReader,
		entries:       entries,
		headerCrypted: headerCrypted,
		isSFX:         isSFX,
		volCount:      volCount,
		multiCloser:   multiCloser,
		archName:      opts.Name,
		pwdProv:       opts.Password,
		activePwd:     activePwd,
	}, nil
}

func buildSevenZipEntries(sz *sevenzip.Reader, headerCrypted, isMultiVol bool) []vfs.Entry {
	entries := make([]vfs.Entry, len(sz.File))
	for i, f := range sz.File {
		flags := vfs.EntryFlagRawUTF8 | vfs.EntryFlagSolid | vfs.EntryFlagHasCRC32
		if headerCrypted {
			flags |= vfs.EntryFlagHeaderCrypt | vfs.EntryFlagEncrypted
		}
		if isMultiVol {
			flags |= vfs.EntryFlagMultiVolume
		}
		cleanName := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "/")
		mode := f.Mode()
		if !mode.IsDir() && vfs.LooksLikeNestedArchive(cleanName) {
			flags |= vfs.EntryFlagNestedHint
		}
		entries[i] = vfs.Entry{
			ID:               vfs.EntryID(i),
			StreamID:         int32(f.Stream),
			RawName:          []byte(f.Name),
			Path:             cleanName,
			UncompressedSize: int64(f.UncompressedSize),
			CompressedSize:   -1,
			PhysicalOffset:   int64(i),
			ModTime:          f.Modified,
			Mode:             mode,
			UID:              -1,
			GID:              -1,
			CRC32:            f.CRC32,
			Method:           "7z/Solid",
			Flags:            flags,
		}
	}
	return entries
}

type archiveReader struct {
	src           io.ReaderAt
	size          int64
	sz            *sevenzip.Reader
	entries       []vfs.Entry
	headerCrypted bool
	isSFX         bool
	volCount      int
	multiCloser   io.Closer
	archName      string
	pwdProv       vfs.PasswordProvider
	activePwd     string
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "7z",
		Topology:        vfs.TopologySolidStream,
		HeaderEncrypted: r.headerCrypted,
		IsMultiVolume:   r.volCount > 1,
		IsSFX:           r.isSFX,
		VolumeCount:     r.volCount,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }

func (r *archiveReader) Close() error {
	if r.multiCloser != nil {
		return r.multiCloser.Close()
	}
	return nil
}

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.sz.File) {
		return nil, vfs.ErrEntryNotFound
	}
	f := r.sz.File[id]
	rc, err := f.Open()
	if err == nil {
		return wrapSevenZipCRC(rc, f.CRC32, f.UncompressedSize), nil
	}

	var rErr *sevenzip.ReadError
	if (errors.As(err, &rErr) && rErr.Encrypted) || strings.Contains(strings.ToLower(err.Error()), "password") {
		if r.pwdProv == nil {
			return nil, vfs.ErrPasswordRequired
		}
		for attempt := 1; attempt <= 3; attempt++ {
			pwdBytes, pErr := r.pwdProv(ctx, vfs.PasswordRequest{
				ArchiveName: r.archName,
				EntryPath:   f.Name,
				Scope:       vfs.PasswordForEntry,
				Attempt:     attempt,
			})
			if pErr != nil {
				return nil, pErr
			}
			pwdStr := string(pwdBytes)
			clear(pwdBytes)
			szWithPwd, nErr := sevenzip.NewReaderWithPassword(r.src, r.size, pwdStr)
			if nErr != nil {
				continue
			}
			r.sz = szWithPwd
			r.activePwd = pwdStr
			rc2, oErr := r.sz.File[id].Open()
			if oErr == nil {
				return wrapSevenZipCRC(rc2, f.CRC32, f.UncompressedSize), nil
			}
		}
		return nil, vfs.ErrInvalidPassword
	}
	return nil, err
}

func wrapSevenZipCRC(rc io.ReadCloser, expected uint32, size uint64) io.ReadCloser {
	if size == 0 {
		return rc
	}
	return &szCRCVerifyCloser{
		rc:       rc,
		h:        crc32.NewIEEE(),
		expected: expected,
	}
}

type szCRCVerifyCloser struct {
	rc io.ReadCloser
	h  interface {
		io.Writer
		Sum32() uint32
	}
	expected uint32
}

func (c *szCRCVerifyCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		_, _ = c.h.Write(p[:n])
	}
	if errors.Is(err, io.EOF) && c.expected != 0 && c.h.Sum32() != c.expected {
		return n, vfs.ErrInvalidPassword
	}
	return n, err
}

func (c *szCRCVerifyCloser) Close() error { return c.rc.Close() }

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	// Reuse r.sz directly since sevenzip.Reader maintains per-folder thread-safe solid stream pools.
	batchReader := r.sz

	for _, id := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(id) >= len(r.entries) {
			continue
		}
		entry := r.entries[id]
		if entry.IsDir() {
			if err := sink.ConsumeEntry(ctx, &entry, nil); err != nil {
				return err
			}
			continue
		}
		zf := batchReader.File[id]
		rc, err := zf.Open()
		if err != nil {
			// Fallback to password-resolving OpenEntry on first encrypted file encounter.
			rc, err = r.OpenEntry(ctx, id)
			if err != nil {
				return err
			}
		} else {
			rc = wrapSevenZipCRC(rc, zf.CRC32, zf.UncompressedSize)
		}
		err = sink.ConsumeEntry(ctx, &entry, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) { return vfs.WriterCaps{}, false }

func (Driver) Create(_ context.Context, _ io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return nil, vfs.ErrReadOnlyFormat
}
