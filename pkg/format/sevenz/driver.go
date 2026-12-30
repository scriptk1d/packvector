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
	"runtime"
	"strings"
	"sync"

	"github.com/bodgit/sevenzip"
	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/lzmafast"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

var sevenzMagic = []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}

type szWrapReadCloser struct {
	dec io.ReadCloser
	src io.ReadCloser
}

func (w *szWrapReadCloser) Read(p []byte) (int, error) {
	return w.dec.Read(p)
}

func (w *szWrapReadCloser) Close() error {
	var err1, err2 error
	if w.dec != nil {
		err1 = w.dec.Close()
		w.dec = nil
	}
	if w.src != nil {
		err2 = w.src.Close()
		w.src = nil
	}
	return errors.Join(err1, err2)
}

var szZstdDecPool sync.Pool

type szPooledZstdReadCloser struct {
	dec *zstd.Decoder
	src io.ReadCloser
}

func (z *szPooledZstdReadCloser) Read(p []byte) (int, error) {
	if z.dec == nil {
		return 0, errors.New("sevenz: zstd reader closed")
	}
	n, err := z.dec.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, fmt.Errorf("zstd: error reading: %w", err)
	}
	return n, err
}

func (z *szPooledZstdReadCloser) Close() error {
	if z.src == nil {
		return errors.New("sevenz: zstd reader already closed")
	}
	if z.dec != nil {
		_ = z.dec.Reset(nil)
		szZstdDecPool.Put(z.dec)
		z.dec = nil
	}
	err := z.src.Close()
	z.src = nil
	return err
}

func init() {
	vfs.Register(Driver{})

	// Override bodgit/sevenzip's default decompressors with fast pooled/zero-alloc decoders.
	sevenzip.RegisterDecompressor([]byte{0x21}, func(p []byte, uncomp uint64, readers []io.ReadCloser) (io.ReadCloser, error) {
		if len(readers) != 1 {
			return nil, errors.New("lzma2: need exactly one reader")
		}
		if len(p) != 1 {
			return nil, errors.New("lzma2: invalid properties")
		}
		dictCap, err := lzmafast.DecodeDictCap(p[0])
		if err != nil {
			return nil, fmt.Errorf("lzma2: %w", err)
		}
		effDict := int(dictCap)
		if uncomp > 0 && uncomp != ^uint64(0) && uncomp < uint64(effDict) {
			effDict = max(int(uncomp), lzmafast.MinDictCap)
		}
		lr, err := lzmafast.NewLZMA2Reader(readers[0], effDict)
		if err != nil {
			return nil, err
		}
		return &szWrapReadCloser{dec: lr, src: readers[0]}, nil
	})

	sevenzip.RegisterDecompressor([]byte{0x03, 0x01, 0x01}, func(p []byte, uncomp uint64, readers []io.ReadCloser) (io.ReadCloser, error) {
		if len(readers) != 1 {
			return nil, errors.New("lzma: need exactly one reader")
		}
		if len(p) != 5 {
			return nil, errors.New("lzma: invalid properties")
		}
		var props [5]byte
		copy(props[:], p[:5])
		size := int64(-1)
		if uncomp != ^uint64(0) {
			if uncomp > uint64(1)<<50 {
				return nil, errors.New("lzma: uncompressed size too large")
			}
			size = int64(uncomp)
		}
		lr, err := lzmafast.NewLZMA1ReaderRaw(readers[0], props, size)
		if err != nil {
			return nil, err
		}
		return &szWrapReadCloser{dec: lr, src: readers[0]}, nil
	})

	sevenzip.RegisterDecompressor([]byte{0x04, 0xf7, 0x11, 0x01}, func(_ []byte, _ uint64, readers []io.ReadCloser) (io.ReadCloser, error) {
		if len(readers) != 1 {
			return nil, errors.New("zstd: need exactly one reader")
		}
		dec, ok := szZstdDecPool.Get().(*zstd.Decoder)
		if ok {
			if err := dec.Reset(readers[0]); err != nil {
				return nil, fmt.Errorf("zstd: error resetting: %w", err)
			}
		} else {
			var err error
			dec, err = zstd.NewReader(readers[0], zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
			if err != nil {
				return nil, fmt.Errorf("zstd: error creating reader: %w", err)
			}
			runtime.SetFinalizer(dec, (*zstd.Decoder).Close)
		}
		return &szPooledZstdReadCloser{dec: dec, src: readers[0]}, nil
	})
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
	isSplit001 := strings.HasSuffix(strings.ToLower(opts.Name), ".001")

	// Automatically stitch .7z.001, .7z.002, ... when a VolumeOpener is available.
	if isSplit001 && opts.Volumes != nil {
		base := opts.Name[:len(opts.Name)-4]
		parts := []vfs.VolumePart{{Name: opts.Name, Reader: r, Size: opts.Size}}
		missingSeq := 0
		for seq := 2; seq < 10000; seq++ {
			nextName := fmt.Sprintf("%s.%03d", base, seq)
			vp, err := opts.Volumes.OpenVolume(nextName)
			if err != nil {
				missingSeq = seq
				break
			}
			parts = append(parts, vp)
		}
		// Probe ahead to detect missing volume gaps (e.g. .001 and .003 exist without .002).
		if missingSeq > 0 {
			for ahead := missingSeq + 1; ahead <= missingSeq+4; ahead++ {
				probeName := fmt.Sprintf("%s.%03d", base, ahead)
				if vp, err := opts.Volumes.OpenVolume(probeName); err == nil {
					if vp.Closer != nil {
						_ = vp.Closer.Close()
					}
					for _, p := range parts[1:] {
						if p.Closer != nil {
							_ = p.Closer.Close()
						}
					}
					return nil, fmt.Errorf("%w: missing volume %s.%03d", vfs.ErrMissingVolume, base, missingSeq)
				}
			}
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
		if isSplit001 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			if multiCloser != nil {
				_ = multiCloser.Close()
			}
			return nil, fmt.Errorf("%w: %v", vfs.ErrMissingVolume, err)
		}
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
		for attempt := 1; attempt <= 32; attempt++ {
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
	streamCounts := make(map[int]int, len(sz.File))
	for _, f := range sz.File {
		if !f.Mode().IsDir() && f.UncompressedSize > 0 {
			streamCounts[f.Stream]++
		}
	}

	entries := make([]vfs.Entry, len(sz.File))
	for i, f := range sz.File {
		var flags vfs.EntryFlags = vfs.EntryFlagRawUTF8
		isSolid := !f.Mode().IsDir() && f.UncompressedSize > 0 && streamCounts[f.Stream] > 1
		if isSolid {
			flags |= vfs.EntryFlagSolid
		}
		if f.CRC32 != 0 {
			flags |= vfs.EntryFlagHasCRC32
		}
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
		var linkTarget string
		if mode&fs.ModeSymlink != 0 && !headerCrypted && f.UncompressedSize <= 4096 {
			if rc, lErr := f.Open(); lErr == nil {
				if tb, rErr := io.ReadAll(io.LimitReader(rc, 4096)); rErr == nil {
					linkTarget = string(tb)
				}
				_ = rc.Close()
			}
		}
		method := "7z"
		if isSolid {
			method = "7z/Solid"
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
			LinkTarget:       linkTarget,
			CRC32:            f.CRC32,
			Method:           method,
			Flags:            flags,
		}
	}
	return entries
}

type archiveReader struct {
	src           io.ReaderAt
	size          int64
	mu            sync.Mutex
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
	r.mu.Lock()
	sz := r.sz
	hasPwd := r.headerCrypted || r.activePwd != ""
	r.mu.Unlock()

	if int(id) >= len(sz.File) {
		return nil, vfs.ErrEntryNotFound
	}
	f := sz.File[id]
	isEncEntry := hasPwd || (r.entries[id].Flags&vfs.EntryFlagEncrypted != 0)
	rc, err := f.Open()
	if err == nil {
		// Probe first byte to catch payload-only encrypted folders (unencrypted header, AES stream)
		// without buffering whole entries via io.ReadAll on the heap.
		wrapped := newSevenZipCRCCloser(rc, f.CRC32, isEncEntry)
		if !isEncEntry && f.UncompressedSize > 0 {
			var probe [1]byte
			n := 0
			var readErr error
			for n == 0 && readErr == nil {
				n, readErr = wrapped.Read(probe[:])
			}
			if readErr == nil || (n == 1 && errors.Is(readErr, io.EOF)) {
				wrapped.setFirstByte(probe[0], errors.Is(readErr, io.EOF))
				return wrapped, nil
			}
			_ = wrapped.Close()
			if errors.Is(readErr, io.EOF) {
				readErr = io.ErrUnexpectedEOF
			}
			err = readErr
		} else {
			if f.UncompressedSize == 0 {
				return rc, nil
			}
			return wrapped, nil
		}
	}

	var rErr *sevenzip.ReadError
	isEncErr := (errors.As(err, &rErr) && rErr.Encrypted) ||
		errors.Is(err, vfs.ErrCorruptArchive) ||
		strings.Contains(strings.ToLower(err.Error()), "password") ||
		strings.Contains(strings.ToLower(err.Error()), "lzma") ||
		strings.Contains(strings.ToLower(err.Error()), "aes7z")
	if isEncErr && !hasPwd {
		if r.pwdProv == nil {
			return nil, vfs.ErrPasswordRequired
		}
		for attempt := 1; attempt <= 32; attempt++ {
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
			rc2, oErr := szWithPwd.File[id].Open()
			if oErr != nil {
				continue
			}
			probeRC := wrapSevenZipCRC(rc2, f.CRC32, f.UncompressedSize, true)
			if f.UncompressedSize > 0 && f.UncompressedSize <= (4<<20) {
				probeData, pReadErr := io.ReadAll(probeRC)
				_ = probeRC.Close()
				if pReadErr != nil {
					continue
				}
				r.mu.Lock()
				r.sz = szWithPwd
				r.activePwd = pwdStr
				r.mu.Unlock()
				return io.NopCloser(bytes.NewReader(probeData)), nil
			}
			r.mu.Lock()
			r.sz = szWithPwd
			r.activePwd = pwdStr
			r.mu.Unlock()
			return probeRC, nil
		}
		return nil, vfs.ErrInvalidPassword
	}
	return nil, err
}

func newSevenZipCRCCloser(rc io.ReadCloser, expected uint32, encrypted bool) *szCRCVerifyCloser {
	return &szCRCVerifyCloser{
		rc:        rc,
		expected:  expected,
		encrypted: encrypted,
	}
}

func wrapSevenZipCRC(rc io.ReadCloser, expected uint32, size uint64, encrypted bool) io.ReadCloser {
	if size == 0 {
		return rc
	}
	return newSevenZipCRCCloser(rc, expected, encrypted)
}

type szCRCVerifyCloser struct {
	rc        io.ReadCloser
	crc       uint32
	expected  uint32
	encrypted bool
	first     byte
	hasFirst  bool
	firstEOF  bool
}

func (c *szCRCVerifyCloser) setFirstByte(b byte, eof bool) {
	c.first = b
	c.hasFirst = true
	c.firstEOF = eof
}

func (c *szCRCVerifyCloser) readInner(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 && c.expected != 0 {
		c.crc = crc32.Update(c.crc, crc32.IEEETable, p[:n])
	}
	if errors.Is(err, io.EOF) && c.expected != 0 && c.crc != c.expected {
		if c.encrypted {
			return n, vfs.ErrInvalidPassword
		}
		return n, vfs.ErrCorruptArchive
	}
	return n, err
}

func (c *szCRCVerifyCloser) Read(p []byte) (int, error) {
	if c.hasFirst {
		if len(p) == 0 {
			return 0, nil
		}
		p[0] = c.first
		c.hasFirst = false
		if c.firstEOF {
			return 1, io.EOF
		}
		if len(p) == 1 {
			return 1, nil
		}
		n, err := c.readInner(p[1:])
		return 1 + n, err
	}
	return c.readInner(p)
}

func (c *szCRCVerifyCloser) Close() error { return c.rc.Close() }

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
		entry := r.entries[id]
		if entry.IsDir() {
			if err := sink.ConsumeEntry(ctx, &entry, nil); err != nil {
				return err
			}
			continue
		}
		rc, err := r.OpenEntry(ctx, id)
		if err != nil {
			return err
		}
		err = sink.ConsumeEntry(ctx, &entry, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:              "7z",
		MinLevel:              0,
		MaxLevel:              9,
		DefaultLevel:          5,
		SupportsEncryption:    true,
		SupportsHeaderEncrypt: true,
		SupportsSolid:         true,
		SupportsSplitVol:      true,
		PreservesPOSIX:        true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newArchiveWriter(ctx, w, opts)
}
