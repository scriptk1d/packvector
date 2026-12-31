// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math/bits"
	"runtime"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/klauspost/compress/flate"
	kpzip "github.com/klauspost/compress/zip"
	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	parallelRawMaxBytes = 48 << 20
	maxParallelZipMem   = 256 << 20
)

var (
	zipLocalMagic = []byte{'P', 'K', 0x03, 0x04}
	zipEmptyMagic = []byte{'P', 'K', 0x05, 0x06}
	zipSplitMagic = []byte{'P', 'K', 0x07, 0x08}
	crxMagic      = []byte{'C', 'r', '2', '4'}

	zstdDecPool = sync.Pool{
		New: func() any {
			dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
			if err != nil {
				return nil
			}
			return dec
		},
	}

	zstdBlockEncOnce [3]sync.Once
	zstdBlockEnc     [3]*zstd.Encoder
	zstdBlockEncErr  [3]error

	flateDecPool  sync.Pool
	flateEncPools [10]sync.Pool
)

type pooledFlateReader struct {
	rc io.ReadCloser
}

func getZipZstdBlockEncoder(level int) (*zstd.Encoder, error) {
	tier := 1
	encLvl := zstd.SpeedDefault
	winSize := 1 << 20
	if level >= 7 {
		tier = 2
		encLvl = zstd.SpeedBetterCompression
		winSize = 4 << 20
	} else if level > 0 && level <= 2 {
		tier = 0
		encLvl = zstd.SpeedFastest
		winSize = 512 << 10
	}
	zstdBlockEncOnce[tier].Do(func() {
		workers := min(max(runtime.GOMAXPROCS(0), 1), 32)
		zstdBlockEnc[tier], zstdBlockEncErr[tier] = zstd.NewWriter(
			nil,
			zstd.WithEncoderLevel(encLvl),
			zstd.WithEncoderConcurrency(workers),
			zstd.WithLowerEncoderMem(true),
			zstd.WithWindowSize(winSize),
		)
	})
	return zstdBlockEnc[tier], zstdBlockEncErr[tier]
}

func acquireFlateReader(r io.Reader) io.ReadCloser {
	if pooled, ok := flateDecPool.Get().(io.ReadCloser); ok && pooled != nil {
		if resetter, ok := pooled.(flate.Resetter); ok && resetter.Reset(r, nil) == nil {
			return &pooledFlateReader{rc: pooled}
		}
		_ = pooled.Close()
	}
	return &pooledFlateReader{rc: flate.NewReader(r)}
}

func (p *pooledFlateReader) Read(b []byte) (int, error) {
	return p.rc.Read(b)
}

func (p *pooledFlateReader) Close() error {
	var err error
	if p.rc != nil {
		err = p.rc.Close()
		flateDecPool.Put(p.rc)
		p.rc = nil
	}
	return err
}

func acquireFlateWriter(dst io.Writer, lvl int) (*flate.Writer, int, error) {
	if lvl < flate.HuffmanOnly || lvl > flate.BestCompression {
		lvl = flate.DefaultCompression
	}
	idx := max(lvl, 0)
	if idx < len(flateEncPools) {
		if fw, _ := flateEncPools[idx].Get().(*flate.Writer); fw != nil {
			fw.Reset(dst)
			return fw, idx, nil
		}
	}
	fw, err := flate.NewWriter(dst, lvl)
	return fw, idx, err
}

func releaseFlateWriter(fw *flate.Writer, idx int) {
	if fw == nil {
		return
	}
	fw.Reset(io.Discard)
	if idx >= 0 && idx < len(flateEncPools) {
		flateEncPools[idx].Put(fw)
	}
}

type pooledFlateWriteCloser struct {
	fw  *flate.Writer
	idx int
}

func (p *pooledFlateWriteCloser) Write(b []byte) (int, error) {
	return p.fw.Write(b)
}

func (p *pooledFlateWriteCloser) Close() error {
	if p.fw == nil {
		return nil
	}
	err := p.fw.Close()
	releaseFlateWriter(p.fw, p.idx)
	p.fw = nil
	return err
}

type pooledZstdReader struct {
	dec *zstd.Decoder
}

func (p *pooledZstdReader) Read(b []byte) (int, error) {
	return p.dec.Read(b)
}

func (p *pooledZstdReader) Close() error {
	if p.dec != nil {
		_ = p.dec.Reset(nil)
		zstdDecPool.Put(p.dec)
		p.dec = nil
	}
	return nil
}

func init() {
	kpzip.RegisterDecompressor(MethodDeflate64, newDeflate64Reader)
	kpzip.RegisterDecompressor(MethodBZip2, newZipBZip2Reader)
	kpzip.RegisterDecompressor(MethodLZMA, newZipLZMAReader)
	kpzip.RegisterDecompressor(MethodZstdLegacy, newZipZstdReader)
	kpzip.RegisterDecompressor(MethodZstd, newZipZstdReader)
	kpzip.RegisterDecompressor(MethodXZ, newZipXZReader)
	kpzip.RegisterDecompressor(MethodPPMd, func(r io.Reader) io.ReadCloser {
		return newZipPPMdReader(r, -1)
	})
	kpzip.RegisterCompressor(MethodZstd, func(w io.Writer) (io.WriteCloser, error) {
		return newZipCodecWriter(w, MethodZstd, 5, 1)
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
	return []string{".zip", ".jar", ".war", ".ear", ".whl", ".apk", ".aab", ".ipa", ".xpi", ".nupkg", ".crx", ".vsix", ".epub", ".cbz", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}
}

func (d Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 4 {
		sig := p.Header[:4]
		if bytes.Equal(sig, zipLocalMagic) || bytes.Equal(sig, zipEmptyMagic) || bytes.Equal(sig, zipSplitMagic) {
			return 100
		}
		if len(p.Header) >= 8 && bytes.Equal(sig, crxMagic) {
			ver := binary.LittleEndian.Uint32(p.Header[4:8])
			if ver == 2 || ver == 3 {
				return 98
			}
		}
	}
	if len(p.Trailer) >= 22 && bytes.Contains(p.Trailer, zipEmptyMagic) {
		return 95
	}
	// Detect self-extracting (SFX) ZIP executables or ZIP archives with long comments (>1 KiB, up to 64 KiB).
	if p.Source != nil && p.Size >= 22 && (vfs.LooksLikeExecutableStub(p) || hasZipExtension(p.Name, d.Extensions())) {
		if vfs.FindSignatureInSuffix(p.Source, p.Size, zipEmptyMagic, 65535+22) >= 0 {
			return 92
		}
	}
	if hasZipExtension(p.Name, d.Extensions()) {
		return 40
	}
	return 0
}

func hasZipExtension(name string, exts []string) bool {
	lower := strings.ToLower(name)
	for _, ext := range exts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func parseUnicodePathExtra(extra []byte, rawName []byte) (string, bool) {
	wantCRC := crc32.ChecksumIEEE(rawName)
	for cur := extra; len(cur) >= 4; {
		id := binary.LittleEndian.Uint16(cur[0:2])
		sz := int(binary.LittleEndian.Uint16(cur[2:4]))
		if 4+sz > len(cur) {
			break
		}
		if id == extraIDUnicodePath && sz >= 5 {
			payload := cur[4 : 4+sz]
			ver := payload[0]
			nameCRC := binary.LittleEndian.Uint32(payload[1:5])
			uniName := payload[5:]
			if ver == 1 && nameCRC == wantCRC && len(uniName) > 0 && utf8.Valid(uniName) {
				return string(uniName), true
			}
		}
		cur = cur[4+sz:]
	}
	return "", false
}

func unwrapCRX(src io.ReaderAt, size int64) (io.ReaderAt, int64, error) {
	if size < 12 {
		return src, size, nil
	}
	var hdr [16]byte
	n, err := src.ReadAt(hdr[:], 0)
	if err != nil && err != io.EOF {
		return src, size, nil
	}
	if n < 8 || !bytes.Equal(hdr[:4], crxMagic) {
		return src, size, nil
	}
	ver := binary.LittleEndian.Uint32(hdr[4:8])
	var zipOff int64
	switch ver {
	case 2:
		if n < 16 {
			return nil, 0, fmt.Errorf("zip: truncated CRX2 header")
		}
		pubKeyLen := int64(binary.LittleEndian.Uint32(hdr[8:12]))
		sigLen := int64(binary.LittleEndian.Uint32(hdr[12:16]))
		zipOff = 16 + pubKeyLen + sigLen
	case 3:
		if n < 12 {
			return nil, 0, fmt.Errorf("zip: truncated CRX3 header")
		}
		headerLen := int64(binary.LittleEndian.Uint32(hdr[8:12]))
		zipOff = 12 + headerLen
	default:
		return nil, 0, fmt.Errorf("zip: unsupported CRX version %d", ver)
	}
	if zipOff < 12 || zipOff >= size || size-zipOff < 22 {
		return nil, 0, fmt.Errorf("zip: invalid CRX%d header length %d (size %d)", ver, zipOff, size)
	}
	return io.NewSectionReader(src, zipOff, size-zipOff), size - zipOff, nil
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	src, srcSize, volCount, mdErr := maybeNormalizeMultiDisk(r, opts.Size)
	if mdErr != nil {
		return nil, mdErr
	}
	src, srcSize, mdErr = unwrapCRX(src, srcSize)
	if mdErr != nil {
		return nil, mdErr
	}

	zr, err := kpzip.NewReader(src, srcSize)
	if err != nil {
		if opts.Salvage {
			return OpenSalvage(src, srcSize, opts)
		}
		return nil, err
	}
	n := len(zr.File)
	entries := make([]vfs.Entry, n)
	dataOffsets := make([]int64, n)

	var lead [4]byte
	isSFX := false
	if nl, _ := src.ReadAt(lead[:], 0); nl == 4 {
		if !bytes.Equal(lead[:], zipLocalMagic) && !bytes.Equal(lead[:], zipEmptyMagic) && !bytes.Equal(lead[:], zipSplitMagic) {
			isSFX = true
		}
	}

	populateSlice := func(lo, hi int) {
		for i := lo; i < hi; i++ {
			zf := zr.File[i]
			off := int64(i)
			dataOff := int64(-1)
			if actualOff, oErr := zf.DataOffset(); oErr == nil {
				off = actualOff
				dataOff = actualOff
			}
			dataOffsets[i] = dataOff

			var flags vfs.EntryFlags
			isAE2 := false
			if zf.Method == MethodWinZipAES {
				if ae, ok := ParseWinZipExtra(zf.Extra); ok && ae.Version == AE2 {
					isAE2 = true
				}
			}
			if !(isAE2 && zf.CRC32 == 0) {
				flags |= vfs.EntryFlagHasCRC32
			}

			rawNameBytes := []byte(zf.Name)
			displayName := zf.Name
			if zf.Flags&flagUTF8 != 0 || !zf.NonUTF8 {
				flags |= vfs.EntryFlagRawUTF8
			} else if uniName, ok := parseUnicodePathExtra(zf.Extra, rawNameBytes); ok {
				displayName = uniName
				rawNameBytes = []byte(uniName)
				flags |= vfs.EntryFlagRawUTF8
			}

			methodLabel := formatZipMethod(zf)
			isEncrypted := zf.Flags&flagEncrypted != 0 || zf.Method == MethodWinZipAES
			if isEncrypted {
				flags |= vfs.EntryFlagEncrypted
			}
			if volCount > 1 {
				flags |= vfs.EntryFlagMultiVolume
			}

			mode := zf.Mode()
			cleanName := strings.TrimPrefix(strings.ReplaceAll(displayName, "\\", "/"), "/")
			if !mode.IsDir() && vfs.LooksLikeNestedArchive(cleanName) {
				flags |= vfs.EntryFlagNestedHint
			}

			var linkTarget string
			if mode&fs.ModeSymlink != 0 && !isEncrypted && zf.UncompressedSize64 <= 4096 {
				if rc, sErr := zf.Open(); sErr == nil {
					if tb, rErr := io.ReadAll(io.LimitReader(rc, 4096)); rErr == nil {
						linkTarget = string(tb)
					}
					_ = rc.Close()
				}
			}

			entries[i] = vfs.Entry{
				ID:               vfs.EntryID(i),
				StreamID:         -1,
				RawName:          rawNameBytes,
				Path:             cleanName,
				LinkTarget:       linkTarget,
				UncompressedSize: int64(zf.UncompressedSize64),
				CompressedSize:   int64(zf.CompressedSize64),
				PhysicalOffset:   off,
				ModTime:          zf.Modified,
				Mode:             mode,
				UID:              -1,
				GID:              -1,
				CRC32:            zf.CRC32,
				Method:           methodLabel,
				Flags:            flags,
			}
		}
	}

	workers := max(runtime.GOMAXPROCS(0), 1)
	if n < 2048 || workers <= 1 {
		populateSlice(0, n)
	} else {
		chunkSize := (n + workers - 1) / workers
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			lo := w * chunkSize
			if lo >= n {
				break
			}
			hi := min(lo+chunkSize, n)
			wg.Add(1)
			go func(a, b int) {
				defer wg.Done()
				populateSlice(a, b)
			}(lo, hi)
		}
		wg.Wait()
	}
	if opts.OnEntryIndexed != nil && n > 0 {
		opts.OnEntryIndexed(n)
	}

	return &archiveReader{
		src:         src,
		zr:          zr,
		entries:     entries,
		dataOffsets: dataOffsets,
		archName:    opts.Name,
		pwdProv:     opts.Password,
		isSFX:       isSFX,
		volCount:    volCount,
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
	case MethodDeflate64:
		return "Deflate64"
	case MethodBZip2:
		return "BZip2"
	case MethodLZMA:
		return "LZMA"
	case MethodZstd, MethodZstdLegacy:
		return "Zstd"
	case MethodXZ:
		return "XZ"
	case MethodPPMd:
		return "PPMd"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

type archiveReader struct {
	src         io.ReaderAt
	zr          *kpzip.Reader
	entries     []vfs.Entry
	dataOffsets []int64
	archName    string
	pwdProv     vfs.PasswordProvider
	isSFX       bool
	volCount    int
	pwdMu       sync.Mutex
	cachedPwd   []byte
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	vc := max(r.volCount, 1)
	return vfs.ReaderCaps{
		FormatID:        "zip",
		Topology:        vfs.TopologyRandomAccess,
		HeaderEncrypted: false,
		IsMultiVolume:   vc > 1,
		IsSFX:           r.isSFX,
		VolumeCount:     vc,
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

	if entry.IsSymlink() {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	return r.openZipFileStream(ctx, zf)
}

func (r *archiveReader) openZipFileStream(ctx context.Context, zf *kpzip.File) (io.ReadCloser, error) {
	isWinZipAES := zf.Method == MethodWinZipAES
	isLegacyCrypt := !isWinZipAES && (zf.Flags&flagEncrypted != 0)
	if !isWinZipAES && !isLegacyCrypt {
		if zf.Method == MethodPPMd {
			raw, err := zf.OpenRaw()
			if err != nil {
				return nil, err
			}
			decomp := newZipPPMdReader(raw, int64(zf.UncompressedSize64))
			return &crc32VerifyCloser{
				rc:       decomp,
				hash:     crc32.NewIEEE(),
				expected: zf.CRC32,
			}, nil
		}
		return zf.Open()
	}

	for attempt := 1; attempt <= 32; attempt++ {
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
		if e.IsDir() || e.IsSymlink() {
			if err := sink.ConsumeEntry(ctx, &e, nil); err != nil {
				return err
			}
			continue
		}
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
	lvl := opts.Level
	if lvl < flate.HuffmanOnly || lvl > flate.BestCompression {
		lvl = flate.DefaultCompression
	}
	encWorkers := opts.Concurrency
	if encWorkers <= 0 {
		encWorkers = max(runtime.GOMAXPROCS(0), 1)
	}

	method := MethodDeflate
	switch strings.ToLower(strings.TrimSpace(opts.CodecID)) {
	case "zstd":
		method = MethodZstd
	case "bzip2", "bz2":
		method = MethodBZip2
	case "lzma":
		method = MethodLZMA
	case "xz":
		method = MethodXZ
	case "store", "copy", "none":
		method = MethodStore
	default:
		if opts.Level == 0 {
			method = MethodStore
		}
	}

	zw := newZipStreamWriter(w, lvl, encWorkers)
	return &archiveWriter{
		zw:     zw,
		opts:   opts,
		method: method,
		level:  lvl,
		pwd:    bytes.Clone(opts.Password),
	}, nil
}

type archiveWriter struct {
	zw     *zipStreamWriter
	opts   vfs.WriteOptions
	method uint16
	level  int
	pwd    []byte
}

func (w *archiveWriter) SetComment(comment string) error {
	return w.zw.SetComment(comment)
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	cleanPath := strings.TrimPrefix(hdr.Path, "/")
	if strings.IndexByte(cleanPath, '\\') >= 0 {
		cleanPath = strings.TrimPrefix(strings.ReplaceAll(cleanPath, "\\", "/"), "/")
	}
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
	if w.opts.Encryption == vfs.EncryptZipCrypto && len(w.pwd) > 0 {
		return CreateLegacyZipCrypto(w.zw, fh, w.pwd, w.level)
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

type compressedBatchSlot struct {
	item         vfs.BatchItem
	canRaw       bool
	rawLen       uint64
	crc          uint32
	method       uint16
	actualMethod uint16
	encryptedAES bool
	encryptedZC  bool
	compData     []byte
	pooledBuf    *[]byte
	poolBucket   int
	pooledComp   *bytes.Buffer
	budget       int64
	err          error
}

func (s *compressedBatchSlot) release() {
	if s.pooledBuf != nil {
		releaseZipBatchSlab(s.pooledBuf, s.poolBucket)
		s.pooledBuf = nil
	}
	if s.pooledComp != nil {
		s.pooledComp.Reset()
		zipCompBufPool.Put(s.pooledComp)
		s.pooledComp = nil
	}
	s.compData = nil
}

var (
	zipBatchSlabPools [27]sync.Pool // bucket k holds *[]byte of capacity 1<<k (min 64 B, max 64 MiB)
	zipCompBufPool    = sync.Pool{
		New: func() any { return new(bytes.Buffer) },
	}
)

func acquireZipBatchSlab(need int) (*[]byte, int) {
	if need <= 64 {
		need = 64
	}
	b := bits.Len(uint(need - 1))
	if b < 6 {
		b = 6
	}
	if b < len(zipBatchSlabPools) {
		if ptr, _ := zipBatchSlabPools[b].Get().(*[]byte); ptr != nil && cap(*ptr) >= need {
			return ptr, b
		}
		buf := make([]byte, 1<<b)
		return &buf, b
	}
	buf := make([]byte, need)
	return &buf, -1
}

func releaseZipBatchSlab(ptr *[]byte, bucket int) {
	if ptr == nil || bucket < 0 || bucket >= len(zipBatchSlabPools) {
		return
	}
	zipBatchSlabPools[bucket].Put(ptr)
}

func readPooledUpTo(r io.Reader, sizeHint int64, maxBytes int) ([]byte, *[]byte, int, bool, error) {
	initial := 64
	if sizeHint > 0 {
		if sizeHint >= int64(maxBytes) {
			initial = maxBytes + 1
		} else {
			initial = max(int(sizeHint)+1, 64)
		}
	}
	ptr, bucket := acquireZipBatchSlab(initial)
	buf := (*ptr)[:cap(*ptr)]
	n := 0
	for {
		if n == len(buf) {
			if n > maxBytes {
				releaseZipBatchSlab(ptr, bucket)
				return nil, nil, 0, true, nil
			}
			nextCap := min(len(buf)*2, maxBytes+1)
			if nextCap <= len(buf) {
				nextCap = len(buf) + 1
			}
			newPtr, newBucket := acquireZipBatchSlab(nextCap)
			newBuf := (*newPtr)[:cap(*newPtr)]
			copy(newBuf[:n], buf[:n])
			releaseZipBatchSlab(ptr, bucket)
			ptr, bucket, buf = newPtr, newBucket, newBuf
		}
		nr, err := r.Read(buf[n:])
		n += nr
		if n > maxBytes {
			releaseZipBatchSlab(ptr, bucket)
			return nil, nil, 0, true, nil
		}
		if err == io.EOF {
			return buf[:n], ptr, bucket, false, nil
		}
		if err != nil {
			releaseZipBatchSlab(ptr, bucket)
			return nil, nil, 0, false, err
		}
	}
}

type zipMemBudget struct {
	cond *sync.Cond
	used int64
}

func newZipMemBudget() *zipMemBudget {
	return &zipMemBudget{cond: sync.NewCond(&sync.Mutex{})}
}

func (b *zipMemBudget) acquire(ctx context.Context, need int64) bool {
	if need <= 0 {
		return true
	}
	b.cond.L.Lock()
	defer b.cond.L.Unlock()
	for b.used > 0 && b.used+need > maxParallelZipMem {
		if ctx.Err() != nil {
			return false
		}
		b.cond.Wait()
	}
	if ctx.Err() != nil {
		return false
	}
	b.used += need
	return true
}

func (b *zipMemBudget) release(n int64) {
	if n <= 0 {
		return
	}
	b.cond.L.Lock()
	b.used = max(b.used-n, 0)
	b.cond.Broadcast()
	b.cond.L.Unlock()
}

// CopyEntryRaw copies an unchanged or renamed entry directly from a compatible ZIP ArchiveReader
// without decompressing, recompressing, or re-encrypting its payload bytes.
func (w *archiveWriter) CopyEntryRaw(
	ctx context.Context,
	src vfs.ArchiveReader,
	srcID vfs.EntryID,
	newHdr vfs.EntryHeader,
) (bool, int64, error) {
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	srcZip, ok := src.(*archiveReader)
	if !ok || int(srcID) >= len(srcZip.zr.File) {
		return false, 0, nil
	}
	zf := srcZip.zr.File[srcID]
	srcEnt := &srcZip.entries[srcID]

	cleanPath := strings.TrimPrefix(newHdr.Path, "/")
	if strings.IndexByte(cleanPath, '\\') >= 0 {
		cleanPath = strings.TrimPrefix(strings.ReplaceAll(cleanPath, "\\", "/"), "/")
	}
	isDir := srcEnt.IsDir() || newHdr.Mode.IsDir() || strings.HasSuffix(zf.Name, "/")
	if isDir && !strings.HasSuffix(cleanPath, "/") {
		cleanPath += "/"
	}

	flags := zf.Flags
	if zf.Name != cleanPath && requiresUTF8Flag(cleanPath) {
		flags |= flagUTF8
	}
	creatorVer := zf.CreatorVersion
	extAttrs := zf.ExternalAttrs
	if newHdr.Mode != 0 && srcEnt.Mode != newHdr.Mode {
		var tmp kpzip.FileHeader
		tmp.CreatorVersion = creatorVer
		tmp.SetMode(newHdr.Mode)
		creatorVer = tmp.CreatorVersion
		extAttrs = tmp.ExternalAttrs
	}

	dataOff := int64(-1)
	if int(srcID) < len(srcZip.dataOffsets) {
		dataOff = srcZip.dataOffsets[srcID]
	}
	if err := w.zw.copyRawFromReader(zf, cleanPath, isDir, creatorVer, flags, extAttrs, srcZip.src, dataOff); err != nil {
		return false, 0, err
	}
	return true, int64(zf.UncompressedSize64), nil
}

// WriteBatch compresses and optionally AES-256 encrypts regular files (<= 48 MiB) concurrently
// across GOMAXPROCS workers under a bounded memory budget and commits them in deterministic order via CreateRaw.
func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	workers := max(runtime.GOMAXPROCS(0), 1)
	if w.opts.Concurrency > 0 {
		workers = w.opts.Concurrency
	}

	type indexedTask struct {
		item   vfs.BatchItem
		budget int64
		resCh  chan compressedBatchSlot
	}

	window := max(workers*2, 4)
	taskCh := make(chan indexedTask, window)
	orderedResults := make(chan (<-chan compressedBatchSlot), window)
	memBudget := newZipMemBudget()

	runCtx, cancel := context.WithCancel(ctx)
	stopWake := context.AfterFunc(runCtx, func() {
		memBudget.cond.L.Lock()
		memBudget.cond.Broadcast()
		memBudget.cond.L.Unlock()
	})
	defer func() {
		cancel()
		stopWake()
	}()

	go func() {
		defer close(taskCh)
		defer close(orderedResults)
		for it := range items {
			var budget int64
			if it.Header.Mode.IsRegular() && it.Open != nil && it.Header.UncompressedSize >= 0 && it.Header.UncompressedSize <= parallelRawMaxBytes {
				budget = max(it.Header.UncompressedSize*2, 64<<10)
				if !memBudget.acquire(runCtx, budget) {
					return
				}
			}
			resCh := make(chan compressedBatchSlot, 1)
			select {
			case <-runCtx.Done():
				memBudget.release(budget)
				return
			case taskCh <- indexedTask{item: it, budget: budget, resCh: resCh}:
			}
			select {
			case <-runCtx.Done():
				return
			case orderedResults <- resCh:
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for task := range taskCh {
				if runCtx.Err() != nil {
					memBudget.release(task.budget)
					close(task.resCh)
					continue
				}
				slot := w.compressBatchItem(runCtx, task.item)
				slot.budget = task.budget
				task.resCh <- slot
			}
		}()
	}

	var commitErr error
	for resCh := range orderedResults {
		var slot compressedBatchSlot
		var got bool
		select {
		case <-runCtx.Done():
			commitErr = runCtx.Err()
		case slot, got = <-resCh:
		}
		if !got {
			if commitErr == nil {
				commitErr = runCtx.Err()
			}
			break
		}
		if commitErr != nil {
			slot.release()
			memBudget.release(slot.budget)
			break
		}
		if slot.err != nil {
			slot.release()
			memBudget.release(slot.budget)
			commitErr = slot.err
			cancel()
			memBudget.cond.L.Lock()
			memBudget.cond.Broadcast()
			memBudget.cond.L.Unlock()
			break
		}
		if slot.canRaw {
			err := w.commitRawSlot(&slot, onBytes)
			slot.release()
			memBudget.release(slot.budget)
			if err != nil {
				commitErr = err
				cancel()
				memBudget.cond.L.Lock()
				memBudget.cond.Broadcast()
				memBudget.cond.L.Unlock()
				break
			}
			continue
		}
		slot.release()
		memBudget.release(slot.budget)
		if err := w.commitStreamingSlot(runCtx, slot.item, onBytes); err != nil {
			commitErr = err
			cancel()
			memBudget.cond.L.Lock()
			memBudget.cond.Broadcast()
			memBudget.cond.L.Unlock()
			break
		}
	}

	cancel()
	memBudget.cond.L.Lock()
	memBudget.cond.Broadcast()
	memBudget.cond.L.Unlock()
	wg.Wait()
	return commitErr
}

func (w *archiveWriter) compressBatchItem(ctx context.Context, it vfs.BatchItem) compressedBatchSlot {
	hdr := it.Header
	if !hdr.Mode.IsRegular() || it.Open == nil || hdr.UncompressedSize < 0 || hdr.UncompressedSize > parallelRawMaxBytes {
		return compressedBatchSlot{item: it, canRaw: false}
	}

	rc, err := it.Open(ctx)
	if err != nil {
		return compressedBatchSlot{item: it, err: err}
	}
	rawBytes, rawPtr, rawBucket, tooLarge, rErr := readPooledUpTo(rc, hdr.UncompressedSize, parallelRawMaxBytes)
	_ = rc.Close()
	if rErr != nil {
		return compressedBatchSlot{item: it, err: rErr}
	}
	if tooLarge {
		return compressedBatchSlot{item: it, canRaw: false}
	}

	wantAES := w.opts.Encryption == vfs.EncryptAES256 && len(w.pwd) > 0
	wantZC := w.opts.Encryption == vfs.EncryptZipCrypto && len(w.pwd) > 0
	var crc uint32
	if !wantAES {
		crc = crc32.ChecksumIEEE(rawBytes)
	}
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	chosenMethod := w.method
	if hdr.ForceStore || vfs.IsIncompressibleExt(cleanPath) || len(rawBytes) == 0 {
		chosenMethod = MethodStore
	}

	var payload []byte
	var compBuf *bytes.Buffer
	actualMethod := chosenMethod
	usedCompBuf := false

	if chosenMethod == MethodStore {
		payload = rawBytes
	} else {
		compBuf = zipCompBufPool.Get().(*bytes.Buffer)
		compBuf.Reset()
		compBuf.Grow(max(len(rawBytes)/2, 64))

		switch chosenMethod {
		case MethodZstd:
			enc, err := getZipZstdBlockEncoder(w.level)
			if err != nil {
				compBuf.Reset()
				zipCompBufPool.Put(compBuf)
				releaseZipBatchSlab(rawPtr, rawBucket)
				return compressedBatchSlot{item: it, err: err}
			}
			encoded := enc.EncodeAll(rawBytes, compBuf.AvailableBuffer())
			_, _ = compBuf.Write(encoded)

		case MethodBZip2, MethodLZMA, MethodXZ:
			cw, err := newZipCodecWriter(compBuf, chosenMethod, w.level, 1)
			if err != nil {
				compBuf.Reset()
				zipCompBufPool.Put(compBuf)
				releaseZipBatchSlab(rawPtr, rawBucket)
				return compressedBatchSlot{item: it, err: err}
			}
			if _, wErr := cw.Write(rawBytes); wErr != nil {
				_ = cw.Close()
				compBuf.Reset()
				zipCompBufPool.Put(compBuf)
				releaseZipBatchSlab(rawPtr, rawBucket)
				return compressedBatchSlot{item: it, err: wErr}
			}
			if cErr := cw.Close(); cErr != nil {
				compBuf.Reset()
				zipCompBufPool.Put(compBuf)
				releaseZipBatchSlab(rawPtr, rawBucket)
				return compressedBatchSlot{item: it, err: cErr}
			}

		default:
			fw, idx, err := acquireFlateWriter(compBuf, w.level)
			if err != nil {
				compBuf.Reset()
				zipCompBufPool.Put(compBuf)
				releaseZipBatchSlab(rawPtr, rawBucket)
				return compressedBatchSlot{item: it, err: err}
			}
			_, wErr := fw.Write(rawBytes)
			cErr := fw.Close()
			releaseFlateWriter(fw, idx)
			if wErr != nil {
				compBuf.Reset()
				zipCompBufPool.Put(compBuf)
				releaseZipBatchSlab(rawPtr, rawBucket)
				return compressedBatchSlot{item: it, err: wErr}
			}
			if cErr != nil {
				compBuf.Reset()
				zipCompBufPool.Put(compBuf)
				releaseZipBatchSlab(rawPtr, rawBucket)
				return compressedBatchSlot{item: it, err: cErr}
			}
		}

		// If compressed payload is not smaller than raw, store uncompressed automatically.
		if compBuf.Len() >= len(rawBytes) {
			actualMethod = MethodStore
			payload = rawBytes
		} else {
			payload = compBuf.Bytes()
			usedCompBuf = true
		}
	}

	if wantAES {
		encLen := 16 + pwvLen + len(payload) + hmacTagLen
		encPtr, encBucket := acquireZipBatchSlab(encLen)
		encBlob, encErr := encryptWinZipAESPayloadInto((*encPtr)[:0], payload, w.pwd, AES256)
		releaseZipBatchSlab(rawPtr, rawBucket)
		if compBuf != nil {
			compBuf.Reset()
			zipCompBufPool.Put(compBuf)
		}
		if encErr != nil {
			releaseZipBatchSlab(encPtr, encBucket)
			return compressedBatchSlot{item: it, err: encErr}
		}
		return compressedBatchSlot{
			item:         it,
			canRaw:       true,
			rawLen:       uint64(len(rawBytes)),
			crc:          0,
			method:       MethodWinZipAES,
			actualMethod: actualMethod,
			encryptedAES: true,
			compData:     encBlob,
			pooledBuf:    encPtr,
			poolBucket:   encBucket,
		}
	}

	if wantZC {
		encBlob, encErr := encryptZipCryptoPayload(payload, crc, w.pwd)
		releaseZipBatchSlab(rawPtr, rawBucket)
		if compBuf != nil {
			compBuf.Reset()
			zipCompBufPool.Put(compBuf)
		}
		if encErr != nil {
			return compressedBatchSlot{item: it, err: encErr}
		}
		return compressedBatchSlot{
			item:        it,
			canRaw:      true,
			rawLen:      uint64(len(rawBytes)),
			crc:         crc,
			method:      actualMethod,
			encryptedZC: true,
			compData:    encBlob,
		}
	}

	if usedCompBuf {
		releaseZipBatchSlab(rawPtr, rawBucket)
		return compressedBatchSlot{
			item:       it,
			canRaw:     true,
			rawLen:     uint64(len(rawBytes)),
			crc:        crc,
			method:     actualMethod,
			compData:   payload,
			pooledComp: compBuf,
		}
	}

	if compBuf != nil {
		compBuf.Reset()
		zipCompBufPool.Put(compBuf)
	}
	return compressedBatchSlot{
		item:       it,
		canRaw:     true,
		rawLen:     uint64(len(rawBytes)),
		crc:        crc,
		method:     actualMethod,
		compData:   payload,
		pooledBuf:  rawPtr,
		poolBucket: rawBucket,
	}
}

func (w *archiveWriter) commitRawSlot(slot *compressedBatchSlot, onBytes func(rawDelta, compDelta int64)) error {
	hdr := slot.item.Header
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(hdr.Path, "\\", "/"), "/")
	fh := &kpzip.FileHeader{
		Name:               cleanPath,
		Modified:           hdr.ModTime,
		Method:             slot.method,
		CRC32:              slot.crc,
		CompressedSize64:   uint64(len(slot.compData)),
		UncompressedSize64: slot.rawLen,
	}
	if hdr.Mode != 0 {
		fh.SetMode(hdr.Mode)
	}
	if slot.encryptedAES {
		prepareRawAESHeader(fh, WinZipExtra{
			Version:      AE2,
			Strength:     AES256,
			ActualMethod: slot.actualMethod,
		}, false)
	} else {
		if !hdr.ModTime.IsZero() {
			fh.SetModTime(hdr.ModTime)
		}
		if requiresUTF8Flag(cleanPath) {
			fh.Flags |= flagUTF8
		}
		if slot.encryptedZC {
			fh.Flags |= flagEncrypted
		}
	}
	rw, err := w.zw.CreateRaw(fh)
	if err != nil {
		return err
	}
	if len(slot.compData) > 0 {
		if _, err := rw.Write(slot.compData); err != nil {
			return err
		}
	}
	if onBytes != nil {
		onBytes(int64(slot.rawLen), int64(len(slot.compData)))
	}
	return nil
}

func (w *archiveWriter) commitStreamingSlot(ctx context.Context, it vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	ew, err := w.CreateEntry(ctx, it.Header)
	if err != nil {
		return err
	}
	var rawN int64
	if it.Header.Mode.IsRegular() && it.Open != nil {
		rc, oErr := it.Open(ctx)
		if oErr != nil {
			_ = ew.Close()
			return oErr
		}
		buf := vfs.GetLargeBuf()
		n, cpErr := io.CopyBuffer(ew, rc, buf)
		vfs.PutLargeBuf(buf)
		_ = rc.Close()
		rawN = n
		if cpErr != nil {
			_ = ew.Close()
			return cpErr
		}
	}
	if err := ew.Close(); err != nil {
		return err
	}
	if onBytes != nil {
		onBytes(rawN, 0)
	}
	return nil
}
