// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/andybalholm/brotli"
	dsbz2 "github.com/dsnet/compress/bzip2"
	kpflate "github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/zstd"
	pierrelz4 "github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/lzmafast"
	"github.com/scriptk1d/packvector/pkg/vfs"
	"github.com/ulikunitz/xz/lzma"
)

const (
	szIDEnd = byte(iota)
	szIDHeader
	szIDArchiveProperties
	szIDAdditionalStreamsInfo
	szIDMainStreamsInfo
	szIDFilesInfo
	szIDPackInfo
	szIDUnpackInfo
	szIDSubStreamsInfo
	szIDSize
	szIDCRC
	szIDFolder
	szIDCodersUnpackSize
	szIDNumUnpackStream
	szIDEmptyStream
	szIDEmptyFile
	szIDAnti
	szIDName
	szIDCTime
	szIDATime
	szIDMTime
	szIDWinAttributes
	szIDComment
	szIDEncodedHeader
)

const (
	szDefaultCycles         = 19
	szSaltLen               = 8
	szIVLen                 = 16
	szHybridMemLimit        = 16 << 20
	szUnixMask              = 0o777
	szSIFLNK         uint32 = 0xa000
	szSIFREG         uint32 = 0x8000
	szSIFDIR         uint32 = 0x4000
	szMSDOSDir       uint32 = 0x10
	szMSDOSArchive   uint32 = 0x20
	szMSDOSReadOnly  uint32 = 0x01
)

var (
	coderCopy    = []byte{0x00}
	coderLZMA    = []byte{0x03, 0x01, 0x01}
	coderLZMA2   = []byte{0x21}
	coderDeflate = []byte{0x04, 0x01, 0x08}
	coderBZip2   = []byte{0x04, 0x02, 0x02}
	coderZstd    = []byte{0x04, 0xf7, 0x11, 0x01}
	coderBrotli  = []byte{0x04, 0xf7, 0x11, 0x02}
	coderLZ4     = []byte{0x04, 0xf7, 0x11, 0x04}
	coder7zAES   = []byte{0x06, 0xf1, 0x07, 0x01}
)

type szBindPair struct {
	in  uint64
	out uint64
}

type szCoderMeta struct {
	id          []byte
	properties  []byte
	unpackSize  uint64
	inStreams   uint64
	outStreams  uint64
	unpackSizes []uint64
}

type szFolderMeta struct {
	coders        []szCoderMeta
	packSize      uint64
	packSizes     []uint64
	bindPairs     []szBindPair
	packedIndices []uint64
	unpackCRC     uint32
	hasCRC        bool
	subStreams    []szSubStreamMeta
}

type szSubStreamMeta struct {
	unpackSize uint64
	crc        uint32
}

type szFileRecord struct {
	header        vfs.EntryHeader
	cleanPath     string
	isDir         bool
	isEmptyStream bool
	isEmptyFile   bool
	crc           uint32
	size          uint64
}

type szCountWriter struct {
	w io.Writer
	n uint64
}

func (c *szCountWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += uint64(n)
	return n, err
}

type szAESWriter struct {
	dst        io.Writer
	block      cipher.BlockMode
	pending    [aes.BlockSize]byte
	pendingLen int
	rawLen     uint64
	outLen     uint64
	closed     bool
}

func newSZAESWriter(dst io.Writer, key, iv []byte) (*szAESWriter, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &szAESWriter{
		dst:   dst,
		block: cipher.NewCBCEncrypter(blk, iv),
	}, nil
}

func (a *szAESWriter) Write(p []byte) (int, error) {
	if a.closed {
		return 0, errors.New("sevenz: write to closed AES stream")
	}
	a.rawLen += uint64(len(p))
	orig := p
	if a.pendingLen > 0 {
		take := min(aes.BlockSize-a.pendingLen, len(p))
		copy(a.pending[a.pendingLen:], p[:take])
		a.pendingLen += take
		p = p[take:]
		if a.pendingLen == aes.BlockSize {
			var enc [aes.BlockSize]byte
			a.block.CryptBlocks(enc[:], a.pending[:])
			if _, err := a.dst.Write(enc[:]); err != nil {
				return 0, err
			}
			a.outLen += aes.BlockSize
			a.pendingLen = 0
		}
	}
	if len(p) >= aes.BlockSize {
		fullLen := (len(p) / aes.BlockSize) * aes.BlockSize
		encBuf := make([]byte, fullLen)
		a.block.CryptBlocks(encBuf, p[:fullLen])
		if _, err := a.dst.Write(encBuf); err != nil {
			return 0, err
		}
		a.outLen += uint64(fullLen)
		p = p[fullLen:]
	}
	if len(p) > 0 {
		copy(a.pending[:], p)
		a.pendingLen = len(p)
	}
	return len(orig), nil
}

func (a *szAESWriter) Close() error {
	if a.closed {
		return nil
	}
	a.closed = true
	if a.pendingLen > 0 {
		clear(a.pending[a.pendingLen:])
		var enc [aes.BlockSize]byte
		a.block.CryptBlocks(enc[:], a.pending[:])
		if _, err := a.dst.Write(enc[:]); err != nil {
			return err
		}
		a.outLen += aes.BlockSize
		a.pendingLen = 0
	}
	return nil
}

type szStripHeaderWriter struct {
	dst    io.Writer
	buf    [13]byte
	hdrLen int
	props  [5]byte
}

func (s *szStripHeaderWriter) Write(p []byte) (int, error) {
	total := len(p)
	if s.hdrLen < len(s.buf) {
		need := min(len(s.buf)-s.hdrLen, len(p))
		copy(s.buf[s.hdrLen:], p[:need])
		s.hdrLen += need
		p = p[need:]
		if s.hdrLen == len(s.buf) {
			copy(s.props[:], s.buf[:5])
		}
	}
	if len(p) > 0 {
		if _, err := s.dst.Write(p); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// szHybridSpool stores packed data in memory up to szHybridMemLimit before spilling seamlessly to disk.
type szHybridSpool struct {
	memBuf  bytes.Buffer
	tmpFile *os.File
	spilled bool
	size    uint64
}

func (s *szHybridSpool) Write(p []byte) (int, error) {
	if !s.spilled && s.memBuf.Len()+len(p) > szHybridMemLimit {
		f, err := os.CreateTemp("", "packvector-7z-*.spool")
		if err != nil {
			return 0, err
		}
		if s.memBuf.Len() > 0 {
			if _, err := io.Copy(f, &s.memBuf); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			s.memBuf.Reset()
		}
		s.tmpFile = f
		s.spilled = true
	}
	var (
		n   int
		err error
	)
	if s.spilled {
		n, err = s.tmpFile.Write(p)
	} else {
		n, err = s.memBuf.Write(p)
	}
	s.size += uint64(n)
	return n, err
}

func (s *szHybridSpool) copyTo(dst io.Writer) error {
	if !s.spilled {
		_, err := io.Copy(dst, &s.memBuf)
		return err
	}
	if _, err := s.tmpFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(dst, s.tmpFile)
	return err
}

func (s *szHybridSpool) cleanup() {
	s.memBuf.Reset()
	if s.tmpFile != nil {
		name := s.tmpFile.Name()
		_ = s.tmpFile.Close()
		_ = os.Remove(name)
		s.tmpFile = nil
	}
}

type archiveWriter struct {
	ctx            context.Context
	rawOut         io.Writer
	seekOut        io.WriteSeeker
	seekBaseOffset int64
	spool          *szHybridSpool
	dataSink       io.Writer

	opts       vfs.WriteOptions
	codecID    string
	filterMode string
	level      int
	workers    int
	dictCap    int
	dictCode   byte
	encrypt    bool
	encHdrs    bool
	solid      bool
	aesKey     []byte
	aesSalt    []byte

	mu             sync.Mutex
	closed         bool
	files          []szFileRecord
	folders        []szFolderMeta
	totalPackBytes uint64

	// Persistent state when opts.Solid == true.
	solidActive       bool
	solidFilterKind   string
	solidPackCnt      *szCountWriter
	solidAES          *szAESWriter
	solidAESProps     []byte
	solidCompWriter   io.WriteCloser
	solidFilterWriter io.WriteCloser
	solidCoderMeta    []szCoderMeta
	solidFolderCRC    hash.Hash32
	solidRawBytes     uint64
	solidCompStrip    *szStripHeaderWriter
	solidCompRaw      *szCountWriter
	solidSubStreams   []szSubStreamMeta
}

func newArchiveWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (*archiveWriter, error) {
	if w == nil {
		return nil, errors.New("sevenz: output writer is nil")
	}
	codecID := strings.ToLower(strings.TrimSpace(opts.CodecID))
	if opts.Level == 0 && codecID == "" {
		codecID = "store"
	}
	if codecID == "" {
		codecID = "lzma2"
	}
	if codecID == "copy" || codecID == "none" {
		codecID = "store"
	}
	if err := validateSevenZipWriteCodec(codecID); err != nil {
		return nil, err
	}
	filterMode, err := normalizeSevenZipFilter(opts.Filter)
	if err != nil {
		return nil, err
	}

	lvl := opts.Level
	if lvl < 0 {
		lvl = 5
	}
	if lvl > 9 {
		lvl = 9
	}
	if lvl == 0 && opts.CodecID == "" {
		codecID = "store"
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	dictCap, dictCode := selectLZMA2DictCap(lvl, opts.SizeHint)

	encrypt := opts.Encryption == vfs.EncryptAES256 && len(opts.Password) > 0
	if opts.Encryption == vfs.EncryptZipCrypto {
		return nil, fmt.Errorf("sevenz: legacy ZipCrypto is unsupported for 7z (use AES-256)")
	}
	if opts.Encryption == vfs.EncryptAES256 && len(opts.Password) == 0 {
		return nil, fmt.Errorf("sevenz: AES-256 encryption requires a non-empty password")
	}
	encHdrs := encrypt && opts.EncryptHeaders

	var aesKey, aesSalt []byte
	if encrypt {
		salt := make([]byte, szSaltLen)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return nil, fmt.Errorf("sevenz: generate AES salt: %w", err)
		}
		aesSalt = salt
		aesKey = derive7zAESKey(opts.Password, szDefaultCycles, salt)
	}

	aw := &archiveWriter{
		ctx:        ctx,
		rawOut:     w,
		opts:       opts,
		codecID:    codecID,
		filterMode: filterMode,
		level:      lvl,
		workers:    workers,
		dictCap:    dictCap,
		dictCode:   dictCode,
		encrypt:    encrypt,
		encHdrs:    encHdrs,
		solid:      opts.Solid,
		aesKey:     aesKey,
		aesSalt:    aesSalt,
	}

	if ws, ok := w.(io.WriteSeeker); ok {
		base, err := ws.Seek(0, io.SeekCurrent)
		if err == nil {
			var placeholder [32]byte
			if _, wErr := ws.Write(placeholder[:]); wErr != nil {
				return nil, wErr
			}
			aw.seekOut = ws
			aw.seekBaseOffset = base
			aw.dataSink = ws
			return aw, nil
		}
	}

	aw.spool = &szHybridSpool{}
	aw.dataSink = aw.spool
	return aw, nil
}

func validateSevenZipWriteCodec(codecID string) error {
	switch codecID {
	case "lzma2", "lzma", "zstd", "bzip2", "deflate", "brotli", "lz4", "store":
		return nil
	default:
		return fmt.Errorf("%w: unsupported 7z write codec %q", vfs.ErrUnsupportedFormat, codecID)
	}
}

func selectLZMA2DictCap(level int, sizeHint int64) (int, byte) {
	var target int64
	switch {
	case level <= 2:
		target = 256 << 10
	case level <= 4:
		target = 1 << 20
	case level <= 6:
		target = 4 << 20
	case level == 7:
		target = 16 << 20
	case level == 8:
		target = 32 << 20
	default:
		target = 64 << 20
	}
	if sizeHint > 0 && sizeHint < target {
		// Clamp dictionary capacity to data scale (minimum 64 KiB) to avoid wasting RAM on small packs.
		target = max(sizeHint, 64<<10)
	}
	if target < 64<<10 {
		target = 64 << 10
	}
	code := lzma.EncodeDictCap(target)
	actual, err := lzma.DecodeDictCap(code)
	if err != nil || actual < lzma.MinDictCap {
		code = lzma.EncodeDictCap(64 << 10)
		actual, _ = lzma.DecodeDictCap(code)
	}
	return int(actual), code
}

func derive7zAESKey(password []byte, cycles int, salt []byte) []byte {
	utf16Bytes := utf16EncodeLE(string(password))
	buf := make([]byte, len(salt)+len(utf16Bytes))
	copy(buf, salt)
	copy(buf[len(salt):], utf16Bytes)
	clear(utf16Bytes)
	defer clear(buf)

	key := make([]byte, sha256.Size)
	if cycles == 0x3f {
		copy(key, buf)
		return key
	}
	h := sha256.New()
	rounds := uint64(1) << uint(cycles)
	stride := len(buf) + 8
	const targetChunk = 8192
	batch := targetChunk / stride
	if batch < 1 {
		batch = 1
	}
	if uint64(batch) > rounds {
		batch = int(rounds)
	}
	chunk := make([]byte, batch*stride)
	defer clear(chunk)
	for k := range batch {
		copy(chunk[k*stride:], buf)
	}
	bufLen := len(buf)
	for i := uint64(0); i < rounds; {
		n := uint64(batch)
		if rem := rounds - i; rem < n {
			n = rem
		}
		off := bufLen
		for k := range n {
			binary.LittleEndian.PutUint64(chunk[off:], i+k)
			off += stride
		}
		_, _ = h.Write(chunk[:int(n)*stride])
		i += n
	}
	copy(key, h.Sum(nil))
	return key
}

func make7zAESProps(cycles int, salt, iv []byte) []byte {
	props := make([]byte, 2+len(salt)+len(iv))
	props[0] = 0xc0 | byte(cycles&0x3f)
	props[1] = byte(((len(salt) - 1) << 4) | ((len(iv) - 1) & 0x0f))
	copy(props[2:], salt)
	copy(props[2+len(salt):], iv)
	return props
}

func (aw *archiveWriter) SetComment(_ string) error {
	return nil
}

func (aw *archiveWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	fk := ""
	if aw.codecID != "store" && aw.filterMode != FilterNone && aw.filterMode != FilterAuto {
		fk = aw.filterMode
	}
	return aw.createEntryWithFilter(ctx, hdr, fk)
}

func (aw *archiveWriter) createEntryWithFilter(ctx context.Context, hdr vfs.EntryHeader, entryFilter string) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	aw.mu.Lock()
	if aw.closed {
		aw.mu.Unlock()
		return nil, errors.New("sevenz: writer is closed")
	}
	aw.mu.Unlock()

	cleanPath := cleanSevenZipEntryPath(hdr.Path, hdr.Mode.IsDir())
	if cleanPath == "" {
		return noopEntryWriter{}, nil
	}

	if hdr.Mode.IsDir() {
		aw.mu.Lock()
		aw.files = append(aw.files, szFileRecord{
			header:        hdr,
			cleanPath:     strings.TrimSuffix(cleanPath, "/"),
			isDir:         true,
			isEmptyStream: true,
			isEmptyFile:   false,
		})
		aw.mu.Unlock()
		return noopEntryWriter{}, nil
	}

	return &szEntryWriter{
		aw:          aw,
		ctx:         ctx,
		hdr:         hdr,
		cleanPath:   cleanPath,
		entryFilter: entryFilter,
		crc:         crc32.NewIEEE(),
	}, nil
}

func (aw *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	// Solid streams pack entries consecutively into one shared compression dictionary,
	// whereas non-solid archives compress each entry folder independently across CPU cores.
	if aw.solid {
		return aw.writeBatchSequential(ctx, items, onBytes)
	}

	type indexedBatch struct {
		idx  int
		item vfs.BatchItem
	}
	type packedFolderResult struct {
		idx         int
		rec         szFileRecord
		folder      *szFolderMeta
		packedBytes []byte
		spoolFile   *os.File
		err         error
	}

	var all []vfs.BatchItem
	for it := range items {
		all = append(all, it)
	}
	if len(all) == 0 {
		return nil
	}

	workers := aw.workers
	if workers <= 0 {
		workers = 1
	}
	if workers > len(all) {
		workers = len(all)
	}

	jobsCh := make(chan indexedBatch, min(len(all), 128))
	results := make([]packedFolderResult, len(all))
	var wg sync.WaitGroup
	var onBytesMu sync.Mutex

	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for jb := range jobsCh {
				if workerCtx.Err() != nil {
					results[jb.idx] = packedFolderResult{idx: jb.idx, err: workerCtx.Err()}
					continue
				}
				res := aw.encodeSingleBatchEntry(workerCtx, jb.idx, jb.item)
				results[jb.idx] = res
				if res.err != nil {
					cancel()
					continue
				}
				if onBytes != nil {
					var compDelta int64
					if res.folder != nil {
						compDelta = int64(res.folder.packSize)
					}
					onBytesMu.Lock()
					onBytes(int64(res.rec.size), compDelta)
					onBytesMu.Unlock()
				}
			}
		}()
	}

	go func() {
		defer close(jobsCh)
		for i, it := range all {
			select {
			case <-workerCtx.Done():
				return
			case jobsCh <- indexedBatch{idx: i, item: it}:
			}
		}
	}()
	wg.Wait()

	var firstErr error
	for _, res := range results {
		if res.err != nil && firstErr == nil {
			firstErr = res.err
		}
	}
	if firstErr != nil {
		for _, res := range results {
			if res.spoolFile != nil {
				name := res.spoolFile.Name()
				_ = res.spoolFile.Close()
				_ = os.Remove(name)
			}
		}
		return firstErr
	}

	aw.mu.Lock()
	defer aw.mu.Unlock()
	for _, res := range results {
		if res.rec.cleanPath == "" {
			if res.spoolFile != nil {
				name := res.spoolFile.Name()
				_ = res.spoolFile.Close()
				_ = os.Remove(name)
			}
			continue
		}
		aw.files = append(aw.files, res.rec)
		if res.folder != nil {
			if res.spoolFile != nil {
				if _, err := res.spoolFile.Seek(0, io.SeekStart); err != nil {
					_ = res.spoolFile.Close()
					_ = os.Remove(res.spoolFile.Name())
					return err
				}
				if _, err := io.Copy(aw.dataSink, res.spoolFile); err != nil {
					_ = res.spoolFile.Close()
					_ = os.Remove(res.spoolFile.Name())
					return err
				}
				name := res.spoolFile.Name()
				_ = res.spoolFile.Close()
				_ = os.Remove(name)
			} else if len(res.packedBytes) > 0 {
				if _, err := aw.dataSink.Write(res.packedBytes); err != nil {
					return err
				}
			}
			aw.folders = append(aw.folders, *res.folder)
			aw.totalPackBytes += res.folder.packSize
		}
	}
	return nil
}

func (aw *archiveWriter) resolveEntryFilter(ctx context.Context, it *vfs.BatchItem, src *io.ReadCloser) (string, error) {
	if aw.codecID == "store" || aw.filterMode == FilterNone {
		return "", nil
	}
	if aw.filterMode != "" && aw.filterMode != FilterAuto {
		return aw.filterMode, nil
	}
	// Auto-detect executable architecture filter via leading magic bytes.
	if src != nil && *src != nil {
		var headBuf [512]byte
		n, err := io.ReadFull(*src, headBuf[:])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return "", err
		}
		head := headBuf[:n]
		*src = io.NopCloser(io.MultiReader(bytes.NewReader(head), *src))
		return detectAutoBinaryFilter(head), nil
	}
	if it != nil && it.Open != nil && it.Header.Mode.IsRegular() && looksLikeExecutableFilterCandidate(it.Header.Path, it.Header.Mode.Perm()&0o111 != 0) {
		r, err := it.Open(ctx)
		if err != nil {
			return "", err
		}
		var headBuf [512]byte
		n, rErr := io.ReadFull(r, headBuf[:])
		_ = r.Close()
		if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
			return "", rErr
		}
		return detectAutoBinaryFilter(headBuf[:n]), nil
	}
	return "", nil
}

func (aw *archiveWriter) writeBatchSequential(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	var all []vfs.BatchItem
	for it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		all = append(all, it)
	}
	if len(all) == 0 {
		return nil
	}

	type groupedItem struct {
		filter string
		item   vfs.BatchItem
	}
	grouped := make([]groupedItem, 0, len(all))
	if aw.filterMode == FilterAuto && aw.codecID != "store" {
		plain := make([]groupedItem, 0, len(all))
		bcjItems := make([]groupedItem, 0, 8)
		armItems := make([]groupedItem, 0, 8)
		for i := range all {
			it := all[i]
			if !it.Header.Mode.IsDir() {
				fk, err := aw.resolveEntryFilter(ctx, &it, nil)
				if err != nil {
					return err
				}
				switch fk {
				case FilterBCJ:
					bcjItems = append(bcjItems, groupedItem{filter: fk, item: it})
					continue
				case FilterARM64:
					armItems = append(armItems, groupedItem{filter: fk, item: it})
					continue
				}
			}
			plain = append(plain, groupedItem{filter: "", item: it})
		}
		grouped = append(grouped, plain...)
		grouped = append(grouped, bcjItems...)
		grouped = append(grouped, armItems...)
	} else {
		fk := ""
		if aw.codecID != "store" && aw.filterMode != FilterNone && aw.filterMode != FilterAuto {
			fk = aw.filterMode
		}
		for _, it := range all {
			grouped = append(grouped, groupedItem{filter: fk, item: it})
		}
	}

	for _, gi := range grouped {
		if err := ctx.Err(); err != nil {
			return err
		}
		it := gi.item
		if !it.Header.Mode.IsDir() {
			aw.mu.Lock()
			if aw.solidActive && aw.solidFilterKind != gi.filter {
				if err := aw.closeSolidFolderLocked(); err != nil {
					aw.mu.Unlock()
					return err
				}
			}
			aw.mu.Unlock()
		}
		ew, err := aw.createEntryWithFilter(ctx, it.Header, gi.filter)
		if err != nil {
			return err
		}
		var nWritten int64
		if !it.Header.Mode.IsDir() {
			if it.Open != nil {
				rc, oErr := it.Open(ctx)
				if oErr != nil {
					_ = ew.Close()
					return oErr
				}
				n, cpErr := io.Copy(ew, rc)
				_ = rc.Close()
				if cpErr != nil {
					_ = ew.Close()
					return cpErr
				}
				nWritten = n
			} else if it.Header.Mode&fs.ModeSymlink != 0 && it.Header.LinkTarget != "" {
				nWritten = int64(len(it.Header.LinkTarget))
			}
		}
		if err := ew.Close(); err != nil {
			return err
		}
		if onBytes != nil {
			onBytes(nWritten, 0)
		}
	}
	return nil
}

type packedFolderSpool struct {
	buf        bytes.Buffer
	tmp        *os.File
	spilled    bool
	limitBytes int
}

func (p *packedFolderSpool) Write(b []byte) (int, error) {
	if !p.spilled && p.limitBytes > 0 && p.buf.Len()+len(b) > p.limitBytes {
		f, err := os.CreateTemp("", "packvector-7z-folder-*.spool")
		if err != nil {
			return 0, err
		}
		if p.buf.Len() > 0 {
			if _, err := io.Copy(f, &p.buf); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			p.buf.Reset()
		}
		p.tmp = f
		p.spilled = true
	}
	if p.spilled {
		return p.tmp.Write(b)
	}
	return p.buf.Write(b)
}

func (aw *archiveWriter) encodeSingleBatchEntry(ctx context.Context, idx int, it vfs.BatchItem) (res struct {
	idx         int
	rec         szFileRecord
	folder      *szFolderMeta
	packedBytes []byte
	spoolFile   *os.File
	err         error
}) {
	res.idx = idx
	cleanPath := cleanSevenZipEntryPath(it.Header.Path, it.Header.Mode.IsDir())
	if cleanPath == "" {
		return res
	}
	if it.Header.Mode.IsDir() {
		res.rec = szFileRecord{
			header:        it.Header,
			cleanPath:     strings.TrimSuffix(cleanPath, "/"),
			isDir:         true,
			isEmptyStream: true,
			isEmptyFile:   false,
		}
		return res
	}

	var src io.ReadCloser
	if it.Open != nil {
		var err error
		src, err = it.Open(ctx)
		if err != nil {
			res.err = err
			return res
		}
		defer src.Close()
	} else if it.Header.Mode&fs.ModeSymlink != 0 && it.Header.LinkTarget != "" {
		src = io.NopCloser(strings.NewReader(it.Header.LinkTarget))
	} else {
		src = io.NopCloser(bytes.NewReader(nil))
	}

	filterKind, err := aw.resolveEntryFilter(ctx, &it, &src)
	if err != nil {
		res.err = err
		return res
	}

	sp := &packedFolderSpool{limitBytes: 8 << 20}
	pipe, err := aw.openFolderStream(sp, true, filterKind)
	if err != nil {
		res.err = err
		return res
	}

	h := crc32.NewIEEE()
	mw := io.MultiWriter(pipe.writeSink(), h)
	rawSize, cpErr := io.Copy(mw, src)
	if cpErr != nil {
		_ = pipe.abort()
		if sp.tmp != nil {
			name := sp.tmp.Name()
			_ = sp.tmp.Close()
			_ = os.Remove(name)
		}
		res.err = cpErr
		return res
	}
	if rawSize == 0 {
		_ = pipe.abort()
		if sp.tmp != nil {
			name := sp.tmp.Name()
			_ = sp.tmp.Close()
			_ = os.Remove(name)
		}
		res.rec = szFileRecord{
			header:        it.Header,
			cleanPath:     cleanPath,
			isEmptyStream: true,
			isEmptyFile:   true,
			crc:           0,
			size:          0,
		}
		return res
	}

	fm, fErr := pipe.finish(uint64(rawSize), h.Sum32(), nil)
	if fErr != nil {
		if sp.tmp != nil {
			name := sp.tmp.Name()
			_ = sp.tmp.Close()
			_ = os.Remove(name)
		}
		res.err = fErr
		return res
	}
	res.rec = szFileRecord{
		header:    it.Header,
		cleanPath: cleanPath,
		crc:       h.Sum32(),
		size:      uint64(rawSize),
	}
	res.folder = &fm
	if sp.spilled {
		res.spoolFile = sp.tmp
	} else {
		res.packedBytes = sp.buf.Bytes()
	}
	return res
}

type szFolderPipeline struct {
	filterWriter io.WriteCloser
	filterKind   string
	compWriter   io.WriteCloser
	stripHdr     *szStripHeaderWriter
	compRawCnt   *szCountWriter
	aesW         *szAESWriter
	packCnt      *szCountWriter
	aesProps     []byte
	codecID      string
	dictCode     byte
}

func (p *szFolderPipeline) writeSink() io.Writer {
	if p.filterWriter != nil {
		return p.filterWriter
	}
	return p.compWriter
}

func (p *szFolderPipeline) abort() error {
	_ = p.compWriter.Close()
	if p.aesW != nil {
		_ = p.aesW.Close()
	}
	return nil
}

func (p *szFolderPipeline) finish(rawSize uint64, folderCRC uint32, subs []szSubStreamMeta) (szFolderMeta, error) {
	if p.filterWriter != nil {
		if err := p.filterWriter.Close(); err != nil {
			return szFolderMeta{}, err
		}
	}
	if err := p.compWriter.Close(); err != nil {
		return szFolderMeta{}, err
	}
	if p.aesW != nil {
		if err := p.aesW.Close(); err != nil {
			return szFolderMeta{}, err
		}
	}

	compCoder, err := makeCodecMeta(p.codecID, p.dictCode, p.stripHdr, rawSize)
	if err != nil {
		return szFolderMeta{}, err
	}

	var coders []szCoderMeta
	if p.aesW != nil {
		coders = append(coders, szCoderMeta{
			id:         coder7zAES,
			properties: p.aesProps,
			unpackSize: p.compRawCnt.n,
		})
	}
	coders = append(coders, compCoder)
	if fc, hasFilter := makeFilterCoderMeta(p.filterKind, rawSize); hasFilter {
		coders = append(coders, fc)
	}

	return szFolderMeta{
		coders:     coders,
		packSize:   p.packCnt.n,
		unpackCRC:  folderCRC,
		hasCRC:     true,
		subStreams: subs,
	}, nil
}

func makeCodecMeta(codecID string, dictCode byte, strip *szStripHeaderWriter, unpackSize uint64) (szCoderMeta, error) {
	switch codecID {
	case "lzma2":
		return szCoderMeta{
			id:         coderLZMA2,
			properties: []byte{dictCode},
			unpackSize: unpackSize,
		}, nil
	case "lzma":
		var props [5]byte
		if strip != nil {
			props = strip.props
		}
		return szCoderMeta{
			id:         coderLZMA,
			properties: props[:],
			unpackSize: unpackSize,
		}, nil
	case "zstd":
		return szCoderMeta{id: coderZstd, unpackSize: unpackSize}, nil
	case "bzip2":
		return szCoderMeta{id: coderBZip2, unpackSize: unpackSize}, nil
	case "deflate":
		return szCoderMeta{id: coderDeflate, unpackSize: unpackSize}, nil
	case "brotli":
		return szCoderMeta{id: coderBrotli, unpackSize: unpackSize}, nil
	case "lz4":
		return szCoderMeta{id: coderLZ4, unpackSize: unpackSize}, nil
	case "store":
		return szCoderMeta{id: coderCopy, unpackSize: unpackSize}, nil
	default:
		return szCoderMeta{}, fmt.Errorf("%w: %s", vfs.ErrUnsupportedFormat, codecID)
	}
}

func (aw *archiveWriter) openFolderStream(dst io.Writer, singleThread bool, filterKind string) (*szFolderPipeline, error) {
	packCnt := &szCountWriter{w: dst}
	var (
		compDst  io.Writer = packCnt
		aesW     *szAESWriter
		aesProps []byte
		err      error
	)
	if aw.encrypt {
		iv := make([]byte, szIVLen)
		if _, rErr := io.ReadFull(rand.Reader, iv); rErr != nil {
			return nil, rErr
		}
		aesW, err = newSZAESWriter(packCnt, aw.aesKey, iv)
		if err != nil {
			return nil, err
		}
		aesProps = make7zAESProps(szDefaultCycles, aw.aesSalt, iv)
		compDst = aesW
	}

	compRawCnt := &szCountWriter{w: compDst}
	var strip *szStripHeaderWriter
	innerDst := io.Writer(compRawCnt)
	if aw.codecID == "lzma" {
		strip = &szStripHeaderWriter{dst: compRawCnt}
		innerDst = strip
	}

	compWorkers := aw.workers
	if singleThread || compWorkers < 1 {
		compWorkers = 1
	}
	cw, err := open7zCompressor(aw.codecID, aw.level, aw.dictCap, compWorkers, innerDst)
	if err != nil {
		return nil, err
	}

	var (
		fw         io.WriteCloser
		activeFilt string
	)
	if filterKind != "" && filterKind != FilterNone && aw.codecID != "store" {
		fw, err = newFilterWriter(cw, filterKind)
		if err != nil {
			_ = cw.Close()
			return nil, err
		}
		activeFilt = filterKind
	}

	return &szFolderPipeline{
		filterWriter: fw,
		filterKind:   activeFilt,
		compWriter:   cw,
		stripHdr:     strip,
		compRawCnt:   compRawCnt,
		aesW:         aesW,
		packCnt:      packCnt,
		aesProps:     aesProps,
		codecID:      aw.codecID,
		dictCode:     aw.dictCode,
	}, nil
}

type szZstdEncKey struct {
	lvl     zstd.EncoderLevel
	workers int
}

var szZstdEncPools sync.Map // szZstdEncKey -> *sync.Pool

type szPooledZstdWriter struct {
	enc    *zstd.Encoder
	pool   *sync.Pool
	closed bool
}

func (w *szPooledZstdWriter) Write(p []byte) (int, error) {
	return w.enc.Write(p)
}

func (w *szPooledZstdWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	err := w.enc.Close()
	w.enc.Reset(nil)
	w.pool.Put(w.enc)
	w.enc = nil
	return err
}

func getPooledZstdWriter(encLvl zstd.EncoderLevel, workers int, dst io.Writer) (*szPooledZstdWriter, error) {
	effW := max(workers, 1)
	key := szZstdEncKey{lvl: encLvl, workers: effW}
	v, ok := szZstdEncPools.Load(key)
	var pool *sync.Pool
	if ok {
		pool = v.(*sync.Pool)
	} else {
		p := &sync.Pool{}
		actual, _ := szZstdEncPools.LoadOrStore(key, p)
		pool = actual.(*sync.Pool)
	}
	if cached, ok := pool.Get().(*zstd.Encoder); ok {
		cached.Reset(dst)
		return &szPooledZstdWriter{enc: cached, pool: pool}, nil
	}
	winSize := 2 << 20
	if encLvl == zstd.SpeedFastest {
		winSize = 1 << 20
	} else if encLvl == zstd.SpeedBestCompression {
		winSize = 4 << 20
	}
	enc, err := zstd.NewWriter(dst,
		zstd.WithEncoderLevel(encLvl),
		zstd.WithEncoderConcurrency(effW),
		zstd.WithWindowSize(winSize),
		zstd.WithLowerEncoderMem(true),
	)
	if err != nil {
		return nil, err
	}
	return &szPooledZstdWriter{enc: enc, pool: pool}, nil
}

func open7zCompressor(codecID string, level, dictCap, workers int, dst io.Writer) (io.WriteCloser, error) {
	switch codecID {
	case "lzma2":
		if level < 7 {
			blockSize := 512 << 10
			if level > 0 && level <= 3 {
				blockSize = 256 << 10
			}
			effDict := max(min(dictCap, blockSize), lzmafast.MinDictCap)
			return lzmafast.NewLZMA2Writer(dst, lzmafast.LZMA2WriteOptions{
				DictCap:     effDict,
				Level:       level,
				Concurrency: max(workers, 1),
				BlockSize:   blockSize,
			})
		}
		// Always use HashTable4: ulikunitz/xz's BinaryTree can emit an invalid
		// dist=1 rep-match when dictLen==0 (leading 0x00 byte) and degrades O(N^2).
		cfg := lzma.Writer2Config{
			DictCap: dictCap,
			Matcher: lzma.HashTable4,
		}
		return cfg.NewWriter2(dst)
	case "lzma":
		if level < 7 {
			return lzmafast.NewLZMA1Writer(dst, lzmafast.LZMA1WriteOptions{
				DictCap:     dictCap,
				Level:       level,
				WriteHeader: true,
				EOSMarker:   true,
			})
		}
		cfg := lzma.WriterConfig{
			DictCap:   dictCap,
			Matcher:   lzma.HashTable4,
			EOSMarker: true,
		}
		return cfg.NewWriter(dst)
	case "zstd":
		encLvl := zstd.SpeedDefault
		if level >= 8 {
			encLvl = zstd.SpeedBestCompression
		} else if level >= 6 {
			encLvl = zstd.SpeedBetterCompression
		} else if level <= 2 {
			encLvl = zstd.SpeedFastest
		}
		return getPooledZstdWriter(encLvl, workers, dst)
	case "bzip2":
		bzLvl := cmp.Or(max(1, min(level, 9)), 6)
		return dsbz2.NewWriter(dst, &dsbz2.WriterConfig{Level: bzLvl})
	case "deflate":
		return kpflate.NewWriter(dst, max(1, min(level, 9)))
	case "brotli":
		brLvl := max(1, min(level, 11))
		return newSZBrotliFrameWriter(dst, brLvl), nil
	case "lz4":
		zw := pierrelz4.NewWriter(dst)
		_ = zw.Apply(
			pierrelz4.CompressionLevelOption(pierrelz4.CompressionLevel(max(0, min(level, 9)))),
			pierrelz4.ConcurrencyOption(workers),
		)
		return zw, nil
	case "store":
		return nopCloserWriter{dst}, nil
	default:
		return nil, fmt.Errorf("%w: %s", vfs.ErrUnsupportedFormat, codecID)
	}
}

type szBrotliFrameWriter struct {
	dst   io.Writer
	level int
	raw   bytes.Buffer
}

func newSZBrotliFrameWriter(dst io.Writer, level int) *szBrotliFrameWriter {
	return &szBrotliFrameWriter{dst: dst, level: level}
}

func (b *szBrotliFrameWriter) Write(p []byte) (int, error) {
	const chunkCap = 2 << 20
	origLen := len(p)
	for len(p) > 0 {
		room := chunkCap - b.raw.Len()
		if room <= 0 {
			if err := b.flushChunk(); err != nil {
				return 0, err
			}
			room = chunkCap
		}
		take := min(room, len(p))
		b.raw.Write(p[:take])
		p = p[take:]
		if b.raw.Len() >= chunkCap {
			if err := b.flushChunk(); err != nil {
				return 0, err
			}
		}
	}
	return origLen, nil
}

func (b *szBrotliFrameWriter) flushChunk() error {
	if b.raw.Len() == 0 {
		return nil
	}
	var comp bytes.Buffer
	bw := brotli.NewWriterLevel(&comp, b.level)
	if _, err := bw.Write(b.raw.Bytes()); err != nil {
		_ = bw.Close()
		return err
	}
	if err := bw.Close(); err != nil {
		return err
	}
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0x184d2a50)
	binary.LittleEndian.PutUint32(hdr[4:8], 8)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(comp.Len()))
	binary.LittleEndian.PutUint16(hdr[12:14], 0x5242)
	unpackUnits := uint16((b.raw.Len() + 0xffff) >> 16)
	if unpackUnits == 0 {
		unpackUnits = 1
	}
	binary.LittleEndian.PutUint16(hdr[14:16], unpackUnits)
	b.raw.Reset()
	if _, err := b.dst.Write(hdr[:]); err != nil {
		return err
	}
	_, err := io.Copy(b.dst, &comp)
	return err
}

func (b *szBrotliFrameWriter) Close() error {
	return b.flushChunk()
}

type nopCloserWriter struct{ io.Writer }

func (nopCloserWriter) Close() error { return nil }

type noopEntryWriter struct{}

func (noopEntryWriter) Write(p []byte) (int, error) { return len(p), nil }
func (noopEntryWriter) Close() error                { return nil }

type szEntryWriter struct {
	aw          *archiveWriter
	ctx         context.Context
	hdr         vfs.EntryHeader
	cleanPath   string
	entryFilter string
	crc         hash.Hash32
	written     uint64
	closed      bool

	// Used only in non-solid mode.
	nonSolidSpool *packedFolderSpool
	nonSolidPipe  *szFolderPipeline
}

func (ew *szEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("sevenz: write to closed entry")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := ew.ctx.Err(); err != nil {
		return 0, err
	}
	if ew.aw.solid {
		fk := ew.entryFilter
		if fk == "" && ew.aw.codecID != "store" && ew.aw.filterMode == FilterAuto && looksLikeExecutableFilterCandidate(ew.cleanPath, ew.hdr.Mode.Perm()&0o111 != 0) {
			fk = detectAutoBinaryFilter(p[:min(len(p), 512)])
			ew.entryFilter = fk
		}
		if err := ew.aw.ensureSolidOpenForFilterLocked(fk); err != nil {
			return 0, err
		}
		sink := io.Writer(ew.aw.solidCompWriter)
		if ew.aw.solidFilterWriter != nil {
			sink = ew.aw.solidFilterWriter
		}
		n, err := sink.Write(p)
		if n > 0 {
			_, _ = ew.crc.Write(p[:n])
			_, _ = ew.aw.solidFolderCRC.Write(p[:n])
			ew.written += uint64(n)
			ew.aw.solidRawBytes += uint64(n)
		}
		return n, err
	}

	if ew.nonSolidPipe == nil {
		fk := ew.entryFilter
		if fk == "" && ew.aw.codecID != "store" && ew.aw.filterMode == FilterAuto && looksLikeExecutableFilterCandidate(ew.cleanPath, ew.hdr.Mode.Perm()&0o111 != 0) {
			fk = detectAutoBinaryFilter(p[:min(len(p), 512)])
		}
		sp := &packedFolderSpool{limitBytes: 8 << 20}
		pipe, err := ew.aw.openFolderStream(sp, ew.aw.workers <= 1, fk)
		if err != nil {
			return 0, err
		}
		ew.nonSolidSpool = sp
		ew.nonSolidPipe = pipe
	}
	n, err := ew.nonSolidPipe.writeSink().Write(p)
	if n > 0 {
		_, _ = ew.crc.Write(p[:n])
		ew.written += uint64(n)
	}
	return n, err
}

func (ew *szEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	if ew.written == 0 && ew.hdr.Mode&fs.ModeSymlink != 0 && ew.hdr.LinkTarget != "" {
		if _, err := ew.Write([]byte(ew.hdr.LinkTarget)); err != nil {
			ew.closed = true
			return err
		}
	}
	ew.closed = true

	if ew.written == 0 {
		if ew.nonSolidPipe != nil {
			_ = ew.nonSolidPipe.abort()
		}
		if ew.nonSolidSpool != nil && ew.nonSolidSpool.tmp != nil {
			name := ew.nonSolidSpool.tmp.Name()
			_ = ew.nonSolidSpool.tmp.Close()
			_ = os.Remove(name)
		}
		ew.aw.mu.Lock()
		ew.aw.files = append(ew.aw.files, szFileRecord{
			header:        ew.hdr,
			cleanPath:     ew.cleanPath,
			isEmptyStream: true,
			isEmptyFile:   true,
		})
		ew.aw.mu.Unlock()
		return nil
	}

	sum := ew.crc.Sum32()
	if ew.aw.solid {
		ew.aw.mu.Lock()
		ew.aw.solidSubStreams = append(ew.aw.solidSubStreams, szSubStreamMeta{
			unpackSize: ew.written,
			crc:        sum,
		})
		ew.aw.files = append(ew.aw.files, szFileRecord{
			header:    ew.hdr,
			cleanPath: ew.cleanPath,
			crc:       sum,
			size:      ew.written,
		})
		ew.aw.mu.Unlock()
		return nil
	}

	fm, err := ew.nonSolidPipe.finish(ew.written, sum, nil)
	if err != nil {
		if ew.nonSolidSpool != nil && ew.nonSolidSpool.tmp != nil {
			name := ew.nonSolidSpool.tmp.Name()
			_ = ew.nonSolidSpool.tmp.Close()
			_ = os.Remove(name)
		}
		return err
	}

	ew.aw.mu.Lock()
	defer ew.aw.mu.Unlock()
	if ew.nonSolidSpool.spilled {
		defer func() {
			name := ew.nonSolidSpool.tmp.Name()
			_ = ew.nonSolidSpool.tmp.Close()
			_ = os.Remove(name)
		}()
		if _, err := ew.nonSolidSpool.tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.Copy(ew.aw.dataSink, ew.nonSolidSpool.tmp); err != nil {
			return err
		}
	} else if ew.nonSolidSpool.buf.Len() > 0 {
		if _, err := ew.aw.dataSink.Write(ew.nonSolidSpool.buf.Bytes()); err != nil {
			return err
		}
	}
	ew.aw.files = append(ew.aw.files, szFileRecord{
		header:    ew.hdr,
		cleanPath: ew.cleanPath,
		crc:       sum,
		size:      ew.written,
	})
	ew.aw.folders = append(ew.aw.folders, fm)
	ew.aw.totalPackBytes += fm.packSize
	return nil
}

func (aw *archiveWriter) ensureSolidOpenForFilterLocked(filterKind string) error {
	aw.mu.Lock()
	defer aw.mu.Unlock()
	if aw.solidActive {
		if aw.solidFilterKind == filterKind {
			return nil
		}
		if err := aw.closeSolidFolderLocked(); err != nil {
			return err
		}
	}
	pipe, err := aw.openFolderStream(aw.dataSink, false, filterKind)
	if err != nil {
		return err
	}
	aw.solidActive = true
	aw.solidFilterKind = pipe.filterKind
	aw.solidPackCnt = pipe.packCnt
	aw.solidAES = pipe.aesW
	aw.solidAESProps = pipe.aesProps
	aw.solidCompWriter = pipe.compWriter
	aw.solidFilterWriter = pipe.filterWriter
	aw.solidCompStrip = pipe.stripHdr
	aw.solidCompRaw = pipe.compRawCnt
	aw.solidFolderCRC = crc32.NewIEEE()
	aw.solidRawBytes = 0
	return nil
}

func (aw *archiveWriter) closeSolidFolderLocked() error {
	if !aw.solidActive {
		return nil
	}
	if aw.solidFilterWriter != nil {
		if err := aw.solidFilterWriter.Close(); err != nil {
			return err
		}
	}
	if err := aw.solidCompWriter.Close(); err != nil {
		return err
	}
	if aw.solidAES != nil {
		if err := aw.solidAES.Close(); err != nil {
			return err
		}
	}
	compCoder, err := makeCodecMeta(aw.codecID, aw.dictCode, aw.solidCompStrip, aw.solidRawBytes)
	if err != nil {
		return err
	}
	var coders []szCoderMeta
	if aw.solidAES != nil {
		coders = append(coders, szCoderMeta{
			id:         coder7zAES,
			properties: aw.solidAESProps,
			unpackSize: aw.solidCompRaw.n,
		})
	}
	coders = append(coders, compCoder)
	if fc, hasFilter := makeFilterCoderMeta(aw.solidFilterKind, aw.solidRawBytes); hasFilter {
		coders = append(coders, fc)
	}
	subs := slices.Clone(aw.solidSubStreams)
	aw.folders = append(aw.folders, szFolderMeta{
		coders:     coders,
		packSize:   aw.solidPackCnt.n,
		unpackCRC:  aw.solidFolderCRC.Sum32(),
		hasCRC:     true,
		subStreams: subs,
	})
	aw.totalPackBytes += aw.solidPackCnt.n
	aw.solidActive = false
	aw.solidFilterWriter = nil
	aw.solidFilterKind = ""
	aw.solidSubStreams = nil
	return nil
}

func (aw *archiveWriter) Close() error {
	aw.mu.Lock()
	if aw.closed {
		aw.mu.Unlock()
		return nil
	}
	aw.closed = true
	if aw.spool != nil {
		defer aw.spool.cleanup()
	}

	if err := aw.closeSolidFolderLocked(); err != nil {
		aw.mu.Unlock()
		return err
	}

	plainHeader := encodeMainHeader(aw.folders, aw.files)
	nextHeaderOffset := aw.totalPackBytes
	nextHeaderBytes := plainHeader

	if aw.encHdrs && len(plainHeader) > 2 {
		encHeaderStream, encMeta, err := aw.encodeAndEncryptHeader(plainHeader, aw.totalPackBytes)
		if err != nil {
			aw.mu.Unlock()
			return err
		}
		if _, err := aw.dataSink.Write(encHeaderStream); err != nil {
			aw.mu.Unlock()
			return err
		}
		nextHeaderOffset = aw.totalPackBytes + uint64(len(encHeaderStream))
		nextHeaderBytes = encodeEncodedHeaderAt(encMeta, aw.totalPackBytes)
	} else if len(plainHeader) > 64 && aw.codecID != "store" {
		// Compress large metadata headers using LZMA2 unless headers are empty or uncompressed mode was requested.
		compStream, compMeta, err := aw.compressHeaderOnly(plainHeader, aw.totalPackBytes)
		if err == nil && len(compStream) < len(plainHeader) {
			if _, wErr := aw.dataSink.Write(compStream); wErr != nil {
				aw.mu.Unlock()
				return wErr
			}
			nextHeaderOffset = aw.totalPackBytes + uint64(len(compStream))
			nextHeaderBytes = encodeEncodedHeaderAt(compMeta, aw.totalPackBytes)
		}
	}

	sigHeader := buildSignatureHeader(nextHeaderOffset, uint64(len(nextHeaderBytes)), crc32.ChecksumIEEE(nextHeaderBytes))

	if aw.seekOut != nil {
		if _, err := aw.seekOut.Write(nextHeaderBytes); err != nil {
			aw.mu.Unlock()
			return err
		}
		endPos, err := aw.seekOut.Seek(0, io.SeekCurrent)
		if err != nil {
			aw.mu.Unlock()
			return err
		}
		if _, err := aw.seekOut.Seek(aw.seekBaseOffset, io.SeekStart); err != nil {
			aw.mu.Unlock()
			return err
		}
		if _, err := aw.seekOut.Write(sigHeader[:]); err != nil {
			aw.mu.Unlock()
			return err
		}
		_, err = aw.seekOut.Seek(endPos, io.SeekStart)
		aw.mu.Unlock()
		return err
	}

	bw := bufio.NewWriterSize(aw.rawOut, 256<<10)
	if _, err := bw.Write(sigHeader[:]); err != nil {
		aw.mu.Unlock()
		return err
	}
	if err := aw.spool.copyTo(bw); err != nil {
		aw.mu.Unlock()
		return err
	}
	if _, err := bw.Write(nextHeaderBytes); err != nil {
		aw.mu.Unlock()
		return err
	}
	err := bw.Flush()
	aw.mu.Unlock()
	return err
}

func (aw *archiveWriter) compressHeaderOnly(plainHeader []byte, packPos uint64) ([]byte, szFolderMeta, error) {
	code := lzmafast.EncodeDictCap(max(int64(len(plainHeader)), 64<<10))
	dict, _ := lzmafast.DecodeDictCap(code)
	comp := lzmafast.EncodeLZMA2Block(nil, plainHeader, int(dict), 3, true)
	_ = packPos
	return comp, szFolderMeta{
		coders: []szCoderMeta{
			{
				id:         coderLZMA2,
				properties: []byte{code},
				unpackSize: uint64(len(plainHeader)),
			},
		},
		packSize:  uint64(len(comp)),
		unpackCRC: crc32.ChecksumIEEE(plainHeader),
		hasCRC:    true,
	}, nil
}

func (aw *archiveWriter) encodeAndEncryptHeader(plainHeader []byte, packPos uint64) ([]byte, szFolderMeta, error) {
	_ = packPos
	code := lzmafast.EncodeDictCap(max(int64(len(plainHeader)), 64<<10))
	dict, _ := lzmafast.DecodeDictCap(code)
	comp := lzmafast.EncodeLZMA2Block(nil, plainHeader, int(dict), 3, true)

	var encBuf bytes.Buffer
	iv := make([]byte, szIVLen)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, szFolderMeta{}, err
	}
	awCrypt, err := newSZAESWriter(&encBuf, aw.aesKey, iv)
	if err != nil {
		return nil, szFolderMeta{}, err
	}
	if _, err := awCrypt.Write(comp); err != nil {
		_ = awCrypt.Close()
		return nil, szFolderMeta{}, err
	}
	if err := awCrypt.Close(); err != nil {
		return nil, szFolderMeta{}, err
	}

	return encBuf.Bytes(), szFolderMeta{
		coders: []szCoderMeta{
			{
				id:         coder7zAES,
				properties: make7zAESProps(szDefaultCycles, aw.aesSalt, iv),
				unpackSize: uint64(len(comp)),
			},
			{
				id:         coderLZMA2,
				properties: []byte{code},
				unpackSize: uint64(len(plainHeader)),
			},
		},
		packSize:  uint64(encBuf.Len()),
		unpackCRC: crc32.ChecksumIEEE(plainHeader),
		hasCRC:    true,
	}, nil
}

func buildSignatureHeader(nextOffset, nextSize uint64, nextCRC uint32) [32]byte {
	var sh [32]byte
	copy(sh[0:6], sevenzMagic)
	sh[6] = 0
	sh[7] = 4
	binary.LittleEndian.PutUint64(sh[12:20], nextOffset)
	binary.LittleEndian.PutUint64(sh[20:28], nextSize)
	binary.LittleEndian.PutUint32(sh[28:32], nextCRC)
	startCRC := crc32.ChecksumIEEE(sh[12:32])
	binary.LittleEndian.PutUint32(sh[8:12], startCRC)
	return sh
}

func encodeEncodedHeaderAt(meta szFolderMeta, packPos uint64) []byte {
	var b bytes.Buffer
	b.WriteByte(szIDEncodedHeader)
	writeStreamsInfo(&b, []szFolderMeta{meta}, packPos, false)
	return b.Bytes()
}

func encodeMainHeader(folders []szFolderMeta, files []szFileRecord) []byte {
	var b bytes.Buffer
	b.WriteByte(szIDHeader)
	if len(folders) > 0 {
		b.WriteByte(szIDMainStreamsInfo)
		writeStreamsInfo(&b, folders, 0, true)
	}
	if len(files) > 0 {
		writeFilesInfo(&b, files)
	}
	b.WriteByte(szIDEnd)
	return b.Bytes()
}

func writeStreamsInfo(b *bytes.Buffer, folders []szFolderMeta, packPos uint64, emitSubStreams bool) {
	// kPackInfo
	var totalPackStreams uint64
	for _, f := range folders {
		if len(f.packSizes) > 0 {
			totalPackStreams += uint64(len(f.packSizes))
		} else {
			totalPackStreams++
		}
	}
	b.WriteByte(szIDPackInfo)
	write7zUint64(b, packPos)
	write7zUint64(b, totalPackStreams)
	b.WriteByte(szIDSize)
	for _, f := range folders {
		if len(f.packSizes) > 0 {
			for _, sz := range f.packSizes {
				write7zUint64(b, sz)
			}
		} else {
			write7zUint64(b, f.packSize)
		}
	}
	b.WriteByte(szIDEnd)

	// kUnpackInfo
	b.WriteByte(szIDUnpackInfo)
	b.WriteByte(szIDFolder)
	write7zUint64(b, uint64(len(folders)))
	b.WriteByte(0) // external = 0
	for _, f := range folders {
		write7zUint64(b, uint64(len(f.coders)))
		var totalIn, totalOut uint64
		for _, c := range f.coders {
			inS := c.inStreams
			if inS == 0 {
				inS = 1
			}
			outS := c.outStreams
			if outS == 0 {
				outS = 1
			}
			totalIn += inS
			totalOut += outS
			flags := byte(len(c.id) & 0x0f)
			if inS != 1 || outS != 1 {
				flags |= 0x10
			}
			if len(c.properties) > 0 {
				flags |= 0x20
			}
			b.WriteByte(flags)
			b.Write(c.id)
			if flags&0x10 != 0 {
				write7zUint64(b, inS)
				write7zUint64(b, outS)
			}
			if len(c.properties) > 0 {
				write7zUint64(b, uint64(len(c.properties)))
				b.Write(c.properties)
			}
		}
		var numBindPairs uint64
		if totalOut > 1 {
			numBindPairs = totalOut - 1
		}
		if numBindPairs > 0 {
			if uint64(len(f.bindPairs)) == numBindPairs {
				for _, bp := range f.bindPairs {
					write7zUint64(b, bp.in)
					write7zUint64(b, bp.out)
				}
			} else if len(f.coders) > 1 {
				for i := 0; i < len(f.coders)-1; i++ {
					write7zUint64(b, uint64(i+1))
					write7zUint64(b, uint64(i))
				}
			}
		}
		if totalIn > numBindPairs+1 && len(f.packedIndices) > 0 {
			for _, pi := range f.packedIndices {
				write7zUint64(b, pi)
			}
		}
	}

	b.WriteByte(szIDCodersUnpackSize)
	for _, f := range folders {
		for _, c := range f.coders {
			if len(c.unpackSizes) > 0 {
				for _, us := range c.unpackSizes {
					write7zUint64(b, us)
				}
			} else {
				write7zUint64(b, c.unpackSize)
			}
		}
	}

	needSub := false
	if emitSubStreams {
		for _, f := range folders {
			if len(f.subStreams) > 1 {
				needSub = true
				break
			}
		}
	}

	// Emit UnpackInfo kCRC only when SubStreamsInfo kCRC is not emitted.
	// When SubStreamsInfo kCRC is present, official 7-Zip skips folders with
	// numSubStreams == 1 && Folder.DigestDefined, whereas bodgit/sevenzip
	// always reads sum(numSubStreams) digests. Omitting UnpackInfo kCRC
	// keeps both parsers and every per-file CRC-32 strictly in sync.
	if !needSub {
		crcCount := 0
		for _, f := range folders {
			if f.hasCRC {
				crcCount++
			}
		}
		if crcCount > 0 && len(folders) > 0 {
			b.WriteByte(szIDCRC)
			if crcCount == len(folders) {
				b.WriteByte(1) // allDefined = 1
			} else {
				b.WriteByte(0)
				crcBools := make([]bool, len(folders))
				for i, f := range folders {
					crcBools[i] = f.hasCRC
				}
				b.Write(packBools(crcBools))
			}
			var crcBuf [4]byte
			for _, f := range folders {
				if f.hasCRC {
					binary.LittleEndian.PutUint32(crcBuf[:], f.unpackCRC)
					b.Write(crcBuf[:])
				}
			}
		}
	}
	b.WriteByte(szIDEnd)

	// kSubStreamsInfo (required when any folder holds >1 file substream, e.g., Solid mode)
	if needSub {
		b.WriteByte(szIDSubStreamsInfo)
		b.WriteByte(szIDNumUnpackStream)
		for _, f := range folders {
			n := uint64(len(f.subStreams))
			if n == 0 {
				n = 1
			}
			write7zUint64(b, n)
		}
		b.WriteByte(szIDSize)
		for _, f := range folders {
			if len(f.subStreams) > 1 {
				for i := 0; i < len(f.subStreams)-1; i++ {
					write7zUint64(b, f.subStreams[i].unpackSize)
				}
			}
		}
		var subBools []bool
		subDefCount := 0
		for _, f := range folders {
			if len(f.subStreams) > 0 {
				for range f.subStreams {
					subBools = append(subBools, true)
					subDefCount++
				}
			} else {
				subBools = append(subBools, f.hasCRC)
				if f.hasCRC {
					subDefCount++
				}
			}
		}
		if subDefCount > 0 {
			b.WriteByte(szIDCRC)
			if subDefCount == len(subBools) {
				b.WriteByte(1) // allDefined = 1
			} else {
				b.WriteByte(0)
				b.Write(packBools(subBools))
			}
			var crcBuf [4]byte
			for _, f := range folders {
				if len(f.subStreams) > 0 {
					for _, sub := range f.subStreams {
						binary.LittleEndian.PutUint32(crcBuf[:], sub.crc)
						b.Write(crcBuf[:])
					}
				} else if f.hasCRC {
					binary.LittleEndian.PutUint32(crcBuf[:], f.unpackCRC)
					b.Write(crcBuf[:])
				}
			}
		}
		b.WriteByte(szIDEnd)
	}

	b.WriteByte(szIDEnd)
}

func writeFilesInfo(b *bytes.Buffer, files []szFileRecord) {
	b.WriteByte(szIDFilesInfo)
	write7zUint64(b, uint64(len(files)))

	// Track empty streams (directories and 0-byte regular files)
	var emptyStreams []bool
	var emptyFiles []bool
	hasEmptyStream := false
	hasEmptyFile := false
	for _, rec := range files {
		emptyStreams = append(emptyStreams, rec.isEmptyStream)
		if rec.isEmptyStream {
			hasEmptyStream = true
			emptyFiles = append(emptyFiles, rec.isEmptyFile)
			if rec.isEmptyFile {
				hasEmptyFile = true
			}
		}
	}
	if hasEmptyStream {
		b.WriteByte(szIDEmptyStream)
		packed := packBools(emptyStreams)
		write7zUint64(b, uint64(len(packed)))
		b.Write(packed)

		if hasEmptyFile {
			b.WriteByte(szIDEmptyFile)
			packedEF := packBools(emptyFiles)
			write7zUint64(b, uint64(len(packedEF)))
			b.Write(packedEF)
		}
	}

	// kName
	var nameBuf bytes.Buffer
	nameBuf.WriteByte(0) // external = 0
	for _, rec := range files {
		nameBuf.Write(utf16EncodeLE(rec.cleanPath))
		nameBuf.Write([]byte{0, 0})
	}
	b.WriteByte(szIDName)
	write7zUint64(b, uint64(nameBuf.Len()))
	b.Write(nameBuf.Bytes())

	// kMTime
	hasMTime := false
	for _, rec := range files {
		if !rec.header.ModTime.IsZero() {
			hasMTime = true
			break
		}
	}
	if hasMTime {
		var mtBuf bytes.Buffer
		defBools := make([]bool, len(files))
		allDefined := true
		for i, rec := range files {
			if !rec.header.ModTime.IsZero() {
				defBools[i] = true
			} else {
				allDefined = false
			}
		}
		if allDefined {
			mtBuf.WriteByte(1)
		} else {
			mtBuf.WriteByte(0)
			mtBuf.Write(packBools(defBools))
		}
		mtBuf.WriteByte(0) // external = 0
		var ft [8]byte
		for i, rec := range files {
			if allDefined || defBools[i] {
				binary.LittleEndian.PutUint64(ft[:], uint64(unixTimeToWindowsFiletime(rec.header.ModTime)))
				mtBuf.Write(ft[:])
			}
		}
		b.WriteByte(szIDMTime)
		write7zUint64(b, uint64(mtBuf.Len()))
		b.Write(mtBuf.Bytes())
	}

	// kWinAttributes (Windows DOS bits + high 16-bit POSIX mode bits)
	var attrBuf bytes.Buffer
	attrBuf.WriteByte(1) // allDefined = 1
	attrBuf.WriteByte(0) // external = 0
	var ab [4]byte
	for _, rec := range files {
		binary.LittleEndian.PutUint32(ab[:], encodeWinAndPOSIXAttrs(rec.header.Mode, rec.isDir))
		attrBuf.Write(ab[:])
	}
	b.WriteByte(szIDWinAttributes)
	write7zUint64(b, uint64(attrBuf.Len()))
	b.Write(attrBuf.Bytes())

	b.WriteByte(szIDEnd)
}

func encodeWinAndPOSIXAttrs(mode fs.FileMode, isDir bool) uint32 {
	perm := uint32(mode.Perm())
	var dos, posixType uint32
	if isDir || mode.IsDir() {
		dos = szMSDOSDir
		posixType = szSIFDIR
		if perm == 0 {
			perm = 0o755
		}
	} else if mode&fs.ModeSymlink != 0 {
		dos = szMSDOSArchive
		posixType = szSIFLNK
		if perm == 0 {
			perm = 0o777
		}
	} else {
		dos = szMSDOSArchive
		posixType = szSIFREG
		if perm == 0 {
			perm = 0o644
		}
	}
	if mode != 0 && mode.Perm()&0o200 == 0 && !isDir {
		dos |= szMSDOSReadOnly
	}
	unixMode := posixType | (perm & szUnixMask)
	return dos | (unixMode << 16)
}

func unixTimeToWindowsFiletime(t time.Time) int64 {
	// Windows FILETIME counts 100-nanosecond intervals since 1601-01-01 UTC.
	const epochDiff = int64(11644473600) * 10_000_000
	if t.IsZero() {
		return epochDiff
	}
	return t.UTC().UnixNano()/100 + epochDiff
}

func packBools(vals []bool) []byte {
	out := make([]byte, (len(vals)+7)/8)
	for i, v := range vals {
		if v {
			out[i/8] |= 0x80 >> uint(i%8)
		}
	}
	return out
}

func utf16EncodeLE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(out[i*2:], r)
	}
	return out
}

func write7zUint64(b *bytes.Buffer, v uint64) {
	if v < 0x80 {
		b.WriteByte(byte(v))
		return
	}
	var mask byte = 0x80
	var tailLen int
	for tailLen = 1; tailLen <= 7; tailLen++ {
		limit := uint64(1) << uint(7*(tailLen+1))
		if tailLen == 7 || v < limit {
			break
		}
		mask = (mask >> 1) | 0x80
	}
	if v >= (uint64(1) << 56) {
		b.WriteByte(0xff)
		var le [8]byte
		binary.LittleEndian.PutUint64(le[:], v)
		b.Write(le[:])
		return
	}
	high := byte(v >> uint(8*tailLen))
	b.WriteByte(mask | high)
	for i := range tailLen {
		b.WriteByte(byte(v >> uint(8*i)))
	}
}

func cleanSevenZipEntryPath(p string, isDir bool) string {
	p = strings.ReplaceAll(p, "\\", "/")
	clean := path.Clean("/" + p)
	clean = strings.TrimLeft(clean, "/")
	if clean == "" || clean == "." {
		return ""
	}
	if isDir {
		clean = strings.TrimSuffix(clean, "/")
	}
	return clean
}
