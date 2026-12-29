// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"time"
	"unicode/utf8"

	dsbz2 "github.com/dsnet/compress/bzip2"
	kpzip "github.com/klauspost/compress/zip"
	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	MethodStore     uint16 = kpzip.Store
	MethodDeflate   uint16 = kpzip.Deflate
	MethodZstd      uint16 = 93
	MethodWinZipAES uint16 = 99

	ExtraIDWinZipAES uint16 = 0x9901
	ExtraIDExtTime   uint16 = 0x5455
	VendorAE         uint16 = 0x4541

	AE1 uint16 = 1
	AE2 uint16 = 2

	flagEncrypted      uint16 = 0x0001
	flagDataDescriptor uint16 = 0x0008
	flagUTF8           uint16 = 0x0800

	zipVersionAES   uint16 = 51
	pbkdf2IterCount int    = 1000
	pwvLen          int    = 2
	hmacTagLen      int    = 10
)

var (
	ErrMissingAESExtra  = errors.New("zip/aes: method 99 missing valid 0x9901 extra field")
	ErrUnsupportedCodec = errors.New("zip/aes: unsupported inner compression method")
	ErrTruncatedStream  = errors.New("zip/aes: encrypted entry truncated")
	ErrHMACMismatch     = errors.New("zip/aes: HMAC-SHA1-80 authentication failed")
	ErrCRC32Mismatch    = errors.New("zip/aes: post-decompression CRC-32 mismatch")
)

// AESStrength encodes the 1-byte strength mode in the WinZip 0x9901 extra header.
type AESStrength uint8

const (
	AES128 AESStrength = 1
	AES192 AESStrength = 2
	AES256 AESStrength = 3
)

func (s AESStrength) KeyLen() (int, error) {
	switch s {
	case AES128:
		return 16, nil
	case AES192:
		return 24, nil
	case AES256:
		return 32, nil
	default:
		return 0, fmt.Errorf("zip/aes: invalid strength %d", s)
	}
}

func (s AESStrength) SaltLen() (int, error) {
	kl, err := s.KeyLen()
	if err != nil {
		return 0, err
	}
	return kl / 2, nil
}

// WinZipExtra describes the 7-byte payload stored inside Extra field 0x9901.
type WinZipExtra struct {
	Version      uint16
	Strength     AESStrength
	ActualMethod uint16
}

// ParseWinZipExtra parses a 0x9901 extra block without allocating.
func ParseWinZipExtra(extra []byte) (WinZipExtra, bool) {
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra[0:2])
		size := int(binary.LittleEndian.Uint16(extra[2:4]))
		if 4+size > len(extra) {
			return WinZipExtra{}, false
		}
		payload := extra[4 : 4+size]
		if id == ExtraIDWinZipAES && size >= 7 {
			ver := binary.LittleEndian.Uint16(payload[0:2])
			vendor := binary.LittleEndian.Uint16(payload[2:4])
			strength := AESStrength(payload[4])
			actual := binary.LittleEndian.Uint16(payload[5:7])
			if vendor == VendorAE && (ver == AE1 || ver == AE2) {
				if _, err := strength.KeyLen(); err == nil {
					return WinZipExtra{
						Version:      ver,
						Strength:     strength,
						ActualMethod: actual,
					}, true
				}
			}
		}
		extra = extra[4+size:]
	}
	return WinZipExtra{}, false
}

// AppendWinZipExtra strips any existing 0x9901 block and appends a fresh 11-byte WinZip AES block.
func AppendWinZipExtra(extra []byte, info WinZipExtra) []byte {
	out := make([]byte, 0, len(extra)+11)
	for cur := extra; len(cur) >= 4; {
		id := binary.LittleEndian.Uint16(cur[0:2])
		size := int(binary.LittleEndian.Uint16(cur[2:4]))
		if 4+size > len(cur) {
			break
		}
		if id != ExtraIDWinZipAES {
			out = append(out, cur[:4+size]...)
		}
		cur = cur[4+size:]
	}
	var block [11]byte
	binary.LittleEndian.PutUint16(block[0:2], ExtraIDWinZipAES)
	binary.LittleEndian.PutUint16(block[2:4], 7)
	binary.LittleEndian.PutUint16(block[4:6], info.Version)
	binary.LittleEndian.PutUint16(block[6:8], VendorAE)
	block[8] = uint8(info.Strength)
	binary.LittleEndian.PutUint16(block[9:11], info.ActualMethod)
	return append(out, block[:]...)
}

// deriveWinZipKeys computes RFC 8018 PBKDF2-HMAC-SHA1 (1000 rounds) using Go's optimized
// crypto/pbkdf2.Key (with an automatic HMAC-SHA1 fallback if FIPS-140 restricts SHA-1 PBKDF2).
func deriveWinZipKeys(password, salt []byte, strength AESStrength) (aesKey, hmacKey []byte, pwv [2]byte, err error) {
	keyLen, err := strength.KeyLen()
	if err != nil {
		return nil, nil, pwv, err
	}
	totalLen := 2*keyLen + pwvLen

	if derived, kErr := pbkdf2.Key(sha1.New, string(password), salt, pbkdf2IterCount, totalLen); kErr == nil && len(derived) == totalLen {
		aesKey = bytes.Clone(derived[:keyLen])
		hmacKey = bytes.Clone(derived[keyLen : 2*keyLen])
		copy(pwv[:], derived[2*keyLen:2*keyLen+pwvLen])
		clear(derived)
		return aesKey, hmacKey, pwv, nil
	}

	prf := hmac.New(sha1.New, password)
	hashLen := prf.Size()
	numBlocks := (totalLen + hashLen - 1) / hashLen

	derived := make([]byte, 0, numBlocks*hashLen)
	var blkIdx [4]byte
	var u [20]byte
	var t [20]byte
	defer func() {
		clear(u[:])
		clear(t[:])
		clear(derived)
	}()

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(blkIdx[:], uint32(block))
		prf.Write(blkIdx[:])
		sum := prf.Sum(u[:0])
		copy(t[:], sum)

		for iter := 2; iter <= pbkdf2IterCount; iter++ {
			prf.Reset()
			prf.Write(u[:])
			_ = prf.Sum(u[:0])
			subtle.XORBytes(t[:], t[:], u[:])
		}
		derived = append(derived, t[:]...)
	}

	aesKey = bytes.Clone(derived[:keyLen])
	hmacKey = bytes.Clone(derived[keyLen : 2*keyLen])
	copy(pwv[:], derived[2*keyLen:2*keyLen+pwvLen])
	return aesKey, hmacKey, pwv, nil
}

// winzipCTR implements Brian Gladman's little-endian AES-CTR mode (128-bit counter starting at 1).
type winzipCTR struct {
	block   cipher.Block
	counter [aes.BlockSize]byte
	ksBuf   [64 * aes.BlockSize]byte
	ksPos   int
	ksEnd   int
}

func newWinZipCTR(aesKey []byte) (*winzipCTR, error) {
	b, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	return &winzipCTR{block: b}, nil
}

func (c *winzipCTR) incLittleEndian() {
	for i := range aes.BlockSize {
		c.counter[i]++
		if c.counter[i] != 0 {
			return
		}
	}
}

func (c *winzipCTR) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("zip/aes: dst smaller than src")
	}
	for len(src) > 0 {
		if c.ksPos >= c.ksEnd {
			neededBlocks := min((len(src)+aes.BlockSize-1)/aes.BlockSize, 64)
			c.ksEnd = neededBlocks * aes.BlockSize
			c.ksPos = 0
			for off := 0; off < c.ksEnd; off += aes.BlockSize {
				c.incLittleEndian()
				c.block.Encrypt(c.ksBuf[off:off+aes.BlockSize], c.counter[:])
			}
		}
		n := simd.XorBytes(dst, src, c.ksBuf[c.ksPos:c.ksEnd])
		c.ksPos += n
		dst = dst[n:]
		src = src[n:]
	}
}

// OpenWinZipAES verifies the password verifier, authenticates ciphertext with HMAC-SHA1-80,
// and decompresses the inner payload stream.
func OpenWinZipAES(f *kpzip.File, password []byte) (io.ReadCloser, error) {
	ae, ok := ParseWinZipExtra(f.Extra)
	if !ok {
		return nil, ErrMissingAESExtra
	}
	if len(password) == 0 {
		return nil, vfs.ErrPasswordRequired
	}

	saltLen, err := ae.Strength.SaltLen()
	if err != nil {
		return nil, err
	}
	overhead := uint64(saltLen + pwvLen + hmacTagLen)
	if f.CompressedSize64 < overhead {
		return nil, ErrTruncatedStream
	}
	cipherLen := int64(f.CompressedSize64 - overhead)

	rawReader, err := f.OpenRaw()
	if err != nil {
		return nil, err
	}

	headerBuf := make([]byte, saltLen+pwvLen)
	if _, err := io.ReadFull(rawReader, headerBuf); err != nil {
		return nil, ErrTruncatedStream
	}
	salt := headerBuf[:saltLen]
	storedPWV := headerBuf[saltLen:]

	aesKey, hmacKey, derivedPWV, err := deriveWinZipKeys(password, salt, ae.Strength)
	if err != nil {
		return nil, err
	}
	defer func() {
		clear(aesKey)
		clear(hmacKey)
	}()

	if subtle.ConstantTimeCompare(storedPWV, derivedPWV[:]) != 1 {
		return nil, vfs.ErrInvalidPassword
	}

	ctr, err := newWinZipCTR(aesKey)
	if err != nil {
		return nil, err
	}
	authDec := &authDecryptReader{
		raw:       rawReader,
		ctr:       ctr,
		mac:       hmac.New(sha1.New, hmacKey),
		remaining: cipherLen,
	}

	decomp, err := wrapInnerDecompressorSized(authDec, ae.ActualMethod, int64(f.UncompressedSize64))
	if err != nil {
		return nil, err
	}

	if ae.Version == AE1 {
		return &crc32VerifyCloser{
			rc:       decomp,
			hash:     crc32.NewIEEE(),
			expected: f.CRC32,
		}, nil
	}
	return decomp, nil
}

type authDecryptReader struct {
	raw       io.Reader
	ctr       *winzipCTR
	mac       hash.Hash
	remaining int64
	verified  bool
}

func (r *authDecryptReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		if err := r.verifyTagOnce(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.raw.Read(p)
	if n > 0 {
		chunk := p[:n]
		r.mac.Write(chunk)
		r.ctr.XORKeyStream(chunk, chunk)
		r.remaining -= int64(n)
	}
	if r.remaining == 0 {
		if verr := r.verifyTagOnce(); verr != nil {
			return n, verr
		}
		if err == nil {
			err = io.EOF
		}
	} else if errors.Is(err, io.EOF) {
		return n, ErrTruncatedStream
	}
	return n, err
}

func (r *authDecryptReader) verifyTagOnce() error {
	if r.verified {
		return nil
	}
	r.verified = true
	var storedTag [hmacTagLen]byte
	if _, err := io.ReadFull(r.raw, storedTag[:]); err != nil {
		return ErrTruncatedStream
	}
	computed := r.mac.Sum(nil)[:hmacTagLen]
	if !hmac.Equal(computed, storedTag[:]) {
		return fmt.Errorf("%w (%w)", vfs.ErrInvalidPassword, ErrHMACMismatch)
	}
	return nil
}

type crc32VerifyCloser struct {
	rc       io.ReadCloser
	hash     hash.Hash32
	expected uint32
}

func (c *crc32VerifyCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		_, _ = c.hash.Write(p[:n])
	}
	if errors.Is(err, io.EOF) && c.hash.Sum32() != c.expected {
		return n, ErrCRC32Mismatch
	}
	return n, err
}

func (c *crc32VerifyCloser) Close() error { return c.rc.Close() }

func wrapInnerDecompressor(r io.Reader, method uint16) (io.ReadCloser, error) {
	return wrapInnerDecompressorSized(r, method, -1)
}

func wrapInnerDecompressorSized(r io.Reader, method uint16, uncompSize int64) (io.ReadCloser, error) {
	switch method {
	case MethodStore:
		return io.NopCloser(r), nil
	case MethodDeflate:
		return acquireFlateReader(r), nil
	case MethodDeflate64:
		return newDeflate64Reader(r), nil
	case MethodBZip2:
		return newZipBZip2Reader(r), nil
	case MethodLZMA:
		return newZipLZMAReader(r), nil
	case MethodZstd, MethodZstdLegacy:
		return newZipZstdReader(r), nil
	case MethodXZ:
		return newZipXZReader(r), nil
	case MethodPPMd:
		return newZipPPMdReader(r, uncompSize), nil
	default:
		return nil, fmt.Errorf("%w: method %d", ErrUnsupportedCodec, method)
	}
}

// encryptWinZipAESPayload encrypts an already-compressed payload into a complete WinZip AE-2 blob
// (salt || pwv || AES-CTR ciphertext || HMAC-SHA1-80 tag) in one stateless call safe for multi-core workers.
func encryptWinZipAESPayload(plainComp []byte, password []byte, strength AESStrength) ([]byte, error) {
	if len(password) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	saltLen, err := strength.SaltLen()
	if err != nil {
		return nil, err
	}

	totalLen := saltLen + pwvLen + len(plainComp) + hmacTagLen
	out := make([]byte, totalLen)
	salt := out[:saltLen]
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}

	aesKey, hmacKey, pwv, err := deriveWinZipKeys(password, salt, strength)
	if err != nil {
		return nil, err
	}
	ctr, err := newWinZipCTR(aesKey)
	clear(aesKey)
	if err != nil {
		clear(hmacKey)
		return nil, err
	}

	copy(out[saltLen:saltLen+pwvLen], pwv[:])
	cipherStart := saltLen + pwvLen
	cipherEnd := cipherStart + len(plainComp)
	cipherSlice := out[cipherStart:cipherEnd]
	if len(plainComp) > 0 {
		ctr.XORKeyStream(cipherSlice, plainComp)
	}

	mac := hmac.New(sha1.New, hmacKey)
	clear(hmacKey)
	if len(cipherSlice) > 0 {
		mac.Write(cipherSlice)
	}
	var tagBuf [20]byte
	copy(out[cipherEnd:], mac.Sum(tagBuf[:0])[:hmacTagLen])
	return out, nil
}

// CreateWinZipAES opens a streaming WinZip AE-2 (AES-256) writer over zw.CreateRaw(fh).
func CreateWinZipAES(
	zw *kpzip.Writer,
	fh *kpzip.FileHeader,
	password []byte,
	strength AESStrength,
	level int,
) (io.WriteCloser, error) {
	if len(password) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	saltLen, err := strength.SaltLen()
	if err != nil {
		return nil, err
	}

	innerMethod := fh.Method
	if innerMethod == MethodWinZipAES {
		innerMethod = MethodDeflate
	}
	switch innerMethod {
	case MethodStore, MethodDeflate, MethodZstd, MethodBZip2, MethodLZMA, MethodXZ:
	default:
		return nil, fmt.Errorf("%w: method %d", ErrUnsupportedCodec, innerMethod)
	}

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	aesKey, hmacKey, pwv, err := deriveWinZipKeys(password, salt, strength)
	if err != nil {
		return nil, err
	}
	ctr, err := newWinZipCTR(aesKey)
	if err != nil {
		clear(aesKey)
		clear(hmacKey)
		return nil, err
	}
	clear(aesKey)

	prepareRawAESHeader(fh, WinZipExtra{
		Version:      AE2,
		Strength:     strength,
		ActualMethod: innerMethod,
	}, true)

	rawOut, err := zw.CreateRaw(fh)
	if err != nil {
		clear(hmacKey)
		return nil, err
	}

	if _, err := rawOut.Write(salt); err != nil {
		clear(hmacKey)
		return nil, err
	}
	if _, err := rawOut.Write(pwv[:]); err != nil {
		clear(hmacKey)
		return nil, err
	}

	mac := hmac.New(sha1.New, hmacKey)
	clear(hmacKey)

	encSink := &ctrEncryptMACWriter{
		dst: rawOut,
		ctr: ctr,
		mac: mac,
	}
	compWriter, err := wrapInnerCompressor(encSink, innerMethod, level)
	if err != nil {
		return nil, err
	}

	return &aesEntryWriteCloser{
		fh:       fh,
		rawOut:   rawOut,
		comp:     compWriter,
		encSink:  encSink,
		overhead: uint64(saltLen + pwvLen + hmacTagLen),
	}, nil
}

type ctrEncryptMACWriter struct {
	dst         io.Writer
	ctr         *winzipCTR
	mac         hash.Hash
	scratch     [32 << 10]byte
	cipherBytes uint64
}

func (w *ctrEncryptMACWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > len(w.scratch) {
			chunk = p[:len(w.scratch)]
		}
		buf := w.scratch[:len(chunk)]
		w.ctr.XORKeyStream(buf, chunk)
		w.mac.Write(buf)
		n, err := w.dst.Write(buf)
		w.cipherBytes += uint64(n)
		total += n
		if err != nil {
			return total, err
		}
		p = p[len(chunk):]
	}
	return total, nil
}

type aesEntryWriteCloser struct {
	fh       *kpzip.FileHeader
	rawOut   io.Writer
	comp     io.WriteCloser
	encSink  *ctrEncryptMACWriter
	overhead uint64
	rawBytes uint64
	closed   bool
}

func (w *aesEntryWriteCloser) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("zip/aes: write to closed entry")
	}
	n, err := w.comp.Write(p)
	w.rawBytes += uint64(n)
	return n, err
}

func (w *aesEntryWriteCloser) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.comp.Close(); err != nil {
		return err
	}

	tag := w.encSink.mac.Sum(nil)[:hmacTagLen]
	if _, err := w.rawOut.Write(tag); err != nil {
		return err
	}

	// Synchronize both 64-bit and 32-bit size fields on fh before zip.Writer emits the Data Descriptor.
	compTotal := w.overhead + w.encSink.cipherBytes
	w.fh.CRC32 = 0
	w.fh.CompressedSize64 = compTotal
	w.fh.UncompressedSize64 = w.rawBytes
	if compTotal > math.MaxUint32 || w.rawBytes > math.MaxUint32 {
		w.fh.CompressedSize = math.MaxUint32
		w.fh.UncompressedSize = math.MaxUint32
	} else {
		w.fh.CompressedSize = uint32(compTotal)
		w.fh.UncompressedSize = uint32(w.rawBytes)
	}
	return nil
}

func wrapInnerCompressor(w io.Writer, method uint16, level int) (io.WriteCloser, error) {
	return newZipCodecWriter(w, method, level, 1)
}

func newZipCodecWriter(w io.Writer, method uint16, level, concurrency int) (io.WriteCloser, error) {
	if concurrency <= 0 {
		concurrency = 1
	}
	switch method {
	case MethodStore:
		return nopWriteCloser{w}, nil
	case MethodDeflate:
		fw, idx, err := acquireFlateWriter(w, level)
		if err != nil {
			return nil, err
		}
		return &pooledFlateWriteCloser{fw: fw, idx: idx}, nil
	case MethodZstd:
		encLevel := zstd.SpeedDefault
		if level >= 7 {
			encLevel = zstd.SpeedBetterCompression
		} else if level <= 2 && level > 0 {
			encLevel = zstd.SpeedFastest
		}
		return zstd.NewWriter(w, zstd.WithEncoderLevel(encLevel), zstd.WithEncoderConcurrency(concurrency))
	case MethodBZip2:
		bzLvl := max(1, min(level, 9))
		if level == 0 {
			bzLvl = 6
		}
		return dsbz2.NewWriter(w, &dsbz2.WriterConfig{Level: bzLvl})
	case MethodLZMA:
		dict := 1 << 20
		if level <= 2 {
			dict = 256 << 10
		} else if level >= 7 {
			dict = 4 << 20
		}
		return newZipLZMAWriter(w, dict, level)
	case MethodXZ:
		dict := 1 << 20
		if level <= 2 {
			dict = 256 << 10
		} else if level >= 7 {
			dict = 4 << 20
		}
		matcher := lzma.BinaryTree
		if level <= 3 {
			matcher = lzma.HashTable4
		}
		return &lazyZipCompWriter{
			dst: w,
			init: func(dst io.Writer) (io.WriteCloser, error) {
				return (uxz.WriterConfig{DictCap: dict, Matcher: matcher, CheckSum: uxz.CRC64}).NewWriter(dst)
			},
		}, nil
	default:
		return nil, fmt.Errorf("%w: method %d", ErrUnsupportedCodec, method)
	}
}

type zipLZMAStripWriter struct {
	dst        io.Writer
	hdr        [13]byte
	hdrBytes   int
	wroteFrame bool
}

func (s *zipLZMAStripWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if s.hdrBytes < len(s.hdr) {
		take := min(len(s.hdr)-s.hdrBytes, len(p))
		copy(s.hdr[s.hdrBytes:], p[:take])
		s.hdrBytes += take
		p = p[take:]
		if s.hdrBytes == len(s.hdr) && !s.wroteFrame {
			s.wroteFrame = true
			// APPNOTE 5.8.8: 2B LZMA version (0x13, 0x00) + 2B propSize (5) + 5B LZMA properties.
			var frame [9]byte
			frame[0] = 0x13
			frame[1] = 0x00
			binary.LittleEndian.PutUint16(frame[2:4], 5)
			copy(frame[4:9], s.hdr[0:5])
			if _, err := s.dst.Write(frame[:]); err != nil {
				return 0, err
			}
		}
	}
	if len(p) > 0 {
		if _, err := s.dst.Write(p); err != nil {
			return 0, err
		}
	}
	return origLen, nil
}

type zipLZMAWriteCloser struct {
	lw *lzma.Writer
}

func newZipLZMAWriter(dst io.Writer, dictCap, level int) (io.WriteCloser, error) {
	matcher := lzma.BinaryTree
	if level <= 3 {
		matcher = lzma.HashTable4
	}
	strip := &zipLZMAStripWriter{dst: dst}
	lw, err := (lzma.WriterConfig{
		DictCap:   dictCap,
		Matcher:   matcher,
		EOSMarker: true,
	}).NewWriter(strip)
	if err != nil {
		return nil, err
	}
	return &zipLZMAWriteCloser{lw: lw}, nil
}

func (z *zipLZMAWriteCloser) Write(p []byte) (int, error) { return z.lw.Write(p) }
func (z *zipLZMAWriteCloser) Close() error                { return z.lw.Close() }

type lazyZipCompWriter struct {
	dst   io.Writer
	init  func(io.Writer) (io.WriteCloser, error)
	inner io.WriteCloser
}

func (l *lazyZipCompWriter) ensure() error {
	if l.inner != nil {
		return nil
	}
	w, err := l.init(l.dst)
	if err != nil {
		return err
	}
	l.inner = w
	return nil
}

func (l *lazyZipCompWriter) Write(p []byte) (int, error) {
	if err := l.ensure(); err != nil {
		return 0, err
	}
	return l.inner.Write(p)
}

func (l *lazyZipCompWriter) Close() error {
	if err := l.ensure(); err != nil {
		return err
	}
	return l.inner.Close()
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func prepareRawAESHeader(fh *kpzip.FileHeader, ae WinZipExtra, streaming bool) {
	fh.Method = MethodWinZipAES
	fh.CRC32 = 0
	fh.CreatorVersion = (fh.CreatorVersion & 0xff00) | zipVersionAES
	fh.ReaderVersion = max(fh.ReaderVersion, zipVersionAES)
	fh.Flags |= flagEncrypted
	if streaming {
		fh.Flags |= flagDataDescriptor
	} else {
		fh.Flags &^= flagDataDescriptor
	}
	if requiresUTF8Flag(fh.Name) || requiresUTF8Flag(fh.Comment) {
		fh.Flags |= flagUTF8
	}
	if fh.Modified.IsZero() {
		fh.Modified = time.Now().UTC()
	}
	fh.SetModTime(fh.Modified)
	var extTime [9]byte
	binary.LittleEndian.PutUint16(extTime[0:2], ExtraIDExtTime)
	binary.LittleEndian.PutUint16(extTime[2:4], 5)
	extTime[4] = 1
	binary.LittleEndian.PutUint32(extTime[5:9], uint32(fh.Modified.Unix()))
	fh.Extra = append(fh.Extra, extTime[:]...)
	fh.Extra = AppendWinZipExtra(fh.Extra, ae)
}

func requiresUTF8Flag(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7d || r == 0x5c {
			return true
		}
	}
	return false
}
