// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"math/bits"
	"runtime"
	"sync"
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
	winzipChunkSize int    = 128 << 10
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

// deriveWinZipKeys computes RFC 8018 PBKDF2-HMAC-SHA1 (1000 rounds) using the 4-way AVX2
// assembly kernel on amd64 or the zero-alloc stack HMAC-SHA1 scalar fallback.
func deriveWinZipKeys(password, salt []byte, strength AESStrength) (aesKey, hmacKey []byte, pwv [2]byte, err error) {
	var buf [80]byte
	defer clear(buf[:])

	keyLen, pwv, err := deriveWinZipKeysFixed(&buf, password, salt, strength)
	if err != nil {
		return nil, nil, pwv, err
	}
	aesKey = bytes.Clone(buf[:keyLen])
	hmacKey = bytes.Clone(buf[keyLen : 2*keyLen])
	return aesKey, hmacKey, pwv, nil
}

var forceScalarWinZipCTR bool

var aesSbox = [256]byte{
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
}

var aesRcon = [10]byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}

func aesSubWord(w uint32) uint32 {
	return uint32(aesSbox[w>>24])<<24 |
		uint32(aesSbox[(w>>16)&0xff])<<16 |
		uint32(aesSbox[(w>>8)&0xff])<<8 |
		uint32(aesSbox[w&0xff])
}

// winzipCTR implements Brian Gladman's little-endian AES-CTR mode (128-bit counter starting at 1).
type winzipCTR struct {
	block   cipher.Block
	nr      int
	xk      [60]uint32
	counter [aes.BlockSize]byte
	ksBuf   [64 * aes.BlockSize]byte
	ksPos   int
	ksEnd   int
}

var winzipCTRPool = sync.Pool{
	New: func() any {
		return new(winzipCTR)
	},
}

func (c *winzipCTR) initKey(aesKey []byte) error {
	var nr int
	switch len(aesKey) {
	case 16:
		nr = 10
	case 24:
		nr = 12
	case 32:
		nr = 14
	default:
		return aes.KeySizeError(len(aesKey))
	}

	c.nr = nr
	clear(c.counter[:])
	c.ksPos = 0
	c.ksEnd = 0

	if !canUseWinZipAESNI() {
		b, err := aes.NewCipher(aesKey)
		if err != nil {
			return err
		}
		c.block = b
	} else {
		c.block = nil
	}

	var w [60]uint32
	defer clear(w[:])

	nk := len(aesKey) / 4
	for i := range nk {
		w[i] = binary.BigEndian.Uint32(aesKey[4*i : 4*i+4])
	}
	totalWords := (nr + 1) * 4
	for i := nk; i < totalWords; i++ {
		t := w[i-1]
		if i%nk == 0 {
			t = aesSubWord(bits.RotateLeft32(t, 8)) ^ (uint32(aesRcon[i/nk-1]) << 24)
		} else if nk > 6 && i%nk == 4 {
			t = aesSubWord(t)
		}
		w[i] = w[i-nk] ^ t
	}
	for i := range totalWords {
		c.xk[i] = bits.ReverseBytes32(w[i])
	}
	return nil
}

func newWinZipCTR(aesKey []byte) (*winzipCTR, error) {
	ctr := new(winzipCTR)
	if err := ctr.initKey(aesKey); err != nil {
		return nil, err
	}
	return ctr, nil
}

func acquireWinZipCTR(aesKey []byte) (*winzipCTR, error) {
	ctr := winzipCTRPool.Get().(*winzipCTR)
	if err := ctr.initKey(aesKey); err != nil {
		releaseWinZipCTR(ctr)
		return nil, err
	}
	return ctr, nil
}

func releaseWinZipCTR(c *winzipCTR) {
	if c == nil {
		return
	}
	c.block = nil
	c.nr = 0
	c.ksPos = 0
	c.ksEnd = 0
	clear(c.xk[:])
	clear(c.counter[:])
	clear(c.ksBuf[:])
	winzipCTRPool.Put(c)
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
	useAESNI := canUseWinZipAESNI()
	for len(src) > 0 {
		if c.ksPos < c.ksEnd {
			n := simd.XorBytes(dst, src, c.ksBuf[c.ksPos:c.ksEnd])
			c.ksPos += n
			dst = dst[n:]
			src = src[n:]
			continue
		}
		if len(src) >= 128 && useAESNI {
			chunks8 := len(src) / 128
			neededBlocks := uint64(chunks8) * 8
			lo := binary.LittleEndian.Uint64(c.counter[:8])
			if ^uint64(0)-lo >= neededBlocks {
				hi := binary.LittleEndian.Uint64(c.counter[8:16])
				aesCTRBlocks8Asm(c.nr, &c.xk, &dst[0], &src[0], chunks8, lo, hi)
				binary.LittleEndian.PutUint64(c.counter[:8], lo+neededBlocks)
				processed := chunks8 * 128
				dst = dst[processed:]
				src = src[processed:]
				continue
			}
		}

		neededBlocks := min((len(src)+aes.BlockSize-1)/aes.BlockSize, 64)
		c.ksEnd = neededBlocks * aes.BlockSize
		c.ksPos = 0
		if useAESNI {
			for off := 0; off < c.ksEnd; off += aes.BlockSize {
				c.incLittleEndian()
				aesEncryptBlockAsm(c.nr, &c.xk, &c.ksBuf[off], &c.counter[0])
			}
		} else {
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

	var headerArr [18]byte
	headerBuf := headerArr[:saltLen+pwvLen]
	if _, err := io.ReadFull(rawReader, headerBuf); err != nil {
		return nil, ErrTruncatedStream
	}
	salt := headerBuf[:saltLen]
	storedPWV := headerBuf[saltLen:]

	var keyBuf [80]byte
	defer clear(keyBuf[:])

	keyLen, derivedPWV, err := deriveWinZipKeysFixed(&keyBuf, password, salt, ae.Strength)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(storedPWV, derivedPWV[:]) != 1 {
		return nil, vfs.ErrInvalidPassword
	}

	ctr, err := acquireWinZipCTR(keyBuf[:keyLen])
	if err != nil {
		return nil, err
	}
	mac := acquireWinZipHMAC(keyBuf[keyLen : 2*keyLen])

	authDec := &authDecryptReader{
		raw:       rawReader,
		ctr:       ctr,
		mac:       mac,
		remaining: cipherLen,
	}

	decomp, err := wrapInnerDecompressorSized(authDec, ae.ActualMethod, int64(f.UncompressedSize64))
	if err != nil {
		authDec.release()
		return nil, err
	}

	wrapped := &authDecryptCloser{
		rc:      decomp,
		authDec: authDec,
	}

	if ae.Version == AE1 {
		return &crc32VerifyCloser{
			rc:       wrapped,
			hash:     crc32.NewIEEE(),
			expected: f.CRC32,
		}, nil
	}
	return wrapped, nil
}

type authDecryptCloser struct {
	rc      io.ReadCloser
	authDec *authDecryptReader
}

func (a *authDecryptCloser) Read(p []byte) (int, error) {
	return a.rc.Read(p)
}

func (a *authDecryptCloser) Close() error {
	err := a.rc.Close()
	a.authDec.release()
	return err
}

type authDecryptReader struct {
	raw       io.Reader
	ctr       *winzipCTR
	mac       *winzipHMAC
	remaining int64
	verified  bool
	released  bool
}

func (r *authDecryptReader) release() {
	if r.released {
		return
	}
	r.released = true
	if r.ctr != nil {
		releaseWinZipCTR(r.ctr)
		r.ctr = nil
	}
	if r.mac != nil {
		releaseWinZipHMAC(r.mac)
		r.mac = nil
	}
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
		_, _ = r.mac.Write(chunk)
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
	defer r.release()

	var storedTag [hmacTagLen]byte
	if _, err := io.ReadFull(r.raw, storedTag[:]); err != nil {
		return ErrTruncatedStream
	}
	var computed [hmacTagLen]byte
	r.mac.SumTag(&computed)
	if !hmac.Equal(computed[:], storedTag[:]) {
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

// encryptWinZipAESPayloadInto encrypts plainComp into dst (growing only if cap(dst) < totalLen)
// and returns the exact WinZip AE-2 blob slice (salt || pwv || AES-CTR ciphertext || HMAC-SHA1-80 tag).
func encryptWinZipAESPayloadInto(dst, plainComp, password []byte, strength AESStrength) ([]byte, error) {
	if len(password) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	saltLen, err := strength.SaltLen()
	if err != nil {
		return nil, err
	}

	totalLen := saltLen + pwvLen + len(plainComp) + hmacTagLen
	var out []byte
	if cap(dst) >= totalLen {
		out = dst[:totalLen]
	} else {
		out = make([]byte, totalLen)
	}

	salt := out[:saltLen]
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}

	var keyBuf [80]byte
	defer clear(keyBuf[:])

	keyLen, pwv, err := deriveWinZipKeysFixed(&keyBuf, password, salt, strength)
	if err != nil {
		return nil, err
	}

	ctr, err := acquireWinZipCTR(keyBuf[:keyLen])
	if err != nil {
		return nil, err
	}
	defer releaseWinZipCTR(ctr)

	mac := acquireWinZipHMAC(keyBuf[keyLen : 2*keyLen])
	defer releaseWinZipHMAC(mac)

	copy(out[saltLen:saltLen+pwvLen], pwv[:])
	cipherStart := saltLen + pwvLen
	cipherEnd := cipherStart + len(plainComp)
	cipherSlice := out[cipherStart:cipherEnd]

	// Encrypt and authenticate in L2-cache-hot 128 KiB stripes aligned to aesCTRBlocks8Asm & sha1.blockAVX2.
	if len(plainComp) >= 512<<10 && runtime.GOMAXPROCS(0) > 1 {
		ch := make(chan [2]int, 2)
		macDone := make(chan struct{})
		go func() {
			defer close(macDone)
			for span := range ch {
				_, _ = mac.Write(cipherSlice[span[0]:span[1]])
			}
		}()
		for off := 0; off < len(plainComp); off += winzipChunkSize {
			end := min(off+winzipChunkSize, len(plainComp))
			ctr.XORKeyStream(cipherSlice[off:end], plainComp[off:end])
			ch <- [2]int{off, end}
		}
		close(ch)
		<-macDone
	} else {
		for off := 0; off < len(plainComp); off += winzipChunkSize {
			end := min(off+winzipChunkSize, len(plainComp))
			cChunk := cipherSlice[off:end]
			ctr.XORKeyStream(cChunk, plainComp[off:end])
			_, _ = mac.Write(cChunk)
		}
	}

	var tagBuf [hmacTagLen]byte
	mac.SumTag(&tagBuf)
	copy(out[cipherEnd:], tagBuf[:])
	return out, nil
}

// encryptWinZipAESPayload encrypts an already-compressed payload into a complete WinZip AE-2 blob
// (salt || pwv || AES-CTR ciphertext || HMAC-SHA1-80 tag) in one stateless call safe for multi-core workers.
func encryptWinZipAESPayload(plainComp []byte, password []byte, strength AESStrength) ([]byte, error) {
	return encryptWinZipAESPayloadInto(nil, plainComp, password, strength)
}

var winzipScratch128KPool = sync.Pool{
	New: func() any {
		b := make([]byte, winzipChunkSize)
		return &b
	},
}

// CreateWinZipAES opens a streaming WinZip AE-2 (AES-256) writer over zw.CreateRaw(fh).
func CreateWinZipAES(
	zw rawEntryCreator,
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

	var saltArr [16]byte
	salt := saltArr[:saltLen]
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}

	var keyBuf [80]byte
	defer clear(keyBuf[:])

	keyLen, pwv, err := deriveWinZipKeysFixed(&keyBuf, password, salt, strength)
	if err != nil {
		return nil, err
	}
	ctr, err := acquireWinZipCTR(keyBuf[:keyLen])
	if err != nil {
		return nil, err
	}

	prepareRawAESHeader(fh, WinZipExtra{
		Version:      AE2,
		Strength:     strength,
		ActualMethod: innerMethod,
	}, true)

	rawOut, err := zw.CreateRaw(fh)
	if err != nil {
		releaseWinZipCTR(ctr)
		return nil, err
	}

	if _, err := rawOut.Write(salt); err != nil {
		releaseWinZipCTR(ctr)
		return nil, err
	}
	if _, err := rawOut.Write(pwv[:]); err != nil {
		releaseWinZipCTR(ctr)
		return nil, err
	}

	mac := acquireWinZipHMAC(keyBuf[keyLen : 2*keyLen])
	bufPtr := winzipScratch128KPool.Get().(*[]byte)

	encSink := &ctrEncryptMACWriter{
		dst:    rawOut,
		ctr:    ctr,
		mac:    mac,
		bufPtr: bufPtr,
		buf:    *bufPtr,
	}
	compWriter, err := wrapInnerCompressor(encSink, innerMethod, level)
	if err != nil {
		encSink.release()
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
	mac         *winzipHMAC
	bufPtr      *[]byte
	buf         []byte
	bufLen      int
	cipherBytes uint64
}

func (w *ctrEncryptMACWriter) flushBuf() error {
	if w.bufLen == 0 {
		return nil
	}
	chunk := w.buf[:w.bufLen]
	w.ctr.XORKeyStream(chunk, chunk)
	_, _ = w.mac.Write(chunk)
	n, err := w.dst.Write(chunk)
	w.cipherBytes += uint64(n)
	w.bufLen = 0
	return err
}

func (w *ctrEncryptMACWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if w.bufLen == 0 && len(p) >= len(w.buf) {
			chunk := p[:len(w.buf)]
			w.ctr.XORKeyStream(w.buf, chunk)
			_, _ = w.mac.Write(w.buf)
			n, err := w.dst.Write(w.buf)
			w.cipherBytes += uint64(n)
			total += n
			if err != nil {
				return total, err
			}
			p = p[len(w.buf):]
			continue
		}
		space := len(w.buf) - w.bufLen
		take := min(len(p), space)
		copy(w.buf[w.bufLen:], p[:take])
		w.bufLen += take
		total += take
		p = p[take:]
		if w.bufLen == len(w.buf) {
			if err := w.flushBuf(); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (w *ctrEncryptMACWriter) release() {
	if w.bufPtr != nil {
		clear(*w.bufPtr)
		winzipScratch128KPool.Put(w.bufPtr)
		w.bufPtr = nil
		w.buf = nil
	}
	if w.ctr != nil {
		releaseWinZipCTR(w.ctr)
		w.ctr = nil
	}
	if w.mac != nil {
		releaseWinZipHMAC(w.mac)
		w.mac = nil
	}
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
	defer w.encSink.release()

	if err := w.comp.Close(); err != nil {
		return err
	}
	if err := w.encSink.flushBuf(); err != nil {
		return err
	}

	var tag [hmacTagLen]byte
	w.encSink.mac.SumTag(&tag)
	if _, err := w.rawOut.Write(tag[:]); err != nil {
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

type zipZstdEncKey struct {
	level       zstd.EncoderLevel
	concurrency int
}

var zipZstdEncPools sync.Map // map[zipZstdEncKey]*sync.Pool

func acquireZipZstdWriter(dst io.Writer, encLevel zstd.EncoderLevel, concurrency int) (*zstd.Encoder, *sync.Pool, error) {
	maxWorkers := max(runtime.GOMAXPROCS(0), 8)
	if maxWorkers > 32 {
		maxWorkers = 32
	}
	workers := min(max(concurrency, 1), maxWorkers)
	key := zipZstdEncKey{level: encLevel, concurrency: workers}
	poolAny, ok := zipZstdEncPools.Load(key)
	if !ok {
		poolAny, _ = zipZstdEncPools.LoadOrStore(key, &sync.Pool{})
	}
	pool := poolAny.(*sync.Pool)
	if enc, _ := pool.Get().(*zstd.Encoder); enc != nil {
		enc.Reset(dst)
		return enc, pool, nil
	}
	enc, err := zstd.NewWriter(dst, zstd.WithEncoderLevel(encLevel), zstd.WithEncoderConcurrency(workers))
	return enc, pool, err
}

func releaseZipZstdWriter(enc *zstd.Encoder, pool *sync.Pool, reusable bool) {
	if enc == nil {
		return
	}
	enc.Reset(io.Discard)
	if reusable && pool != nil {
		pool.Put(enc)
	}
}

type pooledZipZstdWriteCloser struct {
	enc    *zstd.Encoder
	pool   *sync.Pool
	failed bool
}

func (p *pooledZipZstdWriteCloser) Write(b []byte) (int, error) {
	if p.enc == nil {
		return 0, zstd.ErrEncoderClosed
	}
	n, err := p.enc.Write(b)
	if err != nil {
		p.failed = true
	}
	return n, err
}

func (p *pooledZipZstdWriteCloser) Close() error {
	if p.enc == nil {
		return nil
	}
	enc := p.enc
	pool := p.pool
	failed := p.failed
	p.enc = nil
	p.pool = nil
	err := enc.Close()
	releaseZipZstdWriter(enc, pool, err == nil && !failed)
	return err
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
		enc, pool, err := acquireZipZstdWriter(w, encLevel, concurrency)
		if err != nil {
			return nil, err
		}
		return &pooledZipZstdWriteCloser{enc: enc, pool: pool}, nil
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
		matcher := lzma.HashTable4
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
	_ = level
	strip := &zipLZMAStripWriter{dst: dst}
	lw, err := (lzma.WriterConfig{
		DictCap:   dictCap,
		Matcher:   lzma.HashTable4,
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
