// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"crypto/rand"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"time"

	kpzip "github.com/klauspost/compress/zip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const zipCryptoHeaderLen = 12

// zipCryptoState implements the classic 96-bit PKWARE stream cipher for read-only legacy compatibility.
type zipCryptoState struct {
	keys [3]uint32
}

func newZipCryptoState(password []byte) zipCryptoState {
	st := zipCryptoState{
		keys: [3]uint32{0x12345678, 0x23456789, 0x34567890},
	}
	for _, b := range password {
		st.updateKeys(b)
	}
	return st
}

func (s *zipCryptoState) updateKeys(b byte) {
	s.keys[0] = crc32UpdateByte(s.keys[0], b)
	s.keys[1] = (s.keys[1]+(s.keys[0]&0xff))*134775813 + 1
	s.keys[2] = crc32UpdateByte(s.keys[2], byte(s.keys[1]>>24))
}

func (s *zipCryptoState) magicByte() byte {
	t := (s.keys[2] & 0xffff) | 2
	return byte(((t * (t ^ 1)) >> 8) & 0xff)
}

func (s *zipCryptoState) decryptByte(c byte) byte {
	p := c ^ s.magicByte()
	s.updateKeys(p)
	return p
}

func (s *zipCryptoState) encryptByte(p byte) byte {
	t := s.magicByte()
	s.updateKeys(p)
	return p ^ t
}

func crc32UpdateByte(crc uint32, b byte) uint32 {
	return crc32.IEEETable[(crc^uint32(b))&0xff] ^ (crc >> 8)
}

func encryptZipCryptoPayload(compPayload []byte, rawCRC uint32, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	var hdr [zipCryptoHeaderLen]byte
	if _, err := io.ReadFull(rand.Reader, hdr[:zipCryptoHeaderLen-1]); err != nil {
		return nil, err
	}
	hdr[zipCryptoHeaderLen-1] = byte(rawCRC >> 24)

	st := newZipCryptoState(password)
	out := make([]byte, zipCryptoHeaderLen+len(compPayload))
	for i := range hdr {
		out[i] = st.encryptByte(hdr[i])
	}
	for i, b := range compPayload {
		out[zipCryptoHeaderLen+i] = st.encryptByte(b)
	}
	return out, nil
}

// CreateLegacyZipCrypto creates an encrypted ZIP entry using classic PKWARE ZipCrypto for compatibility.
func CreateLegacyZipCrypto(zw rawEntryCreator, fh *kpzip.FileHeader, password []byte, level int) (io.WriteCloser, error) {
	if len(password) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	if fh.Modified.IsZero() {
		fh.Modified = time.Now().UTC()
	}
	fh.SetModTime(fh.Modified)
	fh.Flags |= flagEncrypted | flagDataDescriptor
	if requiresUTF8Flag(fh.Name) || requiresUTF8Flag(fh.Comment) {
		fh.Flags |= flagUTF8
	}

	rawOut, err := zw.CreateRaw(fh)
	if err != nil {
		return nil, err
	}

	var encHdr [zipCryptoHeaderLen]byte
	if _, err := io.ReadFull(rand.Reader, encHdr[:zipCryptoHeaderLen-1]); err != nil {
		return nil, err
	}
	encHdr[zipCryptoHeaderLen-1] = byte(fh.ModifiedTime >> 8)

	st := newZipCryptoState(password)
	for i := range encHdr {
		encHdr[i] = st.encryptByte(encHdr[i])
	}
	if _, err := rawOut.Write(encHdr[:]); err != nil {
		return nil, err
	}

	encSink := &zipCryptoWriter{
		dst:   rawOut,
		st:    st,
		bytes: zipCryptoHeaderLen,
	}
	compWriter, err := wrapInnerCompressor(encSink, fh.Method, level)
	if err != nil {
		return nil, err
	}
	return &zipCryptoEntryWriteCloser{
		fh:      fh,
		comp:    compWriter,
		encSink: encSink,
		crc:     crc32.NewIEEE(),
	}, nil
}

// OpenLegacyZipCrypto decrypts a classic PKWARE ZipCrypto-protected entry for backward compatibility.
func OpenLegacyZipCrypto(f *kpzip.File, password []byte) (io.ReadCloser, error) {
	if len(password) == 0 {
		return nil, vfs.ErrPasswordRequired
	}
	if f.CompressedSize64 < zipCryptoHeaderLen {
		return nil, ErrTruncatedStream
	}
	raw, err := f.OpenRaw()
	if err != nil {
		return nil, err
	}

	var encHdr [zipCryptoHeaderLen]byte
	if _, err := io.ReadFull(raw, encHdr[:]); err != nil {
		return nil, ErrTruncatedStream
	}

	st := newZipCryptoState(password)
	for i := range encHdr {
		encHdr[i] = st.decryptByte(encHdr[i])
	}

	// Per APPNOTE 6.1.3: check byte is high byte of ModifiedTime when bit 3 (data descriptor) is set,
	// or high byte of CRC-32 otherwise. Some archivers emit either when CRC-32 is non-zero.
	checkByte := encHdr[zipCryptoHeaderLen-1]
	crcCheck := byte(f.CRC32 >> 24)
	timeCheck := byte(f.ModifiedTime >> 8)
	var valid bool
	if f.CRC32 != 0 {
		valid = (checkByte == crcCheck) || (checkByte == timeCheck)
	} else if f.Flags&flagDataDescriptor != 0 {
		valid = (checkByte == timeCheck)
	} else {
		valid = (checkByte == crcCheck)
	}
	if !valid {
		return nil, vfs.ErrInvalidPassword
	}

	cipherStream := &zipCryptoReader{
		raw: io.LimitReader(raw, int64(f.CompressedSize64-zipCryptoHeaderLen)),
		st:  st,
	}
	decomp, err := wrapInnerDecompressorSized(cipherStream, f.Method, int64(f.UncompressedSize64))
	if err != nil {
		return nil, err
	}
	return &crc32VerifyCloser{
		rc:       decomp,
		hash:     crc32.NewIEEE(),
		expected: f.CRC32,
	}, nil
}

type zipCryptoReader struct {
	raw io.Reader
	st  zipCryptoState
}

func (s *zipCryptoState) decryptSlice(p []byte) {
	k0, k1, k2 := s.keys[0], s.keys[1], s.keys[2]
	tab := crc32.IEEETable
	for i, c := range p {
		t := (k2 & 0xffff) | 2
		b := c ^ byte((t*(t^1))>>8)
		p[i] = b
		k0 = tab[(k0^uint32(b))&0xff] ^ (k0 >> 8)
		k1 = (k1+(k0&0xff))*134775813 + 1
		k2 = tab[(k2^uint32(byte(k1>>24)))&0xff] ^ (k2 >> 8)
	}
	s.keys[0], s.keys[1], s.keys[2] = k0, k1, k2
}

func (s *zipCryptoState) encryptSlice(dst, src []byte) {
	k0, k1, k2 := s.keys[0], s.keys[1], s.keys[2]
	tab := crc32.IEEETable
	_ = dst[len(src)-1]
	for i, p := range src {
		t := (k2 & 0xffff) | 2
		dst[i] = p ^ byte((t*(t^1))>>8)
		k0 = tab[(k0^uint32(p))&0xff] ^ (k0 >> 8)
		k1 = (k1+(k0&0xff))*134775813 + 1
		k2 = tab[(k2^uint32(byte(k1>>24)))&0xff] ^ (k2 >> 8)
	}
	s.keys[0], s.keys[1], s.keys[2] = k0, k1, k2
}

func (r *zipCryptoReader) Read(p []byte) (int, error) {
	n, err := r.raw.Read(p)
	if n > 0 {
		r.st.decryptSlice(p[:n])
	}
	return n, err
}

type zipCryptoWriter struct {
	dst   io.Writer
	st    zipCryptoState
	buf   [16 << 10]byte
	bytes uint64
}

func (w *zipCryptoWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		take := min(len(p), len(w.buf))
		w.st.encryptSlice(w.buf[:take], p[:take])
		n, err := w.dst.Write(w.buf[:take])
		w.bytes += uint64(n)
		total += n
		if err != nil {
			return total, err
		}
		p = p[take:]
	}
	return total, nil
}

type zipCryptoEntryWriteCloser struct {
	fh       *kpzip.FileHeader
	comp     io.WriteCloser
	encSink  *zipCryptoWriter
	crc      hash.Hash32
	rawBytes uint64
	closed   bool
}

func (w *zipCryptoEntryWriteCloser) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("zip/zipcrypto: write to closed entry")
	}
	n, err := w.comp.Write(p)
	if n > 0 {
		_, _ = w.crc.Write(p[:n])
		w.rawBytes += uint64(n)
	}
	return n, err
}

func (w *zipCryptoEntryWriteCloser) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.comp.Close(); err != nil {
		return err
	}
	w.fh.CRC32 = w.crc.Sum32()
	w.fh.CompressedSize64 = w.encSink.bytes
	w.fh.UncompressedSize64 = w.rawBytes
	if w.encSink.bytes > math.MaxUint32 || w.rawBytes > math.MaxUint32 {
		w.fh.CompressedSize = math.MaxUint32
		w.fh.UncompressedSize = math.MaxUint32
	} else {
		w.fh.CompressedSize = uint32(w.encSink.bytes)
		w.fh.UncompressedSize = uint32(w.rawBytes)
	}
	return nil
}
