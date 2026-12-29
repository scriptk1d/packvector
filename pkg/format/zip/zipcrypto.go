// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"hash/crc32"
	"io"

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

func crc32UpdateByte(crc uint32, b byte) uint32 {
	return crc32.IEEETable[(crc^uint32(b))&0xff] ^ (crc >> 8)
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

func (r *zipCryptoReader) Read(p []byte) (int, error) {
	n, err := r.raw.Read(p)
	for i := range n {
		p[i] = r.st.decryptByte(p[i])
	}
	return n, err
}
