// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"crypto/sha1"
	"encoding/binary"
	"hash"
	"math/bits"
	"sync"
)

const (
	sha1IV0 uint32 = 0x67452301
	sha1IV1 uint32 = 0xEFCDAB89
	sha1IV2 uint32 = 0x98BADCFE
	sha1IV3 uint32 = 0x10325476
	sha1IV4 uint32 = 0xC3D2E1F0
)

type stackSHA1 struct {
	h   [5]uint32
	x   [64]byte
	nx  int
	len uint64
}

func sha1CompressWords(h *[5]uint32, w *[80]uint32) {
	for t := 16; t < 80; t++ {
		w[t] = bits.RotateLeft32(w[t-3]^w[t-8]^w[t-14]^w[t-16], 1)
	}
	a, b, c, d, e := h[0], h[1], h[2], h[3], h[4]
	for t := 0; t < 20; t++ {
		temp := bits.RotateLeft32(a, 5) + (d ^ (b & (c ^ d))) + e + 0x5a827999 + w[t]
		e = d
		d = c
		c = bits.RotateLeft32(b, 30)
		b = a
		a = temp
	}
	for t := 20; t < 40; t++ {
		temp := bits.RotateLeft32(a, 5) + (b ^ c ^ d) + e + 0x6ed9eba1 + w[t]
		e = d
		d = c
		c = bits.RotateLeft32(b, 30)
		b = a
		a = temp
	}
	for t := 40; t < 60; t++ {
		temp := bits.RotateLeft32(a, 5) + ((b & c) | (d & (b | c))) + e + 0x8f1bbcdc + w[t]
		e = d
		d = c
		c = bits.RotateLeft32(b, 30)
		b = a
		a = temp
	}
	for t := 60; t < 80; t++ {
		temp := bits.RotateLeft32(a, 5) + (b ^ c ^ d) + e + 0xca62c1d6 + w[t]
		e = d
		d = c
		c = bits.RotateLeft32(b, 30)
		b = a
		a = temp
	}
	h[0] += a
	h[1] += b
	h[2] += c
	h[3] += d
	h[4] += e
}

func sha1BlockScalar(h *[5]uint32, p []byte) {
	var w [80]uint32
	for i := range 16 {
		w[i] = binary.BigEndian.Uint32(p[i*4 : i*4+4])
	}
	sha1CompressWords(h, &w)
	clear(w[:])
}

func (d *stackSHA1) write(p []byte) {
	d.len += uint64(len(p))
	if d.nx > 0 {
		n := copy(d.x[d.nx:], p)
		d.nx += n
		if d.nx == 64 {
			sha1BlockScalar(&d.h, d.x[:])
			d.nx = 0
		}
		p = p[n:]
	}
	for len(p) >= 64 {
		sha1BlockScalar(&d.h, p[:64])
		p = p[64:]
	}
	if len(p) > 0 {
		d.nx = copy(d.x[:], p)
	}
}

func (d *stackSHA1) sumWords(out *[5]uint32) {
	d0 := *d
	var tmp [64 + 8]byte
	tmp[0] = 0x80
	var t uint64
	if d0.len%64 < 56 {
		t = 56 - d0.len%64
	} else {
		t = 64 + 56 - d0.len%64
	}
	binary.BigEndian.PutUint64(tmp[t:], d0.len<<3)
	d0.write(tmp[:t+8])
	*out = d0.h
	clear(d0.x[:])
	clear(d0.h[:])
	clear(tmp[:])
}

func initWinZipHMACStates(password []byte, ipadState, opadState *[5]uint32) {
	var keyBlk [64]byte
	if len(password) > 64 {
		d := stackSHA1{h: [5]uint32{sha1IV0, sha1IV1, sha1IV2, sha1IV3, sha1IV4}}
		d.write(password)
		var sum [5]uint32
		d.sumWords(&sum)
		for i := range 5 {
			binary.BigEndian.PutUint32(keyBlk[i*4:], sum[i])
		}
		clear(sum[:])
	} else {
		copy(keyBlk[:], password)
	}

	var pad [64]byte
	for i := range 64 {
		pad[i] = keyBlk[i] ^ 0x36
	}
	*ipadState = [5]uint32{sha1IV0, sha1IV1, sha1IV2, sha1IV3, sha1IV4}
	sha1BlockScalar(ipadState, pad[:])

	for i := range 64 {
		pad[i] = keyBlk[i] ^ 0x5c
	}
	*opadState = [5]uint32{sha1IV0, sha1IV1, sha1IV2, sha1IV3, sha1IV4}
	sha1BlockScalar(opadState, pad[:])

	clear(keyBlk[:])
	clear(pad[:])
}

func pbkdf2HMACSHA1Scalar(ipadState, opadState *[5]uint32, u1 *[5][4]uint32, out *[80]byte, rounds int) {
	var w [80]uint32
	var t [4][5]uint32
	var u [4][5]uint32
	for c := range 4 {
		for k := range 5 {
			val := u1[k][c]
			u[c][k] = val
			t[c][k] = val
		}
	}

	for iter := 2; iter <= rounds; iter++ {
		for c := range 4 {
			// Inner: HMAC ipad midstate + 20B U_{i-1}
			h := *ipadState
			copy(w[:5], u[c][:])
			w[5] = 0x80000000
			clear(w[6:15])
			w[15] = 0x000002a0
			sha1CompressWords(&h, &w)

			// Outer: HMAC opad midstate + 20B inner digest
			copy(w[:5], h[:])
			w[5] = 0x80000000
			clear(w[6:15])
			w[15] = 0x000002a0
			h = *opadState
			sha1CompressWords(&h, &w)

			u[c] = h
			for k := range 5 {
				t[c][k] ^= h[k]
			}
		}
	}

	for c := range 4 {
		base := c * 20
		for k := range 5 {
			binary.BigEndian.PutUint32(out[base+k*4:], t[c][k])
		}
	}
	clear(w[:])
	for c := range 4 {
		clear(t[c][:])
		clear(u[c][:])
	}
}

// deriveWinZipKeysFixed computes RFC 8018 PBKDF2-HMAC-SHA1 (1000 rounds) into a caller-owned
// stack buffer with zero heap allocations, driving the 4-way AVX2 kernel on amd64 when available.
func deriveWinZipKeysFixed(out *[80]byte, password, salt []byte, strength AESStrength) (keyLen int, pwv [2]byte, err error) {
	keyLen, err = strength.KeyLen()
	if err != nil {
		return 0, pwv, err
	}

	var ipadState, opadState [5]uint32
	initWinZipHMACStates(password, &ipadState, &opadState)

	baseInner := stackSHA1{h: ipadState, len: 64}
	baseInner.write(salt)

	var u1 [5][4]uint32
	var w [80]uint32
	var blkIdx [4]byte
	for c := 1; c <= 4; c++ {
		inner := baseInner
		binary.BigEndian.PutUint32(blkIdx[:], uint32(c))
		inner.write(blkIdx[:])
		var innerWords [5]uint32
		inner.sumWords(&innerWords)

		copy(w[:5], innerWords[:])
		w[5] = 0x80000000
		clear(w[6:15])
		w[15] = 0x000002a0
		outerWords := opadState
		sha1CompressWords(&outerWords, &w)
		for k := range 5 {
			u1[k][c-1] = outerWords[k]
		}
		clear(innerWords[:])
		clear(outerWords[:])
	}
	clear(w[:])
	clear(baseInner.x[:])
	clear(baseInner.h[:])

	if canUseWinZipAVX2PBKDF2() {
		pbkdf2HMACSHA1_4xAVX2Asm(&ipadState[0], &opadState[0], &u1[0][0], &out[0], pbkdf2IterCount)
	} else {
		pbkdf2HMACSHA1Scalar(&ipadState, &opadState, &u1, out, pbkdf2IterCount)
	}

	clear(ipadState[:])
	clear(opadState[:])
	for k := range 5 {
		clear(u1[k][:])
	}

	copy(pwv[:], out[2*keyLen:2*keyLen+pwvLen])
	return keyLen, pwv, nil
}

// winzipHMAC is a pooled zero-alloc HMAC-SHA1-80 authenticator whose Write drives Go's
// AVX2/SHA-NI sha1.block directly on aligned ciphertext slices without per-file allocations.
type winzipHMAC struct {
	inner hash.Hash
	outer hash.Hash
}

var winzipHMACPool = sync.Pool{
	New: func() any {
		return &winzipHMAC{
			inner: sha1.New(),
			outer: sha1.New(),
		}
	},
}

func acquireWinZipHMAC(key []byte) *winzipHMAC {
	h := winzipHMACPool.Get().(*winzipHMAC)
	var keyBlk [64]byte
	if len(key) > 64 {
		h.inner.Reset()
		_, _ = h.inner.Write(key)
		var sum [20]byte
		_ = h.inner.Sum(sum[:0])
		copy(keyBlk[:], sum[:])
		clear(sum[:])
	} else {
		copy(keyBlk[:], key)
	}

	var pad [64]byte
	for i := range 64 {
		pad[i] = keyBlk[i] ^ 0x36
	}
	h.inner.Reset()
	_, _ = h.inner.Write(pad[:])

	for i := range 64 {
		pad[i] = keyBlk[i] ^ 0x5c
	}
	h.outer.Reset()
	_, _ = h.outer.Write(pad[:])

	clear(keyBlk[:])
	clear(pad[:])
	return h
}

func releaseWinZipHMAC(h *winzipHMAC) {
	if h == nil {
		return
	}
	h.inner.Reset()
	h.outer.Reset()
	winzipHMACPool.Put(h)
}

func (h *winzipHMAC) Write(p []byte) (int, error) {
	return h.inner.Write(p)
}

func (h *winzipHMAC) SumTag(dst *[hmacTagLen]byte) {
	var innerSum [20]byte
	_ = h.inner.Sum(innerSum[:0])
	_, _ = h.outer.Write(innerSum[:])
	var fullTag [20]byte
	_ = h.outer.Sum(fullTag[:0])
	copy(dst[:], fullTag[:hmacTagLen])
	clear(innerSum[:])
	clear(fullTag[:])
}
