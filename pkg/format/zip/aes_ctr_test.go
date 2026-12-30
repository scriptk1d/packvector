// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func refWinZipAESCTR(t testing.TB, key []byte, initCounter [16]byte, src []byte) ([]byte, [16]byte) {
	t.Helper()
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	ctr := initCounter
	out := make([]byte, len(src))
	var ks [aes.BlockSize]byte
	for off := 0; off < len(src); off += aes.BlockSize {
		for i := range aes.BlockSize {
			ctr[i]++
			if ctr[i] != 0 {
				break
			}
		}
		blk.Encrypt(ks[:], ctr[:])
		n := min(aes.BlockSize, len(src)-off)
		for i := range n {
			out[off+i] = src[off+i] ^ ks[i]
		}
	}
	return out, ctr
}

func testAESKey(size int) []byte {
	k := make([]byte, size)
	for i := range k {
		k[i] = byte(0x11 + i*7)
	}
	return k
}

func testPlaintext(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*31 + 17) ^ (i >> 8))
	}
	return b
}

func TestWinZipAESCTR_ASMVsScalarVsStdlib(t *testing.T) {
	origForce := forceScalarWinZipCTR
	defer func() { forceScalarWinZipCTR = origForce }()

	sizes := make([]int, 0, 320)
	for i := 0; i <= 260; i++ {
		sizes = append(sizes, i)
	}
	sizes = append(sizes,
		383, 384, 385,
		511, 512, 513,
		1023, 1024, 1025,
		2047, 2048, 2049,
		4095, 4096, 4097,
		8191, 8192, 8193,
		16383, 16384, 16385,
		32767, 32768, 32769,
	)

	for _, keyLen := range []int{16, 24, 32} {
		key := testAESKey(keyLen)
		for _, n := range sizes {
			src := testPlaintext(n)
			want, wantCtr := refWinZipAESCTR(t, key, [16]byte{}, src)

			// 1. Default (ASM fast path on amd64 when AES-NI+SSE2 available).
			forceScalarWinZipCTR = false
			cASM, err := newWinZipCTR(key)
			if err != nil {
				t.Fatalf("newWinZipCTR(%d): %v", keyLen, err)
			}
			gotASM := make([]byte, n)
			cASM.XORKeyStream(gotASM, src)
			if !bytes.Equal(gotASM, want) {
				t.Fatalf("ASM mismatch keyLen=%d n=%d", keyLen, n)
			}
			if cASM.counter != wantCtr {
				t.Fatalf("ASM counter mismatch keyLen=%d n=%d: got %x want %x", keyLen, n, cASM.counter, wantCtr)
			}

			// In-place & unaligned destination buffer check.
			if n > 0 {
				buf := make([]byte, n+7)
				copy(buf[3:], src)
				cInPlace, _ := newWinZipCTR(key)
				cInPlace.XORKeyStream(buf[3:3+n], buf[3:3+n])
				if !bytes.Equal(buf[3:3+n], want) {
					t.Fatalf("ASM unaligned in-place mismatch keyLen=%d n=%d", keyLen, n)
				}
			}

			// 2. Forced scalar fallback.
			forceScalarWinZipCTR = true
			cScalar, err := newWinZipCTR(key)
			if err != nil {
				t.Fatalf("newWinZipCTR scalar(%d): %v", keyLen, err)
			}
			gotScalar := make([]byte, n)
			cScalar.XORKeyStream(gotScalar, src)
			if !bytes.Equal(gotScalar, want) {
				t.Fatalf("Scalar mismatch keyLen=%d n=%d", keyLen, n)
			}
			if cScalar.counter != wantCtr {
				t.Fatalf("Scalar counter mismatch keyLen=%d n=%d: got %x want %x", keyLen, n, cScalar.counter, wantCtr)
			}
		}
	}
}

func TestWinZipAESCTR_MisalignedMultiChunkStreaming(t *testing.T) {
	origForce := forceScalarWinZipCTR
	defer func() { forceScalarWinZipCTR = origForce }()

	chunkPattern := []int{1, 3, 7, 15, 16, 17, 63, 127, 128, 129, 255, 513, 1025, 4099, 8197, 16385}
	total := 32769
	src := testPlaintext(total)

	for _, keyLen := range []int{16, 24, 32} {
		key := testAESKey(keyLen)
		want, _ := refWinZipAESCTR(t, key, [16]byte{}, src)

		runStream := func(forceScalar bool) []byte {
			forceScalarWinZipCTR = forceScalar
			enc, err := newWinZipCTR(key)
			if err != nil {
				t.Fatalf("newWinZipCTR: %v", err)
			}
			out := make([]byte, total)
			off := 0
			for i := 0; off < total; i++ {
				sz := min(chunkPattern[i%len(chunkPattern)], total-off)
				// Deliberately test unaligned dst/src views.
				tmpDst := make([]byte, sz+5)
				tmpSrc := make([]byte, sz+3)
				copy(tmpSrc[3:], src[off:off+sz])
				enc.XORKeyStream(tmpDst[5:5+sz], tmpSrc[3:3+sz])
				copy(out[off:off+sz], tmpDst[5:5+sz])
				off += sz
			}
			return out
		}

		gotASM := runStream(false)
		if !bytes.Equal(gotASM, want) {
			t.Fatalf("ASM streaming encrypt mismatch keyLen=%d", keyLen)
		}
		gotScalar := runStream(true)
		if !bytes.Equal(gotScalar, want) {
			t.Fatalf("Scalar streaming encrypt mismatch keyLen=%d", keyLen)
		}

		// Decrypt in different misaligned chunk sizes using ASM and verify exact plaintext recovery.
		forceScalarWinZipCTR = false
		dec, err := newWinZipCTR(key)
		if err != nil {
			t.Fatalf("newWinZipCTR dec: %v", err)
		}
		decPattern := []int{5, 19, 130, 1023, 4097}
		recovered := make([]byte, total)
		for i, off := 0, 0; off < total; i++ {
			sz := min(decPattern[i%len(decPattern)], total-off)
			dec.XORKeyStream(recovered[off:off+sz], gotASM[off:off+sz])
			off += sz
		}
		if !bytes.Equal(recovered, src) {
			t.Fatalf("ASM streaming decrypt mismatch keyLen=%d", keyLen)
		}
	}
}

func TestWinZipAESCTR_Counter64BitCarryBoundary(t *testing.T) {
	origForce := forceScalarWinZipCTR
	defer func() { forceScalarWinZipCTR = origForce }()

	startCounters := []struct {
		name string
		lo   uint64
		hi   uint64
	}{
		{"ExactFFFC_hi0", 0xFFFFFFFFFFFFFFFC, 0x0000000000000000},
		{"ExactFFFC_hiNonZero", 0xFFFFFFFFFFFFFFFC, 0x0123456789ABCDEF},
		{"ExactFFFC_128bitWrap", 0xFFFFFFFFFFFFFFFC, 0xFFFFFFFFFFFFFFFF},
		{"ExactFFF7_NoCarry8Blocks", 0xFFFFFFFFFFFFFFF7, 0x0000000000000042},
		{"ExactFFF8_CarryAt8thBlock", 0xFFFFFFFFFFFFFFF8, 0x0000000000000042},
	}

	sizes := []int{16, 64, 128, 129, 256, 512, 1024, 2048, 4096, 4225}

	for _, keyLen := range []int{16, 24, 32} {
		key := testAESKey(keyLen)
		for _, sc := range startCounters {
			var initCtr [16]byte
			binary.LittleEndian.PutUint64(initCtr[:8], sc.lo)
			binary.LittleEndian.PutUint64(initCtr[8:16], sc.hi)

			for _, n := range sizes {
				src := testPlaintext(n)
				want, wantCtr := refWinZipAESCTR(t, key, initCtr, src)

				// ASM path (should safely handle carry in scalar, then resume ASM on post-carry blocks).
				forceScalarWinZipCTR = false
				cASM, err := newWinZipCTR(key)
				if err != nil {
					t.Fatalf("newWinZipCTR: %v", err)
				}
				cASM.counter = initCtr
				gotASM := make([]byte, n)
				cASM.XORKeyStream(gotASM, src)
				if !bytes.Equal(gotASM, want) {
					t.Fatalf("ASM carry mismatch keyLen=%d %s n=%d", keyLen, sc.name, n)
				}
				if cASM.counter != wantCtr {
					t.Fatalf("ASM carry final counter mismatch keyLen=%d %s n=%d: got %x want %x", keyLen, sc.name, n, cASM.counter, wantCtr)
				}

				// Scalar path.
				forceScalarWinZipCTR = true
				cScalar, _ := newWinZipCTR(key)
				cScalar.counter = initCtr
				gotScalar := make([]byte, n)
				cScalar.XORKeyStream(gotScalar, src)
				if !bytes.Equal(gotScalar, want) || cScalar.counter != wantCtr {
					t.Fatalf("Scalar carry mismatch keyLen=%d %s n=%d", keyLen, sc.name, n)
				}

				// Also test multi-call streaming across the carry boundary (17 + 128 + rest).
				if n > 200 {
					forceScalarWinZipCTR = false
					cStream, _ := newWinZipCTR(key)
					cStream.counter = initCtr
					gotStream := make([]byte, n)
					cStream.XORKeyStream(gotStream[:17], src[:17])
					cStream.XORKeyStream(gotStream[17:145], src[17:145])
					cStream.XORKeyStream(gotStream[145:], src[145:])
					if !bytes.Equal(gotStream, want) || cStream.counter != wantCtr {
						t.Fatalf("ASM carry stream mismatch keyLen=%d %s n=%d", keyLen, sc.name, n)
					}
				}
			}
		}
	}
}

func TestWinZipAESCTR_PanicOnShortDst(t *testing.T) {
	c, err := newWinZipCTR(testAESKey(16))
	if err != nil {
		t.Fatalf("newWinZipCTR: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic when dst smaller than src")
		}
	}()
	c.XORKeyStream(make([]byte, 15), make([]byte, 16))
}

func TestZipZstdWriterPoolReuseAndIdempotentClose(t *testing.T) {
	payload := bytes.Repeat([]byte("PackVector-Zip-Pooled-Zstd-Writer-Test\n"), 512)
	for _, tc := range []struct {
		level       int
		concurrency int
	}{
		{1, 1},
		{5, 1},
		{8, 1},
		{5, 2},
	} {
		for round := range 4 {
			var comp bytes.Buffer
			zw, err := newZipCodecWriter(&comp, MethodZstd, tc.level, tc.concurrency)
			if err != nil {
				t.Fatalf("round %d newZipCodecWriter: %v", round, err)
			}
			if _, err := zw.Write(payload[:len(payload)/2]); err != nil {
				t.Fatalf("round %d write 1: %v", round, err)
			}
			if _, err := zw.Write(payload[len(payload)/2:]); err != nil {
				t.Fatalf("round %d write 2: %v", round, err)
			}
			if err := zw.Close(); err != nil {
				t.Fatalf("round %d close: %v", round, err)
			}
			// Idempotent second Close().
			if err := zw.Close(); err != nil {
				t.Fatalf("round %d second close: %v", round, err)
			}
			// Write after Close() must error.
			if _, err := zw.Write([]byte("extra")); !errors.Is(err, zstd.ErrEncoderClosed) {
				t.Fatalf("round %d write after close: got %v, want %v", round, err, zstd.ErrEncoderClosed)
			}

			dec, err := zstd.NewReader(bytes.NewReader(comp.Bytes()))
			if err != nil {
				t.Fatalf("round %d zstd.NewReader: %v", round, err)
			}
			got, err := io.ReadAll(dec)
			dec.Close()
			if err != nil {
				t.Fatalf("round %d ReadAll: %v", round, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("round %d payload mismatch: got %d want %d", round, len(got), len(payload))
			}
		}
	}

	// End-to-end WinZip AE-2 + Zstd ZIP archive with large > 32 KiB stream exercising 8-block CTR + pooled Zstd.
	largePayload := bytes.Repeat([]byte("PackVector-WinZip-AE2-ASM-Zstd-RoundTrip-0123456789abcdef\n"), 2048)
	var zipBuf bytes.Buffer
	aw, err := (Driver{}).Create(context.Background(), &zipBuf, vfs.WriteOptions{
		CodecID:     "zstd",
		Level:       5,
		Concurrency: 2,
		Encryption:  vfs.EncryptAES256,
		Password:    []byte("StrongPass!2026"),
	})
	if err != nil {
		t.Fatalf("Driver.Create: %v", err)
	}
	ew, err := aw.CreateEntry(context.Background(), vfs.EntryHeader{
		Path:             "large.bin",
		Mode:             0o644,
		UncompressedSize: int64(len(largePayload)),
	})
	if err != nil {
		t.Fatalf("CreateEntry: %v", err)
	}
	if _, err := ew.Write(largePayload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := ew.Close(); err != nil {
		t.Fatalf("Close entry: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close archive: %v", err)
	}

	raw := zipBuf.Bytes()
	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader(raw), vfs.OpenOptions{
		Name:     "ae2zstd.zip",
		Size:     int64(len(raw)),
		Password: vfs.StaticPassword("StrongPass!2026"),
	})
	if err != nil {
		t.Fatalf("Driver.Open: %v", err)
	}
	defer ar.Close()
	rc, err := ar.OpenEntry(context.Background(), 0)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, largePayload) {
		t.Fatalf("AE2 Zstd round-trip mismatch: got %d want %d", len(got), len(largePayload))
	}
}

func BenchmarkWinZipAESCTR(b *testing.B) {
	origForce := forceScalarWinZipCTR
	defer func() { forceScalarWinZipCTR = origForce }()

	const bufSize = 1 << 20 // 1 MiB
	src := testPlaintext(bufSize)
	dst := make([]byte, bufSize)

	for _, keyLen := range []int{16, 24, 32} {
		key := testAESKey(keyLen)
		bits := keyLen * 8
		b.Run("ASM/"+string(rune('0'+bits/100))+string(rune('0'+(bits/10)%10))+string(rune('0'+bits%10)), func(b *testing.B) {
			forceScalarWinZipCTR = false
			ctr, err := newWinZipCTR(key)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(bufSize)
			b.ResetTimer()
			for range b.N {
				ctr.XORKeyStream(dst, src)
			}
		})
		b.Run("Scalar/"+string(rune('0'+bits/100))+string(rune('0'+(bits/10)%10))+string(rune('0'+bits%10)), func(b *testing.B) {
			forceScalarWinZipCTR = true
			ctr, err := newWinZipCTR(key)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(bufSize)
			b.ResetTimer()
			for range b.N {
				ctr.XORKeyStream(dst, src)
			}
		})
	}
}
