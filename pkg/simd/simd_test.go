// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package simd

import (
	"bytes"
	"math"
	"testing"
)

func TestCapabilitiesNonEmpty(t *testing.T) {
	caps := Capabilities()
	if caps.Arch == "" || caps.PrimarySIMD == "" || caps.VectorBits < 64 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	t.Logf("Detected SIMD: %s", caps.Summary())
}

func TestMulAndMulAddGF256Differential(t *testing.T) {
	lengths := []int{0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 1024, 4099}
	coeffs := []byte{0x00, 0x01, 0x02, 0x1d, 0x53, 0xa7, 0xff}

	for _, c := range coeffs {
		low, high := BuildGF256Tables(c)
		for _, n := range lengths {
			src := make([]byte, n)
			dstInit := make([]byte, n)
			for i := range n {
				src[i] = byte((i*37 + int(c)*13 + 7) & 0xff)
				dstInit[i] = byte((i*19 + 91) & 0xff)
			}

			gotAdd := bytes.Clone(dstInit)
			wantAdd := bytes.Clone(dstInit)
			MulAddGF256(gotAdd, src, &low, &high)
			mulAddGF256Scalar(wantAdd, src, &low, &high)
			if !bytes.Equal(gotAdd, wantAdd) {
				t.Fatalf("MulAddGF256 mismatch for coeff=0x%02x len=%d", c, n)
			}

			gotMul := make([]byte, n)
			wantMul := make([]byte, n)
			MulGF256(gotMul, src, &low, &high)
			mulGF256Scalar(wantMul, src, &low, &high)
			if !bytes.Equal(gotMul, wantMul) {
				t.Fatalf("MulGF256 mismatch for coeff=0x%02x len=%d", c, n)
			}
		}
	}
}

func TestXorBytesDifferential(t *testing.T) {
	lengths := []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 1000, 4097}
	for _, n := range lengths {
		a := make([]byte, n)
		b := make([]byte, n)
		for i := range n {
			a[i] = byte(i * 29)
			b[i] = byte(i*53 + 11)
		}
		got := make([]byte, n)
		want := make([]byte, n)
		XorBytes(got, a, b)
		xorBytesScalar(want, a, b)
		if !bytes.Equal(got, want) {
			t.Fatalf("XorBytes mismatch at len=%d", n)
		}

		// Test in-place aliasing
		inPlace := bytes.Clone(a)
		XorInPlace(inPlace, b)
		if !bytes.Equal(inPlace, want) {
			t.Fatalf("XorInPlace mismatch at len=%d", n)
		}
	}
}

func TestToLowerASCIIDifferential(t *testing.T) {
	// Exhaustive test covering every single byte value 0x00..0xFF at multiple offsets & lengths.
	allBytes := make([]byte, 512)
	for i := range allBytes {
		allBytes[i] = byte(i & 0xff)
	}
	for _, n := range []int{0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 256, 300, 512} {
		src := allBytes[:n]
		got := make([]byte, n)
		want := make([]byte, n)
		ToLowerASCII(got, src)
		toLowerASCIIScalar(want, src)
		if !bytes.Equal(got, want) {
			for i := range n {
				if got[i] != want[i] {
					t.Fatalf("ToLowerASCII mismatch at len=%d idx=%d input=0x%02x got=0x%02x want=0x%02x",
						n, i, src[i], got[i], want[i])
				}
			}
		}

		// In-place aliasing check
		inPlace := bytes.Clone(src)
		ToLowerASCII(inPlace, inPlace)
		if !bytes.Equal(inPlace, want) {
			t.Fatalf("ToLowerASCII in-place mismatch at len=%d", n)
		}
	}
}

func TestHasZeroByteDifferential(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129, 513} {
		buf := bytes.Repeat([]byte{'X'}, n)
		if HasZeroByte(buf) {
			t.Fatalf("false positive HasZeroByte at len=%d", n)
		}
		if n > 0 {
			for _, pos := range []int{0, n / 2, n - 1} {
				buf[pos] = 0
				if !HasZeroByte(buf) {
					t.Fatalf("false negative HasZeroByte at len=%d pos=%d", n, pos)
				}
				buf[pos] = 'X'
			}
		}
	}
}

func TestShannonEntropy(t *testing.T) {
	if e := ShannonEntropy(nil); e != 0 {
		t.Fatalf("expected 0 entropy for empty, got %f", e)
	}
	if e := ShannonEntropy(bytes.Repeat([]byte{'A'}, 4096)); e != 0 {
		t.Fatalf("expected 0 entropy for constant, got %f", e)
	}
	uniform := make([]byte, 4096)
	for i := range uniform {
		uniform[i] = byte(i & 0xff)
	}
	if e := ShannonEntropy(uniform); math.Abs(e-8.0) > 1e-9 {
		t.Fatalf("expected 8.0 entropy for uniform, got %f", e)
	}
}

func TestIsAllZeroDifferential(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 257, 4096} {
		buf := make([]byte, n)
		if !IsAllZero(buf) {
			t.Fatalf("expected IsAllZero=true at len=%d", n)
		}
		if n > 0 {
			for _, pos := range []int{0, n / 2, n - 1} {
				buf[pos] = 0x01
				if IsAllZero(buf) {
					t.Fatalf("expected IsAllZero=false at len=%d pos=%d", n, pos)
				}
				buf[pos] = 0
			}
		}
	}
}

func BenchmarkMulAddGF256_SIMD_64K(b *testing.B) {
	low, high := BuildGF256Tables(0x53)
	dst := make([]byte, 64<<10)
	src := make([]byte, 64<<10)
	for i := range src {
		src[i] = byte(i)
	}
	b.SetBytes(int64(len(src)))
	b.ResetTimer()
	for range b.N {
		MulAddGF256(dst, src, &low, &high)
	}
}

func BenchmarkMulAddGF256_Scalar_64K(b *testing.B) {
	low, high := BuildGF256Tables(0x53)
	dst := make([]byte, 64<<10)
	src := make([]byte, 64<<10)
	for i := range src {
		src[i] = byte(i)
	}
	b.SetBytes(int64(len(src)))
	b.ResetTimer()
	for range b.N {
		mulAddGF256Scalar(dst, src, &low, &high)
	}
}

func BenchmarkXorBytes_SIMD_64K(b *testing.B) {
	dst := make([]byte, 64<<10)
	a := make([]byte, 64<<10)
	c := make([]byte, 64<<10)
	b.SetBytes(int64(len(dst)))
	b.ResetTimer()
	for range b.N {
		XorBytes(dst, a, c)
	}
}

func BenchmarkXorBytes_Scalar_64K(b *testing.B) {
	dst := make([]byte, 64<<10)
	a := make([]byte, 64<<10)
	c := make([]byte, 64<<10)
	b.SetBytes(int64(len(dst)))
	b.ResetTimer()
	for range b.N {
		xorBytesScalar(dst, a, c)
	}
}

func BenchmarkToLowerASCII_SIMD_64K(b *testing.B) {
	dst := make([]byte, 64<<10)
	src := bytes.Repeat([]byte("PackVector-SIMD-Audit-Payload-0123456789-ABCDEF!"), 1400)[:64<<10]
	b.SetBytes(int64(len(src)))
	b.ResetTimer()
	for range b.N {
		ToLowerASCII(dst, src)
	}
}

func BenchmarkToLowerASCII_Scalar_64K(b *testing.B) {
	dst := make([]byte, 64<<10)
	src := bytes.Repeat([]byte("PackVector-SIMD-Audit-Payload-0123456789-ABCDEF!"), 1400)[:64<<10]
	b.SetBytes(int64(len(src)))
	b.ResetTimer()
	for range b.N {
		toLowerASCIIScalar(dst, src)
	}
}

func BenchmarkToLowerASCII_StdlibBytesToLower_64K(b *testing.B) {
	src := bytes.Repeat([]byte("PackVector-SIMD-Audit-Payload-0123456789-ABCDEF!"), 1400)[:64<<10]
	b.SetBytes(int64(len(src)))
	b.ResetTimer()
	for range b.N {
		_ = bytes.ToLower(src)
	}
}

func BenchmarkHasZeroByte_SIMD_64K(b *testing.B) {
	data := bytes.Repeat([]byte{'A'}, 64<<10)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		if HasZeroByte(data) {
			b.Fatal("unexpected zero")
		}
	}
}

func BenchmarkHasZeroByte_Scalar_64K(b *testing.B) {
	data := bytes.Repeat([]byte{'A'}, 64<<10)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		if hasZeroByteScalar(data) {
			b.Fatal("unexpected zero")
		}
	}
}

func BenchmarkShannonEntropy_64K(b *testing.B) {
	data := make([]byte, 64<<10)
	for i := range data {
		data[i] = byte((i*73 + 19) & 0xff)
	}
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		_ = ShannonEntropy(data)
	}
}

func TestIndexByteAndContainsFoldASCIIDifferential(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 257, 1025} {
		buf := bytes.Repeat([]byte("abc123"), (n/6)+1)[:n]
		if got := IndexByte(buf, 'Z'); got != -1 {
			t.Fatalf("expected -1 for missing byte at len=%d, got %d", n, got)
		}
		if n > 0 {
			for _, pos := range []int{0, n / 2, n - 1} {
				orig := buf[pos]
				buf[pos] = 'Z'
				if got := IndexByte(buf, 'Z'); got != pos {
					t.Fatalf("IndexByte mismatch at len=%d pos=%d: got %d", n, pos, got)
				}
				buf[pos] = orig
			}
		}
	}

	haystack := bytes.Repeat([]byte("normal-clean-source-code-0123456789\n"), 200)
	if ContainsFoldASCII(haystack, []byte("powershell")) {
		t.Fatalf("false positive on clean haystack")
	}
	for _, pos := range []int{0, 15, 31, 32, 63, 64, 511, len(haystack) - 10} {
		sample := bytes.Clone(haystack)
		copy(sample[pos:], "PoWeRsHeLl")
		if !ContainsFoldASCII(sample, []byte("powershell")) {
			t.Fatalf("false negative ContainsFoldASCII at pos=%d", pos)
		}
	}
}

func BenchmarkContainsFoldASCII_SIMD_64K(b *testing.B) {
	haystack := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog 0123456789.\n"), 1200)[:64<<10]
	needle := []byte("powershell")
	b.SetBytes(int64(len(haystack)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if ContainsFoldASCII(haystack, needle) {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkContainsFoldASCII_ToLowerThenContains_64K(b *testing.B) {
	haystack := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog 0123456789.\n"), 1200)[:64<<10]
	needle := []byte("powershell")
	b.SetBytes(int64(len(haystack)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if bytes.Contains(bytes.ToLower(haystack), needle) {
			b.Fatal("unexpected match")
		}
	}
}

func TestCountByteAndEqualPrefixLenDifferential(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 257, 1025} {
		buf := make([]byte, n)
		for i := range n {
			if i%7 == 0 {
				buf[i] = '\n'
			} else {
				buf[i] = 'a'
			}
		}
		if got, want := CountByte(buf, '\n'), countByteScalar(buf, '\n'); got != want {
			t.Fatalf("CountByte mismatch at len=%d: got %d want %d", n, got, want)
		}

		other := bytes.Clone(buf)
		if got := EqualPrefixLen(buf, other); got != n {
			t.Fatalf("EqualPrefixLen equal mismatch at len=%d: got %d", n, got)
		}
		if n > 0 {
			for _, pos := range []int{0, n / 2, n - 1} {
				other[pos] ^= 0x55
				if got := EqualPrefixLen(buf, other); got != pos {
					t.Fatalf("EqualPrefixLen mismatch at len=%d pos=%d: got %d", n, pos, got)
				}
				other[pos] ^= 0x55
			}
		}
	}
}

func BenchmarkCountByte_SIMD_64K(b *testing.B) {
	data := bytes.Repeat([]byte("line1\nline2\nline3\nline4\n"), 2800)[:64<<10]
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		_ = CountByte(data, '\n')
	}
}

func BenchmarkEqualPrefixLen_SIMD_64K(b *testing.B) {
	a := bytes.Repeat([]byte("PackVector-SIMD-Prefix-Compare-0123456789"), 1600)[:64<<10]
	c := bytes.Clone(a)
	c[len(c)-1] ^= 1
	b.SetBytes(int64(len(a)))
	b.ResetTimer()
	for range b.N {
		_ = EqualPrefixLen(a, c)
	}
}

func TestIsValidASCIIDifferential(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 257, 1025} {
		buf := bytes.Repeat([]byte("PackVector-ASCII-0123456789\n"), (n/28)+1)[:n]
		if !IsValidASCII(buf) {
			t.Fatalf("expected true for pure ASCII len=%d", n)
		}
		if n > 0 {
			for _, pos := range []int{0, n / 2, n - 1} {
				orig := buf[pos]
				buf[pos] = 0x80
				if IsValidASCII(buf) {
					t.Fatalf("expected false for high byte 0x80 at len=%d pos=%d", n, pos)
				}
				buf[pos] = 0xff
				if IsValidASCII(buf) {
					t.Fatalf("expected false for high byte 0xff at len=%d pos=%d", n, pos)
				}
				buf[pos] = orig
			}
		}
	}
}

func BenchmarkIsValidASCII_SIMD_64K(b *testing.B) {
	data := bytes.Repeat([]byte("PackVector-ASCII-Path-Check-0123456789/index.go\n"), 1400)[:64<<10]
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		if !IsValidASCII(data) {
			b.Fatal("expected valid ASCII")
		}
	}
}

func TestHasControlOrNonASCIIDifferential(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 257, 1025} {
		buf := bytes.Repeat([]byte("PackVector/path/file_0123456789.go "), (n/35)+1)[:n]
		if HasControlOrNonASCII(buf) {
			t.Fatalf("expected false for printable ASCII len=%d", n)
		}
		if n > 0 {
			for _, bad := range []byte{0x00, 0x09, 0x1f, 0x7f, 0x80, 0xe2} {
				for _, pos := range []int{0, n / 2, n - 1} {
					orig := buf[pos]
					buf[pos] = bad
					if !HasControlOrNonASCII(buf) {
						t.Fatalf("expected true for byte 0x%02x at len=%d pos=%d", bad, n, pos)
					}
					buf[pos] = orig
				}
			}
		}
	}
}

func BenchmarkHasControlOrNonASCII_SIMD_64K(b *testing.B) {
	data := bytes.Repeat([]byte("PackVector/path/to/clean/source_file_0123456789.go "), 1300)[:64<<10]
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		if HasControlOrNonASCII(data) {
			b.Fatal("unexpected non-printable byte")
		}
	}
}
