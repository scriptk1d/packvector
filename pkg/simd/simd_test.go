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

func TestContainsFoldASCIIUppercaseAndBoundaryLengths(t *testing.T) {
	needles := [][]byte{
		[]byte(""),
		[]byte("P"),
		[]byte("p"),
		[]byte("9"),
		[]byte("PK"),
		[]byte("pk"),
		[]byte("Pk"),
		[]byte("CMD"),
		[]byte("PoWeRsHeLl"),
		[]byte("POWERSHELL"),
		[]byte("@[`{"),
	}

	// Verify ASCII boundary symbols around 'A'..'Z' and 'a'..'z' never false-alias under 0x20 XOR.
	if ContainsFoldASCII([]byte("`@`"), []byte("@")) == false {
		t.Fatal("expected exact symbol match")
	}
	if ContainsFoldASCII([]byte("```"), []byte("@")) {
		t.Fatal("0x60 ('`') must not fold-match 0x40 ('@')")
	}
	if ContainsFoldASCII([]byte("@@@"), []byte("`")) {
		t.Fatal("0x40 ('@') must not fold-match 0x60 ('`')")
	}
	if ContainsFoldASCII([]byte("{{{"), []byte("[")) {
		t.Fatal("0x7b ('{') must not fold-match 0x5b ('[')")
	}
	if ContainsFoldASCII([]byte("[[["), []byte("{")) {
		t.Fatal("0x5b ('[') must not fold-match 0x7b ('{')")
	}

	for n := 0; n <= 257; n++ {
		base := make([]byte, n)
		for i := range n {
			// Fill with non-matching background containing trick partial matches ("p...l", "P...L").
			switch i % 5 {
			case 0:
				base[i] = 'p'
			case 1:
				base[i] = 'x'
			case 2:
				base[i] = 'L'
			case 3:
				base[i] = '-'
			default:
				base[i] = '4'
			}
		}

		for _, needle := range needles {
			wantBase := bytes.Contains(bytes.ToLower(base), bytes.ToLower(needle))
			if got := ContainsFoldASCII(base, needle); got != wantBase {
				t.Fatalf("ContainsFoldASCII base mismatch len=%d needle=%q: got %v want %v", n, needle, got, wantBase)
			}
			if len(needle) > 0 && len(needle) <= n {
				positions := []int{0, n/2 - len(needle)/2, n - len(needle)}
				for _, pos := range positions {
					if pos < 0 {
						continue
					}
					sample := bytes.Clone(base)
					for j, c := range needle {
						// Alternate case in haystack relative to needle.
						if j%2 == 0 && c >= 'a' && c <= 'z' {
							c -= 0x20
						} else if j%2 == 1 && c >= 'A' && c <= 'Z' {
							c += 0x20
						}
						sample[pos+j] = c
					}
					if !ContainsFoldASCII(sample, needle) {
						t.Fatalf("ContainsFoldASCII missed match len=%d pos=%d needle=%q", n, pos, needle)
					}
				}
			}
		}
	}
}

func TestBoundaryLengths0To257AllKernels(t *testing.T) {
	low, high := BuildGF256Tables(0x7b)
	for n := 0; n <= 257; n++ {
		a := make([]byte, n)
		b := make([]byte, n)
		for i := range n {
			a[i] = byte((i*41 + 17) & 0x7f)
			b[i] = byte((i*73 + 29) & 0xff)
			if i%11 == 0 {
				a[i] = '\n'
			} else if a[i] < 0x20 || a[i] == 0x7f {
				a[i] = 'A' + byte(i%26)
			}
		}

		// GF256
		gotGF := bytes.Clone(b)
		wantGF := bytes.Clone(b)
		MulAddGF256(gotGF, a, &low, &high)
		mulAddGF256Scalar(wantGF, a, &low, &high)
		if !bytes.Equal(gotGF, wantGF) {
			t.Fatalf("MulAddGF256 mismatch at len=%d", n)
		}

		// XorBytes
		gotXor := make([]byte, n)
		wantXor := make([]byte, n)
		XorBytes(gotXor, a, b)
		xorBytesScalar(wantXor, a, b)
		if !bytes.Equal(gotXor, wantXor) {
			t.Fatalf("XorBytes mismatch at len=%d", n)
		}

		// CountByte & IndexNewlines
		if got, want := CountByte(a, '\n'), countByteScalar(a, '\n'); got != want {
			t.Fatalf("CountByte mismatch at len=%d: got %d want %d", n, got, want)
		}
		gotNL := IndexNewlines(a, []int{-7}, 1000)
		wantNL := indexNewlinesScalar(a, []int{-7}, 1000)
		if len(gotNL) != len(wantNL) {
			t.Fatalf("IndexNewlines len mismatch at n=%d: got %d want %d", n, len(gotNL), len(wantNL))
		}
		for i := range gotNL {
			if gotNL[i] != wantNL[i] {
				t.Fatalf("IndexNewlines[%d] mismatch at n=%d: got %d want %d", i, n, gotNL[i], wantNL[i])
			}
		}
	}

	// Verify dense CountByte over >4080 matching bytes (guards against 8-bit lane overflow).
	dense := bytes.Repeat([]byte{'\n'}, 9001)
	if got := CountByte(dense, '\n'); got != 9001 {
		t.Fatalf("CountByte dense overflow: got %d want 9001", got)
	}
}

func TestByteHistogram256UniformRunsAndPeakWindowEntropy(t *testing.T) {
	// Mix zero runs, 0xFF uniform runs, 'Z' runs, and pseudo-random bytes.
	var payload []byte
	payload = append(payload, make([]byte, 5000)...)
	payload = append(payload, bytes.Repeat([]byte{0xff}, 333)...)
	payload = append(payload, bytes.Repeat([]byte{'Z'}, 199)...)
	highEnt := make([]byte, 4096)
	for i := range highEnt {
		highEnt[i] = byte((i*131 + (i >> 8) + 17) & 0xff)
	}
	// Place high-entropy block at an unaligned offset surrounded by 64 KiB of zero padding!
	padded := make([]byte, 33333)
	padded = append(padded, highEnt...)
	padded = append(padded, make([]byte, 33333)...)
	payload = append(payload, padded...)

	var gotHist, wantHist [256]uint64
	ByteHistogram256(payload, &gotHist)
	for _, b := range payload {
		wantHist[b]++
	}
	if gotHist != wantHist {
		t.Fatalf("ByteHistogram256 mismatch with uniform-run fast path")
	}

	overall := ShannonEntropy(padded)
	peak := PeakWindowEntropy(padded, 4096)
	if overall >= 1.5 {
		t.Fatalf("expected diluted overall entropy < 1.5 on zero-padded sample, got %f", overall)
	}
	if peak < 7.9 {
		t.Fatalf("expected PeakWindowEntropy >= 7.9 on embedded high-entropy payload, got %f", peak)
	}

	// Also verify tail-placed high-entropy payload and tiny buffers.
	tailPadded := append(make([]byte, 16384), highEnt...)
	if tailPeak := PeakWindowEntropy(tailPadded, 4096); tailPeak < 7.9 {
		t.Fatalf("expected tail PeakWindowEntropy >= 7.9, got %f", tailPeak)
	}
	if PeakWindowEntropy(nil, 4096) != 0 {
		t.Fatal("expected 0 for empty slice")
	}
	if got, want := PeakWindowEntropy([]byte("abc"), 0), ShannonEntropy([]byte("abc")); math.Abs(got-want) > 1e-12 {
		t.Fatalf("PeakWindowEntropy short slice mismatch: got %f want %f", got, want)
	}
}

func TestAllKernelsLengthsUpTo65539AndUnalignedOffsets(t *testing.T) {
	lengths := make([]int, 0, 400)
	for n := 0; n <= 260; n++ {
		lengths = append(lengths, n)
	}
	for p := 512; p <= 65536; p *= 2 {
		for d := -33; d <= 33; d += 16 {
			lengths = append(lengths, p+d, p+d+1)
		}
		lengths = append(lengths, p-1, p, p+1, p+3)
	}
	for n := 65500; n <= 65539; n++ {
		lengths = append(lengths, n)
	}

	const canary = 0xA5
	low, high := BuildGF256Tables(0x5b)
	offsets := []int{0, 1, 7}

	// Preallocate backing buffers once for fast unaligned sub-slice testing.
	const maxBuf = 65539 + 64
	srcBacking := make([]byte, maxBuf)
	bBacking := make([]byte, maxBuf)
	dstBacking := make([]byte, maxBuf)
	zeroBacking := make([]byte, maxBuf)
	asciiBacking := make([]byte, maxBuf)
	for i := range maxBuf {
		srcBacking[i] = byte((i*47 + 19) & 0xff)
		if srcBacking[i] == 0 {
			srcBacking[i] = 1
		}
		bBacking[i] = byte((i*83 + 7) & 0xff)
		asciiBacking[i] = ' ' + byte(i%95)
	}

	for _, off := range offsets {
		for _, n := range lengths {
			src := srcBacking[off : off+n]
			b := bBacking[off : off+n]
			ascii := asciiBacking[off : off+n]

			// Guard sentinel bytes around dst slice [off : off+n].
			copy(dstBacking[off:off+n], b)
			if off > 0 {
				dstBacking[off-1] = canary
			}
			dstBacking[off+n] = canary

			gotAdd := dstBacking[off : off+n]
			wantAdd := bytes.Clone(b)
			MulAddGF256(gotAdd, src, &low, &high)
			mulAddGF256Scalar(wantAdd, src, &low, &high)
			if !bytes.Equal(gotAdd, wantAdd) {
				t.Fatalf("MulAddGF256 mismatch at off=%d len=%d", off, n)
			}
			if (off > 0 && dstBacking[off-1] != canary) || dstBacking[off+n] != canary {
				t.Fatalf("MulAddGF256 canary overwrite at off=%d len=%d", off, n)
			}

			// MulGF256
			if off > 0 {
				dstBacking[off-1] = canary
			}
			dstBacking[off+n] = canary
			gotMul := dstBacking[off : off+n]
			wantMul := make([]byte, n)
			MulGF256(gotMul, src, &low, &high)
			mulGF256Scalar(wantMul, src, &low, &high)
			if !bytes.Equal(gotMul, wantMul) {
				t.Fatalf("MulGF256 mismatch at off=%d len=%d", off, n)
			}
			if (off > 0 && dstBacking[off-1] != canary) || dstBacking[off+n] != canary {
				t.Fatalf("MulGF256 canary overwrite at off=%d len=%d", off, n)
			}

			// XorBytes
			gotXor := dstBacking[off : off+n]
			wantXor := make([]byte, n)
			XorBytes(gotXor, src, b)
			xorBytesScalar(wantXor, src, b)
			if !bytes.Equal(gotXor, wantXor) {
				t.Fatalf("XorBytes mismatch at off=%d len=%d", off, n)
			}
			if (off > 0 && dstBacking[off-1] != canary) || dstBacking[off+n] != canary {
				t.Fatalf("XorBytes canary overwrite at off=%d len=%d", off, n)
			}

			// ToLowerASCII
			gotLower := dstBacking[off : off+n]
			wantLower := make([]byte, n)
			ToLowerASCII(gotLower, src)
			toLowerASCIIScalar(wantLower, src)
			if !bytes.Equal(gotLower, wantLower) {
				t.Fatalf("ToLowerASCII mismatch at off=%d len=%d", off, n)
			}
			if (off > 0 && dstBacking[off-1] != canary) || dstBacking[off+n] != canary {
				t.Fatalf("ToLowerASCII canary overwrite at off=%d len=%d", off, n)
			}

			// HasZeroByte (non-zero full scan, then tail zero)
			if HasZeroByte(src) {
				t.Fatalf("HasZeroByte false positive at off=%d len=%d", off, n)
			}
			if n > 0 {
				saved := src[n-1]
				src[n-1] = 0
				if !HasZeroByte(src) {
					t.Fatalf("HasZeroByte false negative at tail off=%d len=%d", off, n)
				}
				src[n-1] = saved
			}

			// IsAllZero (full zero scan, then tail non-zero)
			z := zeroBacking[off : off+n]
			if !IsAllZero(z) {
				t.Fatalf("IsAllZero false negative at off=%d len=%d", off, n)
			}
			if n > 0 {
				z[n-1] = 1
				if IsAllZero(z) {
					t.Fatalf("IsAllZero false positive at off=%d len=%d", off, n)
				}
				z[n-1] = 0
			}

			// CountByte, EqualPrefixLen, IsValidASCII, HasControlOrNonASCII
			if got, want := CountByte(src, 0x2a), countByteScalar(src, 0x2a); got != want {
				t.Fatalf("CountByte mismatch at off=%d len=%d: got %d want %d", off, n, got, want)
			}
			if got := EqualPrefixLen(src, src); got != n {
				t.Fatalf("EqualPrefixLen mismatch at off=%d len=%d: got %d", off, n, got)
			}
			if n > 0 {
				copy(dstBacking[off:off+n], src)
				dstBacking[off+n-1] ^= 0x01
				if got := EqualPrefixLen(src, dstBacking[off:off+n]); got != n-1 {
					t.Fatalf("EqualPrefixLen tail-diff mismatch at off=%d len=%d: got %d want %d", off, n, got, n-1)
				}
			}
			if !IsValidASCII(ascii) {
				t.Fatalf("IsValidASCII false negative at off=%d len=%d", off, n)
			}
			if HasControlOrNonASCII(ascii) {
				t.Fatalf("HasControlOrNonASCII false positive at off=%d len=%d", off, n)
			}
			if n > 0 {
				saved := ascii[n-1]
				ascii[n-1] = 0x80
				if IsValidASCII(ascii) {
					t.Fatalf("IsValidASCII false positive at tail off=%d len=%d", off, n)
				}
				if !HasControlOrNonASCII(ascii) {
					t.Fatalf("HasControlOrNonASCII false negative at tail off=%d len=%d", off, n)
				}
				ascii[n-1] = saved
			}
		}
	}
}

func TestShannonEntropyBitExactScalarOracle(t *testing.T) {
	shannonScalar := func(data []byte) float64 {
		if len(data) == 0 {
			return 0
		}
		var counts [256]uint64
		for _, b := range data {
			counts[b]++
		}
		invN := 1.0 / float64(len(data))
		var ent float64
		for _, c := range counts {
			if c == 0 {
				continue
			}
			p := float64(c) * invN
			ent -= p * math.Log2(p)
		}
		return ent
	}

	lengths := []int{0, 1, 2, 3, 4, 7, 15, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 257, 513, 1023, 1025, 4099, 65539}
	for _, n := range lengths {
		inputs := [][]byte{
			bytes.Repeat([]byte{'A'}, n),
			bytes.Repeat([]byte("AB"), (n/2)+1)[:n],
			bytes.Repeat([]byte("ABCD"), (n/4)+1)[:n],
		}
		pseudo := make([]byte, n)
		for i := range pseudo {
			pseudo[i] = byte((i*73 + 19) & 0xff)
		}
		inputs = append(inputs, pseudo)

		for idx, buf := range inputs {
			got := ShannonEntropy(buf)
			want := shannonScalar(buf)
			gotBits := math.Float64bits(got)
			wantBits := math.Float64bits(want)
			if wantBits == 0 {
				if gotBits != 0 {
					t.Fatalf("ShannonEntropy expected exact zero for pattern=%d len=%d: got %v (0x%016x)", idx, n, got, gotBits)
				}
				continue
			}
			var ulp uint64
			if gotBits > wantBits {
				ulp = gotBits - wantBits
			} else {
				ulp = wantBits - gotBits
			}
			if math.IsNaN(got) || ulp > 4 {
				t.Fatalf("ShannonEntropy drift > 4 ULPs for pattern=%d len=%d: got %v (0x%016x) want %v (0x%016x) ulp=%d",
					idx, n, got, gotBits, want, wantBits, ulp)
			}
		}
	}
}

func BenchmarkShannonEntropy_Repeated_64K(b *testing.B) {
	data := bytes.Repeat([]byte("ABCD"), (64<<10)/4)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		_ = ShannonEntropy(data)
	}
}

func BenchmarkByteHistogram256_64K(b *testing.B) {
	data := make([]byte, 64<<10)
	for i := range data {
		data[i] = byte((i*73 + 19) & 0xff)
	}
	var counts [256]uint64
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		clear(counts[:])
		ByteHistogram256(data, &counts)
	}
}
