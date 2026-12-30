// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha1"
	"fmt"
	"testing"
)

func TestDeriveWinZipKeysFixedEquivalence(t *testing.T) {
	strengths := []struct {
		name     string
		strength AESStrength
		saltLen  int
	}{
		{"AES128", AES128, 8},
		{"AES192", AES192, 12},
		{"AES256", AES256, 16},
	}
	pwdLens := []int{0, 1, 7, 16, 32, 63, 64, 65, 100, 128, 200}

	origForce := forceScalarWinZipPBKDF2
	defer func() { forceScalarWinZipPBKDF2 = origForce }()

	for _, st := range strengths {
		salt := make([]byte, st.saltLen)
		for i := range salt {
			salt[i] = byte(0xA5 ^ (i * 19))
		}
		for _, plen := range pwdLens {
			pwd := make([]byte, plen)
			for i := range pwd {
				pwd[i] = byte(0x21 + (i*37)%94)
			}

			keyLen, err := st.strength.KeyLen()
			if err != nil {
				t.Fatalf("KeyLen(%v): %v", st.strength, err)
			}
			want, err := pbkdf2.Key(sha1.New, string(pwd), salt, pbkdf2IterCount, 2*keyLen+pwvLen)
			if err != nil {
				t.Fatalf("pbkdf2.Key: %v", err)
			}

			for _, forceScalar := range []bool{false, true} {
				forceScalarWinZipPBKDF2 = forceScalar
				var out [80]byte
				gotLen, gotPWV, err := deriveWinZipKeysFixed(&out, pwd, salt, st.strength)
				if err != nil {
					t.Fatalf("%s pwdLen=%d scalar=%v err=%v", st.name, plen, forceScalar, err)
				}
				if gotLen != keyLen {
					t.Fatalf("%s pwdLen=%d scalar=%v keyLen=%d want %d", st.name, plen, forceScalar, gotLen, keyLen)
				}
				if !bytes.Equal(out[:2*keyLen+pwvLen], want) {
					t.Fatalf("%s pwdLen=%d scalar=%v mismatch:\n got  %x\n want %x", st.name, plen, forceScalar, out[:2*keyLen+pwvLen], want)
				}
				if !bytes.Equal(gotPWV[:], want[2*keyLen:2*keyLen+pwvLen]) {
					t.Fatalf("%s pwdLen=%d scalar=%v pwv=%x want %x", st.name, plen, forceScalar, gotPWV, want[2*keyLen:2*keyLen+pwvLen])
				}
			}
		}
	}
}

func BenchmarkWinZipPBKDF2_AES256(b *testing.B) {
	pwd := []byte("PackVectorBenchPassword!")
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	b.Run("Default", func(b *testing.B) {
		b.ReportAllocs()
		var out [80]byte
		for range b.N {
			if _, _, err := deriveWinZipKeysFixed(&out, pwd, salt, AES256); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Scalar", func(b *testing.B) {
		orig := forceScalarWinZipPBKDF2
		forceScalarWinZipPBKDF2 = true
		defer func() { forceScalarWinZipPBKDF2 = orig }()
		b.ReportAllocs()
		var out [80]byte
		for range b.N {
			if _, _, err := deriveWinZipKeysFixed(&out, pwd, salt, AES256); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Stdlib", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			dk, err := pbkdf2.Key(sha1.New, string(pwd), salt, pbkdf2IterCount, 66)
			if err != nil || len(dk) != 66 {
				b.Fatal(err, fmt.Sprintf("len=%d", len(dk)))
			}
		}
	})
}
