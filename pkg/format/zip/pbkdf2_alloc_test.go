// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !race

package zip

import "testing"

func TestDeriveWinZipKeysFixedZeroAllocs(t *testing.T) {
	pwd := []byte("PackVector-Long-Password-More-Than-64-Bytes-To-Test-SHA1-Prehash-Zero-Allocs!!")
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	origForce := forceScalarWinZipPBKDF2
	defer func() { forceScalarWinZipPBKDF2 = origForce }()

	for _, forceScalar := range []bool{false, true} {
		forceScalarWinZipPBKDF2 = forceScalar
		allocs := testing.AllocsPerRun(20, func() {
			var out [80]byte
			if _, _, err := deriveWinZipKeysFixed(&out, pwd, salt, AES256); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("forceScalar=%v allocs=%v want 0", forceScalar, allocs)
		}
	}
}
