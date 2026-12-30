// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !amd64 || purego

package zip

var forceScalarWinZipPBKDF2 bool

func canUseWinZipAVX2PBKDF2() bool {
	return false
}

func pbkdf2HMACSHA1_4xAVX2Asm(_, _, _ *uint32, _ *byte, _ int) {}
