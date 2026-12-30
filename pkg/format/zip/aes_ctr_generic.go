// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !amd64 || purego

package zip

func canUseWinZipAESNI() bool {
	return false
}

func aesCTRBlocks8Asm(_ int, _ *[60]uint32, _, _ *byte, _ int, _, _ uint64) {}

func aesEncryptBlockAsm(_ int, _ *[60]uint32, _, _ *byte) {}
