// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

package zip

import "golang.org/x/sys/cpu"

var hasWinZipAVX2PBKDF2 = cpu.X86.HasAVX2 && cpu.X86.HasSSSE3 && cpu.X86.HasSSE41

var forceScalarWinZipPBKDF2 bool

//go:noescape
func pbkdf2HMACSHA1_4xAVX2Asm(ipadState, opadState *uint32, u1 *uint32, out *byte, rounds int)

func canUseWinZipAVX2PBKDF2() bool {
	return hasWinZipAVX2PBKDF2 && !forceScalarWinZipPBKDF2
}
