// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

package zip

import "golang.org/x/sys/cpu"

var hasWinZipAESNI = cpu.X86.HasAES && cpu.X86.HasSSE2

//go:noescape
func aesCTRBlocks8Asm(nr int, xk *[60]uint32, dst, src *byte, chunks8 int, lo, hi uint64)

//go:noescape
func aesEncryptBlockAsm(nr int, xk *[60]uint32, dst, src *byte)

func canUseWinZipAESNI() bool {
	return hasWinZipAESNI && !forceScalarWinZipCTR
}
