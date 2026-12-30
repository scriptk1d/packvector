// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !amd64 || purego

package lzmafast

func matchLen(a, b []byte, maxLen int) int {
	return matchLenScalar(a, b, maxLen)
}
