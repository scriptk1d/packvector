// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux

package security

import (
	"os"
	"time"
)

func setFileModTime(_ *os.File, _ time.Time) bool {
	return false
}
