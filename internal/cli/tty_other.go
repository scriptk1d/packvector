// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin && !windows

package cli

import "errors"

func isTerminalFD(_ int) bool { return false }

func readPasswordNoEchoFromFD(_ int) ([]byte, error) {
	return nil, errors.New("interactive terminal password prompt unavailable on this platform")
}
