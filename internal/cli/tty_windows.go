// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

func isTerminalFD(fd int) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(fd), &mode) == nil
}

func readPasswordNoEchoFromFD(fd int) ([]byte, error) {
	h := windows.Handle(fd)
	var oldMode uint32
	if err := windows.GetConsoleMode(h, &oldMode); err != nil {
		return nil, err
	}
	newMode := (oldMode &^ windows.ENABLE_ECHO_INPUT) | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, newMode); err != nil {
		return nil, err
	}
	defer func() {
		_ = windows.SetConsoleMode(h, oldMode)
	}()

	return readLineUnbuffered(os.Stdin)
}
