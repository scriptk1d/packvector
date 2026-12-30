// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package ui

import (
	"syscall"
	"unsafe"

	"github.com/egoist/mygo"
)

// SharpWindowGTKCSS is unused on Windows and retained for cross-platform call sites.
const SharpWindowGTKCSS = ""

var (
	dwmapiDLL               = syscall.NewLazyDLL("dwmapi.dll")
	procDwmSetWindowAttrWin = dwmapiDLL.NewProc("DwmSetWindowAttribute")
)

const (
	dwmwaWindowCornerPreference = 33
	dwmwcpDoNotRound            = 1
)

// EnforceNativeSquareCorners instructs Windows 11 DWM not to round outer window corners
// while keeping hidden-titlebar resize borders and Windows 11 Snap Layouts active.
func EnforceNativeSquareCorners(win *mygo.Window) {
	if win == nil {
		return
	}
	mygo.RunOnMain(func() {
		hwnd := win.NativeHandle()
		if hwnd == 0 {
			return
		}
		pref := int32(dwmwcpDoNotRound)
		_, _, _ = procDwmSetWindowAttrWin.Call(
			hwnd,
			dwmwaWindowCornerPreference,
			uintptr(unsafe.Pointer(&pref)),
			4,
		)
	})
}
