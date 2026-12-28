// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package assets

import _ "embed"

//go:embed icon.svg
var iconSVG []byte

//go:embed icon_256.png
var iconPNG256 []byte

//go:embed icon_64.png
var iconPNG64 []byte

//go:embed icon.ico
var iconICO []byte

//go:embed icon.icns
var iconICNS []byte

// IconSVG returns a copy of the embedded scalable vector application icon.
func IconSVG() []byte {
	out := make([]byte, len(iconSVG))
	copy(out, iconSVG)
	return out
}

// IconPNG256 returns a copy of the embedded 256x256 RGBA PNG application icon.
func IconPNG256() []byte {
	out := make([]byte, len(iconPNG256))
	copy(out, iconPNG256)
	return out
}

// IconPNG64 returns a copy of the embedded 64x64 RGBA PNG application icon.
func IconPNG64() []byte {
	out := make([]byte, len(iconPNG64))
	copy(out, iconPNG64)
	return out
}

// IconICO returns a copy of the embedded multi-size Windows ICO application icon.
func IconICO() []byte {
	out := make([]byte, len(iconICO))
	copy(out, iconICO)
	return out
}

// IconICNS returns a copy of the embedded Apple ICNS application icon.
func IconICNS() []byte {
	out := make([]byte, len(iconICNS))
	copy(out, iconICNS)
	return out
}
