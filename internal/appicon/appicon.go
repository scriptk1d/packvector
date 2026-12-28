// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package appicon binds PackVector's embedded icon assets to the OS dock, taskbar,
// XDG hicolor icon theme, and top-level MyGo windows across Linux, macOS, and Windows.
package appicon

import (
	"github.com/egoist/mygo"
	"github.com/scriptk1d/packvector/assets"
)

// PNG256 returns a copy of the embedded 256x256 RGBA PNG application icon.
func PNG256() []byte { return assets.IconPNG256() }

// PNG64 returns a copy of the embedded 64x64 RGBA PNG application icon.
func PNG64() []byte { return assets.IconPNG64() }

// SVG returns a copy of the embedded vector SVG application icon.
func SVG() []byte { return assets.IconSVG() }

// BootstrapAppIcon seeds platform desktop/dock icon metadata (macOS Dock icon,
// Linux XDG hicolor + .desktop + GTK4 icon theme path) so standalone binaries display crisp icons.
func BootstrapAppIcon() {
	bootstrapPlatformAppIcon()
	_ = mygo.App.Dock.SetIcon(assets.IconPNG256())
}

// ApplyWindowIcon binds the embedded icon to a top-level mygo.Window across
// Windows (WM_SETICON), Linux X11 (_NET_WM_ICON), Linux Wayland/GTK4, and macOS.
func ApplyWindowIcon(win *mygo.Window) {
	if win == nil {
		return
	}
	_ = win.SetIcon(assets.IconPNG256())
	applyPlatformWindowIcon(win)
}
