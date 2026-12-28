// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package platform_test

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/assets"
	"github.com/scriptk1d/packvector/internal/platform"
)

func TestEmbeddedAppIconsValidAcrossAllFormats(t *testing.T) {
	img256, err := png.Decode(bytes.NewReader(assets.IconPNG256()))
	if err != nil {
		t.Fatalf("decode IconPNG256: %v", err)
	}
	if b := img256.Bounds(); b.Dx() != 256 || b.Dy() != 256 {
		t.Fatalf("expected 256x256 PNG, got %dx%d", b.Dx(), b.Dy())
	}

	img64, err := png.Decode(bytes.NewReader(assets.IconPNG64()))
	if err != nil {
		t.Fatalf("decode IconPNG64: %v", err)
	}
	if b := img64.Bounds(); b.Dx() != 64 || b.Dy() != 64 {
		t.Fatalf("expected 64x64 PNG, got %dx%d", b.Dx(), b.Dy())
	}

	svg := assets.IconSVG()
	if !bytes.Contains(svg, []byte("<svg")) || !bytes.Contains(svg, []byte("</svg>")) {
		t.Fatal("invalid embedded SVG")
	}

	ico := assets.IconICO()
	if len(ico) < 22 || ico[0] != 0 || ico[1] != 0 || ico[2] != 1 || ico[3] != 0 {
		t.Fatalf("invalid Windows ICO header (len=%d)", len(ico))
	}

	icns := assets.IconICNS()
	if len(icns) < 16 || string(icns[:4]) != "icns" {
		t.Fatalf("invalid Apple ICNS header (len=%d)", len(icns))
	}
}

func TestLinuxContextMenuInstallAndUninstallPreservesUserThunarActions(t *testing.T) {
	tmp := t.TempDir()
	dataHome := filepath.Join(tmp, "share")
	configHome := filepath.Join(tmp, "config")
	fakeBin := "/usr/local/bin/packvector"

	// Pre-seed a user Thunar uca.xml with an existing custom action.
	ucaPath := filepath.Join(configHome, "Thunar", "uca.xml")
	if err := os.MkdirAll(filepath.Dir(ucaPath), 0o755); err != nil {
		t.Fatal(err)
	}
	userAction := `<?xml version="1.0" encoding="UTF-8"?>
<actions>
<action>
	<name>Open Terminal Here</name>
	<unique-id>user-term-1</unique-id>
	<command>alacritty</command>
</action>
</actions>
`
	if err := os.WriteFile(ucaPath, []byte(userAction), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := platform.InstallLinuxContextMenus(dataHome, configHome, fakeBin)
	if err != nil {
		t.Fatalf("InstallLinuxContextMenus: %v", err)
	}
	if rep.InstalledCount() != len(rep.Targets) || len(rep.Targets) < 5 {
		t.Fatalf("expected all >=5 Linux targets installed, got %d/%d (%+v)", rep.InstalledCount(), len(rep.Targets), rep.Targets)
	}

	// Verify hicolor icons and Thunar merge preserved user's existing action.
	if _, err := os.Stat(filepath.Join(dataHome, "icons", "hicolor", "256x256", "apps", "packvector.png")); err != nil {
		t.Fatalf("expected installed 256x256 hicolor icon: %v", err)
	}
	mergedUCA, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mergedUCA), "user-term-1") || !strings.Contains(string(mergedUCA), "packvector-uca-extract") {
		t.Fatalf("expected merged uca.xml to preserve user-term-1 and include packvector actions:\n%s", string(mergedUCA))
	}

	// Verify clean uninstall removes PackVector actions while preserving user's Thunar action.
	unRep, err := platform.UninstallLinuxContextMenus(dataHome, configHome, fakeBin)
	if err != nil {
		t.Fatalf("UninstallLinuxContextMenus: %v", err)
	}
	if unRep.InstalledCount() != 0 {
		t.Fatalf("expected 0 installed targets after uninstall, got %d (%+v)", unRep.InstalledCount(), unRep.Targets)
	}
	cleanedUCA, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cleanedUCA), "user-term-1") || strings.Contains(string(cleanedUCA), "packvector-uca-extract") {
		t.Fatalf("expected uninstalled uca.xml to keep user-term-1 and remove packvector actions:\n%s", string(cleanedUCA))
	}
}
