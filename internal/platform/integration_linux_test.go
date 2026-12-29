// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package platform_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/platform"
)

func TestLinuxContextMenuInstallScopingAndUninstallCleansHicolorIcons(t *testing.T) {
	tmp := t.TempDir()
	dataHome := filepath.Join(tmp, "share")
	configHome := filepath.Join(tmp, "config")
	fakeBin := `/opt/Pack & Vector <bin>/packvector`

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

	// Verify hicolor icons exist on disk.
	iconPaths := []string{
		filepath.Join(dataHome, "icons", "hicolor", "64x64", "apps", "packvector.png"),
		filepath.Join(dataHome, "icons", "hicolor", "256x256", "apps", "packvector.png"),
		filepath.Join(dataHome, "icons", "hicolor", "scalable", "apps", "packvector.svg"),
	}
	for _, p := range iconPaths {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected installed hicolor icon %s: %v", p, err)
		}
	}

	// Verify KDE Dolphin scoping: archive ServiceMenu uses archive MIME types, while Compress uses all/all;.
	dolphinArc, err := os.ReadFile(filepath.Join(dataHome, "kio", "servicemenus", "packvector.desktop"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dolphinArc), "MimeType=all/all;") || !strings.Contains(string(dolphinArc), "application/zip;") {
		t.Fatalf("expected Dolphin archive ServiceMenu to be scoped to archive MIME types:\n%s", string(dolphinArc))
	}
	dolphinPack, err := os.ReadFile(filepath.Join(dataHome, "kio", "servicemenus", "packvector-compress.desktop"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dolphinPack), "MimeType=all/all;") || !strings.Contains(string(dolphinPack), "--pack-dialog") {
		t.Fatalf("expected Dolphin Compress ServiceMenu to target all/all;:\n%s", string(dolphinPack))
	}

	// Verify Nemo action includes disk-image and package extensions.
	nemoExt, err := os.ReadFile(filepath.Join(dataHome, "nemo", "actions", "packvector-extract.nemo_action"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{"iso;", "dmg;", "qcow2;", "squashfs;", "erofs;", "jar;", "apk;", "001;"} {
		if !strings.Contains(string(nemoExt), ext) {
			t.Errorf("Nemo extract action missing extension %q", ext)
		}
	}

	// Verify merged Thunar uca.xml preserves user action AND passes strict XML parsing even with special chars in fakeBin.
	mergedUCA, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	assertValidStrictXML(t, "merged Thunar uca.xml", string(mergedUCA))
	if !strings.Contains(string(mergedUCA), "user-term-1") || !strings.Contains(string(mergedUCA), "packvector-uca-extract") {
		t.Fatalf("expected merged uca.xml to preserve user-term-1 and include packvector actions:\n%s", string(mergedUCA))
	}

	// Verify clean uninstall removes PackVector actions AND hicolor icons while preserving user's Thunar action.
	unRep, err := platform.UninstallLinuxContextMenus(dataHome, configHome, fakeBin)
	if err != nil {
		t.Fatalf("UninstallLinuxContextMenus: %v", err)
	}
	if unRep.InstalledCount() != 0 {
		t.Fatalf("expected 0 installed targets after uninstall, got %d (%+v)", unRep.InstalledCount(), unRep.Targets)
	}
	for _, p := range iconPaths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected hicolor icon %s to be removed on uninstall", p)
		}
	}
	cleanedUCA, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	assertValidStrictXML(t, "cleaned Thunar uca.xml", string(cleanedUCA))
	if !strings.Contains(string(cleanedUCA), "user-term-1") || strings.Contains(string(cleanedUCA), "packvector-uca-extract") {
		t.Fatalf("expected uninstalled uca.xml to keep user-term-1 and remove packvector actions:\n%s", string(cleanedUCA))
	}
}
