// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildWin11SparseManifestAndScript(t *testing.T) {
	cfg := DefaultWin11SparsePackageConfig(`C:\Program Files\PackVector\packvector.exe`)
	xml := BuildWin11SparseManifest(cfg)

	required := []string{
		`<?xml version="1.0" encoding="utf-8"?>`,
		`<uap10:AllowExternalContent>true</uap10:AllowExternalContent>`,
		`Category="windows.fileExplorerContextMenus"`,
		`Category="windows.comServer"`,
		cfg.CLSIDTopMenu,
		cfg.CLSIDCompress,
		cfg.CLSIDAudit,
		`Type=".7z"`,
		`Type=".zip"`,
		`Type="Directory"`,
	}
	for _, want := range required {
		if !strings.Contains(xml, want) {
			t.Fatalf("manifest missing expected token %q", want)
		}
	}

	ps1 := BuildWin11SparseInstallPowerShell(cfg)
	if !strings.Contains(ps1, "Add-AppxPackage") || !strings.Contains(ps1, cfg.PackageName) {
		t.Fatalf("unexpected PowerShell registration script: %s", ps1)
	}
}

func TestBuildMacOSFinderSyncAndQuickLookPlists(t *testing.T) {
	finderPlist := BuildMacFinderSyncInfoPlist("", "")
	for _, want := range []string{
		"com.apple.FinderSync",
		"dev.packvector.app.findersync",
		"dev.packvector.app",
		"PackVectorFinderSync",
	} {
		if !strings.Contains(finderPlist, want) {
			t.Fatalf("FinderSync plist missing %q", want)
		}
	}

	qlPlist := BuildMacQuickLookInfoPlist("")
	for _, want := range []string{
		"com.apple.quicklook.preview",
		"dev.packvector.app.quicklook",
		"org.7-zip.7-zip-archive",
		"public.zip-archive",
		"QLSupportedContentTypes",
	} {
		if !strings.Contains(qlPlist, want) {
			t.Fatalf("QuickLook plist missing %q", want)
		}
	}

	finderSwift := BuildMacFinderSyncSwift("/Applications/PackVector.app/Contents/MacOS/packvector")
	if !strings.Contains(finderSwift, "FIFinderSync") || !strings.Contains(finderSwift, "--pack-dialog") {
		t.Fatalf("unexpected FinderSync swift output")
	}

	qlSwift := BuildMacQuickLookSwift("/Applications/PackVector.app/Contents/MacOS/packvector")
	if !strings.Contains(qlSwift, "QLPreviewProvider") || !strings.Contains(qlSwift, `"l", "--json"`) {
		t.Fatalf("unexpected QuickLook swift output")
	}
}

func TestExportNativeShellExtensions(t *testing.T) {
	outDir := t.TempDir()
	written, err := ExportNativeShellExtensions(outDir, "/usr/local/bin/packvector")
	if err != nil {
		t.Fatalf("ExportNativeShellExtensions error: %v", err)
	}
	if len(written) != 6 {
		t.Fatalf("expected 6 exported files, got %d (%v)", len(written), written)
	}
	expected := []string{
		filepath.Join(outDir, "win11-sparse", "AppxManifest.xml"),
		filepath.Join(outDir, "win11-sparse", "Install-Win11-Sparse.ps1"),
		filepath.Join(outDir, "macos-findersync", "Info.plist"),
		filepath.Join(outDir, "macos-findersync", "FinderSync.swift"),
		filepath.Join(outDir, "macos-quicklook", "Info.plist"),
		filepath.Join(outDir, "macos-quicklook", "PreviewProvider.swift"),
	}
	for _, p := range expected {
		info, statErr := os.Stat(p)
		if statErr != nil || info.Size() == 0 {
			t.Fatalf("missing or empty exported artifact %s: %v", p, statErr)
		}
	}
}
