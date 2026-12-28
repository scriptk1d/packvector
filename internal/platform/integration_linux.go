// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/scriptk1d/packvector/assets"
)

func resolveLinuxDirs() (dataHome, configHome string) {
	home, _ := os.UserHomeDir()
	dataHome = strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if dataHome == "" && home != "" {
		dataHome = filepath.Join(home, ".local", "share")
	}
	configHome = strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if configHome == "" && home != "" {
		configHome = filepath.Join(home, ".config")
	}
	return dataHome, configHome
}

func platformContextMenuStatus(execPath string) IntegrationReport {
	dataHome, configHome := resolveLinuxDirs()
	return InspectLinuxContextMenus(dataHome, configHome, execPath)
}

func platformInstallContextMenus(execPath string) (IntegrationReport, error) {
	dataHome, configHome := resolveLinuxDirs()
	return InstallLinuxContextMenus(dataHome, configHome, execPath)
}

func platformUninstallContextMenus(execPath string) (IntegrationReport, error) {
	dataHome, configHome := resolveLinuxDirs()
	return UninstallLinuxContextMenus(dataHome, configHome, execPath)
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// InspectLinuxContextMenus checks installed status for all Linux file managers under dataHome/configHome.
func InspectLinuxContextMenus(dataHome, configHome, execPath string) IntegrationReport {
	rep := IntegrationReport{
		Platform: currentPlatformLabel(),
		ExecPath: execPath,
	}
	if dataHome == "" {
		return rep
	}

	desktopPath := filepath.Join(dataHome, "applications", "packvector.desktop")
	dolphinPath := filepath.Join(dataHome, "kio", "servicemenus", "packvector.desktop")
	nautilusPath := filepath.Join(dataHome, "nautilus", "scripts", "PackVector - Extract Here")
	nemoPath := filepath.Join(dataHome, "nemo", "actions", "packvector-extract.nemo_action")
	thunarPath := filepath.Join(configHome, "Thunar", "uca.xml")

	thunarInstalled := false
	if raw, err := os.ReadFile(thunarPath); err == nil && strings.Contains(string(raw), "packvector-uca-extract") {
		thunarInstalled = true
	}

	rep.Targets = []IntegrationTarget{
		{
			ID:        "xdg-desktop",
			Name:      "XDG Desktop Entry & Hicolor Icons",
			Path:      desktopPath,
			Installed: fileExists(desktopPath),
			Detail:    "MIME associations, launcher icon & Open With entry",
		},
		{
			ID:        "kde-dolphin",
			Name:      "KDE Dolphin / Konqueror ServiceMenu",
			Path:      dolphinPath,
			Installed: fileExists(dolphinPath),
			Detail:    "Submenu: Extract Here, Extract To, Compress, Audit",
		},
		{
			ID:        "gnome-nautilus",
			Name:      "GNOME Files (Nautilus) Scripts",
			Path:      nautilusPath,
			Installed: fileExists(nautilusPath),
			Detail:    "Right-click -> Scripts -> PackVector actions",
		},
		{
			ID:        "cinnamon-nemo",
			Name:      "Cinnamon Nemo Actions",
			Path:      nemoPath,
			Installed: fileExists(nemoPath),
			Detail:    "Native right-click Extract, Open & Compress actions",
		},
		{
			ID:        "xfce-thunar",
			Name:      "XFCE Thunar Custom Actions",
			Path:      thunarPath,
			Installed: thunarInstalled,
			Detail:    "Custom right-click actions merged into uca.xml",
		},
	}
	return rep
}

// InstallLinuxContextMenus writes user-level (rootless) right-click integrations for
// XDG, KDE Dolphin, GNOME Nautilus, Cinnamon Nemo, and XFCE Thunar.
func InstallLinuxContextMenus(dataHome, configHome, execPath string) (IntegrationReport, error) {
	if strings.TrimSpace(dataHome) == "" {
		return IntegrationReport{}, fmt.Errorf("platform: unable to resolve XDG_DATA_HOME")
	}
	quotedExec := quotePosixExec(execPath)
	shExec := shellSingleQuote(execPath)

	// 1. Seed embedded PackVector icons into hicolor theme + XDG .desktop entry.
	iconFiles := map[string][]byte{
		filepath.Join(dataHome, "icons", "hicolor", "64x64", "apps", "packvector.png"):    assets.IconPNG64(),
		filepath.Join(dataHome, "icons", "hicolor", "256x256", "apps", "packvector.png"):  assets.IconPNG256(),
		filepath.Join(dataHome, "icons", "hicolor", "scalable", "apps", "packvector.svg"): assets.IconSVG(),
		filepath.Join(dataHome, "applications", "packvector.desktop"):                     []byte(FreedesktopEntry(execPath)),
	}
	for dst, content := range iconFiles {
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return IntegrationReport{}, err
		}
		if err := os.WriteFile(dst, content, 0o644); err != nil {
			return IntegrationReport{}, err
		}
	}

	// 2. KDE Dolphin / Konqueror ServiceMenus (KF6 kio/servicemenus + KF5 fallback if present).
	dolphinBody := buildDolphinServiceMenu(quotedExec)
	dolphinPath := filepath.Join(dataHome, "kio", "servicemenus", "packvector.desktop")
	if err := os.MkdirAll(filepath.Dir(dolphinPath), 0o755); err != nil {
		return IntegrationReport{}, err
	}
	if err := os.WriteFile(dolphinPath, []byte(dolphinBody), 0o755); err != nil {
		return IntegrationReport{}, err
	}
	kf5Dir := filepath.Join(dataHome, "kservices5", "ServiceMenus")
	if st, err := os.Stat(kf5Dir); err == nil && st.IsDir() {
		_ = os.WriteFile(filepath.Join(kf5Dir, "packvector.desktop"), []byte(dolphinBody), 0o755)
	}

	// 3. GNOME Files (Nautilus) Scripts.
	nautilusDir := filepath.Join(dataHome, "nautilus", "scripts")
	if err := os.MkdirAll(nautilusDir, 0o755); err != nil {
		return IntegrationReport{}, err
	}
	nautilusScripts := map[string]string{
		"PackVector - Extract Here": fmt.Sprintf("#!/usr/bin/env bash\nfor f in \"$@\"; do\n  %s --hud \"$f\"\ndone\n", shExec),
		"PackVector - Open":         fmt.Sprintf("#!/usr/bin/env bash\nexec %s \"$1\"\n", shExec),
		"PackVector - Compress...":  fmt.Sprintf("#!/usr/bin/env bash\nexec %s --pack-dialog \"$@\"\n", shExec),
	}
	for name, body := range nautilusScripts {
		if err := os.WriteFile(filepath.Join(nautilusDir, name), []byte(body), 0o755); err != nil {
			return IntegrationReport{}, err
		}
	}

	// 4. Cinnamon Nemo Actions.
	nemoDir := filepath.Join(dataHome, "nemo", "actions")
	if err := os.MkdirAll(nemoDir, 0o755); err != nil {
		return IntegrationReport{}, err
	}
	nemoActions := buildNemoActions(quotedExec)
	for name, body := range nemoActions {
		if err := os.WriteFile(filepath.Join(nemoDir, name), []byte(body), 0o644); err != nil {
			return IntegrationReport{}, err
		}
	}

	// 5. XFCE Thunar Custom Actions (uca.xml merge).
	if strings.TrimSpace(configHome) != "" {
		ucaPath := filepath.Join(configHome, "Thunar", "uca.xml")
		if err := mergeThunarUCA(ucaPath, quotedExec); err != nil {
			return IntegrationReport{}, err
		}
	}

	rep := InspectLinuxContextMenus(dataHome, configHome, execPath)
	rep.Notes = append(rep.Notes, "Installed rootless user context menus for Dolphin, Nautilus, Nemo, Thunar, and XDG launchers.")
	return rep, nil
}

// UninstallLinuxContextMenus removes all PackVector Linux context menu files and uca.xml entries.
func UninstallLinuxContextMenus(dataHome, configHome, execPath string) (IntegrationReport, error) {
	removals := []string{
		filepath.Join(dataHome, "applications", "packvector.desktop"),
		filepath.Join(dataHome, "kio", "servicemenus", "packvector.desktop"),
		filepath.Join(dataHome, "kservices5", "ServiceMenus", "packvector.desktop"),
		filepath.Join(dataHome, "nautilus", "scripts", "PackVector - Extract Here"),
		filepath.Join(dataHome, "nautilus", "scripts", "PackVector - Open"),
		filepath.Join(dataHome, "nautilus", "scripts", "PackVector - Compress..."),
		filepath.Join(dataHome, "nemo", "actions", "packvector-extract.nemo_action"),
		filepath.Join(dataHome, "nemo", "actions", "packvector-open.nemo_action"),
		filepath.Join(dataHome, "nemo", "actions", "packvector-pack.nemo_action"),
	}
	for _, p := range removals {
		_ = os.Remove(p)
	}
	if strings.TrimSpace(configHome) != "" {
		_ = removeThunarUCA(filepath.Join(configHome, "Thunar", "uca.xml"))
	}
	rep := InspectLinuxContextMenus(dataHome, configHome, execPath)
	rep.Notes = append(rep.Notes, "Removed PackVector context menu integrations cleanly.")
	return rep, nil
}

func buildDolphinServiceMenu(quotedExec string) string {
	return fmt.Sprintf(`[Desktop Entry]
Type=Service
MimeType=all/all;
Actions=PackVectorExtractHere;PackVectorExtractTo;PackVectorOpen;PackVectorPack;PackVectorAudit;
X-KDE-Submenu=PackVector
Icon=packvector

[Desktop Action PackVectorExtractHere]
Name=Extract Here (SmartRoot HUD)
Icon=packvector
Exec=%s --hud %%f

[Desktop Action PackVectorExtractTo]
Name=Extract To Folder...
Icon=packvector
Exec=%s --extract-to %%f

[Desktop Action PackVectorOpen]
Name=Open in PackVector
Icon=packvector
Exec=%s %%f

[Desktop Action PackVectorPack]
Name=Compress with PackVector...
Icon=packvector
Exec=%s --pack-dialog %%F

[Desktop Action PackVectorAudit]
Name=YAML Security Audit
Icon=packvector
Exec=%s --view=audit %%f
`, quotedExec, quotedExec, quotedExec, quotedExec, quotedExec)
}

func buildNemoActions(quotedExec string) map[string]string {
	archiveExts := "zip;tar;zst;tzst;gz;tgz;xz;txz;bz2;tbz2;lz4;br;7z;rar;deb;rpm;cpio;ar;001;"
	return map[string]string{
		"packvector-extract.nemo_action": fmt.Sprintf(`[Nemo Action]
Name=PackVector: Extract Here
Comment=Extract archive safely via PackVector SmartRoot HUD
Exec=%s --hud %%F
Icon-Name=packvector
Selection=s
Extensions=%s
`, quotedExec, archiveExts),
		"packvector-open.nemo_action": fmt.Sprintf(`[Nemo Action]
Name=Open in PackVector
Comment=Inspect archive in memory without extracting
Exec=%s %%F
Icon-Name=packvector
Selection=s
Extensions=%s
`, quotedExec, archiveExts),
		"packvector-pack.nemo_action": fmt.Sprintf(`[Nemo Action]
Name=Compress with PackVector...
Comment=Pack selected files or folders with PackVector
Exec=%s --pack-dialog %%F
Icon-Name=packvector
Selection=notnone
Extensions=any;
`, quotedExec),
	}
}

const (
	thunarMarkerStart = "<!-- packvector-uca-begin -->"
	thunarMarkerEnd   = "<!-- packvector-uca-end -->"
)

func buildThunarBlock(quotedExec string) string {
	return fmt.Sprintf(`%s
<action>
	<icon>packvector</icon>
	<name>PackVector: Extract Here</name>
	<unique-id>packvector-uca-extract</unique-id>
	<command>%s --hud %%f</command>
	<description>Extract archive safely via PackVector SmartRoot HUD</description>
	<patterns>*.zip;*.tar;*.tar.zst;*.tar.gz;*.tgz;*.tar.xz;*.txz;*.tar.bz2;*.7z;*.rar;*.deb;*.rpm;*.001</patterns>
	<other-files/>
</action>
<action>
	<icon>packvector</icon>
	<name>PackVector: Open Archive</name>
	<unique-id>packvector-uca-open</unique-id>
	<command>%s %%f</command>
	<description>Browse and inspect archive in PackVector</description>
	<patterns>*.zip;*.tar;*.tar.zst;*.tar.gz;*.tgz;*.tar.xz;*.txz;*.tar.bz2;*.7z;*.rar;*.deb;*.rpm;*.001</patterns>
	<other-files/>
</action>
<action>
	<icon>packvector</icon>
	<name>PackVector: Compress...</name>
	<unique-id>packvector-uca-pack</unique-id>
	<command>%s --pack-dialog %%F</command>
	<description>Compress selected files or folders with PackVector</description>
	<patterns>*</patterns>
	<directories/>
	<audio-files/>
	<image-files/>
	<other-files/>
	<text-files/>
	<video-files/>
</action>
%s`, thunarMarkerStart, quotedExec, quotedExec, quotedExec, thunarMarkerEnd)
}

func stripThunarBlock(xmlBody string) string {
	start := strings.Index(xmlBody, thunarMarkerStart)
	if start < 0 {
		return xmlBody
	}
	end := strings.Index(xmlBody[start:], thunarMarkerEnd)
	if end < 0 {
		return xmlBody
	}
	endIdx := start + end + len(thunarMarkerEnd)
	before := strings.TrimRight(xmlBody[:start], "\r\n")
	after := strings.TrimLeft(xmlBody[endIdx:], "\r\n")
	if before == "" {
		return after
	}
	return before + "\n" + after
}

func mergeThunarUCA(ucaPath, quotedExec string) error {
	if err := os.MkdirAll(filepath.Dir(ucaPath), 0o755); err != nil {
		return err
	}
	block := buildThunarBlock(quotedExec)
	raw, err := os.ReadFile(ucaPath)
	if err != nil {
		fresh := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n" + block + "\n</actions>\n"
		return os.WriteFile(ucaPath, []byte(fresh), 0o644)
	}
	cleaned := stripThunarBlock(string(raw))
	closeTag := "</actions>"
	idx := strings.LastIndex(cleaned, closeTag)
	if idx < 0 {
		fresh := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n" + block + "\n</actions>\n"
		return os.WriteFile(ucaPath, []byte(fresh), 0o644)
	}
	merged := strings.TrimRight(cleaned[:idx], "\r\n") + "\n" + block + "\n" + cleaned[idx:]
	return os.WriteFile(ucaPath, []byte(merged), 0o644)
}

func removeThunarUCA(ucaPath string) error {
	raw, err := os.ReadFile(ucaPath)
	if err != nil {
		return nil
	}
	cleaned := stripThunarBlock(string(raw))
	if cleaned == string(raw) {
		return nil
	}
	return os.WriteFile(ucaPath, []byte(cleaned), 0o644)
}
