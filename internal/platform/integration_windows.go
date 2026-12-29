// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"github.com/scriptk1d/packvector/assets"
)

const (
	winProgIDName        = "PackVector.Archive"
	winProgIDKey         = `Software\Classes\` + winProgIDName
	winLegacyFileMenuKey = `Software\Classes\*\shell\PackVector`
	winFileCompressKey   = `Software\Classes\*\shell\PackVectorCompress`
	winDirShellKey       = `Software\Classes\Directory\shell\PackVector`
	winDirBgCompressKey  = `Software\Classes\Directory\Background\shell\PackVectorCompress`
)

func winExtOpenWithProgidsKey(ext string) string {
	return `Software\Classes\.` + ext + `\OpenWithProgids`
}

func winSystemFileAssocShellKey(ext string) string {
	return `Software\Classes\SystemFileAssociations\.` + ext + `\shell\PackVector`
}

func windowsIconPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "PackVector", "packvector.ico")
}

func registryKeyExists(root registry.Key, subPath string) bool {
	k, err := registry.OpenKey(root, subPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

func platformContextMenuStatus(execPath string) IntegrationReport {
	icoPath := windowsIconPath()
	archiveAssocInstalled := registryKeyExists(registry.CURRENT_USER, winProgIDKey) &&
		registryKeyExists(registry.CURRENT_USER, winSystemFileAssocShellKey("zip"))
	fileCompressInstalled := registryKeyExists(registry.CURRENT_USER, winFileCompressKey)
	dirCompressInstalled := registryKeyExists(registry.CURRENT_USER, winDirShellKey) &&
		registryKeyExists(registry.CURRENT_USER, winDirBgCompressKey)

	return IntegrationReport{
		Platform: currentPlatformLabel(),
		ExecPath: execPath,
		Targets: []IntegrationTarget{
			{
				ID:        "win-archives",
				Name:      "Windows Explorer Archive ProgID & Menu (HKCU)",
				Path:      `HKCU\` + winProgIDKey,
				Installed: archiveAssocInstalled,
				Detail:    "Scoped Open, Extract Here, Extract To & Security Audit across archive/disk-image formats",
			},
			{
				ID:        "win-files",
				Name:      "Windows Explorer File Compress Menu (HKCU)",
				Path:      `HKCU\` + winFileCompressKey,
				Installed: fileCompressInstalled,
				Detail:    "Compress with PackVector... on any selected file",
			},
			{
				ID:        "win-dirs",
				Name:      "Windows Explorer Folder & Background Menu (HKCU)",
				Path:      `HKCU\` + winDirShellKey,
				Installed: dirCompressInstalled,
				Detail:    "Compress with PackVector... on folders and folder background",
			},
			{
				ID:        "win-icon",
				Name:      "Embedded Windows Shell Icon (.ico)",
				Path:      icoPath,
				Installed: func() bool { _, err := os.Stat(icoPath); return err == nil }(),
				Detail:    "Multi-resolution RGBA icon shown in Explorer context menus",
			},
		},
	}
}

type winSubCmd struct {
	KeyName string
	Label   string
	Command string
}

func writeSingleShellVerb(baseKey, label, iconPath, command string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, baseKey, registry.SET_VALUE|registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	_ = k.SetStringValue("", label)
	_ = k.SetStringValue("MUIVerb", label)
	_ = k.SetStringValue("Icon", iconPath)
	_ = k.Close()

	ck, _, err := registry.CreateKey(registry.CURRENT_USER, baseKey+`\command`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	_ = ck.SetStringValue("", command)
	_ = ck.Close()
	return nil
}

func writeCascadingShellMenu(baseKey, iconPath string, cmds []winSubCmd) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, baseKey, registry.SET_VALUE|registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	_ = k.SetStringValue("MUIVerb", "PackVector")
	_ = k.SetStringValue("Icon", iconPath)
	_ = k.SetStringValue("SubCommands", "")
	_ = k.Close()

	for _, sc := range cmds {
		subPath := baseKey + `\shell\` + sc.KeyName
		sk, _, err := registry.CreateKey(registry.CURRENT_USER, subPath, registry.SET_VALUE|registry.CREATE_SUB_KEY)
		if err != nil {
			return err
		}
		_ = sk.SetStringValue("MUIVerb", sc.Label)
		_ = sk.SetStringValue("Icon", iconPath)
		_ = sk.Close()

		ck, _, err := registry.CreateKey(registry.CURRENT_USER, subPath+`\command`, registry.SET_VALUE)
		if err != nil {
			return err
		}
		_ = ck.SetStringValue("", sc.Command)
		_ = ck.Close()
	}
	return nil
}

func writeArchiveProgID(iconPath, openCommand string) error {
	pk, _, err := registry.CreateKey(registry.CURRENT_USER, winProgIDKey, registry.SET_VALUE|registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	_ = pk.SetStringValue("", "PackVector Archive")
	_ = pk.SetStringValue("FriendlyTypeName", "PackVector Archive")
	_ = pk.Close()

	ik, _, err := registry.CreateKey(registry.CURRENT_USER, winProgIDKey+`\DefaultIcon`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	_ = ik.SetStringValue("", iconPath)
	_ = ik.Close()

	ok, _, err := registry.CreateKey(registry.CURRENT_USER, winProgIDKey+`\shell\open`, registry.SET_VALUE|registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	_ = ok.SetStringValue("FriendlyAppName", "PackVector")
	_ = ok.SetStringValue("MUIVerb", "Open in PackVector")
	_ = ok.SetStringValue("Icon", iconPath)
	_ = ok.Close()

	ck, _, err := registry.CreateKey(registry.CURRENT_USER, winProgIDKey+`\shell\open\command`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	_ = ck.SetStringValue("", openCommand)
	_ = ck.Close()
	return nil
}

func deleteKeyTree(root registry.Key, path string) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	names, _ := k.ReadSubKeyNames(-1)
	_ = k.Close()
	for _, n := range names {
		deleteKeyTree(root, path+`\`+n)
	}
	_ = registry.DeleteKey(root, path)
}

func platformInstallContextMenus(execPath string) (IntegrationReport, error) {
	icoPath := windowsIconPath()
	if err := os.MkdirAll(filepath.Dir(icoPath), 0o755); err != nil {
		return IntegrationReport{}, err
	}
	if err := os.WriteFile(icoPath, assets.IconICO(), 0o644); err != nil {
		return IntegrationReport{}, err
	}

	// Clean up any legacy wildcard (*) cascading extract/audit verbs before writing scoped associations.
	deleteKeyTree(registry.CURRENT_USER, winLegacyFileMenuKey)

	q := fmt.Sprintf(`"%s"`, execPath)
	if err := writeArchiveProgID(icoPath, q+` "%1"`); err != nil {
		return IntegrationReport{}, err
	}

	archiveCmds := []winSubCmd{
		{KeyName: "01_Open", Label: "Open in PackVector", Command: q + ` "%1"`},
		{KeyName: "02_ExtractHere", Label: "Extract Here (SmartRoot HUD)", Command: q + ` --hud "%1"`},
		{KeyName: "03_ExtractTo", Label: "Extract To Folder...", Command: q + ` --extract-to "%1"`},
		{KeyName: "04_Audit", Label: "YAML Security Audit", Command: q + ` --view=audit "%1"`},
	}
	for _, ext := range supportedArchiveExtensions {
		owKey, _, err := registry.CreateKey(registry.CURRENT_USER, winExtOpenWithProgidsKey(ext), registry.SET_VALUE)
		if err != nil {
			return IntegrationReport{}, err
		}
		_ = owKey.SetStringValue(winProgIDName, "")
		_ = owKey.Close()

		if err := writeCascadingShellMenu(winSystemFileAssocShellKey(ext), icoPath, archiveCmds); err != nil {
			return IntegrationReport{}, err
		}
	}

	// Keep universal Compress action on *, Directory, and Directory\Background\shell.
	if err := writeSingleShellVerb(winFileCompressKey, "Compress with PackVector...", icoPath, q+` --pack-dialog "%1"`); err != nil {
		return IntegrationReport{}, err
	}
	if err := writeCascadingShellMenu(winDirShellKey, icoPath, []winSubCmd{
		{KeyName: "01_Pack", Label: "Compress with PackVector...", Command: q + ` --pack-dialog "%1"`},
		{KeyName: "02_PackTarZst", Label: "Quick Pack to .tar.zst", Command: q + ` pack -o "%1.tar.zst" "%1"`},
		{KeyName: "03_PackZip", Label: "Quick Pack to .zip", Command: q + ` pack -o "%1.zip" "%1"`},
	}); err != nil {
		return IntegrationReport{}, err
	}
	if err := writeSingleShellVerb(winDirBgCompressKey, "Compress with PackVector...", icoPath, q+` --pack-dialog "%V"`); err != nil {
		return IntegrationReport{}, err
	}

	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Registered HKCU PackVector.Archive ProgID, scoped archive menus, and Compress verbs (no UAC elevation required).")
	return rep, nil
}

func platformUninstallContextMenus(execPath string) (IntegrationReport, error) {
	deleteKeyTree(registry.CURRENT_USER, winLegacyFileMenuKey)
	deleteKeyTree(registry.CURRENT_USER, winFileCompressKey)
	deleteKeyTree(registry.CURRENT_USER, winDirShellKey)
	deleteKeyTree(registry.CURRENT_USER, winDirBgCompressKey)
	deleteKeyTree(registry.CURRENT_USER, winProgIDKey)

	for _, ext := range supportedArchiveExtensions {
		if owKey, err := registry.OpenKey(registry.CURRENT_USER, winExtOpenWithProgidsKey(ext), registry.SET_VALUE); err == nil {
			_ = owKey.DeleteValue(winProgIDName)
			_ = owKey.Close()
		}
		deleteKeyTree(registry.CURRENT_USER, winSystemFileAssocShellKey(ext))
	}

	_ = os.Remove(windowsIconPath())
	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Removed HKCU Windows Explorer PackVector ProgID and context menus.")
	return rep, nil
}
