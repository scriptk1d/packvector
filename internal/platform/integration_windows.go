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
	winFileShellKey = `Software\Classes\*\shell\PackVector`
	winDirShellKey  = `Software\Classes\Directory\shell\PackVector`
)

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
	return IntegrationReport{
		Platform: currentPlatformLabel(),
		ExecPath: execPath,
		Targets: []IntegrationTarget{
			{
				ID:        "win-files",
				Name:      "Windows Explorer File Context Menu (HKCU)",
				Path:      `HKCU\` + winFileShellKey,
				Installed: registryKeyExists(registry.CURRENT_USER, winFileShellKey),
				Detail:    "Cascading PackVector menu on all files (Extract Here, Extract To, Open, Pack, Audit)",
			},
			{
				ID:        "win-dirs",
				Name:      "Windows Explorer Folder Context Menu (HKCU)",
				Path:      `HKCU\` + winDirShellKey,
				Installed: registryKeyExists(registry.CURRENT_USER, winDirShellKey),
				Detail:    "Right-click folder -> Compress with PackVector (.tar.zst / .zip / Pack dialog)",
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

	q := fmt.Sprintf(`"%s"`, execPath)
	if err := writeCascadingShellMenu(winFileShellKey, icoPath, []winSubCmd{
		{KeyName: "01_Open", Label: "Open in PackVector", Command: q + ` "%1"`},
		{KeyName: "02_ExtractHere", Label: "Extract Here (SmartRoot HUD)", Command: q + ` --hud "%1"`},
		{KeyName: "03_ExtractTo", Label: "Extract To Folder...", Command: q + ` --extract-to "%1"`},
		{KeyName: "04_Pack", Label: "Compress with PackVector...", Command: q + ` --pack-dialog "%1"`},
		{KeyName: "05_Audit", Label: "YAML Security Audit", Command: q + ` --view=audit "%1"`},
	}); err != nil {
		return IntegrationReport{}, err
	}

	if err := writeCascadingShellMenu(winDirShellKey, icoPath, []winSubCmd{
		{KeyName: "01_Pack", Label: "Compress with PackVector...", Command: q + ` --pack-dialog "%1"`},
		{KeyName: "02_PackTarZst", Label: "Quick Pack to .tar.zst", Command: q + ` pack -o "%1.tar.zst" "%1"`},
		{KeyName: "03_PackZip", Label: "Quick Pack to .zip", Command: q + ` pack -o "%1.zip" "%1"`},
	}); err != nil {
		return IntegrationReport{}, err
	}

	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Registered HKCU Explorer cascading context menus (no UAC elevation required).")
	return rep, nil
}

func platformUninstallContextMenus(execPath string) (IntegrationReport, error) {
	deleteKeyTree(registry.CURRENT_USER, winFileShellKey)
	deleteKeyTree(registry.CURRENT_USER, winDirShellKey)
	_ = os.Remove(windowsIconPath())
	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Removed HKCU Windows Explorer PackVector context menus.")
	return rep, nil
}
