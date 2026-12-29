// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package platform

import (
	"os"
	"path/filepath"

	"github.com/scriptk1d/packvector/assets"
)

func macServicesDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Services")
}

func macIconPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Application Support", "PackVector", "packvector.icns")
}

func platformContextMenuStatus(execPath string) IntegrationReport {
	dir := macServicesDir()
	specs := BuildMacWorkflowSpecs(execPath)
	targets := make([]IntegrationTarget, 0, len(specs))
	for _, sp := range specs {
		p := filepath.Join(dir, sp.BundleName)
		_, err := os.Stat(filepath.Join(p, "Contents", "Info.plist"))
		targets = append(targets, IntegrationTarget{
			ID:        sp.ID,
			Name:      sp.MenuTitle,
			Path:      p,
			Installed: err == nil,
			Detail:    sp.Detail,
		})
	}
	return IntegrationReport{
		Platform: currentPlatformLabel(),
		ExecPath: execPath,
		Targets:  targets,
	}
}

func platformInstallContextMenus(execPath string) (IntegrationReport, error) {
	icoPath := macIconPath()
	if err := os.MkdirAll(filepath.Dir(icoPath), 0o755); err == nil {
		_ = os.WriteFile(icoPath, assets.IconICNS(), 0o644)
	}

	dir := macServicesDir()
	for _, sp := range BuildMacWorkflowSpecs(execPath) {
		contents := filepath.Join(dir, sp.BundleName, "Contents")
		if err := os.MkdirAll(contents, 0o755); err != nil {
			return IntegrationReport{}, err
		}
		if err := os.WriteFile(filepath.Join(contents, "Info.plist"), []byte(BuildMacServiceInfoPlist(sp.MenuTitle)), 0o644); err != nil {
			return IntegrationReport{}, err
		}
		if err := os.WriteFile(filepath.Join(contents, "document.wflow"), []byte(BuildMacDocumentWflow(sp.ShellCmd)), 0o644); err != nil {
			return IntegrationReport{}, err
		}
	}

	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Installed Finder Quick Actions into ~/Library/Services.")
	return rep, nil
}

func platformUninstallContextMenus(execPath string) (IntegrationReport, error) {
	dir := macServicesDir()
	for _, sp := range BuildMacWorkflowSpecs(execPath) {
		_ = os.RemoveAll(filepath.Join(dir, sp.BundleName))
	}
	_ = os.Remove(macIconPath())
	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Removed PackVector Finder Quick Actions from ~/Library/Services.")
	return rep, nil
}
