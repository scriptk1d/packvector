// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package platform

import (
	"fmt"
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

type macWorkflowSpec struct {
	ID         string
	BundleName string
	MenuTitle  string
	ShellCmd   string
	Detail     string
}

func macWorkflowSpecs(execPath string) []macWorkflowSpec {
	shExec := shellSingleQuote(execPath)
	return []macWorkflowSpec{
		{
			ID:         "mac-extract",
			BundleName: "PackVector - Extract Here.workflow",
			MenuTitle:  "PackVector: Extract Here",
			ShellCmd:   fmt.Sprintf("for f in \"$@\"; do %s --hud \"$f\"; done", shExec),
			Detail:     "Finder Quick Action to extract archives via SmartRoot HUD",
		},
		{
			ID:         "mac-open",
			BundleName: "PackVector - Open Archive.workflow",
			MenuTitle:  "PackVector: Open Archive",
			ShellCmd:   fmt.Sprintf("%s \"$1\" >/dev/null 2>&1 &", shExec),
			Detail:     "Finder Quick Action to inspect archive in PackVector",
		},
		{
			ID:         "mac-pack",
			BundleName: "PackVector - Compress.workflow",
			MenuTitle:  "PackVector: Compress...",
			ShellCmd:   fmt.Sprintf("%s --pack-dialog \"$@\" >/dev/null 2>&1 &", shExec),
			Detail:     "Finder Quick Action to compress selected files or folders",
		},
	}
}

func platformContextMenuStatus(execPath string) IntegrationReport {
	dir := macServicesDir()
	specs := macWorkflowSpecs(execPath)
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
	for _, sp := range macWorkflowSpecs(execPath) {
		contents := filepath.Join(dir, sp.BundleName, "Contents")
		if err := os.MkdirAll(contents, 0o755); err != nil {
			return IntegrationReport{}, err
		}
		if err := os.WriteFile(filepath.Join(contents, "Info.plist"), []byte(buildMacServiceInfoPlist(sp.MenuTitle)), 0o644); err != nil {
			return IntegrationReport{}, err
		}
		if err := os.WriteFile(filepath.Join(contents, "document.wflow"), []byte(buildMacDocumentWflow(sp.ShellCmd)), 0o644); err != nil {
			return IntegrationReport{}, err
		}
	}

	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Installed Finder Quick Actions into ~/Library/Services.")
	return rep, nil
}

func platformUninstallContextMenus(execPath string) (IntegrationReport, error) {
	dir := macServicesDir()
	for _, sp := range macWorkflowSpecs(execPath) {
		_ = os.RemoveAll(filepath.Join(dir, sp.BundleName))
	}
	_ = os.Remove(macIconPath())
	rep := platformContextMenuStatus(execPath)
	rep.Notes = append(rep.Notes, "Removed PackVector Finder Quick Actions from ~/Library/Services.")
	return rep, nil
}

func buildMacServiceInfoPlist(menuTitle string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>NSServices</key>
	<array>
		<dict>
			<key>NSMenuItem</key>
			<dict>
				<key>default</key>
				<string>%s</string>
			</dict>
			<key>NSMessage</key>
			<string>runWorkflowAsService</string>
			<key>NSSendFileTypes</key>
			<array>
				<string>public.item</string>
			</array>
		</dict>
	</array>
</dict>
</plist>
`, menuTitle)
}

func buildMacDocumentWflow(shellCmd string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AMApplicationBuild</key>
	<string>521</string>
	<key>AMApplicationVersion</key>
	<string>2.10</string>
	<key>actions</key>
	<array>
		<dict>
			<key>action</key>
			<dict>
				<key>ActionName</key>
				<string>Run Shell Script</string>
				<key>ActionParameters</key>
				<dict>
					<key>COMMAND_STRING</key>
					<string>%s</string>
					<key>CheckedForUserDefaultShell</key>
					<true/>
					<key>inputMethod</key>
					<integer>1</integer>
					<key>shell</key>
					<string>/bin/zsh</string>
					<key>source</key>
					<string></string>
				</dict>
				<key>BundleIdentifier</key>
				<string>com.apple.RunShellScript</string>
			</dict>
		</dict>
	</array>
	<key>workflowMetaData</key>
	<dict>
		<key>serviceApplicationBundleID</key>
		<string>com.apple.finder</string>
		<key>serviceInputTypeIdentifier</key>
		<string>com.apple.Automator.fileSystemObject</string>
		<key>workflowTypeIdentifier</key>
		<string>com.apple.Automator.servicesMenu</string>
	</dict>
</dict>
</plist>
`, shellCmd)
}
