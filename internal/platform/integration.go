// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// IntegrationTarget reports the registration state of one file-manager integration artifact.
type IntegrationTarget struct {
	ID        string
	Name      string
	Path      string
	Installed bool
	Detail    string
}

// IntegrationReport summarizes all detected or installed file-manager context-menu targets for the current OS.
type IntegrationReport struct {
	Platform string
	ExecPath string
	Targets  []IntegrationTarget
	Notes    []string
}

// InstalledCount returns how many integration targets are currently installed.
func (r IntegrationReport) InstalledCount() int {
	n := 0
	for _, t := range r.Targets {
		if t.Installed {
			n++
		}
	}
	return n
}

// ResolveExecutablePath returns the absolute path to the running packvector binary (or explicit override).
func ResolveExecutablePath(override string) string {
	if s := strings.TrimSpace(override); s != "" {
		if abs, err := filepath.Abs(s); err == nil {
			return abs
		}
		return s
	}
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return "packvector"
	}
	if realPath, err := filepath.EvalSymlinks(exe); err == nil && realPath != "" {
		return realPath
	}
	return exe
}

// ContextMenuStatus inspects the current platform's file-manager context-menu integration state.
func ContextMenuStatus() IntegrationReport {
	return platformContextMenuStatus(ResolveExecutablePath(""))
}

// InstallContextMenus registers PackVector right-click actions across the current OS's file managers
// without requiring root/Administrator elevation.
func InstallContextMenus(execOverride string) (IntegrationReport, error) {
	return platformInstallContextMenus(ResolveExecutablePath(execOverride))
}

// UninstallContextMenus cleanly removes all PackVector file-manager context-menu registrations.
func UninstallContextMenus() (IntegrationReport, error) {
	return platformUninstallContextMenus(ResolveExecutablePath(""))
}

func quotePosixExec(execPath string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || (r < 0x20 && r != '\t') {
			return -1
		}
		return r
	}, strings.TrimSpace(execPath))
	if clean == "" {
		return "packvector"
	}
	pct := strings.ReplaceAll(clean, "%", "%%")
	const reserved = " \t\"'\\><~|&;$*?#()`"
	if !strings.ContainsAny(clean, reserved) {
		return pct
	}
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(pct)
	return `"` + escaped + `"`
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var xmlEscapeReplacer = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&apos;",
)

// escapeXML escapes all five XML 1.0 predefined entities (&amp;, &lt;, &gt;, &quot;, &apos;)
// and strips illegal XML 1.0 control characters.
func escapeXML(s string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 {
			return r
		}
		return -1
	}, s)
	return xmlEscapeReplacer.Replace(clean)
}

func currentPlatformLabel() string {
	switch runtime.GOOS {
	case "linux":
		return "Linux (XDG / Dolphin / Nautilus / Nemo / Thunar)"
	case "windows":
		return "Windows Explorer (HKCU Shell Context Menu)"
	case "darwin":
		return "macOS Finder (Quick Actions / Services)"
	default:
		return runtime.GOOS
	}
}

// MacWorkflowSpec describes one macOS Finder Quick Action (.workflow bundle).
type MacWorkflowSpec struct {
	ID         string
	BundleName string
	MenuTitle  string
	ShellCmd   string
	Detail     string
}

// BuildMacWorkflowSpecs returns the macOS Finder Quick Action specifications for execPath.
func BuildMacWorkflowSpecs(execPath string) []MacWorkflowSpec {
	shExec := shellSingleQuote(execPath)
	return []MacWorkflowSpec{
		{
			ID:         "mac-extract",
			BundleName: "PackVector - Extract Here.workflow",
			MenuTitle:  "PackVector: Extract Here",
			ShellCmd:   fmt.Sprintf("for f in \"$@\"; do %s --hud \"$f\"; done", shExec),
			Detail:     "Finder Quick Action to extract archives via SmartRoot HUD",
		},
		{
			ID:         "mac-extract-to",
			BundleName: "PackVector - Extract To Folder.workflow",
			MenuTitle:  "PackVector: Extract To Folder...",
			ShellCmd:   fmt.Sprintf("for f in \"$@\"; do %s --extract-to \"$f\" >/dev/null 2>&1 & done", shExec),
			Detail:     "Finder Quick Action to choose destination folder and extract",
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
		{
			ID:         "mac-audit",
			BundleName: "PackVector - Security Audit.workflow",
			MenuTitle:  "PackVector: Security Audit",
			ShellCmd:   fmt.Sprintf("for f in \"$@\"; do %s --view=audit \"$f\" >/dev/null 2>&1 & done", shExec),
			Detail:     "Finder Quick Action to run YAML malware and hash security audit",
		},
	}
}

// BuildMacServiceInfoPlist renders an XML-escaped macOS Quick Action Info.plist.
func BuildMacServiceInfoPlist(menuTitle string) string {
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
`, escapeXML(menuTitle))
}

// BuildMacDocumentWflow renders an XML-escaped macOS Automator document.wflow plist.
func BuildMacDocumentWflow(shellCmd string) string {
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
`, escapeXML(shellCmd))
}

const (
	thunarMarkerStart = "<!-- packvector-uca-begin -->"
	thunarMarkerEnd   = "<!-- packvector-uca-end -->"
)

func thunarArchivePatterns() string {
	patterns := []string{
		"*.tar.zst", "*.tar.gz", "*.tar.xz", "*.tar.lz", "*.tar.lzma", "*.tar.bz2", "*.tar.lz4",
	}
	for _, ext := range supportedArchiveExtensions {
		patterns = append(patterns, "*."+ext)
	}
	return strings.Join(patterns, ";")
}

// BuildThunarUCABlock renders the XML-escaped Thunar custom-action block for execPath.
func BuildThunarUCABlock(execPath string) string {
	return buildThunarBlock(quotePosixExec(execPath))
}

func buildThunarBlock(quotedExec string) string {
	escExec := escapeXML(quotedExec)
	escPatterns := escapeXML(thunarArchivePatterns())
	return fmt.Sprintf(`%s
<action>
	<icon>packvector</icon>
	<name>%s</name>
	<unique-id>packvector-uca-extract</unique-id>
	<command>%s --hud %%f</command>
	<description>%s</description>
	<patterns>%s</patterns>
	<other-files/>
</action>
<action>
	<icon>packvector</icon>
	<name>%s</name>
	<unique-id>packvector-uca-extract-to</unique-id>
	<command>%s --extract-to %%f</command>
	<description>%s</description>
	<patterns>%s</patterns>
	<other-files/>
</action>
<action>
	<icon>packvector</icon>
	<name>%s</name>
	<unique-id>packvector-uca-open</unique-id>
	<command>%s %%f</command>
	<description>%s</description>
	<patterns>%s</patterns>
	<other-files/>
</action>
<action>
	<icon>packvector</icon>
	<name>%s</name>
	<unique-id>packvector-uca-audit</unique-id>
	<command>%s --view=audit %%f</command>
	<description>%s</description>
	<patterns>%s</patterns>
	<other-files/>
</action>
<action>
	<icon>packvector</icon>
	<name>%s</name>
	<unique-id>packvector-uca-pack</unique-id>
	<command>%s --pack-dialog %%F</command>
	<description>%s</description>
	<patterns>*</patterns>
	<directories/>
	<audio-files/>
	<image-files/>
	<other-files/>
	<text-files/>
	<video-files/>
</action>
%s`,
		thunarMarkerStart,
		escapeXML("PackVector: Extract Here"), escExec, escapeXML("Extract archive safely via PackVector SmartRoot HUD"), escPatterns,
		escapeXML("PackVector: Extract To Folder..."), escExec, escapeXML("Choose destination folder and extract with PackVector"), escPatterns,
		escapeXML("PackVector: Open Archive"), escExec, escapeXML("Browse and inspect archive in PackVector"), escPatterns,
		escapeXML("PackVector: Security Audit"), escExec, escapeXML("Inspect YAML malware signatures and stream hashes"), escPatterns,
		escapeXML("PackVector: Compress..."), escExec, escapeXML("Compress selected files or folders with PackVector"),
		thunarMarkerEnd,
	)
}
