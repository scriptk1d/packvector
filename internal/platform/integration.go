// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform

import (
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
