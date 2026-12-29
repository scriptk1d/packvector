// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform

import (
	"os"
	"path/filepath"
	"strings"
)

// IPCMessage represents a command forwarded from a secondary PackVector launch to the active GUI instance.
type IPCMessage struct {
	Action string   `json:"action"` // "open", "focus", "pack-dialog", "extract-to"
	Paths  []string `json:"paths,omitempty"`
	View   string   `json:"view,omitempty"`
}

// DefaultIPCStateDir returns the per-user runtime directory used for single-instance lock & IPC endpoints.
func DefaultIPCStateDir() string {
	if runtimeDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); runtimeDir != "" {
		return filepath.Join(runtimeDir, "packvector")
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		return filepath.Join(cacheDir, "PackVector")
	}
	return filepath.Join(os.TempDir(), "packvector-ipc")
}
