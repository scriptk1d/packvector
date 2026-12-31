// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"os"
	"path/filepath"
	"testing"
)

// C14: Corrupted / truncated / extreme-value persisted settings.json must gracefully recover defaults and persist cleanly across restart.
func TestChaos_C14_CorruptedSettingsRecoveryAndRestart(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	cfgDir := filepath.Join(cfgHome, "packvector")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(cfgDir, "settings.json")

	// 1. Truncated/malformed JSON (simulating crash mid-write).
	if err := os.WriteFile(cfgFile, []byte(`{"zoom_percent": 120, "language": "zh`), 0o644); err != nil {
		t.Fatal(err)
	}
	s := LoadSettingsFromFile(cfgFile)
	if s.ZoomPercent < 50 || s.ZoomPercent > 300 {
		t.Fatalf("corrupted settings produced invalid ZoomPercent=%d", s.ZoomPercent)
	}
	if s.WorkerThreads < 0 || s.WorkerThreads > 1024 {
		t.Fatalf("corrupted settings produced invalid WorkerThreads=%d", s.WorkerThreads)
	}

	// 2. Valid JSON with extreme out-of-range values.
	if err := os.WriteFile(cfgFile, []byte(`{"zoom_percent": -999, "worker_threads": 999999, "max_bomb_ratio": -5}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s2 := LoadSettingsFromFile(cfgFile)
	if s2.ZoomPercent < 50 || s2.ZoomPercent > 300 {
		t.Fatalf("extreme JSON was not clamped: ZoomPercent=%d", s2.ZoomPercent)
	}
	if s2.WorkerThreads < 0 || s2.WorkerThreads > 256 {
		t.Fatalf("extreme JSON was not clamped: WorkerThreads=%d", s2.WorkerThreads)
	}

	// 3. Save valid settings and verify post-restart reload consistency.
	s2.DefaultFormat = "pck"
	s2.ZoomPercent = 125
	if err := SaveSettingsToFile(cfgFile, s2); err != nil {
		t.Fatalf("SaveUserSettings failed: %v", err)
	}
	reloaded := LoadSettingsFromFile(cfgFile)
	if reloaded.DefaultFormat != "pck" || reloaded.ZoomPercent != 125 {
		t.Fatalf("post-restart mismatch: got format=%q zoom=%d, want pck/125", reloaded.DefaultFormat, reloaded.ZoomPercent)
	}
}
