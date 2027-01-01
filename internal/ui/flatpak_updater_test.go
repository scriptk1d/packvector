// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"testing"

	"github.com/scriptk1d/packvector/pkg/updater"
)

func TestFlatpakBuildDisablesInAppUpdater(t *testing.T) {
	if !updater.IsFlatpakBuild() {
		// Standard builds keep GitHub self-update enabled.
		return
	}

	wb := NewWorkbench("", "")
	wb.CheckForUpdatesAsync(true)

	if !wb.AboutModal.Peek() {
		t.Fatalf("expected AboutModal to open when CheckForUpdatesAsync(true) is called")
	}
	if wb.Updater.Checking.Peek() {
		t.Fatalf("expected Checking == false in -tags flatpak build")
	}
	res := wb.Updater.Result.Peek()
	if res.Status != updater.StatusIdle {
		t.Fatalf("expected StatusIdle in -tags flatpak build, got %v", res.Status)
	}
	if res.Env.Method != updater.InstallFlatpak {
		t.Fatalf("expected Env.Method == InstallFlatpak, got %v", res.Env.Method)
	}
	if got, want := wb.StatusText.Peek(), wb.tPeek("upd.flatpak_managed_msg"); got != want {
		t.Fatalf("unexpected StatusText: got %q, want %q", got, want)
	}

	wb.Updater.Result.Set(updater.Result{
		Status:        updater.StatusUpdateAvailable,
		LatestVersion: "9.9.9",
		Env:           updater.RuntimeEnv{GOOS: "linux", Method: updater.InstallPortable},
	})
	wb.StartUpdateDownload()
	if wb.Updater.Downloading.Peek() {
		t.Fatalf("expected Downloading == false in -tags flatpak build")
	}
}
