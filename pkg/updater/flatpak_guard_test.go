// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"context"
	"errors"
	"testing"
)

func TestFlatpakBuildTagAndApplyGuard(t *testing.T) {
	if !IsFlatpakBuild() {
		// Standard non-Flatpak builds must keep GitHub updater enabled even if FLATPAK_ID is present in env.
		t.Setenv("FLATPAK_ID", AppFlatpakID)
		if IsFlatpakBuild() {
			t.Fatalf("expected IsFlatpakBuild() == false in standard build")
		}
		return
	}

	_, err := ApplyUpdateWithOptions(context.Background(), DownloadedUpdate{
		SHA256Verified: true,
		LocalPath:      "/tmp/nonexistent-update.tar.gz",
		Env:            RuntimeEnv{GOOS: "linux", Method: InstallPortable},
	}, ApplyOptions{})
	if !errors.Is(err, ErrFlatpakManagedUpdate) {
		t.Fatalf("expected ErrFlatpakManagedUpdate in -tags flatpak build, got %v", err)
	}
}
