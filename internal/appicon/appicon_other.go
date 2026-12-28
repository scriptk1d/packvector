// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux || (!amd64 && !arm64)

package appicon

import "github.com/egoist/mygo"

func bootstrapPlatformAppIcon() {}

func applyPlatformWindowIcon(_ *mygo.Window) {}

// SeedXDGIconAndDesktopEntry is a no-op stub on non-Linux platforms.
func SeedXDGIconAndDesktopEntry(_, _ string) (string, error) { return "", nil }
