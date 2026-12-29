// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package i18n

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

func detectOSFallbackLocale() string {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	if out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLanguages").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			tok := strings.Trim(strings.TrimSpace(line), "(),\"' ")
			if tok != "" {
				return tok
			}
		}
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLocale").Output(); err == nil {
		if tok := strings.Trim(strings.TrimSpace(string(out)), "\"' "); tok != "" {
			return tok
		}
	}
	return ""
}
