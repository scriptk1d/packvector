// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows && !darwin

package i18n

func detectOSFallbackLocale() string {
	return ""
}
