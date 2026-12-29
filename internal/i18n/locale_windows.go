// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package i18n

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

func detectOSFallbackLocale() string {
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Control Panel\Desktop`, registry.QUERY_VALUE); err == nil {
		langs, _, rErr := k.GetStringsValue("PreferredUILanguages")
		_ = k.Close()
		if rErr == nil {
			for _, l := range langs {
				if v := strings.TrimSpace(l); v != "" {
					return v
				}
			}
		}
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Control Panel\International`, registry.QUERY_VALUE); err == nil {
		loc, _, rErr := k.GetStringValue("LocaleName")
		_ = k.Close()
		if rErr == nil {
			if v := strings.TrimSpace(loc); v != "" {
				return v
			}
		}
	}
	return ""
}
