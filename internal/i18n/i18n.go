// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package i18n provides embedded multi-language UI catalogs (English, Simplified Chinese,
// Traditional Chinese, and Japanese) loaded from compile-time JSON resources with zero external files.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	LangAuto = "auto"
	LangEN   = "en"
	LangZHCN = "zh-CN"
	LangZHTW = "zh-TW"
	LangJA   = "ja"
)

// LanguageInfo describes one bundled UI language.
type LanguageInfo struct {
	Code       string
	NativeName string
}

//go:embed locales/*.json
var localeFS embed.FS

var (
	catalogs = map[string]map[string]string{}
	ordered  = []string{LangEN, LangZHCN, LangZHTW, LangJA}
)

func init() {
	for _, code := range ordered {
		raw, err := localeFS.ReadFile("locales/" + code + ".json")
		if err != nil {
			continue
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err == nil && len(m) > 0 {
			catalogs[code] = m
		}
	}
}

// SupportedLanguages returns all bundled UI languages in display order.
func SupportedLanguages() []LanguageInfo {
	out := make([]LanguageInfo, 0, len(ordered))
	for _, code := range ordered {
		name := code
		if cat, ok := catalogs[code]; ok {
			if n := strings.TrimSpace(cat["_meta.native_name"]); n != "" {
				name = n
			}
		}
		out = append(out, LanguageInfo{Code: code, NativeName: name})
	}
	return out
}

// DetectSystemLocale inspects standard OS locale environment variables and maps them to a bundled language code.
func DetectSystemLocale() string {
	for _, envKey := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		val := strings.TrimSpace(os.Getenv(envKey))
		if val == "" || strings.EqualFold(val, "C") || strings.EqualFold(val, "POSIX") {
			continue
		}
		return Normalize(val)
	}
	return LangEN
}

// Normalize maps any locale string (e.g. "zh_CN.UTF-8", "zh-Hant", "ja_JP") to a bundled language code.
func Normalize(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexAny(s, ".@"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ReplaceAll(s, "_", "-")
	switch {
	case s == "" || s == LangAuto:
		return LangAuto
	case strings.HasPrefix(s, "zh-tw") || strings.HasPrefix(s, "zh-hk") || strings.HasPrefix(s, "zh-mo") || strings.Contains(s, "hant"):
		return LangZHTW
	case strings.HasPrefix(s, "zh"):
		return LangZHCN
	case strings.HasPrefix(s, "ja"):
		return LangJA
	default:
		return LangEN
	}
}

// Resolve turns a user preference ("auto", "en", "zh-CN", "zh-TW", "ja") into an active catalog code.
func Resolve(pref string) string {
	norm := Normalize(pref)
	if norm == LangAuto {
		det := DetectSystemLocale()
		if det == LangAuto {
			return LangEN
		}
		return det
	}
	if _, ok := catalogs[norm]; ok {
		return norm
	}
	return LangEN
}

// T translates key into lang (resolving "auto" if passed), falling back cleanly to English and then key.
func T(lang, key string, args ...any) string {
	code := Resolve(lang)
	tmpl := ""
	if cat, ok := catalogs[code]; ok {
		tmpl = cat[key]
	}
	if tmpl == "" {
		if en, ok := catalogs[LangEN]; ok {
			tmpl = en[key]
		}
	}
	if tmpl == "" {
		tmpl = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(tmpl, args...)
	}
	return tmpl
}
