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
	"sync"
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

	detectMu     sync.RWMutex
	detectOnce   sync.Once
	cachedLocale string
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

// ResetSystemLocaleCache resets the cached DetectSystemLocale result (intended for unit tests).
func ResetSystemLocaleCache() {
	detectMu.Lock()
	detectOnce = sync.Once{}
	cachedLocale = ""
	detectMu.Unlock()
}

// DetectSystemLocale inspects standard OS locale environment variables and platform fallbacks,
// caching the detected bundled language code via sync.Once to eliminate per-frame os.Getenv overhead.
func DetectSystemLocale() string {
	detectMu.RLock()
	detectOnce.Do(func() {
		cachedLocale = detectSystemLocaleUncached()
	})
	res := cachedLocale
	detectMu.RUnlock()
	return res
}

func isNeutralCLocale(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "c", "posix", "c.utf-8", "c.utf8", "posix.utf-8":
		return true
	default:
		return false
	}
}

func mapWindowsLCID(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "2052", "4100", "0x0804", "0x1004", "0804":
		return LangZHCN, true
	case "1028", "3076", "5124", "0x0404", "0x0c04", "0x1404", "0404":
		return LangZHTW, true
	case "1041", "0x0411", "0411":
		return LangJA, true
	case "1033", "2057", "0x0409", "0x0809", "0409":
		return LangEN, true
	default:
		return "", false
	}
}

func detectSystemLocaleUncached() string {
	if v := strings.TrimSpace(os.Getenv("LC_ALL")); !isNeutralCLocale(v) {
		return Normalize(v)
	}
	if langList := strings.TrimSpace(os.Getenv("LANGUAGE")); langList != "" {
		for _, part := range strings.FieldsFunc(langList, func(r rune) bool { return r == ':' || r == ';' }) {
			tok := strings.TrimSpace(part)
			if isNeutralCLocale(tok) {
				continue
			}
			return Normalize(tok)
		}
	}
	for _, envKey := range []string{"LC_MESSAGES", "LANG", "APPLE_LOCALE", "UILANG", "WINLANG"} {
		val := strings.TrimSpace(os.Getenv(envKey))
		if isNeutralCLocale(val) {
			continue
		}
		return Normalize(val)
	}
	if vslang := strings.TrimSpace(os.Getenv("VSLANG")); vslang != "" {
		if code, ok := mapWindowsLCID(vslang); ok {
			return code
		}
	}
	if ctype := strings.TrimSpace(os.Getenv("LC_CTYPE")); !isNeutralCLocale(ctype) && !strings.HasPrefix(strings.ToLower(ctype), "utf") {
		return Normalize(ctype)
	}
	if osLoc := strings.TrimSpace(detectOSFallbackLocale()); !isNeutralCLocale(osLoc) {
		norm := Normalize(osLoc)
		if norm != LangAuto {
			return norm
		}
	}
	return LangEN
}

// Normalize maps any locale string (e.g. "zh_CN.UTF-8", "zh-Hant", "ja_JP") to a bundled language code.
func Normalize(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexAny(s, ".@:;"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ReplaceAll(s, "_", "-")
	switch {
	case s == "" || s == LangAuto:
		return LangAuto
	case strings.HasPrefix(s, "zh-tw") || strings.HasPrefix(s, "zh-hk") || strings.HasPrefix(s, "zh-mo") ||
		strings.Contains(s, "hant") || strings.Contains(s, "cht"):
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
