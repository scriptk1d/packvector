// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package i18n_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/i18n"
)

func TestSupportedLanguagesAndLocaleResolution(t *testing.T) {
	langs := i18n.SupportedLanguages()
	if len(langs) < 4 {
		t.Fatalf("expected >= 4 bundled languages, got %d", len(langs))
	}
	for _, l := range langs {
		if l.Code == "" || l.NativeName == "" {
			t.Fatalf("invalid language metadata: %+v", l)
		}
	}

	cases := map[string]string{
		"en_US.UTF-8": i18n.LangEN,
		"zh_CN.UTF-8": i18n.LangZHCN,
		"zh-Hans-CN":  i18n.LangZHCN,
		"zh_TW.UTF-8": i18n.LangZHTW,
		"zh_HK":       i18n.LangZHTW,
		"zh-CHT":      i18n.LangZHTW,
		"ja_JP.UTF-8": i18n.LangJA,
		"ja:en_US":    i18n.LangJA,
		"auto":        i18n.LangAuto,
		"fr_FR.UTF-8": i18n.LangEN,
	}
	for raw, want := range cases {
		if got := i18n.Normalize(raw); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestDetectSystemLocaleCachingAndFallbacks(t *testing.T) {
	t.Cleanup(i18n.ResetSystemLocaleCache)

	envVars := []string{"LC_ALL", "LANGUAGE", "LC_MESSAGES", "LANG", "APPLE_LOCALE", "UILANG", "WINLANG", "VSLANG", "LC_CTYPE"}
	for _, k := range envVars {
		t.Setenv(k, "")
	}

	// 1. Verify LANGUAGE fallback when LANG is neutral C.UTF-8, and verify sync.Once caching.
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("LANGUAGE", "C:ja_JP:en_US")
	i18n.ResetSystemLocaleCache()
	if got := i18n.DetectSystemLocale(); got != i18n.LangJA {
		t.Fatalf("expected DetectSystemLocale() = %q from LANGUAGE, got %q", i18n.LangJA, got)
	}

	// Changing env without resetting cache must return cached value (proving sync.Once avoids per-call os.Getenv).
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	if got := i18n.DetectSystemLocale(); got != i18n.LangJA {
		t.Fatalf("expected cached DetectSystemLocale() = %q before cache reset, got %q", i18n.LangJA, got)
	}

	// After ResetSystemLocaleCache, LC_ALL takes effect.
	i18n.ResetSystemLocaleCache()
	if got := i18n.DetectSystemLocale(); got != i18n.LangZHCN {
		t.Fatalf("expected DetectSystemLocale() = %q after cache reset, got %q", i18n.LangZHCN, got)
	}

	// 2. Verify Windows VSLANG / macOS APPLE_LOCALE non-CGO env fallbacks.
	t.Setenv("LC_ALL", "")
	t.Setenv("LANGUAGE", "")
	t.Setenv("APPLE_LOCALE", "zh_Hant_TW")
	i18n.ResetSystemLocaleCache()
	if got := i18n.DetectSystemLocale(); got != i18n.LangZHTW {
		t.Fatalf("expected APPLE_LOCALE fallback %q, got %q", i18n.LangZHTW, got)
	}

	t.Setenv("APPLE_LOCALE", "")
	t.Setenv("VSLANG", "2052")
	i18n.ResetSystemLocaleCache()
	if got := i18n.DetectSystemLocale(); got != i18n.LangZHCN {
		t.Fatalf("expected VSLANG=2052 fallback %q, got %q", i18n.LangZHCN, got)
	}
}

func TestTranslationsPresentAcrossAllLocales(t *testing.T) {
	keys := []string{
		"menu.archive",
		"menu.close_archive",
		"menu.language",
		"toolbar.open",
		"toolbar.extract_here",
		"toolbar.pack",
		"welcome.title",
		"preview.mode.hex",
		"preview.mode.ascii",
		"settings.sec5.install",
		"common.close",
		"common.ok",
		"common.browse",
		"common.copy",
		"common.apply",
		"modal.close",
		"modal.cancel",
		"extract.title",
		"conflict.title",
		"recent.title",
		"pwdbook.title",
		"entryprop.title",
		"batch.title",
		"menu.clean_junk",
	}
	for _, lang := range i18n.SupportedLanguages() {
		for _, k := range keys {
			v := i18n.T(lang.Code, k)
			if v == "" || v == k {
				t.Errorf("missing translation for lang=%q key=%q", lang.Code, k)
			}
		}
	}
	if got := i18n.T(i18n.LangEN, "toast.archive_closed.msg", "demo.zip"); got == "" || got == "toast.archive_closed.msg" {
		t.Fatalf("expected formatted translation, got %q", got)
	}
	if got := i18n.T(i18n.LangZHCN, "nonexistent.key"); got != "nonexistent.key" {
		t.Fatalf("expected unknown key fallback, got %q", got)
	}
}

func loadCatalogJSON(t *testing.T, code string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("locales", code+".json"))
	if err != nil {
		t.Fatalf("read %s.json: %v", code, err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse %s.json: %v", code, err)
	}
	return m
}

func TestAllLocaleCatalogsHaveCompleteKeyParity(t *testing.T) {
	enMap := loadCatalogJSON(t, i18n.LangEN)
	if len(enMap) < 800 {
		t.Fatalf("expected rich en.json catalog (>=800 keys), got %d", len(enMap))
	}

	for _, lang := range i18n.SupportedLanguages() {
		m := loadCatalogJSON(t, lang.Code)
		for k := range enMap {
			if v, ok := m[k]; !ok || strings.TrimSpace(v) == "" {
				t.Errorf("locale %q missing or empty key %q", lang.Code, k)
			}
		}
		for k := range m {
			if _, ok := enMap[k]; !ok {
				t.Errorf("locale %q contains orphan key %q not present in en.json", lang.Code, k)
			}
		}
	}
}

var (
	// Detects forbidden C/POSIX positional syntax such as %1$d or %2$s.
	posixPositionalVerbRe = regexp.MustCompile(`%[0-9]+\$`)
	// Matches Go fmt.Sprintf verbs (after %% removal): optional flags, width, precision, optional [n] index, verb letter.
	goPrintfVerbRe = regexp.MustCompile(`%(?:\[([0-9]+)\])?[-+# 0]*(?:[0-9]+)?(?:\.[0-9]+)?(?:\[([0-9]+)\])?([dDxXsfvq])`)
)

func classifyVerbArgKind(verb byte) string {
	switch verb {
	case 'd', 'x', 'X':
		return "int"
	case 'f':
		return "float"
	case 's', 'q', 'v':
		return "string"
	default:
		return "any"
	}
}

// extractArgSignature parses a template string and returns 1-based argument kinds (e.g. ["int", "string"]).
func extractArgSignature(t *testing.T, locale, key, tmpl string) []string {
	t.Helper()
	stripped := strings.ReplaceAll(tmpl, "%%", "")
	matches := goPrintfVerbRe.FindAllStringSubmatch(stripped, -1)
	if len(matches) == 0 {
		return nil
	}

	argKinds := map[int]string{}
	nextPos := 1
	maxPos := 0
	for _, m := range matches {
		idxStr := m[1]
		if idxStr == "" {
			idxStr = m[2]
		}
		pos := nextPos
		if idxStr != "" {
			n, err := strconv.Atoi(idxStr)
			if err != nil || n < 1 {
				t.Fatalf("[%s] %s: invalid explicit argument index %q in %q", locale, key, idxStr, tmpl)
			}
			pos = n
		}
		nextPos = pos + 1
		if pos > maxPos {
			maxPos = pos
		}
		kind := classifyVerbArgKind(m[3][0])
		if prev, exists := argKinds[pos]; exists && prev != kind {
			t.Errorf("[%s] %s: conflicting verb types for arg %d (%s vs %s) in %q", locale, key, pos, prev, kind, tmpl)
		}
		argKinds[pos] = kind
	}

	sig := make([]string, maxPos)
	for i := 1; i <= maxPos; i++ {
		k, ok := argKinds[i]
		if !ok {
			t.Errorf("[%s] %s: missing argument index %d (max %d) in %q", locale, key, i, maxPos, tmpl)
			k = "any"
		}
		sig[i-1] = k
	}
	return sig
}

func makeDummyArgs(sig []string) []any {
	args := make([]any, len(sig))
	for i, kind := range sig {
		switch kind {
		case "int":
			args[i] = 42 + i
		case "float":
			args[i] = 87.5 + float64(i)
		default:
			args[i] = "sample_" + strconv.Itoa(i+1)
		}
	}
	return args
}

func TestFormatVerbParityAndZeroSprintfErrorsAcrossAllLocales(t *testing.T) {
	enMap := loadCatalogJSON(t, i18n.LangEN)
	langs := i18n.SupportedLanguages()
	catalogs := make(map[string]map[string]string, len(langs))
	for _, l := range langs {
		catalogs[l.Code] = loadCatalogJSON(t, l.Code)
	}

	parameterizedCount := 0
	for key, enTmpl := range enMap {
		enSig := extractArgSignature(t, i18n.LangEN, key, enTmpl)
		if len(enSig) > 0 {
			parameterizedCount++
		}
		dummyArgs := makeDummyArgs(enSig)

		for _, l := range langs {
			tmpl := catalogs[l.Code][key]
			if posixPositionalVerbRe.MatchString(tmpl) {
				t.Errorf("locale %q key %q contains forbidden C/POSIX positional format verb: %q", l.Code, key, tmpl)
			}

			locSig := extractArgSignature(t, l.Code, key, tmpl)
			if len(locSig) != len(enSig) {
				t.Errorf("locale %q key %q argument count mismatch: got %v, want %v (tmpl=%q)", l.Code, key, locSig, enSig, tmpl)
				continue
			}
			for i := range enSig {
				if locSig[i] != enSig[i] {
					t.Errorf("locale %q key %q arg[%d] type mismatch: got %s, want %s (tmpl=%q)", l.Code, key, i+1, locSig[i], enSig[i], tmpl)
				}
			}

			if len(dummyArgs) > 0 {
				rendered := i18n.T(l.Code, key, dummyArgs...)
				if strings.Contains(rendered, "%!") {
					t.Errorf("locale %q key %q produced fmt.Sprintf error marker in %q (tmpl=%q)", l.Code, key, rendered, tmpl)
				}
			}
		}
	}

	if parameterizedCount < 40 {
		t.Fatalf("expected >= 40 parameterized keys verified, got %d", parameterizedCount)
	}

	// Verify regression-sensitive reordered format strings across all 4 locales.
	for _, l := range langs {
		pasted := i18n.T(l.Code, "toast.pasted_hex.msg", 16, 0x1A2B)
		if strings.Contains(pasted, "%!") || !strings.Contains(pasted, "16") || !strings.Contains(pasted, "0x1A2B") {
			t.Errorf("locale %q toast.pasted_hex.msg misformatted (count=16, off=0x1A2B): got %q", l.Code, pasted)
		}

		sub := i18n.T(l.Code, "search.subtitle", 128, "release.tar.zst")
		if strings.Contains(sub, "%!") || !strings.Contains(sub, "128") || !strings.Contains(sub, "release.tar.zst") {
			t.Errorf("locale %q search.subtitle misformatted: got %q", l.Code, sub)
		}

		integ := i18n.T(l.Code, "status.integrity_fail", 3, 95)
		if strings.Contains(integ, "%!") || !strings.Contains(integ, "3") || !strings.Contains(integ, "95") {
			t.Errorf("locale %q status.integrity_fail misformatted: got %q", l.Code, integ)
		}

		clean := i18n.T(l.Code, "toast.audit_clean.msg", 42, "All Archive")
		if strings.Contains(clean, "%!") || !strings.Contains(clean, "42") || !strings.Contains(clean, "All Archive") {
			t.Errorf("locale %q toast.audit_clean.msg misformatted: got %q", l.Code, clean)
		}

		hits := i18n.T(l.Code, "toast.audit_hits.msg", 2, 50, "src/")
		if strings.Contains(hits, "%!") || !strings.Contains(hits, "2") || !strings.Contains(hits, "50") || !strings.Contains(hits, "src/") {
			t.Errorf("locale %q toast.audit_hits.msg misformatted: got %q", l.Code, hits)
		}
	}
}
