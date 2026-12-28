// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package i18n_test

import (
	"encoding/json"
	"os"
	"path/filepath"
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
		"ja_JP.UTF-8": i18n.LangJA,
		"auto":        i18n.LangAuto,
		"fr_FR.UTF-8": i18n.LangEN,
	}
	for raw, want := range cases {
		if got := i18n.Normalize(raw); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", raw, got, want)
		}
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
	}
	for _, lang := range i18n.SupportedLanguages() {
		for _, k := range keys {
			v := i18n.T(lang.Code, k)
			if v == "" || v == k {
				t.Errorf("missing translation for lang=%q key=%q", lang.Code, k)
			}
		}
	}
	// Verify formatting and fallback to key on unknown key.
	if got := i18n.T(i18n.LangEN, "toast.archive_closed.msg", "demo.zip"); got == "" || got == "toast.archive_closed.msg" {
		t.Fatalf("expected formatted translation, got %q", got)
	}
	if got := i18n.T(i18n.LangZHCN, "nonexistent.key"); got != "nonexistent.key" {
		t.Fatalf("expected unknown key fallback, got %q", got)
	}
}

func TestAllLocaleCatalogsHaveCompleteKeyParity(t *testing.T) {
	rawEN, err := os.ReadFile(filepath.Join("locales", "en.json"))
	if err != nil {
		t.Fatalf("read en.json: %v", err)
	}
	var enMap map[string]string
	if err := json.Unmarshal(rawEN, &enMap); err != nil {
		t.Fatalf("parse en.json: %v", err)
	}
	if len(enMap) < 120 {
		t.Fatalf("expected rich en.json catalog (>=120 keys), got %d", len(enMap))
	}

	for _, lang := range i18n.SupportedLanguages() {
		raw, err := os.ReadFile(filepath.Join("locales", lang.Code+".json"))
		if err != nil {
			t.Fatalf("read %s.json: %v", lang.Code, err)
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("parse %s.json: %v", lang.Code, err)
		}
		for k := range enMap {
			if v, ok := m[k]; !ok || v == "" {
				t.Errorf("locale %q missing or empty key %q", lang.Code, k)
			}
		}
	}
}
