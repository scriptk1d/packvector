// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuleEngineCRUDSaveLoadAndCategoryToggle(t *testing.T) {
	eng := NewRuleEngine()
	if eng == nil {
		t.Fatal("NewRuleEngine returned nil")
	}

	// Nil receiver guards.
	var nilEng *RuleEngine
	nilEng.SetCategoryEnabled("custom", false)
	if _, ok := nilEng.GetRule("X"); ok {
		t.Fatal("expected false on nil GetRule")
	}
	if nilEng.DeleteRule("X") {
		t.Fatal("expected false on nil DeleteRule")
	}
	if got := nilEng.NextCustomRuleID(); got != "PV-CUSTOM-001" {
		t.Fatalf("nil NextCustomRuleID = %q", got)
	}
	if _, err := nilEng.UpsertRule(EditableRuleSpec{Name: "x"}); err == nil {
		t.Fatal("expected error on nil UpsertRule")
	}

	// Empty name rejected.
	if _, err := eng.UpsertRule(EditableRuleSpec{Name: "   "}); err == nil {
		t.Fatal("expected error for empty rule name")
	}

	nextID := eng.NextCustomRuleID()
	if !strings.HasPrefix(nextID, "PV-CUSTOM-") {
		t.Fatalf("unexpected custom ID: %q", nextID)
	}

	// Insert custom rule.
	created, err := eng.UpsertRule(EditableRuleSpec{
		Name:            "Detect Suspicious Dropper",
		Category:        "custom_dropper",
		Severity:        RiskBlocked,
		Description:     "Flags test dropper markers",
		Enabled:         true,
		CaseInsensitive: true,
		RequireAll:      false,
		WordsAll:        false,
		Extensions:      []string{".exe", ".scr"},
		ExcludeExts:     []string{".txt"},
		PathContains:    []string{"dropper"},
		PathRegex:       `dropper_[0-9]+\.exe`,
		Words:           []string{"EVIL_MARKER"},
		ContentRegex:    []string{`payload_[a-z]+`},
		HexMagic:        []string{"4D5A9000"},
		MinEntropy:      7.2,
		MaxScanBytes:    65536,
	})
	if err != nil {
		t.Fatalf("UpsertRule insert failed: %v", err)
	}
	if created.ID != nextID {
		t.Fatalf("created ID = %q, want %q", created.ID, nextID)
	}

	// GetRule + ToEditableSpec round-trip.
	got, ok := eng.GetRule(created.ID)
	if !ok {
		t.Fatalf("GetRule(%q) not found", created.ID)
	}
	spec := got.ToEditableSpec()
	if spec.ID != created.ID || spec.Name != "Detect Suspicious Dropper" || spec.Severity != RiskBlocked || len(spec.HexMagic) != 1 || spec.HexMagic[0] != "4D5A9000" {
		t.Fatalf("ToEditableSpec mismatch: %+v", spec)
	}

	// Update existing rule in-place.
	spec.Name = "Detect Suspicious Dropper v2"
	spec.Severity = RiskWarning
	updated, err := eng.UpsertRule(spec)
	if err != nil {
		t.Fatalf("UpsertRule update failed: %v", err)
	}
	if updated.Name != "Detect Suspicious Dropper v2" || updated.Severity != RiskWarning {
		t.Fatalf("unexpected updated rule: %+v", updated)
	}

	// NextCustomRuleID advances past occupied ID.
	if next2 := eng.NextCustomRuleID(); next2 == created.ID {
		t.Fatalf("NextCustomRuleID did not advance: %q", next2)
	}

	// SetCategoryEnabled toggles rule off and back on.
	eng.SetCategoryEnabled("custom_dropper", false)
	if r, _ := eng.GetRule(created.ID); r.Enabled {
		t.Fatal("expected rule disabled after SetCategoryEnabled(false)")
	}
	eng.SetCategoryEnabled("CUSTOM_DROPPER", true)
	if r, _ := eng.GetRule(created.ID); !r.Enabled {
		t.Fatal("expected rule re-enabled after SetCategoryEnabled(true)")
	}

	// ExportYAML + SaveYAMLFile + LoadYAMLFile round-trip.
	yamlText, err := eng.ExportYAML()
	if err != nil || !strings.Contains(string(yamlText), created.ID) {
		t.Fatalf("ExportYAML failed or missing rule: err=%v len=%d", err, len(yamlText))
	}
	yamlPath := filepath.Join(t.TempDir(), "rules.yaml")
	if err := eng.SaveYAMLFile(yamlPath); err != nil {
		t.Fatalf("SaveYAMLFile failed: %v", err)
	}
	eng2 := NewRuleEngine()
	if _, err := eng2.LoadYAMLFile(yamlPath); err != nil {
		t.Fatalf("LoadYAMLFile failed: %v", err)
	}
	if _, ok := eng2.GetRule(created.ID); !ok {
		t.Fatalf("loaded engine missing saved rule %q", created.ID)
	}

	// DeleteRule removes existing and returns false on second delete.
	if !eng.DeleteRule(created.ID) {
		t.Fatalf("expected DeleteRule(%q) true", created.ID)
	}
	if eng.DeleteRule(created.ID) {
		t.Fatalf("expected second DeleteRule(%q) false", created.ID)
	}
}

func TestFileMatchesCRC32Helper(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.bin")
	payload := []byte("packvector-crc32-check")
	if err := os.WriteFile(p, payload, 0o644); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	rw, err := NewRootWriter(dir, RootWriterOptions{})
	if err != nil {
		t.Fatalf("NewRootWriter failed: %v", err)
	}
	defer rw.Close()
	wantCRC := crc32.ChecksumIEEE(payload)
	if !rw.fileMatchesCRC32("sample.bin", wantCRC) {
		t.Fatal("expected fileMatchesCRC32 true for matching CRC")
	}
	if rw.fileMatchesCRC32("sample.bin", wantCRC^1) {
		t.Fatal("expected fileMatchesCRC32 false for mismatched CRC")
	}
	if rw.fileMatchesCRC32("missing.bin", wantCRC) {
		t.Fatal("expected fileMatchesCRC32 false for missing file")
	}
}
