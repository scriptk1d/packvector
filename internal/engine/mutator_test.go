// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"

	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func TestWinRARParityMutationsEncryptConvertAndIntegrity(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "etc", "init.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "README.txt"), []byte("hello packvector winrar parity"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "etc", "init.d", "rcS"), []byte("#!/bin/sh\necho boot\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Test full in-place mutation lifecycle on both .zip and .tar.zst
	for _, ext := range []string{".zip", ".tar.zst"} {
		arcPath := filepath.Join(tmp, "bundle"+ext)
		_, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: arcPath,
			Inputs:     []string{filepath.Join(srcDir, "README.txt"), filepath.Join(srcDir, "etc")},
		})
		if err != nil {
			t.Fatalf("pack %s: %v", ext, err)
		}

		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
			sess.Close()
			t.Fatalf("open %s: %v", ext, err)
		}

		writable, _, reason := sess.CanMutateInPlace()
		if !writable {
			sess.Close()
			t.Fatalf("expected %s to be writable in-place, got false (%s)", ext, reason)
		}

		// A. Add a new file into "etc/init.d" inside the existing archive
		extraFile := filepath.Join(tmp, "added.conf")
		if err := os.WriteFile(extraFile, []byte("ADDED_KEY=42\n"), 0o644); err != nil {
			sess.Close()
			t.Fatal(err)
		}
		added, err := sess.AddPathsToActive(ctx, "etc/init.d", []string{extraFile}, nil, nil)
		if err != nil || added != 1 {
			sess.Close()
			t.Fatalf("%s AddPathsToActive: added=%d err=%v", ext, added, err)
		}
		if _, ok := sess.FindEntryByPath("etc/init.d/added.conf"); !ok {
			sess.Close()
			t.Fatalf("%s expected newly added entry etc/init.d/added.conf after remount", ext)
		}

		// B. Create a new folder inside the archive
		if err := sess.CreateFolderInActive(ctx, "var/log", nil, nil); err != nil {
			sess.Close()
			t.Fatalf("%s CreateFolderInActive: %v", ext, err)
		}

		// C. Rename entry inside archive ("etc/init.d/added.conf" -> "etc/init.d/renamed.conf")
		renamed, err := sess.RenamePathInActive(ctx, "etc/init.d/added.conf", "renamed.conf", nil, nil)
		if err != nil || renamed != 1 {
			sess.Close()
			t.Fatalf("%s RenamePathInActive: renamed=%d err=%v", ext, renamed, err)
		}
		if _, ok := sess.FindEntryByPath("etc/init.d/renamed.conf"); !ok {
			sess.Close()
			t.Fatalf("%s missing renamed entry etc/init.d/renamed.conf", ext)
		}

		// D. Delete entry from archive
		removed, err := sess.DeletePathsFromActive(ctx, []string{"README.txt"}, nil, nil)
		if err != nil || removed != 1 {
			sess.Close()
			t.Fatalf("%s DeletePathsFromActive: removed=%d err=%v", ext, removed, err)
		}
		if _, ok := sess.FindEntryByPath("README.txt"); ok {
			sess.Close()
			t.Fatalf("%s expected README.txt to be deleted from archive", ext)
		}

		// E. Test archive integrity (CRC-32 + full stream decompression)
		testRes, err := sess.TestActiveIntegrity(ctx, nil, nil)
		if err != nil || len(testRes.FailedEntries) > 0 || testRes.TestedFiles < 2 {
			sess.Close()
			t.Fatalf("%s TestActiveIntegrity failed: %+v err=%v", ext, testRes, err)
		}

		// F. Test Scoped Security Audit (only single file vs folder)
		scopedFileRes, err := sess.RunScopedSecurityAudit(ctx, "etc/init.d/renamed.conf", 100, nil)
		if err != nil || len(scopedFileRes.Rows) != 1 || scopedFileRes.Rows[0].Path != "etc/init.d/renamed.conf" {
			sess.Close()
			t.Fatalf("%s single-file scoped audit expected 1 row for renamed.conf, got %+v err=%v", ext, scopedFileRes.Rows, err)
		}

		sess.Close()
	}

	// 2. Test Comment editing + In-Place AES-256 Encryption on .zip + Converting .tar.zst -> AES-256 .zip
	zipPath := filepath.Join(tmp, "bundle.zip")
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, zipPath, nil); err != nil {
		t.Fatal(err)
	}

	if err := sess.SetActiveComment(ctx, "PackVector signed release", nil, nil); err != nil {
		t.Fatalf("SetActiveComment: %v", err)
	}
	info, ok := sess.InspectPhysicalInfo(true)
	if !ok || info.Comment != "PackVector signed release" || len(info.ContainerSHA256) != 64 {
		t.Fatalf("InspectPhysicalInfo unexpected: %+v", info)
	}

	secretPwd := []byte("winrar-aes256-secret")
	_, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		InPlace:  true,
		FormatID: "zip",
		WriteOpts: vfs.WriteOptions{
			CodecID:    "deflate",
			Level:      6,
			Encryption: vfs.EncryptAES256,
			Password:   secretPwd,
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("in-place AES-256 encryption failed: %v", err)
	}

	// Verify encrypted entries require password when reopened fresh, and pass integrity check with password!
	verifySess := engine.NewSession()
	defer verifySess.Close()
	err = verifySess.OpenRootFile(ctx, zipPath, func(_ context.Context, _ vfs.PasswordRequest) ([]byte, error) {
		return secretPwd, nil
	})
	if err != nil {
		t.Fatalf("reopen encrypted zip: %v", err)
	}
	encInfo, _ := verifySess.InspectPhysicalInfo(false)
	if encInfo.EncryptedEntries == 0 {
		t.Fatalf("expected encrypted entries > 0 after in-place AES-256 encryption, got %+v", encInfo)
	}
	intRes, err := verifySess.TestActiveIntegrity(ctx, nil, nil)
	if err != nil || len(intRes.FailedEntries) > 0 {
		t.Fatalf("integrity check on AES-256 encrypted zip failed: %+v err=%v", intRes, err)
	}

	// Convert .tar.zst -> AES-256 encrypted .zip
	tarZstPath := filepath.Join(tmp, "bundle.tar.zst")
	tarSess := engine.NewSession()
	defer tarSess.Close()
	if err := tarSess.OpenRootFile(ctx, tarZstPath, nil); err != nil {
		t.Fatal(err)
	}
	convertedZip := filepath.Join(tmp, "converted-from-tar.zip")
	convRes, err := tarSess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: convertedZip,
		InPlace:    false,
		FormatID:   "zip",
		WriteOpts: vfs.WriteOptions{
			CodecID:    "zstd",
			Level:      5,
			Encryption: vfs.EncryptAES256,
			Password:   secretPwd,
		},
	}, nil, nil)
	if err != nil || convRes.EntriesCount == 0 {
		t.Fatalf("convert tar.zst -> AES-256 zip failed: %+v err=%v", convRes, err)
	}
}

func TestYAMLRuleEngineFullCRUDAndExportRoundTrip(t *testing.T) {
	eng := security.NewRuleEngine()
	initialCount := len(eng.RulesSnapshot())
	if initialCount == 0 {
		t.Fatal("expected built-in YAML rules")
	}

	// Create
	created, err := eng.UpsertRule(security.EditableRuleSpec{
		ID:              "PV-CUSTOM-BACKDOOR-01",
		Name:            "Custom Router Telnet Backdoor",
		Category:        "backdoor",
		Severity:        security.RiskBlocked,
		Description:     "Detects hardcoded telnetd shell spawn in embedded firmware",
		Enabled:         true,
		CaseInsensitive: true,
		PathContains:    []string{"etc/initramfs-tools", "etc/rc.local"},
		Words:           []string{"telnetd -l /bin/sh"},
	})
	if err != nil {
		t.Fatalf("UpsertRule create: %v", err)
	}
	if len(eng.RulesSnapshot()) != initialCount+1 {
		t.Fatalf("expected %d rules after create, got %d", initialCount+1, len(eng.RulesSnapshot()))
	}

	// Read & Match
	entry := &vfs.Entry{ID: 1, Path: "etc/rc.local", Mode: 0o755}
	hits := eng.MatchPayload(entry, []byte("#!/bin/sh\n/usr/sbin/telnetd -l /bin/sh -p 2323\n"), 4.2)
	found := false
	for _, h := range hits {
		if h.RuleID == created.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected newly created rule %s to match payload, got hits=%+v", created.ID, hits)
	}

	// Update
	_, err = eng.UpsertRule(security.EditableRuleSpec{
		ID:          "PV-CUSTOM-BACKDOOR-01",
		Name:        "Updated Telnet Backdoor Rule",
		Category:    "backdoor",
		Severity:    security.RiskWarning,
		Enabled:     true,
		Extensions:  []string{".backdoor"},
		Description: "Updated to metadata extension matcher",
	})
	if err != nil {
		t.Fatalf("UpsertRule update: %v", err)
	}
	rUpdated, ok := eng.GetRule("PV-CUSTOM-BACKDOOR-01")
	if !ok || rUpdated.Severity != security.RiskWarning || !strings.Contains(rUpdated.Name, "Updated") {
		t.Fatalf("unexpected updated rule: %+v", rUpdated)
	}

	// Export & Re-import round-trip
	yamlBytes, err := eng.ExportYAML()
	if err != nil || len(yamlBytes) == 0 {
		t.Fatalf("ExportYAML failed: %v", err)
	}
	fresh := security.NewRuleEngine()
	loaded, err := fresh.LoadYAMLBytes(yamlBytes, "exported.yaml")
	if err != nil || loaded != len(eng.RulesSnapshot()) {
		t.Fatalf("re-import exported YAML failed: loaded=%d err=%v", loaded, err)
	}

	// Delete
	if !eng.DeleteRule("PV-CUSTOM-BACKDOOR-01") {
		t.Fatal("expected DeleteRule to return true")
	}
	if _, ok := eng.GetRule("PV-CUSTOM-BACKDOOR-01"); ok {
		t.Fatal("expected deleted rule to be absent")
	}
}
