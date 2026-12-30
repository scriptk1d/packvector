// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kpzip "github.com/klauspost/compress/zip"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"

	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/cab"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/iso"
	_ "github.com/scriptk1d/packvector/pkg/format/ntfs"
	_ "github.com/scriptk1d/packvector/pkg/format/rpm"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/wim"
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

func readRawZipEntryBytes(t *testing.T, zipPath, entryName string) []byte {
	t.Helper()
	zr, err := kpzip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open raw zip %s: %v", zipPath, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == entryName {
			rc, err := f.OpenRaw()
			if err != nil {
				t.Fatalf("OpenRaw %s: %v", entryName, err)
			}
			raw, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read raw %s: %v", entryName, err)
			}
			return raw
		}
	}
	t.Fatalf("entry %q not found in %s", entryName, zipPath)
	return nil
}

func TestParallelAES256ZipAndZeroRecompressionRawCopy(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcDir := filepath.Join(tmp, "vault")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	largePayload := bytes.Repeat([]byte("PackVector parallel WinZip AE-2 AES-256 test payload!\n"), 20000)
	smallPayload := []byte("top secret config line = 99\n")
	if err := os.WriteFile(filepath.Join(srcDir, "big.dat"), largePayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "secret.conf"), smallPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "delete_me.txt"), []byte("ephemeral"), 0o644); err != nil {
		t.Fatal(err)
	}

	pwd := "parallel-aes256-test!"
	encZip := filepath.Join(tmp, "vault.zip")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: encZip,
		Inputs:     []string{srcDir},
		WriteOpts: vfs.WriteOptions{
			CodecID:    "deflate",
			Level:      5,
			Encryption: vfs.EncryptAES256,
			Password:   []byte(pwd),
		},
	}); err != nil {
		t.Fatalf("parallel AES-256 pack failed: %v", err)
	}

	// Capture exact raw encrypted bytes (salt + pwv + ciphertext + HMAC) of vault/big.dat BEFORE mutations.
	rawBigBefore := readRawZipEntryBytes(t, encZip, "vault/big.dat")
	rawSecretBefore := readRawZipEntryBytes(t, encZip, "vault/sub/secret.conf")

	// Cross-verify parallel WinZip AE-2 output with official 7zz if installed.
	if bin7z, err := exec.LookPath("7zz"); err == nil {
		out7z := filepath.Join(tmp, "out_7zz")
		if err := os.MkdirAll(out7z, 0o755); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin7z, "x", "-y", "-p"+pwd, "-o"+out7z, encZip).CombinedOutput()
		if err != nil {
			t.Fatalf("7zz failed to decrypt PackVector parallel AES-256 zip: %v\n%s", err, string(out))
		}
		got, err := os.ReadFile(filepath.Join(out7z, "vault", "big.dat"))
		if err != nil || !bytes.Equal(got, largePayload) {
			t.Fatalf("7zz decrypted payload mismatch (err=%v)", err)
		}
	}

	// Perform Delete, Rename, Mkdir, and Comment on the encrypted ZIP with pwd == nil!
	// Because Raw Copy copies untouched encrypted entries verbatim, NO password prompt or re-encryption occurs.
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, encZip, nil); err != nil {
		t.Fatalf("open encrypted zip: %v", err)
	}
	if _, err := sess.DeletePathsFromActive(ctx, []string{"vault/delete_me.txt"}, nil, nil); err != nil {
		t.Fatalf("raw-copy delete on encrypted zip: %v", err)
	}
	if _, err := sess.RenamePathInActive(ctx, "vault/sub/secret.conf", "renamed_secret.conf", nil, nil); err != nil {
		t.Fatalf("raw-copy rename on encrypted zip: %v", err)
	}
	if err := sess.SetActiveComment(ctx, "raw-copied encrypted archive", nil, nil); err != nil {
		t.Fatalf("raw-copy set comment on encrypted zip: %v", err)
	}

	// Verify untouched AND renamed encrypted entries have BIT-IDENTICAL raw ciphertext (proving zero re-encryption!).
	rawBigAfter := readRawZipEntryBytes(t, encZip, "vault/big.dat")
	rawSecretAfter := readRawZipEntryBytes(t, encZip, "vault/sub/renamed_secret.conf")
	if !bytes.Equal(rawBigBefore, rawBigAfter) {
		t.Fatal("expected vault/big.dat raw bytes to be bit-identical after raw-copy mutation")
	}
	if !bytes.Equal(rawSecretBefore, rawSecretAfter) {
		t.Fatal("expected renamed vault/sub/renamed_secret.conf raw bytes to be bit-identical after raw-copy rename")
	}

	// Now add a new file to the encrypted ZIP (providing password only for the newly appended file) and verify full integrity!
	extraFile := filepath.Join(tmp, "extra.txt")
	if err := os.WriteFile(extraFile, []byte("newly added encrypted entry"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddPathsToActive(ctx, "vault", []string{extraFile}, vfs.StaticPassword(pwd), nil); err != nil {
		t.Fatalf("add encrypted file via raw-copy + parallel batch: %v", err)
	}
	if !bytes.Equal(rawBigBefore, readRawZipEntryBytes(t, encZip, "vault/big.dat")) {
		t.Fatal("expected vault/big.dat to remain bit-identical after appending extra.txt")
	}

	verifySess := engine.NewSession()
	defer verifySess.Close()
	if err := verifySess.OpenRootFile(ctx, encZip, vfs.StaticPassword(pwd)); err != nil {
		t.Fatalf("reopen mutated encrypted zip: %v", err)
	}
	res, err := verifySess.TestActiveIntegrity(ctx, nil, nil)
	if err != nil || len(res.FailedEntries) > 0 || res.TestedFiles != 3 {
		t.Fatalf("integrity check on mutated encrypted zip failed: %+v err=%v", res, err)
	}
}

func TestUpdateEntryBytesInActiveZipAndTarZst(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcDir := filepath.Join(tmp, "proj")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "config.toml"), []byte("version = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "keep.bin"), []byte{0xde, 0xad, 0xbe, 0xef}, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, ext := range []string{".zip", ".tar.zst"} {
		t.Run("edit"+ext, func(t *testing.T) {
			arcPath := filepath.Join(tmp, "editable"+ext)
			if _, err := engine.ExecutePack(ctx, engine.PackJob{
				OutputPath: arcPath,
				Inputs:     []string{srcDir},
				WriteOpts:  vfs.WriteOptions{Level: 3},
			}); err != nil {
				t.Fatalf("pack %s: %v", ext, err)
			}

			sess := engine.NewSession()
			defer sess.Close()
			if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
				t.Fatalf("open %s: %v", ext, err)
			}

			updatedText := []byte("version = 2\nedited_in_place = true\n")
			if err := sess.UpdateEntryBytesInActive(ctx, "proj/config.toml", updatedText, nil, nil); err != nil {
				t.Fatalf("UpdateEntryBytesInActive text %s: %v", ext, err)
			}
			updatedBin := []byte{0xca, 0xfe, 0xba, 0xbe}
			if err := sess.UpdateEntryBytesInActive(ctx, "proj/keep.bin", updatedBin, nil, nil); err != nil {
				t.Fatalf("UpdateEntryBytesInActive binary %s: %v", ext, err)
			}

			// Re-open fresh session from disk to guarantee atomic persistence!
			verify := engine.NewSession()
			defer verify.Close()
			if err := verify.OpenRootFile(ctx, arcPath, nil); err != nil {
				t.Fatalf("reopen %s: %v", ext, err)
			}
			eTxt, ok := verify.FindEntryByPath("proj/config.toml")
			if !ok {
				t.Fatal("missing proj/config.toml after update")
			}
			gotTxt, _, _, err := verify.ReadEntryPreviewWithLimit(ctx, eTxt.ID, 4096)
			if err != nil || !bytes.Equal(gotTxt, updatedText) {
				t.Fatalf("updated text mismatch (%s): err=%v got=%q", ext, err, string(gotTxt))
			}
			eBin, ok := verify.FindEntryByPath("proj/keep.bin")
			if !ok {
				t.Fatal("missing proj/keep.bin after update")
			}
			gotBin, _, _, err := verify.ReadEntryPreviewWithLimit(ctx, eBin.ID, 4096)
			if err != nil || !bytes.Equal(gotBin, updatedBin) {
				t.Fatalf("updated binary mismatch (%s): err=%v got=%x", ext, err, gotBin)
			}
		})
	}
}

func Test7zInPlaceMutationsAndEncryption(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "alpha.txt"), []byte("alpha 7z content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "beta.txt"), []byte("beta 7z content"), 0o644); err != nil {
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "archive.7z")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: arcPath,
		Inputs:     []string{srcDir},
		WriteOpts:  vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: true},
	}); err != nil {
		t.Fatalf("pack .7z: %v", err)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
		t.Fatal(err)
	}
	writable, fid, reason := sess.CanMutateInPlace()
	if !writable || fid != "7z" {
		t.Fatalf("expected 7z writable in-place, got writable=%v fid=%q reason=%q", writable, fid, reason)
	}

	extra := filepath.Join(tmp, "gamma.txt")
	if err := os.WriteFile(extra, []byte("gamma appended"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddPathsToActive(ctx, "src", []string{extra}, nil, nil); err != nil {
		t.Fatalf("AddPathsToActive 7z: %v", err)
	}
	if err := sess.UpdateEntryBytesInActive(ctx, "src/alpha.txt", []byte("alpha 7z UPDATED"), nil, nil); err != nil {
		t.Fatalf("UpdateEntryBytesInActive 7z: %v", err)
	}
	if _, err := sess.RenamePathInActive(ctx, "src/sub/beta.txt", "beta_renamed.txt", nil, nil); err != nil {
		t.Fatalf("RenamePathInActive 7z: %v", err)
	}

	// Encrypt existing .7z in-place with header encryption enabled, then append another file preserving encryption!
	secret := []byte("sevenz-in-place-pwd")
	_, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		InPlace:  true,
		FormatID: "7z",
		WriteOpts: vfs.WriteOptions{
			CodecID:        "lzma2",
			Level:          5,
			Solid:          true,
			Encryption:     vfs.EncryptAES256,
			EncryptHeaders: true,
			Password:       secret,
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("ConvertOrEncryptActive InPlace 7z: %v", err)
	}

	info, ok := sess.InspectPhysicalInfo(false)
	if !ok || !info.HeaderEncrypted {
		t.Fatalf("expected 7z HeaderEncrypted=true after in-place encrypt, got %+v", info)
	}

	delta := filepath.Join(tmp, "delta.txt")
	if err := os.WriteFile(delta, []byte("delta under existing header encryption"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddPathsToActive(ctx, "src", []string{delta}, vfs.StaticPassword(string(secret)), nil); err != nil {
		t.Fatalf("AddPathsToActive on header-encrypted 7z: %v", err)
	}

	verify := engine.NewSession()
	defer verify.Close()
	if err := verify.OpenRootFile(ctx, arcPath, vfs.StaticPassword(string(secret))); err != nil {
		t.Fatalf("reopen encrypted 7z: %v", err)
	}
	vInfo, ok := verify.InspectPhysicalInfo(false)
	if !ok || !vInfo.HeaderEncrypted {
		t.Fatalf("header encryption lost after mutation: %+v", vInfo)
	}
	eUpd, ok := verify.FindEntryByPath("src/alpha.txt")
	if !ok {
		t.Fatal("missing src/alpha.txt")
	}
	gotUpd, _, _, err := verify.ReadEntryPreviewWithLimit(ctx, eUpd.ID, 4096)
	if err != nil || string(gotUpd) != "alpha 7z UPDATED" {
		t.Fatalf("7z updated content mismatch: err=%v got=%q", err, string(gotUpd))
	}
	if _, ok := verify.FindEntryByPath("src/sub/beta_renamed.txt"); !ok {
		t.Fatal("missing renamed src/sub/beta_renamed.txt in 7z")
	}
	if _, ok := verify.FindEntryByPath("src/delta.txt"); !ok {
		t.Fatal("missing appended src/delta.txt in encrypted 7z")
	}
}

func TestNestedArchiveInPlaceCommitBackflow(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	// Build inner.7z -> outer.zip on disk.
	innerSrc := filepath.Join(tmp, "inner_src")
	if err := os.MkdirAll(innerSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(innerSrc, "config.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	innerPath := filepath.Join(tmp, "inner.7z")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: innerPath,
		Inputs:     []string{filepath.Join(innerSrc, "config.txt")},
		WriteOpts:  vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: true},
	}); err != nil {
		t.Fatalf("pack inner.7z: %v", err)
	}

	outerPath := filepath.Join(tmp, "outer.zip")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: outerPath,
		Inputs:     []string{innerPath},
		WriteOpts:  vfs.WriteOptions{CodecID: "deflate", Level: 6},
	}); err != nil {
		t.Fatalf("pack outer.zip: %v", err)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, outerPath, nil); err != nil {
		t.Fatal(err)
	}
	eInner, ok := sess.FindEntryByPath("inner.7z")
	if !ok {
		t.Fatal("missing inner.7z inside outer.zip")
	}
	if err := sess.DrillIntoNested(ctx, eInner.ID, nil); err != nil {
		t.Fatalf("DrillIntoNested(inner.7z): %v", err)
	}

	writable, fid, reason := sess.CanMutateInPlace()
	if !writable || fid != "7z" {
		t.Fatalf("expected nested inner.7z writable, got writable=%v fid=%q reason=%q", writable, fid, reason)
	}

	// Mutate inside the drilled inner.7z (update config.txt + add note.txt).
	if err := sess.UpdateEntryBytesInActive(ctx, "config.txt", []byte("v2_nested_committed\n"), nil, nil); err != nil {
		t.Fatalf("UpdateEntryBytesInActive nested: %v", err)
	}
	noteFile := filepath.Join(tmp, "note.txt")
	if err := os.WriteFile(noteFile, []byte("nested note persisted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddPathsToActive(ctx, "", []string{noteFile}, nil, nil); err != nil {
		t.Fatalf("AddPathsToActive nested: %v", err)
	}

	// Active layer must still be the re-drilled inner.7z containing both updates.
	if _, _, stack, ok := sess.ActiveLayerMeta(); !ok || len(stack) != 2 || stack[1] != "inner.7z" {
		t.Fatalf("expected active layer stack [outer.zip inner.7z], got %v (ok=%v)", stack, ok)
	}
	if _, ok := sess.FindEntryByPath("note.txt"); !ok {
		t.Fatal("missing note.txt in re-drilled inner.7z")
	}

	// Reopen outer.zip from scratch in a fresh Session and verify outer.zip holds the committed inner.7z!
	fresh := engine.NewSession()
	defer fresh.Close()
	if err := fresh.OpenRootFile(ctx, outerPath, nil); err != nil {
		t.Fatal(err)
	}
	fe, ok := fresh.FindEntryByPath("inner.7z")
	if !ok {
		t.Fatal("outer.zip missing inner.7z after commit-backflow")
	}
	if err := fresh.DrillIntoNested(ctx, fe.ID, nil); err != nil {
		t.Fatalf("fresh DrillIntoNested(inner.7z): %v", err)
	}
	cfgE, ok := fresh.FindEntryByPath("config.txt")
	if !ok {
		t.Fatal("fresh inner.7z missing config.txt")
	}
	gotCfg, _, _, err := fresh.ReadEntryPreviewWithLimit(ctx, cfgE.ID, 4096)
	if err != nil || string(gotCfg) != "v2_nested_committed\n" {
		t.Fatalf("nested backflow content mismatch: err=%v got=%q", err, string(gotCfg))
	}
	if _, ok := fresh.FindEntryByPath("note.txt"); !ok {
		t.Fatal("fresh inner.7z missing note.txt after commit-backflow")
	}
}

func TestSmartAddUpdateFreshenAndSyncModes(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	ws := filepath.Join(tmp, "ws")
	keepDir := filepath.Join(tmp, "keep_other")
	if err := os.MkdirAll(filepath.Join(ws, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(keepDir, 0o755); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Now().Add(-2 * time.Hour).Truncate(2 * time.Second)
	writeTimed := func(p string, data []byte, mt time.Time) {
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}

	untouchedBytes := bytes.Repeat([]byte("RAW-COPY-UNTOUCHED-BLOCK-"), 128)
	writeTimed(filepath.Join(ws, "docs", "older.txt"), []byte("archive-original-older"), baseTime)
	writeTimed(filepath.Join(ws, "docs", "newer.txt"), []byte("archive-v1"), baseTime)
	writeTimed(filepath.Join(ws, "docs", "untouched.bin"), untouchedBytes, baseTime)
	writeTimed(filepath.Join(ws, "docs", "orphan.txt"), []byte("will-be-pruned"), baseTime)
	writeTimed(filepath.Join(keepDir, "sibling.txt"), []byte("outside-sync-scope"), baseTime)

	arcPath := filepath.Join(tmp, "project.zip")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: arcPath,
		Inputs:     []string{filepath.Join(ws, "docs"), keepDir},
		WriteOpts:  vfs.WriteOptions{CodecID: "deflate", Level: 9},
	}); err != nil {
		t.Fatalf("ExecutePack: %v", err)
	}

	// Capture initial raw compressed metadata of untouched.bin via archive/zip reader.
	zr0, err := kpzip.OpenReader(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	var origUntouchedCompSize uint64
	var origUntouchedCRC uint32
	for _, f := range zr0.File {
		if f.Name == "docs/untouched.bin" {
			origUntouchedCompSize = f.CompressedSize64
			origUntouchedCRC = f.CRC32
		}
	}
	_ = zr0.Close()
	if origUntouchedCompSize == 0 || origUntouchedCRC == 0 {
		t.Fatal("failed to locate docs/untouched.bin compressed metadata")
	}

	// Modify disk workspace for AddModeUpdate:
	// - older.txt gets an OLDER timestamp (-4h) -> must be skipped
	// - newer.txt gets a NEWER timestamp (+1h) -> must be updated
	// - brandnew.txt is new -> must be added
	// - skipme.tmp -> must be ignored by ExcludePatterns
	writeTimed(filepath.Join(ws, "docs", "older.txt"), []byte("stale-disk-should-not-overwrite"), baseTime.Add(-2*time.Hour))
	writeTimed(filepath.Join(ws, "docs", "newer.txt"), []byte("archive-v2-updated"), baseTime.Add(time.Hour))
	writeTimed(filepath.Join(ws, "docs", "brandnew.txt"), []byte("freshly-added"), baseTime.Add(time.Hour))
	writeTimed(filepath.Join(ws, "docs", "skipme.tmp"), []byte("excluded-temp"), baseTime.Add(time.Hour))

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
		t.Fatal(err)
	}

	resUpd, err := sess.AddPathsWithOptions(ctx, []string{filepath.Join(ws, "docs")}, engine.AddOptions{
		Mode:            engine.AddModeUpdate,
		ExcludePatterns: []string{"*.tmp"},
	})
	if err != nil {
		t.Fatalf("AddModeUpdate: %v", err)
	}
	if resUpd.Added != 1 || resUpd.Updated != 1 || resUpd.Skipped != 3 || resUpd.Removed != 0 {
		t.Fatalf("unexpected AddModeUpdate counts: %+v (want Added=1 Updated=1 Skipped=3 Removed=0)", resUpd)
	}

	readContent := func(p string) string {
		e, ok := sess.FindEntryByPath(p)
		if !ok {
			t.Fatalf("missing entry %q", p)
		}
		b, _, _, rErr := sess.ReadEntryPreviewWithLimit(ctx, e.ID, 4096)
		if rErr != nil {
			t.Fatalf("read %q: %v", p, rErr)
		}
		return string(b)
	}
	if got := readContent("docs/older.txt"); got != "archive-original-older" {
		t.Fatalf("older.txt should not have been overwritten, got %q", got)
	}
	if got := readContent("docs/newer.txt"); got != "archive-v2-updated" {
		t.Fatalf("newer.txt mismatch: got %q", got)
	}
	if got := readContent("docs/brandnew.txt"); got != "freshly-added" {
		t.Fatalf("brandnew.txt mismatch: got %q", got)
	}
	if _, ok := sess.FindEntryByPath("docs/skipme.tmp"); ok {
		t.Fatal("excluded *.tmp file must not be added")
	}

	// Verify untouched.bin stayed bit-identical (zero recompression via RawEntryCopier) even though Level=6 is default rewrite.
	zr1, err := kpzip.OpenReader(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr1.File {
		if f.Name == "docs/untouched.bin" {
			if f.CompressedSize64 != origUntouchedCompSize || f.CRC32 != origUntouchedCRC {
				_ = zr1.Close()
				t.Fatalf("untouched.bin was unexpectedly recompressed: got comp=%d crc=%x, want comp=%d crc=%x",
					f.CompressedSize64, f.CRC32, origUntouchedCompSize, origUntouchedCRC)
			}
		}
	}
	_ = zr1.Close()

	// No-op AddModeUpdate must not even rewrite the archive on disk.
	stBefore, _ := os.Stat(arcPath)
	resNoop, err := sess.AddPathsWithOptions(ctx, []string{filepath.Join(ws, "docs")}, engine.AddOptions{
		Mode:            engine.AddModeUpdate,
		ExcludePatterns: []string{"*.tmp"},
	})
	if err != nil {
		t.Fatalf("noop AddModeUpdate: %v", err)
	}
	if resNoop.Added != 0 || resNoop.Updated != 0 || resNoop.Removed != 0 {
		t.Fatalf("expected zero changes on noop update, got %+v", resNoop)
	}
	stAfter, _ := os.Stat(arcPath)
	if !stBefore.ModTime().Equal(stAfter.ModTime()) {
		t.Fatal("noop update unnecessarily rewrote archive file")
	}

	// AddModeFreshen: only updates already-present newer entries; ignores brand-new files.
	writeTimed(filepath.Join(ws, "docs", "newer.txt"), []byte("archive-v3-freshened"), baseTime.Add(2*time.Hour))
	writeTimed(filepath.Join(ws, "docs", "freshen_ignore_new.txt"), []byte("new-ignored"), baseTime.Add(2*time.Hour))
	resFresh, err := sess.AddPathsWithOptions(ctx, []string{filepath.Join(ws, "docs")}, engine.AddOptions{
		Mode:            engine.AddModeFreshen,
		ExcludePatterns: []string{"*.tmp"},
	})
	if err != nil {
		t.Fatalf("AddModeFreshen: %v", err)
	}
	if resFresh.Updated != 1 || resFresh.Added != 0 {
		t.Fatalf("unexpected AddModeFreshen result: %+v", resFresh)
	}
	if got := readContent("docs/newer.txt"); got != "archive-v3-freshened" {
		t.Fatalf("newer.txt after freshen: got %q", got)
	}
	if _, ok := sess.FindEntryByPath("docs/freshen_ignore_new.txt"); ok {
		t.Fatal("freshen must never add new files")
	}

	// AddModeSync scoped under ArchiveDir="docs": updates, adds, prunes docs/orphan.txt, spares keep_other/sibling.txt!
	if err := os.Remove(filepath.Join(ws, "docs", "orphan.txt")); err != nil {
		t.Fatal(err)
	}
	syncInputs := []string{
		filepath.Join(ws, "docs", "older.txt"),
		filepath.Join(ws, "docs", "newer.txt"),
		filepath.Join(ws, "docs", "untouched.bin"),
		filepath.Join(ws, "docs", "brandnew.txt"),
		filepath.Join(ws, "docs", "freshen_ignore_new.txt"),
	}
	resSync, err := sess.AddPathsWithOptions(ctx, syncInputs, engine.AddOptions{
		ArchiveDir: "docs",
		Mode:       engine.AddModeSync,
	})
	if err != nil {
		t.Fatalf("AddModeSync: %v", err)
	}
	if resSync.Added != 1 || resSync.Removed != 1 {
		t.Fatalf("unexpected AddModeSync result: %+v (want Added=1 Removed=1)", resSync)
	}
	if _, ok := sess.FindEntryByPath("docs/orphan.txt"); ok {
		t.Fatal("orphan.txt should have been pruned by AddModeSync")
	}
	if got := readContent("keep_other/sibling.txt"); got != "outside-sync-scope" {
		t.Fatalf("sibling.txt outside ArchiveDir should be spared, got %q", got)
	}
	if _, ok := sess.FindEntryByPath("docs/freshen_ignore_new.txt"); !ok {
		t.Fatal("expected freshen_ignore_new.txt to be added by AddModeSync")
	}
}

func TestInPlaceMutateNonSolid7zRawCopy(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	alphaPayload := bytes.Repeat([]byte("PackVector-7z-RawCopy-Alpha-Deterministic-Block-0123456789\n"), 2200)
	betaPayload := []byte("beta-to-be-renamed")
	gammaPayload := []byte("gamma-to-be-deleted")
	deltaPayload := []byte("delta-freshly-added-entry")

	if err := os.WriteFile(filepath.Join(srcDir, "alpha.bin"), alphaPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "beta.txt"), betaPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "gamma.txt"), gammaPayload, 0o644); err != nil {
		t.Fatal(err)
	}

	arc7z := filepath.Join(tmp, "nonsolid.7z")
	// Use Level 1 explicitly on initial pack so any unwanted recompression during Level 5 rewrite would visibly alter compressed bytes/size.
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: arc7z,
		Inputs:     []string{filepath.Join(srcDir, "alpha.bin"), filepath.Join(srcDir, "beta.txt"), filepath.Join(srcDir, "gamma.txt")},
		FormatID:   "7z",
		WriteOpts: vfs.WriteOptions{
			CodecID: "lzma2",
			Level:   1,
			Solid:   false,
		},
	}); err != nil {
		t.Fatalf("ExecutePack .7z: %v", err)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, arc7z, nil); err != nil {
		t.Fatalf("OpenRootFile .7z: %v", err)
	}
	_, caps, _, ok := sess.ActiveLayerMeta()
	if !ok || caps.Topology != vfs.TopologyRandomAccess {
		t.Fatalf("expected non-solid 7z TopologyRandomAccess, got ok=%v caps=%+v", ok, caps)
	}
	writable, fmtID, reason := sess.CanMutateInPlace()
	if !writable || fmtID != "7z" {
		t.Fatalf("expected writable 7z archive, got writable=%v fmt=%q reason=%q", writable, fmtID, reason)
	}

	alphaBefore, ok := sess.FindEntryByPath("alpha.bin")
	if !ok || alphaBefore.CompressedSize <= 0 {
		t.Fatalf("missing or invalid alpha.bin before mutation: ok=%v entry=%+v", ok, alphaBefore)
	}
	rawBefore, err := os.ReadFile(arc7z)
	if err != nil {
		t.Fatal(err)
	}
	origPackedSlice := bytes.Clone(rawBefore[32 : 32+alphaBefore.CompressedSize])

	removed, err := sess.DeletePathsFromActive(ctx, []string{"gamma.txt"}, nil, nil)
	if err != nil || removed != 1 {
		t.Fatalf("DeletePathsFromActive: removed=%d err=%v", removed, err)
	}

	renamed, err := sess.RenamePathInActive(ctx, "beta.txt", "beta_renamed.txt", nil, nil)
	if err != nil || renamed != 1 {
		t.Fatalf("RenamePathInActive: renamed=%d err=%v", renamed, err)
	}

	deltaDisk := filepath.Join(tmp, "delta.bin")
	if err := os.WriteFile(deltaDisk, deltaPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	added, err := sess.AddPathsToActive(ctx, "", []string{deltaDisk}, nil, nil)
	if err != nil || added != 1 {
		t.Fatalf("AddPathsToActive: added=%d err=%v", added, err)
	}

	alphaAfter, ok := sess.FindEntryByPath("alpha.bin")
	if !ok {
		t.Fatal("missing alpha.bin after mutation")
	}
	if alphaAfter.CompressedSize != alphaBefore.CompressedSize || alphaAfter.CRC32 != alphaBefore.CRC32 {
		t.Fatalf("alpha.bin was recompressed instead of raw-copied: before=(comp=%d crc=%x) after=(comp=%d crc=%x)",
			alphaBefore.CompressedSize, alphaBefore.CRC32, alphaAfter.CompressedSize, alphaAfter.CRC32)
	}
	rawAfter, err := os.ReadFile(arc7z)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawAfter[32:32+alphaAfter.CompressedSize], origPackedSlice) {
		t.Fatal("alpha.bin compressed bytes on disk changed during non-solid .7z mutation")
	}

	if _, ok := sess.FindEntryByPath("gamma.txt"); ok {
		t.Fatal("gamma.txt should be deleted")
	}
	if _, ok := sess.FindEntryByPath("beta.txt"); ok {
		t.Fatal("old beta.txt should be renamed away")
	}

	ti, err := sess.TestActiveIntegrity(ctx, nil, nil)
	if err != nil || len(ti.FailedEntries) > 0 || ti.TestedFiles < 3 {
		t.Fatalf("TestActiveIntegrity mutated 7z failed: ti=%+v err=%v", ti, err)
	}
	read7z := func(p string) []byte {
		e, found := sess.FindEntryByPath(p)
		if !found {
			t.Fatalf("missing entry %q", p)
		}
		b, _, _, rErr := sess.ReadEntryPreviewWithLimit(ctx, e.ID, 512<<10)
		if rErr != nil {
			t.Fatalf("ReadEntryPreview(%q): %v", p, rErr)
		}
		return b
	}
	if !bytes.Equal(read7z("alpha.bin"), alphaPayload) {
		t.Fatal("alpha.bin extracted mismatch")
	}
	if !bytes.Equal(read7z("beta_renamed.txt"), betaPayload) {
		t.Fatal("beta_renamed.txt mismatch")
	}
	if !bytes.Equal(read7z("delta.bin"), deltaPayload) {
		t.Fatal("delta.bin mismatch")
	}
}

func TestInPlaceMutateAndConvertRPMAndNTFS(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	inDir := filepath.Join(tmp, "inputs")
	if err := os.MkdirAll(inDir, 0o755); err != nil {
		t.Fatal(err)
	}
	helloBody := []byte("hello-rpm-ntfs-world\n")
	dropBody := []byte("temporary-drop-entry")
	addedBody := []byte("fresh-mutated-entry-payload\n")
	if err := os.WriteFile(filepath.Join(inDir, "hello.txt"), helloBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "drop.txt"), dropBody, 0o644); err != nil {
		t.Fatal(err)
	}
	addDisk := filepath.Join(tmp, "added.txt")
	if err := os.WriteFile(addDisk, addedBody, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		ext       string
		formatID  string
		writeOpts vfs.WriteOptions
	}{
		{name: "rpm", ext: ".rpm", formatID: "rpm", writeOpts: vfs.WriteOptions{CodecID: "gzip", Level: 5}},
		{name: "ntfs", ext: ".ntfs", formatID: "ntfs", writeOpts: vfs.WriteOptions{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arcPath := filepath.Join(tmp, "pack"+tc.ext)
			if _, err := engine.ExecutePack(ctx, engine.PackJob{
				OutputPath: arcPath,
				Inputs:     []string{filepath.Join(inDir, "hello.txt"), filepath.Join(inDir, "drop.txt")},
				WriteOpts:  tc.writeOpts,
			}); err != nil {
				t.Fatalf("ExecutePack %s: %v", tc.name, err)
			}

			sess := engine.NewSession()
			defer sess.Close()
			if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
				t.Fatalf("OpenRootFile %s: %v", tc.name, err)
			}
			writable, gotFmt, reason := sess.CanMutateInPlace()
			if !writable || gotFmt != tc.formatID {
				t.Fatalf("expected %s writable via WriterCaps, got writable=%v fmt=%q reason=%q", tc.name, writable, gotFmt, reason)
			}

			removed, err := sess.DeletePathsFromActive(ctx, []string{"drop.txt"}, nil, nil)
			if err != nil || removed != 1 {
				t.Fatalf("%s DeletePathsFromActive: removed=%d err=%v", tc.name, removed, err)
			}
			renamed, err := sess.RenamePathInActive(ctx, "hello.txt", "renamed.txt", nil, nil)
			if err != nil || renamed != 1 {
				t.Fatalf("%s RenamePathInActive: renamed=%d err=%v", tc.name, renamed, err)
			}
			added, err := sess.AddPathsToActive(ctx, "", []string{addDisk}, nil, nil)
			if err != nil || added != 1 {
				t.Fatalf("%s AddPathsToActive: added=%d err=%v", tc.name, added, err)
			}

			if _, ok := sess.FindEntryByPath("drop.txt"); ok {
				t.Fatalf("%s: drop.txt must be deleted", tc.name)
			}
			if renEnt, ok := sess.FindEntryByPath("renamed.txt"); !ok {
				t.Fatalf("%s: missing renamed.txt", tc.name)
			} else if b, _, _, rErr := sess.ReadEntryPreviewWithLimit(ctx, renEnt.ID, 4096); rErr != nil || !bytes.Equal(b, helloBody) {
				t.Fatalf("%s renamed.txt content mismatch: err=%v got=%q", tc.name, rErr, string(b))
			}
			if addEnt, ok := sess.FindEntryByPath("added.txt"); !ok {
				t.Fatalf("%s: missing added.txt", tc.name)
			} else if b, _, _, rErr := sess.ReadEntryPreviewWithLimit(ctx, addEnt.ID, 4096); rErr != nil || !bytes.Equal(b, addedBody) {
				t.Fatalf("%s added.txt content mismatch: err=%v got=%q", tc.name, rErr, string(b))
			}

			// Verify ConvertOrEncryptActive between .rpm and .ntfs containers.
			convTarget := filepath.Join(tmp, "converted_from_"+tc.name+".ntfs")
			convFmt := "ntfs"
			if tc.formatID == "ntfs" {
				convTarget = filepath.Join(tmp, "converted_from_ntfs.rpm")
				convFmt = "rpm"
			}
			if _, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
				OutputPath: convTarget,
				FormatID:   convFmt,
			}, nil, nil); err != nil {
				t.Fatalf("ConvertOrEncryptActive %s->%s: %v", tc.formatID, convFmt, err)
			}

			sessConv := engine.NewSession()
			defer sessConv.Close()
			if err := sessConv.OpenRootFile(ctx, convTarget, nil); err != nil {
				t.Fatalf("OpenRootFile converted %s: %v", convFmt, err)
			}
			if renEnt, ok := sessConv.FindEntryByPath("renamed.txt"); !ok {
				t.Fatalf("converted %s missing renamed.txt", convFmt)
			} else if b, _, _, rErr := sessConv.ReadEntryPreviewWithLimit(ctx, renEnt.ID, 4096); rErr != nil || !bytes.Equal(b, helloBody) {
				t.Fatalf("converted %s renamed.txt mismatch: err=%v got=%q", convFmt, rErr, string(b))
			}
			if addEnt, ok := sessConv.FindEntryByPath("added.txt"); !ok {
				t.Fatalf("converted %s missing added.txt", convFmt)
			} else if b, _, _, rErr := sessConv.ReadEntryPreviewWithLimit(ctx, addEnt.ID, 4096); rErr != nil || !bytes.Equal(b, addedBody) {
				t.Fatalf("converted %s added.txt mismatch: err=%v got=%q", convFmt, rErr, string(b))
			}
		})
	}
}
