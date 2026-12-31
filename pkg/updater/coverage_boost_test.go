// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdater_HelperAndSelectionCoverage(t *testing.T) {
	if got := NormalizeChannel("BETA"); got != ChannelPrerelease {
		t.Errorf("NormalizeChannel(BETA) = %v", got)
	}
	if got := NormalizeChannel("stable"); got != ChannelStable {
		t.Errorf("NormalizeChannel(stable) = %v", got)
	}
	if !IsPrereleaseVersion("v0.9.0-beta.1") || IsPrereleaseVersion("v0.9.0") {
		t.Errorf("IsPrereleaseVersion mismatch")
	}
	if got := FormatByteSize(0); got == "" {
		t.Errorf("FormatByteSize(0) empty")
	}
	if got := FormatByteSize(5 * 1024 * 1024); got == "" {
		t.Errorf("FormatByteSize(5MiB) empty")
	}

	cl := ParseConciseChangelog("## Highlights\n- Fast LZMA2\n- Added PCK/MAR\n", "v0.9.0")
	if len(cl.Items) == 0 {
		t.Errorf("ParseConciseChangelog returned no items")
	}

	manifest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  packvector-v0.9.0-linux-amd64.tar.gz\n"
	if sum, ok := ParseSHA256Sums(manifest, "packvector-v0.9.0-linux-amd64.tar.gz"); !ok || len(sum) != 64 {
		t.Errorf("ParseSHA256Sums failed: ok=%v sum=%q", ok, sum)
	}
	if _, ok := ParseSHA256Sums(manifest, "missing.tar.gz"); ok {
		t.Errorf("ParseSHA256Sums should return false for missing asset")
	}

	assets := []ReleaseAsset{
		{Name: "SHA256SUMS.txt", DownloadURL: "https://example.invalid/SHA256SUMS.txt"},
		{Name: "packvector-v0.9.0-linux-amd64.tar.gz", DownloadURL: "https://example.invalid/linux.tar.gz"},
		{Name: "packvector-v0.9.0-darwin-arm64.dmg", DownloadURL: "https://example.invalid/mac.dmg"},
		{Name: "packvector-v0.9.0-windows-amd64-portable.zip", DownloadURL: "https://example.invalid/win.zip"},
	}
	if u := FindChecksumsAssetURL(assets); u != "https://example.invalid/SHA256SUMS.txt" {
		t.Errorf("FindChecksumsAssetURL = %q", u)
	}
	if best := SelectBestAssetForPlatform(assets, "linux", "amd64"); best == nil || best.Name != "packvector-v0.9.0-linux-amd64.tar.gz" {
		t.Errorf("SelectBestAssetForPlatform(linux/amd64) = %+v", best)
	}
	if best := SelectBestAssetForPlatform(assets, "windows", "amd64"); best == nil {
		t.Errorf("SelectBestAssetForPlatform(windows/amd64) returned nil")
	}

	tmp := t.TempDir()
	localFile := filepath.Join(tmp, "packvector-v0.9.0-linux-amd64.tar.gz")
	body := []byte("packvector-release-binary-payload")
	if err := os.WriteFile(localFile, body, 0o644); err != nil {
		t.Fatalf("write local file: %v", err)
	}
	h := sha256.Sum256(body)
	goodManifest := hex.EncodeToString(h[:]) + "  packvector-v0.9.0-linux-amd64.tar.gz\n"
	ok, err := VerifyLocalFileAgainstSHA256(localFile, goodManifest)
	if err != nil || !ok {
		t.Fatalf("VerifyLocalFileAgainstSHA256 good failed: ok=%v err=%v", ok, err)
	}
	okBad, _ := VerifyLocalFileAgainstSHA256(localFile, manifest)
	if okBad {
		t.Errorf("VerifyLocalFileAgainstSHA256 should reject mismatched hash")
	}

	if got := NormalizeWindowsInstallDir(`C:\Program Files\PackVector\`); got == "" {
		t.Errorf("NormalizeWindowsInstallDir returned empty")
	}
	if !isElevationAuthFailure("sudo: 3 incorrect password attempts") {
		t.Errorf("expected isElevationAuthFailure=true for sudo auth error")
	}
	if isElevationAuthFailure("everything succeeded") {
		t.Errorf("expected isElevationAuthFailure=false for benign output")
	}

	zipPath := filepath.Join(tmp, "portable.zip")
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	fw, _ := zw.Create("packvector/packvector")
	_, _ = fw.Write([]byte("ELF-BIN"))
	_ = zw.Close()
	if err := os.WriteFile(zipPath, zb.Bytes(), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	outBin := filepath.Join(tmp, "extracted-bin")
	if err := extractBinaryFromZip(zipPath, "packvector", outBin); err != nil {
		t.Fatalf("extractBinaryFromZip: %v", err)
	}
	gotBin, _ := os.ReadFile(outBin)
	if string(gotBin) != "ELF-BIN" {
		t.Errorf("extractBinaryFromZip content = %q", string(gotBin))
	}

	CleanupStaleUpdateArtifacts()
}
