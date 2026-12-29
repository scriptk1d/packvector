// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestCompareVersionsSemver2(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.5.1", "v0.5.1", 0},
		{"0.5.0", "0.5.1", -1},
		{"0.6.0-beta.1", "0.6.0", -1},
		{"0.6.0-beta.2", "0.6.0-beta.10", -1},
		{"0.6.0-rc.1", "0.6.0-beta.9", 1},
		{"1.0.0", "0.9.9", 1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckLatestChannelsRollbackAndChangelog(t *testing.T) {
	releases := []githubReleasePayload{
		{
			TagName:     "v0.6.0-beta.1",
			Name:        "PackVector v0.6.0-beta.1",
			Prerelease:  true,
			HTMLURL:     "https://github.com/scriptk1d/packvector/releases/tag/v0.6.0-beta.1",
			PublishedAt: "2026-12-29T00:00:00Z",
			Body:        "## Highlights\n- **About & Online Updater**: Live GitHub Release checks and SHA-256 self-update.\n**Full Changelog**: https://github.com/scriptk1d/packvector/compare/v0.5.1...v0.6.0-beta.1",
			Assets: []ReleaseAsset{
				{Name: "packvector-v0.6.0-beta.1-linux-amd64.tar.gz", DownloadURL: "https://example.test/beta-linux.tar.gz", Size: 1024},
				{Name: "SHA256SUMS.txt", DownloadURL: "https://example.test/beta-sums.txt"},
			},
		},
		{
			TagName:     "v0.5.2",
			Name:        "PackVector v0.5.2",
			Prerelease:  false,
			HTMLURL:     "https://github.com/scriptk1d/packvector/releases/tag/v0.5.2",
			PublishedAt: "2026-12-28T12:00:00Z",
			Body:        "## Highlights\n### Windows Fix\n- **Zero Console Window**: Built with `-H=windowsgui`.\n",
			Assets: []ReleaseAsset{
				{Name: "packvector-v0.5.2-windows-amd64.zip", DownloadURL: "https://example.test/win.zip", Size: 2048},
				{Name: "packvector-v0.5.2-linux-amd64.tar.gz", DownloadURL: "https://example.test/linux.tar.gz", Size: 1800},
				{Name: "SHA256SUMS.txt", DownloadURL: "https://example.test/sums.txt"},
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(releases)
	}))
	defer srv.Close()

	// 1. Stable channel sees v0.5.2 update AND advertises newer v0.6.0-beta.1 pre-release
	res := CheckLatestWithConfig(context.Background(), "0.5.1", Config{
		APIReleasesURL: srv.URL,
		Channel:        ChannelStable,
		GOOS:           "windows",
		GOARCH:         "amd64",
	})
	if res.Status != StatusUpdateAvailable || res.LatestVersion != "0.5.2" || res.Prerelease {
		t.Fatalf("unexpected stable result: %+v", res)
	}
	if res.AssetName != "packvector-v0.5.2-windows-amd64.zip" {
		t.Fatalf("expected windows zip asset, got %q", res.AssetName)
	}
	if res.AltPrereleaseVersion != "0.6.0-beta.1" {
		t.Fatalf("expected alt prerelease hint 0.6.0-beta.1, got %q", res.AltPrereleaseVersion)
	}
	if len(res.Changelog.Items) == 0 || res.Changelog.Items[0].Title != "Zero Console Window" {
		t.Fatalf("unexpected parsed changelog: %+v", res.Changelog)
	}

	// 2. Prerelease channel selects v0.6.0-beta.1 and parses compare URL
	preRes := CheckLatestWithConfig(context.Background(), "0.5.1", Config{
		APIReleasesURL: srv.URL,
		Channel:        ChannelPrerelease,
		GOOS:           "linux",
		GOARCH:         "amd64",
	})
	if preRes.Status != StatusUpdateAvailable || preRes.LatestVersion != "0.6.0-beta.1" || !preRes.Prerelease {
		t.Fatalf("unexpected prerelease result: %+v", preRes)
	}
	if preRes.Changelog.CompareURL == "" {
		t.Fatalf("expected CompareURL to be parsed")
	}

	// 3. Running 0.6.0-beta.1 while switching back to Stable offers 1-click Stable rollback
	rbRes := CheckLatestWithConfig(context.Background(), "0.6.0-beta.1", Config{
		APIReleasesURL: srv.URL,
		Channel:        ChannelStable,
		GOOS:           "linux",
		GOARCH:         "amd64",
	})
	if rbRes.Status != StatusUpdateAvailable || !rbRes.IsChannelRollback || rbRes.LatestVersion != "0.5.2" {
		t.Fatalf("expected channel rollback to 0.5.2, got %+v", rbRes)
	}
}

func TestRateLimitHTMLFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/latest" {
			w.Header().Set("Location", "https://github.com/scriptk1d/packvector/releases/tag/v0.5.9")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res := CheckLatestWithConfig(context.Background(), "0.5.1", Config{
		APIReleasesURL: srv.URL + "/api",
		HTMLLatestURL:  srv.URL + "/latest",
		Channel:        ChannelStable,
	})
	if res.Status != StatusUpdateAvailable || res.LatestVersion != "0.5.9" {
		t.Fatalf("expected HTML redirect fallback to v0.5.9, got %+v", res)
	}
}

func TestDownloadVerifyAndApplyTarGzAndZip(t *testing.T) {
	newBinContent := []byte("#!/bin/sh\necho PACKVECTOR_UPDATED_V0_6_0\n")

	// Build .tar.gz release artifact
	var tgzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "packvector", Mode: 0o755, Size: int64(len(newBinContent))})
	_, _ = tw.Write(newBinContent)
	_ = tw.Close()
	_ = gzw.Close()
	tgzBytes := tgzBuf.Bytes()
	tgzSum := sha256.Sum256(tgzBytes)

	// Build .zip release artifact (Windows style)
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	zf, _ := zw.Create("packvector.exe")
	_, _ = zf.Write(newBinContent)
	_ = zw.Close()
	zipBytes := zipBuf.Bytes()
	zipSum := sha256.Sum256(zipBytes)

	sumsManifest := fmt.Sprintf("%s  packvector-v0.6.0-linux-amd64.tar.gz\n%s  packvector-v0.6.0-windows-amd64.zip\n",
		hex.EncodeToString(tgzSum[:]), hex.EncodeToString(zipSum[:]))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/linux.tar.gz":
			_, _ = w.Write(tgzBytes)
		case "/win.zip":
			_, _ = w.Write(zipBytes)
		case "/sums.txt":
			_, _ = w.Write([]byte(sumsManifest))
		case "/bad-sums.txt":
			_, _ = w.Write([]byte(strings.Repeat("0", 64) + "  packvector-v0.6.0-linux-amd64.tar.gz\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. Tampered SHA-256 must fail closed
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "0.6.0", "packvector-v0.6.0-linux-amd64.tar.gz", srv.URL+"/linux.tar.gz", int64(len(tgzBytes)), srv.URL+"/bad-sums.txt", nil); err == nil {
		t.Fatalf("expected SHA-256 mismatch to be rejected")
	}

	// 2. Valid .tar.gz download + atomic self-update
	dl, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "0.6.0", "packvector-v0.6.0-linux-amd64.tar.gz", srv.URL+"/linux.tar.gz", int64(len(tgzBytes)), srv.URL+"/sums.txt", nil)
	if err != nil {
		t.Fatalf("DownloadAndVerifyAsset tgz: %v", err)
	}
	if !dl.SHA256Verified {
		t.Fatalf("expected SHA256Verified=true")
	}
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "packvector")
	_ = os.WriteFile(fakeBin, []byte("OLD_BINARY"), 0o755)
	if _, err := ApplyUpdate(dl, fakeBin); err != nil {
		t.Fatalf("ApplyUpdate tgz: %v", err)
	}
	got, _ := os.ReadFile(fakeBin)
	if !bytes.Equal(got, newBinContent) {
		t.Fatalf("updated tgz binary mismatch: got %q", string(got))
	}

	// 3. Valid .zip download + atomic self-update for .exe target
	dlZip, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "0.6.0", "packvector-v0.6.0-windows-amd64.zip", srv.URL+"/win.zip", int64(len(zipBytes)), srv.URL+"/sums.txt", nil)
	if err != nil {
		t.Fatalf("DownloadAndVerifyAsset zip: %v", err)
	}
	fakeExe := filepath.Join(tmpDir, "packvector.exe")
	_ = os.WriteFile(fakeExe, []byte("OLD_EXE"), 0o755)
	if _, err := ApplyUpdate(dlZip, fakeExe); err != nil {
		t.Fatalf("ApplyUpdate zip: %v", err)
	}
	gotExe, _ := os.ReadFile(fakeExe)
	if !bytes.Equal(gotExe, newBinContent) {
		t.Fatalf("updated exe binary mismatch: got %q", string(gotExe))
	}
}

func TestSelectBestAssetRejectsOSInstallerPackagesAndPrefersPortableArchives(t *testing.T) {
	installersOnly := []ReleaseAsset{
		{Name: "packvector_0.6.0_linux_amd64.deb", DownloadURL: "https://example.test/pv.deb"},
		{Name: "packvector-0.6.0-1.x86_64.rpm", DownloadURL: "https://example.test/pv.rpm"},
		{Name: "PackVector-0.6.0-linux-x86_64.AppImage", DownloadURL: "https://example.test/pv.AppImage"},
		{Name: "packvector-0.6.0-linux-amd64.apk", DownloadURL: "https://example.test/pv.apk"},
		{Name: "packvector-0.6.0.ebuild", DownloadURL: "https://example.test/pv.ebuild"},
		{Name: "PKGBUILD", DownloadURL: "https://example.test/PKGBUILD"},
		{Name: "PackVector-0.6.0-darwin-arm64.dmg", DownloadURL: "https://example.test/pv.dmg"},
		{Name: "PackVector-0.6.0-darwin-arm64.pkg", DownloadURL: "https://example.test/pv.pkg"},
		{Name: "PackVector-0.6.0-windows-amd64.msi", DownloadURL: "https://example.test/pv.msi"},
		{Name: "SHA256SUMS.txt", DownloadURL: "https://example.test/SHA256SUMS.txt"},
	}

	for _, plat := range [][2]string{{"linux", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"}} {
		if got := SelectBestAssetForPlatform(installersOnly, plat[0], plat[1]); got != nil {
			t.Fatalf("expected nil when only OS installer packages exist for %s/%s, got %q", plat[0], plat[1], got.Name)
		}
	}

	mixed := append([]ReleaseAsset{}, installersOnly...)
	mixed = append(mixed,
		ReleaseAsset{Name: "packvector-v0.6.0-linux-amd64.tar.gz", DownloadURL: "https://example.test/linux.tar.gz"},
		ReleaseAsset{Name: "packvector-v0.6.0-linux-amd64.tar.zst", DownloadURL: "https://example.test/linux.tar.zst"},
		ReleaseAsset{Name: "packvector-v0.6.0-darwin-arm64.tar.zst", DownloadURL: "https://example.test/darwin.tar.zst"},
		ReleaseAsset{Name: "packvector-v0.6.0-windows-amd64.zip", DownloadURL: "https://example.test/win.zip"},
	)

	gotLinux := SelectBestAssetForPlatform(mixed, "linux", "amd64")
	if gotLinux == nil || gotLinux.Name != "packvector-v0.6.0-linux-amd64.tar.zst" {
		t.Fatalf("expected linux/amd64 to prefer .tar.zst over .tar.gz and reject .deb/.rpm/.AppImage, got %+v", gotLinux)
	}

	gotDarwin := SelectBestAssetForPlatform(mixed, "darwin", "arm64")
	if gotDarwin == nil || gotDarwin.Name != "packvector-v0.6.0-darwin-arm64.tar.zst" {
		t.Fatalf("expected darwin/arm64 to pick .tar.zst and reject .dmg/.pkg, got %+v", gotDarwin)
	}

	gotWin := SelectBestAssetForPlatform(mixed, "windows", "amd64")
	if gotWin == nil || gotWin.Name != "packvector-v0.6.0-windows-amd64.zip" {
		t.Fatalf("expected windows/amd64 to pick .zip and reject .msi, got %+v", gotWin)
	}
}

func TestExtractAndApplyTarZstUpdate(t *testing.T) {
	newBinContent := []byte("#!/bin/sh\necho PACKVECTOR_ZSTD_UPDATED_V0_7_0\n")

	var tzstBuf bytes.Buffer
	zw, err := zstd.NewWriter(&tzstBuf)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{
		Name: "packvector-v0.7.0-linux-amd64/packvector",
		Mode: 0o755,
		Size: int64(len(newBinContent)),
	}); err != nil {
		t.Fatalf("tar.WriteHeader: %v", err)
	}
	if _, err := tw.Write(newBinContent); err != nil {
		t.Fatalf("tar.Write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar.Close: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zstd.Close: %v", err)
	}

	tzstBytes := tzstBuf.Bytes()
	tzstSum := sha256.Sum256(tzstBytes)

	tmpDir := t.TempDir()

	// 1. Direct extractBinaryFromArchive verification for .tzst extension
	tzstFile := filepath.Join(tmpDir, "packvector-v0.7.0-linux-amd64.tzst")
	if err := os.WriteFile(tzstFile, tzstBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	directOut := filepath.Join(tmpDir, "extracted-packvector")
	if err := extractBinaryFromArchive(tzstFile, "packvector", directOut); err != nil {
		t.Fatalf("extractBinaryFromArchive(.tzst): %v", err)
	}
	gotDirect, err := os.ReadFile(directOut)
	if err != nil || !bytes.Equal(gotDirect, newBinContent) {
		t.Fatalf("direct .tzst extracted binary mismatch: err=%v got=%q", err, string(gotDirect))
	}

	// 2. End-to-end DownloadAndVerifyAsset + ApplyUpdate verification for .tar.zst
	assetName := "packvector-v0.7.0-linux-amd64.tar.zst"
	sumsManifest := fmt.Sprintf("%s  %s\n", hex.EncodeToString(tzstSum[:]), assetName)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/linux.tar.zst":
			_, _ = w.Write(tzstBytes)
		case "/sums.txt":
			_, _ = w.Write([]byte(sumsManifest))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dl, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "0.7.0", assetName, srv.URL+"/linux.tar.zst", int64(len(tzstBytes)), srv.URL+"/sums.txt", nil)
	if err != nil {
		t.Fatalf("DownloadAndVerifyAsset(.tar.zst): %v", err)
	}

	fakeBin := filepath.Join(tmpDir, "packvector")
	if err := os.WriteFile(fakeBin, []byte("OLD_BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyUpdate(dl, fakeBin); err != nil {
		t.Fatalf("ApplyUpdate(.tar.zst): %v", err)
	}
	gotUpdated, err := os.ReadFile(fakeBin)
	if err != nil || !bytes.Equal(gotUpdated, newBinContent) {
		t.Fatalf("ApplyUpdate(.tar.zst) binary mismatch: err=%v got=%q", err, string(gotUpdated))
	}
}

func TestExpectedUpdateBinaryName(t *testing.T) {
	cases := []struct {
		goos   string
		target string
		exe    string
		want   string
	}{
		{"windows", "", `C:\Program Files\PackVector\packvector.exe`, "packvector.exe"},
		{"windows", "", `C:\Program Files\PackVector\packvector`, "packvector.exe"},
		{"windows", `C:\tmp\packvector`, `C:\tmp\packvector`, "packvector"},
		{"windows", `C:\tmp\packvector.exe`, `C:\tmp\packvector.exe`, "packvector.exe"},
		{"linux", "", `/usr/local/bin/packvector`, "packvector"},
		{"linux", `/tmp/packvector.exe`, `/tmp/packvector.exe`, "packvector.exe"},
		{"darwin", "", `/Applications/PackVector.app/Contents/MacOS/packvector`, "packvector"},
	}
	for _, tc := range cases {
		if got := expectedUpdateBinaryName(tc.goos, tc.target, tc.exe); got != tc.want {
			t.Fatalf("expectedUpdateBinaryName(%q, %q, %q) = %q, want %q", tc.goos, tc.target, tc.exe, got, tc.want)
		}
	}
}
