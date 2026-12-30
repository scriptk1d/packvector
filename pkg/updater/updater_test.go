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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

type testReleasePayload struct {
	TagName     string         `json:"tag_name"`
	Name        string         `json:"name"`
	Body        string         `json:"body"`
	HTMLURL     string         `json:"html_url"`
	PublishedAt string         `json:"published_at"`
	Draft       bool           `json:"draft"`
	Prerelease  bool           `json:"prerelease"`
	Assets      []ReleaseAsset `json:"assets"`
}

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
	releases := []testReleasePayload{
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

	var tgzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "packvector", Mode: 0o755, Size: int64(len(newBinContent))})
	_, _ = tw.Write(newBinContent)
	_ = tw.Close()
	_ = gzw.Close()
	tgzBytes := tgzBuf.Bytes()
	tgzSum := sha256.Sum256(tgzBytes)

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

func TestEnvironmentDetectionAndCandidateAssetRanking(t *testing.T) {
	assets := []ReleaseAsset{
		{Name: "packvector_0.6.1_amd64.deb", DownloadURL: "https://example.test/pv.deb", Size: 12000},
		{Name: "packvector-0.6.1-1.x86_64.rpm", DownloadURL: "https://example.test/pv.rpm", Size: 12100},
		{Name: "packvector-0.6.1-linux-amd64.tar.gz", DownloadURL: "https://example.test/pv.tar.gz", Size: 12200},
		{Name: "packvector-v0.6.1-linux-amd64.tar.zst", DownloadURL: "https://example.test/pv.tar.zst", Size: 11800},
		{Name: "packvector-0.6.1-macos-universal.app.zip", DownloadURL: "https://example.test/pv.app.zip", Size: 24000},
		{Name: "packvector-0.6.1-amd64.dmg", DownloadURL: "https://example.test/pv.dmg", Size: 20000},
		{Name: "packvector-setup-0.6.1-amd64.exe", DownloadURL: "https://example.test/setup.exe", Size: 9000},
		{Name: "packvector-v0.6.1-windows-amd64-portable.zip", DownloadURL: "https://example.test/win-port.zip", Size: 13000},
		{Name: "SHA256SUMS.txt", DownloadURL: "https://example.test/SHA256SUMS.txt"},
	}

	// 1. Debian/Ubuntu dpkg ownership -> InstallDEB selects .deb
	debEnv := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: "/usr/bin/packvector",
		HasBinaryFn:    func(n string) bool { return n == "dpkg" },
		RunCmdFn: func(name string, args ...string) (string, error) {
			if name == "dpkg" {
				return "packvector: /usr/bin/packvector", nil
			}
			return "", errors.New("not found")
		},
	})
	if debEnv.Method != InstallDEB {
		t.Fatalf("expected InstallDEB, got %s", debEnv.Method)
	}
	if bestDeb := SelectBestAssetForEnv(assets, debEnv); bestDeb == nil || bestDeb.Name != "packvector_0.6.1_amd64.deb" {
		t.Fatalf("expected .deb asset for DEB environment, got %+v", bestDeb)
	}

	// 2. Fedora/RHEL rpm ownership -> InstallRPM selects .rpm
	rpmEnv := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: "/opt/PackVector/packvector",
		HasBinaryFn:    func(n string) bool { return n == "rpm" },
		RunCmdFn: func(name string, args ...string) (string, error) {
			if name == "rpm" {
				return "packvector-0.6.0-1.x86_64", nil
			}
			return "", errors.New("not found")
		},
	})
	if rpmEnv.Method != InstallRPM {
		t.Fatalf("expected InstallRPM, got %s", rpmEnv.Method)
	}
	if bestRPM := SelectBestAssetForEnv(assets, rpmEnv); bestRPM == nil || bestRPM.Name != "packvector-0.6.1-1.x86_64.rpm" {
		t.Fatalf("expected .rpm asset for RPM environment, got %+v", bestRPM)
	}

	// 3. Unmanaged /opt/packvector installation -> Ambiguous=true, DirWritable=false, offers candidate choice + RequiresLinuxElevation
	optEnv := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "linux",
		GOARCH:           "amd64",
		ExecutablePath:   "/opt/packvector/packvector",
		OSReleaseContent: "ID=ubuntu\n",
		DirWritableFn:    func(string) bool { return false },
	})
	if optEnv.Method != InstallPortable || !optEnv.Ambiguous || optEnv.PreferredDistroFormat != FormatDEB {
		t.Fatalf("unexpected /opt environment detection: %+v", optEnv)
	}
	cands, needsChoice := RankCandidateAssets(assets, optEnv)
	if !needsChoice || len(cands) < 3 {
		t.Fatalf("expected NeedsAssetChoice=true and >= 3 Linux candidates for /opt, got needs=%v cands=%d", needsChoice, len(cands))
	}

	// 4. macOS .app -> InstallMacApp picks .app.zip over portable; Windows Program Files -> InstallWinSetup picks setup.exe
	macEnv := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "darwin",
		GOARCH:         "arm64",
		ExecutablePath: "/Applications/PackVector.app/Contents/MacOS/packvector",
	})
	if macEnv.Method != InstallMacApp {
		t.Fatalf("expected InstallMacApp, got %s", macEnv.Method)
	}
	if bestMac := SelectBestAssetForEnv(assets, macEnv); bestMac == nil || bestMac.Name != "packvector-0.6.1-macos-universal.app.zip" {
		t.Fatalf("expected .app.zip for macOS .app install, got %+v", bestMac)
	}

	winSetupEnv := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "windows",
		GOARCH:           "amd64",
		ExecutablePath:   `C:\Program Files\PackVector\packvector.exe`,
		ProgramFilesDirs: []string{`C:\Program Files`},
	})
	if winSetupEnv.Method != InstallWinSetup {
		t.Fatalf("expected InstallWinSetup, got %s", winSetupEnv.Method)
	}
	if bestWinSetup := SelectBestAssetForEnv(assets, winSetupEnv); bestWinSetup == nil || bestWinSetup.Name != "packvector-setup-0.6.1-amd64.exe" {
		t.Fatalf("expected NSIS setup.exe for Program Files install, got %+v", bestWinSetup)
	}
}

func TestPrivilegedApplyForDEB_RPM_AndReadOnlyOptDir(t *testing.T) {
	tmp := t.TempDir()

	// 1. DEB privileged upgrade passes world-readable /tmp copy + apt-get/dpkg script + sudo password
	debPath := filepath.Join(tmp, "packvector_0.6.1_amd64.deb")
	_ = os.WriteFile(debPath, []byte("fake-deb-payload"), 0o600)
	var seenScript, seenPw string
	debDL := DownloadedUpdate{
		Version:        "0.6.1",
		Asset:          ReleaseAsset{Name: "packvector_0.6.1_amd64.deb"},
		Format:         FormatDEB,
		LocalPath:      debPath,
		SHA256Verified: true,
		Env: RuntimeEnv{
			GOOS:           "linux",
			GOARCH:         "amd64",
			ExecutablePath: "/usr/bin/packvector",
			Method:         InstallDEB,
		},
	}
	if !RequiresLinuxElevation(debDL, ApplyOptions{}) {
		t.Fatalf("expected RequiresLinuxElevation=true for DEB upgrade")
	}
	_, err := ApplyUpdateWithOptions(context.Background(), debDL, ApplyOptions{
		SudoPassword: "secret-sudo-password",
		PrivilegedRunner: func(_ context.Context, script, pw string) (string, error) {
			seenScript = script
			seenPw = pw
			return "", nil
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdateWithOptions(DEB) error: %v", err)
	}
	if seenPw != "secret-sudo-password" || !strings.Contains(seenScript, "dpkg -i") || !strings.Contains(seenScript, "apt-get install") {
		t.Fatalf("unexpected DEB elevation script=%q pw=%q", seenScript, seenPw)
	}

	// 2. RPM privileged upgrade propagates ErrElevationRequired when auth rejected
	rpmPath := filepath.Join(tmp, "packvector-0.6.1-1.x86_64.rpm")
	_ = os.WriteFile(rpmPath, []byte("fake-rpm-payload"), 0o600)
	rpmDL := DownloadedUpdate{
		Version:        "0.6.1",
		Asset:          ReleaseAsset{Name: "packvector-0.6.1-1.x86_64.rpm"},
		Format:         FormatRPM,
		LocalPath:      rpmPath,
		SHA256Verified: true,
		Env: RuntimeEnv{
			GOOS:           "linux",
			GOARCH:         "amd64",
			ExecutablePath: "/usr/bin/packvector",
			Method:         InstallRPM,
		},
	}
	_, err = ApplyUpdateWithOptions(context.Background(), rpmDL, ApplyOptions{
		PrivilegedRunner: func(context.Context, string, string) (string, error) {
			return "Sorry, try again.", ErrElevationRequired
		},
	})
	if !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired for rejected RPM auth, got %v", err)
	}
	var rpmScript string
	if _, err = ApplyUpdateWithOptions(context.Background(), rpmDL, ApplyOptions{
		SudoPassword: "secret-rpm-password",
		PrivilegedRunner: func(_ context.Context, script, pw string) (string, error) {
			rpmScript = script
			seenPw = pw
			return "", nil
		},
	}); err != nil {
		t.Fatalf("ApplyUpdateWithOptions(RPM) error: %v", err)
	}
	if seenPw != "secret-rpm-password" ||
		!strings.Contains(rpmScript, "rpm -Uvh --nosignature --replacepkgs") ||
		!strings.Contains(rpmScript, "--nogpgcheck") ||
		!strings.Contains(rpmScript, "--no-gpg-checks") ||
		strings.Contains(rpmScript, "--nodigest") {
		t.Fatalf("unexpected unsigned RPM upgrade script=%q pw=%q", rpmScript, seenPw)
	}
	_ = os.WriteFile(rpmPath, []byte("fake-rpm-downgrade"), 0o600)
	if _, err = ApplyUpdateWithOptions(context.Background(), rpmDL, ApplyOptions{
		SudoPassword:   "secret-rpm-password",
		AllowDowngrade: true,
		PrivilegedRunner: func(_ context.Context, script, _ string) (string, error) {
			rpmScript = script
			return "", nil
		},
	}); err != nil {
		t.Fatalf("ApplyUpdateWithOptions(RPM downgrade) error: %v", err)
	}
	if !strings.Contains(rpmScript, "--oldpackage") || !strings.Contains(rpmScript, "dnf downgrade -y --nogpgcheck") {
		t.Fatalf("expected RPM downgrade flags in script=%q", rpmScript)
	}

	// 3. Read-only /opt installation using portable .tar.gz elevates binary install cleanly
	if os.Geteuid() != 0 {
		var tgzBuf bytes.Buffer
		gzw := gzip.NewWriter(&tgzBuf)
		tw := tar.NewWriter(gzw)
		payload := []byte("#!/bin/sh\necho OPT_UPDATED\n")
		_ = tw.WriteHeader(&tar.Header{Name: "packvector", Mode: 0o755, Size: int64(len(payload))})
		_, _ = tw.Write(payload)
		_ = tw.Close()
		_ = gzw.Close()

		optStage := filepath.Join(tmp, "opt-stage")
		_ = os.MkdirAll(optStage, 0o700)
		tgzPath := filepath.Join(optStage, "packvector-0.6.1-linux-amd64.tar.gz")
		_ = os.WriteFile(tgzPath, tgzBuf.Bytes(), 0o600)

		optDL := DownloadedUpdate{
			Version:        "0.6.1",
			Asset:          ReleaseAsset{Name: "packvector-0.6.1-linux-amd64.tar.gz"},
			Format:         FormatPortableTar,
			LocalPath:      tgzPath,
			SHA256Verified: true,
			Env: RuntimeEnv{
				GOOS:           "linux",
				GOARCH:         "amd64",
				ExecutablePath: "/opt/packvector/packvector",
				TargetDir:      "/opt/packvector",
				DirWritable:    false,
				Method:         InstallPortable,
			},
		}
		if !RequiresLinuxElevation(optDL, ApplyOptions{}) {
			t.Fatalf("expected RequiresLinuxElevation=true for /opt/packvector")
		}
		var optScript string
		ar, optErr := ApplyUpdateWithOptions(context.Background(), optDL, ApplyOptions{
			SudoPassword: "opt-pw",
			PrivilegedRunner: func(_ context.Context, script, pw string) (string, error) {
				optScript = script
				return "", nil
			},
		})
		if optErr != nil {
			t.Fatalf("ApplyUpdateWithOptions(/opt) error: %v", optErr)
		}
		if ar.RelaunchBin != "/opt/packvector/packvector" || !strings.Contains(optScript, "/opt/packvector/packvector") {
			t.Fatalf("expected elevated /opt replacement script, got res=%+v script=%q", ar, optScript)
		}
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

func TestUnifiedReleaseAssetNamingClassification(t *testing.T) {
	cases := []struct {
		name     string
		wantOS   string
		wantArch string
		wantFmt  PackageFormat
		wantUniv bool
	}{
		{"packvector-v0.8.3-linux-amd64.deb", "linux", "amd64", FormatDEB, false},
		{"packvector-v0.8.3-linux-amd64.rpm", "linux", "amd64", FormatRPM, false},
		{"packvector-v0.8.3-linux-amd64.tar.gz", "linux", "amd64", FormatPortableTar, false},
		{"packvector-v0.8.3-linux-arm64.deb", "linux", "arm64", FormatDEB, false},
		{"packvector-v0.8.3-linux-arm64.rpm", "linux", "arm64", FormatRPM, false},
		{"packvector-v0.8.3-linux-arm64.tar.gz", "linux", "arm64", FormatPortableTar, false},
		{"packvector-v0.8.3-linux-386.tar.gz", "linux", "386", FormatPortableTar, false},
		{"packvector-v0.8.3-linux-riscv64.tar.gz", "linux", "riscv64", FormatPortableTar, false},
		{"packvector-v0.8.3-linux-loong64.tar.gz", "linux", "loong64", FormatPortableTar, false},
		{"packvector-v0.8.3-macos-arm64.dmg", "darwin", "arm64", FormatDMG, false},
		{"packvector-v0.8.3-macos-arm64.app.zip", "darwin", "arm64", FormatMacAppZip, false},
		{"packvector-v0.8.3-macos-arm64.tar.gz", "darwin", "arm64", FormatPortableTar, false},
		{"packvector-v0.8.3-macos-amd64.dmg", "darwin", "amd64", FormatDMG, false},
		{"packvector-v0.8.3-macos-amd64.app.zip", "darwin", "amd64", FormatMacAppZip, false},
		{"packvector-v0.8.3-macos-amd64.tar.gz", "darwin", "amd64", FormatPortableTar, false},
		{"packvector-v0.8.3-macos-universal.dmg", "darwin", "universal", FormatDMG, true},
		{"packvector-v0.8.3-macos-universal.app.zip", "darwin", "universal", FormatMacAppZip, true},
		{"packvector-v0.8.3-windows-amd64-setup.exe", "windows", "amd64", FormatWinSetup, false},
		{"packvector-v0.8.3-windows-amd64-portable.zip", "windows", "amd64", FormatPortableZip, false},
		{"packvector-v0.8.3-windows-arm64-setup.exe", "windows", "arm64", FormatWinSetup, false},
		{"packvector-v0.8.3-windows-arm64-portable.zip", "windows", "arm64", FormatPortableZip, false},
		{"packvector-v0.8.3-windows-386-portable.zip", "windows", "386", FormatPortableZip, false},
	}

	var allAssets []ReleaseAsset
	for _, tc := range cases {
		gotOS, gotFmt, gotArch, gotUniv := ClassifyAssetFormat(tc.name)
		if gotOS != tc.wantOS || gotArch != tc.wantArch || gotFmt != tc.wantFmt || gotUniv != tc.wantUniv {
			t.Errorf("ClassifyAssetFormat(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
				tc.name, gotOS, gotFmt, gotArch, gotUniv, tc.wantOS, tc.wantFmt, tc.wantArch, tc.wantUniv)
		}
		allAssets = append(allAssets, ReleaseAsset{
			Name:        tc.name,
			DownloadURL: "https://example.test/" + tc.name,
			Size:        1024,
		})
	}
	allAssets = append(allAssets,
		ReleaseAsset{Name: "packvector-v0.8.3-linux-amd64-PKGBUILD", DownloadURL: "https://example.test/pkgbuild-amd64"},
		ReleaseAsset{Name: "packvector-v0.8.3-linux-arm64-PKGBUILD", DownloadURL: "https://example.test/pkgbuild-arm64"},
		ReleaseAsset{Name: "SHA256SUMS.txt", DownloadURL: "https://example.test/SHA256SUMS.txt"},
	)

	// Verify best asset selection per platform/install method
	picks := []struct {
		env  RuntimeEnv
		want string
	}{
		{RuntimeEnv{GOOS: "linux", GOARCH: "amd64", Method: InstallDEB}, "packvector-v0.8.3-linux-amd64.deb"},
		{RuntimeEnv{GOOS: "linux", GOARCH: "arm64", Method: InstallRPM}, "packvector-v0.8.3-linux-arm64.rpm"},
		{RuntimeEnv{GOOS: "linux", GOARCH: "riscv64", Method: InstallPortable}, "packvector-v0.8.3-linux-riscv64.tar.gz"},
		{RuntimeEnv{GOOS: "darwin", GOARCH: "arm64", Method: InstallMacApp}, "packvector-v0.8.3-macos-arm64.app.zip"},
		{RuntimeEnv{GOOS: "windows", GOARCH: "amd64", Method: InstallWinSetup}, "packvector-v0.8.3-windows-amd64-setup.exe"},
		{RuntimeEnv{GOOS: "windows", GOARCH: "arm64", Method: InstallPortable}, "packvector-v0.8.3-windows-arm64-portable.zip"},
	}
	for _, p := range picks {
		best := SelectBestAssetForEnv(allAssets, p.env)
		if best == nil || best.Name != p.want {
			got := "<nil>"
			if best != nil {
				got = best.Name
			}
			t.Errorf("SelectBestAssetForEnv(%+v) = %q, want %q", p.env, got, p.want)
		}
	}
}
