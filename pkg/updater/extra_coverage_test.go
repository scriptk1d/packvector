// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os/exec"
	"testing"
)

func TestVerifyManifestEd25519ValidAndTampered(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	manifest := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  packvector-v0.9.0-linux-amd64.tar.zst\n")
	sig := ed25519.Sign(priv, manifest)
	sigB64 := []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
	pubHex := hex.EncodeToString(pub)

	if err := VerifyManifestEd25519(manifest, sigB64, pubHex); err != nil {
		t.Fatalf("VerifyManifestEd25519 valid signature failed: %v", err)
	}

	tampered := append([]byte(nil), manifest...)
	tampered[0] ^= 0xFF
	if err := VerifyManifestEd25519(tampered, sigB64, pubHex); err == nil {
		t.Fatal("expected VerifyManifestEd25519 to reject tampered manifest")
	}
}

func TestClassifyAssetFormatTarZstMatrix(t *testing.T) {
	cases := []struct {
		name     string
		wantOS   string
		wantArch string
		wantUni  bool
	}{
		{"packvector-v0.9.0-linux-amd64.tar.zst", "linux", "amd64", false},
		{"packvector-v0.9.0-linux-arm64.tzst", "linux", "arm64", false},
		{"packvector-v0.9.0-linux-riscv64.tar.zst", "linux", "riscv64", false},
		{"packvector-v0.9.0-linux-loong64.tar.zst", "linux", "loong64", false},
		{"packvector-v0.9.0-linux-386.tar.zst", "linux", "386", false},
		{"packvector-v0.9.0-darwin-universal.tar.zst", "darwin", "universal", true},
		{"packvector-v0.9.0-windows-x86_64.tar.zst", "windows", "amd64", false},
		{"packvector-v0.9.0-unknown-aarch64.tar.zst", "", "arm64", false},
	}
	for _, tc := range cases {
		goos, format, arch, uni := ClassifyAssetFormat(tc.name)
		if goos != tc.wantOS || format != FormatTarZst || arch != tc.wantArch || uni != tc.wantUni {
			t.Fatalf("ClassifyAssetFormat(%q) = (%q, %v, %q, %v), want (%q, %v, %q, %v)",
				tc.name, goos, format, arch, uni, tc.wantOS, FormatTarZst, tc.wantArch, tc.wantUni)
		}
	}
}

func TestRequiresElevationAndDetachedSession(t *testing.T) {
	if !RequiresElevation(DownloadedUpdate{Format: FormatDEB, Env: RuntimeEnv{GOOS: "linux"}}, ApplyOptions{}) {
		t.Fatal("expected DEB on linux to require elevation")
	}
	if !RequiresElevation(DownloadedUpdate{Format: FormatRPM, Env: RuntimeEnv{GOOS: "linux"}}, ApplyOptions{}) {
		t.Fatal("expected RPM on linux to require elevation")
	}
	if RequiresElevation(DownloadedUpdate{Format: FormatTarZst, Env: RuntimeEnv{GOOS: "linux", DirWritable: true}}, ApplyOptions{}) {
		t.Fatal("expected writable portable tar.zst not to require elevation")
	}
	cmd := exec.Command("true")
	configureDetachedSession(cmd)
	if cmd.SysProcAttr == nil {
		t.Fatal("expected SysProcAttr configured for detached session")
	}
}
