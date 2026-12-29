// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const maxUpdateExtractBytes = int64(512 << 20) // 512 MiB cap against decompression bombs

// DownloadProgress reports live streaming download telemetry to the UI.
type DownloadProgress struct {
	Downloaded  int64
	Total       int64
	BytesPerSec int64
	Percent     float64
	Verifying   bool
}

// DownloadedUpdate represents a verified local update package ready to be applied.
type DownloadedUpdate struct {
	Version        string
	AssetName      string
	AssetSize      int64
	LocalPath      string
	SHA256Hex      string
	SHA256Verified bool
}

// ApplyResult describes the replacement outcome and relaunch binary path.
type ApplyResult struct {
	RelaunchBin string
	Summary     string
}

// CleanupStaleUpdateArtifacts removes any `<exe>.old` left behind by a prior Windows/portable self-update.
func CleanupStaleUpdateArtifacts() {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return
	}
	_ = os.Remove(exe + ".old")
	if realExe, rErr := filepath.EvalSymlinks(exe); rErr == nil && realExe != "" && realExe != exe {
		_ = os.Remove(realExe + ".old")
	}
}

// ParseSHA256Sums parses a `sha256sum` manifest (`<64-hex>  <filename>`) and looks up assetName.
func ParseSHA256Sums(manifest string, assetName string) (string, bool) {
	want := filepath.Base(strings.TrimSpace(assetName))
	if want == "" {
		return "", false
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(manifest, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[0]) != 64 {
			continue
		}
		hashHex := strings.ToLower(fields[0])
		if _, err := hex.DecodeString(hashHex); err != nil {
			continue
		}
		candFile := filepath.Base(strings.TrimLeft(strings.TrimSpace(line[len(fields[0]):]), " *"))
		if candFile == want {
			return hashHex, true
		}
	}
	return "", false
}

// DownloadAndVerifyAsset streams a release package into a private 0700 staging directory with live progress
// and verifies its SHA-256 digest against checksumsURL (fail-closed when manifest is missing or mismatched).
func DownloadAndVerifyAsset(
	ctx context.Context,
	client *http.Client,
	version string,
	assetName string,
	downloadURL string,
	expectedSize int64,
	checksumsURL string,
	onProgress func(DownloadProgress),
) (DownloadedUpdate, error) {
	var dl DownloadedUpdate
	dlURL := strings.TrimSpace(downloadURL)
	if dlURL == "" {
		return dl, errors.New("empty release package download URL")
	}
	cleanSumsURL := strings.TrimSpace(checksumsURL)
	if cleanSumsURL == "" {
		return dl, errors.New("refusing unverified update: release is missing SHA256SUMS.txt")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	httpClient := client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Minute}
	}

	safeName := filepath.Base(strings.TrimSpace(assetName))
	if safeName == "" || safeName == "." || safeName == ".." {
		safeName = "packvector-update.pkg"
	}

	stageDir, err := os.MkdirTemp("", "packvector-update-*")
	if err != nil {
		return dl, fmt.Errorf("create update staging dir: %w", err)
	}
	_ = os.Chmod(stageDir, 0o700)
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	partPath := filepath.Join(stageDir, safeName+".part")
	finalPath := filepath.Join(stageDir, safeName)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return dl, err
	}
	req.Header.Set("User-Agent", "packvector-updater/"+NormalizeVersion(version))

	resp, err := httpClient.Do(req)
	if err != nil {
		return dl, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return dl, fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 {
		total = expectedSize
	}

	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return dl, err
	}

	hasher := sha256.New()
	buf := make([]byte, 64<<10)
	var written int64
	started := time.Now()
	lastReport := time.Time{}

	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, wErr := f.Write(chunk); wErr != nil {
				_ = f.Close()
				return dl, wErr
			}
			_, _ = hasher.Write(chunk)
			written += int64(n)
			if written > maxUpdateExtractBytes {
				_ = f.Close()
				return dl, errors.New("downloaded update exceeds safety size limit")
			}
			now := time.Now()
			if onProgress != nil && (lastReport.IsZero() || now.Sub(lastReport) >= 80*time.Millisecond) {
				lastReport = now
				elapsed := max(now.Sub(started).Seconds(), 0.001)
				pct := 0.0
				if total > 0 {
					pct = min(float64(written)*100.0/float64(total), 99.5)
				}
				onProgress(DownloadProgress{
					Downloaded:  written,
					Total:       total,
					BytesPerSec: int64(float64(written) / elapsed),
					Percent:     pct,
				})
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = f.Close()
			return dl, rErr
		}
	}
	if err := f.Close(); err != nil {
		return dl, err
	}

	if onProgress != nil {
		onProgress(DownloadProgress{
			Downloaded: written,
			Total:      max(total, written),
			Percent:    100,
			Verifying:  true,
		})
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))

	// Fetch SHA256SUMS.txt and verify constant-time digest equality.
	sumReq, err := http.NewRequestWithContext(ctx, http.MethodGet, cleanSumsURL, nil)
	if err != nil {
		return dl, err
	}
	sumReq.Header.Set("User-Agent", "packvector-updater/"+NormalizeVersion(version))
	sumResp, err := httpClient.Do(sumReq)
	if err != nil {
		return dl, fmt.Errorf("fetch SHA256SUMS.txt: %w", err)
	}
	sumBytes, sErr := io.ReadAll(io.LimitReader(sumResp.Body, 256<<10))
	_ = sumResp.Body.Close()
	if sumResp.StatusCode != http.StatusOK || sErr != nil {
		return dl, fmt.Errorf("fetch SHA256SUMS.txt failed: HTTP %d", sumResp.StatusCode)
	}

	expectedHash, found := ParseSHA256Sums(string(sumBytes), safeName)
	if !found {
		return dl, fmt.Errorf("asset %q not listed in SHA256SUMS.txt", safeName)
	}
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(expectedHash)) != 1 {
		return dl, fmt.Errorf("SHA-256 verification failed for %s: expected %s, got %s", safeName, expectedHash[:16], actualHash[:16])
	}

	if err := os.Rename(partPath, finalPath); err != nil {
		return dl, err
	}
	keepStage = true
	return DownloadedUpdate{
		Version:        NormalizeVersion(version),
		AssetName:      safeName,
		AssetSize:      written,
		LocalPath:      finalPath,
		SHA256Hex:      actualHash,
		SHA256Verified: true,
	}, nil
}

// ApplyUpdate extracts the verified PackVector binary from dl.LocalPath (.tar.zst, .tzst, .tar.gz, .tgz, or .zip)
// and atomically replaces targetExecutable (or os.Executable() when targetExecutable is empty).
func ApplyUpdate(dl DownloadedUpdate, targetExecutable string) (ApplyResult, error) {
	if !dl.SHA256Verified || strings.TrimSpace(dl.LocalPath) == "" {
		return ApplyResult{}, errors.New("refusing to apply unverified update package")
	}
	exePath := strings.TrimSpace(targetExecutable)
	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return ApplyResult{}, fmt.Errorf("locate current executable: %w", err)
		}
		if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil && resolved != "" {
			exePath = resolved
		}
	}

	wantBin := expectedUpdateBinaryName(runtime.GOOS, targetExecutable, exePath)

	dir := filepath.Dir(exePath)
	stagedNew := filepath.Join(dir, filepath.Base(exePath)+".new")
	_ = os.Remove(stagedNew)

	if extErr := extractBinaryFromArchive(dl.LocalPath, wantBin, stagedNew); extErr != nil {
		_ = os.Remove(stagedNew)
		return ApplyResult{}, extErr
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(stagedNew, 0o755)
	}

	// Atomically swap running executable.
	// On Windows, running .exe cannot be overwritten directly, so rename current -> .old first.
	oldBackup := exePath + ".old"
	_ = os.Remove(oldBackup)

	if runtime.GOOS == "windows" {
		if err := os.Rename(exePath, oldBackup); err != nil {
			_ = os.Remove(stagedNew)
			return ApplyResult{}, fmt.Errorf("backup running executable: %w", err)
		}
		if err := os.Rename(stagedNew, exePath); err != nil {
			_ = os.Rename(oldBackup, exePath)
			_ = os.Remove(stagedNew)
			return ApplyResult{}, fmt.Errorf("install new executable: %w", err)
		}
	} else {
		if err := os.Rename(stagedNew, exePath); err != nil {
			// Fallback: move running executable aside first, then move new binary in.
			if rErr := os.Rename(exePath, oldBackup); rErr != nil {
				_ = os.Remove(stagedNew)
				return ApplyResult{}, fmt.Errorf("replace executable (check permissions on %s): %w", dir, err)
			}
			if r2Err := os.Rename(stagedNew, exePath); r2Err != nil {
				_ = os.Rename(oldBackup, exePath)
				_ = os.Remove(stagedNew)
				return ApplyResult{}, r2Err
			}
		}
	}

	_ = os.RemoveAll(filepath.Dir(dl.LocalPath))
	return ApplyResult{
		RelaunchBin: exePath,
		Summary:     fmt.Sprintf("Updated to v%s at %s", dl.Version, exePath),
	}, nil
}

// RelaunchDetached launches binPath as a detached process with zero console flicker on Windows.
func RelaunchDetached(binPath string, args []string) error {
	cmd := exec.Command(binPath, args...)
	configureDetachedSession(cmd)
	return cmd.Start()
}

// OpenBrowserURL safely opens an http:// or https:// URL in the OS default browser.
func OpenBrowserURL(rawURL string) error {
	u := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return fmt.Errorf("refusing to open non-http URL: %q", u)
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	configureDetachedSession(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		go func() {
			_ = cmd.Wait()
		}()
	} else if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

func expectedUpdateBinaryName(goos, targetExecutable, resolvedExePath string) string {
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(resolvedExePath)), ".exe") {
		return "packvector.exe"
	}
	if strings.TrimSpace(targetExecutable) == "" && goos == "windows" {
		return "packvector.exe"
	}
	return "packvector"
}

func extractBinaryFromArchive(archivePath, wantBase, dstPath string) error {
	lowerPkg := strings.ToLower(strings.TrimSpace(archivePath))
	switch {
	case strings.HasSuffix(lowerPkg, ".zip"):
		return extractBinaryFromZip(archivePath, wantBase, dstPath)
	case strings.HasSuffix(lowerPkg, ".tar.zst") || strings.HasSuffix(lowerPkg, ".tzst"):
		return extractBinaryFromTarZst(archivePath, wantBase, dstPath)
	case strings.HasSuffix(lowerPkg, ".tar.gz") || strings.HasSuffix(lowerPkg, ".tgz"):
		return extractBinaryFromTarGz(archivePath, wantBase, dstPath)
	default:
		return fmt.Errorf("unsupported update package format: %s", filepath.Base(archivePath))
	}
}

func extractBinaryFromZip(zipPath, wantBase, dstPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if !strings.EqualFold(path.Base(strings.ReplaceAll(f.Name, "\\", "/")), wantBase) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeLimitedFile(dstPath, rc, 0o755)
		_ = rc.Close()
		return err
	}
	return fmt.Errorf("binary %q not found inside %s", wantBase, filepath.Base(zipPath))
}

func extractBinaryFromTarZst(tzstPath, wantBase, dstPath string) error {
	f, err := os.Open(tzstPath)
	if err != nil {
		return err
	}
	defer f.Close()

	dec, err := zstd.NewReader(f, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return err
	}
	defer dec.Close()

	return extractBinaryFromTarStream(dec, tzstPath, wantBase, dstPath)
}

func extractBinaryFromTarGz(tgzPath, wantBase, dstPath string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	return extractBinaryFromTarStream(gz, tgzPath, wantBase, dstPath)
}

func extractBinaryFromTarStream(r io.Reader, archivePath, wantBase, dstPath string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if !strings.EqualFold(path.Base(strings.ReplaceAll(hdr.Name, "\\", "/")), wantBase) {
			continue
		}
		return writeLimitedFile(dstPath, tr, 0o755)
	}
	return fmt.Errorf("binary %q not found inside %s", wantBase, filepath.Base(archivePath))
}

func writeLimitedFile(dstPath string, src io.Reader, perm os.FileMode) error {
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(src, maxUpdateExtractBytes+1))
	cErr := out.Close()
	if err != nil {
		return err
	}
	if cErr != nil {
		return cErr
	}
	if n > maxUpdateExtractBytes {
		return errors.New("extracted binary exceeds safety size limit")
	}
	return nil
}
