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

	"github.com/klauspost/compress/zstd"
	nupdater "github.com/scriptk1d/nothing/updater"
)

const maxUpdateExtractBytes = int64(512 << 20) // 512 MiB cap against decompression bombs

// DownloadAndVerifyAsset streams assetName into a private 0700 temp directory, enforces
// SHA-256 verification against SHA256SUMS.txt via nothing/updater, and returns DownloadedUpdate.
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
	_, fmtKind, _, isUni := ClassifyAssetFormat(assetName)
	cand := CandidateAsset{
		Asset: ReleaseAsset{
			Name:        assetName,
			DownloadURL: downloadURL,
			Size:        expectedSize,
		},
		Format:      fmtKind,
		IsUniversal: isUni,
		Recommended: true,
	}
	res := Result{
		LatestVersion: NormalizeVersion(version),
		ChecksumsURL:  strings.TrimSpace(checksumsURL),
		Env:           DetectRuntimeEnvironment(),
	}
	return DownloadAndVerifyCandidate(ctx, res, cand, client, "", onProgress)
}

// DownloadAndVerifyCandidate downloads cand from res with fail-closed SHA-256 (and optional Ed25519)
// manifest verification powered by github.com/scriptk1d/nothing/updater.
func DownloadAndVerifyCandidate(
	ctx context.Context,
	res Result,
	cand CandidateAsset,
	client *http.Client,
	ed25519PubKeyHex string,
	onProgress func(DownloadProgress),
) (DownloadedUpdate, error) {
	if strings.TrimSpace(cand.Asset.DownloadURL) == "" {
		return DownloadedUpdate{}, errors.New("empty release package download URL")
	}
	if strings.TrimSpace(res.ChecksumsURL) == "" {
		return DownloadedUpdate{}, errors.New("refusing unverified update: release is missing SHA256SUMS.txt")
	}
	dl, err := nupdater.DownloadUpdate(ctx, res, cand, client, ed25519PubKeyHex, onProgress)
	if err != nil {
		return DownloadedUpdate{}, err
	}
	if !dl.SHA256Verified {
		_ = os.RemoveAll(filepath.Dir(dl.LocalPath))
		return DownloadedUpdate{}, fmt.Errorf("asset %q not listed in SHA256SUMS.txt", cand.Asset.Name)
	}
	if _, parsedFmt, _, _ := ClassifyAssetFormat(cand.Asset.Name); parsedFmt != FormatUnknown {
		dl.Format = parsedFmt
	}
	return dl, nil
}

// NormalizeWindowsInstallDir cleans a Windows installation directory path while keeping drive roots
// and removing trailing backslashes required by NSIS /D=<path>.
func NormalizeWindowsInstallDir(raw string) string {
	s := strings.TrimSpace(strings.Trim(raw, `"`))
	if s == "" || s == "." {
		return ""
	}
	s = strings.ReplaceAll(s, "/", `\`)
	for len(s) > 3 && strings.HasSuffix(s, `\`) {
		s = strings.TrimSuffix(s, `\`)
	}
	if len(s) == 2 && s[1] == ':' {
		s += `\`
	}
	return s
}

// ResolveEffectiveInstallDir resolves opts.TargetInstallDir or falls back to the active install dir.
func ResolveEffectiveInstallDir(dl DownloadedUpdate, opts ApplyOptions) string {
	isWin := dl.Env.GOOS == "windows" || dl.Format == FormatWinSetup || dl.Format == FormatWinMSI || strings.Contains(dl.Env.ExecutablePath, `\`)
	for _, cand := range []string{opts.TargetInstallDir, dl.Env.TargetDir} {
		trimmed := strings.TrimSpace(cand)
		if trimmed == "" || trimmed == "." {
			continue
		}
		if isWin {
			return NormalizeWindowsInstallDir(trimmed)
		}
		return path.Clean(filepath.ToSlash(trimmed))
	}
	cleanExe := CleanExecutablePath(dl.Env.ExecutablePath)
	if cleanExe == "" || cleanExe == "." {
		return ""
	}
	if isWin {
		return NormalizeWindowsInstallDir(filepath.Dir(cleanExe))
	}
	return path.Dir(filepath.ToSlash(cleanExe))
}

// RequiresLinuxElevation reports whether installing dl on Linux requires root privileges
// (either for .rpm/.deb package installation OR because the target directory such as /opt is read-only).
func RequiresLinuxElevation(dl DownloadedUpdate, opts ApplyOptions) bool {
	goos := strings.ToLower(strings.TrimSpace(dl.Env.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos != "linux" || os.Geteuid() == 0 {
		return false
	}
	if dl.Format == FormatRPM || dl.Format == FormatDEB {
		return true
	}
	if dl.Format == FormatAppImage && strings.TrimSpace(dl.Env.AppImagePath) != "" {
		return !isDirWritable(filepath.Dir(dl.Env.AppImagePath))
	}
	targetDir := ResolveEffectiveInstallDir(dl, opts)
	if targetDir != "" {
		return !isDirWritable(targetDir)
	}
	return !dl.Env.DirWritable
}

// RequiresElevation reports whether applying dl requires interactive administrator/root authentication.
func RequiresElevation(dl DownloadedUpdate, opts ApplyOptions) bool {
	if RequiresLinuxElevation(dl, opts) {
		return true
	}
	goos := strings.ToLower(strings.TrimSpace(dl.Env.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "darwin" && dl.Format == FormatMacAppZip {
		destApp := dl.Env.AppBundlePath
		if destApp == "" {
			destApp = "/Applications/PackVector.app"
		}
		return !isDirWritable(filepath.Dir(destApp))
	}
	return false
}

// DefaultLinuxPrivilegedRunner elevates a shell script via root, explicit sudo password,
// NOPASSWD sudo/doas, or desktop Polkit pkexec.
func DefaultLinuxPrivilegedRunner(ctx context.Context, script string, sudoPassword string) (string, error) {
	shBin := "/bin/sh"
	if _, err := os.Stat(shBin); err != nil {
		if lp, lpErr := exec.LookPath("sh"); lpErr == nil {
			shBin = lp
		}
	}

	// 1. Already running as root.
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(ctx, shBin, "-c", script)
		configureDetachedSession(cmd)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 2. Explicit sudo password supplied in the confirmation dialog.
	if sudoPassword != "" {
		if sudoBin, err := exec.LookPath("sudo"); err == nil {
			cmd := exec.CommandContext(ctx, sudoBin, "-S", "-k", "-p", "", shBin, "-c", script)
			configureDetachedSession(cmd)
			cmd.Stdin = strings.NewReader(sudoPassword + "\n")
			out, rErr := cmd.CombinedOutput()
			if rErr != nil {
				msg := strings.TrimSpace(string(out))
				if isElevationAuthFailure(msg) {
					if msg != "" {
						return msg, fmt.Errorf("%w: %s", ErrElevationRequired, msg)
					}
					return msg, ErrElevationRequired
				}
				return msg, rErr
			}
			return string(out), nil
		}
	}

	// 3. Passwordless sudo / doas if configured.
	if sudoBin, err := exec.LookPath("sudo"); err == nil {
		cmd := exec.CommandContext(ctx, sudoBin, "-n", shBin, "-c", script)
		configureDetachedSession(cmd)
		if out, rErr := cmd.CombinedOutput(); rErr == nil {
			return string(out), nil
		}
	}

	// 4. Desktop graphical Polkit dialog (pkexec) when running under X11/Wayland and no password typed.
	if sudoPassword == "" && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") {
		if pkBin, err := exec.LookPath("pkexec"); err == nil {
			cmd := exec.CommandContext(ctx, pkBin, shBin, "-c", script)
			configureDetachedSession(cmd)
			out, rErr := cmd.CombinedOutput()
			if rErr == nil {
				return string(out), nil
			}
			msg := strings.TrimSpace(string(out))
			if isElevationAuthFailure(msg) {
				if msg != "" {
					return msg, fmt.Errorf("%w: %s", ErrElevationRequired, msg)
				}
				return msg, ErrElevationRequired
			}
			return msg, rErr
		}
	}

	return "", fmt.Errorf("%w: enter your sudo password below to install into a system directory", ErrElevationRequired)
}

func isElevationAuthFailure(msg string) bool {
	low := strings.ToLower(msg)
	for _, tok := range []string{
		"password is required",
		"sorry, try again",
		"incorrect password",
		"authentication failure",
		"dismissed",
		"not authorized",
		"conversation failed",
		"no password was provided",
		"sudo:",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// ResolveLinuxSystemPackageBinary resolves the authoritative PackVector executable after .deb/.rpm upgrade.
func ResolveLinuxSystemPackageBinary(prevExe string, isExecFn func(string) bool) string {
	cleanPrev := CleanExecutablePath(prevExe)
	for _, cand := range []string{
		"/usr/bin/packvector",
		"/opt/PackVector/packvector",
		"/opt/packvector/packvector",
		cleanPrev,
		"/usr/local/bin/packvector",
	} {
		if strings.TrimSpace(cand) == "" {
			continue
		}
		if isExecFn != nil && isExecFn(cand) {
			return cand
		}
	}
	if lp, err := exec.LookPath("packvector"); err == nil && lp != "" {
		return lp
	}
	return cleanPrev
}

func resolveInstalledLinuxBinary(prevExe string) string {
	return ResolveLinuxSystemPackageBinary(prevExe, func(p string) bool {
		st, err := os.Stat(p)
		return err == nil && !st.IsDir() && st.Mode()&0o111 != 0
	})
}

// ApplyUpdate applies a verified update replacing targetExecutable (or os.Executable() when empty).
func ApplyUpdate(dl DownloadedUpdate, targetExecutable string) (ApplyResult, error) {
	if strings.TrimSpace(targetExecutable) != "" {
		cleanTarget := filepath.Clean(targetExecutable)
		dl.Env.ExecutablePath = cleanTarget
		dl.Env.TargetDir = filepath.Dir(cleanTarget)
		if dl.Env.GOOS == "" {
			dl.Env.GOOS = runtime.GOOS
		}
	}
	return ApplyUpdateWithOptions(context.Background(), dl, ApplyOptions{BinaryName: DefaultRepo})
}

// ApplyUpdateWithOptions installs dl according to its package format, install directory,
// and Linux/macOS privilege requirements, reusing github.com/scriptk1d/nothing/updater.
func ApplyUpdateWithOptions(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	if dl.Env.Method == InstallFlatpak || IsFlatpakBuild() {
		return ApplyResult{}, ErrFlatpakManagedUpdate
	}
	if !dl.SHA256Verified || strings.TrimSpace(dl.LocalPath) == "" {
		return ApplyResult{}, errors.New("refusing to apply unverified update package")
	}
	if _, err := os.Stat(dl.LocalPath); err != nil {
		return ApplyResult{}, fmt.Errorf("downloaded package missing: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(opts.BinaryName) == "" {
		opts.BinaryName = DefaultRepo
	}
	if opts.PrivilegedRunner == nil && (runtime.GOOS == "linux" || dl.Env.GOOS == "linux") {
		opts.PrivilegedRunner = DefaultLinuxPrivilegedRunner
	}

	switch dl.Format {
	case FormatDEB:
		return applyLinuxDEB(ctx, dl, opts)
	case FormatRPM:
		return applyLinuxRPM(ctx, dl, opts)
	case FormatMacAppZip:
		return applyMacAppZip(ctx, dl, opts)
	case FormatDMG:
		return applyMacDMG(dl)
	case FormatTarZst:
		return applyPortableTarZst(ctx, dl, opts)
	case FormatPortableTar, FormatStandaloneTar, FormatPortableZip, FormatAppImage:
		return applyPortableOrElevated(ctx, dl, opts)
	case FormatWinMSI:
		return applyWindowsMSI(dl, opts)
	default:
		if dl.Format == FormatWinSetup {
			if dir := ResolveEffectiveInstallDir(dl, opts); dir != "" {
				opts.TargetInstallDir = dir
			}
		}
		res, err := nupdater.ApplyUpdate(ctx, dl, opts)
		if err == nil {
			cleanupUpdateStage(dl.LocalPath)
		}
		return res, err
	}
}

func cleanupUpdateStage(localPath string) {
	dir := filepath.Dir(localPath)
	base := filepath.Base(dir)
	if strings.HasPrefix(base, "nothing-updater-") || strings.HasPrefix(base, "packvector-update-") {
		_ = os.RemoveAll(dir)
		return
	}
	_ = os.Remove(localPath)
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func applyLinuxDEB(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	if opts.PrivilegedRunner == nil {
		return ApplyResult{}, ErrElevationRequired
	}
	aptFlags := ""
	if opts.AllowDowngrade {
		aptFlags = " --allow-downgrades"
	}
	// Copy .deb out of the 0700 user temp dir so apt's _apt sandbox user can read it cleanly.
	script := fmt.Sprintf(
		`export DEBIAN_FRONTEND=noninteractive; `+
			`TMP_PKG=$(mktemp /tmp/packvector-pkg.XXXXXXXX.deb) && trap 'rm -f "$TMP_PKG"' EXIT && cp -f -- %s "$TMP_PKG" && chmod 0644 "$TMP_PKG" && `+
			`if command -v apt-get >/dev/null 2>&1; then apt-get install -y%s "$TMP_PKG"; `+
			`else dpkg -i "$TMP_PKG" || (apt-get install -f -y && dpkg -i "$TMP_PKG"); fi`,
		shellSingleQuote(dl.LocalPath), aptFlags,
	)
	out, err := opts.PrivilegedRunner(ctx, script, opts.SudoPassword)
	if err != nil {
		if errors.Is(err, ErrElevationRequired) || isElevationAuthFailure(out) {
			return ApplyResult{}, ErrElevationRequired
		}
		if msg := strings.TrimSpace(out); msg != "" {
			return ApplyResult{}, fmt.Errorf("DEB upgrade failed: %s (%w)", msg, err)
		}
		return ApplyResult{}, fmt.Errorf("DEB upgrade failed: %w", err)
	}
	cleanupUpdateStage(dl.LocalPath)
	return ApplyResult{
		RelaunchBin: resolveInstalledLinuxBinary(dl.Env.ExecutablePath),
		Summary:     "DEB package upgraded (" + filepath.Base(dl.LocalPath) + ")",
	}, nil
}

func applyLinuxRPM(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	if opts.PrivilegedRunner == nil {
		return ApplyResult{}, ErrElevationRequired
	}
	rpmFlags := "-Uvh --nosignature --replacepkgs"
	dnfCmd := `dnf install -y --nogpgcheck "$TMP_PKG"`
	zypperCmd := `zypper --non-interactive --no-gpg-checks install "$TMP_PKG"`
	yumCmd := `yum localinstall -y --nogpgcheck "$TMP_PKG"`
	if opts.AllowDowngrade {
		rpmFlags += " --oldpackage"
		dnfCmd = `dnf downgrade -y --nogpgcheck "$TMP_PKG" || dnf install -y --nogpgcheck "$TMP_PKG"`
		zypperCmd = `zypper --non-interactive --no-gpg-checks install --oldpackage "$TMP_PKG"`
		yumCmd = `yum downgrade -y --nogpgcheck "$TMP_PKG" || yum localinstall -y --nogpgcheck "$TMP_PKG"`
	}
	script := fmt.Sprintf(
		`TMP_PKG=$(mktemp /tmp/packvector-pkg.XXXXXXXX.rpm) && trap 'rm -f "$TMP_PKG"' EXIT && cp -f -- %s "$TMP_PKG" && chmod 0644 "$TMP_PKG" && `+
			`if ! rpm %s "$TMP_PKG"; then `+
			`if command -v dnf >/dev/null 2>&1; then %s; `+
			`elif command -v zypper >/dev/null 2>&1; then %s; `+
			`elif command -v yum >/dev/null 2>&1; then %s; `+
			`else exit 1; fi; fi`,
		shellSingleQuote(dl.LocalPath), rpmFlags, dnfCmd, zypperCmd, yumCmd,
	)
	out, err := opts.PrivilegedRunner(ctx, script, opts.SudoPassword)
	if err != nil {
		if errors.Is(err, ErrElevationRequired) || isElevationAuthFailure(out) {
			return ApplyResult{}, ErrElevationRequired
		}
		if msg := strings.TrimSpace(out); msg != "" {
			return ApplyResult{}, fmt.Errorf("RPM upgrade failed: %s (%w)", msg, err)
		}
		return ApplyResult{}, fmt.Errorf("RPM upgrade failed: %w", err)
	}
	cleanupUpdateStage(dl.LocalPath)
	return ApplyResult{
		RelaunchBin: resolveInstalledLinuxBinary(dl.Env.ExecutablePath),
		Summary:     "RPM package upgraded (" + filepath.Base(dl.LocalPath) + ")",
	}, nil
}

func resolveTargetGOOS(dl DownloadedUpdate) string {
	goos := strings.ToLower(strings.TrimSpace(dl.Env.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	return goos
}

func resolvePortableTargetExe(dl DownloadedUpdate, opts ApplyOptions) (targetDir string, targetExe string, wantBin string, err error) {
	origExe := CleanExecutablePath(dl.Env.ExecutablePath)
	if origExe == "" {
		if ex, eErr := os.Executable(); eErr == nil {
			origExe = CleanExecutablePath(ex)
		}
	}
	if origExe == "" {
		return "", "", "", errors.New("locate current executable")
	}
	targetGOOS := resolveTargetGOOS(dl)
	wantBin = expectedUpdateBinaryName(targetGOOS, origExe, origExe)
	if dl.Format == FormatAppImage && strings.TrimSpace(dl.Env.AppImagePath) != "" && strings.TrimSpace(opts.TargetInstallDir) == "" {
		targetExe = filepath.ToSlash(dl.Env.AppImagePath)
		return path.Dir(targetExe), targetExe, wantBin, nil
	}
	if targetGOOS != "windows" {
		posixExe := filepath.ToSlash(origExe)
		if dir := strings.TrimSpace(opts.TargetInstallDir); dir != "" {
			targetDir = path.Clean(filepath.ToSlash(dir))
			return targetDir, path.Join(targetDir, path.Base(posixExe)), wantBin, nil
		}
		return path.Dir(posixExe), posixExe, wantBin, nil
	}
	if dir := strings.TrimSpace(opts.TargetInstallDir); dir != "" {
		targetDir = filepath.Clean(dir)
		return targetDir, filepath.Join(targetDir, filepath.Base(origExe)), wantBin, nil
	}
	return filepath.Dir(origExe), origExe, wantBin, nil
}

func applyPortableOrElevated(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	targetDir, targetExe, wantBin, err := resolvePortableTargetExe(dl, opts)
	if err != nil {
		return ApplyResult{}, err
	}
	goos := resolveTargetGOOS(dl)
	// When target directory is writable (or on Windows), reuse nothing/updater directly!
	if goos == "windows" || isDirWritable(targetDir) {
		res, aErr := nupdater.ApplyUpdate(ctx, dl, opts)
		if aErr == nil {
			cleanupUpdateStage(dl.LocalPath)
		}
		return res, aErr
	}

	// Non-writable Linux/POSIX destination (e.g. /opt/packvector or /usr/local/bin):
	// extract binary in user staging dir first, then install atomically via sudo / pkexec!
	stagedFile, err := stageBinaryFromArchive(dl, wantBin)
	if err != nil {
		return ApplyResult{}, err
	}
	if err := privilegedInstallBinary(ctx, stagedFile, targetExe, opts); err != nil {
		return ApplyResult{}, err
	}
	cleanupUpdateStage(dl.LocalPath)
	return ApplyResult{
		RelaunchBin: targetExe,
		Summary:     fmt.Sprintf("Updated to v%s at %s", dl.Version, targetExe),
	}, nil
}

func applyPortableTarZst(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	targetDir, targetExe, wantBin, err := resolvePortableTargetExe(dl, opts)
	if err != nil {
		return ApplyResult{}, err
	}
	stageDir := filepath.Dir(dl.LocalPath)
	stagedNew := filepath.Join(stageDir, "extracted-"+wantBin)
	if err := extractBinaryFromArchive(dl.LocalPath, wantBin, stagedNew); err != nil {
		return ApplyResult{}, err
	}
	targetGOOS := resolveTargetGOOS(dl)
	if runtime.GOOS != "windows" {
		_ = os.Chmod(stagedNew, 0o755)
	}
	if targetGOOS == "windows" || isDirWritable(targetDir) {
		if err := atomicReplaceExecutable(stagedNew, targetExe); err != nil {
			return ApplyResult{}, err
		}
	} else {
		if err := privilegedInstallBinary(ctx, stagedNew, targetExe, opts); err != nil {
			return ApplyResult{}, err
		}
	}
	_ = os.RemoveAll(stageDir)
	return ApplyResult{
		RelaunchBin: targetExe,
		Summary:     fmt.Sprintf("Updated to v%s at %s", dl.Version, targetExe),
	}, nil
}

func stageBinaryFromArchive(dl DownloadedUpdate, wantBin string) (string, error) {
	stageDir := filepath.Dir(dl.LocalPath)
	stagedOut := filepath.Join(stageDir, "staged-"+filepath.Base(wantBin))
	if dl.Format == FormatAppImage {
		return dl.LocalPath, nil
	}
	if err := extractBinaryFromArchive(dl.LocalPath, wantBin, stagedOut); err != nil {
		return "", err
	}
	_ = os.Chmod(stagedOut, 0o755)
	return stagedOut, nil
}

func privilegedInstallBinary(ctx context.Context, stagedSrc, targetExe string, opts ApplyOptions) error {
	if opts.PrivilegedRunner == nil {
		return ErrElevationRequired
	}
	posixExe := filepath.ToSlash(targetExe)
	targetDir := path.Dir(posixExe)
	tmpDest := posixExe + ".new"
	script := fmt.Sprintf(
		`install -d -m 0755 %s && install -m 0755 %s %s && mv -f %s %s`,
		shellSingleQuote(targetDir),
		shellSingleQuote(stagedSrc),
		shellSingleQuote(tmpDest),
		shellSingleQuote(tmpDest),
		shellSingleQuote(posixExe),
	)
	out, err := opts.PrivilegedRunner(ctx, script, opts.SudoPassword)
	if err != nil {
		if errors.Is(err, ErrElevationRequired) || isElevationAuthFailure(out) {
			return ErrElevationRequired
		}
		if msg := strings.TrimSpace(out); msg != "" {
			return fmt.Errorf("privileged install to %s failed: %s (%w)", targetDir, msg, err)
		}
		return fmt.Errorf("privileged install to %s failed: %w", targetDir, err)
	}
	return nil
}

func atomicReplaceExecutable(srcBin, targetExe string) error {
	dir := filepath.Dir(targetExe)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	stagedNew := filepath.Join(dir, "."+filepath.Base(targetExe)+".new")
	in, err := os.Open(srcBin)
	if err != nil {
		return err
	}
	err = writeLimitedFile(stagedNew, in, 0o755)
	_ = in.Close()
	if err != nil {
		_ = os.Remove(stagedNew)
		return err
	}

	oldBackup := targetExe + ".old"
	_ = os.Remove(oldBackup)
	if _, statErr := os.Stat(targetExe); statErr == nil {
		if err := os.Rename(targetExe, oldBackup); err != nil {
			_ = os.Remove(stagedNew)
			return err
		}
	}
	if err := os.Rename(stagedNew, targetExe); err != nil {
		_ = os.Rename(oldBackup, targetExe)
		_ = os.Remove(stagedNew)
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Remove(oldBackup)
	}
	return nil
}

func applyMacAppZip(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	dittoBin, err := exec.LookPath("ditto")
	if err != nil {
		return ApplyResult{}, errors.New("macOS ditto utility unavailable")
	}
	extractDir, err := os.MkdirTemp(filepath.Dir(dl.LocalPath), "mac-app-*")
	if err != nil {
		return ApplyResult{}, err
	}
	defer os.RemoveAll(extractDir)

	cmd := exec.CommandContext(ctx, dittoBin, "-x", "-k", dl.LocalPath, extractDir)
	configureDetachedSession(cmd)
	if out, dErr := cmd.CombinedOutput(); dErr != nil {
		return ApplyResult{}, fmt.Errorf("ditto extract .app.zip: %s (%w)", strings.TrimSpace(string(out)), dErr)
	}

	stagedApp := filepath.Join(extractDir, "PackVector.app")
	if st, sErr := os.Stat(stagedApp); sErr != nil || !st.IsDir() {
		return ApplyResult{}, errors.New("extracted .app.zip did not contain PackVector.app")
	}
	if xattrBin, xErr := exec.LookPath("xattr"); xErr == nil {
		xCmd := exec.CommandContext(ctx, xattrBin, "-dr", "com.apple.quarantine", stagedApp)
		configureDetachedSession(xCmd)
		_ = xCmd.Run()
	}

	destApp := dl.Env.AppBundlePath
	if destApp == "" {
		destApp = "/Applications/PackVector.app"
	}
	bakApp := destApp + ".old"
	_ = os.RemoveAll(bakApp)
	if err := os.Rename(destApp, bakApp); err != nil && !os.IsNotExist(err) {
		return ApplyResult{}, err
	}
	if err := exec.CommandContext(ctx, dittoBin, stagedApp, destApp).Run(); err != nil {
		_ = os.Rename(bakApp, destApp)
		return ApplyResult{}, err
	}
	_ = os.RemoveAll(bakApp)
	_ = os.RemoveAll(filepath.Dir(dl.LocalPath))

	openBin := "/usr/bin/open"
	return ApplyResult{
		RelaunchBin:  openBin,
		RelaunchArgs: []string{"-n", destApp},
		Summary:      "Updated " + destApp,
	}, nil
}

func applyMacDMG(dl DownloadedUpdate) (ApplyResult, error) {
	if err := OpenBrowserURL(dl.LocalPath); err != nil {
		// Fall back to open directly for local DMG file paths.
		openCmd := exec.Command("/usr/bin/open", dl.LocalPath)
		configureDetachedSession(openCmd)
		if oErr := openCmd.Start(); oErr != nil {
			return ApplyResult{}, oErr
		}
	}
	return ApplyResult{
		ExternalAsync: true,
		Summary:       "Opened macOS disk image " + filepath.Base(dl.LocalPath),
	}, nil
}

func applyWindowsMSI(dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	args := []string{"/i", dl.LocalPath}
	if !opts.InteractiveSetup {
		args = append(args, "/passive", "/norestart")
	}
	if dir := ResolveEffectiveInstallDir(dl, opts); dir != "" {
		args = append(args, fmt.Sprintf(`INSTALLDIR=%s`, dir))
	}
	cmd := exec.Command("msiexec.exe", args...)
	configureDetachedSession(cmd)
	if err := cmd.Start(); err != nil {
		return ApplyResult{}, err
	}
	return ApplyResult{
		ExternalAsync: true,
		Summary:       "Windows MSI installer launched",
	}, nil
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

func isDirWritable(dir string) bool {
	clean := strings.TrimSpace(dir)
	if clean == "" {
		return false
	}
	f, err := os.CreateTemp(clean, ".packvector-write-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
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

// ParseSHA256SumsRaw exposes raw sha256 map lookup helper alongside ParseSHA256Sums.
func VerifyLocalFileAgainstSHA256(localPath string, manifestText string) (bool, error) {
	sums := nupdater.ParseSHA256Manifest(manifestText)
	expected, ok := sums[filepath.Base(localPath)]
	if !ok {
		return false, nil
	}
	f, err := os.Open(localPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	wantHex := strings.ToLower(strings.TrimSpace(expected))
	if len(gotHex) != len(wantHex) || subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return false, fmt.Errorf("updater: sha256 mismatch for %s", filepath.Base(localPath))
	}
	return true, nil
}

var _ = bytes.Compare
