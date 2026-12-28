// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

var (
	ErrPathTraversal = errors.New("security: path escapes extraction root")
	ErrSymlinkEscape = errors.New("security: link target escapes extraction root")
	ErrBombRatio     = errors.New("security: decompression expansion ratio limit exceeded")
	ErrBombQuota     = errors.New("security: total extracted bytes quota exceeded")
)

// SanitizeRelPath normalizes an archive member path into a root-confined slash-separated relative path.
func SanitizeRelPath(raw string) (string, error) {
	if strings.IndexByte(raw, 0) >= 0 {
		return "", fmt.Errorf("%w: NUL byte in path", ErrPathTraversal)
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	if len(norm) >= 2 && norm[1] == ':' && ((norm[0] >= 'a' && norm[0] <= 'z') || (norm[0] >= 'A' && norm[0] <= 'Z')) {
		return "", fmt.Errorf("%w: drive-prefixed path %q", ErrPathTraversal, raw)
	}
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrPathTraversal, raw)
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: dot-dot segment in %q", ErrPathTraversal, raw)
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: %q", ErrPathTraversal, raw)
	}
	return cleaned, nil
}

// ValidateLinkTarget verifies that a symbolic or hard link target remains strictly inside the extraction root.
func ValidateLinkTarget(entryRelPath, target string, isHardlink bool) (string, error) {
	if strings.IndexByte(target, 0) >= 0 {
		return "", ErrSymlinkEscape
	}
	normTarget := strings.ReplaceAll(target, "\\", "/")
	if isHardlink {
		cleanTarget, err := SanitizeRelPath(strings.TrimLeft(normTarget, "/"))
		if err != nil || cleanTarget == "" {
			return "", fmt.Errorf("%w: hardlink %q -> %q", ErrSymlinkEscape, entryRelPath, target)
		}
		return cleanTarget, nil
	}
	if strings.HasPrefix(normTarget, "/") || (len(normTarget) >= 2 && normTarget[1] == ':') {
		return "", fmt.Errorf("%w: absolute symlink %q -> %q", ErrSymlinkEscape, entryRelPath, target)
	}
	resolved := path.Clean(path.Join(path.Dir(entryRelPath), normTarget))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return "", fmt.Errorf("%w: relative symlink escape %q -> %q", ErrSymlinkEscape, entryRelPath, target)
	}
	return normTarget, nil
}

// SmartRootPlan holds the target extraction directory chosen by anti-scatter analysis.
type SmartRootPlan struct {
	FinalDestDir  string
	WrappedInSub  bool
	SingleTopName string
}

// PlanSmartRoot inspects top-level archive entries to wrap scattered multi-file roots in a clean subfolder
// while avoiding double-nesting when the archive already carries a single root directory.
func PlanSmartRoot(baseDestDir, archiveName string, entries []vfs.Entry) (SmartRootPlan, error) {
	var (
		firstTop    string
		multipleTop bool
		topIsDir    bool
		validCount  int
	)
	for i := range entries {
		raw := strings.TrimLeft(strings.ReplaceAll(entries[i].Path, "\\", "/"), "/")
		clean, err := SanitizeRelPath(raw)
		if err != nil || clean == "" {
			continue
		}
		validCount++
		slashIdx := strings.IndexByte(clean, '/')
		top := clean
		hasChildren := slashIdx >= 0
		if hasChildren {
			top = clean[:slashIdx]
		}
		if firstTop == "" {
			firstTop = top
			topIsDir = hasChildren || entries[i].Mode.IsDir()
		} else if top != firstTop {
			multipleTop = true
			break
		} else if hasChildren || entries[i].Mode.IsDir() {
			topIsDir = true
		}
	}

	if !multipleTop && (topIsDir || validCount <= 1) {
		return SmartRootPlan{
			FinalDestDir:  baseDestDir,
			WrappedInSub:  false,
			SingleTopName: firstTop,
		}, nil
	}

	return SmartRootPlan{
		FinalDestDir: ChooseSmartRootSubdir(baseDestDir, archiveName),
		WrappedInSub: true,
	}, nil
}

// ChooseSmartRootSubdir derives a collision-safe destination subfolder under baseDestDir
// from the stripped archive stem.
func ChooseSmartRootSubdir(baseDestDir, archiveName string) string {
	stem := StripArchiveExtensions(filepath.Base(archiveName))
	candidate := filepath.Join(baseDestDir, stem)
	for seq := 2; seq < 1000; seq++ {
		info, err := os.Lstat(candidate)
		if errors.Is(err, fs.ErrNotExist) || (err == nil && info.IsDir()) {
			break
		}
		candidate = filepath.Join(baseDestDir, fmt.Sprintf("%s-%d", stem, seq))
	}
	return candidate
}

// StripArchiveExtensions removes single or compound archive extensions to derive a clean folder stem.
func StripArchiveExtensions(name string) string {
	lower := strings.ToLower(name)
	for _, compound := range []string{
		".tar.zst", ".tar.zstd", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.lz4", ".tar.br", ".tar.s2",
		".cpio.zst", ".cpio.gz", ".cpio.xz",
		".7z.001", ".zip.001", ".part01.rar", ".part1.rar",
	} {
		if strings.HasSuffix(lower, compound) && len(name) > len(compound) {
			return name[:len(name)-len(compound)]
		}
	}
	ext := filepath.Ext(name)
	if len(ext) > 0 && len(name) > len(ext) {
		return name[:len(name)-len(ext)]
	}
	return name + "_extracted"
}
