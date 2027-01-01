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

const (
	maxRelPathDepth = 128
	maxRelPathBytes = 4096
)

var windowsReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"CONIN$": true, "CONOUT$": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"COM\u00b9": true, "COM\u00b2": true, "COM\u00b3": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	"LPT\u00b9": true, "LPT\u00b2": true, "LPT\u00b3": true,
}

func isWindowsReservedSegment(seg string) bool {
	if seg == "" {
		return false
	}
	base := seg
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	base = strings.TrimRight(base, " ")
	if len(base) < 3 || len(base) > 7 {
		return false
	}
	switch base[0] {
	case 'c', 'C', 'p', 'P', 'a', 'A', 'n', 'N', 'l', 'L':
	default:
		return false
	}
	return windowsReservedNames[strings.ToUpper(base)]
}

func hasDangerousPathChars(s string) (string, bool) {
	// Zero-allocation ASCII fast path: skip UTF-8 rune decoding when all bytes are printable ASCII [0x20..0x7E].
	allPrintable := true
	for i := 0; i < len(s); i++ {
		if s[i]-0x20 > 0x5e {
			allPrintable = false
			break
		}
	}
	if allPrintable {
		return "", false
	}
	for idx, r := range s {
		if r == 0 {
			return "NUL byte", true
		}
		if r < 0x20 || r == 0x7f {
			return "ASCII control character", true
		}
		if r >= 0x80 && r <= 0x9f {
			return "Unicode C1 control character", true
		}
		// Reject Unicode BiDi override/isolate/directional marks (Trojan Source / RLO filename spoofing).
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			return "Unicode BiDi override character", true
		}
		// Reject zero-width spoofing codepoints and non-initial BOM.
		if (r >= 0x200b && r <= 0x200d) || r == 0x2060 {
			return "Unicode zero-width character", true
		}
		if r == 0xfeff && idx > 0 {
			return "Unicode non-initial BOM character", true
		}
	}
	return "", false
}

// SanitizeRelPath normalizes an archive member path into a root-confined slash-separated relative path.
// It rejects NUL/control/BiDi characters, absolute/UNC/drive paths, NTFS ADS colons, dot-dot traversal,
// Windows reserved DOS device names, trailing-dot/space Windows spoofing segments, and excessive depth.
func SanitizeRelPath(raw string) (string, error) {
	if len(raw) > maxRelPathBytes {
		return "", fmt.Errorf("%w: path length %d exceeds limit", ErrPathTraversal, len(raw))
	}
	if reason, bad := hasDangerousPathChars(raw); bad {
		return "", fmt.Errorf("%w: %s in path", ErrPathTraversal, reason)
	}
	norm := raw
	if strings.IndexByte(raw, '\\') >= 0 {
		norm = strings.ReplaceAll(raw, "\\", "/")
	}
	if len(norm) >= 2 && norm[1] == ':' && ((norm[0] >= 'a' && norm[0] <= 'z') || (norm[0] >= 'A' && norm[0] <= 'Z')) {
		return "", fmt.Errorf("%w: drive-prefixed path %q", ErrPathTraversal, raw)
	}
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrPathTraversal, raw)
	}
	if strings.IndexByte(norm, ':') >= 0 {
		return "", fmt.Errorf("%w: colon / NTFS ADS stream in path %q", ErrPathTraversal, raw)
	}

	depth := 0
	needsClean := false
	rest := norm
	for {
		var seg string
		idx := strings.IndexByte(rest, '/')
		if idx < 0 {
			seg = rest
		} else {
			seg = rest[:idx]
		}
		if seg == "" || seg == "." {
			needsClean = true
		} else {
			if seg == ".." {
				return "", fmt.Errorf("%w: dot-dot segment in %q", ErrPathTraversal, raw)
			}
			if isWindowsReservedSegment(seg) {
				return "", fmt.Errorf("%w: reserved device name %q in %q", ErrPathTraversal, seg, raw)
			}
			// Reject trailing dots or spaces (Windows silently strips them, enabling extension/file spoofing).
			if seg[len(seg)-1] == '.' || seg[len(seg)-1] == ' ' {
				return "", fmt.Errorf("%w: trailing dot or space in segment %q", ErrPathTraversal, seg)
			}
			depth++
			if depth > maxRelPathDepth {
				return "", fmt.Errorf("%w: path depth %d exceeds limit %d", ErrPathTraversal, depth, maxRelPathDepth)
			}
		}
		if idx < 0 {
			break
		}
		rest = rest[idx+1:]
	}
	cleaned := norm
	if needsClean {
		cleaned = path.Clean(norm)
	}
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
	if target == "" {
		return "", fmt.Errorf("%w: empty link target for %q", ErrSymlinkEscape, entryRelPath)
	}
	if len(target) > maxRelPathBytes {
		return "", fmt.Errorf("%w: link target length %d exceeds limit", ErrSymlinkEscape, len(target))
	}
	if reason, bad := hasDangerousPathChars(target); bad {
		return "", fmt.Errorf("%w: %s in link target", ErrSymlinkEscape, reason)
	}
	normTarget := strings.ReplaceAll(target, "\\", "/")
	if strings.HasPrefix(normTarget, "/") || strings.ContainsRune(normTarget, ':') {
		return "", fmt.Errorf("%w: absolute or drive/ADS link target %q -> %q", ErrSymlinkEscape, entryRelPath, target)
	}
	if isHardlink {
		cleanTarget, err := SanitizeRelPath(normTarget)
		if err != nil || cleanTarget == "" {
			return "", fmt.Errorf("%w: hardlink %q -> %q", ErrSymlinkEscape, entryRelPath, target)
		}
		return cleanTarget, nil
	}
	// Validate each segment of a relative symlink target (allowing safe internal ".." only if resolved path stays inside root).
	depth := 0
	for _, seg := range strings.Split(normTarget, "/") {
		if seg == "" || seg == "." {
			continue
		}
		depth++
		if depth > maxRelPathDepth {
			return "", fmt.Errorf("%w: symlink target depth %d exceeds limit %d", ErrSymlinkEscape, depth, maxRelPathDepth)
		}
		if seg == ".." {
			continue
		}
		if isWindowsReservedSegment(seg) {
			return "", fmt.Errorf("%w: reserved device name in symlink %q -> %q", ErrSymlinkEscape, entryRelPath, target)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", fmt.Errorf("%w: trailing dot or space in symlink target segment %q", ErrSymlinkEscape, seg)
		}
	}
	cleanEntry, err := SanitizeRelPath(entryRelPath)
	if err != nil {
		return "", fmt.Errorf("%w: invalid link path %q", ErrSymlinkEscape, entryRelPath)
	}
	resolved := path.Clean(path.Join(path.Dir(cleanEntry), normTarget))
	if len(resolved) > maxRelPathBytes {
		return "", fmt.Errorf("%w: resolved symlink target length %d exceeds limit", ErrSymlinkEscape, len(resolved))
	}
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return "", fmt.Errorf("%w: relative symlink escape %q -> %q", ErrSymlinkEscape, entryRelPath, target)
	}
	return normTarget, nil
}

// ValidateSymlinkChain resolves a symlink target iteratively against all known archive symlinks
// (matched both exact and case-insensitively for macOS/Windows safety) to defeat multi-step
// chained symlink escapes (e.g. CVE-2025-4517 / CVE-2025-11001: link1 -> ../.., link2 -> a/b/link1/../../etc/passwd)
// as well as cyclic symlink loops.
func ValidateSymlinkChain(entryRelPath, target string, allSymlinks map[string]string) (string, error) {
	normTarget, err := ValidateLinkTarget(entryRelPath, target, false)
	if err != nil {
		return "", err
	}
	if len(allSymlinks) == 0 {
		return path.Clean(path.Join(path.Dir(entryRelPath), normTarget)), nil
	}

	lowerMap := make(map[string]string, len(allSymlinks))
	for k, v := range allSymlinks {
		lowerMap[strings.ToLower(k)] = v
	}

	const maxExpansions = 40
	var stack []string
	startDir := path.Dir(entryRelPath)
	if startDir != "." && startDir != "" {
		stack = strings.Split(startDir, "/")
	}

	// Work queue of remaining path segments to walk.
	queue := strings.Split(normTarget, "/")
	expansions := 0

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return "", fmt.Errorf("%w: chained symlink %q -> %q escapes root", ErrSymlinkEscape, entryRelPath, target)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, seg)
		curPath := strings.Join(stack, "/")
		if linkTgt, ok := lowerMap[strings.ToLower(curPath)]; ok {
			expansions++
			if expansions > maxExpansions {
				return "", fmt.Errorf("%w: symlink cycle or excessive chain depth at %q", ErrSymlinkEscape, curPath)
			}
			// Pop the symlink segment itself so its target resolves relative to its parent directory.
			stack = stack[:len(stack)-1]
			normSub := strings.ReplaceAll(linkTgt, "\\", "/")
			if strings.HasPrefix(normSub, "/") || strings.ContainsRune(normSub, ':') {
				return "", fmt.Errorf("%w: chained symlink %q hits absolute target %q", ErrSymlinkEscape, entryRelPath, linkTgt)
			}
			subParts := strings.Split(normSub, "/")
			queue = append(subParts, queue...)
		}
	}

	if len(stack) == 0 {
		return ".", nil
	}
	return strings.Join(stack, "/"), nil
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
	if cleanStem, err := SanitizeRelPath(stem); err != nil || cleanStem == "" || strings.Contains(cleanStem, "/") {
		stem = "archive_extracted"
	} else {
		stem = cleanStem
	}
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
		".tar.zst", ".tar.zstd", ".tar.gz", ".tar.xz", ".tar.lz", ".tar.bz2", ".tar.lz4", ".tar.br", ".tar.s2", ".tar.lzma", ".tar.z",
		".cpio.zst", ".cpio.gz", ".cpio.xz", ".cpio.lz", ".cpio.bz2", ".cpio.lz4", ".cpio.lzma", ".cpio.br", ".cpio.s2", ".cpio.z",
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
