// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// CanMutateInPlace reports whether the active root archive supports atomic in-place modifications
// (adding files, creating folders, deleting entries, renaming entries, or updating archive comments).
func (s *Session) CanMutateInPlace() (writable bool, formatID string, reason string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return false, "", "no archive is currently open"
	}
	if s.layers[0].DiskPath == "" {
		return false, s.layers[len(s.layers)-1].Reader.Caps().FormatID, "in-memory archive has no backing file on disk (use Convert / Encrypt to save to disk)"
	}
	for i, cur := range s.layers {
		caps := cur.Reader.Caps()
		hint := cur.Name
		if i == 0 {
			hint = cur.DiskPath
			if isPartitionedDiskImg(cur.DiskPath) {
				return false, caps.FormatID, "partitioned disk image cannot be modified in-place (use Convert / Encrypt to export)"
			}
		}
		ok, fid, why := checkLayerWritable(hint, caps, cur.Entries)
		if !ok {
			if i < len(s.layers)-1 {
				return false, s.layers[len(s.layers)-1].Reader.Caps().FormatID, fmt.Sprintf("ancestor %s layer (%s): %s", strings.ToUpper(fid), cur.Name, why)
			}
			return false, fid, why
		}
	}
	return true, s.layers[len(s.layers)-1].Reader.Caps().FormatID, ""
}

// AddMode controls how local files are merged into an existing archive during in-place editing.
type AddMode string

const (
	AddModeReplace AddMode = "replace"
	AddModeUpdate  AddMode = "update"
	AddModeFreshen AddMode = "freshen"
	AddModeSync    AddMode = "sync"
)

// NormalizeAddMode validates and normalizes a smart add/update mode name.
func NormalizeAddMode(raw string) (AddMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "replace":
		return AddModeReplace, nil
	case "update", "u":
		return AddModeUpdate, nil
	case "freshen", "f":
		return AddModeFreshen, nil
	case "sync", "s":
		return AddModeSync, nil
	default:
		return "", fmt.Errorf("unsupported add mode %q (expected replace, update, freshen, or sync)", raw)
	}
}

// AddOptions configures smart in-place adding, updating, freshening, or syncing of paths into the active archive.
type AddOptions struct {
	ArchiveDir      string
	Mode            AddMode
	IncludePatterns []string
	ExcludePatterns []string
	Password        vfs.PasswordProvider
	OnProgress      LoadProgressFunc
}

// AddResult summarizes how many archive entries were added, updated, skipped as fresh, or pruned during sync.
type AddResult struct {
	Added   int
	Updated int
	Skipped int
	Removed int
}

// AddPathsToActive appends or replaces local files/directories inside archiveDir of the open writable archive.
func (s *Session) AddPathsToActive(
	ctx context.Context,
	archiveDir string,
	diskPaths []string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	res, err := s.AddPathsWithOptions(ctx, diskPaths, AddOptions{
		ArchiveDir: archiveDir,
		Mode:       AddModeReplace,
		Password:   pwd,
		OnProgress: onProg,
	})
	if err != nil {
		return 0, err
	}
	return res.Added + res.Updated, nil
}

// AddPathsWithOptions merges local files/directories into the open writable archive according to opts.Mode
// (replace, update, freshen, or sync) while respecting include/exclude globs and preserving untouched entries.
func (s *Session) AddPathsWithOptions(
	ctx context.Context,
	diskPaths []string,
	opts AddOptions,
) (AddResult, error) {
	var res AddResult
	if len(diskPaths) == 0 {
		return res, fmt.Errorf("no source files selected")
	}
	mode, err := NormalizeAddMode(string(opts.Mode))
	if err != nil {
		return res, err
	}
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return res, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	cleanDir := strings.Trim(strings.ReplaceAll(strings.TrimSpace(opts.ArchiveDir), "\\", "/"), "/")
	if cleanDir == ".." || strings.Contains(cleanDir, "/..") || strings.HasPrefix(cleanDir, "../") {
		return res, fmt.Errorf("invalid target folder %q", opts.ArchiveDir)
	}

	rawItems, _, err := collectPackItemsWithPrefix(diskPaths, cleanDir)
	if err != nil {
		return res, err
	}
	items := make([]sourceFileItem, 0, len(rawItems))
	for _, it := range rawItems {
		if len(opts.IncludePatterns) > 0 || len(opts.ExcludePatterns) > 0 {
			if !MatchesPathFilters(it.hdr.Path, opts.IncludePatterns, opts.ExcludePatterns) {
				continue
			}
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		return res, fmt.Errorf("no regular files or folders matched selection")
	}

	s.mu.RLock()
	existingMap := make(map[string]vfs.Entry)
	if len(s.layers) > 0 {
		topEntries := s.layers[len(s.layers)-1].Entries
		existingMap = make(map[string]vfs.Entry, len(topEntries))
		for i := range topEntries {
			e := topEntries[i]
			cp := strings.Trim(strings.ReplaceAll(e.Path, "\\", "/"), "/")
			if cp != "" {
				existingMap[cp] = e
			}
		}
	}
	s.mu.RUnlock()

	seenSourcePaths := make(map[string]bool, len(items))
	selectedItems := make([]sourceFileItem, 0, len(items))
	replaceSet := make(map[string]bool, len(items))
	var addBytes int64

	for _, it := range items {
		cp := strings.Trim(strings.ReplaceAll(it.hdr.Path, "\\", "/"), "/")
		if cp == "" {
			continue
		}
		seenSourcePaths[cp] = true

		existing, exists := existingMap[cp]
		if it.hdr.Mode.IsDir() {
			if mode == AddModeFreshen {
				continue
			}
			if !exists {
				selectedItems = append(selectedItems, it)
			}
			continue
		}

		if !exists {
			if mode == AddModeFreshen {
				res.Skipped++
				continue
			}
			selectedItems = append(selectedItems, it)
			replaceSet[cp] = true
			res.Added++
			if it.hdr.UncompressedSize > 0 {
				addBytes += it.hdr.UncompressedSize
			}
			continue
		}

		if mode == AddModeReplace {
			selectedItems = append(selectedItems, it)
			replaceSet[cp] = true
			res.Updated++
			if it.hdr.UncompressedSize > 0 {
				addBytes += it.hdr.UncompressedSize
			}
			continue
		}

		if sourceItemNeedsUpdate(&existing, &it.hdr) {
			selectedItems = append(selectedItems, it)
			replaceSet[cp] = true
			res.Updated++
			if it.hdr.UncompressedSize > 0 {
				addBytes += it.hdr.UncompressedSize
			}
		} else {
			res.Skipped++
		}
	}

	pruneSet := make(map[string]bool)
	if mode == AddModeSync {
		for cp := range existingMap {
			if seenSourcePaths[cp] {
				continue
			}
			if cleanDir != "" && !strings.HasPrefix(cp, cleanDir+"/") {
				continue
			}
			if len(opts.IncludePatterns) > 0 || len(opts.ExcludePatterns) > 0 {
				if !MatchesPathFilters(cp, opts.IncludePatterns, opts.ExcludePatterns) {
					continue
				}
			}
			pruneSet[cp] = true
			res.Removed++
		}
	}

	if len(selectedItems) == 0 && len(pruneSet) == 0 {
		return res, nil
	}

	err = s.rewriteActiveInPlace(ctx, opts.Password, opts.OnProgress, addBytes, nil, func(e *vfs.Entry) (keep bool, newHdr vfs.EntryHeader) {
		cleanP := strings.Trim(strings.ReplaceAll(e.Path, "\\", "/"), "/")
		if replaceSet[cleanP] || pruneSet[cleanP] {
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, selectedItems, nil)
	if err != nil {
		return AddResult{}, err
	}
	return res, nil
}

func sourceItemNeedsUpdate(existing *vfs.Entry, src *vfs.EntryHeader) bool {
	if existing.IsSymlink() != (src.Mode&fs.ModeSymlink != 0) {
		return true
	}
	if existing.IsSymlink() {
		return existing.LinkTarget != src.LinkTarget
	}
	if existing.IsDir() != src.Mode.IsDir() {
		return true
	}
	if existing.UncompressedSize != src.UncompressedSize {
		// If source timestamp is within 2s (FAT/DOS resolution) or newer, treat differing size as updated.
		if existing.ModTime.IsZero() || src.ModTime.IsZero() || existing.ModTime.Sub(src.ModTime) <= 2*time.Second {
			return true
		}
	}
	if existing.ModTime.IsZero() && !src.ModTime.IsZero() {
		return true
	}
	if !src.ModTime.IsZero() && !existing.ModTime.IsZero() {
		return src.ModTime.Sub(existing.ModTime) > 2*time.Second
	}
	return false
}

// CreateFolderInActive creates a new directory entry inside the active writable archive.
func (s *Session) CreateFolderInActive(
	ctx context.Context,
	folderPath string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	cleanFolder := strings.Trim(strings.ReplaceAll(strings.TrimSpace(folderPath), "\\", "/"), "/")
	if cleanFolder == "" || strings.Contains(cleanFolder, "..") || strings.ContainsRune(cleanFolder, 0) {
		return fmt.Errorf("invalid folder name")
	}
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	s.mu.RLock()
	if len(s.layers) > 0 {
		for i := range s.layers[len(s.layers)-1].Entries {
			e := &s.layers[len(s.layers)-1].Entries[i]
			cp := strings.Trim(e.Path, "/")
			if cp == cleanFolder {
				if e.IsDir() {
					s.mu.RUnlock()
					return nil
				}
				s.mu.RUnlock()
				return fmt.Errorf("a non-directory entry %q already exists at that path", cleanFolder)
			}
			if !e.IsDir() && strings.HasPrefix(cleanFolder, cp+"/") {
				s.mu.RUnlock()
				return fmt.Errorf("ancestor %q is an existing file", cp)
			}
		}
	}
	s.mu.RUnlock()

	extra := []sourceFileItem{{
		hdr: vfs.EntryHeader{
			Path:    cleanFolder + "/",
			ModTime: time.Now(),
			Mode:    fs.ModeDir | 0o755,
		},
	}}
	return s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		if strings.Trim(e.Path, "/") == cleanFolder {
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, extra, nil)
}

// DeletePathsFromActive removes matching file paths and/or directory subtrees from the active writable archive.
func (s *Session) DeletePathsFromActive(
	ctx context.Context,
	targetPaths []string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	var prefixes []string
	for _, raw := range targetPaths {
		clean := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if clean != "" {
			prefixes = append(prefixes, clean)
		}
	}
	if len(prefixes) == 0 {
		return 0, fmt.Errorf("no entries selected for deletion")
	}

	removed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		cleanP := strings.Trim(e.Path, "/")
		for _, pre := range prefixes {
			if cleanP == pre || strings.HasPrefix(cleanP, pre+"/") {
				removed++
				return false, vfs.EntryHeader{}
			}
		}
		return true, entryToHeader(e)
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// RenamePathInActive renames a file or directory (including all nested descendants) inside the active writable archive.
func (s *Session) RenamePathInActive(
	ctx context.Context,
	oldPath string,
	newBaseName string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	cleanOld := strings.Trim(strings.ReplaceAll(strings.TrimSpace(oldPath), "\\", "/"), "/")
	cleanNewBase := strings.Trim(strings.ReplaceAll(strings.TrimSpace(newBaseName), "\\", "/"), "/")
	if cleanOld == "" || cleanNewBase == "" || strings.Contains(cleanNewBase, "/") || cleanNewBase == "." || cleanNewBase == ".." || strings.ContainsRune(cleanNewBase, 0) {
		return 0, fmt.Errorf("new name must be a valid single filename or folder name without '/'")
	}

	parent := path.Dir(cleanOld)
	newFull := cleanNewBase
	if parent != "." && parent != "" {
		newFull = parent + "/" + cleanNewBase
	}
	if newFull == cleanOld {
		return 0, nil
	}

	s.mu.RLock()
	if len(s.layers) > 0 {
		for i := range s.layers[len(s.layers)-1].Entries {
			e := &s.layers[len(s.layers)-1].Entries[i]
			cp := strings.Trim(e.Path, "/")
			if cp == "" || cp == cleanOld || strings.HasPrefix(cp, cleanOld+"/") {
				continue
			}
			if cp == newFull || strings.HasPrefix(cp, newFull+"/") || (!e.IsDir() && strings.HasPrefix(newFull, cp+"/")) {
				s.mu.RUnlock()
				return 0, fmt.Errorf("target path %q collides with existing entry %q", newFull, cp)
			}
		}
	}
	s.mu.RUnlock()

	renamed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		hdr := entryToHeader(e)
		cleanP := strings.Trim(e.Path, "/")
		switch {
		case cleanP == cleanOld:
			renamed++
			if e.IsDir() {
				hdr.Path = newFull + "/"
			} else {
				hdr.Path = newFull
			}
		case strings.HasPrefix(cleanP, cleanOld+"/"):
			renamed++
			suffix := strings.TrimPrefix(cleanP, cleanOld)
			if e.IsDir() {
				hdr.Path = newFull + suffix + "/"
			} else {
				hdr.Path = newFull + suffix
			}
		}
		return true, hdr
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return renamed, nil
}

// SetActiveComment updates the archive-level comment on a writable archive (e.g. .zip) atomically.
func (s *Session) SetActiveComment(
	ctx context.Context,
	comment string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return fmt.Errorf("archive comment cannot be modified in-place: %s", reason)
	}
	return s.rewriteActiveInPlace(ctx, pwd, onProg, 0, &comment, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		return true, entryToHeader(e)
	}, nil, nil)
}

// UpdateEntryBytesInActive atomically replaces the payload bytes of an existing regular file entry
// in the active writable archive while preserving its POSIX mode/metadata and raw-copying all other entries.
func (s *Session) UpdateEntryBytesInActive(
	ctx context.Context,
	entryPath string,
	newBytes []byte,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return fmt.Errorf("archive cannot be edited in-place: %s", reason)
	}
	cleanTarget := strings.Trim(strings.ReplaceAll(strings.TrimSpace(entryPath), "\\", "/"), "/")
	if cleanTarget == "" {
		return fmt.Errorf("invalid target entry path")
	}

	s.mu.RLock()
	var origEntry vfs.Entry
	found := false
	if len(s.layers) > 0 {
		cur := s.layers[len(s.layers)-1]
		for i := range cur.Entries {
			if strings.Trim(cur.Entries[i].Path, "/") == cleanTarget {
				origEntry = cur.Entries[i]
				found = true
				break
			}
		}
	}
	s.mu.RUnlock()
	if !found {
		return fmt.Errorf("entry %q not found in active archive", cleanTarget)
	}
	if origEntry.IsDir() || origEntry.IsSymlink() {
		return fmt.Errorf("cannot edit non-regular entry %q", cleanTarget)
	}

	payloadCopy := bytes.Clone(newBytes)
	mode := origEntry.Mode
	if mode == 0 || !mode.IsRegular() {
		mode = 0o644
	}
	newHdr := vfs.EntryHeader{
		Path:             cleanTarget,
		UncompressedSize: int64(len(payloadCopy)),
		ModTime:          time.Now(),
		Mode:             mode,
		UID:              origEntry.UID,
		GID:              origEntry.GID,
		Xattrs:           origEntry.Xattrs,
	}

	extra := []sourceFileItem{{
		hasMem:  true,
		memData: payloadCopy,
		hdr:     newHdr,
	}}
	return s.rewriteActiveInPlace(ctx, pwd, onProg, int64(len(payloadCopy)), nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		if strings.Trim(e.Path, "/") == cleanTarget {
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, extra, nil)
}

// MovePathsInActive moves one or more files/folders into targetDir inside the active writable archive.
func (s *Session) MovePathsInActive(
	ctx context.Context,
	sourcePaths []string,
	targetDir string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	cleanTarget := strings.Trim(strings.ReplaceAll(strings.TrimSpace(targetDir), "\\", "/"), "/")
	if strings.Contains(cleanTarget, "..") || strings.ContainsRune(cleanTarget, 0) {
		return 0, fmt.Errorf("invalid destination folder path %q", targetDir)
	}

	type moveMapping struct {
		oldPrefix string
		newPrefix string
	}
	var mappings []moveMapping
	seenOld := make(map[string]bool)
	for _, raw := range sourcePaths {
		cp := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if cp == "" || seenOld[cp] {
			continue
		}
		seenOld[cp] = true
		base := path.Base(cp)
		dst := base
		if cleanTarget != "" {
			dst = cleanTarget + "/" + base
		}
		if dst == cp {
			continue
		}
		if strings.HasPrefix(dst, cp+"/") {
			return 0, fmt.Errorf("cannot move folder %q into itself (%q)", cp, dst)
		}
		mappings = append(mappings, moveMapping{oldPrefix: cp, newPrefix: dst})
	}
	if len(mappings) == 0 {
		return 0, nil
	}

	// Verify target paths do not collide with unmoved entries.
	s.mu.RLock()
	if len(s.layers) > 0 {
		topEntries := s.layers[len(s.layers)-1].Entries
		for i := range topEntries {
			cp := strings.Trim(topEntries[i].Path, "/")
			if cp == "" {
				continue
			}
			isMovedSource := false
			for _, m := range mappings {
				if cp == m.oldPrefix || strings.HasPrefix(cp, m.oldPrefix+"/") {
					isMovedSource = true
					break
				}
			}
			if isMovedSource {
				continue
			}
			for _, m := range mappings {
				if cp == m.newPrefix || strings.HasPrefix(cp, m.newPrefix+"/") {
					s.mu.RUnlock()
					return 0, fmt.Errorf("destination %q collides with existing entry %q", m.newPrefix, cp)
				}
			}
		}
	}
	s.mu.RUnlock()

	moved := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		hdr := entryToHeader(e)
		cp := strings.Trim(e.Path, "/")
		for _, m := range mappings {
			switch {
			case cp == m.oldPrefix:
				moved++
				if e.IsDir() {
					hdr.Path = m.newPrefix + "/"
				} else {
					hdr.Path = m.newPrefix
				}
				return true, hdr
			case strings.HasPrefix(cp, m.oldPrefix+"/"):
				moved++
				suffix := strings.TrimPrefix(cp, m.oldPrefix)
				if e.IsDir() {
					hdr.Path = m.newPrefix + suffix + "/"
				} else {
					hdr.Path = m.newPrefix + suffix
				}
				return true, hdr
			}
		}
		return true, hdr
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return moved, nil
}

// ChmodPathsInActive updates POSIX permission bits on matching entries inside the active writable archive.
func (s *Session) ChmodPathsInActive(
	ctx context.Context,
	targetPaths []string,
	perm fs.FileMode,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	targetSet := make(map[string]bool, len(targetPaths))
	for _, raw := range targetPaths {
		cp := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if cp != "" {
			targetSet[cp] = true
		}
	}
	if len(targetSet) == 0 {
		return 0, fmt.Errorf("no entries specified for chmod")
	}
	cleanPerm := perm.Perm()
	changed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		hdr := entryToHeader(e)
		cp := strings.Trim(e.Path, "/")
		if targetSet[cp] {
			hdr.Mode = (hdr.Mode &^ fs.ModePerm) | cleanPerm
			changed++
		}
		return true, hdr
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// CleanOSJunkInActive removes OS metadata junk files (.DS_Store, __MACOSX/**, ._*, Thumbs.db, desktop.ini,
// .Spotlight-V100/**, .Trashes/**, .fseventsd/**) from the active writable archive.
func (s *Session) CleanOSJunkInActive(
	ctx context.Context,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	removed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		if isOSMetadataJunkPath(e.Path) {
			removed++
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return removed, nil
}

func isOSMetadataJunkPath(entryPath string) bool {
	norm := strings.Trim(strings.ReplaceAll(entryPath, "\\", "/"), "/")
	if norm == "" {
		return false
	}
	segs := strings.Split(norm, "/")
	base := segs[len(segs)-1]
	lowerBase := strings.ToLower(base)
	for _, seg := range segs {
		switch seg {
		case "__MACOSX", ".Spotlight-V100", ".Trashes", ".fseventsd", ".TemporaryItems":
			return true
		}
	}
	if strings.HasPrefix(base, "._") && len(base) > 2 {
		return true
	}
	switch lowerBase {
	case ".ds_store", "thumbs.db", "ehthumbs.db", "desktop.ini":
		return true
	}
	return false
}
