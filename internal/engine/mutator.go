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

// AddPathsToActive appends or replaces local files/directories inside archiveDir of the open writable archive.
func (s *Session) AddPathsToActive(
	ctx context.Context,
	archiveDir string,
	diskPaths []string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	if len(diskPaths) == 0 {
		return 0, fmt.Errorf("no source files selected")
	}
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	items, addBytes, err := collectPackItemsWithPrefix(diskPaths, archiveDir)
	if err != nil {
		return 0, err
	}
	if len(items) == 0 {
		return 0, fmt.Errorf("no regular files or folders found in selection")
	}

	replaceSet := make(map[string]bool, len(items))
	for _, it := range items {
		replaceSet[strings.Trim(it.hdr.Path, "/")] = true
	}

	err = s.rewriteActiveInPlace(ctx, pwd, onProg, addBytes, nil, func(e *vfs.Entry) (keep bool, newHdr vfs.EntryHeader) {
		cleanP := strings.Trim(e.Path, "/")
		if replaceSet[cleanP] {
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, items, nil)
	if err != nil {
		return 0, err
	}
	return len(items), nil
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
