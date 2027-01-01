// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type dragTarget struct {
	IsDir    bool
	FullPath string
	EntryID  vfs.EntryID
	HasID    bool
	RawSize  int64
}

func normalizeDragRelPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.Trim(p, "/")
	if p == "" || p == "." || p == ".." {
		return ""
	}
	return p
}

func sanitizeDragBaseName(name string, isDir bool) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.ReplaceAll(name, "\\", "_")
	name = strings.ReplaceAll(name, "\x00", "")
	if name == "" || name == "." || name == ".." {
		if isDir {
			return "folder"
		}
		return "entry.bin"
	}
	return name
}

func allocateUniqueDragName(used map[string]int, base string, isDir bool) string {
	clean := sanitizeDragBaseName(base, isDir)
	lower := strings.ToLower(clean)
	if used[lower] == 0 {
		used[lower] = 1
		return clean
	}
	ext := ""
	stem := clean
	if !isDir {
		ext = filepath.Ext(clean)
		if ext != "" && ext != clean {
			stem = strings.TrimSuffix(clean, ext)
		} else {
			ext = ""
		}
	}
	for idx := 1; ; idx++ {
		cand := fmt.Sprintf("%s (%d)%s", stem, idx, ext)
		candLower := strings.ToLower(cand)
		if used[candLower] == 0 {
			used[candLower] = 1
			return cand
		}
	}
}

// dragTargetsForRow resolves the top-level files and/or folders represented by a drag gesture.
// When the dragged row is part of the active multi-selection, all selected top-level items are
// preserved (pruning descendants already covered by a selected parent folder). Otherwise, only
// the dragged row itself is targeted.
func (wb *Workbench) dragTargetsForRow(r engine.EntryRow) []dragTarget {
	if r.Key == ParentNavRowKey || wb.Session == nil {
		return nil
	}

	sel := wb.SelectedRows.Peek()
	if sel[r.Key] {
		keys := make([]string, 0, len(sel))
		for k, on := range sel {
			if on && k != "" && k != ParentNavRowKey {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)

		byPath := make(map[string]dragTarget, len(keys))
		for _, k := range keys {
			if after, ok := strings.CutPrefix(k, "id:"); ok {
				idVal, err := strconv.ParseUint(after, 10, 32)
				if err != nil {
					continue
				}
				e, ok := wb.Session.EntryAt(vfs.EntryID(idVal))
				if !ok {
					continue
				}
				norm := normalizeDragRelPath(e.Path)
				if norm == "" {
					continue
				}
				t := dragTarget{
					IsDir:    e.IsDir(),
					FullPath: norm,
					EntryID:  e.ID,
					HasID:    true,
					RawSize:  e.UncompressedSize,
				}
				if prev, exists := byPath[norm]; !exists || (!prev.IsDir && t.IsDir) {
					byPath[norm] = t
				}
			} else if after, ok := strings.CutPrefix(k, "dir:"); ok {
				norm := normalizeDragRelPath(after)
				if norm == "" {
					continue
				}
				byPath[norm] = dragTarget{
					IsDir:    true,
					FullPath: norm,
				}
			}
		}

		if len(byPath) > 0 {
			all := make([]dragTarget, 0, len(byPath))
			for _, t := range byPath {
				all = append(all, t)
			}
			// Sort shallowest paths first so parent directories precede their descendants.
			slices.SortFunc(all, func(a, b dragTarget) int {
				da := strings.Count(a.FullPath, "/")
				db := strings.Count(b.FullPath, "/")
				if da != db {
					return da - db
				}
				if a.IsDir != b.IsDir {
					if a.IsDir {
						return -1
					}
					return 1
				}
				return strings.Compare(a.FullPath, b.FullPath)
			})

			var dirs []string
			out := make([]dragTarget, 0, len(all))
			for _, t := range all {
				covered := false
				for _, d := range dirs {
					if strings.HasPrefix(t.FullPath, d+"/") {
						covered = true
						break
					}
				}
				if covered {
					continue
				}
				if t.IsDir {
					dirs = append(dirs, t.FullPath)
				}
				out = append(out, t)
			}
			slices.SortFunc(out, func(a, b dragTarget) int {
				return strings.Compare(a.FullPath, b.FullPath)
			})
			return out
		}
	}

	norm := normalizeDragRelPath(r.FullPath)
	if norm == "" {
		return nil
	}
	if r.IsDir {
		return []dragTarget{{
			IsDir:    true,
			FullPath: norm,
			EntryID:  r.ID,
			HasID:    r.HasEntryID,
		}}
	}
	if r.HasEntryID {
		return []dragTarget{{
			IsDir:    false,
			FullPath: norm,
			EntryID:  r.ID,
			HasID:    true,
			RawSize:  r.RawSize,
		}}
	}
	return nil
}

// BuildDragOutFilePromises builds lazy on-demand OS file promises for Finder/Explorer Drag-Out
// when all dragged targets are regular files. Returns nil when any folder is included (folders
// require directory staging via StageDragOutFiles + transfer.FileData).
func (wb *Workbench) BuildDragOutFilePromises(r engine.EntryRow) []transfer.FilePromise {
	targets := wb.dragTargetsForRow(r)
	if len(targets) == 0 {
		return nil
	}
	for _, t := range targets {
		if t.IsDir || !t.HasID {
			return nil
		}
	}
	used := make(map[string]int, len(targets))
	promises := make([]transfer.FilePromise, 0, len(targets))
	for _, item := range targets {
		it := item
		name := allocateUniqueDragName(used, filepath.Base(it.FullPath), false)
		promises = append(promises, transfer.FilePromise{
			Name: name,
			Size: max(it.RawSize, 0),
			Write: func(ctx context.Context, w io.Writer) error {
				return wb.Session.StreamEntryToWriter(ctx, it.EntryID, w)
			},
		})
	}
	return promises
}

// StageDragOutFiles extracts selected or dragged files and/or folders into a temporary drag staging
// directory under os.TempDir() guarded by security.NewRootWriter. Preserves directory subtrees
// (including empty folders) and supports single-pass multi-file/multi-folder extraction.
func (wb *Workbench) StageDragOutFiles(ctx context.Context, r engine.EntryRow) ([]string, string, error) {
	targets := wb.dragTargetsForRow(r)
	if len(targets) == 0 {
		return nil, "", errors.New("drag-out: no extractable entries selected")
	}

	stageDir, err := os.MkdirTemp("", "packvector-drag-*")
	if err != nil {
		return nil, "", err
	}
	wb.trackDragTempDir(stageDir)

	extractRoot := filepath.Join(stageDir, "_extract")
	if err := os.MkdirAll(extractRoot, 0o755); err != nil {
		_ = os.RemoveAll(stageDir)
		return nil, "", err
	}

	var (
		hasDir     bool
		targetIDs  []vfs.EntryID
		seenIDs    = make(map[vfs.EntryID]struct{}, len(targets))
		dirTargets []string
	)
	for _, t := range targets {
		if t.IsDir {
			hasDir = true
			dirTargets = append(dirTargets, t.FullPath)
			if t.HasID {
				if _, dup := seenIDs[t.EntryID]; !dup {
					seenIDs[t.EntryID] = struct{}{}
					targetIDs = append(targetIDs, t.EntryID)
				}
			}
		} else if t.HasID {
			if _, dup := seenIDs[t.EntryID]; !dup {
				seenIDs[t.EntryID] = struct{}{}
				targetIDs = append(targetIDs, t.EntryID)
			}
		}
	}

	dirExistsInArchive := make(map[string]bool, len(dirTargets))
	if hasDir {
		if cur, ok := wb.Session.SnapshotEntries(); ok {
			for i := range cur {
				e := &cur[i]
				norm := normalizeDragRelPath(e.Path)
				if norm == "" {
					continue
				}
				for _, dt := range dirTargets {
					if norm == dt || strings.HasPrefix(norm, dt+"/") {
						dirExistsInArchive[dt] = true
						if _, dup := seenIDs[e.ID]; !dup {
							seenIDs[e.ID] = struct{}{}
							targetIDs = append(targetIDs, e.ID)
						}
						break
					}
				}
			}
		}
	}

	if len(targetIDs) > 0 {
		slices.Sort(targetIDs)
		_, exErr := wb.Session.ExtractActiveWithOptions(ctx, engine.ExtractOptions{
			DestDir:     extractRoot,
			UseSmartDir: false,
			Targets:     targetIDs,
			WriterOpts: security.RootWriterOptions{
				Policy: security.ParseConflictPolicy("rename"),
			},
		})
		if exErr != nil {
			_ = os.RemoveAll(stageDir)
			return nil, "", exErr
		}
	}

	usedTop := make(map[string]int, len(targets))
	staged := make([]string, 0, len(targets))
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		topName := allocateUniqueDragName(usedTop, filepath.Base(t.FullPath), t.IsDir)
		src := filepath.Join(extractRoot, filepath.FromSlash(t.FullPath))
		dst := filepath.Join(stageDir, topName)

		if _, stErr := os.Stat(src); stErr == nil {
			if mvErr := os.Rename(src, dst); mvErr == nil {
				staged = append(staged, dst)
				continue
			}
		}
		if t.IsDir && dirExistsInArchive[t.FullPath] {
			if mkErr := os.MkdirAll(dst, 0o755); mkErr == nil {
				staged = append(staged, dst)
			}
		}
	}

	_ = os.RemoveAll(extractRoot)

	if len(staged) == 0 {
		_ = os.RemoveAll(stageDir)
		return nil, "", errors.New("drag-out: failed to materialize any entry")
	}
	return staged, stageDir, nil
}

// DragDataForRow constructs a transfer.Data payload for mygo/ui DragDataFrom when a user drags
// one or more archive files/folders out of the Workbench into OS file managers or desktop.
func (wb *Workbench) DragDataForRow(r engine.EntryRow) transfer.Data {
	if r.Key == ParentNavRowKey {
		return transfer.Data{}
	}
	// Preserve multi-selection when dragging an already-selected item; otherwise focus/select the dragged row.
	if !wb.SelectedRows.Peek()[r.Key] && r.Key != "" {
		wb.SelectedRow.Set(r.Key)
		wb.SelectedRows.Set(map[string]bool{r.Key: true})
		wb.SelectionAnchor.Set(r.Key)
	}

	promises := wb.BuildDragOutFilePromises(r)
	if len(promises) > 0 && wb.MainWin != nil {
		dragCtx, cancel := context.WithCancel(context.Background())
		err := mygo.StartFileDrag(dragCtx, wb.MainWin, promises, mygo.FileDragOptions{
			OnRelease: func() { cancel() },
		})
		if err == nil {
			return transfer.Data{}
		}
		cancel()
		if !errors.Is(err, errors.ErrUnsupported) {
			if wb.ToastMgr != nil {
				wb.ToastMgr.Push("Drag Out", err.Error(), feedback.ToneDanger)
			}
			return transfer.Data{}
		}
	}
	staged, _, err := wb.StageDragOutFiles(context.Background(), r)
	if err != nil || len(staged) == 0 {
		if err != nil && wb.ToastMgr != nil {
			wb.ToastMgr.Push("Drag Out", err.Error(), feedback.ToneDanger)
		}
		return transfer.Data{}
	}
	td, err := transfer.FileData(staged...)
	if err != nil {
		if wb.ToastMgr != nil {
			wb.ToastMgr.Push("Drag Out", err.Error(), feedback.ToneDanger)
		}
		return transfer.Data{}
	}
	return td
}

// HandleIPCMessage processes single-instance IPC events forwarded by secondary PackVector invocations.
func (wb *Workbench) HandleIPCMessage(msg platform.IPCMessage) {
	wb.postUI(func() {
		if wb.MainWin != nil {
			wb.MainWin.Show()
			wb.MainWin.Focus()
		}
		switch msg.Action {
		case "pack-dialog":
			if len(msg.Paths) > 0 {
				wb.AddPackSourcePaths(msg.Paths)
				wb.PackModal.Set(true)
			}
		case "extract-to":
			if len(msg.Paths) > 0 {
				wb.openArchiveAndTriggerExtractTo(msg.Paths[0])
			}
		case "open":
			if len(msg.Paths) > 0 {
				wb.OpenArchiveInNewTab(msg.Paths[0])
			}
			if msg.View != "" {
				wb.ApplyWorkspacePreset(msg.View)
			}
		case "focus":
			if msg.View != "" {
				wb.ApplyWorkspacePreset(msg.View)
			}
		}
	})
}

// ExportShellExtensionBundle exports Windows 11 Sparse Package & macOS FinderSync/QuickLook manifests
// to a user-chosen folder via native folder picker.
func (wb *Workbench) ExportShellExtensionBundle() {
	pick := wb.PickExtractDir
	go func() {
		dest := wb.LastDir
		if pick != nil {
			d, err := pick(dest)
			if err != nil || strings.TrimSpace(d) == "" {
				return
			}
			dest = d
		}
		if dest == "" {
			dest = os.TempDir()
		}
		files, err := platform.ExportNativeShellExtensions(dest, "")
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push(wb.tPeek("toast.extensions.title"), err.Error(), feedback.ToneDanger)
				return
			}
			wb.ToastMgr.Push(wb.tPeek("toast.extensions.title"), wb.tPeek("toast.extensions.exported", dest, len(files)), feedback.ToneSuccess)
		})
	}()
}

func (wb *Workbench) trackDragTempDir(dir string) {
	if dir == "" {
		return
	}
	wb.dragMu.Lock()
	wb.dragTempDirs = append(wb.dragTempDirs, dir)
	wb.dragMu.Unlock()
}

func (wb *Workbench) isOwnDragTempPath(p string) bool {
	if p == "" {
		return false
	}
	cleanP := filepath.Clean(p)
	wb.dragMu.Lock()
	dirs := append([]string(nil), wb.dragTempDirs...)
	wb.dragMu.Unlock()
	for _, d := range dirs {
		cleanD := filepath.Clean(d)
		if cleanP == cleanD || strings.HasPrefix(cleanP, cleanD+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (wb *Workbench) cleanupDragTempDirs() {
	wb.closeAllTabsCleanup()
	wb.dragMu.Lock()
	dirs := append([]string(nil), wb.dragTempDirs...)
	wb.dragTempDirs = nil
	wb.dragMu.Unlock()
	for _, d := range dirs {
		_ = os.RemoveAll(d)
	}
}
