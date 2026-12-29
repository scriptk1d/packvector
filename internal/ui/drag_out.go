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
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func (wb *Workbench) dragEntriesForRow(r engine.EntryRow) []engine.EntryRow {
	sel := wb.SelectedRows.Peek()
	if sel[r.Key] && wb.Session != nil {
		keys := make([]string, 0, len(sel))
		for k, on := range sel {
			if on && k != ParentNavRowKey {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			ids := wb.Session.ResolveSelectionTargets(keys)
			out := make([]engine.EntryRow, 0, len(ids))
			for _, id := range ids {
				if e, ok := wb.Session.EntryAt(id); ok && !e.IsDir() {
					out = append(out, engine.EntryRow{
						Key:        fmt.Sprintf("id:%d", e.ID),
						ID:         e.ID,
						HasEntryID: true,
						FullPath:   strings.TrimSuffix(e.Path, "/"),
						IsDir:      false,
						RawSize:    e.UncompressedSize,
					})
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	if r.Key != ParentNavRowKey && !r.IsDir && r.HasEntryID {
		return []engine.EntryRow{r}
	}
	return nil
}

// BuildDragOutFilePromises builds lazy on-demand OS file promises for Finder/Explorer Drag-Out
// so selected archive entries stream directly to the drop target without eager temp extraction.
func (wb *Workbench) BuildDragOutFilePromises(r engine.EntryRow) []transfer.FilePromise {
	items := wb.dragEntriesForRow(r)
	if len(items) == 0 {
		return nil
	}
	promises := make([]transfer.FilePromise, 0, len(items))
	for _, item := range items {
		it := item
		name := filepath.Base(strings.ReplaceAll(it.FullPath, "\\", "/"))
		if name == "" || name == "." || name == ".." {
			name = "entry.bin"
		}
		promises = append(promises, transfer.FilePromise{
			Name: name,
			Size: max(it.RawSize, 0),
			Write: func(ctx context.Context, w io.Writer) error {
				return wb.Session.StreamEntryToWriter(ctx, it.ID, w)
			},
		})
	}
	return promises
}

// StageDragOutFiles extracts selected or hovered rows into a temporary drag staging directory
// under os.TempDir() cleanly guarded by security.NewRootWriter (used as cross-platform fallback
// on Linux/X11/Wayland or synchronous DataDrag endpoints).
func (wb *Workbench) StageDragOutFiles(ctx context.Context, r engine.EntryRow) ([]string, string, error) {
	items := wb.dragEntriesForRow(r)
	if len(items) == 0 && r.IsDir && r.FullPath != "" {
		// Stage entire directory subtree when dragging a folder row.
		cleanDir := strings.Trim(strings.ReplaceAll(r.FullPath, "\\", "/"), "/")
		dirPrefix := cleanDir + "/"
		stageDir, err := os.MkdirTemp("", "packvector-drag-*")
		if err != nil {
			return nil, "", err
		}
		wb.trackDragTempDir(stageDir)

		var targetIDs []vfs.EntryID
		if cur, ok := wb.Session.SnapshotEntries(); ok {
			for _, e := range cur {
				norm := strings.Trim(strings.ReplaceAll(e.Path, "\\", "/"), "/")
				if norm == cleanDir || strings.HasPrefix(norm, dirPrefix) {
					targetIDs = append(targetIDs, e.ID)
				}
			}
		}
		if len(targetIDs) > 0 {
			res, exErr := wb.Session.ExtractActive(ctx, stageDir, false, targetIDs, security.RootWriterOptions{
				Policy: security.ParseConflictPolicy("rename"),
			})
			if exErr == nil && res.FinalDestDir != "" {
				candidate := filepath.Join(res.FinalDestDir, filepath.FromSlash(cleanDir))
				if _, stErr := os.Stat(candidate); stErr == nil {
					return []string{candidate}, stageDir, nil
				}
				if dirEnts, rdErr := os.ReadDir(res.FinalDestDir); rdErr == nil && len(dirEnts) > 0 {
					return []string{filepath.Join(res.FinalDestDir, dirEnts[0].Name())}, stageDir, nil
				}
			}
		}
		_ = os.RemoveAll(stageDir)
		return nil, "", errors.New("drag-out: folder contains no extractable files")
	}
	if len(items) == 0 {
		return nil, "", errors.New("drag-out: no extractable entries selected")
	}

	stageDir, err := os.MkdirTemp("", "packvector-drag-*")
	if err != nil {
		return nil, "", err
	}
	wb.trackDragTempDir(stageDir)

	rw, err := security.NewRootWriter(stageDir, security.RootWriterOptions{
		Policy: security.ParseConflictPolicy("rename"),
	})
	if err != nil {
		_ = os.RemoveAll(stageDir)
		return nil, "", err
	}

	var staged []string
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		base := filepath.Base(strings.ReplaceAll(it.FullPath, "\\", "/"))
		if base == "" || base == "." || base == ".." {
			continue
		}
		dst := filepath.Join(stageDir, base)
		pr, pw := io.Pipe()
		go func(id vfs.EntryID) {
			_ = pw.CloseWithError(wb.Session.StreamEntryToWriter(ctx, id, pw))
		}(it.ID)

		e := vfs.Entry{
			ID:               it.ID,
			Path:             base,
			UncompressedSize: max(it.RawSize, 0),
			Mode:             0o644,
		}
		if rw.ConsumeEntry(ctx, &e, pr) == nil {
			if _, sErr := os.Stat(dst); sErr == nil {
				staged = append(staged, dst)
			}
		}
		_ = pr.Close()
	}
	_ = rw.Finalize(ctx)
	if len(staged) == 0 {
		return nil, stageDir, errors.New("drag-out: failed to materialize any entry")
	}
	return staged, stageDir, nil
}

// DragDataForRow constructs a transfer.Data payload for mygo/ui DragDataFrom when a user drags
// an archive row out of the Workbench into OS file managers or external applications.
func (wb *Workbench) DragDataForRow(r engine.EntryRow) transfer.Data {
	if r.Key == ParentNavRowKey {
		return transfer.Data{}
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
			return transfer.Data{}
		}
	}
	staged, _, err := wb.StageDragOutFiles(context.Background(), r)
	if err != nil || len(staged) == 0 {
		return transfer.Data{}
	}
	td, err := transfer.FileData(staged...)
	if err != nil {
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
