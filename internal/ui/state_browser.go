// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/table"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type navLocation struct {
	viewID     string
	layerDepth int
	dir        string
}

// BrowserState holds multi-tab workspace sessions, dual-pane layout, navigation history,
// virtualized directory table signals, thumbnail cache, and host OS shell integration state.
type BrowserState struct {
	tabsMu            sync.Mutex
	tabList           []*workspaceTabState
	activeTabIdx      int
	nextTabSeq        int
	TabInfos          *ui.Signal[[]TabInfo]
	ActiveTabIndex    *ui.Signal[int]
	DualPaneEnabled   *ui.Signal[bool]
	DualSplitPct      *ui.Signal[float32]
	SecondaryTabIndex *ui.Signal[int]
	SecondaryDir      *ui.Signal[string]
	SecondaryFilter   *ui.Signal[string]
	BrowserViewMode   *ui.Signal[string]
	ThumbEpoch        *ui.Signal[uint64]
	thumbMu           sync.Mutex
	thumbCache        map[string]thumbCacheEntry

	IntegrationStatus *ui.Signal[platform.IntegrationReport]

	navMu      sync.Mutex
	navHistory []navLocation
	navIndex   int

	CurrentDir      *ui.Signal[string]
	ExpandedDirs    *ui.Signal[map[string]bool]
	FilterQuery     *ui.Signal[string]
	SortBy          *ui.Signal[string]
	SortDesc        *ui.Signal[bool]
	SelectedRow     *ui.Signal[string]
	SelectedRows    *ui.Signal[map[string]bool]
	SelectionAnchor *ui.Signal[string]
	Marquee         *MarqueeController
	ColWidths       *ui.Signal[map[string]float32]
	ColHidden       *ui.Signal[map[string]bool]
	FocusedID       *ui.Signal[int]
	CharsetChoice   *ui.Signal[string]

	RecentArchives *ui.Signal[[]RecentArchiveItem]

	lastDirMu sync.Mutex
	LastDir   string
}

func newBrowserState(startView, cwd string, defCfg UserSettings) BrowserState {
	return BrowserState{
		LastDir:           cwd,
		TabInfos:          ui.NewSignalFunc([]TabInfo(nil), nil),
		ActiveTabIndex:    ui.NewSignal(0),
		DualPaneEnabled:   ui.NewSignal(false),
		DualSplitPct:      ui.NewSignal[float32](50),
		SecondaryTabIndex: ui.NewSignal(0),
		SecondaryDir:      ui.NewSignal(""),
		SecondaryFilter:   ui.NewSignal(""),
		BrowserViewMode:   ui.NewSignal("list"),
		ThumbEpoch:        ui.NewSignal[uint64](1),
		IntegrationStatus: ui.NewSignalFunc(platform.ContextMenuStatus(), nil),
		navHistory:        []navLocation{{viewID: startView, layerDepth: 0, dir: ""}},
		navIndex:          0,
		CurrentDir:        ui.NewSignal(""),
		ExpandedDirs:      ui.NewSignalFunc(map[string]bool{"": true}, nil),
		FilterQuery:       ui.NewSignal(""),
		SortBy:            ui.NewSignal("name"),
		SortDesc:          ui.NewSignal(false),
		SelectedRow:       ui.NewSignal(""),
		SelectedRows:      table.NewSelectedKeys(),
		SelectionAnchor:   ui.NewSignal(""),
		Marquee:           newMarqueeController(),
		ColWidths:         table.NewColumnWidths(),
		ColHidden:         ui.NewSignalFunc(map[string]bool{}, nil),
		FocusedID:         ui.NewSignal(-1),
		CharsetChoice:     ui.NewSignal(charset.EncodingAuto),
		RecentArchives:    ui.NewSignalFunc(slices.Clone(defCfg.RecentArchives), nil),
	}
}

func (wb *Workbench) activeStackDepth() int {
	_, _, names, ok := wb.Session.ActiveLayerMeta()
	if !ok || len(names) == 0 {
		return 0
	}
	return len(names) - 1
}

func (wb *Workbench) resetNavHistory(depth int, dir string) {
	viewID := wb.ActiveView.Peek()
	if viewID == "" {
		viewID = ViewBrowser
	}
	wb.navMu.Lock()
	wb.navHistory = []navLocation{{viewID: viewID, layerDepth: depth, dir: dir}}
	wb.navIndex = 0
	wb.navMu.Unlock()
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
}

func (wb *Workbench) pushNavHistory(depth int, dir string) {
	wb.pushViewNavHistory(wb.ActiveView.Peek(), depth, dir)
}

func (wb *Workbench) pushViewNavHistory(viewID string, depth int, dir string) {
	if viewID == "" {
		viewID = ViewBrowser
	}
	cleanDir := strings.Trim(dir, "/")
	wb.navMu.Lock()
	if wb.navIndex >= 0 && wb.navIndex < len(wb.navHistory) {
		cur := wb.navHistory[wb.navIndex]
		if cur.viewID == viewID && cur.layerDepth == depth && cur.dir == cleanDir {
			wb.navMu.Unlock()
			return
		}
		wb.navHistory = wb.navHistory[:wb.navIndex+1]
	}
	wb.navHistory = append(wb.navHistory, navLocation{viewID: viewID, layerDepth: depth, dir: cleanDir})
	if len(wb.navHistory) > 128 {
		wb.navHistory = wb.navHistory[len(wb.navHistory)-128:]
	}
	wb.navIndex = len(wb.navHistory) - 1
	wb.navMu.Unlock()
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
}

// NavigateToDir moves into targetDir within the active archive layer and records navigation history.
func (wb *Workbench) NavigateToDir(targetDir string) {
	clean := strings.Trim(targetDir, "/")
	if clean == "." {
		clean = ""
	}
	wb.CurrentDir.Set(clean)
	wb.SelectedRow.Set("")
	if clean != "" {
		wb.ExpandAncestorsOf(clean)
	}
	wb.pushNavHistory(wb.activeStackDepth(), clean)
}

// NavigateToLayer pops nested archive layers back to targetDepth and records navigation history.
func (wb *Workbench) NavigateToLayer(targetDepth int) {
	curDepth := wb.activeStackDepth()
	if targetDepth < 0 {
		targetDepth = 0
	}
	if targetDepth < curDepth {
		wb.Session.PopToLayer(targetDepth)
		wb.afterLayerChangedKeepHistory("")
		wb.pushNavHistory(targetDepth, "")
		return
	}
	wb.NavigateToDir("")
}

// CanNavigateUp reports whether the user is inside a subfolder or nested inner archive.
func (wb *Workbench) CanNavigateUp() bool {
	if !wb.Session.HasActive() {
		return false
	}
	return wb.CurrentDir.Peek() != "" || wb.activeStackDepth() > 0
}

// CanNavigateBack reports whether back history (or parent fallback) is available.
func (wb *Workbench) CanNavigateBack() bool {
	wb.navMu.Lock()
	hasBack := wb.navIndex > 0
	wb.navMu.Unlock()
	return hasBack || wb.CanNavigateUp()
}

// CanNavigateForward reports whether forward history is available within mounted layers.
func (wb *Workbench) CanNavigateForward() bool {
	curDepth := wb.activeStackDepth()
	wb.navMu.Lock()
	defer wb.navMu.Unlock()
	if wb.navIndex+1 >= len(wb.navHistory) {
		return false
	}
	next := wb.navHistory[wb.navIndex+1]
	return next.layerDepth <= curDepth
}

// NavigateUp ascends one directory level, or unwinds out of a nested inner archive to its parent folder.
func (wb *Workbench) NavigateUp() bool {
	if !wb.Session.HasActive() {
		return false
	}
	curDir := strings.Trim(wb.CurrentDir.Peek(), "/")
	if curDir != "" {
		parent := path.Dir(curDir)
		if parent == "." {
			parent = ""
		}
		wb.NavigateToDir(parent)
		return true
	}
	curDepth := wb.activeStackDepth()
	if curDepth > 0 {
		targetDepth := curDepth - 1
		// Find last known directory in parent layer from history if available.
		parentDir := ""
		wb.navMu.Lock()
		for i := wb.navIndex - 1; i >= 0; i-- {
			if wb.navHistory[i].layerDepth == targetDepth {
				parentDir = wb.navHistory[i].dir
				break
			}
		}
		wb.navMu.Unlock()

		wb.Session.PopToLayer(targetDepth)
		wb.afterLayerChangedKeepHistory(parentDir)
		wb.pushNavHistory(targetDepth, parentDir)
		return true
	}
	return false
}

// NavigateBack steps backward in view/folder/layer history (invoked by Mouse Back side button, Alt+Left, Cmd+[, or toolbar Back).
// If history is at index 0 while in a secondary view, returns to Browser; while in a subfolder/nested layer, ascends via NavigateUp.
func (wb *Workbench) NavigateBack() bool {
	curDepth := wb.activeStackDepth()
	wb.navMu.Lock()
	if wb.navIndex <= 0 {
		wb.navMu.Unlock()
		if wb.ActiveView.Peek() != ViewBrowser {
			wb.applyWorkspacePresetInternal(ViewBrowser, false)
			return true
		}
		return wb.NavigateUp()
	}
	wb.navIndex--
	target := wb.navHistory[wb.navIndex]
	wb.navMu.Unlock()

	targetView := target.viewID
	if targetView == "" {
		targetView = ViewBrowser
	}
	if wb.ActiveView.Peek() != targetView {
		wb.applyWorkspacePresetInternal(targetView, false)
	}
	if wb.Session.HasActive() {
		if target.layerDepth < curDepth {
			wb.Session.PopToLayer(target.layerDepth)
			wb.afterLayerChangedKeepHistory(target.dir)
		} else if targetView == ViewBrowser {
			wb.CurrentDir.Set(target.dir)
			wb.SelectedRow.Set("")
			if target.dir != "" {
				wb.ExpandAncestorsOf(target.dir)
			}
		}
	}
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	return true
}

// NavigateForward steps forward in view/folder history (invoked by Mouse Forward side button, Alt+Right, Cmd+], or toolbar Forward).
func (wb *Workbench) NavigateForward() bool {
	curDepth := wb.activeStackDepth()
	wb.navMu.Lock()
	if wb.navIndex+1 >= len(wb.navHistory) {
		wb.navMu.Unlock()
		return false
	}
	next := wb.navHistory[wb.navIndex+1]
	if next.layerDepth > curDepth {
		wb.navMu.Unlock()
		return false
	}
	wb.navIndex++
	wb.navMu.Unlock()

	nextView := next.viewID
	if nextView == "" {
		nextView = ViewBrowser
	}
	if wb.ActiveView.Peek() != nextView {
		wb.applyWorkspacePresetInternal(nextView, false)
	}
	if wb.Session.HasActive() {
		if next.layerDepth < curDepth {
			wb.Session.PopToLayer(next.layerDepth)
			wb.afterLayerChangedKeepHistory(next.dir)
		} else if nextView == ViewBrowser {
			wb.CurrentDir.Set(next.dir)
			wb.SelectedRow.Set("")
			if next.dir != "" {
				wb.ExpandAncestorsOf(next.dir)
			}
		}
	}
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	return true
}

// ResetFileColumns restores default Archive Files column widths and visibility.
func (wb *Workbench) ResetFileColumns() {
	wb.ColWidths.Set(map[string]float32{})
	wb.ColHidden.Set(map[string]bool{})
}

// SetFileColWidth updates the width of an Archive Files table column (clamped to safe bounds).
func (wb *Workbench) SetFileColWidth(colID string, w float32) {
	if w < 44 {
		w = 44
	}
	if w > 640 {
		w = 640
	}
	cur := wb.ColWidths.Peek()
	next := make(map[string]float32, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	next[colID] = w
	wb.ColWidths.Set(next)
}

// ClearFileColWidth resets one column back to its default/flex width.
func (wb *Workbench) ClearFileColWidth(colID string) {
	cur := wb.ColWidths.Peek()
	if _, ok := cur[colID]; !ok {
		return
	}
	next := make(map[string]float32, len(cur))
	for k, v := range cur {
		if k != colID {
			next[k] = v
		}
	}
	wb.ColWidths.Set(next)
}

// ToggleFileColVisible shows or hides an optional Archive Files table column.
func (wb *Workbench) ToggleFileColVisible(colID string) {
	if colID == "name" {
		return
	}
	cur := wb.ColHidden.Peek()
	next := make(map[string]bool, len(cur)+1)
	for k, v := range cur {
		if v {
			next[k] = true
		}
	}
	if next[colID] {
		delete(next, colID)
	} else {
		next[colID] = true
	}
	wb.ColHidden.Set(next)
}

// fileColWidth returns the active reactive width for colID, falling back to defW.
func (wb *Workbench) fileColWidth(colID string, defW float32) float32 {
	if w, ok := wb.ColWidths.Get()[colID]; ok && w > 0 {
		return w
	}
	return defW
}

// fileColWidthPeek returns the non-reactive width for colID, falling back to defW.
func (wb *Workbench) fileColWidthPeek(colID string, defW float32) float32 {
	if w, ok := wb.ColWidths.Peek()[colID]; ok && w > 0 {
		return w
	}
	return defW
}

// RefreshIntegrationStatus queries the current OS's file manager context menu registration state.
func (wb *Workbench) RefreshIntegrationStatus() {
	wb.IntegrationStatus.Set(platform.ContextMenuStatus())
}

// InstallSystemIntegration registers PackVector right-click menus across the current OS's file managers.
func (wb *Workbench) InstallSystemIntegration() {
	rep, err := platform.InstallContextMenus("")
	if err != nil {
		wb.ToastMgr.Push(wb.tPeek("toast.integrate_fail.title"), err.Error(), feedback.ToneDanger)
		return
	}
	wb.IntegrationStatus.Set(rep)
	wb.ToastMgr.Push(
		wb.tPeek("toast.integrate_ok.title"),
		fmt.Sprintf("%d/%d targets registered (%s)", rep.InstalledCount(), len(rep.Targets), rep.Platform),
		feedback.ToneSuccess,
	)
}

// UninstallSystemIntegration removes all PackVector file-manager context menu registrations cleanly.
func (wb *Workbench) UninstallSystemIntegration() {
	rep, err := platform.UninstallContextMenus()
	if err != nil {
		wb.ToastMgr.Push(wb.tPeek("toast.integrate_fail.title"), err.Error(), feedback.ToneDanger)
		return
	}
	wb.IntegrationStatus.Set(rep)
	wb.ToastMgr.Push(
		wb.tPeek("toast.unintegrate_ok.title"),
		fmt.Sprintf("%d/%d remaining (%s)", rep.InstalledCount(), len(rep.Targets), rep.Platform),
		feedback.ToneSuccess,
	)
}

// CopyTextToClipboard copies value to the OS/test clipboard and notifies the user via toast.
func (wb *Workbench) CopyTextToClipboard(label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	wb.lastClipboardText = value
	if wb.UICtx != nil {
		wb.UICtx.WriteClipboard(value)
	} else {
		mygo.Clipboard.WriteText(value)
	}
	preview := value
	if len(preview) > 48 {
		preview = preview[:48] + "..."
	}
	wb.ToastMgr.Push(wb.tPeek("toast.copied", label), preview, feedback.ToneSuccess)
}

// ReadClipboardText reads text from the OS clipboard (or internal fallback in headless tests).
func (wb *Workbench) ReadClipboardText() string {
	if wb.MainWin != nil {
		if txt := mygo.Clipboard.ReadText(); txt != "" {
			return txt
		}
	}
	return wb.lastClipboardText
}

// CopyEntrySHA256Async computes an archive entry's SHA-256 on a worker goroutine and copies it to the clipboard.
func (wb *Workbench) CopyEntrySHA256Async(id vfs.EntryID, entryPath string) {
	run := func() {
		sFrame, _, _, ok := wb.Session.ActiveLayerSnapshot()
		if !ok || sFrame.Reader == nil {
			return
		}
		rc, err := sFrame.Reader.OpenEntry(context.Background(), id)
		if err != nil {
			wb.postUI(func() {
				wb.ToastMgr.Push(wb.tPeek("toast.sha_failed"), err.Error(), feedback.ToneDanger)
			})
			return
		}
		h := sha256.New()
		buf := vfs.GetLargeBuf()
		_, cpErr := io.CopyBuffer(h, rc, buf)
		vfs.PutLargeBuf(buf)
		_ = rc.Close()
		if cpErr != nil {
			wb.postUI(func() {
				wb.ToastMgr.Push(wb.tPeek("toast.sha_failed"), cpErr.Error(), feedback.ToneDanger)
			})
			return
		}
		sum := hex.EncodeToString(h.Sum(nil))
		wb.postUI(func() {
			wb.CopyTextToClipboard("SHA-256 ("+path.Base(entryPath)+")", sum)
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	wb.StatusText.Set(wb.tPeek("status.computing_sha", entryPath))
	go run()
}

// ToggleDirExpanded flips expansion of dirPath in the lazy virtualized directory tree.
func (wb *Workbench) ToggleDirExpanded(dirPath string) {
	cur := wb.ExpandedDirs.Peek()
	next := make(map[string]bool, len(cur)+1)
	for k, v := range cur {
		if v {
			next[k] = true
		}
	}
	if next[dirPath] {
		delete(next, dirPath)
	} else {
		next[dirPath] = true
	}
	wb.ExpandedDirs.Set(next)
}

// ExpandAncestorsOf expands only the direct ancestor chain of dirPath so deep folders stay collapsed.
func (wb *Workbench) ExpandAncestorsOf(dirPath string) {
	clean := strings.Trim(dirPath, "/")
	cur := wb.ExpandedDirs.Peek()
	next := make(map[string]bool, len(cur)+4)
	for k, v := range cur {
		if v {
			next[k] = true
		}
	}
	next[""] = true
	for p := clean; p != "" && p != "."; p = path.Dir(p) {
		parent := path.Dir(p)
		if parent == "." {
			parent = ""
		}
		next[parent] = true
		if parent == "" {
			break
		}
	}
	wb.ExpandedDirs.Set(next)
}

// CollapseAllDirs resets the directory tree back to top-level folders only.
func (wb *Workbench) CollapseAllDirs() {
	wb.ExpandedDirs.Set(map[string]bool{"": true})
}

func (wb *Workbench) afterLayerChanged() {
	wb.afterLayerChangedKeepHistory("")
	wb.resetNavHistory(wb.activeStackDepth(), "")
	wb.SyncTabMetadata()
}

func (wb *Workbench) afterLayerChangedKeepHistory(restoreDir string) {
	cleanRestore := strings.Trim(restoreDir, "/")
	wb.CurrentDir.Set(cleanRestore)
	// Critical performance invariant: NEVER auto-expand all subdirectories on mount!
	wb.ExpandedDirs.Set(map[string]bool{"": true})
	if cleanRestore != "" {
		wb.ExpandAncestorsOf(cleanRestore)
	}
	wb.FilterQuery.Set("")
	wb.SelectedRow.Set("")
	wb.SelectedRows.Set(map[string]bool{})
	wb.FocusedID.Set(-1)
	wb.AuditScope.Set("")
	wb.HashRows.Set(nil)
	wb.AuditProgressPct.Set(0)
	wb.AuditProgressText.Set("")
	wb.cancelActivePreview()
	wb.PreviewLoading.Set(false)
	wb.PreviewKind.Set(PreviewEmpty)
	wb.PreviewTitle.Set(wb.tPeek("preview.no_selection"))
	wb.PreviewText.Set("")
	wb.PreviewImageSrc.Set(nil)
	wb.PreviewImageInfo.Set("")

	meta, caps, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}
	wb.CharsetChoice.Set(meta.Charset)
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.StatusText.Set(wb.tPeek("status.mounted", meta.Name, caps.FormatID, meta.TotalEntries, meta.TotalDirs))
}

func (wb *Workbench) getLastDir() string {
	wb.lastDirMu.Lock()
	defer wb.lastDirMu.Unlock()
	return wb.LastDir
}

func (wb *Workbench) setLastDir(dirPath string) {
	clean := filepath.Clean(strings.TrimSpace(dirPath))
	if clean == "" || clean == "." {
		return
	}
	wb.lastDirMu.Lock()
	wb.LastDir = clean
	wb.lastDirMu.Unlock()
}

func (wb *Workbench) sortedBrowserRows() []engine.EntryRow {
	curDir := wb.CurrentDir.Peek()
	filterQ := wb.FilterQuery.Peek()
	rawRows := wb.Session.QueryRows(curDir, filterQ)
	col := wb.SortBy.Peek()
	desc := wb.SortDesc.Peek()
	cols := []table.Column[engine.EntryRow]{
		{ID: "name", Less: func(a, b engine.EntryRow) bool {
			if a.IsDir != b.IsDir {
				return a.IsDir
			}
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}},
		{ID: "raw_size", Less: func(a, b engine.EntryRow) bool { return a.RawSize < b.RawSize }},
		{ID: "comp_size", Less: func(a, b engine.EntryRow) bool { return a.CompSize < b.CompSize }},
		{ID: "ratio", Less: func(a, b engine.EntryRow) bool { return a.RatioPct < b.RatioPct }},
		{ID: "method", Less: func(a, b engine.EntryRow) bool { return a.Method < b.Method }},
		{ID: "mode", Less: func(a, b engine.EntryRow) bool { return a.ModeStr < b.ModeStr }},
		{ID: "crc32", Less: func(a, b engine.EntryRow) bool { return a.CRC32 < b.CRC32 }},
		{ID: "mtime", Less: func(a, b engine.EntryRow) bool { return a.ModTimeStr < b.ModTimeStr }},
	}
	if col != "name" || desc {
		rawRows = table.SortRows(rawRows, cols, col, desc)
	}
	return rawRows
}

// MoveSelectedBrowserRow steps the browser selection up (-1) or down (+1) across sorted rows.
func (wb *Workbench) MoveSelectedBrowserRow(delta int, extend bool) bool {
	if !wb.Session.HasActive() {
		return false
	}
	rows := wb.sortedBrowserRows()
	if len(rows) == 0 {
		return false
	}
	curKey := wb.SelectedRow.Peek()
	curIdx := -1
	for i := range rows {
		if rows[i].Key == curKey {
			curIdx = i
			break
		}
	}
	nextIdx := 0
	if curIdx >= 0 {
		nextIdx = min(max(curIdx+delta, 0), len(rows)-1)
	} else if delta < 0 {
		nextIdx = len(rows) - 1
	}
	target := rows[nextIdx]
	wb.SelectedRow.Set(target.Key)
	if !extend && target.Key != ParentNavRowKey {
		wb.SelectionAnchor.Set(target.Key)
	}
	if extend {
		curSel := wb.SelectedRows.Peek()
		nextSel := make(map[string]bool, len(curSel)+2)
		for k, v := range curSel {
			if v {
				nextSel[k] = true
			}
		}
		if curKey != "" && curKey != ParentNavRowKey {
			nextSel[curKey] = true
		}
		if target.Key != ParentNavRowKey {
			nextSel[target.Key] = true
		}
		wb.SelectedRows.Set(nextSel)
	}
	if !target.IsDir && target.HasEntryID {
		wb.FocusedID.Set(int(target.ID))
		if wb.IsPaneVisible(PanePreview) {
			wb.LoadPreviewAsync(target.ID)
		}
	}
	return true
}

// SelectEntryByPath focuses a named entry in the active layer and loads preview if Preview is open.
func (wb *Workbench) SelectEntryByPath(relPath string) {
	e, ok := wb.Session.FindEntryByPath(relPath)
	if !ok {
		return
	}
	cleanTarget := strings.TrimSuffix(e.Path, "/")
	parent := path.Dir(cleanTarget)
	if parent == "." {
		parent = ""
	}
	wb.NavigateToDir(parent)
	key := fmt.Sprintf("id:%d", e.ID)
	wb.SelectedRow.Set(key)
	wb.SelectionAnchor.Set(key)
	wb.OpenPreviewForEntry(e.ID, false)
}

// SelectAllCurrentDirRows selects all entries in the active archive folder view (Ctrl+A).
func (wb *Workbench) SelectAllCurrentDirRows() int {
	if !wb.Session.HasActive() {
		return 0
	}
	rows := wb.Session.QueryRows(wb.CurrentDir.Peek(), wb.FilterQuery.Peek())
	keys := make([]string, 0, len(rows))
	for _, r := range rows {
		if r.Key != "" && r.Key != ParentNavRowKey {
			keys = append(keys, r.Key)
		}
	}
	table.SetAllRowKeys(wb.SelectedRows, keys, true)
	if len(keys) > 0 {
		wb.SelectionAnchor.Set(keys[0])
	}
	return len(keys)
}

// CopyActiveBrowserSelection copies selected archive entry paths to clipboard (Ctrl+C in file browser).
func (wb *Workbench) CopyActiveBrowserSelection() bool {
	paths := wb.activeSelectedArchivePaths()
	if len(paths) == 0 {
		return false
	}
	wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), strings.Join(paths, "\n"))
	return true
}

// RefreshActiveView refreshes the active view (F5 / Ctrl+R).
func (wb *Workbench) RefreshActiveView() {
	switch wb.ActiveView.Peek() {
	case ViewSettings:
		wb.RefreshIntegrationStatus()
	case ViewAudit:
		if wb.AuditTab.Peek() == "charset" {
			wb.RefreshCharsetPreviewAsync()
		} else {
			wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
		}
	default:
		wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	}
}
