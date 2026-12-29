// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// TabInfo is an immutable snapshot used by UI views and tests to inspect open workspace tabs.
type TabInfo struct {
	Index      int
	ID         string
	Title      string
	HasArchive bool
	FormatID   string
	StackDepth int
	Active     bool
	Secondary  bool
}

type workspaceTabState struct {
	ID            string
	Title         string
	Session       *engine.Session
	NavHistory    []navLocation
	NavIndex      int
	CurrentDir    string
	ExpandedDirs  map[string]bool
	FilterQuery   string
	SortBy        string
	SortDesc      bool
	SelectedRow   string
	SelectedRows  map[string]bool
	FocusedID     int
	CharsetChoice string
}

type thumbCacheEntry struct {
	archiveEpoch uint64
	src          ui.ImageSource
	loading      bool
}

func (wb *Workbench) initTabSystem() {
	wb.tabsMu.Lock()
	defer wb.tabsMu.Unlock()
	if len(wb.tabList) > 0 {
		return
	}
	wb.nextTabSeq = 1
	wb.activeTabIdx = 0
	wb.tabList = []*workspaceTabState{
		{
			ID:            "tab-1",
			Title:         wb.defaultTabTitle(wb.Session),
			Session:       wb.Session,
			ExpandedDirs:  map[string]bool{"": true},
			SortBy:        "name",
			SelectedRows:  map[string]bool{},
			FocusedID:     -1,
			CharsetChoice: charset.EncodingAuto,
		},
	}
	wb.publishTabInfosLocked()
}

func (wb *Workbench) defaultTabTitle(sess *engine.Session) string {
	if sess != nil {
		if meta, _, _, ok := sess.ActiveLayerMeta(); ok {
			if b := filepath.Base(strings.TrimSpace(meta.Name)); b != "" && b != "." {
				return b
			}
		}
	}
	return wb.tPeek("tabs.empty")
}

func (wb *Workbench) saveActiveTabSnapshotLocked() {
	if wb.activeTabIdx < 0 || wb.activeTabIdx >= len(wb.tabList) {
		return
	}
	t := wb.tabList[wb.activeTabIdx]
	t.Session = wb.Session
	t.Title = wb.defaultTabTitle(wb.Session)
	t.CurrentDir = wb.CurrentDir.Peek()
	t.ExpandedDirs = cloneStringBoolMap(wb.ExpandedDirs.Peek())
	t.FilterQuery = wb.FilterQuery.Peek()
	t.SortBy = wb.SortBy.Peek()
	t.SortDesc = wb.SortDesc.Peek()
	t.SelectedRow = wb.SelectedRow.Peek()
	t.SelectedRows = cloneStringBoolMap(wb.SelectedRows.Peek())
	t.FocusedID = wb.FocusedID.Peek()
	t.CharsetChoice = wb.CharsetChoice.Peek()

	wb.navMu.Lock()
	t.NavHistory = append([]navLocation(nil), wb.navHistory...)
	t.NavIndex = wb.navIndex
	wb.navMu.Unlock()
}

func (wb *Workbench) loadTabSnapshotLocked(t *workspaceTabState) {
	wb.Session = t.Session
	wb.CurrentDir.Set(t.CurrentDir)
	exp := cloneStringBoolMap(t.ExpandedDirs)
	if len(exp) == 0 {
		exp = map[string]bool{"": true}
	}
	wb.ExpandedDirs.Set(exp)
	wb.FilterQuery.Set(t.FilterQuery)
	sortBy := t.SortBy
	if sortBy == "" {
		sortBy = "name"
	}
	wb.SortBy.Set(sortBy)
	wb.SortDesc.Set(t.SortDesc)
	wb.SelectedRow.Set(t.SelectedRow)
	wb.SelectedRows.Set(cloneStringBoolMap(t.SelectedRows))
	wb.FocusedID.Set(t.FocusedID)
	ch := t.CharsetChoice
	if ch == "" {
		ch = charset.EncodingAuto
	}
	wb.CharsetChoice.Set(ch)

	wb.navMu.Lock()
	if len(t.NavHistory) > 0 {
		wb.navHistory = append([]navLocation(nil), t.NavHistory...)
		wb.navIndex = clampInt(t.NavIndex, 0, len(t.NavHistory)-1)
	} else {
		wb.navHistory = []navLocation{{viewID: wb.ActiveView.Peek(), layerDepth: 0, dir: t.CurrentDir}}
		wb.navIndex = 0
	}
	wb.navMu.Unlock()
}

func (wb *Workbench) publishTabInfosLocked() {
	secIdx := -1
	if wb.SecondaryTabIndex != nil {
		secIdx = wb.SecondaryTabIndex.Peek()
	}
	infos := make([]TabInfo, len(wb.tabList))
	for i, t := range wb.tabList {
		title := wb.defaultTabTitle(t.Session)
		t.Title = title
		hasArc := false
		fmtID := ""
		depth := 0
		if t.Session != nil {
			if _, caps, stackNames, ok := t.Session.ActiveLayerMeta(); ok {
				hasArc = true
				fmtID = caps.FormatID
				depth = len(stackNames)
			}
		}
		infos[i] = TabInfo{
			Index:      i,
			ID:         t.ID,
			Title:      title,
			HasArchive: hasArc,
			FormatID:   fmtID,
			StackDepth: depth,
			Active:     i == wb.activeTabIdx,
			Secondary:  i == secIdx,
		}
	}
	if wb.TabInfos != nil {
		wb.TabInfos.Set(infos)
	}
	if wb.ActiveTabIndex != nil {
		wb.ActiveTabIndex.Set(wb.activeTabIdx)
	}
}

// SyncTabMetadata refreshes open tab titles and badges from active engine state.
func (wb *Workbench) SyncTabMetadata() {
	wb.initTabSystem()
	wb.tabsMu.Lock()
	wb.saveActiveTabSnapshotLocked()
	wb.publishTabInfosLocked()
	wb.tabsMu.Unlock()
}

// TabCount returns the number of currently open workspace tabs.
func (wb *Workbench) TabCount() int {
	wb.initTabSystem()
	wb.tabsMu.Lock()
	defer wb.tabsMu.Unlock()
	return len(wb.tabList)
}

// NewTab allocates a new independent archive tab, switches to it, and optionally opens archivePath.
func (wb *Workbench) NewTab(archivePath string) int {
	wb.initTabSystem()
	wb.tabsMu.Lock()
	wb.saveActiveTabSnapshotLocked()
	wb.nextTabSeq++
	newTab := &workspaceTabState{
		ID:            fmt.Sprintf("tab-%d", wb.nextTabSeq),
		Title:         wb.tPeek("tabs.empty"),
		Session:       engine.NewSession(),
		NavHistory:    []navLocation{{viewID: ViewBrowser, layerDepth: 0, dir: ""}},
		NavIndex:      0,
		ExpandedDirs:  map[string]bool{"": true},
		SortBy:        "name",
		SelectedRows:  map[string]bool{},
		FocusedID:     -1,
		CharsetChoice: charset.EncodingAuto,
	}
	wb.tabList = append(wb.tabList, newTab)
	newIdx := len(wb.tabList) - 1
	wb.activeTabIdx = newIdx
	wb.loadTabSnapshotLocked(newTab)
	wb.publishTabInfosLocked()
	wb.tabsMu.Unlock()

	wb.clearPreviewForTabSwitch()
	wb.bumpTabUIEpochs()
	if clean := strings.TrimSpace(archivePath); clean != "" {
		wb.openArchivePathAsync(clean, true)
	}
	return newIdx
}

// SwitchTab saves the current tab's navigation/selection state and activates tab idx.
func (wb *Workbench) SwitchTab(idx int) bool {
	wb.initTabSystem()
	wb.tabsMu.Lock()
	if idx < 0 || idx >= len(wb.tabList) {
		wb.tabsMu.Unlock()
		return false
	}
	if idx == wb.activeTabIdx {
		wb.saveActiveTabSnapshotLocked()
		wb.publishTabInfosLocked()
		wb.tabsMu.Unlock()
		return true
	}
	wb.saveActiveTabSnapshotLocked()
	wb.activeTabIdx = idx
	target := wb.tabList[idx]
	wb.loadTabSnapshotLocked(target)
	wb.publishTabInfosLocked()
	wb.tabsMu.Unlock()

	wb.clearPreviewForTabSwitch()
	wb.bumpTabUIEpochs()
	return true
}

// CloseTab closes tab idx and frees its Session handle; if it's the last tab, it simply clears the active archive.
func (wb *Workbench) CloseTab(idx int) {
	wb.initTabSystem()
	wb.tabsMu.Lock()
	if idx < 0 || idx >= len(wb.tabList) {
		wb.tabsMu.Unlock()
		return
	}
	if len(wb.tabList) <= 1 {
		wb.tabsMu.Unlock()
		wb.CloseActiveArchive()
		wb.SyncTabMetadata()
		return
	}
	closing := wb.tabList[idx]
	if closing.Session != nil {
		closing.Session.Close()
	}
	wb.tabList = append(wb.tabList[:idx], wb.tabList[idx+1:]...)

	// Adjust secondary tab pointer if active in Dual Pane mode.
	secIdx := wb.SecondaryTabIndex.Peek()
	if secIdx == idx {
		secIdx = 0
	} else if secIdx > idx {
		secIdx--
	}
	if secIdx >= len(wb.tabList) {
		secIdx = max(0, len(wb.tabList)-1)
	}
	wb.SecondaryTabIndex.Set(secIdx)

	if wb.activeTabIdx == idx {
		if wb.activeTabIdx >= len(wb.tabList) {
			wb.activeTabIdx = len(wb.tabList) - 1
		}
		wb.loadTabSnapshotLocked(wb.tabList[wb.activeTabIdx])
	} else if wb.activeTabIdx > idx {
		wb.activeTabIdx--
	}
	wb.publishTabInfosLocked()
	wb.tabsMu.Unlock()

	wb.clearPreviewForTabSwitch()
	wb.bumpTabUIEpochs()
}

// OpenArchiveInNewTab focuses an existing tab holding filePath, reuses an empty active tab, or opens a fresh tab.
func (wb *Workbench) OpenArchiveInNewTab(filePath string) {
	wb.initTabSystem()
	clean := filepath.Clean(strings.TrimSpace(filePath))
	if clean == "" {
		return
	}
	wb.tabsMu.Lock()
	for i, t := range wb.tabList {
		if t.Session != nil && t.Session.HasActive() && filepath.Clean(t.Session.ActiveDiskPath()) == clean {
			wb.tabsMu.Unlock()
			wb.SwitchTab(i)
			return
		}
	}
	emptyActive := wb.Session == nil || !wb.Session.HasActive()
	wb.tabsMu.Unlock()

	if emptyActive {
		wb.OpenArchivePathAsync(clean)
		return
	}
	wb.NewTab(clean)
}

func (wb *Workbench) closeAllTabsCleanup() {
	wb.tabsMu.Lock()
	tabs := append([]*workspaceTabState(nil), wb.tabList...)
	activeSess := wb.Session
	wb.tabsMu.Unlock()
	for _, t := range tabs {
		if t.Session != nil && t.Session != activeSess {
			t.Session.Close()
		}
	}
}

func (wb *Workbench) clearPreviewForTabSwitch() {
	wb.previewLastID = -1
	wb.PreviewLoading.Set(false)
	wb.PreviewKind.Set(PreviewEmpty)
	wb.PreviewTitle.Set(wb.tPeek("preview.empty.title"))
	wb.PreviewText.Set("")
	wb.PreviewImageSrc.Set(nil)
	wb.PreviewImageInfo.Set("")
	wb.clearGridThumbCache()
}

func (wb *Workbench) bumpTabUIEpochs() {
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
}

// ToggleBrowserViewMode switches the archive browser between virtualized detail table and thumbnail grid.
func (wb *Workbench) ToggleBrowserViewMode() {
	if wb.BrowserViewMode.Peek() == "grid" {
		wb.BrowserViewMode.Set("list")
	} else {
		wb.BrowserViewMode.Set("grid")
	}
}

// ToggleDualPane toggles side-by-side Dual-Pane workspace mode and provisions a second tab if only one exists.
func (wb *Workbench) ToggleDualPane() {
	wb.initTabSystem()
	next := !wb.DualPaneEnabled.Peek()
	if next {
		wb.tabsMu.Lock()
		if len(wb.tabList) < 2 {
			wb.nextTabSeq++
			wb.tabList = append(wb.tabList, &workspaceTabState{
				ID:            fmt.Sprintf("tab-%d", wb.nextTabSeq),
				Title:         wb.tPeek("tabs.empty"),
				Session:       engine.NewSession(),
				NavHistory:    []navLocation{{viewID: ViewBrowser, layerDepth: 0, dir: ""}},
				ExpandedDirs:  map[string]bool{"": true},
				SortBy:        "name",
				SelectedRows:  map[string]bool{},
				FocusedID:     -1,
				CharsetChoice: charset.EncodingAuto,
			})
			wb.SecondaryTabIndex.Set(1)
		} else {
			cur := wb.SecondaryTabIndex.Peek()
			if cur == wb.activeTabIdx || cur < 0 || cur >= len(wb.tabList) {
				if wb.activeTabIdx == 0 {
					wb.SecondaryTabIndex.Set(1)
				} else {
					wb.SecondaryTabIndex.Set(0)
				}
			}
		}
		wb.publishTabInfosLocked()
		wb.tabsMu.Unlock()
		wb.SecondaryDir.Set("")
		wb.SecondaryFilter.Set("")
	}
	wb.DualPaneEnabled.Set(next)
	wb.SyncTabMetadata()
}

// SetSecondaryTab points the Dual-Pane right browser at tab index idx.
func (wb *Workbench) SetSecondaryTab(idx int) {
	wb.initTabSystem()
	wb.tabsMu.Lock()
	if idx < 0 || idx >= len(wb.tabList) {
		wb.tabsMu.Unlock()
		return
	}
	wb.SecondaryTabIndex.Set(idx)
	wb.publishTabInfosLocked()
	wb.tabsMu.Unlock()
	wb.SecondaryDir.Set("")
}

func (wb *Workbench) secondarySession() (*engine.Session, int) {
	wb.initTabSystem()
	secIdx := wb.SecondaryTabIndex.Peek()
	wb.tabsMu.Lock()
	defer wb.tabsMu.Unlock()
	if len(wb.tabList) == 0 {
		return nil, -1
	}
	if secIdx < 0 || secIdx >= len(wb.tabList) {
		secIdx = 0
	}
	return wb.tabList[secIdx].Session, secIdx
}

// CompareActiveWithSecondaryTab runs the structural + content Archive Diff between Primary and Secondary tabs.
func (wb *Workbench) CompareActiveWithSecondaryTab() {
	secSess, _ := wb.secondarySession()
	if secSess == nil || !secSess.HasActive() {
		wb.TriggerCompareWithArchive()
		return
	}
	p := secSess.ActiveDiskPath()
	if p == "" {
		wb.TriggerCompareWithArchive()
		return
	}
	wb.CompareActiveWithFile(p)
}

func (wb *Workbench) clearGridThumbCache() {
	wb.thumbMu.Lock()
	wb.thumbCache = nil
	wb.thumbMu.Unlock()
}

func (wb *Workbench) getOrRequestGridThumbnail(id vfs.EntryID, entryPath string, rawSize int64) ui.ImageSource {
	ext := strings.ToLower(path.Ext(entryPath))
	if !isPreviewImageExt(ext) || rawSize <= 0 || rawSize > 8<<20 {
		return nil
	}
	epoch := wb.ArchiveEpoch.Peek()
	key := fmt.Sprintf("%d:%d", epoch, id)

	wb.thumbMu.Lock()
	if wb.thumbCache == nil {
		wb.thumbCache = make(map[string]thumbCacheEntry, 64)
	}
	if len(wb.thumbCache) > 128 {
		wb.thumbCache = make(map[string]thumbCacheEntry, 64)
	}
	if ent, ok := wb.thumbCache[key]; ok {
		wb.thumbMu.Unlock()
		return ent.src
	}
	wb.thumbCache[key] = thumbCacheEntry{archiveEpoch: epoch, loading: true}
	wb.thumbMu.Unlock()

	go func() {
		data, _, _, err := wb.Session.ReadEntryPreviewWithLimit(context.Background(), id, 8<<20)
		var decoded ui.ImageSource
		if err == nil && len(data) > 0 {
			if img, dErr := ui.DecodeImage(data); dErr == nil {
				decoded = img
			}
		}
		wb.postUI(func() {
			wb.thumbMu.Lock()
			if wb.thumbCache != nil && wb.ArchiveEpoch.Peek() == epoch {
				wb.thumbCache[key] = thumbCacheEntry{archiveEpoch: epoch, src: decoded, loading: false}
			}
			wb.thumbMu.Unlock()
			wb.ThumbEpoch.Update(func(v uint64) uint64 { return v + 1 })
		})
	}()
	return nil
}

func cloneStringBoolMap(m map[string]bool) map[string]bool {
	if len(m) == 0 {
		return map[string]bool{}
	}
	cp := make(map[string]bool, len(m))
	for k, v := range m {
		if v {
			cp[k] = true
		}
	}
	return cp
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
