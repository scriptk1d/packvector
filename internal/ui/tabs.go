// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	mytransfer "github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/table"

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

// renderArchiveTabStrip renders the square-cornered 28px multi-archive tab bar + Grid & Dual-Pane switches.
func (wb *Workbench) renderArchiveTabStrip() {
	ui.Show(func() bool { return wb.ActiveView.Get() == ViewBrowser }, func() {
		ui.Row().
			Label("Archive Tab Strip").
			Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 8),
				s.Gap(6),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Overflow(s.Clip),
			).
			Children(func() {
				// Left: Open Tabs + New Tab button
				ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Height(s.Fill), s.Align(s.Center), s.Gap(2), s.Overflow(s.Clip)).Children(func() {
					ui.Dynamic(func() {
						_ = wb.Language.Get()
						_ = wb.ArchiveEpoch.Get()
						tabs := wb.TabInfos.Get()
						if len(tabs) == 0 {
							hasArc := false
							fmtID := ""
							depth := 0
							if wb.Session != nil {
								if _, caps, stackNames, ok := wb.Session.ActiveLayerMeta(); ok {
									hasArc = true
									fmtID = caps.FormatID
									depth = len(stackNames)
								}
							}
							tabs = []TabInfo{{
								Index:      0,
								ID:         "tab-1",
								Title:      wb.defaultTabTitle(wb.Session),
								HasArchive: hasArc,
								FormatID:   fmtID,
								StackDepth: depth,
								Active:     true,
							}}
						}

						for _, tb := range tabs {
							tCopy := tb
							if tCopy.Active && wb.Session != nil {
								tCopy.Title = wb.defaultTabTitle(wb.Session)
								if _, caps, stackNames, ok := wb.Session.ActiveLayerMeta(); ok {
									tCopy.HasArchive = true
									tCopy.FormatID = caps.FormatID
									tCopy.StackDepth = len(stackNames)
								} else {
									tCopy.HasArchive = false
									tCopy.FormatID = ""
									tCopy.StackDepth = 0
								}
							}
							bg := s.Palette.Surface.Alpha(0.55)
							fg := s.Palette.TextMuted
							borderCol := s.Palette.Border
							if tCopy.Active {
								bg = s.Palette.Surface
								fg = s.Palette.Text
								borderCol = s.Palette.Accent
							}
							ui.Row().
								Key("tab:"+tCopy.ID).
								Style(
									s.Height(22),
									s.Padding(0, 8),
									s.Gap(6),
									s.Align(s.Center),
									s.Radius(0),
									s.Background(bg),
									s.BorderWidth(1),
									s.BorderColor(borderCol),
									s.Shrink(0),
								).
								Children(func() {
									ic := icons.FolderOpen
									icCol := s.Palette.TextMuted
									if tCopy.HasArchive {
										ic = icons.ArchiveZip
										icCol = s.Palette.Accent
									}
									ui.ButtonBase().
										Label("Tab: "+tCopy.Title).
										Tooltip(tCopy.Title).
										OnClick(func() { wb.SwitchTab(tCopy.Index) }).
										Style(s.Height(s.Fill), s.Align(s.Center), s.Gap(5), s.Cursor(s.CursorPointer)).
										Children(func() {
											ui.Icon(ic).Style(s.Width(11), s.Height(11), s.TextColor(icCol), s.Shrink(0))
											ui.Text(tCopy.Title).Style(
												s.FontSize(10.5),
												s.FontWeight(s.Semibold),
												s.TextColor(fg),
												s.SingleLine(true),
												s.MaxWidth(155),
											)
											if tCopy.FormatID != "" {
												ui.Text(tCopy.FormatID).Style(
													s.Font("monospace"),
													s.FontSize(8.5),
													s.TextColor(s.Palette.Accent),
													s.Background(s.Palette.Accent.Alpha(0.12)),
													s.Padding(0, 4),
													s.SingleLine(true),
												)
											}
										})
									if len(tabs) > 1 || tCopy.HasArchive {
										ui.ButtonBase().
											Label("Close Tab: "+tCopy.ID).
											Tooltip(wb.tPeek("tabs.close.tip")).
											OnClick(func() { wb.CloseTab(tCopy.Index) }).
											Style(
												s.Width(14),
												s.Height(14),
												s.Align(s.Center),
												s.Justify(s.Center),
												s.Radius(0),
												s.TextColor(s.Palette.TextMuted),
												s.Hover(s.Background(s.Palette.Danger.Alpha(0.18)), s.TextColor(s.Palette.Danger)),
												s.Cursor(s.CursorPointer),
											).
											Children(func() {
												ui.Icon(icons.Close).Style(s.Width(9), s.Height(9))
											})
									}
								})
						}

						renderSquareHeaderBtn(wb.tPeek("tabs.new"), icons.Plus, wb.tPeek("tabs.new.tip"), func() {
							wb.NewTab("")
						})
					})
				})

				// Right: Grid/List mode & Dual-Pane switches
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
					ui.Dynamic(func() {
						_ = wb.Language.Get()
						isGrid := wb.BrowserViewMode.Get() == "grid"
						lbl := wb.tPeek("browser.mode.grid")
						if isGrid {
							lbl = wb.tPeek("browser.mode.list")
						}
						renderSquareHeaderBtn(lbl, icons.Display, wb.tPeek("browser.mode.tip"), func() {
							wb.ToggleBrowserViewMode()
						})

						dual := wb.DualPaneEnabled.Get()
						dualLbl := wb.tPeek("dual_pane.toggle")
						renderTabTogglePill(dualLbl, icons.SplitH, dual, wb.tPeek("dual_pane.toggle.tip"), func() {
							wb.ToggleDualPane()
						})
					})
				})
			})
	})
}

func renderTabTogglePill(label string, ic *ui.SVG, active bool, tip string, onClick func()) {
	bg := s.Palette.Surface
	fg := s.Palette.TextMuted
	bd := s.Palette.Border
	if active {
		bg = s.Palette.Accent.Alpha(0.18)
		fg = s.Palette.Accent
		bd = s.Palette.Accent
	}
	ui.ButtonBase().
		Label(label).
		Tooltip(tip).
		OnClick(onClick).
		Style(
			s.Height(21),
			s.Padding(0, 7),
			s.Gap(4),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(0),
			s.Background(bg),
			s.TextColor(fg),
			s.BorderWidth(1),
			s.BorderColor(bd),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			if ic != nil {
				ui.Icon(ic).Style(s.Width(11), s.Height(11), s.Shrink(0))
			}
			ui.Text(label).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.SingleLine(true))
		})
}

// renderEntryGridViewport renders the current folder/search rows as an interactive thumbnail & vector-badge card grid.
func (wb *Workbench) renderEntryGridViewport(rows []engine.EntryRow) {
	ui.ScrollView().
		Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(s.Palette.Background)).
		Children(func() {
			ui.Dynamic(func() {
				_ = wb.ThumbEpoch.Get()
				_ = wb.Language.Get()
				selRow := wb.SelectedRow.Get()
				selMap := wb.SelectedRows.Get()
				ui.Row().Style(
					s.Width(s.Fill),
					s.Wrap(true),
					s.Gap(8),
					s.Padding(10),
					s.Align(s.Start),
				).Children(func() {
					for _, item := range rows {
						r := item
						isParentNav := r.Key == ParentNavRowKey
						isSelected := r.Key == selRow || selMap[r.Key]
						bg := s.Palette.Surface
						bd := s.Palette.Border
						if isSelected {
							bg = s.Palette.Accent.Alpha(0.14)
							bd = s.Palette.Accent
						}

						var thumb ui.ImageSource
						if !r.IsDir && r.HasEntryID {
							thumb = wb.getOrRequestGridThumbnail(r.ID, r.FullPath, r.RawSize)
						}

						ui.Column().
							Key("grid:"+r.Key).
							PopoverMenu(func(m *ui.Menu) {
								applySquareMenuTheme(m)
								wb.populateFileRowContextMenu(m, r)
							}).
							DragStartDistance(6).
							DragDataFrom(func() mytransfer.Data {
								return wb.DragDataForRow(r)
							}).
							OnClick(func() {
								wb.SplitTree.ActivePaneID.Set(PaneFiles)
								wb.SelectedRow.Set(r.Key)
								if !isParentNav && r.HasEntryID && !r.IsDir {
									wb.FocusedID.Set(int(r.ID))
									if wb.IsPaneVisible(PanePreview) {
										wb.LoadPreviewAsync(r.ID)
									}
								}
								if wb.DblClick.RegisterClick("grid:" + r.Key) {
									if isParentNav {
										wb.NavigateUp()
									} else if r.IsDir {
										wb.NavigateToDir(r.FullPath)
									} else if r.Flags&vfs.EntryFlagNestedHint != 0 && r.HasEntryID {
										wb.drillIntoNestedAsync(r)
									} else if r.HasEntryID {
										wb.OpenPreviewForEntry(r.ID, false)
									}
								}
							}).
							Style(
								s.Width(132),
								s.Height(138),
								s.Padding(6),
								s.Gap(5),
								s.Radius(0),
								s.Background(bg),
								s.BorderWidth(1),
								s.BorderColor(bd),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								// Top row: select checkbox + codec pill
								ui.Row().Style(s.Width(s.Fill), s.Height(16), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
									if !isParentNav {
										renderSquareCheck(selMap[r.Key], wb.tPeek("table.select_all"), func() {
											table.ToggleRowKey(wb.SelectedRows, r.Key)
										})
									} else {
										ui.Box().Style(s.Width(12))
									}
									if !r.IsDir && r.RawSize >= 0 {
										ui.Text(explorer.FormatSize(r.RawSize)).Style(
											s.Font("monospace"),
											s.FontSize(9),
											s.TextColor(s.Palette.TextMuted),
											s.SingleLine(true),
										)
									}
								})

								// Middle visual preview tile
								ui.Box().Style(
									s.Width(s.Fill),
									s.Height(74),
									s.Align(s.Center),
									s.Justify(s.Center),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Overflow(s.Clip),
								).Children(func() {
									if thumb != nil {
										imgRef := thumb
										ui.Image(func() ui.ImageSource { return imgRef }).Fit(ui.Contain).Style(s.Width(s.Fill), s.Height(s.Fill))
									} else {
										ic, col := entryBadgeIconAndColor(r)
										ui.Icon(ic).Style(s.Width(28), s.Height(28), s.TextColor(col))
									}
								})

								// Bottom filename label
								ui.Text(r.Name).Style(
									s.FontSize(10.5),
									s.FontWeight(s.Semibold),
									s.TextColor(s.Palette.Text),
									s.SingleLine(true),
									s.Width(s.Fill),
								)
							})
					}
				})
			})
		})
}

// renderDualPaneBrowserWorkspace mounts Primary Workspace on the left and Secondary Tab Inspector on the right.
func (wb *Workbench) renderDualPaneBrowserWorkspace() {
	splitPct := wb.DualSplitPct
	if splitPct == nil {
		splitPct = ui.NewSignal[float32](50)
		wb.DualSplitPct = splitPct
	}
	ui.Box().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(6)).Children(func() {
		ui.SplitPercent(splitPct,
			func() {
				wb.renderComposableSplitTree()
			},
			func() {
				wb.renderSecondaryBrowserPane()
			},
		).Limits(ui.SplitLimits{FirstMin: 260, SecondMin: 240}).
			Reset(50).
			Style(s.Width(s.Fill), s.Height(s.Fill))
	})
}

func (wb *Workbench) renderSecondaryBrowserPane() {
	ui.Column().
		Label("Secondary Archive Pane").
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.Overflow(s.Clip),
		).
		Children(func() {
			// Header bar with tab selector pills & actions
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(30),
				s.Shrink(0),
				s.Padding(0, 8),
				s.Gap(6),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Grow(1), s.MinWidth(0), s.Overflow(s.Clip)).Children(func() {
					ui.Icon(icons.SplitH).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(func() string { return wb.t("dual_pane.right_title") }).
						Style(s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					ui.Dynamic(func() {
						_ = wb.Language.Get()
						tabs := wb.TabInfos.Get()
						secIdx := wb.SecondaryTabIndex.Get()
						for _, tb := range tabs {
							tCopy := tb
							renderTabTogglePill(tCopy.Title, nil, tCopy.Index == secIdx, tCopy.Title, func() {
								wb.SetSecondaryTab(tCopy.Index)
							})
						}
					})
				})

				ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
					ui.Dynamic(func() {
						_ = wb.Language.Get()
						renderSquareHeaderBtn(wb.tPeek("dual_pane.compare"), icons.Swap, wb.tPeek("dual_pane.compare.tip"), func() {
							wb.CompareActiveWithSecondaryTab()
						})
						renderSquareHeaderBtn(wb.tPeek("dual_pane.focus"), icons.Maximize, wb.tPeek("dual_pane.focus.tip"), func() {
							wb.SwitchTab(wb.SecondaryTabIndex.Peek())
						})
						renderSquareHeaderBtn("", icons.Close, wb.tPeek("dual_pane.close.tip"), func() {
							wb.DualPaneEnabled.Set(false)
						})
					})
				})
			})

			// Secondary filter + breadcrumb bar
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 8),
				s.Gap(6),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.Language.Get()
					dir := wb.SecondaryDir.Get()
					renderBreadcrumbNavIconBtn("Up", wb.tPeek("nav.up"), icons.ArrowUp, dir != "", func() {
						if slash := strings.LastIndexByte(strings.TrimSuffix(dir, "/"), '/'); slash > 0 {
							wb.SecondaryDir.Set(dir[:slash])
						} else {
							wb.SecondaryDir.Set("")
						}
					})
					lbl := "/ (root)"
					if dir != "" {
						lbl = "/" + dir
					}
					ui.Text(lbl).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.Grow(1), s.SingleLine(true))
				})
				ui.Box().Style(s.Width(135), s.Shrink(0)).Children(func() {
					input.Search(wb.SecondaryFilter, input.SearchOptions{
						Placeholder:  func() string { return wb.t("toolbar.filter_placeholder") },
						ClearTooltip: wb.tPeek("toolbar.clear_filter"),
						SearchIcon:   icons.Search,
						ClearIcon:    icons.Close,
					})
				})
			})

			// Secondary rows viewport
			ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Dynamic(func() {
					_ = wb.ArchiveEpoch.Get()
					_ = wb.SecondaryTabIndex.Get()
					_ = wb.Language.Get()
					secSess, _ := wb.secondarySession()
					if secSess == nil || !secSess.HasActive() {
						ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(8)).Children(func() {
							ui.Icon(icons.ArchiveZip).Style(s.Width(24), s.Height(24), s.TextColor(s.Palette.TextMuted))
							ui.Text(wb.tPeek("dual_pane.empty_pane")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							renderSquareHeaderBtn(wb.tPeek("toolbar.open"), icons.FolderOpen, wb.tPeek("toolbar.open.tip"), func() {
								wb.SwitchTab(wb.SecondaryTabIndex.Peek())
								wb.TriggerNativeOpenArchive()
							})
						})
						return
					}
					curDir := wb.SecondaryDir.Get()
					q := wb.SecondaryFilter.Get()
					rows := secSess.QueryRows(curDir, q)
					slices.SortFunc(rows, func(a, b engine.EntryRow) int {
						if a.IsDir != b.IsDir {
							if a.IsDir {
								return -1
							}
							return 1
						}
						return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
					})
					ui.List(
						func() []engine.EntryRow { return rows },
						func(r engine.EntryRow) string { return r.Key },
						func(r engine.EntryRow, _ ui.ListRow) {
							ic, col := entryBadgeIconAndColor(r)
							sizeStr := "-"
							if !r.IsDir && r.RawSize >= 0 {
								sizeStr = explorer.FormatSize(r.RawSize)
							}
							ui.Row().
								OnClick(func() {
									if r.IsDir && wb.DblClick.RegisterClick("sec:"+r.Key) {
										wb.SecondaryDir.Set(r.FullPath)
									}
								}).
								Style(
									s.Width(s.Fill),
									s.Height(26),
									s.Padding(0, 8),
									s.Gap(8),
									s.Align(s.Center),
									s.BorderWidth(0, 0, 1, 0),
									s.BorderColor(s.Palette.Border),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(col), s.Shrink(0))
									ui.Text(r.Name).Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.Grow(1), s.SingleLine(true))
									ui.Text(sizeStr).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
									ui.Text(r.Method).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Width(64), s.SingleLine(true))
								})
						},
					).RowHeight(26).Style(s.Width(s.Fill), s.Height(s.Fill))
				})
			})
		})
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
