// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"runtime"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/dialog"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/table"
	"github.com/scriptk1d/nothing/window"

	"github.com/scriptk1d/packvector/assets"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/pkg/updater"
)

var (
	// Monochrome archive-zipper silhouette glyph for 14px tinted titlebar BrandIcon
	// (full-color assets.IconSVG/PNG256 is used for OS window/dock/welcome icon).
	svgPackVectorTitleGlyph = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">` +
			`<rect x="3" y="6" width="18" height="14" rx="0"/>` +
			`<path d="M6 3.5h12"/>` +
			`<path d="M12 6v14"/>` +
			`<path d="M10.5 9.5h1.5M12 12.5h1.5"/>` +
			`<rect x="10" y="14.5" width="4" height="3.5" rx="0"/>` +
			`</svg>`))
	imgPackVectorBrand = func() ui.ImageSource {
		src, _ := ui.DecodeImage(assets.IconPNG256())
		return src
	}()
	svgBreadcrumbUp = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 2.5 3.25 7.25l1.06 1.06 2.94-2.94V13.5h1.5V5.37l2.94 2.94 1.06-1.06z"/></svg>`))
	svgTreeChevronRight = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6 4l4 4-4 4"/></svg>`))
	svgTreeChevronDown = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l4 4 4-4"/></svg>`))
	svgCheckMark = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 8.5L6.5 11.5L12.5 4.5"/></svg>`))
	svgStorageChart = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">` +
			`<path d="M13.5 8.5A5.5 5.5 0 1 1 7.5 2.5"/>` +
			`<path d="M13.5 6.5A5.5 5.5 0 0 0 9.5 2.5v4h4z"/>` +
			`</svg>`))
	svgMinimizeLine = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M3.5 11h9"/></svg>`))
)

// RenderRootView builds the square-cornered, freely composable GPU workbench tree.
func (wb *Workbench) RenderRootView() {
	wb.UICtx = ui.Current()
	if wb.UICtx != nil {
		wb.UICtx.SetMenuPresentation(ui.PopoverMenus)
	}
	wb.StartPendingInitialArchive()
	wb.bindToastAutoDismiss()
	nothing.BindThemeAndZoom(wb.ThemeMgr, wb.ZoomCtrl)
	wb.mountCommandPalette()

	// Cross-platform Mouse Side Buttons (X11/Wayland button 8/9, Windows XBUTTON1/2, macOS Back/Forward)
	// arrive as ui.KeyBack and ui.KeyForward window shortcuts in mygo!
	ui.Shortcut(0, ui.KeyBack, func() {
		if !wb.AnyModalOpen() {
			wb.NavigateBack()
		}
	})
	ui.Shortcut(0, ui.KeyForward, func() {
		if !wb.AnyModalOpen() {
			wb.NavigateForward()
		}
	})
	ui.Shortcut(ui.Alt, ui.KeyLeft, func() {
		if !wb.AnyModalOpen() {
			wb.NavigateBack()
		}
	})
	ui.Shortcut(ui.Alt, ui.KeyRight, func() {
		if !wb.AnyModalOpen() {
			wb.NavigateForward()
		}
	})
	ui.Shortcut(ui.Super, ui.KeyBracketLeft, func() {
		if !wb.AnyModalOpen() {
			wb.NavigateBack()
		}
	})
	ui.Shortcut(ui.Super, ui.KeyBracketRight, func() {
		if !wb.AnyModalOpen() {
			wb.NavigateForward()
		}
	})
	ui.Shortcut(ui.Alt, ui.KeyUp, func() {
		if !wb.AnyModalOpen() {
			wb.NavigateUp()
		}
	})
	ui.Shortcut(0, ui.KeyBackspace, func() {
		if !wb.AnyModalOpen() && !ui.Current().FocusTakesText() {
			wb.NavigateUp()
		}
	})
	ui.Shortcut(0, ui.KeyF2, func() {
		if !wb.AnyModalOpen() && !ui.Current().FocusTakesText() && wb.ActiveView.Peek() == ViewBrowser {
			if target := wb.primarySelectedArchivePath(); target != "" {
				wb.OpenRenameModal(target)
			}
		}
	})
	ui.Shortcut(0, ui.KeyDelete, func() {
		if !wb.AnyModalOpen() && !ui.Current().FocusTakesText() && wb.ActiveView.Peek() == ViewBrowser {
			if paths := wb.activeSelectedArchivePaths(); len(paths) > 0 {
				wb.RequestDeletePaths(paths)
			}
		}
	})
	ui.Shortcut(0, ui.KeyF5, func() {
		wb.RefreshActiveView()
	})
	ui.Shortcut(0, ui.KeyEscape, func() {
		wb.handleEscapeKey()
	})

	// Standard desktop editing & navigation shortcuts (Cmd = Ctrl on Linux/Windows, Super on macOS)
	ui.Shortcut(ui.Cmd, ui.KeyS, func() {
		wb.HandleGlobalSave()
	})
	ui.Shortcut(ui.Cmd, ui.KeyZ, func() {
		if !ui.Current().FocusTakesText() {
			wb.HandleGlobalUndo()
		}
	})
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyZ, func() {
		if !ui.Current().FocusTakesText() {
			wb.HandleGlobalRedo()
		}
	})
	ui.Shortcut(ui.Ctrl, ui.KeyY, func() {
		wb.HandleGlobalRedo()
	})
	ui.Shortcut(ui.Cmd, ui.KeyA, func() {
		if wb.AnyModalOpen() || ui.Current().FocusTakesText() {
			return
		}
		if wb.IsPaneVisible(PanePreview) && wb.PreviewKind.Peek() == PreviewHex && wb.SplitTree.ActivePaneID.Peek() == PanePreview && wb.HexState != nil {
			if n := len(wb.HexState.Data.Peek()); n > 0 {
				wb.HexState.CursorOffset.Set(0)
				wb.HexState.SelectEnd.Set(n - 1)
				wb.PreviewHexNibble.Set(0)
			}
			return
		}
		if wb.ActiveView.Peek() == ViewBrowser {
			wb.SelectAllCurrentDirRows()
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyC, func() {
		if wb.AnyModalOpen() || ui.Current().FocusTakesText() {
			return
		}
		if wb.IsPaneVisible(PanePreview) && wb.PreviewKind.Peek() == PreviewHex && wb.SplitTree.ActivePaneID.Peek() == PanePreview {
			wb.CopySelectedHexBytes(false)
			return
		}
		if wb.ActiveView.Peek() == ViewBrowser {
			wb.CopyActiveBrowserSelection()
		}
	})
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyC, func() {
		if wb.AnyModalOpen() || ui.Current().FocusTakesText() {
			return
		}
		if wb.IsPaneVisible(PanePreview) && wb.PreviewKind.Peek() == PreviewHex {
			wb.CopySelectedHexBytes(true)
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyV, func() {
		if wb.AnyModalOpen() || ui.Current().FocusTakesText() {
			return
		}
		if wb.IsPaneVisible(PanePreview) && wb.PreviewKind.Peek() == PreviewHex {
			wb.PasteHexBytesFromClipboard()
		}
	})

	// Window-wide archive, search, view, and zoom shortcuts
	ui.Shortcut(ui.Cmd, ui.KeyK, func() { wb.CmdPalette.Toggle() })
	ui.Shortcut(ui.Cmd, ui.KeyF, func() {
		if !ui.Current().FocusTakesText() {
			wb.OpenGlobalSearchModal()
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyD, func() {
		if !ui.Current().FocusTakesText() {
			wb.TriggerCompareWithArchive()
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyO, func() { wb.TriggerNativeOpenArchive() })
	ui.Shortcut(ui.Cmd, ui.KeyW, func() {
		if wb.TabCount() > 1 {
			wb.CloseTab(wb.ActiveTabIndex.Peek())
		} else {
			wb.CloseActiveArchive()
		}
	})
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyT, func() { wb.NewTab("") })
	ui.Shortcut(ui.Cmd|ui.Alt, ui.KeyT, func() { wb.NewTab("") })
	ui.Shortcut(0, ui.KeyF3, func() { wb.ToggleDualPane() })
	ui.Shortcut(ui.Cmd, ui.KeyN, func() { wb.PackModal.Set(true) })
	ui.Shortcut(ui.Cmd, ui.KeyE, func() { wb.TriggerExtractToFolder() })
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyE, func() { wb.OpenExtractOptionsModal(nil) })
	ui.Shortcut(ui.Cmd, ui.KeyL, func() { wb.OpenEncryptConvertModal(true) })
	ui.Shortcut(ui.Cmd, ui.KeyT, func() { wb.TriggerTestIntegrity(nil) })
	ui.Shortcut(ui.Cmd, ui.KeyP, func() { wb.TogglePreviewInspector() })
	ui.Shortcut(ui.Cmd, ui.KeyJ, func() { wb.ToggleTransferPanel() })
	ui.Shortcut(ui.Alt, ui.KeyEnter, func() {
		if !wb.AnyModalOpen() && wb.Session.HasActive() {
			wb.OpenEntryPropertiesModal(wb.SelectedRow.Peek())
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyR, func() { wb.RefreshActiveView() })
	ui.Shortcut(ui.Cmd, ui.KeyComma, func() { wb.ApplyWorkspacePreset(ViewSettings) })
	ui.Shortcut(ui.Cmd, ui.Key1, func() { wb.ApplyWorkspacePreset(ViewBrowser) })
	ui.Shortcut(ui.Cmd, ui.Key2, func() { wb.ApplyWorkspacePreset(ViewStructure) })
	ui.Shortcut(ui.Cmd, ui.Key3, func() { wb.ApplyWorkspacePreset(ViewAudit) })
	ui.Shortcut(ui.Cmd, ui.Key4, func() { wb.ApplyWorkspacePreset(ViewSettings) })
	ui.Shortcut(ui.Cmd, ui.KeyEqual, func() {
		wb.ZoomCtrl.Step(1)
		wb.ApplyAndSaveSettings()
	})
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyEqual, func() {
		wb.ZoomCtrl.Step(1)
		wb.ApplyAndSaveSettings()
	})
	ui.Shortcut(ui.Cmd, ui.KeyMinus, func() {
		wb.ZoomCtrl.Step(-1)
		wb.ApplyAndSaveSettings()
	})
	ui.Shortcut(ui.Cmd, ui.Key0, func() {
		wb.ZoomCtrl.Reset()
		wb.ApplyAndSaveSettings()
	})

	ui.Column().
		OnFileDrop(func(paths []string) {
			wb.HandleDroppedPaths(paths)
		}).
		OnPointer(func(ev ui.PointerEvent) {
			if ev.Kind == ui.PointerPress && !wb.AnyModalOpen() {
				if ev.Button == 3 {
					wb.NavigateBack()
				} else if ev.Button == 4 {
					wb.NavigateForward()
				}
			}
		}).
		OnKey(func(ev ui.KeyEvent) bool {
			if !wb.AnyModalOpen() && !ui.Current().FocusTakesText() && wb.ActiveView.Peek() == ViewBrowser {
				if ev.Mods == 0 && ev.Key == ui.KeyEnter {
					return wb.activateFocusedOrSelectedBrowserRow()
				}
				if ev.Mods == ui.Alt && ev.Key == ui.KeyEnter && wb.Session.HasActive() {
					wb.OpenEntryPropertiesModal(wb.SelectedRow.Peek())
					return true
				}
				if ev.Key == ui.KeyUp && (ev.Mods == 0 || ev.Mods == ui.Shift) {
					return wb.MoveSelectedBrowserRow(-1, ev.Mods == ui.Shift)
				}
				if ev.Key == ui.KeyDown && (ev.Mods == 0 || ev.Mods == ui.Shift) {
					return wb.MoveSelectedBrowserRow(1, ev.Mods == ui.Shift)
				}
				if ev.Mods == 0 && ev.Key == ui.KeySpace {
					if key := wb.SelectedRow.Peek(); key != "" && key != ParentNavRowKey {
						table.ToggleRowKey(wb.SelectedRows, key)
						return true
					}
				}
			}
			return false
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Radius(0),
			s.Position(s.Relative),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.Overflow(s.Clip),
		).
		Children(func() {
			var barSig ui.Reader[ui.TitleBar]
			if cur := ui.Current(); cur != nil {
				barSig = cur.TitleBar()
			}
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				var b ui.TitleBar
				if barSig != nil {
					b = barSig.Get()
				}
				barH := max(b.Height, float32(30))
				ui.Row().Style(s.Width(s.Fill), s.Height(barH), s.Shrink(0), s.Radius(0)).Children(func() {
					if b.Left > 0 {
						ui.Box().
							Label("Window Controls Inset").
							DragWindow().
							Style(
								s.Width(b.Left),
								s.Height(barH),
								s.Shrink(0),
								s.Radius(0),
								s.Background(s.Palette.Surface),
								s.BorderWidth(0, 0, 1, 0),
								s.BorderColor(s.Palette.Border),
							)
					}
					ui.Box().Style(s.Grow(1), s.Basis(0), s.MinWidth(0), s.Height(barH), s.Radius(0)).Children(func() {
						window.RenderTitleBar(window.TitleBarConfig{
							BrandIcon:     svgPackVectorTitleGlyph,
							BrandTitle:    "packvector",
							VersionBadge:  "v" + updater.AppVersion,
							Height:        barH,
							EnableOSDrag:  true,
							ShowWinChrome: runtime.GOOS != "darwin",
							Menus: []window.MenuSpec{
								{Label: wb.tPeek("menu.archive"), Populate: func(m *ui.Menu) {
									hasArc := wb.Session.HasActive()
									writable, _, _ := wb.Session.CanMutateInPlace()
									m.Item(wb.tPeek("menu.open_archive")).OnClick(func() { wb.TriggerNativeOpenArchive() })
									m.Submenu(wb.tPeek("recent.title"), func(sub *ui.Menu) {
										recents := wb.RecentArchives.Peek()
										if len(recents) == 0 {
											sub.Item(wb.tPeek("recent.empty")).Disabled(true)
										} else {
											for _, rec := range recents {
												rCopy := rec
												lbl := rCopy.Name
												if rCopy.Pinned {
													lbl = "[Pinned] " + lbl
												}
												sub.Item(lbl).OnClick(func() {
													wb.OpenArchivePathAsync(rCopy.Path)
												})
											}
											sub.Separator()
											sub.Item(wb.tPeek("recent.remove") + " All").OnClick(func() {
												wb.ClearRecentArchives()
											})
										}
									})
									m.Item(wb.tPeek("menu.create_archive")).OnClick(func() { wb.PackModal.Set(true) })
									m.Item(wb.tPeek("menu.close_archive")).Disabled(!hasArc).OnClick(func() { wb.CloseActiveArchive() })
									m.Separator()
									m.Item(wb.tPeek("menu.extract_here")).Disabled(!hasArc).OnClick(func() { wb.TriggerExtractHere() })
									m.Item(wb.tPeek("menu.extract_to")).Disabled(!hasArc).OnClick(func() { wb.TriggerExtractToFolder() })
									m.Item(wb.tPeek("extract.title") + "...").Disabled(!hasArc).OnClick(func() { wb.OpenExtractOptionsModal(nil) })
									m.Separator()
									m.Item(wb.tPeek("menu.add_files")).Disabled(!writable).OnClick(func() { wb.TriggerAddFilesToArchive(wb.CurrentDir.Peek()) })
									m.Item(wb.tPeek("menu.add_folder")).Disabled(!writable).OnClick(func() { wb.TriggerAddFolderToArchive(wb.CurrentDir.Peek()) })
									m.Item(wb.tPeek("menu.new_folder")).Disabled(!writable).OnClick(func() { wb.OpenNewFolderModal(wb.CurrentDir.Peek()) })
									m.Item(wb.tPeek("menu.rename")).Disabled(!writable || wb.primarySelectedArchivePath() == "").OnClick(func() {
										wb.OpenRenameModal(wb.primarySelectedArchivePath())
									})
									totalEntries, _, _, _ := wb.Session.ActiveStats()
									m.Item(wb.tPeek("menu.batch_rename")).Disabled(!writable || totalEntries == 0).OnClick(func() {
										wb.OpenBatchRenameModal(wb.activeSelectedArchivePaths())
									})
									m.Item(wb.tPeek("menu.delete")).Danger().Disabled(!writable || len(wb.activeSelectedArchivePaths()) == 0).OnClick(func() {
										wb.RequestDeletePaths(wb.activeSelectedArchivePaths())
									})
									m.Item(wb.tPeek("menu.clean_junk")).Disabled(!writable).OnClick(func() {
										wb.CleanOSJunkInActive()
									})
									m.Separator()
									m.Item(wb.tPeek("menu.encrypt_convert")).Disabled(!hasArc).OnClick(func() {
										wb.OpenEncryptConvertModal(true)
									})
									m.Item(wb.tPeek("menu.test_integrity")).Disabled(!hasArc).OnClick(func() {
										wb.TriggerTestIntegrity(nil)
									})
									m.Item(wb.tPeek("menu.find_archive")).Disabled(!hasArc).OnClick(func() {
										wb.OpenGlobalSearchModal()
									})
									m.Item(wb.tPeek("menu.compare_archive")).Disabled(!hasArc).OnClick(func() {
										wb.TriggerCompareWithArchive()
									})
									m.Item(wb.tPeek("menu.recovery_record")).Disabled(!hasArc).OnClick(func() {
										wb.OpenRecoveryModal()
									})
									m.Item(wb.tPeek("menu.properties")).Disabled(!hasArc).OnClick(func() {
										wb.OpenArchiveInfoModal()
									})
									m.Separator()
									m.Item(wb.tPeek("menu.settings")).OnClick(func() {
										wb.ApplyWorkspacePreset(ViewSettings)
									})
								}},
								{Label: wb.tPeek("menu.tools"), Populate: func(m *ui.Menu) {
									hasArc := wb.Session.HasActive()
									writable, _, _ := wb.Session.CanMutateInPlace()
									m.Item(wb.tPeek("menu.tools.security")).OnClick(func() {
										wb.ApplyWorkspacePreset(ViewAudit)
									})
									m.Item(wb.tPeek("menu.tools.storage")).OnClick(func() {
										wb.ApplyWorkspacePreset(ViewStructure)
									})
									m.Item(wb.tPeek("menu.tools.benchmark")).OnClick(func() {
										wb.OpenBenchModal()
									})
									m.Item(wb.tPeek("pwdbook.title") + "...").OnClick(func() {
										wb.OpenPasswordBookModal()
									})
									m.Separator()
									m.Item(wb.tPeek("menu.test_integrity")).Disabled(!hasArc).OnClick(func() {
										wb.TriggerTestIntegrity(nil)
									})
									m.Item(wb.tPeek("menu.find_archive")).Disabled(!hasArc).OnClick(func() {
										wb.OpenGlobalSearchModal()
									})
									m.Item(wb.tPeek("menu.compare_archive")).Disabled(!hasArc).OnClick(func() {
										wb.TriggerCompareWithArchive()
									})
									m.Item(wb.tPeek("menu.encrypt_convert")).Disabled(!hasArc).OnClick(func() {
										wb.OpenEncryptConvertModal(true)
									})
									m.Item(wb.tPeek("menu.clean_junk")).Disabled(!writable).OnClick(func() {
										wb.CleanOSJunkInActive()
									})
									m.Separator()
									m.Item(wb.tPeek("entryprop.title") + "...").Disabled(!hasArc || wb.SelectedRow.Peek() == "" || wb.SelectedRow.Peek() == ParentNavRowKey).OnClick(func() {
										wb.OpenEntryPropertiesModal(wb.SelectedRow.Peek())
									})
									m.Item(wb.tPeek("menu.properties")).Disabled(!hasArc).OnClick(func() {
										wb.OpenArchiveInfoModal()
									})
									m.Item(wb.tPeek("menu.settings")).OnClick(func() {
										wb.ApplyWorkspacePreset(ViewSettings)
									})
								}},
								{Label: wb.tPeek("menu.panels"), Populate: func(m *ui.Menu) {
									m.Item(wb.tPeek("menu.panels.preview_right")).OnClick(func() { wb.DockPanel(PanePreview, layout.SplitRight) })
									m.Item(wb.tPeek("menu.panels.preview_bottom")).OnClick(func() { wb.DockPanel(PanePreview, layout.SplitDown) })
									m.Item(wb.tPeek("menu.panels.preview_float")).OnClick(func() { wb.FloatPanel(PanePreview) })
									m.Item(wb.tPeek("menu.panels.preview_hide")).OnClick(func() { wb.CollapsePanel(PanePreview) })
									m.Separator()
									m.Item(wb.tPeek("menu.panels.tree_left")).OnClick(func() { wb.DockPanel(PaneDirTree, layout.SplitLeft) })
									m.Item(wb.tPeek("menu.panels.tree_float")).OnClick(func() { wb.FloatPanel(PaneDirTree) })
									m.Item(wb.tPeek("menu.panels.tree_hide")).OnClick(func() { wb.CollapsePanel(PaneDirTree) })
									m.Separator()
									m.Item(wb.tPeek("menu.panels.structure_split")).OnClick(func() { wb.DockPanel(PaneStructure, layout.SplitRight) })
									m.Item(wb.tPeek("menu.panels.structure_float")).OnClick(func() { wb.FloatPanel(PaneStructure) })
									m.Item(wb.tPeek("menu.panels.audit_split")).OnClick(func() { wb.DockPanel(PaneAudit, layout.SplitRight) })
									m.Item(wb.tPeek("menu.panels.audit_float")).OnClick(func() { wb.FloatPanel(PaneAudit) })
									m.Item(wb.tPeek("menu.panels.settings_split")).OnClick(func() { wb.DockPanel(PaneSettings, layout.SplitRight) })
									m.Item(wb.tPeek("menu.panels.settings_float")).OnClick(func() { wb.FloatPanel(PaneSettings) })
									m.Separator()
									m.Item(wb.tPeek("menu.panels.tile")).OnClick(func() { wb.FloatMgr.TileGrid() })
									m.Item(wb.tPeek("menu.panels.equalize")).OnClick(func() { wb.SplitTree.Equalize() })
									m.Item(wb.tPeek("menu.panels.reset")).OnClick(func() {
										wb.FloatMgr.CloseAll()
										wb.ApplyWorkspacePreset(ViewBrowser)
									})
								}},
								{Label: wb.tPeek("menu.view"), Populate: func(m *ui.Menu) {
									m.Item(wb.tPeek("menu.view.zoom_in")).OnClick(func() {
										wb.ZoomCtrl.Step(1)
										wb.ApplyAndSaveSettings()
									})
									m.Item(wb.tPeek("menu.view.zoom_out")).OnClick(func() {
										wb.ZoomCtrl.Step(-1)
										wb.ApplyAndSaveSettings()
									})
									m.Separator()
									m.Item(wb.tPeek("menu.view.zoom_reset")).OnClick(func() {
										wb.ZoomCtrl.Reset()
										wb.ApplyAndSaveSettings()
									})
								}},
								{Label: wb.tPeek("menu.language"), Populate: func(m *ui.Menu) {
									m.Item(wb.tPeek("menu.lang.auto")).OnClick(func() {
										wb.SetLanguage(i18n.LangAuto)
									})
									m.Separator()
									for _, lang := range i18n.SupportedLanguages() {
										lCopy := lang
										m.Item(lCopy.NativeName).OnClick(func() {
											wb.SetLanguage(lCopy.Code)
										})
									}
								}},
								{Label: wb.tPeek("menu.help"), Populate: func(m *ui.Menu) {
									m.Item(wb.tPeek("menu.help.check_updates")).OnClick(func() {
										wb.CheckForUpdatesAsync(true)
									})
									m.Item(wb.tPeek("menu.help.about")).OnClick(func() {
										wb.OpenAboutModal(false)
									})
									m.Separator()
									m.Item(wb.tPeek("menu.help.github")).OnClick(func() {
										wb.OpenExternalURL(updater.AppGitHubRepoURL)
									})
								}},
							},
							Controls: window.WindowControlsConfig{
								Window:    wb.MainWin,
								Maximized: wb.WinMaximized,
							},
						})
					})
					if b.Right > 0 {
						ui.Box().
							DragWindow().
							Style(
								s.Width(b.Right),
								s.Height(barH),
								s.Shrink(0),
								s.Radius(0),
								s.Background(s.Palette.Surface),
								s.BorderWidth(0, 0, 1, 0),
								s.BorderColor(s.Palette.Border),
							)
					}
				})
			})

			wb.renderUnifiedTopToolbar()
			wb.renderArchiveTabStrip()
			wb.renderTopActivityProgressStrip()

			// Main composable split + floating window host viewport
			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(0),
				s.Grow(1),
				s.MinHeight(0),
				s.Position(s.Relative),
				s.Overflow(s.Clip),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.ArchiveEpoch.Get()
					activePreset := wb.ActiveView.Get()
					dualPane := activePreset == ViewBrowser && wb.DualPaneEnabled.Get()
					if dualPane {
						wb.renderDualPaneBrowserWorkspace()
						return
					}
					if !wb.Session.HasActive() && activePreset != ViewAudit && activePreset != ViewSettings {
						wb.renderWelcomeDropCanvas()
						return
					}
					ui.Box().Style(
						s.Width(s.Fill),
						s.Height(s.Fill),
						s.Padding(6),
					).Children(func() {
						wb.renderComposableSplitTree()
					})
				})

				wb.renderSquareFloatingLayer()
				wb.renderTransferProgressOverlay()
				wb.renderArchiveLoadingOverlay()
			})

			wb.renderBottomStatusBar()
			wb.renderModalsAndDrawers()
			wb.renderCloseGuardModal()
			feedback.RenderToastViewport(wb.ToastMgr)
		})
}

func (wb *Workbench) handleEscapeKey() bool {
	if wb.CancelMarquee() {
		return true
	}
	if wb.CloseGuardModal != nil && wb.CloseGuardModal.Peek() {
		wb.CloseGuardModal.Set(false)
		return true
	}
	if wb.LoadingActive.Peek() {
		wb.CancelActiveLoad()
		return true
	}
	if wb.AuditRunning.Peek() {
		wb.CancelActiveAudit()
		return true
	}
	if wb.RuleEditorModal.Peek() {
		wb.RuleEditorModal.Set(false)
		return true
	}
	if wb.EncryptModal.Peek() {
		wb.EncryptModal.Set(false)
		return true
	}
	if wb.NamePromptModal.Peek() {
		wb.NamePromptModal.Set(false)
		return true
	}
	if wb.DeleteConfirmModal.Peek() {
		wb.DeleteConfirmModal.Set(false)
		return true
	}
	if wb.InfoModal.Peek() {
		wb.InfoModal.Set(false)
		return true
	}
	if wb.SearchModal.Peek() {
		wb.SearchModal.Set(false)
		return true
	}
	if wb.DiffModal.Peek() {
		wb.CloseDiffModal()
		return true
	}
	if wb.RecoveryModal.Peek() {
		if !wb.RecoveryBusy.Peek() {
			wb.RecoveryModal.Set(false)
		}
		return true
	}
	if wb.BenchModal.Peek() {
		if !wb.BenchRunning.Peek() {
			wb.BenchModal.Set(false)
		}
		return true
	}
	if wb.Updater.RestartModalOpen.Peek() {
		if !wb.Updater.Applying.Peek() {
			wb.Updater.RestartModalOpen.Set(false)
		}
		return true
	}
	if wb.AboutModal.Peek() {
		if !wb.Updater.Downloading.Peek() && !wb.Updater.Applying.Peek() {
			wb.AboutModal.Set(false)
		}
		return true
	}
	if wb.PasswordModal.Peek() {
		wb.SubmitPasswordModal(true)
		return true
	}
	if wb.PackModal.Peek() {
		wb.PackModal.Set(false)
		return true
	}
	if wb.ActiveView.Peek() != ViewBrowser {
		wb.ApplyWorkspacePreset(ViewBrowser)
		return true
	}
	return false
}

// renderTopActivityProgressStrip renders a 3px square progress bar beneath the top toolbar for load/extract/pack/audit.
func (wb *Workbench) renderTopActivityProgressStrip() {
	ui.Show(func() bool { return wb.LoadingActive.Get() || wb.TransferActive.Get() || wb.AuditRunning.Get() }, func() {
		ui.Box().Style(
			s.Width(s.Fill),
			s.Height(3),
			s.Shrink(0),
			s.Background(s.Palette.Background),
		).Children(func() {
			ui.Box().Style(
				s.Height(s.Fill),
				s.Dynamic(func() s.Attr {
					if wb.TransferActive.Get() && wb.TransferMode.Get() == "extract" {
						return s.Background(s.Hex("#10b981"))
					}
					return s.Background(s.Palette.Accent)
				}),
				s.Dynamic(func() s.Attr {
					pct := wb.LoadingPercent.Get()
					switch {
					case wb.TransferActive.Get():
						pct = wb.TransferPercent.Get()
					case !wb.LoadingActive.Get():
						pct = wb.AuditProgressPct.Get()
					}
					return s.Width(s.Percent(min(max(pct, 3), 100)))
				}),
			)
		})
	})
}

// renderArchiveLoadingOverlay displays a non-blocking square-cornered loading progress card.
func (wb *Workbench) renderArchiveLoadingOverlay() {
	ui.Show(wb.LoadingActive.Get, func() {
		ui.Box().
			PassThrough(false).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.44)),
			).
			Children(func() {
				ui.Column().Style(
					s.Width(460),
					s.MaxWidth(s.Percent(90)),
					s.Padding(18, 22),
					s.Gap(10),
					s.Radius(0),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Accent),
					s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.48)}),
				).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Icon(icons.ArchiveZip).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Text(func() string { return wb.LoadingTitle.Get() }).
								Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true))
						})
						ui.Text(func() string { return fmt.Sprintf("%.0f%%", wb.LoadingPercent.Get()) }).
							Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Shrink(0))
					})

					ui.Box().Style(
						s.Width(s.Fill),
						s.Height(8),
						s.Radius(0),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Box().Style(
							s.Height(s.Fill),
							s.Radius(0),
							s.Background(s.Palette.Accent),
							s.Dynamic(func() s.Attr {
								return s.Width(s.Percent(min(max(wb.LoadingPercent.Get(), 2), 100)))
							}),
						)
					})

					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
						ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Text(func() string { return wb.LoadingStage.Get() }).
								Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
							ui.Text(func() string { return wb.LoadingDetail.Get() }).
								Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						})
						renderSquareToolbarButton(wb.tPeek("load.cancel"), wb.tPeek("load.cancel.tip"), icons.Close, false, func() {
							wb.CancelActiveLoad()
						})
					})
				})
			})
	})
}

// renderCloseGuardModal protects against closing the window with active tasks or unsaved preview edits (UI3/UI5).
func (wb *Workbench) renderCloseGuardModal() {
	if wb.CloseGuardModal == nil {
		return
	}
	ui.Show(wb.CloseGuardModal.Get, func() {
		ui.Dynamic(func() {
			_ = wb.Language.Get()
			var impacts []string
			if wb.TransferActive.Get() || wb.LoadingActive.Get() || wb.AuditRunning.Get() {
				impacts = append(impacts, wb.tPeek("close_guard.impact_tasks"))
			}
			if wb.HasUnsavedPreviewEdits() {
				impacts = append(impacts, wb.tPeek("close_guard.impact_unsaved"))
			}
			dialog.Confirm(dialog.ConfirmConfig{
				Open:                   wb.CloseGuardModal,
				Title:                  wb.tPeek("close_guard.title"),
				Message:                wb.tPeek("close_guard.msg"),
				Impact:                 strings.Join(impacts, " · "),
				Severity:               dialog.SeverityWarning,
				ConfirmLabel:           wb.tPeek("close_guard.confirm"),
				CancelLabel:            wb.tPeek("pack.cancel"),
				PreventBackdropDismiss: true,
				Width:                  440,
				OnConfirm: func() {
					wb.CloseGuardModal.Set(false)
					if wb.MainWin != nil {
						wb.MainWin.Close()
					}
				},
				OnCancel: func() {
					wb.CloseGuardModal.Set(false)
				},
			})
		})
	})
}
