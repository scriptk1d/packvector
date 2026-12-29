// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"path"
	"runtime"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	mytransfer "github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/palette"
	"github.com/scriptk1d/nothing/table"
	"github.com/scriptk1d/nothing/transfer"
	"github.com/scriptk1d/nothing/tree"
	"github.com/scriptk1d/nothing/window"

	"github.com/scriptk1d/packvector/assets"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/updater"
	"github.com/scriptk1d/packvector/pkg/vfs"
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
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				window.RenderTitleBar(window.TitleBarConfig{
					BrandIcon:     svgPackVectorTitleGlyph,
					BrandTitle:    "packvector",
					VersionBadge:  "v" + updater.AppVersion,
					EnableOSDrag:  true,
					ShowWinChrome: runtime.GOOS != "darwin",
					Menus: []window.MenuSpec{
						{Label: wb.tPeek("menu.archive"), Populate: func(m *ui.Menu) {
							hasArc := wb.Session.HasActive()
							writable, _, _ := wb.Session.CanMutateInPlace()
							m.Item(wb.tPeek("menu.open_archive")).OnClick(func() { wb.TriggerNativeOpenArchive() })
							m.Submenu("Open Recent", func(sub *ui.Menu) {
								recents := wb.RecentArchives.Peek()
								if len(recents) == 0 {
									sub.Item("(Empty)").Disabled(true)
								} else {
									for _, rec := range recents {
										rCopy := rec
										sub.Item(rCopy.Name).OnClick(func() {
											wb.OpenArchivePathAsync(rCopy.Path)
										})
									}
									sub.Separator()
									sub.Item("Clear Recent").OnClick(func() {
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
							m.Item(wb.tPeek("menu.add_files")).Disabled(!hasArc).OnClick(func() { wb.TriggerAddFilesToArchive(wb.CurrentDir.Peek()) })
							m.Item(wb.tPeek("menu.add_folder")).Disabled(!hasArc).OnClick(func() { wb.TriggerAddFolderToArchive(wb.CurrentDir.Peek()) })
							m.Item(wb.tPeek("menu.new_folder")).Disabled(!writable).OnClick(func() { wb.OpenNewFolderModal(wb.CurrentDir.Peek()) })
							m.Item(wb.tPeek("menu.rename")).Disabled(!writable || wb.primarySelectedArchivePath() == "").OnClick(func() {
								wb.OpenRenameModal(wb.primarySelectedArchivePath())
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
			feedback.RenderToastViewport(wb.ToastMgr)
		})
}

func (wb *Workbench) handleEscapeKey() bool {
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

func (wb *Workbench) renderUnifiedTopToolbar() {
	ui.Row().
		Draw(func(_ *ui.Painter, r ui.Rect) {
			wb.updateToolbarWidth(r.W)
		}).
		Style(
			s.Width(s.Fill),
			s.Height(42),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Overflow(s.Clip),
		).
		Children(func() {
			// Left Primary Action Cluster (responsive: wide -> medium -> compact icon-only + overflow menu)
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				tier := wb.ToolbarTier.Get()
				compact := tier == "compact"

				ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
					if compact {
						renderSquareToolbarIconButton(wb.tPeek("toolbar.open"), wb.tPeek("toolbar.open.tip"), icons.FolderOpen, false, func() {
							wb.TriggerNativeOpenArchive()
						})
						renderSquareToolbarIconButton(wb.tPeek("toolbar.extract_here"), wb.tPeek("toolbar.extract_here.tip"), icons.Download, true, func() {
							wb.TriggerExtractHere()
						})
						renderSquareToolbarIconButton(wb.tPeek("toolbar.pack"), wb.tPeek("toolbar.pack.tip"), icons.Plus, false, func() {
							wb.PackModal.Set(true)
						})
					} else {
						renderSquareToolbarButton(wb.tPeek("toolbar.open"), wb.tPeek("toolbar.open.tip"), icons.FolderOpen, false, func() {
							wb.TriggerNativeOpenArchive()
						})
						renderSquareToolbarButton(wb.tPeek("toolbar.extract_here"), wb.tPeek("toolbar.extract_here.tip"), icons.Download, true, func() {
							wb.TriggerExtractHere()
						})
						if tier == "wide" {
							renderSquareToolbarButton(wb.tPeek("toolbar.extract_to"), wb.tPeek("toolbar.extract_to.tip"), icons.Explorer, false, func() {
								wb.TriggerExtractToFolder()
							})
						}
						renderSquareToolbarButton(wb.tPeek("toolbar.pack"), wb.tPeek("toolbar.pack.tip"), icons.Plus, false, func() {
							wb.PackModal.Set(true)
						})
					}

					// Overflow / More Actions Popover Menu (folds Extract To when narrow)
					ui.ButtonBase().
						Label("Archive Tools").
						Tooltip(wb.tPeek("toolbar.more.tip")).
						PopoverMenuButton(func(m *ui.Menu) {
							applySquareMenuTheme(m)
							if wb.ToolbarTier.Peek() != "wide" {
								m.Item(wb.tPeek("menu.extract_to")).Disabled(!wb.Session.HasActive()).OnClick(func() {
									wb.TriggerExtractToFolder()
								})
								m.Separator()
							}
							wb.populateWinRARToolsMenu(m)
						}).
						Style(
							s.Width(28),
							s.Height(28),
							s.Radius(0),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(icons.MoreDots).Style(s.Width(13), s.Height(13))
						})
				})
			})

			// Middle Address / Breadcrumb Bar (grows smoothly, never overlaps left/right controls)
			ui.Box().Style(
				s.Width(0),
				s.Grow(1),
				s.Basis(0),
				s.MinWidth(116),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.ArchiveEpoch.Get()
					_ = wb.NavEpoch.Get()
					_ = wb.Language.Get()
					curDir := wb.CurrentDir.Get()
					meta, caps, stackNames, ok := wb.Session.ActiveLayerMeta()
					if !ok {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Height(28),
							s.Padding(0, 10),
							s.Align(s.Center),
							s.Radius(0),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Overflow(s.Clip),
						).Children(func() {
							msg := wb.tPeek("toolbar.drop_hint")
							if wb.LoadingActive.Get() {
								msg = wb.LoadingTitle.Get() + " — " + wb.LoadingStage.Get()
							}
							ui.Text(msg).
								Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						})
						return
					}

					var segs []tree.BreadcrumbSegment
					for i, layerName := range stackNames {
						accent := "#3b82f6"
						if i == len(stackNames)-1 && i > 0 {
							accent = "#10b981"
						}
						segs = append(segs, tree.BreadcrumbSegment{
							Label:      layerName,
							FocusValue: fmt.Sprintf("layer:%d", i),
							AccentHex:  accent,
						})
					}
					if curDir != "" {
						var acc string
						for _, part := range strings.Split(curDir, "/") {
							if part == "" {
								continue
							}
							acc = path.Join(acc, part)
							segs = append(segs, tree.BreadcrumbSegment{
								Label:      part,
								FocusValue: "dir:" + acc,
							})
						}
					}

					navigateTarget := func(target string) {
						if after, ok := strings.CutPrefix(target, "layer:"); ok {
							var depth int
							_, _ = fmt.Sscanf(after, "%d", &depth)
							wb.NavigateToLayer(depth)
							return
						}
						if after, ok := strings.CutPrefix(target, "dir:"); ok {
							wb.NavigateToDir(after)
						}
					}

					wb.renderToolbarBreadcrumbBar(segs, navigateTarget, func() {
						tier := wb.ToolbarTier.Get()
						ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
							if tier != "compact" {
								if caps.IsSFX {
									badge.Status("SFX", badge.ToneAccent)
								}
								if caps.IsMultiVolume && caps.VolumeCount > 1 {
									badge.Status(wb.tPeek("badge.volumes", caps.VolumeCount), badge.ToneAccent)
								}
								if caps.HeaderEncrypted {
									badge.Status("AES-256", badge.ToneWarning)
								}
								if caps.Topology.IsSolid() {
									badge.Status(wb.tPeek("badge.solid"), badge.ToneAccent)
								}
								if strings.TrimSpace(meta.Comment) != "" {
									ui.ButtonBase().
										Label("Archive Comment Badge").
										Tooltip(wb.tPeek("menu.properties")).
										OnClick(func() { wb.OpenArchiveInfoModal() }).
										Style(s.Cursor(s.CursorPointer)).
										Children(func() {
											badge.Pill(wb.tPeek("badge.comment"), badge.ToneAccent)
										})
								}
								if meta.Audit.Level == security.RiskBlocked {
									badge.Status(wb.tPeek("badge.threat"), badge.ToneDanger)
								} else {
									badge.Pill(meta.Charset, badge.ToneNeutral)
								}
							}
							renderBreadcrumbNavIconBtn("Close Archive", wb.tPeek("toolbar.close_archive.tip"), icons.Close, true, func() {
								wb.CloseActiveArchive()
							})
						})
					})
				})
			})

			// Right Utility Cluster (clean icon tools — Storage moved to bottom-right status bar, Security in Tools menu)
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				tier := wb.ToolbarTier.Get()

				ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
					ui.Dynamic(func() {
						res := wb.Updater.Result.Get()
						if res.Status != updater.StatusUpdateAvailable || res.LatestVersion == "" {
							return
						}
						renderSquareToolbarButton(
							wb.tPeek("toolbar.update_pill", res.LatestVersion),
							wb.tPeek("menu.help.check_updates"),
							icons.Refresh,
							true,
							func() { wb.OpenAboutModal(false) },
						)
					})
					if tier != "compact" {
						filterW := float32(164)
						if tier == "medium" {
							filterW = 124
						}
						ui.Box().Style(s.Width(filterW), s.Shrink(0)).Children(func() {
							input.Search(wb.FilterQuery, input.SearchOptions{
								Placeholder:  func() string { return wb.t("toolbar.filter_placeholder") },
								ClearTooltip: wb.tPeek("toolbar.clear_filter"),
								SearchIcon:   icons.Search,
								ClearIcon:    icons.Close,
							})
						})
					}

					renderSquareIconToggle(
						icons.Search,
						wb.tPeek("toolbar.global_search.tip"),
						false,
						func() { wb.OpenGlobalSearchModal() },
					)

					ui.Dynamic(func() {
						_ = wb.SplitTree.Root.Get()
						_ = wb.FloatMgr.Windows.Get()
						_ = wb.FloatMgr.Detached.Get()
						activeView := wb.ActiveView.Get()
						previewOpen := wb.IsPaneVisible(PanePreview)

						ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
							renderSquareIconToggle(
								icons.SidebarRight,
								wb.tPeek("toolbar.preview.tip"),
								previewOpen,
								func() { wb.TogglePreviewInspector() },
							)
							renderSquareIconToggle(
								icons.Settings,
								wb.tPeek("toolbar.settings.tip"),
								activeView == ViewSettings || wb.IsPaneVisible(PaneSettings),
								func() {
									if activeView == ViewSettings {
										wb.ApplyWorkspacePreset(ViewBrowser)
									} else {
										wb.ApplyWorkspacePreset(ViewSettings)
									}
								},
							)
						})
					})
				})
			})
		})
}

func (wb *Workbench) renderToolbarBreadcrumbBar(
	segments []tree.BreadcrumbSegment,
	onNavigate func(targetFocus string),
	rightExtra func(),
) {
	canBack := wb.CanNavigateBack()
	canFwd := wb.CanNavigateForward()
	canUp := wb.CanNavigateUp()

	ui.Row().
		Style(
			s.Width(s.Fill),
			s.Height(28),
			s.Padding(0, 5),
			s.Gap(4),
			s.Align(s.Center),
			s.Radius(0),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.Overflow(s.Clip),
		).
		Children(func() {
			renderBreadcrumbNavIconBtn("Back", wb.tPeek("nav.back.tip"), icons.ArrowLeft, canBack, func() {
				wb.NavigateBack()
			})
			renderBreadcrumbNavIconBtn("Forward", wb.tPeek("nav.forward.tip"), icons.ArrowRight, canFwd, func() {
				wb.NavigateForward()
			})
			renderBreadcrumbNavIconBtn("Up", wb.tPeek("nav.up.tip"), svgBreadcrumbUp, canUp, func() {
				wb.NavigateUp()
			})

			ui.Row().
				Style(
					s.Grow(1),
					s.Basis(0),
					s.MinWidth(0),
					s.Align(s.Center),
					s.Gap(1),
					s.Overflow(s.Clip),
				).
				Children(func() {
					for idx, seg := range segments {
						segCopy := seg
						isLast := idx == len(segments)-1
						if idx > 0 {
							ui.Icon(icons.ChevronRight).Style(s.Width(9), s.Height(9), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						}
						fg := s.Palette.TextMuted
						weight := s.Regular
						shrinkFactor := float32(1)
						minW := float32(0)
						if isLast {
							fg = s.Palette.Text
							weight = s.Semibold
							shrinkFactor = 0.2
							minW = 24
						}
						if segCopy.AccentHex != "" {
							fg = s.Hex(segCopy.AccentHex)
						}
						ui.ButtonBase().
							Label(segCopy.Label).
							Tooltip(segCopy.Label).
							Style(
								s.Height(20),
								s.Padding(0, 3),
								s.Radius(0),
								s.Align(s.Center),
								s.MinWidth(minW),
								s.Shrink(shrinkFactor),
								s.Overflow(s.Clip),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).
							OnClick(func() {
								if onNavigate != nil {
									onNavigate(segCopy.FocusValue)
								}
							}).
							Children(func() {
								ui.Text(segCopy.Label).Style(
									s.MinWidth(0),
									s.Shrink(1),
									s.FontSize(11),
									s.FontWeight(weight),
									s.TextColor(fg),
									s.SingleLine(true),
								)
							})
					}
				})

			if rightExtra != nil {
				rightExtra()
			}
		})
}

func renderBreadcrumbNavIconBtn(label, tip string, ic *ui.SVG, enabled bool, onClick func()) {
	fg := s.Palette.Accent
	bg := s.Palette.SurfaceHover
	cursor := s.CursorPointer
	if !enabled {
		fg = s.Palette.TextMuted.Alpha(0.45)
		bg = s.Transparent
		cursor = s.CursorDefault
	}
	btn := ui.ButtonBase().
		Label(label).
		Tooltip(tip).
		Style(
			s.Width(18),
			s.Height(19),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(0),
			s.Background(bg),
			s.Cursor(cursor),
			s.Shrink(0),
		)
	if enabled {
		btn.Style(s.Hover(s.Background(s.Palette.Accent.Alpha(0.22))))
		btn.OnClick(onClick)
	}
	btn.Children(func() {
		ui.Icon(ic).Style(s.Width(10.5), s.Height(10.5), s.TextColor(fg), s.Shrink(0))
	})
}

func renderSquareToolbarButton(label, tip string, ic *ui.SVG, primary bool, onClick func()) {
	bg := s.Palette.Background
	border := s.Palette.Border
	fg := s.Palette.Text
	hover := s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong))
	weight := s.Medium
	if primary {
		bg = s.Palette.Accent
		border = s.Palette.Accent
		fg = s.Palette.AccentText
		hover = s.Hover(s.Background(s.Palette.AccentHover), s.BorderColor(s.Palette.AccentHover))
		weight = s.Semibold
	}
	ui.ButtonBase().
		Label(label).
		Tooltip(tip).
		OnClick(onClick).
		Style(
			s.Height(28),
			s.Padding(0, 9),
			s.Gap(5),
			s.Radius(0),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(bg),
			s.BorderWidth(1),
			s.BorderColor(border),
			s.TextColor(fg),
			hover,
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			if ic != nil {
				ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(fg), s.Shrink(0))
			}
			ui.Text(label).Style(s.FontSize(11), s.FontWeight(weight), s.TextColor(fg), s.SingleLine(true))
		})
}

func renderSquareToolbarIconButton(label, tip string, ic *ui.SVG, primary bool, onClick func()) {
	bg := s.Palette.Background
	border := s.Palette.Border
	fg := s.Palette.Text
	hover := s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong))
	if primary {
		bg = s.Palette.Accent
		border = s.Palette.Accent
		fg = s.Palette.AccentText
		hover = s.Hover(s.Background(s.Palette.AccentHover), s.BorderColor(s.Palette.AccentHover))
	}
	ui.ButtonBase().
		Label(label).
		Tooltip(tip).
		OnClick(onClick).
		Style(
			s.Width(28),
			s.Height(28),
			s.Radius(0),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(bg),
			s.BorderWidth(1),
			s.BorderColor(border),
			s.TextColor(fg),
			hover,
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			if ic != nil {
				ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(fg), s.Shrink(0))
			}
		})
}

func renderSquareIconToggle(ic *ui.SVG, tip string, active bool, onClick func()) {
	bg := s.Palette.Background
	border := s.Palette.Border
	fg := s.Palette.TextMuted
	if active {
		bg = s.Palette.Accent.Alpha(0.18)
		border = s.Palette.Accent
		fg = s.Palette.Accent
	}
	ui.ButtonBase().
		Label(tip).
		Tooltip(tip).
		OnClick(onClick).
		Style(
			s.Width(28),
			s.Height(28),
			s.Radius(0),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(bg),
			s.BorderWidth(1),
			s.BorderColor(border),
			s.TextColor(fg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Icon(ic).Style(s.Width(13), s.Height(13))
		})
}

// renderSquareSwitch renders a crisp square-cornered horizontal toggle switch (using ui.Row so the thumb
// slides horizontally between left=OFF and right=ON rather than centering inside a vertical ui.Box).
func renderSquareSwitch(checked *ui.Signal[bool], label string, onChange func(bool)) {
	ui.Row().
		Label(label).
		OnClick(func() {
			if checked == nil {
				return
			}
			next := !checked.Peek()
			checked.Set(next)
			if onChange != nil {
				onChange(next)
			}
		}).
		Style(s.Align(s.Center), s.Gap(8), s.Cursor(s.CursorPointer), s.Shrink(0)).
		Children(func() {
			ui.Row().
				Label(label+" Track").
				Style(
					s.Width(36),
					s.Height(18),
					s.Radius(0),
					s.Padding(2),
					s.Align(s.Center),
					s.BorderWidth(1),
					s.Shrink(0),
					s.Dynamic(func() s.Attr {
						if checked != nil && checked.Get() {
							return s.Of(
								s.Background(s.Palette.Accent),
								s.BorderColor(s.Palette.Accent),
								s.Justify(s.End),
							)
						}
						return s.Of(
							s.Background(s.Palette.Background),
							s.BorderColor(s.Palette.BorderStrong),
							s.Justify(s.Start),
						)
					}),
				).
				Children(func() {
					ui.Box().
						Label(label+" Thumb").
						Style(
							s.Width(12),
							s.Height(12),
							s.Radius(0),
							s.Shrink(0),
							s.Dynamic(func() s.Attr {
								if checked != nil && checked.Get() {
									return s.Background(s.Palette.Background)
								}
								return s.Background(s.Palette.TextMuted)
							}),
						)
				})
			if label != "" {
				ui.Text(label).Style(
					s.FontSize(11.5),
					s.SingleLine(true),
					s.Dynamic(func() s.Attr {
						if checked != nil && checked.Get() {
							return s.TextColor(s.Palette.Text)
						}
						return s.TextColor(s.Palette.TextMuted)
					}),
				)
			}
		})
}

func renderSquareSegmented(options []input.SegmentOption, active *ui.Signal[string], onChange func(string)) {
	ui.Row().Style(
		s.Height(28),
		s.Padding(2),
		s.Gap(1),
		s.Radius(0),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Align(s.Center),
		s.Shrink(0),
	).Children(func() {
		ui.Dynamic(func() {
			cur := active.Get()
			for _, item := range options {
				opt := item
				isActive := cur == opt.Key
				bg := s.Transparent
				fg := s.Palette.TextMuted
				if isActive {
					bg = s.Palette.Accent.Alpha(0.18)
					fg = s.Palette.Text
				}
				ui.ButtonBase().
					Label(opt.Label).
					OnClick(func() {
						active.Set(opt.Key)
						if onChange != nil {
							onChange(opt.Key)
						}
					}).
					Style(
						s.Height(22),
						s.Padding(0, 9),
						s.Radius(0),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Background(bg),
						s.TextColor(fg),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Text(opt.Label).Style(s.FontSize(11), s.FontWeight(s.Medium), s.SingleLine(true))
					})
			}
		})
	})
}

// --- Context Menus & WinRAR Tool Menus ---

func (wb *Workbench) populateWinRARToolsMenu(m *ui.Menu) {
	hasArc := wb.Session.HasActive()
	writable, _, _ := wb.Session.CanMutateInPlace()
	curDir := wb.CurrentDir.Peek()
	selPaths := wb.activeSelectedArchivePaths()

	m.Item(wb.tPeek("extract.title") + "...").Disabled(!hasArc).OnClick(func() {
		wb.OpenExtractOptionsModal(nil)
	})
	m.Item(wb.tPeek("menu.add_files")).Disabled(!hasArc).OnClick(func() {
		wb.TriggerAddFilesToArchive(curDir)
	})
	m.Item(wb.tPeek("menu.add_folder")).Disabled(!hasArc).OnClick(func() {
		wb.TriggerAddFolderToArchive(curDir)
	})
	m.Item(wb.tPeek("menu.new_folder")).Disabled(!writable).OnClick(func() {
		wb.OpenNewFolderModal(curDir)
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
	m.Item(wb.tPeek("menu.clean_junk")).Disabled(!writable).OnClick(func() {
		wb.CleanOSJunkInActive()
	})
	m.Item(wb.tPeek("pwdbook.title") + "...").OnClick(func() {
		wb.OpenPasswordBookModal()
	})
	m.Item(wb.tPeek("entryprop.title") + "...").Disabled(!hasArc || wb.SelectedRow.Peek() == "" || wb.SelectedRow.Peek() == ParentNavRowKey).OnClick(func() {
		wb.OpenEntryPropertiesModal(wb.SelectedRow.Peek())
	})
	m.Item(wb.tPeek("menu.properties")).Disabled(!hasArc).OnClick(func() {
		wb.OpenArchiveInfoModal()
	})
	m.Item(wb.tPeek("menu.close_archive")).Disabled(!hasArc).OnClick(func() {
		wb.CloseActiveArchive()
	})
	m.Separator()
	if curDir != "" {
		m.Item(wb.tPeek("pane.audit") + " (" + path.Base(curDir) + "/)").Disabled(!hasArc).OnClick(func() {
			wb.TriggerAuditScope(curDir, true)
		})
	}
	m.Item(wb.tPeek("pane.audit")).Disabled(!hasArc).OnClick(func() {
		wb.TriggerAuditScope("", true)
	})
	if len(selPaths) > 0 {
		m.Separator()
		if len(selPaths) == 1 {
			m.Item(wb.tPeek("menu.rename")).Disabled(!writable).OnClick(func() {
				wb.OpenRenameModal(selPaths[0])
			})
		}
		m.Item(wb.tPeek("menu.delete")).Danger().Disabled(!writable).OnClick(func() {
			wb.RequestDeletePaths(selPaths)
		})
	}
	m.Separator()
	m.Item(wb.tPeek("menu.settings")).OnClick(func() {
		wb.ApplyWorkspacePreset(ViewSettings)
	})
}

func (wb *Workbench) populateFileRowContextMenu(m *ui.Menu, r engine.EntryRow) {
	if r.Key == ParentNavRowKey {
		m.Item(wb.tPeek("ctx.nav_up")).OnClick(func() {
			wb.NavigateUp()
		})
		if wb.CanNavigateBack() {
			m.Item(wb.tPeek("ctx.nav_back")).OnClick(func() {
				wb.NavigateBack()
			})
		}
		return
	}

	// Ensure right-clicked row is active selection if not already part of multi-selection.
	if !wb.SelectedRows.Peek()[r.Key] {
		wb.SelectedRow.Set(r.Key)
	}
	writable, _, _ := wb.Session.CanMutateInPlace()
	selKeys := wb.effectiveSelectionKeysForRow(r)
	selPaths := wb.Session.ResolveSelectionPaths(selKeys)

	if r.IsDir {
		m.Item(wb.tPeek("ctx.open_folder")).OnClick(func() {
			wb.NavigateToDir(r.FullPath)
		})
	} else if r.Flags&vfs.EntryFlagNestedHint != 0 && r.HasEntryID {
		m.Item(wb.tPeek("ctx.mount_nested")).OnClick(func() {
			wb.drillIntoNestedAsync(r)
		})
		m.Item(wb.tPeek("ctx.preview_raw_header")).OnClick(func() {
			wb.OpenPreviewForEntry(r.ID, false)
		})
	} else if r.HasEntryID {
		m.Item(wb.tPeek("ctx.preview_file")).OnClick(func() {
			wb.OpenPreviewForEntry(r.ID, false)
		})
		m.Item(wb.tPeek("ctx.inspect_hex")).OnClick(func() {
			wb.OpenPreviewForEntry(r.ID, true)
		})
	}

	auditLabel := wb.tPeek("ctx.audit_file")
	if r.IsDir {
		auditLabel = wb.tPeek("ctx.audit_folder")
	}
	m.Item(auditLabel).OnClick(func() {
		wb.TriggerAuditScope(r.FullPath, true)
	})

	m.Separator()
	if len(selKeys) == 1 {
		cleanName := strings.TrimSuffix(r.Name, "/")
		m.Item(wb.tPeek("ctx.extract_item_here", cleanName)).OnClick(func() {
			wb.TriggerExtractTargetsHere(selKeys)
		})
		m.Item(wb.tPeek("ctx.extract_item_to", cleanName)).OnClick(func() {
			wb.TriggerExtractTargetsToFolder(selKeys)
		})
	} else {
		m.Item(wb.tPeek("ctx.extract_multi_here", len(selKeys))).OnClick(func() {
			wb.TriggerExtractTargetsHere(selKeys)
		})
		m.Item(wb.tPeek("ctx.extract_multi_to", len(selKeys))).OnClick(func() {
			wb.TriggerExtractTargetsToFolder(selKeys)
		})
	}
	m.Item(wb.tPeek("ctx.test_integrity")).OnClick(func() {
		wb.TriggerTestIntegrity(wb.Session.ResolveSelectionTargets(selKeys))
	})

	m.Separator()
	targetAddDir := wb.CurrentDir.Peek()
	if r.IsDir {
		targetAddDir = r.FullPath
		cleanDir := strings.TrimSuffix(r.Name, "/")
		m.Item(wb.tPeek("ctx.add_files_into", cleanDir)).OnClick(func() {
			wb.TriggerAddFilesToArchive(targetAddDir)
		})
		m.Item(wb.tPeek("ctx.add_folder_into", cleanDir)).OnClick(func() {
			wb.TriggerAddFolderToArchive(targetAddDir)
		})
	} else {
		m.Item(wb.tPeek("ctx.add_files_cur")).OnClick(func() {
			wb.TriggerAddFilesToArchive(targetAddDir)
		})
		m.Item(wb.tPeek("ctx.add_folder_cur")).OnClick(func() {
			wb.TriggerAddFolderToArchive(targetAddDir)
		})
	}
	m.Item(wb.tPeek("ctx.new_subfolder")).Disabled(!writable).OnClick(func() {
		wb.OpenNewFolderModal(targetAddDir)
	})
	m.Item(wb.tPeek("ctx.encrypt_convert")).OnClick(func() {
		wb.OpenEncryptConvertModal(true)
	})

	m.Separator()
	m.Item(wb.tPeek("ctx.rename")).Disabled(!writable).OnClick(func() {
		wb.OpenRenameModal(r.FullPath)
	})
	delLabel := wb.tPeek("ctx.delete")
	if len(selPaths) > 1 {
		delLabel = wb.tPeek("ctx.delete_multi", len(selPaths))
	}
	m.Item(delLabel).Danger().Disabled(!writable).OnClick(func() {
		if len(selPaths) > 0 {
			wb.RequestDeletePaths(selPaths)
		} else {
			wb.RequestDeletePaths([]string{r.FullPath})
		}
	})

	m.Separator()
	m.Item(wb.tPeek("entryprop.title") + "...").OnClick(func() {
		wb.OpenEntryPropertiesModal(r.Key)
	})
	m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
		wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), r.FullPath)
	})
	if !r.IsDir && r.HasEntryID {
		m.Item(wb.tPeek("ctx.copy_sha256")).OnClick(func() {
			wb.CopyEntrySHA256Async(r.ID, r.FullPath)
		})
	}
}

func (wb *Workbench) populateEmptyBrowserContextMenu(m *ui.Menu) {
	curDir := wb.CurrentDir.Peek()
	writable, _, _ := wb.Session.CanMutateInPlace()

	if wb.CanNavigateUp() {
		m.Item(wb.tPeek("ctx.nav_up")).OnClick(func() { wb.NavigateUp() })
	}
	if wb.CanNavigateBack() {
		m.Item(wb.tPeek("ctx.nav_back")).OnClick(func() { wb.NavigateBack() })
	}
	if wb.CanNavigateForward() {
		m.Item(wb.tPeek("ctx.nav_forward")).OnClick(func() { wb.NavigateForward() })
	}
	if wb.CanNavigateUp() || wb.CanNavigateBack() || wb.CanNavigateForward() {
		m.Separator()
	}

	m.Item(wb.tPeek("ctx.add_files_cur")).OnClick(func() { wb.TriggerAddFilesToArchive(curDir) })
	m.Item(wb.tPeek("ctx.add_folder_cur")).OnClick(func() { wb.TriggerAddFolderToArchive(curDir) })
	m.Item(wb.tPeek("ctx.new_folder")).Disabled(!writable).OnClick(func() { wb.OpenNewFolderModal(curDir) })
	m.Separator()
	m.Item(wb.tPeek("ctx.extract_all_here")).OnClick(func() { wb.TriggerExtractHere() })
	m.Item(wb.tPeek("ctx.extract_all_to")).OnClick(func() { wb.TriggerExtractToFolder() })
	m.Item(wb.tPeek("extract.title") + "...").OnClick(func() { wb.OpenExtractOptionsModal(nil) })
	m.Item(wb.tPeek("ctx.test_integrity")).OnClick(func() { wb.TriggerTestIntegrity(nil) })
	if curDir != "" {
		m.Item(wb.tPeek("ctx.audit_cur_folder", path.Base(curDir))).OnClick(func() {
			wb.TriggerAuditScope(curDir, true)
		})
	}
	m.Item(wb.tPeek("ctx.audit_all")).OnClick(func() { wb.TriggerAuditScope("", true) })
	m.Separator()
	m.Item(wb.tPeek("ctx.encrypt_convert")).OnClick(func() {
		wb.OpenEncryptConvertModal(true)
	})
	m.Item(wb.tPeek("menu.clean_junk")).Disabled(!writable).OnClick(func() {
		wb.CleanOSJunkInActive()
	})
	m.Item(wb.tPeek("ctx.properties")).OnClick(func() {
		wb.OpenArchiveInfoModal()
	})
}

func (wb *Workbench) populateDirTreeContextMenu(m *ui.Menu, n engine.DirTreeNode) {
	writable, _, _ := wb.Session.CanMutateInPlace()

	m.Item(wb.tPeek("ctx.open_folder")).OnClick(func() {
		wb.NavigateToDir(n.Path)
	})
	if n.HasSubdirs {
		exp := wb.ExpandedDirs.Peek()[n.Path]
		lbl := wb.tPeek("ctx.expand_sub")
		if exp {
			lbl = wb.tPeek("ctx.collapse_sub")
		}
		m.Item(lbl).OnClick(func() {
			wb.ToggleDirExpanded(n.Path)
		})
	}
	m.Item(wb.tPeek("ctx.collapse_all")).OnClick(func() {
		wb.CollapseAllDirs()
	})
	m.Separator()
	if n.Path == "" {
		m.Item(wb.tPeek("ctx.extract_all_to")).OnClick(func() { wb.TriggerExtractToFolder() })
		m.Item(wb.tPeek("ctx.audit_all")).OnClick(func() { wb.TriggerAuditScope("", true) })
	} else {
		m.Item(wb.tPeek("ctx.extract_folder_here")).OnClick(func() {
			wb.TriggerExtractTargetsHere([]string{"dir:" + n.Path})
		})
		m.Item(wb.tPeek("ctx.extract_folder_to")).OnClick(func() {
			wb.TriggerExtractTargetsToFolder([]string{"dir:" + n.Path})
		})
		m.Item(wb.tPeek("ctx.audit_folder")).OnClick(func() {
			wb.TriggerAuditScope(n.Path, true)
		})
	}
	m.Separator()
	m.Item(wb.tPeek("ctx.add_files_cur")).OnClick(func() {
		wb.TriggerAddFilesToArchive(n.Path)
	})
	m.Item(wb.tPeek("ctx.add_folder_cur")).OnClick(func() {
		wb.TriggerAddFolderToArchive(n.Path)
	})
	m.Item(wb.tPeek("ctx.new_subfolder")).Disabled(!writable).OnClick(func() {
		wb.OpenNewFolderModal(n.Path)
	})
	if n.Path != "" {
		m.Separator()
		m.Item(wb.tPeek("ctx.rename_folder")).Disabled(!writable).OnClick(func() {
			wb.OpenRenameModal(n.Path)
		})
		m.Item(wb.tPeek("ctx.delete_folder")).Danger().Disabled(!writable).OnClick(func() {
			wb.RequestDeletePaths([]string{n.Path})
		})
		m.Separator()
		m.Item(wb.tPeek("ctx.copy_folder_path")).OnClick(func() {
			wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), n.Path)
		})
	}
}

func (wb *Workbench) populatePaneHeaderContextMenu(m *ui.Menu, paneID string) {
	m.Item(wb.tPeek("ctx.pane_float")).OnClick(func() {
		wb.FloatPanel(paneID)
	})
	m.Item(wb.tPeek("ctx.pane_split_right")).OnClick(func() {
		wb.DockPanel(paneID, layout.SplitRight)
	})
	m.Item(wb.tPeek("ctx.pane_split_bottom")).OnClick(func() {
		wb.DockPanel(paneID, layout.SplitDown)
	})
	if wb.SplitTree.Count() >= 2 {
		m.Item(wb.tPeek("ctx.pane_max")).OnClick(func() {
			wb.SplitTree.ToggleZoom(paneID)
		})
		m.Separator()
		m.Item(wb.tPeek("ctx.pane_collapse")).OnClick(func() {
			wb.CollapsePanel(paneID)
		})
	}
}

func (wb *Workbench) effectiveSelectionKeysForRow(r engine.EntryRow) []string {
	sel := wb.SelectedRows.Peek()
	if sel[r.Key] {
		out := make([]string, 0, len(sel))
		for k, on := range sel {
			if on && k != ParentNavRowKey {
				out = append(out, k)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if r.Key == "" || r.Key == ParentNavRowKey {
		return nil
	}
	return []string{r.Key}
}

func (wb *Workbench) activeSelectedArchivePaths() []string {
	sel := wb.SelectedRows.Peek()
	var keys []string
	for k, on := range sel {
		if on && k != ParentNavRowKey {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		if single := wb.SelectedRow.Peek(); single != "" && single != ParentNavRowKey {
			keys = []string{single}
		}
	}
	return wb.Session.ResolveSelectionPaths(keys)
}

func (wb *Workbench) primarySelectedArchivePath() string {
	paths := wb.activeSelectedArchivePaths()
	if len(paths) == 0 {
		return ""
	}
	return paths[0]
}

func (wb *Workbench) activateFocusedOrSelectedBrowserRow() bool {
	key := wb.SelectedRow.Peek()
	if key == "" {
		return false
	}
	if key == ParentNavRowKey {
		return wb.NavigateUp()
	}
	if after, ok := strings.CutPrefix(key, "dir:"); ok {
		wb.NavigateToDir(after)
		return true
	}
	if after, ok := strings.CutPrefix(key, "id:"); ok {
		var id uint32
		if _, err := fmt.Sscanf(after, "%d", &id); err == nil {
			if e, exists := wb.Session.EntryAt(vfs.EntryID(id)); exists {
				if e.IsDir() {
					wb.NavigateToDir(strings.Trim(e.Path, "/"))
					return true
				}
				if e.Flags&vfs.EntryFlagNestedHint != 0 {
					wb.drillIntoNestedAsync(engine.EntryRow{
						Key:        key,
						ID:         e.ID,
						HasEntryID: true,
						Name:       path.Base(e.Path),
						FullPath:   e.Path,
						Flags:      e.Flags,
					})
					return true
				}
				wb.OpenPreviewForEntry(e.ID, false)
				return true
			}
		}
	}
	return false
}

func (wb *Workbench) renderWelcomeDropCanvas() {
	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Padding(28),
			s.Align(s.Center),
			s.Justify(s.Center),
		).
		Children(func() {
			ui.Column().
				Label("Welcome Drop Card").
				Style(
					s.Width(740),
					s.MaxWidth(s.Percent(92)),
					s.Padding(32, 32),
					s.Gap(16),
					s.Radius(0),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.Overflow(s.Clip),
				).
				Children(func() {
					if imgPackVectorBrand != nil {
						ui.Image(func() ui.ImageSource { return imgPackVectorBrand }).Fit(ui.Contain).Style(s.Width(64), s.Height(64))
					} else {
						ui.Icon(svgPackVectorTitleGlyph).Style(s.Width(44), s.Height(44), s.TextColor(s.Palette.Accent))
					}
					ui.Text(func() string { return wb.t("welcome.title") }).
						Style(s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
					ui.Text(func() string { return wb.t("welcome.subtitle") }).
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.TextAlign(s.Center))

					ui.Dynamic(func() {
						_ = wb.Language.Get()
						ui.Row().Style(
							s.Width(s.Fill),
							s.Wrap(true),
							s.Gap(8),
							s.Padding(6, 0, 0, 0),
							s.Align(s.Center),
							s.Justify(s.Center),
						).Children(func() {
							renderSquareToolbarButton(wb.tPeek("welcome.open_btn"), wb.tPeek("toolbar.open.tip"), icons.FolderOpen, true, func() {
								wb.TriggerNativeOpenArchive()
							})
							renderSquareToolbarButton(wb.tPeek("welcome.create_btn"), wb.tPeek("toolbar.pack.tip"), icons.Plus, false, func() {
								wb.PackModal.Set(true)
							})
							renderSquareToolbarButton(wb.tPeek("welcome.audit_btn"), wb.tPeek("welcome.audit.tip"), icons.Shield, false, func() {
								wb.ApplyWorkspacePreset(ViewAudit)
							})
							renderSquareToolbarButton(wb.tPeek("welcome.settings_btn"), wb.tPeek("welcome.settings.tip"), icons.Settings, false, func() {
								wb.ApplyWorkspacePreset(ViewSettings)
							})
						})
					})
				})
		})
}

func (wb *Workbench) renderDockedPaneCard(paneID string) {
	_, ic := PaneMeta(paneID)

	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Radius(0),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.Dynamic(func() s.Attr {
				if wb.SplitTree.ActivePaneID.Get() == paneID && wb.SplitTree.IsSplit() {
					return s.BorderColor(s.Palette.Accent.Alpha(0.6))
				}
				return s.BorderColor(s.Palette.Border)
			}),
			s.Overflow(s.Clip),
		).
		Children(func() {
			// Composable Panel Header Bar (with Right-Click Context Menu and universal × Close button)
			ui.Row().
				PopoverMenu(func(m *ui.Menu) {
					applySquareMenuTheme(m)
					wb.populatePaneHeaderContextMenu(m, paneID)
				}).
				Style(
					s.Width(s.Fill),
					s.Height(28),
					s.Shrink(0),
					s.Padding(0, 6, 0, 8),
					s.Gap(4),
					s.Align(s.Center),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).
				Children(func() {
					if ic != nil {
						ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
					}
					if paneID == PanePreview {
						ui.Text(func() string { return wb.PreviewTitle.Get() }).
							Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					} else {
						ui.Text(func() string {
							_ = wb.Language.Get()
							return wb.localizedPaneTitle(paneID)
						}).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Shrink(0))
						ui.Spacer()
					}

					wb.renderPaneExtraHeaderControls(paneID)

					leaves := wb.SplitTree.LeafIDs()
					if len(leaves) >= 2 && paneID != PaneDirTree {
						renderSquareHeaderBtn("", icons.SplitH, wb.tPeek("pane.swap.tip"), func() {
							for i, id := range leaves {
								if id == paneID {
									other := leaves[(i+1)%len(leaves)]
									wb.SplitTree.Swap(paneID, other)
									break
								}
							}
						})
					}
					if paneID != PaneFiles || len(leaves) > 1 {
						renderSquareHeaderBtn("", icons.Float, wb.tPeek("pane.float.tip"), func() {
							wb.FloatPanel(paneID)
						})
					}
					if len(leaves) >= 2 {
						renderSquareHeaderBtn("", icons.Maximize, wb.tPeek("pane.maximize.tip"), func() {
							wb.SplitTree.ToggleZoom(paneID)
						})
					}
					// Every docked panel/window has an explicit × close button (including single-pane Settings/Storage/Security!)
					ui.ButtonBase().
						Label("Close Pane: "+paneID).
						Tooltip(wb.tPeek("pane.close.tip")).
						OnClick(func() { wb.CloseDockedPane(paneID) }).
						Style(
							s.Height(20),
							s.Padding(0, 5),
							s.Radius(0),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.Danger.Alpha(0.18)), s.TextColor(s.Palette.Danger)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(icons.Close).Style(s.Width(11.5), s.Height(11.5), s.Shrink(0))
						})
				})

			ui.Box().
				Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.MinHeight(0),
					s.Overflow(s.Clip),
				).
				Children(func() {
					wb.renderComposablePaneContent(paneID, false)
				})
		})
}

func (wb *Workbench) renderPaneExtraHeaderControls(paneID string) {
	if paneID == PaneDirTree {
		renderSquareHeaderBtn("", icons.ChevronUp, wb.tPeek("tree.collapse_all.tip"), func() {
			wb.CollapseAllDirs()
		})
	}
}

func (wb *Workbench) renderComposablePaneContent(paneID string, inFloating bool) {
	switch paneID {
	case PaneDirTree:
		wb.renderDirectoryTreePane(inFloating)
	case PaneFiles:
		wb.renderEntryTablePane()
	case PanePreview:
		wb.renderInlinePreviewPane(inFloating)
	case PaneStructure:
		wb.renderStructureView()
	case PaneAudit:
		wb.renderAuditView()
	case PaneSettings:
		wb.renderSettingsView()
	case PaneTransfers:
		ui.Box().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(8)).Children(func() {
			transfer.Render(wb.XferQueue, transfer.Options{
				Title: "Multi-Core Extraction & Packing Jobs",
			})
		})
	default:
		wb.renderEntryTablePane()
	}
}

// renderDirectoryTreePane renders a lazy-collapsed, virtualized directory tree with right-click context menus.
func (wb *Workbench) renderDirectoryTreePane(showFloatingToolbar bool) {
	nodesMemo := ui.NewMemoFunc(func() []engine.DirTreeNode {
		_ = wb.ArchiveEpoch.Get()
		expanded := wb.ExpandedDirs.Get()
		return wb.Session.VisibleDirectoryNodes(expanded)
	}, slices.Equal)

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		if showFloatingToolbar {
			ui.Row().Style(
				s.Width(s.Fill), s.Height(26), s.Padding(0, 8), s.Align(s.Center), s.Justify(s.End),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border), s.Shrink(0),
			).Children(func() {
				renderSquareHeaderBtn(wb.tPeek("tree.collapse_all"), nil, wb.tPeek("tree.collapse_all.tip"), func() {
					wb.CollapseAllDirs()
				})
			})
		}

		ui.List(
			nodesMemo.Get,
			func(n engine.DirTreeNode) string { return "tree-node:" + n.Path },
			func(n engine.DirTreeNode, _ ui.ListRow) {
				indent := float32(n.Depth*13) + 4
				ui.Row().
					PopoverMenu(func(m *ui.Menu) {
						applySquareMenuTheme(m)
						wb.populateDirTreeContextMenu(m, n)
					}).
					Style(
						s.Width(s.Fill),
						s.Height(24),
						s.Padding(0, 6, 0, indent),
						s.Gap(2),
						s.Align(s.Center),
						s.Radius(0),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Dynamic(func() s.Attr {
							if wb.CurrentDir.Get() == n.Path {
								return s.Background(s.Palette.Accent.Alpha(0.18))
							}
							return s.Background(s.Transparent)
						}),
					).
					Children(func() {
						if n.HasSubdirs {
							ui.ButtonBase().
								Label("toggle-dir:"+n.Path).
								Tooltip(wb.tPeek("tree.toggle.tip")).
								OnClick(func() {
									wb.ToggleDirExpanded(n.Path)
								}).
								Style(
									s.Width(16), s.Height(20), s.Radius(0),
									s.Align(s.Center), s.Justify(s.Center),
									s.TextColor(s.Palette.TextMuted),
									s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
									s.Cursor(s.CursorPointer), s.Shrink(0),
								).
								Children(func() {
									ui.Dynamic(func() {
										exp := wb.ExpandedDirs.Get()[n.Path]
										ic := svgTreeChevronRight
										if exp {
											ic = svgTreeChevronDown
										}
										ui.Icon(ic).Style(s.Width(10), s.Height(10))
									})
								})
						} else {
							ui.Box().Style(s.Width(16), s.Height(20), s.Shrink(0))
						}

						ui.ButtonBase().
							Key("tree-dir:"+n.Path).
							Label("tree-dir:"+n.Path).
							OnClick(func() {
								wb.SplitTree.ActivePaneID.Set(PaneDirTree)
								wb.NavigateToDir(n.Path)
								if wb.DblClick.RegisterClick("tree:"+n.Path) && n.HasSubdirs {
									wb.ToggleDirExpanded(n.Path)
								}
							}).
							Style(
								s.Grow(1),
								s.MinWidth(0),
								s.Height(24),
								s.Padding(0, 4),
								s.Gap(5),
								s.Radius(0),
								s.Align(s.Center),
								s.Justify(s.Start),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Dynamic(func() {
									isActive := wb.CurrentDir.Get() == n.Path
									ic := icons.Folder
									if isActive || (n.HasSubdirs && wb.ExpandedDirs.Get()[n.Path]) {
										ic = icons.FolderOpen
									}
									ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
								})
								ui.Text(n.Name).Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							})
					})
			},
		).RowHeight(24).Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.Padding(4),
		)
	})
}

// renderEntryTablePane renders a virtualized high-speed sortable, resizable file table
// with Permissions, CRC-32, Packed Size, '..' parent row, and column visibility menus.
func (wb *Workbench) localizedColTitle(id, fallback string) string {
	switch id {
	case "name":
		return wb.tPeek("col.name")
	case "raw_size":
		return wb.tPeek("col.size")
	case "comp_size":
		return wb.tPeek("col.packed")
	case "ratio":
		return wb.tPeek("col.saved")
	case "method":
		return wb.tPeek("col.codec")
	case "mode":
		return wb.tPeek("col.mode")
	case "crc32":
		return wb.tPeek("col.crc32")
	case "mtime":
		return wb.tPeek("col.modified")
	default:
		return fallback
	}
}

func (wb *Workbench) renderEntryTablePane() {
	tableCols := []table.Column[engine.EntryRow]{
		{
			ID: "name", Title: "Name", Grow: true, Width: 260, MinWidth: 140,
			Less: func(a, b engine.EntryRow) bool {
				if a.IsDir != b.IsDir {
					return a.IsDir
				}
				return strings.ToLower(a.Name) < strings.ToLower(b.Name)
			},
		},
		{
			ID: "raw_size", Title: "Size", Width: 78, MinWidth: 52, AlignEnd: true,
			Less: func(a, b engine.EntryRow) bool { return a.RawSize < b.RawSize },
		},
		{
			ID: "comp_size", Title: "Packed", Width: 74, MinWidth: 52, AlignEnd: true,
			Less: func(a, b engine.EntryRow) bool { return a.CompSize < b.CompSize },
		},
		{
			ID: "ratio", Title: "Saved", Width: 54, MinWidth: 44, AlignEnd: true,
			Less: func(a, b engine.EntryRow) bool { return a.RatioPct < b.RatioPct },
		},
		{
			ID: "method", Title: "Codec", Width: 82, MinWidth: 54,
			Less: func(a, b engine.EntryRow) bool { return a.Method < b.Method },
		},
		{
			ID: "mode", Title: "Permissions", Width: 90, MinWidth: 68,
			Less: func(a, b engine.EntryRow) bool { return a.ModeStr < b.ModeStr },
		},
		{
			ID: "crc32", Title: "CRC-32", Width: 76, MinWidth: 60,
			Less: func(a, b engine.EntryRow) bool { return a.CRC32 < b.CRC32 },
		},
		{
			ID: "mtime", Title: "Modified", Width: 112, MinWidth: 80,
			Less: func(a, b engine.EntryRow) bool { return a.ModTimeStr < b.ModTimeStr },
		},
	}

	sortedRowsMemo := ui.NewMemoFunc(func() []engine.EntryRow {
		_ = wb.ArchiveEpoch.Get()
		curDir := wb.CurrentDir.Get()
		filterQ := wb.FilterQuery.Get()
		showParent := wb.SettingShowParentRow.Get()

		rawRows := wb.Session.QueryRows(curDir, filterQ)
		col := wb.SortBy.Get()
		desc := wb.SortDesc.Get()
		if col != "name" || desc {
			rawRows = table.SortRows(rawRows, tableCols, col, desc)
		}

		// Prepend '..' Parent Directory row whenever inside a subfolder or nested archive!
		_, _, stackNames, ok := wb.Session.ActiveLayerMeta()
		if ok && showParent && strings.TrimSpace(filterQ) == "" && (curDir != "" || len(stackNames) > 1) {
			parentLabel := ".."
			parentCodec := wb.t("table.parent_folder")
			if curDir == "" && len(stackNames) > 1 {
				parentCodec = wb.t("table.exit_nested")
			}
			out := make([]engine.EntryRow, 0, len(rawRows)+1)
			out = append(out, engine.EntryRow{
				Key:        ParentNavRowKey,
				Name:       parentLabel,
				FullPath:   "..",
				IsDir:      true,
				RawSize:    -1,
				CompSize:   -1,
				ModTimeStr: "-",
				ModeStr:    "-",
				CRC32Str:   "-",
				Method:     parentCodec,
			})
			out = append(out, rawRows...)
			return out
		}
		return rawRows
	}, slices.Equal)

	var nameRenderedW float32 = 260

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		// Sticky Sortable & Drag-Resizable Header Bar (Right-click to toggle columns or reset widths)
		// NOTE: Never subscribe to wb.ColWidths inside an outer ui.Dynamic that recreates resize handles,
		// so dragging a divider stays mounted and tracks the pointer smoothly at 120 FPS!
		ui.Row().
			PopoverMenu(func(m *ui.Menu) {
				applySquareMenuTheme(m)
				hidden := wb.ColHidden.Peek()
				for _, col := range tableCols {
					if col.ID == "name" {
						continue
					}
					cCopy := col
					prefix := "[x] "
					if hidden[cCopy.ID] {
						prefix = "[ ] "
					}
					m.Item(prefix + wb.localizedColTitle(cCopy.ID, cCopy.Title)).OnClick(func() {
						wb.ToggleFileColVisible(cCopy.ID)
					})
				}
				m.Separator()
				m.Item(wb.tPeek("col.reset")).OnClick(func() {
					wb.ResetFileColumns()
				})
			}).
			Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Gap(0),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Overflow(s.Clip),
			).
			Children(func() {
				// Select-All checkbox (isolated reactive scope so column resize handles never unmount)
				ui.Box().Style(s.Width(23), s.Shrink(0), s.Align(s.Start), s.Justify(s.Center)).Children(func() {
					ui.Dynamic(func() {
						rows := sortedRowsMemo.Get()
						selMap := wb.SelectedRows.Get()
						var selectableKeys []string
						for i := range rows {
							if rows[i].Key != ParentNavRowKey {
								selectableKeys = append(selectableKeys, rows[i].Key)
							}
						}
						allChecked := len(selectableKeys) > 0 && len(selMap) >= len(selectableKeys)
						if allChecked {
							for i := 0; i < min(len(selectableKeys), 256); i++ {
								if !selMap[selectableKeys[i]] {
									allChecked = false
									break
								}
							}
						}
						renderSquareCheck(allChecked, wb.tPeek("table.select_all"), func() {
							table.SetAllRowKeys(wb.SelectedRows, selectableKeys, !allChecked)
						})
					})
				})

				ui.Dynamic(func() {
					hidden := wb.ColHidden.Get()
					ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Height(s.Fill), s.Align(s.Center), s.Gap(0)).Children(func() {
						for _, item := range tableCols {
							if hidden[item.ID] {
								continue
							}
							c := item
							minW := c.MinWidth
							if minW <= 0 {
								minW = 48
							}

							var hdrCell ui.Element
							justify := s.Start
							if c.AlignEnd {
								justify = s.End
							}

							if c.ID == "name" {
								hdrCell = ui.ButtonBase().
									Label("Column Header: "+c.ID).
									Tooltip(wb.tPeek("table.col_sort.tip", wb.localizedColTitle(c.ID, c.Title))).
									OnClick(func() {
										table.CycleSort(wb.SortBy, wb.SortDesc, c.ID, c.DefaultDesc)
									}).
									Draw(func(_ *ui.Painter, r ui.Rect) {
										if r.W > 0 {
											nameRenderedW = r.W
										}
									}).
									Style(
										s.Height(s.Fill),
										s.Padding(0, 4),
										s.Align(s.Center),
										s.Justify(justify),
										s.Radius(0),
										s.Hover(s.Background(s.Palette.SurfaceHover)),
										s.Cursor(s.CursorPointer),
										s.Overflow(s.Clip),
										s.Dynamic(func() s.Attr {
											if w, ok := wb.ColWidths.Get()["name"]; ok && w > 0 {
												return s.Width(w)
											}
											return s.MinWidth(minW)
										}),
										s.Dynamic(func() s.Attr {
											if w, ok := wb.ColWidths.Get()["name"]; ok && w > 0 {
												return s.Grow(0)
											}
											return s.Grow(1)
										}),
										s.Dynamic(func() s.Attr {
											if w, ok := wb.ColWidths.Get()["name"]; ok && w > 0 {
												return s.Shrink(0)
											}
											return s.Shrink(1)
										}),
									)
							} else {
								hdrCell = ui.ButtonBase().
									Label("Column Header: "+c.ID).
									Tooltip(wb.tPeek("table.col_sort.tip", wb.localizedColTitle(c.ID, c.Title))).
									OnClick(func() {
										table.CycleSort(wb.SortBy, wb.SortDesc, c.ID, c.DefaultDesc)
									}).
									Style(
										s.Height(s.Fill),
										s.Padding(0, 4),
										s.Align(s.Center),
										s.Justify(justify),
										s.Radius(0),
										s.Shrink(0),
										s.Hover(s.Background(s.Palette.SurfaceHover)),
										s.Cursor(s.CursorPointer),
										s.Overflow(s.Clip),
										s.Dynamic(func() s.Attr {
											return s.Width(wb.fileColWidth(c.ID, c.Width))
										}),
									)
							}

							hdrCell.Children(func() {
								ui.Text(func() string {
									_ = wb.Language.Get()
									lbl := wb.localizedColTitle(c.ID, c.Title)
									if wb.SortBy.Get() == c.ID {
										if wb.SortDesc.Get() {
											return lbl + " v"
										}
										return lbl + " ^"
									}
									return lbl
								}).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.FontWeight(s.Semibold),
									s.SingleLine(true),
									s.Dynamic(func() s.Attr {
										if wb.SortBy.Get() == c.ID {
											return s.TextColor(s.Palette.Accent)
										}
										return s.TextColor(s.Palette.TextMuted)
									}),
								)
							})

							// Persistent square column resize drag handle (never unmounts mid-drag!)
							var (
								dragging bool
								startX   float32
								origW    float32
							)
							ui.Box().
								Label("Resize column "+c.ID).
								Tooltip(wb.tPeek("table.col_resize.tip", wb.localizedColTitle(c.ID, c.Title))).
								OnPointer(func(ev ui.PointerEvent) {
									switch ev.Kind {
									case ui.PointerPress:
										if ev.Button == 0 {
											if wb.DblClick.RegisterClick("col-reset:" + c.ID) {
												wb.ClearFileColWidth(c.ID)
												dragging = false
												return
											}
											dragging = true
											startX = ev.Window.X
											if c.ID == "name" {
												origW = wb.fileColWidthPeek("name", max(nameRenderedW, minW))
											} else {
												origW = wb.fileColWidthPeek(c.ID, c.Width)
											}
										}
									case ui.PointerMove:
										if dragging {
											nw := max(minW, origW+(ev.Window.X-startX))
											wb.SetFileColWidth(c.ID, nw)
										}
									case ui.PointerRelease, ui.PointerCancel:
										dragging = false
									}
								}).
								Style(
									s.Width(7),
									s.Height(s.Fill),
									s.Align(s.Center),
									s.Justify(s.Center),
									s.Cursor(s.CursorResizeColumn),
									s.Shrink(0),
								).
								Children(func() {
									ui.Box().Style(
										s.Width(1),
										s.Height(14),
										s.Background(s.Palette.BorderStrong),
										s.Hover(s.Width(2), s.Background(s.Palette.Accent)),
									)
								})
						}
					})
				})
			})

		// Virtualized O(visible) Row Viewport (with empty-space Right-Click Context Menu)
		ui.Box().
			PopoverMenu(func(m *ui.Menu) {
				applySquareMenuTheme(m)
				wb.populateEmptyBrowserContextMenu(m)
			}).
			Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).
			Children(func() {
				ui.Dynamic(func() {
					rows := sortedRowsMemo.Get()
					if len(rows) == 0 {
						ui.Row().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
							ui.Text(func() string { return wb.t("table.empty") }).
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						})
						return
					}
					if wb.BrowserViewMode.Get() == "grid" {
						wb.renderEntryGridViewport(rows)
						return
					}

					ui.List(
						sortedRowsMemo.Get,
						func(r engine.EntryRow) string { return r.Key },
						func(r engine.EntryRow, _ ui.ListRow) {
							wb.renderVirtualFileRow(r, tableCols)
						},
					).RowHeight(30).Style(
						s.Width(s.Fill),
						s.Height(s.Fill),
					)
				})
			})

		// Lightweight footer counter & hint bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(24),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(1, 0, 0, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text(func() string {
				_ = wb.Language.Get()
				rows := sortedRowsMemo.Get()
				n := len(rows)
				if n > 0 && rows[0].Key == ParentNavRowKey {
					n--
				}
				sel := len(wb.SelectedRows.Get())
				if sel > 0 {
					return wb.tPeek("table.items_selected", n, sel)
				}
				return wb.tPeek("table.items", n)
			}).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))

			ui.Text(func() string { return wb.t("table.hint") }).
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		})
	})
}

func (wb *Workbench) renderVirtualFileRow(r engine.EntryRow, cols []table.Column[engine.EntryRow]) {
	isParentNav := r.Key == ParentNavRowKey

	colDef := func(id string) float32 {
		for _, c := range cols {
			if c.ID == id {
				return c.Width
			}
		}
		return 80
	}

	ui.Row().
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
			isDouble := wb.DblClick.RegisterClick(r.Key)
			if isDouble {
				if isParentNav {
					wb.NavigateUp()
					return
				}
				if r.IsDir {
					wb.NavigateToDir(r.FullPath)
					return
				}
				if r.Flags&vfs.EntryFlagNestedHint != 0 && r.HasEntryID {
					wb.drillIntoNestedAsync(r)
					return
				}
				if r.HasEntryID {
					wb.OpenPreviewForEntry(r.ID, false)
					return
				}
			}
			if !r.IsDir && r.HasEntryID {
				wb.FocusedID.Set(int(r.ID))
				if wb.IsPaneVisible(PanePreview) {
					wb.LoadPreviewAsync(r.ID)
				}
			}
		}).
		Style(
			s.Width(s.Fill),
			s.Height(30),
			s.Padding(0, 10),
			s.Gap(0),
			s.Align(s.Center),
			s.Radius(0),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Hover(s.Background(s.Palette.SurfaceHover)),
			s.Cursor(s.CursorPointer),
			s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				checked := !isParentNav && wb.SelectedRows.Get()[r.Key]
				focused := wb.SelectedRow.Get() == r.Key
				if checked || focused {
					return s.Background(s.Palette.Accent.Alpha(0.15))
				}
				return s.Background(s.Palette.Surface)
			}),
		).
		Children(func() {
			// Checkbox slot (matches 23px header slot exactly)
			ui.Box().Style(s.Width(23), s.Shrink(0), s.Align(s.Start), s.Justify(s.Center)).Children(func() {
				if isParentNav {
					ui.Box().Style(s.Width(15), s.Height(15), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
						ui.Icon(svgBreadcrumbUp).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Accent))
					})
				} else {
					ui.Dynamic(func() {
						checked := wb.SelectedRows.Get()[r.Key]
						renderSquareCheck(checked, "Select "+r.Name, func() {
							table.ToggleRowKey(wb.SelectedRows, r.Key)
						})
					})
				}
			})

			ui.Dynamic(func() {
				hidden := wb.ColHidden.Get()
				ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Height(s.Fill), s.Align(s.Center), s.Gap(0)).Children(func() {
					// 1. Name cell (matches header Name + 7px divider spacer)
					ui.Row().Style(
						s.Height(s.Fill),
						s.Padding(0, 4),
						s.Align(s.Center),
						s.Gap(6),
						s.Overflow(s.Clip),
						s.Dynamic(func() s.Attr {
							if w, ok := wb.ColWidths.Get()["name"]; ok && w > 0 {
								return s.Width(w)
							}
							return s.MinWidth(140)
						}),
						s.Dynamic(func() s.Attr {
							if w, ok := wb.ColWidths.Get()["name"]; ok && w > 0 {
								return s.Grow(0)
							}
							return s.Grow(1)
						}),
						s.Dynamic(func() s.Attr {
							if w, ok := wb.ColWidths.Get()["name"]; ok && w > 0 {
								return s.Shrink(0)
							}
							return s.Shrink(1)
						}),
					).Children(func() {
						ic := icons.File
						icCol := s.Palette.TextMuted
						switch {
						case isParentNav:
							ic = icons.FolderOpen
							icCol = s.Palette.Accent
						case r.IsDir:
							ic = icons.Folder
							icCol = s.Palette.Accent
						case r.Flags&vfs.EntryFlagThreatFlagged != 0:
							ic = icons.Shield
							icCol = s.Palette.Danger
						case r.Flags&vfs.EntryFlagNestedHint != 0:
							ic = icons.ArchiveZip
							icCol = s.Hex("#f59e0b")
						case r.Flags&vfs.EntryFlagEncrypted != 0:
							ic = icons.Lock
							icCol = s.Hex("#f59e0b")
						case r.LinkTarget != "":
							ic = icons.Link
							icCol = s.Hex("#38bdf8")
						}
						ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(icCol), s.Shrink(0))
						label := r.Name
						if r.LinkTarget != "" {
							label += " -> " + r.LinkTarget
						}
						weight := s.Regular
						if isParentNav {
							weight = s.Semibold
						}
						ui.Text(label).Style(s.FontSize(11.5), s.FontWeight(weight), s.TextColor(s.Palette.Text), s.SingleLine(true))
					})
					ui.Box().Style(s.Width(7), s.Shrink(0))

					renderDataCell := func(colID, text string, alignEnd, mono bool, col s.Color) {
						if hidden[colID] {
							return
						}
						defW := colDef(colID)
						justify := s.Start
						if alignEnd {
							justify = s.End
						}
						ui.Row().Style(
							s.Height(s.Fill),
							s.Padding(0, 4),
							s.Shrink(0),
							s.Align(s.Center),
							s.Justify(justify),
							s.Overflow(s.Clip),
							s.Dynamic(func() s.Attr {
								return s.Width(wb.fileColWidth(colID, defW))
							}),
						).Children(func() {
							attrs := []s.Attr{s.FontSize(10.5), s.TextColor(col), s.SingleLine(true)}
							if mono {
								attrs = append(attrs, s.Font("monospace"))
							}
							ui.Text(text).Style(attrs...)
						})
						ui.Box().Style(s.Width(7), s.Shrink(0))
					}

					// 2. Size
					sizeTxt := "-"
					if !isParentNav && ((!r.IsDir && r.RawSize >= 0) || (r.IsDir && r.RawSize > 0)) {
						sizeTxt = explorer.FormatSize(r.RawSize)
					}
					renderDataCell("raw_size", sizeTxt, true, true, s.Palette.Text)

					// 3. Packed size
					packedTxt := "-"
					if !isParentNav && !r.IsDir && r.CompSize >= 0 {
						packedTxt = explorer.FormatSize(r.CompSize)
					}
					renderDataCell("comp_size", packedTxt, true, true, s.Palette.TextMuted)

					// 4. Saved ratio
					savedTxt := "-"
					if !r.IsDir && r.CompSize >= 0 && r.RawSize > 0 {
						savedTxt = fmt.Sprintf("%.0f%%", r.RatioPct)
					}
					renderDataCell("ratio", savedTxt, true, true, s.Palette.TextMuted)

					// 5. Codec
					renderDataCell("method", r.Method, false, false, s.Palette.TextMuted)

					// 6. Permissions (POSIX mode)
					modeTxt := r.ModeStr
					if modeTxt == "" {
						modeTxt = "-"
					}
					modeCol := s.Palette.TextMuted
					if strings.Contains(modeTxt, "x") && !r.IsDir && !isParentNav {
						modeCol = s.Hex("#34d399")
					}
					renderDataCell("mode", modeTxt, false, true, modeCol)

					// 7. CRC-32 checksum
					crcTxt := r.CRC32Str
					if crcTxt == "" {
						crcTxt = "-"
					}
					renderDataCell("crc32", crcTxt, false, true, s.Palette.TextMuted)

					// 8. Modified timestamp
					renderDataCell("mtime", r.ModTimeStr, false, true, s.Palette.TextMuted)
				})
			})
		})
}

func (wb *Workbench) drillIntoNestedAsync(r engine.EntryRow) {
	if wb.MainWin == nil {
		if err := wb.Session.DrillIntoNested(context.Background(), r.ID, nil); err == nil {
			wb.ToastMgr.Push(wb.tPeek("toast.nested_ok.title"), wb.tPeek("toast.nested_ok.msg", r.Name), feedback.ToneSuccess)
			wb.afterLayerChangedKeepHistory("")
			wb.pushNavHistory(wb.activeStackDepth(), "")
		}
		return
	}
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.mounting_nested", r.Name), wb.tPeek("load.streaming_nested"))
	go func() {
		err := wb.Session.DrillIntoNestedWithProgress(ctx, r.ID, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push(wb.tPeek("toast.nested_fail.title"), err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.ToastMgr.Push(wb.tPeek("toast.nested_ok.title"), wb.tPeek("toast.nested_ok.msg", r.Name), feedback.ToneSuccess)
			wb.afterLayerChangedKeepHistory("")
			wb.pushNavHistory(wb.activeStackDepth(), "")
		})
	}()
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

func renderSquareCheck(checked bool, label string, onClick func()) {
	bg := s.Palette.Background
	borderCol := s.Palette.BorderStrong
	if checked {
		bg = s.Palette.Accent
		borderCol = s.Palette.Accent
	}
	ui.ButtonBase().
		Label(label).
		OnClick(onClick).
		Style(
			s.Width(15), s.Height(15), s.Radius(0),
			s.Align(s.Center), s.Justify(s.Center),
			s.Background(bg),
			s.BorderWidth(1), s.BorderColor(borderCol),
			s.Cursor(s.CursorPointer), s.Shrink(0),
		).
		Children(func() {
			if checked {
				ui.Icon(svgCheckMark).Style(s.Width(10), s.Height(10), s.TextColor(s.Hex("#ffffff")))
			}
		})
}

// ToggleTransferPanel toggles the Transfer Queue either as a docked/floating composable panel or bottom drawer.
func (wb *Workbench) ToggleTransferPanel() {
	if wb.IsPaneVisible(PaneTransfers) {
		wb.CollapsePanel(PaneTransfers)
		return
	}
	wb.DrawerOpen.Update(func(v bool) bool { return !v })
}

func (wb *Workbench) mountCommandPalette() {
	palette.Mount(wb.CmdPalette, func() []palette.Entry {
		entries := []palette.Entry{
			{
				ID:       "archive.open",
				Title:    "Archive: Open Archive via File Chooser...",
				Keywords: "open zip tar 7z rar deb rpm",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyO},
				OnSelect: func() { wb.TriggerNativeOpenArchive() },
			},
			{
				ID:       "archive.close",
				Title:    "Archive: Close Active Archive",
				Keywords: "close unmount exit archive ctrl+w",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyW},
				OnSelect: func() { wb.CloseActiveArchive() },
			},
			{
				ID:       "archive.extract_here",
				Title:    "Archive: Extract Here",
				Keywords: "extract here unpack",
				OnSelect: func() { wb.TriggerExtractHere() },
			},
			{
				ID:       "archive.extract_to",
				Title:    "Archive: Extract To Chosen Folder...",
				Keywords: "extract folder destination",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyE},
				OnSelect: func() { wb.TriggerExtractToFolder() },
			},
			{
				ID:       "archive.pack",
				Title:    "Archive: Create New Archive...",
				Keywords: "create pack compress zstd zip aes256",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyN},
				OnSelect: func() { wb.PackModal.Set(true) },
			},
			{
				ID:       "archive.add_files",
				Title:    "Archive: Add Files into Current Archive...",
				Keywords: "add append insert winrar",
				OnSelect: func() { wb.TriggerAddFilesToArchive(wb.CurrentDir.Peek()) },
			},
			{
				ID:       "archive.encrypt_convert",
				Title:    "Archive: Set AES-256 Password / Convert Format...",
				Keywords: "password encrypt aes256 convert split volume winrar",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyL},
				OnSelect: func() { wb.OpenEncryptConvertModal(true) },
			},
			{
				ID:       "archive.test_integrity",
				Title:    "Archive: Test Archive Integrity (CRC-32)",
				Keywords: "test verify crc32 corrupt winrar",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyT},
				OnSelect: func() { wb.TriggerTestIntegrity(nil) },
			},
			{
				ID:       "archive.global_search",
				Title:    "Archive: Find Across Entire Archive (Recursive)...",
				Keywords: "find search recursive glob regex ctrl+f",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyF},
				OnSelect: func() { wb.OpenGlobalSearchModal() },
			},
			{
				ID:       "archive.compare_diff",
				Title:    "Archive: Compare With Another Archive (Diff)...",
				Keywords: "diff compare version changes unified ctrl+d",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyD},
				OnSelect: func() { wb.TriggerCompareWithArchive() },
			},
			{
				ID:       "tools.benchmark_simd",
				Title:    "Tools: Built-in Multi-Core & SIMD Benchmark...",
				Keywords: "benchmark speed throughput simd avx2 neon cpu",
				OnSelect: func() { wb.OpenBenchModal() },
			},
			{
				ID:       "archive.recovery_record",
				Title:    "Archive: Protect & Repair Recovery Record (.pvrec / .par2)...",
				Keywords: "recovery record reed solomon repair protect simd pvrec par2",
				OnSelect: func() { wb.OpenRecoveryModal() },
			},
			{
				ID:       "archive.salvage",
				Title:    "Archive: Salvage Damaged Archive (Local Header Scan)...",
				Keywords: "salvage repair corrupt truncated zip local header recover",
				OnSelect: func() { wb.OpenSalvageModal("") },
			},
			{
				ID:       "archive.extract_options",
				Title:    "Archive: Extract with Options...",
				Keywords: "extract overwrite rename flat strip delete source",
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyE},
				OnSelect: func() { wb.OpenExtractOptionsModal(nil) },
			},
			{
				ID:       "archive.info_comment",
				Title:    "Archive: Properties, Container SHA-256 & Comment...",
				Keywords: "info properties comment sha256 winrar",
				OnSelect: func() { wb.OpenArchiveInfoModal() },
			},
			{
				ID:       "archive.entry_props",
				Title:    "Entry: Properties & Cryptographic Hashes...",
				Keywords: "entry properties sha256 md5 entropy crc32",
				Shortcut: command.Shortcut{Mods: ui.Alt, Key: ui.KeyEnter},
				OnSelect: func() { wb.OpenEntryPropertiesModal(wb.SelectedRow.Peek()) },
			},
			{
				ID:       "archive.clean_junk",
				Title:    "Archive: Remove OS Metadata Junk (.DS_Store / __MACOSX / Thumbs.db)",
				Keywords: "clean junk ds_store macosx thumbs.db desktop.ini",
				OnSelect: func() { wb.CleanOSJunkInActive() },
			},
			{
				ID:       "tools.password_book",
				Title:    "Tools: Password Manager...",
				Keywords: "password book autotry decrypt aes",
				OnSelect: func() { wb.OpenPasswordBookModal() },
			},
			{
				ID:       "security.new_rule",
				Title:    "Security: Create New YAML Detection Rule...",
				Keywords: "yaml rule create add malware sigma nuclei",
				OnSelect: func() {
					wb.ApplyWorkspacePreset(ViewAudit)
					wb.AuditTab.Set("rules")
					wb.OpenNewRuleModal()
				},
			},
			{
				ID:       "panel.preview_toggle",
				Title:    "Panel: Toggle Preview Inspector (Dock / Collapse)",
				Keywords: "preview inspector hex code collapse",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyP},
				OnSelect: func() { wb.TogglePreviewInspector() },
			},
			{
				ID:       "panel.preview_float",
				Title:    "Panel: Float Preview Inspector Window",
				Keywords: "float preview window detach",
				OnSelect: func() { wb.FloatPanel(PanePreview) },
			},
			{
				ID:       "panel.audit_split",
				Title:    "Panel: Split Right with YAML Security Audit",
				Keywords: "split combine security yaml sigma nuclei",
				OnSelect: func() { wb.DockPanel(PaneAudit, layout.SplitRight) },
			},
			{
				ID:       "panel.structure_split",
				Title:    "Panel: Split Right with Space Analytics",
				Keywords: "split combine structure space largest",
				OnSelect: func() { wb.DockPanel(PaneStructure, layout.SplitRight) },
			},
			{
				ID:       "view.browser",
				Title:    "Workspace: File Browser",
				Keywords: "browser files tree",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key1},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewBrowser) },
			},
			{
				ID:       "view.structure",
				Title:    "Workspace: Space & Largest Files Analytics",
				Keywords: "structure chart donut largest codec",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key2},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewStructure) },
			},
			{
				ID:       "view.audit",
				Title:    "Workspace: YAML Malware & Security Audit",
				Keywords: "security yaml sigma nuclei malware sha256 charset",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key3},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewAudit) },
			},
			{
				ID:       "view.settings",
				Title:    "Workspace: Settings & Preferences",
				Keywords: "settings preferences config theme threads bomb",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyComma},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewSettings) },
			},
		}
		entries = append(entries, palette.ThemeEntries(wb.ThemeMgr, false)...)
		return entries
	}, func(id string) {
		wb.StatusText.Set("Command executed: " + id)
	})
}
