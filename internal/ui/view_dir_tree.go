// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	mytransfer "github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/transfer"

	"github.com/scriptk1d/packvector/internal/engine"
)

func (wb *Workbench) renderWelcomeDropCanvas() {
	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Padding(20),
			s.MinHeight(0),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Overflow(s.Scroll),
		).
		Children(func() {
			ui.Column().
				Label("Welcome Drop Card").
				Style(
					s.Width(740),
					s.MaxWidth(s.Percent(92)),
					s.Padding(24, 28),
					s.Gap(14),
					s.Radius(0),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.Shrink(0),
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

					// Recent & Pinned Archives quick-access list
					ui.Dynamic(func() {
						_ = wb.Language.Get()
						recents := wb.RecentArchives.Get()
						if len(recents) == 0 {
							return
						}
						maxShow := min(len(recents), 6)
						ui.Column().Style(
							s.Width(s.Fill),
							s.Margin(6, 0, 0, 0),
							s.Padding(10, 0, 0, 0),
							s.BorderWidth(1, 0, 0, 0),
							s.BorderColor(s.Palette.Border),
							s.Gap(6),
						).Children(func() {
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
								ui.Text(wb.tPeek("recent.title")).
									Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.ButtonBase().
									Label("Clear Recent").
									Style(
										s.Padding(2, 6),
										s.Radius(0),
										s.Cursor(s.CursorPointer),
										s.Hover(s.Background(s.Palette.SurfaceHover)),
									).
									OnClick(func() { wb.ClearRecentArchives() }).
									Children(func() {
										ui.Text(wb.tPeek("recent.remove")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									})
							})
							ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(170)).Children(func() {
								ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
									for _, item := range recents[:maxShow] {
										it := item
										pinTone := s.Palette.TextMuted
										if it.Pinned {
											pinTone = s.Palette.Accent
										}
										ui.Row().
											Style(
												s.Width(s.Fill),
												s.Height(28),
												s.Shrink(0),
												s.Padding(0, 4, 0, 8),
												s.Gap(4),
												s.Align(s.Center),
												s.Background(s.Palette.Background),
												s.BorderWidth(1),
												s.BorderColor(s.Palette.Border),
											).
											Children(func() {
												ui.ButtonBase().
													Label(it.Name).
													Tooltip(it.Path).
													Style(
														s.Grow(1),
														s.MinWidth(0),
														s.Height(26),
														s.Padding(0, 4),
														s.Gap(8),
														s.Align(s.Center),
														s.Radius(0),
														s.Cursor(s.CursorPointer),
														s.Hover(s.Background(s.Palette.SurfaceHover)),
													).
													OnClick(func() {
														wb.OpenArchivePathAsync(it.Path)
													}).
													Children(func() {
														ui.Icon(icons.ArchiveZip).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
														ui.Column().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
															ui.Text(it.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
														})
														if it.FormatID != "" {
															badge.Pill(strings.ToUpper(it.FormatID), badge.ToneNeutral)
														}
														if it.SizeBytes > 0 {
															ui.Text(explorer.FormatSize(it.SizeBytes)).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
														}
													})
												ui.ButtonBase().
													Label("Pin Recent").
													Tooltip(wb.tPeek("recent.pin")).
													Style(
														s.Width(24),
														s.Height(24),
														s.Align(s.Center),
														s.Justify(s.Center),
														s.Radius(0),
														s.Cursor(s.CursorPointer),
														s.Hover(s.Background(s.Palette.SurfaceHover)),
														s.Shrink(0),
													).
													OnClick(func() {
														wb.TogglePinRecentArchive(it.Path)
													}).
													Children(func() {
														ui.Icon(icons.ChevronUp).Style(s.Width(11), s.Height(11), s.TextColor(pinTone))
													})
												ui.ButtonBase().
													Label("Remove Recent").
													Tooltip(wb.tPeek("recent.remove")).
													Style(
														s.Width(24),
														s.Height(24),
														s.Align(s.Center),
														s.Justify(s.Center),
														s.Radius(0),
														s.Cursor(s.CursorPointer),
														s.Hover(s.Background(s.Palette.SurfaceHover)),
														s.Shrink(0),
													).
													OnClick(func() {
														wb.RemoveRecentArchive(it.Path)
													}).
													Children(func() {
														ui.Icon(icons.Close).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.TextMuted))
													})
											})
									}
								})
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

						treeBtn := ui.ButtonBase().
							Key("tree-dir:" + n.Path).
							Label("tree-dir:" + n.Path).
							OnClick(func() {
								wb.SplitTree.ActivePaneID.Set(PaneDirTree)
								wb.NavigateToDir(n.Path)
								if wb.DblClick.RegisterClick("tree:"+n.Path) && n.HasSubdirs {
									wb.ToggleDirExpanded(n.Path)
								}
							})
						if n.Path != "" {
							treeRow := engine.EntryRow{
								Key:      "dir:" + n.Path,
								Name:     n.Name,
								FullPath: n.Path,
								IsDir:    true,
							}
							treeBtn.DragStartDistance(4).DragDataFrom(func() mytransfer.Data {
								return wb.DragDataForRow(treeRow)
							})
						}
						treeBtn.Style(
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
