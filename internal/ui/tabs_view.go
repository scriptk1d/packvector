// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	mytransfer "github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/table"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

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
