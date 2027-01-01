// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	mytransfer "github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/table"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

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
		ui.Show(func() bool { return wb.BrowserViewMode.Get() != "grid" }, func() {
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
		})

		// Virtualized O(visible) Row Viewport (with empty-space Right-Click Context Menu & Marquee Box Selection)
		ui.Box().
			PopoverMenu(func(m *ui.Menu) {
				applySquareMenuTheme(m)
				wb.populateEmptyBrowserContextMenu(m)
			}).
			OnPointer(func(ev ui.PointerEvent) {
				wb.handleBrowserViewportPointer(ev, nil, sortedRowsMemo.Get())
			}).
			DrawOver(func(p *ui.Painter, rect ui.Rect) {
				wb.drawMarqueeOverlay(p, rect)
			}).
			Style(
				s.Width(s.Fill),
				s.Height(0),
				s.Grow(1),
				s.MinHeight(0),
				s.Dynamic(func() s.Attr {
					if wb.Marquee != nil {
						_ = wb.Marquee.Overlay.Get()
					}
					return s.Of()
				}),
			).
			Children(func() {
				ui.Dynamic(func() {
					rows := sortedRowsMemo.Get()
					if wb.Marquee != nil {
						wb.Marquee.resetGeometry()
					}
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
							wb.renderVirtualFileRow(r, tableCols, sortedRowsMemo.Get())
						},
					).RowHeight(30).Style(
						s.Width(s.Fill),
						s.Height(s.Fill),
					)
				})
			})

		// UI1 Selection Summary Bar (shows selected count, filter-hidden count, and 1-click Clear)
		ui.Show(func() bool { return len(wb.SelectedRows.Get()) > 0 }, func() {
			ui.Row().
				Label("Selection Summary Bar").
				Style(
					s.Width(s.Fill),
					s.Height(28),
					s.Shrink(0),
					s.Padding(0, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Background(s.Palette.Accent.Alpha(0.10)),
					s.BorderWidth(1, 0, 0, 0),
					s.BorderColor(s.Palette.Accent.Alpha(0.35)),
				).
				Children(func() {
					ui.Dynamic(func() {
						_ = wb.Language.Get()
						selMap := wb.SelectedRows.Get()
						rows := sortedRowsMemo.Get()
						visSet := make(map[string]struct{}, len(rows))
						for i := range rows {
							visSet[rows[i].Key] = struct{}{}
						}
						hiddenSel := 0
						for k, v := range selMap {
							if !v {
								continue
							}
							if _, ok := visSet[k]; !ok {
								hiddenSel++
							}
						}
						ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
							ui.Text(wb.tPeek("table.sel_summary", len(selMap))).
								Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
							if hiddenSel > 0 {
								ui.Text(wb.tPeek("table.sel_hidden", hiddenSel)).
									Style(
										s.FontSize(10.5), s.FontWeight(s.Medium),
										s.TextColor(s.Palette.Warning),
										s.Padding(1, 6),
										s.Background(s.Palette.Warning.Alpha(0.14)),
										s.SingleLine(true),
									)
							}
						})
					})
					ui.ButtonBase().
						Label("Clear Selection").
						OnClick(func() {
							wb.SelectedRows.Set(map[string]bool{})
							wb.SelectionAnchor.Set("")
						}).
						Style(
							s.Height(24),
							s.Padding(0, 8),
							s.Radius(0),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.BorderStrong),
							s.TextColor(s.Palette.Text),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Text(func() string { return wb.t("table.sel_clear") }).
								Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.SingleLine(true))
						})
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

			ui.Text(func() string {
				if wb.BrowserViewMode.Get() == "grid" {
					return wb.t("table.grid_hint")
				}
				return wb.t("table.hint")
			}).
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		})
	})
}

func (wb *Workbench) renderVirtualFileRow(r engine.EntryRow, cols []table.Column[engine.EntryRow], visibleRows []engine.EntryRow) {
	isParentNav := r.Key == ParentNavRowKey
	rCopy := r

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
			wb.populateFileRowContextMenu(m, rCopy)
		}).
		Draw(func(_ *ui.Painter, rect ui.Rect) {
			if wb.Marquee != nil {
				wb.Marquee.recordRowRect(rCopy.Key, rect)
			}
		}).
		OnPointer(func(ev ui.PointerEvent) {
			wb.handleBrowserViewportPointer(ev, &rCopy, visibleRows)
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
				checked := !isParentNav && wb.SelectedRows.Get()[rCopy.Key]
				focused := wb.SelectedRow.Get() == rCopy.Key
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
						checked := wb.SelectedRows.Get()[rCopy.Key]
						renderSquareCheck(checked, "Select "+rCopy.Name, func() {
							table.ToggleRowKey(wb.SelectedRows, rCopy.Key)
							wb.SelectionAnchor.Set(rCopy.Key)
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
						case rCopy.IsDir:
							ic = icons.Folder
							icCol = s.Palette.Accent
						case rCopy.Flags&vfs.EntryFlagThreatFlagged != 0:
							ic = icons.Shield
							icCol = s.Palette.Danger
						case rCopy.Flags&vfs.EntryFlagNestedHint != 0:
							ic = icons.ArchiveZip
							icCol = s.Hex("#f59e0b")
						case rCopy.Flags&vfs.EntryFlagEncrypted != 0:
							ic = icons.Lock
							icCol = s.Hex("#f59e0b")
						case rCopy.LinkTarget != "":
							ic = icons.Link
							icCol = s.Hex("#38bdf8")
						}
						label := rCopy.Name
						if rCopy.LinkTarget != "" {
							label += " -> " + rCopy.LinkTarget
						}
						weight := s.Regular
						if isParentNav {
							weight = s.Semibold
						}
						dragHandle := ui.Row().Style(
							s.Height(s.Fill),
							s.Align(s.Center),
							s.Gap(6),
							s.Overflow(s.Clip),
							s.Shrink(1),
							s.MinWidth(0),
						)
						if !isParentNav {
							dragHandle.DragStartDistance(4).DragDataFrom(func() mytransfer.Data {
								return wb.DragDataForRow(rCopy)
							})
						}
						dragHandle.Children(func() {
							ui.Box().Style(s.Width(16), s.Height(20), s.Align(s.Center), s.Justify(s.Center), s.Shrink(0)).Children(func() {
								ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(icCol), s.Shrink(0))
							})
							ui.Text(label).Style(s.FontSize(11.5), s.FontWeight(weight), s.TextColor(s.Palette.Text), s.SingleLine(true))
						})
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
