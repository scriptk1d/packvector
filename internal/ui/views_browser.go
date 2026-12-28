// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"path"
	"runtime"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/button"
	"github.com/scriptk1d/nothing/code"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/hexview"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"
	"github.com/scriptk1d/nothing/markdown"
	"github.com/scriptk1d/nothing/palette"
	"github.com/scriptk1d/nothing/table"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/tree"
	"github.com/scriptk1d/nothing/window"

	"github.com/scriptk1d/void/internal/engine"
	"github.com/scriptk1d/void/internal/security"
	"github.com/scriptk1d/void/pkg/vfs"
)

// RenderRootView builds the complete retained-mode GPU workbench tree.
func (wb *Workbench) RenderRootView() {
	nothing.BindThemeAndZoom(wb.ThemeMgr, wb.ZoomCtrl)
	wb.mountCommandPalette()

	ui.Column().
		OnKey(func(ev ui.KeyEvent) bool {
			return wb.Keys.Dispatch(ev.Mods, ev.Key, func(actionID string) bool {
				switch actionID {
				case "command_palette":
					wb.CmdPalette.Toggle()
				case "open_archive":
					wb.OpenArchiveModal.Set(true)
				case "new_archive":
					wb.PackModal.Set(true)
				case "extract_archive":
					wb.ExtractModal.Set(true)
				case "toggle_preview":
					wb.ShowPreview.Update(func(v bool) bool { return !v })
				case "toggle_transfers":
					wb.DrawerOpen.Update(func(v bool) bool { return !v })
				case "view_browser":
					wb.ActiveView.Set(ViewBrowser)
				case "view_structure":
					wb.ActiveView.Set(ViewStructure)
				case "view_audit":
					wb.ActiveView.Set(ViewAudit)
				default:
					return false
				}
				return true
			})
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Position(s.Relative),
			s.Background(s.Palette.Background),
		).
		Children(func() {
			window.RenderTitleBar(window.TitleBarConfig{
				BrandIcon:     icons.ArchiveZip,
				BrandTitle:    "void",
				VersionBadge:  "v0.1.0",
				EnableOSDrag:  true,
				ShowWinChrome: runtime.GOOS != "darwin",
				CenterTitle: func() string {
					_ = wb.ArchiveEpoch.Get()
					frame, caps, _, ok := wb.Session.ActiveLayerSnapshot()
					if !ok {
						return "Void Archiver"
					}
					return fmt.Sprintf("%s [%s]", frame.Name, strings.ToUpper(caps.FormatID))
				},
				Menus: []window.MenuSpec{
					{Label: "Archive", Populate: func(m *ui.Menu) {
						m.Item("Open Archive... (Ctrl+O)").OnClick(func() { wb.OpenArchiveModal.Set(true) })
						m.Item("Create New Archive... (Ctrl+N)").OnClick(func() { wb.PackModal.Set(true) })
						m.Item("Extract Active Layer... (Ctrl+E)").OnClick(func() { wb.ExtractModal.Set(true) })
					}},
					{Label: "Workspace", Populate: func(m *ui.Menu) {
						m.Item("Browser & Inline Inspector (Ctrl+1)").OnClick(func() { wb.ActiveView.Set(ViewBrowser) })
						m.Item("Structure & Topology DAG (Ctrl+2)").OnClick(func() { wb.ActiveView.Set(ViewStructure) })
						m.Item("Security & Charset Audit (Ctrl+3)").OnClick(func() { wb.ActiveView.Set(ViewAudit) })
						m.Item("Transfer Queue Drawer (Ctrl+J)").OnClick(func() { wb.DrawerOpen.Set(true) })
					}},
					{Label: "View", Populate: func(m *ui.Menu) {
						wb.ZoomCtrl.PopulateMenu(m)
					}},
					{Label: "Themes", Populate: func(m *ui.Menu) {
						for _, name := range theme.Featured() {
							themeName := name
							m.Item(themeName).OnClick(func() { wb.ThemeMgr.SetByName(themeName) })
						}
					}},
				},
				Controls: window.WindowControlsConfig{
					Window:    wb.MainWin,
					Maximized: wb.WinMaximized,
				},
			})

			wb.renderUnifiedTopToolbar()

			// Main workspace viewport routed strictly by coarse ActiveView key.
			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(0),
				s.Grow(1),
				s.MinHeight(0),
				s.Overflow(s.Clip),
			).Children(func() {
				ui.DynamicOn(wb.ActiveView.Get, func(viewID string) {
					switch viewID {
					case ViewStructure:
						wb.renderStructureView()
					case ViewAudit:
						wb.renderAuditView()
					default:
						wb.renderBrowserView()
					}
				})
			})

			wb.renderBottomStatusBar()
			wb.renderModalsAndDrawers()
			feedback.RenderToastViewport(wb.ToastMgr)
		})
}

func (wb *Workbench) renderUnifiedTopToolbar() {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(42),
		s.Shrink(0),
		s.Padding(0, 12),
		s.Gap(8),
		s.Align(s.Center),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		button.Render(button.Options{
			Label:   "Open",
			Tooltip: "Open Archive (Ctrl+O)",
			Icon:    icons.FolderOpen,
			Variant: button.VariantSecondary,
			Size:    button.SizeSM,
			OnClick: func() { wb.OpenArchiveModal.Set(true) },
		})
		button.Render(button.Options{
			Label:   "Extract",
			Tooltip: "Extract Active Archive or Selection (Ctrl+E)",
			Icon:    icons.Download,
			Variant: button.VariantPrimary,
			Size:    button.SizeSM,
			OnClick: func() { wb.ExtractModal.Set(true) },
		})
		button.Render(button.Options{
			Label:   "Pack",
			Tooltip: "Create New Archive (Ctrl+N)",
			Icon:    icons.Plus,
			Variant: button.VariantSecondary,
			Size:    button.SizeSM,
			OnClick: func() { wb.PackModal.Set(true) },
		})

		// Unified nested archive + inner folder breadcrumb strip.
		ui.Box().Style(
			s.Width(0),
			s.Grow(1),
			s.MinWidth(140),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				curDir := wb.CurrentDir.Get()
				frame, caps, stackNames, ok := wb.Session.ActiveLayerSnapshot()
				if !ok {
					ui.Text("No archive mounted").Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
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

				parentTarget := fmt.Sprintf("layer:%d", max(len(stackNames)-1, 0))
				if curDir != "" {
					parentDir := path.Dir(curDir)
					if parentDir == "." {
						parentTarget = fmt.Sprintf("layer:%d", len(stackNames)-1)
					} else {
						parentTarget = "dir:" + parentDir
					}
				} else if len(stackNames) > 1 {
					parentTarget = fmt.Sprintf("layer:%d", len(stackNames)-2)
				}

				tree.RenderBreadcrumbBar(parentTarget, parentTarget, segs, func(target string) {
					if after, ok := strings.CutPrefix(target, "layer:"); ok {
						var depth int
						_, _ = fmt.Sscanf(after, "%d", &depth)
						if depth < len(stackNames)-1 {
							wb.Session.PopToLayer(depth)
							wb.afterLayerChanged()
						} else {
							wb.CurrentDir.Set("")
						}
						return
					}
					if after, ok := strings.CutPrefix(target, "dir:"); ok {
						wb.CurrentDir.Set(after)
					}
				}, nil, func() {
					ui.Row().Style(s.Align(s.Center), s.Gap(4)).Children(func() {
						if caps.HeaderEncrypted {
							badge.Status("AES-256", badge.ToneWarning)
						}
						if caps.Topology.IsSolid() {
							badge.Status("Solid", badge.ToneAccent)
						}
						if frame.Audit.Level == security.RiskBlocked {
							badge.Status("Threat Blocked", badge.ToneDanger)
						} else {
							badge.Pill(frame.Charset, badge.ToneNeutral)
						}
					})
				})
			})
		})

		ui.Box().Style(s.Width(190), s.Shrink(0)).Children(func() {
			input.Search(wb.FilterQuery, input.SearchOptions{
				Placeholder:  func() string { return "Filter *.ext or path..." },
				ClearTooltip: "Clear filter (Esc)",
				SearchIcon:   icons.Search,
				ClearIcon:    icons.Close,
			})
		})

		button.GhostIcon(icons.SidebarRight, "Toggle Inline Inspector (Ctrl+P)", wb.ShowPreview.Peek(), func() {
			wb.ShowPreview.Update(func(v bool) bool { return !v })
		})

		// Single unified entry point for switching Main Workspace Views.
		input.Segmented([]input.SegmentOption{
			{Key: ViewBrowser, Label: "Browser"},
			{Key: ViewStructure, Label: "Structure"},
			{Key: ViewAudit, Label: "Audit"},
		}, wb.ActiveView, nil)
	})
}

func renderBrowserPaneCard(children func()) {
	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Overflow(s.Clip),
		).
		Children(children)
}

func (wb *Workbench) renderBrowserView() {
	leftPct := ui.NewSignal[float32](16.5)
	rightPct := ui.NewSignal[float32](53.0)
	if root := wb.SplitTree.Root.Peek(); root != nil {
		if root.Pct != nil {
			leftPct = root.Pct
		}
		if root.Second != nil && root.Second.Pct != nil {
			rightPct = root.Second.Pct
		}
	}

	ui.Box().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(8, 10),
	).Children(func() {
		ui.SplitPercent(
			leftPct,
			func() {
				renderBrowserPaneCard(wb.renderDirectoryTreePane)
			},
			func() {
				ui.DynamicOn(wb.ShowPreview.Get, func(showPreview bool) {
					if !showPreview {
						renderBrowserPaneCard(wb.renderEntryTablePane)
						return
					}
					ui.SplitPercent(
						rightPct,
						func() {
							renderBrowserPaneCard(wb.renderEntryTablePane)
						},
						func() {
							renderBrowserPaneCard(wb.renderInlinePreviewPane)
						},
					).Limits(ui.SplitLimits{FirstMin: 260, SecondMin: 240}).
						Reset(53).
						Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
				})
			},
		).Limits(ui.SplitLimits{FirstMin: 150, SecondMin: 400}).
			Reset(16.5).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
	})
}

func (wb *Workbench) renderDirectoryTreePane() {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(30),
		s.Shrink(0),
		s.Padding(0, 10),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text("DIRECTORY TREE").Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
	})

	ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.Padding(6)).Children(func() {
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			curDir := wb.CurrentDir.Get()
			dirs := wb.Session.DirectoryTree()
			if len(dirs) == 0 {
				ui.Text("Empty archive").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				return
			}

			depths := make([]int, len(dirs))
			for i, d := range dirs {
				if d == "" {
					depths[i] = 0
				} else {
					depths[i] = strings.Count(d, "/") + 1
				}
			}
			rails := tree.ComputeRails(depths)

			ui.Column().Style(s.Width(s.Fill), s.Gap(1)).Children(func() {
				for i, dirPath := range dirs {
					dp := dirPath
					rail := rails[i]
					label := "/ (root)"
					if dp != "" {
						label = path.Base(dp)
					}
					isActive := curDir == dp
					bg := s.Transparent
					if isActive {
						bg = s.Palette.Accent.Alpha(0.16)
					}
					ui.ButtonBase().
						Key("tree-dir:"+dp).
						Label("tree-dir:"+dp).
						OnClick(func() {
							wb.SplitTree.ActivePaneID.Set("dir-tree")
							wb.CurrentDir.Set(dp)
							wb.TablePage.Set(0)
						}).
						Style(
							s.Width(s.Fill),
							s.Height(24),
							s.Align(s.Center),
							s.Justify(s.Start),
							s.Gap(6),
							s.Radius(4),
							s.Background(bg),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Padding(0, 6, 0, rail.IndentPx()+4),
							s.Cursor(s.CursorPointer),
						).
						Draw(func(p *ui.Painter, r ui.Rect) {
							tree.PaintDashedRails(p, r, rail)
						}).
						Children(func() {
							ic := icons.Folder
							if isActive {
								ic = icons.FolderOpen
							}
							ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Text(label).Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
						})
				}
			})
		})
	})
}

func (wb *Workbench) renderEntryTablePane() {
	rowsMemo := ui.NewMemoFunc(func() []engine.EntryRow {
		_ = wb.ArchiveEpoch.Get()
		return wb.Session.QueryRows(wb.CurrentDir.Get(), wb.FilterQuery.Get())
	}, slices.Equal)

	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(6)).Children(func() {
		ui.Dynamic(func() {
			rows := rowsMemo.Get()
			table.Render(table.Config[engine.EntryRow]{
				Rows:         rows,
				SortBy:       wb.SortBy,
				SortDesc:     wb.SortDesc,
				SelectedKey:  wb.SelectedRow,
				SelectedKeys: wb.SelectedRows,
				ColumnWidths: wb.ColWidths,
				Resizable:    true,
				Page:         wb.TablePage,
				PageSize:     18,
				RowKey:       func(r engine.EntryRow) string { return r.Key },
				EmptyText:    "No matching entries in current path.",
				OnRowClick: func(r engine.EntryRow) {
					wb.SplitTree.ActivePaneID.Set("entry-table")
					wb.SelectedRow.Set(r.Key)
					isDouble := wb.DblClick.RegisterClick(r.Key)
					if isDouble {
						if r.IsDir {
							wb.CurrentDir.Set(r.FullPath)
							wb.TablePage.Set(0)
							return
						}
						if r.Flags&vfs.EntryFlagNestedHint != 0 && r.HasEntryID {
							if err := wb.Session.DrillIntoNested(context.Background(), r.ID, nil); err == nil {
								wb.ToastMgr.Push("Mounted Nested Archive", r.Name+" opened in memory (0 temp files)", feedback.ToneSuccess)
								wb.afterLayerChanged()
								return
							}
						}
					}
					if !r.IsDir && r.HasEntryID {
						wb.LoadPreviewSync(r.ID)
					}
				},
				Columns: []table.Column[engine.EntryRow]{
					{
						ID: "name", Title: "Name", Grow: true, MinWidth: 160,
						Less: func(a, b engine.EntryRow) bool {
							if a.IsDir != b.IsDir {
								return a.IsDir
							}
							return strings.ToLower(a.Name) < strings.ToLower(b.Name)
						},
						RenderCell: func(r engine.EntryRow) {
							ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Overflow(s.Clip)).Children(func() {
								ic := icons.File
								icCol := s.Palette.TextMuted
								switch {
								case r.IsDir:
									ic = icons.Folder
									icCol = s.Palette.Accent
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
								ui.Text(label).Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
							})
						},
					},
					{
						ID: "raw_size", Title: "Size", Width: 78, AlignEnd: true,
						Less: func(a, b engine.EntryRow) bool { return a.RawSize < b.RawSize },
						RenderCell: func(r engine.EntryRow) {
							txt := "-"
							if !r.IsDir && r.RawSize >= 0 {
								txt = explorer.FormatSize(r.RawSize)
							} else if r.IsDir && r.RawSize > 0 {
								txt = explorer.FormatSize(r.RawSize)
							}
							ui.Text(txt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
						},
					},
					{
						ID: "ratio", Title: "Saved", Width: 60, AlignEnd: true,
						Less: func(a, b engine.EntryRow) bool { return a.RatioPct < b.RatioPct },
						RenderCell: func(r engine.EntryRow) {
							txt := "-"
							if !r.IsDir && r.CompSize >= 0 && r.RawSize > 0 {
								txt = fmt.Sprintf("%.0f%%", r.RatioPct)
							}
							ui.Text(txt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						},
					},
					{
						ID: "method", Title: "Codec", Width: 82,
						Less: func(a, b engine.EntryRow) bool { return a.Method < b.Method },
						RenderCell: func(r engine.EntryRow) {
							ui.Text(r.Method).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						},
					},
					{
						ID: "mtime", Title: "Modified", Width: 114,
						Less: func(a, b engine.EntryRow) bool { return a.ModTimeStr < b.ModTimeStr },
						RenderCell: func(r engine.EntryRow) {
							ui.Text(r.ModTimeStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						},
					},
				},
			})
		})
	})
}

func (wb *Workbench) renderInlinePreviewPane() {
	ui.Column().
		Style(s.Width(s.Fill), s.Height(s.Fill)).
		Children(func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(30),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(func() string { return wb.PreviewTitle.Get() }).
					Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
				ui.Row().Style(s.Gap(4)).Children(func() {
					button.GhostPill("Hex", "Inspect binary header in HexView", false, func() {
						wb.SplitTree.ActivePaneID.Set("inline-preview")
						id := wb.FocusedID.Peek()
						if id >= 0 {
							data, _, _, err := wb.Session.ReadEntryPreview(context.Background(), vfs.EntryID(id))
							if err == nil {
								wb.HexState.SetData(data)
								wb.PreviewKind.Set(PreviewHex)
							}
						}
					})
				})
			})

			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(0),
				s.Grow(1),
				s.MinHeight(0),
				s.Overflow(s.Clip),
			).Children(func() {
				ui.DynamicOn(wb.PreviewKind.Get, func(kind PreviewKind) {
					switch kind {
					case PreviewHex:
						ui.Box().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(6)).Children(func() {
							hexview.Render(wb.HexState, hexview.Options{
								ShowInspector: true,
								VisibleRows:   10,
							})
						})
					case PreviewCode:
						ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(8)).Children(func() {
							ui.Dynamic(func() {
								code.CodeBlock(wb.PreviewText.Get(), code.CodeBlockOptions{
									Language:    wb.PreviewLang.Get(),
									Title:       "Zero-Extract Stream Preview",
									LineNumbers: true,
								})
							})
						})
					case PreviewMarkdown:
						ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(8)).Children(func() {
							ui.Dynamic(func() {
								markdown.RenderView(wb.PreviewText.Get(), markdown.ViewOptions{})
							})
						})
					case PreviewJSON:
						ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(8)).Children(func() {
							ui.Dynamic(func() {
								inspector.JSONTree(wb.PreviewText.Get(), inspector.JSONTreeOptions{})
							})
						})
					default:
						ui.Box().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(12)).Children(func() {
							feedback.EmptyState(
								icons.Eye,
								"Zero-Extract Inline Inspector",
								"Click any file to stream-preview source, Markdown, JSON, or ELF/binary headers in memory without touching /tmp.",
								nil,
							)
						})
					}
				})
			})

			// Bottom entry metadata property grid.
			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(152),
				s.Shrink(0),
				s.Padding(6, 8),
				s.BorderWidth(1, 0, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.Overflow(s.Scroll),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.ArchiveEpoch.Get()
					fid := wb.FocusedID.Get()
					frame, _, _, ok := wb.Session.ActiveLayerSnapshot()
					if !ok || fid < 0 || fid >= len(frame.Entries) {
						ui.Text("Select an entry to inspect physical offset, solid stream ID, CRC-32, and POSIX mode.").
							Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						return
					}
					e := frame.Entries[fid]
					inspector.PropertyGrid([]inspector.PropertyGroup{
						{
							ID:    "vfs-meta",
							Title: "VFS Entry Metadata",
							Rows: []inspector.PropertyRow{
								{Key: "Codec / Method", Value: e.Method, Monospace: true},
								{Key: "Solid Stream ID", Value: fmt.Sprintf("%d", e.StreamID), Monospace: true},
								{Key: "Physical Offset", Value: fmt.Sprintf("0x%X (%d)", max(e.PhysicalOffset, 0), e.PhysicalOffset), Monospace: true},
								{Key: "Header CRC-32", Value: fmt.Sprintf("%08X", e.CRC32), Monospace: true},
								{Key: "POSIX Mode", Value: e.Mode.String(), Monospace: true},
							},
						},
					})
				})
			})
		})
}

func (wb *Workbench) mountCommandPalette() {
	palette.Mount(wb.CmdPalette, func() []palette.Entry {
		entries := []palette.Entry{
			{
				ID:       "archive.open",
				Title:    "Archive: Open Local Archive...",
				Keywords: "open zip tar 7z rar deb rpm",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyO},
				OnSelect: func() { wb.OpenArchiveModal.Set(true) },
			},
			{
				ID:       "archive.pack",
				Title:    "Archive: Create New Archive (.tar.zst / .zip AES-256)...",
				Keywords: "create pack compress zstd zip aes256",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyN},
				OnSelect: func() { wb.PackModal.Set(true) },
			},
			{
				ID:       "archive.extract",
				Title:    "Archive: Extract with os.OpenRoot & SmartRoot...",
				Keywords: "extract unpack destination",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyE},
				OnSelect: func() { wb.ExtractModal.Set(true) },
			},
			{
				ID:       "view.browser",
				Title:    "Workspace: Switch to File Browser & Inline Preview",
				Keywords: "browser files code hexview markdown",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key1},
				OnSelect: func() { wb.ActiveView.Set(ViewBrowser) },
			},
			{
				ID:       "view.structure",
				Title:    "Workspace: Switch to Space Breakdown & Topology DAG",
				Keywords: "structure chart donut topology svg",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key2},
				OnSelect: func() { wb.ActiveView.Set(ViewStructure) },
			},
			{
				ID:       "view.audit",
				Title:    "Workspace: Switch to Security Pre-Flight & Charset Healer",
				Keywords: "security zipslip bomb sha256 charset gb18030 shift-jis",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key3},
				OnSelect: func() { wb.ActiveView.Set(ViewAudit) },
			},
			{
				ID:       "drawer.transfers",
				Title:    "Transfers: Toggle Background Queue Drawer",
				Keywords: "transfer queue progress speed",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyJ},
				OnSelect: func() { wb.DrawerOpen.Update(func(v bool) bool { return !v }) },
			},
		}
		entries = append(entries, palette.ThemeEntries(wb.ThemeMgr, false)...)
		return entries
	}, func(id string) {
		wb.StatusText.Set("Command executed: " + id)
	})
}
