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
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/code"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/hexview"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"
	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/markdown"
	"github.com/scriptk1d/nothing/palette"
	"github.com/scriptk1d/nothing/table"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/transfer"
	"github.com/scriptk1d/nothing/tree"
	"github.com/scriptk1d/nothing/window"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

var (
	svgBreadcrumbUp = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 2.5 3.25 7.25l1.06 1.06 2.94-2.94V13.5h1.5V5.37l2.94 2.94 1.06-1.06z"/></svg>`))
	svgTreeChevronRight = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6 4l4 4-4 4"/></svg>`))
	svgTreeChevronDown = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l4 4 4-4"/></svg>`))
	svgCheckMark = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 8.5L6.5 11.5L12.5 4.5"/></svg>`))
)

// RenderRootView builds the square-cornered, freely composable GPU workbench tree.
func (wb *Workbench) RenderRootView() {
	wb.UICtx = ui.Current()
	wb.StartPendingInitialArchive()
	nothing.BindThemeAndZoom(wb.ThemeMgr, wb.ZoomCtrl)
	wb.mountCommandPalette()

	ui.Column().
		OnFileDrop(func(paths []string) {
			wb.HandleDroppedPaths(paths)
		}).
		OnKey(func(ev ui.KeyEvent) bool {
			if ev.Mods == 0 && ev.Key == ui.KeyEscape && wb.LoadingActive.Peek() {
				wb.CancelActiveLoad()
				return true
			}
			return wb.Keys.Dispatch(ev.Mods, ev.Key, func(actionID string) bool {
				switch actionID {
				case "command_palette":
					wb.CmdPalette.Toggle()
				case "open_archive":
					wb.TriggerNativeOpenArchive()
				case "new_archive":
					wb.PackModal.Set(true)
				case "extract_archive":
					wb.TriggerExtractToFolder()
				case "toggle_preview":
					wb.TogglePreviewInspector()
				case "toggle_transfers":
					wb.ToggleTransferPanel()
				case "view_browser":
					wb.ApplyWorkspacePreset(ViewBrowser)
				case "view_structure":
					wb.ApplyWorkspacePreset(ViewStructure)
				case "view_audit":
					wb.ApplyWorkspacePreset(ViewAudit)
				default:
					return false
				}
				return true
			})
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
			window.RenderTitleBar(window.TitleBarConfig{
				BrandIcon:     icons.ArchiveZip,
				BrandTitle:    "packvector",
				VersionBadge:  "v0.1.0",
				EnableOSDrag:  true,
				ShowWinChrome: runtime.GOOS != "darwin",
				CenterTitle: func() string {
					_ = wb.ArchiveEpoch.Get()
					if wb.LoadingActive.Get() {
						return wb.LoadingTitle.Get()
					}
					meta, caps, _, ok := wb.Session.ActiveLayerMeta()
					if !ok {
						return "PackVector Archiver"
					}
					return fmt.Sprintf("%s [%s]", meta.Name, strings.ToUpper(caps.FormatID))
				},
				Menus: []window.MenuSpec{
					{Label: "Archive", Populate: func(m *ui.Menu) {
						m.Item("Open Archive... (Ctrl+O)").OnClick(func() { wb.TriggerNativeOpenArchive() })
						m.Item("Create New Archive... (Ctrl+N)").OnClick(func() { wb.PackModal.Set(true) })
						m.Separator()
						m.Item("Extract Here").OnClick(func() { wb.TriggerExtractHere() })
						m.Item("Extract To Folder... (Ctrl+E)").OnClick(func() { wb.TriggerExtractToFolder() })
						m.Separator()
						smartLabel := "SmartRoot Anti-Scatter: ON"
						if !wb.ExtractSmartRoot.Peek() {
							smartLabel = "SmartRoot Anti-Scatter: OFF"
						}
						m.Item(smartLabel).OnClick(func() {
							wb.ExtractSmartRoot.Update(func(v bool) bool { return !v })
						})
					}},
					{Label: "Panels", Populate: func(m *ui.Menu) {
						m.Item("Inspector Preview: Dock Right").OnClick(func() { wb.DockPanel(PanePreview, layout.SplitRight) })
						m.Item("Inspector Preview: Dock Bottom").OnClick(func() { wb.DockPanel(PanePreview, layout.SplitDown) })
						m.Item("Inspector Preview: Float Window").OnClick(func() { wb.FloatPanel(PanePreview) })
						m.Item("Inspector Preview: Collapse (Ctrl+P)").OnClick(func() { wb.CollapsePanel(PanePreview) })
						m.Separator()
						m.Item("Directory Tree: Dock Left").OnClick(func() { wb.DockPanel(PaneDirTree, layout.SplitLeft) })
						m.Item("Directory Tree: Float Window").OnClick(func() { wb.FloatPanel(PaneDirTree) })
						m.Item("Directory Tree: Hide").OnClick(func() { wb.CollapsePanel(PaneDirTree) })
						m.Separator()
						m.Item("Space Analytics: Split Right").OnClick(func() { wb.DockPanel(PaneStructure, layout.SplitRight) })
						m.Item("Space Analytics: Float Window").OnClick(func() { wb.FloatPanel(PaneStructure) })
						m.Item("YAML Security Audit: Split Right").OnClick(func() { wb.DockPanel(PaneAudit, layout.SplitRight) })
						m.Item("YAML Security Audit: Float Window").OnClick(func() { wb.FloatPanel(PaneAudit) })
						m.Item("Transfer Queue: Dock Bottom").OnClick(func() { wb.DockPanel(PaneTransfers, layout.SplitDown) })
						m.Item("Transfer Queue: Float Window").OnClick(func() { wb.FloatPanel(PaneTransfers) })
						m.Separator()
						m.Item("Tile Floating Windows").OnClick(func() { wb.FloatMgr.TileGrid() })
						m.Item("Equalize Docked Splits").OnClick(func() { wb.SplitTree.Equalize() })
						m.Item("Reset Default Layout").OnClick(func() {
							wb.FloatMgr.CloseAll()
							wb.ApplyWorkspacePreset(ViewBrowser)
						})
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
					if !wb.Session.HasActive() && activePreset != ViewAudit {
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
				wb.renderArchiveLoadingOverlay()
			})

			wb.renderBottomStatusBar()
			wb.renderModalsAndDrawers()
			feedback.RenderToastViewport(wb.ToastMgr)
		})
}

func (wb *Workbench) renderUnifiedTopToolbar() {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(40),
		s.Shrink(0),
		s.Padding(0, 10),
		s.Gap(6),
		s.Align(s.Center),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		renderSquareToolbarButton("Open", "Open archive via system file chooser (Ctrl+O)", icons.FolderOpen, false, func() {
			wb.TriggerNativeOpenArchive()
		})
		renderSquareToolbarButton("Extract Here", "Extract directly alongside archive with SmartRoot guard", icons.Download, true, func() {
			wb.TriggerExtractHere()
		})
		renderSquareToolbarButton("Extract To...", "Choose destination folder via system picker (Ctrl+E)", icons.Explorer, false, func() {
			wb.TriggerExtractToFolder()
		})
		renderSquareToolbarButton("Pack", "Create archive from selected or dropped files (Ctrl+N)", icons.Plus, false, func() {
			wb.PackModal.Set(true)
		})

		// Non-occluded square-cornered breadcrumb navigation bar
		ui.Box().Style(
			s.Width(0),
			s.Grow(1),
			s.Basis(0),
			s.MinWidth(150),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				curDir := wb.CurrentDir.Get()
				meta, caps, stackNames, ok := wb.Session.ActiveLayerMeta()
				if !ok {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Height(26),
						s.Padding(0, 8),
						s.Align(s.Center),
						s.Radius(0),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						msg := "Drop archive anywhere or click Open"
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

				navigateTarget := func(target string) {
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
						wb.ExpandAncestorsOf(after)
					}
				}

				renderToolbarBreadcrumbBar(parentTarget, segs, navigateTarget, func() {
					ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
						if caps.HeaderEncrypted {
							badge.Status("AES-256", badge.ToneWarning)
						}
						if caps.Topology.IsSolid() {
							badge.Status("Solid", badge.ToneAccent)
						}
						if meta.Audit.Level == security.RiskBlocked {
							badge.Status("Threat", badge.ToneDanger)
						} else {
							badge.Pill(meta.Charset, badge.ToneNeutral)
						}
					})
				})
			})
		})

		ui.Box().Style(s.Width(196), s.Shrink(0)).Children(func() {
			input.Search(wb.FilterQuery, input.SearchOptions{
				Placeholder:  func() string { return "Filter *.ext or path..." },
				ClearTooltip: "Clear filter (Esc)",
				SearchIcon:   icons.Search,
				ClearIcon:    icons.Close,
			})
		})

		// Collapsible / Floating Preview Inspector quick buttons
		ui.Dynamic(func() {
			_ = wb.SplitTree.Root.Get()
			_ = wb.FloatMgr.Windows.Get()
			_ = wb.FloatMgr.Detached.Get()
			previewOpen := wb.IsPaneVisible(PanePreview)
			previewFloated := wb.IsPaneFloating(PanePreview)

			ui.Row().Style(s.Align(s.Center), s.Gap(2), s.Shrink(0)).Children(func() {
				renderSquareIconToggle(
					icons.SidebarRight,
					"Toggle Preview Inspector (Ctrl+P)",
					previewOpen && !previewFloated,
					func() {
						if previewOpen && !previewFloated {
							wb.CollapsePanel(PanePreview)
						} else {
							wb.DockPanel(PanePreview, layout.SplitRight)
						}
					},
				)
				renderSquareIconToggle(
					icons.Float,
					"Float Preview Inspector Window",
					previewFloated,
					func() {
						if previewFloated {
							wb.CollapsePanel(PanePreview)
						} else {
							wb.FloatPanel(PanePreview)
						}
					},
				)
			})
		})

		// Square-cornered workspace preset switcher
		renderSquareSegmented([]input.SegmentOption{
			{Key: ViewBrowser, Label: "Browser"},
			{Key: ViewStructure, Label: "Structure"},
			{Key: ViewAudit, Label: "Audit"},
		}, wb.ActiveView, func(viewKey string) {
			wb.ApplyWorkspacePreset(viewKey)
		})
	})
}

func renderSquareToolbarButton(label, tip string, ic *ui.SVG, primary bool, onClick func()) {
	bg := s.Palette.Background
	border := s.Palette.BorderStrong
	fg := s.Palette.Text
	hover := s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent))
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
			s.Height(26),
			s.Padding(0, 8),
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
			s.Width(26),
			s.Height(26),
			s.Radius(0),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(bg),
			s.BorderWidth(1),
			s.BorderColor(border),
			s.TextColor(fg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Icon(ic).Style(s.Width(13), s.Height(13))
		})
}

func renderSquareSegmented(options []input.SegmentOption, active *ui.Signal[string], onChange func(string)) {
	ui.Row().Style(
		s.Height(26),
		s.Padding(1),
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

func renderToolbarBreadcrumbBar(
	parentFocus string,
	segments []tree.BreadcrumbSegment,
	onNavigate func(targetFocus string),
	rightExtra func(),
) {
	ui.Row().
		Style(
			s.Width(s.Fill),
			s.Height(26),
			s.Padding(0, 6),
			s.Gap(6),
			s.Align(s.Center),
			s.Radius(0),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Accent.Alpha(0.55)),
			s.Overflow(s.Clip),
		).
		Children(func() {
			ui.ButtonBase().
				Label("Up").
				Tooltip("Navigate Up").
				Style(
					s.Height(19),
					s.Padding(0, 5),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Radius(0),
					s.Background(s.Palette.SurfaceHover),
					s.Hover(s.Background(s.Palette.Accent.Alpha(0.22))),
					s.Cursor(s.CursorPointer),
					s.Shrink(0),
				).
				OnClick(func() {
					if onNavigate != nil {
						onNavigate(parentFocus)
					}
				}).
				Children(func() {
					ui.Icon(svgBreadcrumbUp).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Accent), s.Shrink(0))
				})

			ui.Row().
				Style(
					s.Grow(1),
					s.Basis(0),
					s.MinWidth(0),
					s.Align(s.Center),
					s.Gap(2),
					s.Overflow(s.Clip),
				).
				Children(func() {
					for idx, seg := range segments {
						segCopy := seg
						isLast := idx == len(segments)-1
						if idx > 0 {
							ui.Icon(icons.ChevronRight).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						}
						fg := s.Palette.TextMuted
						weight := s.Regular
						shrinkFactor := float32(1)
						minW := float32(28)
						if isLast {
							fg = s.Palette.Text
							weight = s.Semibold
							shrinkFactor = 0.25
							minW = 56
						}
						if segCopy.AccentHex != "" {
							fg = s.Hex(segCopy.AccentHex)
						}
						ui.ButtonBase().
							Label(segCopy.Label).
							Tooltip(segCopy.Label).
							Style(
								s.Height(20),
								s.Padding(0, 4),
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
				Style(
					s.Width(540),
					s.MaxWidth(s.Percent(92)),
					s.Padding(32, 36),
					s.Gap(16),
					s.Radius(0),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
				).
				Children(func() {
					ui.Icon(icons.ArchiveZip).Style(s.Width(32), s.Height(32), s.TextColor(s.Palette.Accent))
					ui.Text("Drop Any Archive Here to Open").
						Style(s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
					ui.Text("Supports .zip (AES-256 / Zstd), .tar.zst, .tar.xz, .tar.gz, .7z, .rar, .deb, .rpm, .cpio, and raw streams. Passwords are only requested on demand when encrypted data is accessed.").
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.TextAlign(s.Center))

					ui.Row().Style(s.Gap(10), s.Padding(6, 0, 0, 0), s.Align(s.Center)).Children(func() {
						renderSquareToolbarButton("Open Archive...", "Choose archive via system file dialog (Ctrl+O)", icons.FolderOpen, true, func() {
							wb.TriggerNativeOpenArchive()
						})
						renderSquareToolbarButton("Create Archive...", "Pack files or folders into .tar.zst or .zip (Ctrl+N)", icons.Plus, false, func() {
							wb.PackModal.Set(true)
						})
						renderSquareToolbarButton("Security Rules (YAML)", "Configure or import Sigma / Nuclei / YAML malware rules", icons.Shield, false, func() {
							wb.ApplyWorkspacePreset(ViewAudit)
						})
					})
				})
		})
}

func (wb *Workbench) renderDockedPaneCard(paneID string) {
	title, ic := PaneMeta(paneID)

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
			// Composable Panel Header Bar
			ui.Row().
				Style(
					s.Width(s.Fill),
					s.Height(28),
					s.Shrink(0),
					s.Padding(0, 6, 0, 10),
					s.Gap(6),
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
						ui.Text(strings.ToUpper(title)).
							Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Spacer()
					}

					wb.renderPaneExtraHeaderControls(paneID)

					// Composable split/swap/float/collapse controls
					leaves := wb.SplitTree.LeafIDs()
					if len(leaves) >= 2 {
						renderSquareHeaderBtn("", icons.SplitH, "Swap position with adjacent docked panel", func() {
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
						renderSquareHeaderBtn("", icons.Float, "Float panel as draggable overlay window", func() {
							wb.FloatPanel(paneID)
						})
					}
					if len(leaves) >= 2 {
						renderSquareHeaderBtn("", icons.Maximize, "Maximize / Restore docked panel", func() {
							wb.SplitTree.ToggleZoom(paneID)
						})
						renderSquareHeaderBtn("", icons.Close, "Collapse panel", func() {
							wb.CollapsePanel(paneID)
						})
					}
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
	switch paneID {
	case PaneDirTree:
		renderSquareHeaderBtn("Collapse", nil, "Collapse all expanded subfolders", func() {
			wb.CollapseAllDirs()
		})
	case PanePreview:
		renderSquareHeaderBtn("Hex", nil, "Inspect raw binary header in 16-byte HexView", func() {
			id := wb.FocusedID.Peek()
			if id >= 0 {
				data, _, _, err := wb.Session.ReadEntryPreview(context.Background(), vfs.EntryID(id))
				if err == nil {
					wb.HexState.SetData(data)
					wb.PreviewKind.Set(PreviewHex)
				}
			}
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

// renderDirectoryTreePane renders a lazy-collapsed, virtualized directory tree (O(visible) rows via ui.List).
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
				renderSquareHeaderBtn("Collapse All", nil, "Collapse all subdirectories", func() {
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
								Tooltip("Expand / Collapse subdirectories").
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
								wb.CurrentDir.Set(n.Path)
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

// renderEntryTablePane renders a virtualized high-speed sortable file table capable of 100k+ rows at 120 FPS.
func (wb *Workbench) renderEntryTablePane() {
	tableCols := []table.Column[engine.EntryRow]{
		{
			ID: "name", Title: "Name", Grow: true, MinWidth: 180,
			Less: func(a, b engine.EntryRow) bool {
				if a.IsDir != b.IsDir {
					return a.IsDir
				}
				return strings.ToLower(a.Name) < strings.ToLower(b.Name)
			},
		},
		{
			ID: "raw_size", Title: "Size", Width: 86, AlignEnd: true,
			Less: func(a, b engine.EntryRow) bool { return a.RawSize < b.RawSize },
		},
		{
			ID: "ratio", Title: "Saved", Width: 64, AlignEnd: true,
			Less: func(a, b engine.EntryRow) bool { return a.RatioPct < b.RatioPct },
		},
		{
			ID: "method", Title: "Codec", Width: 92,
			Less: func(a, b engine.EntryRow) bool { return a.Method < b.Method },
		},
		{
			ID: "mtime", Title: "Modified", Width: 118,
			Less: func(a, b engine.EntryRow) bool { return a.ModTimeStr < b.ModTimeStr },
		},
	}

	sortedRowsMemo := ui.NewMemoFunc(func() []engine.EntryRow {
		_ = wb.ArchiveEpoch.Get()
		rawRows := wb.Session.QueryRows(wb.CurrentDir.Get(), wb.FilterQuery.Get())
		col := wb.SortBy.Get()
		desc := wb.SortDesc.Get()
		if col == "name" && !desc {
			return rawRows
		}
		return table.SortRows(rawRows, tableCols, col, desc)
	}, slices.Equal)

	colWidth := func(c table.Column[engine.EntryRow]) float32 {
		if w, ok := wb.ColWidths.Get()[c.ID]; ok && w > 0 {
			return w
		}
		return c.Width
	}

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		// Sticky Sortable & Resizable Header Bar
		ui.Dynamic(func() {
			rows := sortedRowsMemo.Get()
			activeCol := wb.SortBy.Get()
			desc := wb.SortDesc.Get()
			selMap := wb.SelectedRows.Get()

			allChecked := len(rows) > 0 && len(selMap) >= len(rows)
			if allChecked {
				for i := 0; i < min(len(rows), 256); i++ {
					if !selMap[rows[i].Key] {
						allChecked = false
						break
					}
				}
			}

			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				renderSquareCheck(allChecked, "Select all entries in view", func() {
					keys := make([]string, len(rows))
					for i := range rows {
						keys[i] = rows[i].Key
					}
					table.SetAllRowKeys(wb.SelectedRows, keys, !allChecked)
				})

				for _, item := range tableCols {
					c := item
					w := colWidth(c)
					hdr := table.SortableHeader(c.Title, c.ID, activeCol, desc, w, c.Grow, c.AlignEnd, func() {
						table.CycleSort(wb.SortBy, wb.SortDesc, c.ID, c.DefaultDesc)
					})
					hdr.Style(s.Radius(0))
				}
			})
		})

		// Virtualized O(visible) Row Viewport
		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				if len(sortedRowsMemo.Get()) == 0 {
					ui.Row().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
						ui.Text("No matching entries in current folder.").
							Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					})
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

		// Lightweight footer counter bar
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
				n := len(sortedRowsMemo.Get())
				sel := len(wb.SelectedRows.Get())
				if sel > 0 {
					return fmt.Sprintf("%d items (%d selected)", n, sel)
				}
				return fmt.Sprintf("%d items", n)
			}).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))

			ui.Text("Double-click folder/nested archive to open, or file to inspect").
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		})
	})
}

func (wb *Workbench) renderVirtualFileRow(r engine.EntryRow, cols []table.Column[engine.EntryRow]) {
	ui.Row().
		OnClick(func() {
			wb.SplitTree.ActivePaneID.Set(PaneFiles)
			wb.SelectedRow.Set(r.Key)
			isDouble := wb.DblClick.RegisterClick(r.Key)
			if isDouble {
				if r.IsDir {
					wb.CurrentDir.Set(r.FullPath)
					wb.ExpandAncestorsOf(r.FullPath)
					return
				}
				if r.Flags&vfs.EntryFlagNestedHint != 0 && r.HasEntryID {
					wb.drillIntoNestedAsync(r)
					return
				}
				if r.HasEntryID {
					wb.EnsurePreviewOpen()
					wb.LoadPreviewAsync(r.ID)
					return
				}
			}
			if !r.IsDir && r.HasEntryID {
				wb.FocusedID.Set(int(r.ID))
				// Only decompress preview on single-click if Preview Inspector is currently open!
				if wb.IsPaneVisible(PanePreview) {
					wb.LoadPreviewAsync(r.ID)
				}
			}
		}).
		Style(
			s.Width(s.Fill),
			s.Height(30),
			s.Padding(0, 10),
			s.Gap(8),
			s.Align(s.Center),
			s.Radius(0),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Hover(s.Background(s.Palette.SurfaceHover)),
			s.Cursor(s.CursorPointer),
			s.Dynamic(func() s.Attr {
				checked := wb.SelectedRows.Get()[r.Key]
				focused := wb.SelectedRow.Get() == r.Key
				if checked || focused {
					return s.Background(s.Palette.Accent.Alpha(0.15))
				}
				return s.Background(s.Palette.Surface)
			}),
		).
		Children(func() {
			ui.Dynamic(func() {
				checked := wb.SelectedRows.Get()[r.Key]
				renderSquareCheck(checked, "Select "+r.Name, func() {
					table.ToggleRowKey(wb.SelectedRows, r.Key)
				})
			})

			// Name cell
			ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Align(s.Center), s.Gap(6), s.Overflow(s.Clip)).Children(func() {
				ic := icons.File
				icCol := s.Palette.TextMuted
				switch {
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
				ui.Text(label).Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
			})

			// Size cell
			sizeTxt := "-"
			if (!r.IsDir && r.RawSize >= 0) || (r.IsDir && r.RawSize > 0) {
				sizeTxt = explorer.FormatSize(r.RawSize)
			}
			ui.Row().Style(s.Width(cols[1].Width), s.Shrink(0), s.Justify(s.End)).Children(func() {
				ui.Text(sizeTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
			})

			// Saved ratio cell
			savedTxt := "-"
			if !r.IsDir && r.CompSize >= 0 && r.RawSize > 0 {
				savedTxt = fmt.Sprintf("%.0f%%", r.RatioPct)
			}
			ui.Row().Style(s.Width(cols[2].Width), s.Shrink(0), s.Justify(s.End)).Children(func() {
				ui.Text(savedTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})

			// Codec cell
			ui.Row().Style(s.Width(cols[3].Width), s.Shrink(0)).Children(func() {
				ui.Text(r.Method).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})

			// Modified cell
			ui.Row().Style(s.Width(cols[4].Width), s.Shrink(0)).Children(func() {
				ui.Text(r.ModTimeStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
		})
}

func (wb *Workbench) drillIntoNestedAsync(r engine.EntryRow) {
	if wb.MainWin == nil {
		if err := wb.Session.DrillIntoNested(context.Background(), r.ID, nil); err == nil {
			wb.ToastMgr.Push("Mounted Nested Archive", r.Name+" opened in memory (0 temp files)", feedback.ToneSuccess)
			wb.afterLayerChanged()
		}
		return
	}
	ctx, seq := wb.beginLoadOperation("Mounting nested "+r.Name, "Streaming nested archive into memory...")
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
					wb.ToastMgr.Push("Nested Mount Failed", err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.ToastMgr.Push("Mounted Nested Archive", r.Name+" opened in memory (0 temp files)", feedback.ToneSuccess)
			wb.afterLayerChanged()
		})
	}()
}

// renderTopActivityProgressStrip renders a 3px square accent progress bar beneath the top toolbar
// during archive loading, nested mounting, or multi-core stream security auditing.
func (wb *Workbench) renderTopActivityProgressStrip() {
	ui.Show(func() bool { return wb.LoadingActive.Get() || wb.AuditRunning.Get() }, func() {
		ui.Box().Style(
			s.Width(s.Fill),
			s.Height(3),
			s.Shrink(0),
			s.Background(s.Palette.Background),
		).Children(func() {
			ui.Box().Style(
				s.Height(s.Fill),
				s.Background(s.Palette.Accent),
				s.Dynamic(func() s.Attr {
					pct := wb.LoadingPercent.Get()
					if !wb.LoadingActive.Get() {
						pct = wb.AuditProgressPct.Get()
					}
					return s.Width(s.Percent(min(max(pct, 3), 100)))
				}),
			)
		})
	})
}

// renderArchiveLoadingOverlay displays a non-blocking square-cornered loading progress card
// with real-time percentage, byte/entry counters, and 1-click Cancel while mounting large archives.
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

					// Crisp square-cornered progress bar track + fill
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
						renderSquareToolbarButton("Cancel (Esc)", "Abort loading archive", icons.Close, false, func() {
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

func (wb *Workbench) renderInlinePreviewPane(inFloating bool) {
	ui.Column().
		Style(s.Width(s.Fill), s.Height(s.Fill)).
		Children(func() {
			if inFloating {
				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(26),
					s.Shrink(0),
					s.Padding(0, 8),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(func() string { return wb.PreviewTitle.Get() }).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					renderSquareHeaderBtn("Hex", nil, "Switch to 16-byte HexView", func() {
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
			}

			ui.Show(wb.PreviewLoading.Get, func() {
				ui.Column().Style(
					s.Width(s.Fill), s.Padding(6, 10), s.Gap(4),
					s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
				).Children(func() {
					feedback.Progress(45, feedback.ToneAccent, "Streaming entry preview in background...")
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
								"Zero-Extract Inspector",
								"Click any file to stream-preview code, Markdown, JSON, or ELF/PE binary headers in memory.",
								nil,
							)
						})
					}
				})
			})

			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(112),
				s.Shrink(0),
				s.Padding(6, 8),
				s.BorderWidth(1, 0, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.Overflow(s.Scroll),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.ArchiveEpoch.Get()
					fid := wb.FocusedID.Get()
					if fid < 0 {
						ui.Text("Select an entry to inspect physical offset, solid stream ID, CRC-32, and POSIX mode.").
							Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						return
					}
					e, ok := wb.Session.EntryAt(vfs.EntryID(fid))
					if !ok {
						ui.Text("Select an entry to inspect physical offset, solid stream ID, CRC-32, and POSIX mode.").
							Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						return
					}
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
				ID:       "archive.extract_here",
				Title:    "Archive: Extract Here (SmartRoot Guard)",
				Keywords: "extract here smartroot unpack",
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
		}
		entries = append(entries, palette.ThemeEntries(wb.ThemeMgr, false)...)
		return entries
	}, func(id string) {
		wb.StatusText.Set("Command executed: " + id)
	})
}
