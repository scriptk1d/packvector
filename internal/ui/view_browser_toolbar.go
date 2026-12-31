// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"path"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/tree"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/updater"
)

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
				_ = wb.ArchiveEpoch.Get()
				hasArc := wb.Session.HasActive()
				tier := wb.ToolbarTier.Get()
				compact := tier == "compact"

				ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
					extractHereTip := wb.tPeek("toolbar.extract_here.tip")
					extractToTip := wb.tPeek("toolbar.extract_to.tip")
					if !hasArc {
						extractHereTip = wb.tPeek("toolbar.disabled.no_archive")
						extractToTip = wb.tPeek("toolbar.disabled.no_archive")
					}
					if compact {
						renderSquareToolbarIconButton(wb.tPeek("toolbar.open"), wb.tPeek("toolbar.open.tip"), icons.FolderOpen, false, func() {
							wb.TriggerNativeOpenArchive()
						})
						renderSquareToolbarIconButtonState(wb.tPeek("toolbar.extract_here"), extractHereTip, icons.Download, true, !hasArc, func() {
							wb.TriggerExtractHere()
						})
						renderSquareToolbarIconButton(wb.tPeek("toolbar.pack"), wb.tPeek("toolbar.pack.tip"), icons.Plus, false, func() {
							wb.PackModal.Set(true)
						})
					} else {
						renderSquareToolbarButton(wb.tPeek("toolbar.open"), wb.tPeek("toolbar.open.tip"), icons.FolderOpen, false, func() {
							wb.TriggerNativeOpenArchive()
						})
						renderSquareToolbarButtonState(wb.tPeek("toolbar.extract_here"), extractHereTip, icons.Download, true, !hasArc, func() {
							wb.TriggerExtractHere()
						})
						if tier == "wide" {
							renderSquareToolbarButtonState(wb.tPeek("toolbar.extract_to"), extractToTip, icons.Explorer, false, !hasArc, func() {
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
				_ = wb.ArchiveEpoch.Get()
				hasArc := wb.Session.HasActive()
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

					renderSquareIconToggleState(
						icons.Search,
						wb.tPeek("toolbar.global_search.tip"),
						false,
						!hasArc,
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
			backTip := wb.tPeek("nav.back.tip")
			if !canBack {
				backTip = wb.tPeek("toolbar.disabled.no_back")
			}
			fwdTip := wb.tPeek("nav.forward.tip")
			if !canFwd {
				fwdTip = wb.tPeek("toolbar.disabled.no_forward")
			}
			upTip := wb.tPeek("nav.up.tip")
			if !canUp {
				upTip = wb.tPeek("toolbar.disabled.at_root")
			}
			renderBreadcrumbNavIconBtn("Back", backTip, icons.ArrowLeft, canBack, func() {
				wb.NavigateBack()
			})
			renderBreadcrumbNavIconBtn("Forward", fwdTip, icons.ArrowRight, canFwd, func() {
				wb.NavigateForward()
			})
			renderBreadcrumbNavIconBtn("Up", upTip, svgBreadcrumbUp, canUp, func() {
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
		Disabled(!enabled).
		Style(
			s.Width(24),
			s.Height(24),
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
	renderSquareToolbarButtonState(label, tip, ic, primary, false, onClick)
}

func renderSquareToolbarButtonState(label, tip string, ic *ui.SVG, primary, disabled bool, onClick func()) {
	bg := s.Palette.Background
	border := s.Palette.Border
	fg := s.Palette.Text
	hover := s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong))
	weight := s.Medium
	cursor := s.CursorPointer
	opacity := float32(1)
	if primary {
		bg = s.Palette.Accent
		border = s.Palette.Accent
		fg = s.Palette.AccentText
		hover = s.Hover(s.Background(s.Palette.AccentHover), s.BorderColor(s.Palette.AccentHover))
		weight = s.Semibold
	}
	if disabled {
		bg = s.Palette.Surface
		border = s.Palette.Border
		fg = s.Palette.TextMuted
		hover = s.Opacity(0.45)
		cursor = s.CursorDefault
		opacity = 0.45
	}
	ui.ButtonBase().
		Label(label).
		Tooltip(tip).
		Disabled(disabled).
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
			s.Opacity(opacity),
			s.Cursor(cursor),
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
	renderSquareToolbarIconButtonState(label, tip, ic, primary, false, onClick)
}

func renderSquareToolbarIconButtonState(label, tip string, ic *ui.SVG, primary, disabled bool, onClick func()) {
	bg := s.Palette.Background
	border := s.Palette.Border
	fg := s.Palette.Text
	hover := s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong))
	cursor := s.CursorPointer
	opacity := float32(1)
	if primary {
		bg = s.Palette.Accent
		border = s.Palette.Accent
		fg = s.Palette.AccentText
		hover = s.Hover(s.Background(s.Palette.AccentHover), s.BorderColor(s.Palette.AccentHover))
	}
	if disabled {
		bg = s.Palette.Surface
		border = s.Palette.Border
		fg = s.Palette.TextMuted
		hover = s.Opacity(0.45)
		cursor = s.CursorDefault
		opacity = 0.45
	}
	ui.ButtonBase().
		Label(label).
		Tooltip(tip).
		Disabled(disabled).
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
			s.Opacity(opacity),
			s.Cursor(cursor),
			s.Shrink(0),
		).
		Children(func() {
			if ic != nil {
				ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(fg), s.Shrink(0))
			}
		})
}

func renderSquareIconToggle(ic *ui.SVG, tip string, active bool, onClick func()) {
	renderSquareIconToggleState(ic, tip, active, false, onClick)
}

func renderSquareIconToggleState(ic *ui.SVG, tip string, active, disabled bool, onClick func()) {
	bg := s.Palette.Background
	border := s.Palette.Border
	fg := s.Palette.TextMuted
	hover := s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text))
	cursor := s.CursorPointer
	opacity := float32(1)
	if active && !disabled {
		bg = s.Palette.Accent.Alpha(0.18)
		border = s.Palette.Accent
		fg = s.Palette.Accent
	}
	if disabled {
		bg = s.Palette.Surface
		border = s.Palette.Border
		hover = s.Opacity(0.45)
		cursor = s.CursorDefault
		opacity = 0.45
	}
	ui.ButtonBase().
		Label(tip).
		Tooltip(tip).
		Disabled(disabled).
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
			s.Opacity(opacity),
			s.Cursor(cursor),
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
						s.Height(24),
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

func renderSquareSegmentedWrap(options []input.SegmentOption, active *ui.Signal[string], onChange func(string)) {
	ui.Dynamic(func() {
		cur := active.Get()
		ui.Row().Style(
			s.Width(s.Fill),
			s.Wrap(true),
			s.Padding(4),
			s.Gap(3),
			s.Radius(0),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Align(s.Center),
		).Children(func() {
			for _, item := range options {
				opt := item
				isActive := cur == opt.Key
				bg := s.Transparent
				border := s.Palette.Border.Alpha(0.5)
				fg := s.Palette.TextMuted
				if isActive {
					bg = s.Palette.Accent.Alpha(0.18)
					border = s.Palette.Accent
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
						s.Height(24),
						s.Padding(0, 8),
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
						ui.Text(opt.Label).Style(s.FontSize(11), s.FontWeight(s.Medium), s.SingleLine(true))
					})
			}
		})
	})
}

// --- Context Menus & WinRAR Tool Menus ---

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
			s.Width(24), s.Height(24), s.Radius(0),
			s.Align(s.Center), s.Justify(s.Center),
			s.Cursor(s.CursorPointer), s.Shrink(0),
		).
		Children(func() {
			ui.Box().Style(
				s.Width(15), s.Height(15), s.Radius(0),
				s.Align(s.Center), s.Justify(s.Center),
				s.Background(bg),
				s.BorderWidth(1), s.BorderColor(borderCol),
			).Children(func() {
				if checked {
					ui.Icon(svgCheckMark).Style(s.Width(10), s.Height(10), s.TextColor(s.Hex("#ffffff")))
				}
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
