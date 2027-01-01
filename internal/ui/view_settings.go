// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"path/filepath"
	"strconv"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/theme"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/updater"
)

// renderSettingsView renders the dedicated composable Settings Panel (dockable, floatable, or full workspace tab).
func (wb *Workbench) renderSettingsView() {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Overflow(s.Clip),
	).Children(func() {
		// Settings Header Bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(38),
			s.Shrink(0),
			s.Padding(0, 12),
			s.Gap(8),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
				ui.Icon(icons.Settings).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
				ui.Text(func() string { return wb.t("settings.title") }).
					Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
			})
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					renderSquareToolbarButton(wb.tPeek("settings.reset_defaults"), wb.tPeek("settings.reset_defaults"), icons.Refresh, false, func() {
						wb.ResetSettingsToDefaults()
					})
					ui.ButtonBase().
						Label("Close Settings").
						Tooltip(wb.tPeek("settings.back_browser")+" (Esc)").
						OnClick(func() { wb.CloseDockedPane(PaneSettings) }).
						Style(
							s.Height(28),
							s.Padding(0, 9),
							s.Gap(5),
							s.Radius(0),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.BorderStrong),
							s.TextColor(s.Palette.Text),
							s.Hover(s.Background(s.Palette.Danger.Alpha(0.16)), s.BorderColor(s.Palette.Danger), s.TextColor(s.Palette.Danger)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(icons.Close).Style(s.Width(12), s.Height(12), s.Shrink(0))
							ui.Text(wb.tPeek("settings.back_browser")).Style(s.FontSize(11), s.FontWeight(s.Medium), s.SingleLine(true))
						})
				})
			})
		})

		// Bounded Scrollable Settings Cards (fixed finite card count: < 60 nodes total, zero data loops!)
		ui.ScrollView().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Padding(12, 14),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
					// 1. Appearance, Language & Workspace Behavior
					renderSquareSectionCard(
						wb.tPeek("settings.sec1.title"),
						wb.tPeek("settings.sec1.desc"),
						icons.Display,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.lang.title"), wb.tPeek("settings.lang.desc"), func() {
									opts := []input.SegmentOption{
										{Key: i18n.LangAuto, Label: wb.tPeek("menu.lang.auto")},
									}
									for _, lang := range i18n.SupportedLanguages() {
										opts = append(opts, input.SegmentOption{Key: lang.Code, Label: lang.NativeName})
									}
									renderSquareSegmented(opts, wb.Language, func(chosen string) {
										wb.SetLanguage(chosen)
									})
								})

								renderSettingControlRow(wb.tPeek("settings.theme.title"), wb.tPeek("settings.theme.desc"), func() {
									var themeOpts []input.SelectOption
									for _, name := range theme.Featured() {
										themeOpts = append(themeOpts, input.SelectOption{Key: name, Label: name})
									}
									themeSig := ui.NewSignal(wb.ThemeMgr.Name.Peek())
									input.Select(themeOpts, themeSig, input.SelectOptions{
										Width:  190,
										Height: 26,
										OnChange: func(chosen string) {
											wb.ThemeMgr.SetByName(chosen)
											wb.ApplyAndSaveSettings()
										},
									})
								})

								renderSettingControlRow(wb.tPeek("settings.zoom.title"), wb.tPeek("settings.zoom.desc"), func() {
									zoomSig := ui.NewSignal(strconv.Itoa(wb.ZoomCtrl.Percent.Peek()))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "85", Label: "85%"},
										{Key: "100", Label: "100%"},
										{Key: "115", Label: "115%"},
										{Key: "125", Label: "125%"},
										{Key: "150", Label: "150%"},
									}, zoomSig, func(v string) {
										if pct, err := strconv.Atoi(v); err == nil {
											wb.ZoomCtrl.Set(pct)
											wb.ApplyAndSaveSettings()
										}
									})
								})

								renderSettingControlRow(wb.tPeek("settings.preview.title"), wb.tPeek("settings.preview.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "collapsed", Label: wb.tPeek("settings.preview.collapsed")},
										{Key: "dock_right", Label: wb.tPeek("settings.preview.dock_right")},
										{Key: "float", Label: wb.tPeek("settings.preview.float")},
									}, wb.SettingDefaultPreview, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.parent.title"), wb.tPeek("settings.parent.desc"), func() {
									renderSquareSwitch(wb.SettingShowParentRow, wb.tPeek("settings.enabled"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.confirm_del.title"), wb.tPeek("settings.confirm_del.desc"), func() {
									renderSquareSwitch(wb.SettingConfirmDelete, wb.tPeek("settings.confirm"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})
							})
						},
						s.Width(s.Fill),
					)

					// 2. Extraction & Performance
					renderSquareSectionCard(
						wb.tPeek("settings.sec2.title"),
						wb.tPeek("settings.sec2.desc"),
						icons.Cpu,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.smartroot.title"), wb.tPeek("settings.smartroot.desc"), func() {
									renderSquareSwitch(wb.ExtractSmartRoot, wb.tPeek("settings.smartroot.on"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.conflict.title"), wb.tPeek("settings.conflict.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "overwrite", Label: wb.tPeek("settings.conflict.overwrite")},
										{Key: "skip", Label: wb.tPeek("settings.conflict.skip")},
										{Key: "autorename", Label: wb.tPeek("settings.conflict.autorename")},
										{Key: "older", Label: wb.tPeek("settings.conflict.older")},
										{Key: "ask", Label: wb.tPeek("settings.conflict.ask")},
									}, wb.SettingConflictPolicy, func(_ string) {
										if wb.ExtractPolicy != nil {
											wb.ExtractPolicy.Set(wb.SettingConflictPolicy.Peek())
										}
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.threads.title"), wb.tPeek("settings.threads.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "0", Label: wb.tPeek("settings.threads.auto")},
										{Key: "2", Label: "2"},
										{Key: "4", Label: "4"},
										{Key: "8", Label: "8"},
										{Key: "16", Label: "16"},
									}, wb.SettingWorkerThreads, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.bomb.title"), wb.tPeek("settings.bomb.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "100", Label: "100x"},
										{Key: "200", Label: "200x"},
										{Key: "500", Label: "500x"},
										{Key: "1000", Label: "1000x"},
									}, wb.SettingBombRatio, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.simd.title"), wb.tPeek("settings.simd.desc"), func() {
									caps := simd.Capabilities()
									tone := badge.ToneSuccess
									if caps.VectorBits <= 64 {
										tone = badge.ToneNeutral
									}
									badge.Pill(caps.Summary(), tone)
								})
							})
						},
						s.Width(s.Fill),
					)

					// 3. Archive Creation Defaults
					renderSquareSectionCard(
						wb.tPeek("settings.sec3.title"),
						wb.tPeek("settings.sec3.desc"),
						icons.ArchiveZip,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.format.title"), wb.tPeek("settings.format.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "tar.zst", Label: ".tar.zst"},
										{Key: "zip", Label: ".zip"},
										{Key: "zip.zst", Label: ".zip (Zstd)"},
										{Key: "7z", Label: ".7z"},
										{Key: "tar.xz", Label: ".tar.xz"},
										{Key: "tar.gz", Label: ".tar.gz"},
									}, wb.SettingDefaultFormat, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.speed.title"), wb.tPeek("settings.speed.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "store", Label: wb.tPeek("settings.speed.store")},
										{Key: "fast", Label: wb.tPeek("settings.speed.fast")},
										{Key: "balanced", Label: wb.tPeek("settings.speed.balanced")},
										{Key: "maximum", Label: wb.tPeek("settings.speed.maximum")},
										{Key: "ultra", Label: wb.tPeek("settings.speed.ultra")},
									}, wb.SettingDefaultSpeed, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.split.title"), wb.tPeek("settings.split.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "0", Label: wb.tPeek("settings.split.single")},
										{Key: "100M", Label: "100M"},
										{Key: "700M", Label: "700M"},
										{Key: "4092M", Label: "4092M (FAT32)"},
										{Key: "4480M", Label: "4480M (DVD)"},
									}, wb.SettingDefaultSplit, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})
							})
						},
						s.Width(s.Fill),
					)

					// 4. Security Check & Filename Encoding
					renderSquareSectionCard(
						wb.tPeek("settings.sec4.title"),
						wb.tPeek("settings.sec4.desc"),
						icons.Shield,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.charset.title"), wb.tPeek("settings.charset.desc"), func() {
									var encOpts []input.SelectOption
									for _, name := range charset.SupportedEncodings() {
										encOpts = append(encOpts, input.SelectOption{Key: name, Label: name})
									}
									input.Select(encOpts, wb.SettingDefaultCharset, input.SelectOptions{
										Width:  160,
										Height: 26,
										OnChange: func(_ string) {
											wb.ApplyAndSaveSettings()
										},
									})
								})

								renderSettingControlRow(wb.tPeek("settings.autoscan.title"), wb.tPeek("settings.autoscan.desc"), func() {
									renderSquareSwitch(wb.SettingAutoScanYAML, wb.tPeek("settings.enabled"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.strict.title"), wb.tPeek("settings.strict.desc"), func() {
									renderSquareSwitch(wb.SettingStrictThreats, wb.tPeek("settings.enabled"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.auditcap.title"), wb.tPeek("settings.auditcap.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "500", Label: "500"},
										{Key: "2000", Label: "2,000"},
										{Key: "10000", Label: "10,000"},
										{Key: "0", Label: wb.tPeek("settings.auditcap.unlimited")},
									}, wb.SettingDeepAuditLimit, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								if wb.SettingsPath != "" {
									ui.Text(filepath.Base(wb.SettingsPath)).
										Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								}
							})
						},
						s.Width(s.Fill),
					)

					// 5. Cross-Platform File Manager Context Menu Integration
					renderSquareSectionCard(
						wb.tPeek("settings.sec5.title"),
						wb.tPeek("settings.sec5.desc"),
						icons.Explorer,
						func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
								renderSquareHeaderBtn(wb.tPeek("settings.shell_extensions_btn"), icons.Download, wb.tPeek("settings.shell_extensions_tip"), func() {
									wb.ExportShellExtensionBundle()
								})
								renderSquareHeaderBtn(wb.tPeek("settings.sec5.refresh"), icons.Refresh, wb.tPeek("settings.sec5.refresh.tip"), func() {
									wb.RefreshIntegrationStatus()
								})
								renderSquareToolbarButton(wb.tPeek("settings.sec5.uninstall"), wb.tPeek("settings.sec5.uninstall.tip"), icons.Trash, false, func() {
									wb.UninstallSystemIntegration()
								})
								renderSquareToolbarButton(wb.tPeek("settings.sec5.install"), wb.tPeek("settings.sec5.install.tip"), icons.Check, true, func() {
									wb.InstallSystemIntegration()
								})
							})
						},
						func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								rep := wb.IntegrationStatus.Get()
								ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
									ui.Text(wb.tPeek("settings.sec5.platform_info", rep.Platform, rep.ExecPath)).
										Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									for _, tgt := range rep.Targets {
										tCopy := tgt
										ui.Row().Style(
											s.Width(s.Fill),
											s.Padding(6, 8),
											s.Gap(10),
											s.Align(s.Center),
											s.Justify(s.SpaceBetween),
											s.Background(s.Palette.Background),
											s.BorderWidth(1),
											s.BorderColor(s.Palette.Border),
										).Children(func() {
											ui.Column().Style(s.Gap(1), s.Grow(1), s.MinWidth(0)).Children(func() {
												ui.Text(tCopy.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
												ui.Text(tCopy.Detail).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
											})
											if tCopy.Installed {
												badge.Pill(wb.tPeek("settings.sec5.installed"), badge.ToneSuccess)
											} else {
												badge.Pill(wb.tPeek("settings.sec5.not_installed"), badge.ToneNeutral)
											}
										})
									}
								})
							})
						},
						s.Width(s.Fill),
					)

					// 6. Software Updates & About
					renderSquareSectionCard(
						wb.tPeek("settings.sec6.title"),
						wb.tPeek("settings.sec6.desc"),
						icons.Shield,
						func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
								if !updater.IsFlatpakBuild() {
									renderSquareToolbarButton(wb.tPeek("upd.btn_check"), updater.DefaultReleasesURL, icons.Refresh, true, func() {
										wb.CheckForUpdatesAsync(true)
									})
								}
								renderSquareToolbarButton(wb.tPeek("menu.help.about"), wb.tPeek("about.dialog_title"), icons.Shield, false, func() {
									wb.OpenAboutModal(false)
								})
							})
						},
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
								if updater.IsFlatpakBuild() {
									ui.Text(wb.tPeek("upd.flatpak_managed_msg")).
										Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
								} else {
									renderSettingControlRow(
										wb.tPeek("settings.sec6.autocheck_title"),
										wb.tPeek("settings.sec6.autocheck_desc"),
										func() {
											renderSquareSwitch(wb.SettingAutoCheckUpdates, "", func(_ bool) {
												wb.ApplyAndSaveSettings()
											})
										},
									)
									renderSettingControlRow(
										wb.tPeek("settings.sec6.channel_title"),
										wb.tPeek("settings.sec6.channel_desc"),
										func() {
											renderSquareSegmented([]input.SegmentOption{
												{Key: string(updater.ChannelStable), Label: wb.tPeek("upd.channel_stable")},
												{Key: string(updater.ChannelPrerelease), Label: wb.tPeek("upd.channel_prerelease")},
											}, wb.SettingUpdateChannel, func(v string) {
												wb.SetUpdateChannel(updater.NormalizeChannel(v), false)
											})
										},
									)
								}
								ui.Text(wb.tPeek("settings.sec6.version_line", updater.AppVersion, updater.AppGitHubRepoSlug)).
									Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							})
						},
						s.Width(s.Fill),
					)
				})
			})
		})
	})
}

func renderSettingControlRow(title, desc string, rightControl func()) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Padding(6, 8),
		s.Gap(12),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
			ui.Text(title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
			ui.Text(desc).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		})
		if rightControl != nil {
			ui.Row().Style(s.Align(s.Center), s.Shrink(0)).Children(rightControl)
		}
	})
}
