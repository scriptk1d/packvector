// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/internal/engine"
)

type batchRenamePreviewSnapshot struct {
	items     []engine.BatchRenamePreviewItem
	errText   string
	changed   int
	conflicts int
}

// renderEncryptConvertSFXAndRecoverySection renders optional .pvrec recovery and ZIP/7z SFX stub controls
// inside the Convert & Encrypt modal whenever writing a new file archive.
func (wb *Workbench) renderEncryptConvertSFXAndRecoverySection() {
	ui.Dynamic(func() {
		inPlace := wb.EncryptInPlace != nil && wb.EncryptInPlace.Get()
		if inPlace {
			return
		}
		fmtChoice := ""
		if wb.EncryptFormat != nil {
			fmtChoice = wb.EncryptFormat.Get()
		}
		splitChoice := "0"
		if wb.EncryptSplitSize != nil {
			splitChoice = wb.EncryptSplitSize.Get()
		}
		allowSFX := (strings.HasPrefix(fmtChoice, "zip") || fmtChoice == "7z") && (splitChoice == "0" || splitChoice == "")

		ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
			if wb.EncryptCreateRecovery != nil {
				renderSquareSwitch(wb.EncryptCreateRecovery, wb.tPeek("pack.create_pvrec"), nil)
			}
			if allowSFX && wb.EncryptCreateSFX != nil {
				renderSquareSwitch(wb.EncryptCreateSFX, wb.tPeek("pack.create_sfx"), nil)
				if wb.EncryptCreateSFX.Get() {
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(8, 10),
						s.Gap(6),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						if wb.EncryptSFXTarget != nil {
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Text(wb.tPeek("pack.sfx_target")).Style(
									s.FontSize(11),
									s.FontWeight(s.Semibold),
									s.TextColor(s.Palette.TextMuted),
								)
								ui.Spacer()
								renderSquareSegmented([]input.SegmentOption{
									{Key: "auto", Label: wb.tPeek("pack.sfx_auto")},
									{Key: "posix", Label: wb.tPeek("pack.sfx_posix")},
									{Key: "windows", Label: wb.tPeek("pack.sfx_windows")},
								}, wb.EncryptSFXTarget, nil)
							})
						}
						if wb.EncryptSFXBanner != nil {
							input.Text(wb.EncryptSFXBanner, input.TextOptions{
								Placeholder: wb.tPeek("pack.sfx_banner_ph"),
								Font:        "monospace",
								Height:      28,
								OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
							})
						}
					})
				}
			}
		})
	})
}

// renderBatchRenameModal mounts the square-cornered Atomic Batch Multi-Rename dialog with live collision preview.
func (wb *Workbench) renderBatchRenameModal() {
	ui.Show(func() bool {
		return wb.BatchRename != nil && wb.BatchRename.Modal != nil && wb.BatchRename.Modal.Get()
	}, func() {
		br := wb.BatchRename
		previewMemo := ui.NewMemoFunc(func() batchRenamePreviewSnapshot {
			if wb.BatchRename == nil || !wb.BatchRename.Modal.Get() || !wb.Session.HasActive() {
				return batchRenamePreviewSnapshot{}
			}
			rule := wb.buildBatchRenameRule(true)
			items, err := wb.Session.PreviewBatchRename(rule)
			if err != nil {
				return batchRenamePreviewSnapshot{errText: err.Error()}
			}
			changed := 0
			conflicts := 0
			for _, it := range items {
				if it.Changed {
					changed++
				}
				if it.Conflict != "" {
					conflicts++
				}
			}
			return batchRenamePreviewSnapshot{
				items:     items,
				changed:   changed,
				conflicts: conflicts,
			}
		}, func(a, b batchRenamePreviewSnapshot) bool {
			return a.errText == b.errText && a.changed == b.changed && a.conflicts == b.conflicts && slices.Equal(a.items, b.items)
		})

		ui.Box().
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.ZIndex(65),
				s.Align(s.Center),
				s.Justify(s.Center),
			).
			Children(func() {
				ui.Box().
					Style(
						s.Position(s.Absolute),
						s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
						s.Background(s.RGBA(0, 0, 0, 0.56)),
					).
					OnClick(func() { wb.closeBatchRenameModal() })

				ui.Column().
					Style(
						s.Width(760),
						s.MaxWidth(780),
						s.MaxHeight(680),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 16, Blur: 36, Color: s.RGBA(0, 0, 0, 0.55)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						// Title bar
						ui.Row().
							Style(
								s.Width(s.Fill),
								s.Padding(10, 14),
								s.Align(s.Center),
								s.Background(s.Palette.Background),
								s.BorderWidth(0, 0, 1, 0),
								s.BorderColor(s.Palette.Border),
							).
							Children(func() {
								ui.Column().Style(s.Gap(2)).Children(func() {
									ui.Text(wb.tPeek("batch_rename.title")).Style(
										s.FontSize(13),
										s.FontWeight(s.Semibold),
										s.TextColor(s.Palette.Text),
									)
									ui.Text(func() string {
										if br.Targets != nil {
											n := len(br.Targets.Get())
											if n > 0 {
												return wb.tPeek("batch_rename.subtitle", n)
											}
										}
										return wb.tPeek("batch_rename.subtitle_root")
									}).Style(
										s.FontSize(11),
										s.TextColor(s.Palette.TextMuted),
									)
								})
								ui.Spacer()
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() {
									wb.closeBatchRenameModal()
								})
							})

						// Rule inputs
						ui.Column().Style(s.Width(s.Fill), s.Padding(12, 14), s.Gap(8)).Children(func() {
							ui.Row().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderBatchRenameInputCol(wb.tPeek("batch_rename.find"), br.Find, wb.tPeek("batch_rename.find_ph"), true, func() {
									wb.ExecuteBatchRenameModal()
								})
								renderBatchRenameInputCol(wb.tPeek("batch_rename.replace"), br.Replace, wb.tPeek("batch_rename.replace_ph"), true, func() {
									wb.ExecuteBatchRenameModal()
								})
							})

							ui.Text(wb.tPeek("batch_rename.tokens_hint")).Style(
								s.FontSize(10),
								s.Font("monospace"),
								s.TextColor(s.Palette.TextMuted),
							)

							ui.Row().Style(s.Width(s.Fill), s.Gap(14), s.Align(s.Center)).Children(func() {
								renderSquareSwitch(br.UseRegex, wb.tPeek("batch_rename.regex"), nil)
								renderSquareSwitch(br.CaseSensitive, wb.tPeek("batch_rename.case_sensitive"), nil)
								renderSquareSwitch(br.IncludeExt, wb.tPeek("batch_rename.include_ext"), nil)
							})

							ui.Row().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderBatchRenameInputCol(wb.tPeek("batch_rename.prefix"), br.Prefix, wb.tPeek("batch_rename.prefix_ph"), true, func() {
									wb.ExecuteBatchRenameModal()
								})
								renderBatchRenameInputCol(wb.tPeek("batch_rename.suffix"), br.Suffix, wb.tPeek("batch_rename.suffix_ph"), true, func() {
									wb.ExecuteBatchRenameModal()
								})
							})

							ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.End)).Children(func() {
								ui.Column().Style(s.Gap(4)).Children(func() {
									ui.Text(wb.tPeek("batch_rename.case_mode")).Style(
										s.FontSize(11),
										s.FontWeight(s.Semibold),
										s.TextColor(s.Palette.TextMuted),
									)
									renderSquareSegmented([]input.SegmentOption{
										{Key: "", Label: wb.tPeek("batch_rename.case.keep")},
										{Key: "lower", Label: wb.tPeek("batch_rename.case.lower")},
										{Key: "upper", Label: wb.tPeek("batch_rename.case.upper")},
										{Key: "title", Label: wb.tPeek("batch_rename.case.title")},
									}, br.CaseMode, nil)
								})
								ui.Spacer()
								renderBatchRenameCounterCol(wb.tPeek("batch_rename.counter_start"), br.Start)
								renderBatchRenameCounterCol(wb.tPeek("batch_rename.counter_step"), br.Step)
								renderBatchRenameCounterCol(wb.tPeek("batch_rename.counter_pad"), br.Pad)
							})

							// Live preview header + status badges
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Margin(4, 0, 0, 0)).Children(func() {
								ui.Text(wb.tPeek("batch_rename.preview_title")).Style(
									s.FontSize(11),
									s.FontWeight(s.Semibold),
									s.TextColor(s.Palette.Text),
								)
								ui.Spacer()
								ui.Dynamic(func() {
									snap := previewMemo.Get()
									ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
										if snap.errText != "" {
											ui.Text(snap.errText).Style(
												s.FontSize(11),
												s.FontWeight(s.Semibold),
												s.TextColor(s.Palette.Danger),
											)
											return
										}
										ui.Text(wb.tPeek("batch_rename.summary", snap.changed, len(snap.items))).Style(
											s.FontSize(11),
											s.TextColor(s.Palette.TextMuted),
										)
										if snap.conflicts > 0 {
											ui.Text(wb.tPeek("batch_rename.conflicts_badge", snap.conflicts)).Style(
												s.FontSize(11),
												s.FontWeight(s.Semibold),
												s.Padding(2, 6),
												s.Background(s.Palette.Danger.Alpha(0.16)),
												s.BorderWidth(1),
												s.BorderColor(s.Palette.Danger),
												s.TextColor(s.Palette.Danger),
											)
										}
									})
								})
							})

							// Scrollable preview rows
							ui.Column().
								Style(
									s.Width(s.Fill),
									s.Height(210),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Overflow(s.Clip),
								).
								Children(func() {
									ui.Show(func() bool {
										snap := previewMemo.Get()
										return len(snap.items) == 0
									}, func() {
										ui.Box().Style(s.Width(s.Fill), s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Padding(16)).Children(func() {
											ui.Text(wb.tPeek("batch_rename.empty")).Style(
												s.FontSize(11),
												s.TextColor(s.Palette.TextMuted),
											)
										})
									})
									ui.Show(func() bool {
										snap := previewMemo.Get()
										return len(snap.items) > 0
									}, func() {
										ui.List(
											func() []engine.BatchRenamePreviewItem {
												return previewMemo.Get().items
											},
											func(it engine.BatchRenamePreviewItem) string {
												return it.OldPath + "->" + it.NewPath + "|" + it.Conflict
											},
											func(it engine.BatchRenamePreviewItem, _ ui.ListRow) {
												ic := icons.File
												if it.IsDir {
													ic = icons.Folder
												}
												rowBg := s.Transparent
												fg := s.Palette.TextMuted
												if it.Conflict != "" {
													rowBg = s.Palette.Danger.Alpha(0.12)
													fg = s.Palette.Danger
												} else if it.Changed {
													fg = s.Palette.Text
												}
												ui.Row().Style(
													s.Width(s.Fill),
													s.Height(28),
													s.Padding(0, 8),
													s.Gap(8),
													s.Align(s.Center),
													s.Background(rowBg),
													s.BorderWidth(0, 0, 1, 0),
													s.BorderColor(s.Palette.Border),
												).Children(func() {
													ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(fg), s.Shrink(0))
													ui.Text(it.OldPath+" -> "+it.NewPath).Style(
														s.Grow(1),
														s.Basis(0),
														s.MinWidth(0),
														s.FontSize(11),
														s.Font("monospace"),
														s.TextColor(fg),
														s.SingleLine(true),
													)
													if it.Conflict != "" {
														ui.Text(it.Conflict).Style(
															s.Shrink(0),
															s.FontSize(10),
															s.FontWeight(s.Semibold),
															s.TextColor(s.Palette.Danger),
															s.SingleLine(true),
														)
													}
												})
											},
										).RowHeight(28).Style(s.Width(s.Fill), s.Grow(1))
									})
								})
						})

						// Footer buttons
						ui.Row().
							Style(
								s.Width(s.Fill),
								s.Padding(10, 14),
								s.Align(s.Center),
								s.Background(s.Palette.Background),
								s.BorderWidth(1, 0, 0, 0),
								s.BorderColor(s.Palette.Border),
							).
							Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), "", icons.Close, false, func() {
									wb.closeBatchRenameModal()
								})
								ui.Spacer()
								renderSquareToolbarButton(wb.tPeek("batch_rename.apply"), "", icons.Check, true, func() {
									wb.ExecuteBatchRenameModal()
								})
							})
					})
			})
	})
}

func renderBatchRenameInputCol(label string, sig *ui.Signal[string], ph string, mono bool, onSubmit func()) {
	font := ""
	if mono {
		font = "monospace"
	}
	ui.Column().Style(s.Grow(1), s.Basis(0), s.MinWidth(0), s.Gap(4)).Children(func() {
		ui.Text(label).Style(
			s.FontSize(11),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Palette.TextMuted),
		)
		input.Text(sig, input.TextOptions{
			Placeholder: ph,
			Font:        font,
			Height:      28,
			OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
			OnSubmit:    onSubmit,
		})
	})
}

func renderBatchRenameCounterCol(label string, sig *ui.Signal[string]) {
	ui.Column().Style(s.Width(64), s.Gap(4)).Children(func() {
		ui.Text(label).Style(
			s.FontSize(11),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Palette.TextMuted),
		)
		input.Text(sig, input.TextOptions{
			Font:       "monospace",
			Height:     28,
			OuterStyle: []s.Attr{s.Width(s.Fill), s.Radius(0)},
		})
	})
}
