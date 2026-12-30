// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/icons"
)

// OpenDropChoiceModal prompts the user when files/folders are dropped onto a window
// that already has an archive open: add to the active folder or create a new archive.
func (wb *Workbench) OpenDropChoiceModal(paths []string, targetDir string, canOpen bool) {
	if wb == nil || len(paths) == 0 {
		return
	}
	wb.DropChoicePaths.Set(slices.Clone(paths))
	wb.DropChoiceTargetDir.Set(strings.Trim(strings.TrimSpace(targetDir), "/"))
	wb.DropChoiceCanOpen.Set(canOpen)
	wb.DropChoiceModal.Set(true)
}

func (wb *Workbench) closeDropChoiceModal() {
	wb.DropChoiceModal.Set(false)
	wb.DropChoicePaths.Set(nil)
	wb.DropChoiceCanOpen.Set(false)
}

// ExecuteDropAddToArchive inserts previously dropped host paths into the open archive folder.
func (wb *Workbench) ExecuteDropAddToArchive() {
	paths := slices.Clone(wb.DropChoicePaths.Peek())
	targetDir := wb.DropChoiceTargetDir.Peek()
	wb.closeDropChoiceModal()
	if len(paths) == 0 {
		return
	}
	writable, _, _ := wb.Session.CanMutateInPlace()
	if !writable {
		wb.OpenEncryptConvertModal(false)
		return
	}
	wb.runAddPathsToActiveAsync(targetDir, paths)
}

// ExecuteDropCreateArchive queues previously dropped host paths into the Pack Wizard to build a new archive.
func (wb *Workbench) ExecuteDropCreateArchive() {
	paths := slices.Clone(wb.DropChoicePaths.Peek())
	wb.closeDropChoiceModal()
	if len(paths) == 0 {
		return
	}
	wb.PackModal.Set(true)
	wb.AddPackSourcePaths(paths)
}

// ExecuteDropOpenArchive opens dropped archive file(s) directly (single open or multi-archive batch extract).
func (wb *Workbench) ExecuteDropOpenArchive() {
	paths := slices.Clone(wb.DropChoicePaths.Peek())
	wb.closeDropChoiceModal()
	if len(paths) == 0 {
		return
	}
	if len(paths) == 1 {
		wb.OpenArchivePathAsync(paths[0])
		return
	}
	wb.OpenBatchArchiveModal(paths)
}

func (wb *Workbench) renderDropChoiceModal() {
	ui.Show(wb.DropChoiceModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.closeDropChoiceModal() }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.58)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(520),
						s.MaxWidth(s.Percent(94)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							_ = wb.ArchiveEpoch.Get()
							paths := wb.DropChoicePaths.Get()
							targetDir := wb.DropChoiceTargetDir.Get()
							canOpen := wb.DropChoiceCanOpen.Get()
							writable, _, reason := wb.Session.CanMutateInPlace()

							dirDisplay := "/" + targetDir
							if targetDir == "" {
								dirDisplay = wb.tPeek("drop_choice.root_dir")
							}
							names := make([]string, 0, min(len(paths), 4))
							for _, p := range paths[:min(len(paths), 4)] {
								names = append(names, filepath.Base(p))
							}
							preview := strings.Join(names, ", ")
							if len(paths) > 4 {
								preview += fmt.Sprintf(" (+%d)", len(paths)-4)
							}

							// Header
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									ui.Icon(icons.FolderOpen).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
									ui.Column().Style(s.Gap(1)).Children(func() {
										ui.Text(wb.tPeek("drop_choice.title")).
											Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
										ui.Text(wb.tPeek("drop_choice.subtitle")).
											Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									})
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("modal.close"), func() { wb.closeDropChoiceModal() })
							})

							// Body summary
							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10)).Children(func() {
								ui.Row().Style(
									s.Width(s.Fill), s.Padding(8, 10), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8),
									s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text(wb.tPeek("drop_choice.items_summary", len(paths), preview)).
										Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
									if writable {
										badge.Pill("RW", badge.ToneAccent)
									} else {
										badge.Pill("RO", badge.ToneWarning)
									}
								})

								ui.Text(wb.tPeek("drop_choice.target_dir", dirDisplay)).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))

								if !writable {
									msg := reason
									if msg == "" {
										msg = "read-only"
									}
									ui.Row().Style(
										s.Width(s.Fill), s.Padding(8, 10), s.Gap(8), s.Align(s.Center),
										s.Background(s.Hex("#f59e0b").Alpha(0.10)),
										s.BorderWidth(1), s.BorderColor(s.Hex("#f59e0b").Alpha(0.45)),
									).Children(func() {
										ui.Icon(icons.Warning).Style(s.Width(13), s.Height(13), s.TextColor(s.Hex("#f59e0b")), s.Shrink(0))
										ui.Text(wb.tPeek("drop_choice.readonly_note", msg)).
											Style(s.FontSize(10.5), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0))
									})
								}
							})

							// Footer actions
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.End), s.Wrap(true),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("pack.cancel"), nil, false, func() {
									wb.closeDropChoiceModal()
								})
								if canOpen {
									openLbl := wb.tPeek("drop_choice.open_archive")
									if len(paths) > 1 {
										openLbl = wb.tPeek("drop_choice.open_batch")
									}
									renderSquareToolbarButton(openLbl, openLbl, icons.FolderOpen, false, func() {
										wb.ExecuteDropOpenArchive()
									})
								}
								renderSquareToolbarButton(wb.tPeek("drop_choice.create_new"), wb.tPeek("drop_choice.create_new"), icons.Plus, !writable, func() {
									wb.ExecuteDropCreateArchive()
								})
								renderSquareToolbarButtonState(wb.tPeek("drop_choice.add_current"), wb.tPeek("drop_choice.add_current"), icons.Upload, writable, !writable, func() {
									wb.ExecuteDropAddToArchive()
								})
							})
						})
					})
			})
	})
}
