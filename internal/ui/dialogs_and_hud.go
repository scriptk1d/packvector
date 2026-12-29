// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/chart"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/panel"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/transfer"
	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func (wb *Workbench) renderBottomStatusBar() {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(26),
		s.Shrink(0),
		s.Padding(0, 10),
		s.Gap(8),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(func() string { return wb.StatusText.Get() }).
			Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))

		ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Shrink(0)).Children(func() {
			// Live inline extract / compress progress bar + speed pill in status bar (click to expand/collapse card)
			ui.Show(wb.TransferActive.Get, func() {
				ui.ButtonBase().
					Label("Status Transfer Pill").
					Tooltip(wb.tPeek("transfer.pill.tip")).
					OnClick(func() {
						wb.TransferMinimized.Update(func(v bool) bool { return !v })
					}).
					Style(
						s.Height(20),
						s.Padding(0, 6),
						s.Gap(6),
						s.Radius(0),
						s.Align(s.Center),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Dynamic(func() {
							isExtract := wb.TransferMode.Get() == "extract"
							ic := icons.ArchiveZip
							col := s.Palette.Accent
							if isExtract {
								ic = icons.Download
								col = s.Hex("#10b981")
							}
							ui.Icon(ic).Style(s.Width(11), s.Height(11), s.TextColor(col), s.Shrink(0))
						})
						ui.Box().Style(
							s.Width(76),
							s.Height(6),
							s.Radius(0),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Shrink(0),
						).Children(func() {
							ui.Box().Style(
								s.Height(s.Fill),
								s.Dynamic(func() s.Attr {
									if wb.TransferMode.Get() == "extract" {
										return s.Background(s.Hex("#10b981"))
									}
									return s.Background(s.Palette.Accent)
								}),
								s.Dynamic(func() s.Attr {
									return s.Width(s.Percent(min(max(wb.TransferPercent.Get(), 2), 100)))
								}),
							)
						})
						ui.Text(func() string {
							return fmt.Sprintf("%.0f%%", wb.TransferPercent.Get())
						}).Style(s.Font("monospace"), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.Shrink(0))
						ui.Text(func() string {
							return formatTransferSpeed(wb.TransferSpeedMB.Get())
						}).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Hex("#10b981")), s.Shrink(0))
					})
			})

			// Compact Space Analysis icon button placed right next to the bottom-right zoom indicator
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				active := wb.ActiveView.Get() == ViewStructure || wb.IsPaneVisible(PaneStructure)
				bg := s.Transparent
				fg := s.Palette.TextMuted
				bd := s.Transparent
				if active {
					bg = s.Palette.Accent.Alpha(0.18)
					fg = s.Palette.Accent
					bd = s.Palette.Accent
				}
				ui.ButtonBase().
					Label("Storage Analysis Button").
					Tooltip(wb.tPeek("status.storage.tip")).
					OnClick(func() {
						if wb.ActiveView.Peek() == ViewStructure {
							wb.ApplyWorkspacePreset(ViewBrowser)
						} else {
							wb.ApplyWorkspacePreset(ViewStructure)
						}
					}).
					Style(
						s.Width(22),
						s.Height(20),
						s.Radius(0),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Background(bg),
						s.BorderWidth(1),
						s.BorderColor(bd),
						s.TextColor(fg),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Icon(svgStorageChart).Style(s.Width(12), s.Height(12), s.Shrink(0))
					})
			})

			// Bottom-right Zoom readout
			ui.Text(func() string {
				return fmt.Sprintf("%d%%", wb.ZoomCtrl.Percent.Get())
			}).Tooltip(wb.tPeek("status.zoom.tip")).
				Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Shrink(0))
		})
	})
}

func formatTransferSpeed(mbPerSec float64) string {
	switch {
	case mbPerSec <= 0.001:
		return "0.0 MB/s"
	case mbPerSec < 1.0:
		return fmt.Sprintf("%.0f KB/s", mbPerSec*1024.0)
	case mbPerSec >= 1024.0:
		return fmt.Sprintf("%.2f GB/s", mbPerSec/1024.0)
	default:
		return fmt.Sprintf("%.1f MB/s", mbPerSec)
	}
}

// renderTransferProgressOverlay displays a sleek live visual progress bar, real-time speed (MB/s),
// peak throughput, ETA, and speed waveform card during active extraction or compression jobs.
func (wb *Workbench) renderTransferProgressOverlay() {
	ui.Show(func() bool { return wb.TransferActive.Get() && !wb.TransferMinimized.Get() }, func() {
		ui.Column().
			Label("Visual Transfer Progress Card").
			Style(
				s.Position(s.Absolute),
				s.Right(14),
				s.Bottom(14),
				s.Width(430),
				s.MaxWidth(s.Percent(92)),
				s.Padding(12, 14),
				s.Gap(9),
				s.Radius(0),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.Dynamic(func() s.Attr {
					if wb.TransferMode.Get() == "extract" {
						return s.BorderColor(s.Hex("#10b981"))
					}
					return s.BorderColor(s.Palette.Accent)
				}),
				s.Shadow(s.BoxShadow{Y: 10, Blur: 26, Color: s.RGBA(0, 0, 0, 0.48)}),
			).
			Children(func() {
				// Row 1: Operation mode icon + title + percentage + minimize + cancel
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
					ui.Row().Style(s.Align(s.Center), s.Gap(7), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Dynamic(func() {
							isExtract := wb.TransferMode.Get() == "extract"
							ic := icons.ArchiveZip
							col := s.Palette.Accent
							if isExtract {
								ic = icons.Download
								col = s.Hex("#10b981")
							}
							ui.Icon(ic).Style(s.Width(14), s.Height(14), s.TextColor(col), s.Shrink(0))
						})
						ui.Column().Style(s.Gap(1), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Text(func() string {
								_ = wb.Language.Get()
								prefix := wb.tPeek("transfer.packing")
								if wb.TransferMode.Get() == "extract" {
									prefix = wb.tPeek("transfer.extracting")
								}
								return prefix + " · " + wb.TransferTitle.Get()
							}).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true))
							ui.Text(func() string { return wb.TransferSubtitle.Get() }).
								Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						})
					})

					ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
						ui.Text(func() string {
							return fmt.Sprintf("%.1f%%", wb.TransferPercent.Get())
						}).Style(
							s.Font("monospace"),
							s.FontSize(13),
							s.FontWeight(s.Bold),
							s.Dynamic(func() s.Attr {
								if wb.TransferMode.Get() == "extract" {
									return s.TextColor(s.Hex("#10b981"))
								}
								return s.TextColor(s.Palette.Accent)
							}),
						)
						ui.ButtonBase().
							Label("Minimize Transfer Card").
							Tooltip(wb.tPeek("transfer.minimize")).
							OnClick(func() { wb.TransferMinimized.Set(true) }).
							Style(
								s.Width(20), s.Height(20), s.Radius(0),
								s.Align(s.Center), s.Justify(s.Center),
								s.TextColor(s.Palette.TextMuted),
								s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Icon(svgMinimizeLine).Style(s.Width(11), s.Height(11))
							})
						ui.ButtonBase().
							Label("Cancel Transfer").
							Tooltip(wb.tPeek("transfer.cancel")).
							OnClick(func() { wb.CancelActiveTransfer() }).
							Style(
								s.Width(20), s.Height(20), s.Radius(0),
								s.Align(s.Center), s.Justify(s.Center),
								s.TextColor(s.Palette.TextMuted),
								s.Hover(s.Background(s.Palette.Danger.Alpha(0.18)), s.TextColor(s.Palette.Danger)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Icon(icons.Close).Style(s.Width(11), s.Height(11))
							})
					})
				})

				// Row 2: Crisp full-width 10px progress bar
				ui.Box().Style(
					s.Width(s.Fill),
					s.Height(10),
					s.Radius(0),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.Overflow(s.Clip),
				).Children(func() {
					ui.Box().Style(
						s.Height(s.Fill),
						s.Radius(0),
						s.Dynamic(func() s.Attr {
							if wb.TransferMode.Get() == "extract" {
								return s.Background(s.Hex("#10b981"))
							}
							return s.Background(s.Palette.Accent)
						}),
						s.Dynamic(func() s.Attr {
							return s.Width(s.Percent(min(max(wb.TransferPercent.Get(), 1.5), 100)))
						}),
					)
				})

				// Row 3: Live Speed + Peak Speed + ETA + Waveform Sparkline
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
					ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
							ui.Text(func() string {
								return formatTransferSpeed(wb.TransferSpeedMB.Get())
							}).Style(
								s.Font("monospace"),
								s.FontSize(13),
								s.FontWeight(s.Bold),
								s.TextColor(s.Hex("#10b981")),
								s.SingleLine(true),
							)
							ui.Text(func() string {
								_ = wb.Language.Get()
								return fmt.Sprintf("%s %s", wb.tPeek("transfer.peak"), formatTransferSpeed(wb.TransferPeakMB.Get()))
							}).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						})
						ui.Text(func() string {
							_ = wb.Language.Get()
							done := wb.TransferBytesDone.Get()
							tot := wb.TransferBytesTotal.Get()
							files := wb.TransferFilesDone.Get()
							eta := wb.TransferETAText.Get()
							sizePart := explorer.FormatSize(done)
							if tot > 0 {
								sizePart = fmt.Sprintf("%s / %s", explorer.FormatSize(done), explorer.FormatSize(tot))
							}
							return fmt.Sprintf("%s · %s · %s %s",
								sizePart,
								wb.tPeek("transfer.files", files),
								wb.tPeek("transfer.eta"),
								eta,
							)
						}).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					})

					ui.Dynamic(func() {
						wave := wb.RateHistory.Get()
						lineCol := s.Palette.Accent
						if wb.TransferMode.Get() == "extract" {
							lineCol = s.Hex("#10b981")
						}
						chart.Sparkline(wave, lineCol, chart.SparklineOptions{
							Width:       92,
							Height:      26,
							Smooth:      true,
							FillArea:    true,
							StrokeWidth: 1.6,
						})
					})
				})
			})
	})
}

// TriggerExtractHere extracts the active archive directly into its own directory (using SmartRoot anti-scatter).
func (wb *Workbench) TriggerExtractHere() {
	wb.TriggerExtractTargetsHere(nil)
}

// TriggerExtractTargetsHere extracts specific selection keys (or entire archive when keys is empty) alongside the archive.
func (wb *Workbench) TriggerExtractTargetsHere(explicitKeys []string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	diskPath := wb.Session.ActiveDiskPath()
	if diskPath != "" {
		wb.runWorkbenchExtractWithKeys(filepath.Dir(diskPath), explicitKeys)
		return
	}
	wb.TriggerExtractTargetsToFolder(explicitKeys)
}

// TriggerExtractToFolder opens the native OS directory chooser and extracts into the chosen folder.
func (wb *Workbench) TriggerExtractToFolder() {
	wb.TriggerExtractTargetsToFolder(nil)
}

// TriggerExtractTargetsToFolder opens the native OS directory chooser and extracts explicitKeys (or all entries if empty).
func (wb *Workbench) TriggerExtractTargetsToFolder(explicitKeys []string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	if wb.PickExtractDir == nil {
		return
	}
	defaultDir := wb.LastDir
	if diskPath := wb.Session.ActiveDiskPath(); diskPath != "" {
		defaultDir = filepath.Dir(diskPath)
	}
	keysCopy := slices.Clone(explicitKeys)
	go func() {
		dest, err := wb.PickExtractDir(defaultDir)
		if err != nil || strings.TrimSpace(dest) == "" {
			return
		}
		wb.LastDir = dest
		wb.postUI(func() {
			wb.runWorkbenchExtractWithKeys(dest, keysCopy)
		})
	}()
}

func (wb *Workbench) renderModalsAndDrawers() {
	wb.renderZeroPathPackModal()
	wb.renderExtractModal()
	wb.renderConflictPromptModal()
	wb.renderBatchArchiveModal()
	wb.renderEntryPropertiesModal()
	wb.renderPasswordBookModal()
	wb.renderOnDemandPasswordModal()
	wb.renderWinRARAndSecurityModals()

	panel.Drawer(panel.DrawerConfig{
		Open:     wb.DrawerOpen,
		Side:     panel.DrawerBottom,
		Size:     250,
		Title:    "Background Extraction & Packing Queue",
		Subtitle: "Multi-core throughput and job lifecycle",
		Body: func() {
			transfer.Render(wb.XferQueue, transfer.Options{
				Title: "Active & Completed Archive Operations",
			})
		},
	})
}

func (wb *Workbench) renderZeroPathPackModal() {
	ui.Show(wb.PackModal.Get, func() {
		// Square-cornered backdrop + modal sheet (zero manual path inputs!)
		ui.Box().
			OnClick(func() { wb.PackModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.56)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					OnFileDrop(func(paths []string) {
						wb.AddPackSourcePaths(paths)
					}).
					Style(
						s.Width(600),
						s.MaxWidth(s.Percent(94)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						// Modal Header
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(12, 16),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Column().Style(s.Gap(2)).Children(func() {
									ui.Text(wb.tPeek("pack.title")).
										Style(s.FontSize(13.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
									ui.Text(wb.tPeek("pack.subtitle")).
										Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								})
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("pack.close.tip"), func() {
								wb.PackModal.Set(false)
							})
						})

						// Modal Body
						ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(12)).Children(func() {
							// 1. Visual Source Picker & Drop List (Zero path typing!)
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
									ui.Text(wb.tPeek("pack.step1")).
										Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									ui.Row().Style(s.Gap(6)).Children(func() {
										renderSquareToolbarButton(wb.tPeek("pack.add_files"), wb.tPeek("pack.add_files.tip"), icons.FilePlus, false, func() {
											if wb.PickPackFiles == nil {
												return
											}
											go func() {
												files, err := wb.PickPackFiles()
												if err == nil && len(files) > 0 {
													wb.postUI(func() { wb.AddPackSourcePaths(files) })
												}
											}()
										})
										renderSquareToolbarButton(wb.tPeek("pack.add_folder"), wb.tPeek("pack.add_folder.tip"), icons.FolderOpen, false, func() {
											if wb.PickPackFolder == nil {
												return
											}
											go func() {
												dir, err := wb.PickPackFolder()
												if err == nil && dir != "" {
													wb.postUI(func() { wb.AddPackSourcePaths([]string{dir}) })
												}
											}()
										})
										if len(wb.PackSources.Get()) > 0 {
											renderSquareToolbarButton(wb.tPeek("pack.clear"), wb.tPeek("pack.clear.tip"), icons.Close, false, func() {
												wb.PackSources.Set(nil)
											})
										}
									})
								})
							})

							ui.Box().Style(
								s.Width(s.Fill),
								s.Height(124),
								s.Radius(0),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Overflow(s.Scroll),
							).Children(func() {
								ui.Dynamic(func() {
									_ = wb.Language.Get()
									items := wb.PackSources.Get()
									if len(items) == 0 {
										ui.Column().Style(
											s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(4),
										).Children(func() {
											ui.Icon(icons.ArchiveZip).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.TextMuted))
											ui.Text(wb.tPeek("pack.drop_hint")).
												Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
										})
										return
									}
									ui.Column().Style(s.Width(s.Fill)).Children(func() {
										for idx, src := range items {
											itemCopy := src
											rowIdx := idx
											ui.Row().Style(
												s.Width(s.Fill),
												s.Height(28),
												s.Padding(0, 10),
												s.Gap(8),
												s.Align(s.Center),
												s.BorderWidth(0, 0, 1, 0),
												s.BorderColor(s.Palette.Border),
											).Children(func() {
												ic := icons.File
												if itemCopy.IsDir {
													ic = icons.Folder
												}
												ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
												ui.Text(itemCopy.Name).
													Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
												kindTag := explorer.FormatSize(itemCopy.Bytes)
												if itemCopy.IsDir {
													kindTag = wb.tPeek("pack.folder_tag", kindTag)
												}
												ui.Text(kindTag).
													Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
												renderSquareHeaderBtn("", icons.Close, wb.tPeek("pack.remove.tip", itemCopy.Name), func() {
													cur := slices.Clone(wb.PackSources.Peek())
													if rowIdx >= 0 && rowIdx < len(cur) {
														wb.PackSources.Set(slices.Delete(cur, rowIdx, rowIdx+1))
													}
												})
											})
										}
									})
								})
							})

							// 2. Format Preset Selector
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
									ui.Text(wb.tPeek("pack.step2")).
										Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))

									presets := []struct {
										key  string
										name string
										desc string
									}{
										{"tar.zst", ".tar.zst", wb.tPeek("pack.preset.tar_zst")},
										{"zip", ".zip", wb.tPeek("pack.preset.zip")},
										{"zip.zst", ".zip (Zstd)", wb.tPeek("pack.preset.zip_zst")},
										{"7z", ".7z", wb.tPeek("pack.preset.7z")},
										{"tar.xz", ".tar.xz", wb.tPeek("pack.preset.tar_xz")},
										{"tar.gz", ".tar.gz", wb.tPeek("pack.preset.tar_gz")},
									}
									curPreset := wb.PackPreset.Get()
									ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
										for _, pr := range presets {
											pCopy := pr
											active := curPreset == pCopy.key
											bg := s.Palette.Background
											border := s.Palette.Border
											fg := s.Palette.Text
											if active {
												bg = s.Palette.Accent.Alpha(0.16)
												border = s.Palette.Accent
												fg = s.Palette.Accent
											}
											ui.ButtonBase().
												Label(pCopy.name).
												OnClick(func() { wb.PackPreset.Set(pCopy.key) }).
												Style(
													s.Grow(1), s.Basis(0), s.Padding(6, 6), s.Gap(2), s.Radius(0),
													s.Align(s.Start), s.Background(bg),
													s.BorderWidth(1), s.BorderColor(border),
													s.Hover(s.Background(s.Palette.SurfaceHover)),
													s.Cursor(s.CursorPointer),
												).
												Children(func() {
													ui.Column().Style(s.Gap(1)).Children(func() {
														ui.Text(pCopy.name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(fg), s.SingleLine(true))
														ui.Text(pCopy.desc).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
													})
												})
										}
									})
								})
							})

							// 3. Compression Speed, Split Volumes & Optional AES-256 Encryption
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								curFmt := wb.PackPreset.Get()
								ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
									ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
										ui.Text(wb.tPeek("pack.speed")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "store", Label: wb.tPeek("settings.speed.store")},
											{Key: "fast", Label: wb.tPeek("settings.speed.fast")},
											{Key: "balanced", Label: wb.tPeek("settings.speed.balanced")},
											{Key: "maximum", Label: wb.tPeek("settings.speed.maximum")},
											{Key: "ultra", Label: wb.tPeek("settings.speed.ultra")},
										}, wb.PackSpeed, nil)
									})

									ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
										if curFmt == "7z" && wb.PackSolid != nil {
											renderSquareSwitch(wb.PackSolid, wb.tPeek("pack.solid_7z"), nil)
										}
										if strings.HasPrefix(curFmt, "zip") || curFmt == "7z" {
											renderSquareSwitch(wb.PackEncryptAES, wb.tPeek("pack.encrypt_aes"), nil)
										}
										if curFmt == "7z" && wb.PackEncryptAES.Get() && wb.PackEncryptHeaders != nil {
											renderSquareSwitch(wb.PackEncryptHeaders, wb.tPeek("pack.encrypt_headers_7z"), nil)
										}
									})
								})
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
									ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
										ui.Text(wb.tPeek("enc.split")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "0", Label: wb.tPeek("settings.split.single")},
											{Key: "100M", Label: "100M"},
											{Key: "700M", Label: "700M"},
											{Key: "2G", Label: "2G"},
											{Key: "4092M", Label: "4092M"},
											{Key: "4480M", Label: "4480M"},
										}, wb.PackSplitSize, nil)
									})
									ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
										renderSquareSwitch(wb.PackCreateRecovery, ".pvrec", nil)
										if strings.HasPrefix(wb.PackPreset.Get(), "zip") {
											renderSquareSwitch(wb.PackCreateSFX, "SFX", nil)
										}
									})
								})
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								curFmt := wb.PackPreset.Get()
								if strings.HasPrefix(curFmt, "zip") && wb.PackCreateSFX.Get() {
									ui.Column().Style(
										s.Width(s.Fill), s.Padding(8, 10), s.Gap(6),
										s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
											ui.Text(wb.tPeek("pack.sfx_target")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											renderSquareSegmented([]input.SegmentOption{
												{Key: "auto", Label: wb.tPeek("pack.sfx_auto")},
												{Key: "posix", Label: wb.tPeek("pack.sfx_posix")},
												{Key: "windows", Label: wb.tPeek("pack.sfx_windows")},
											}, wb.PackSFXTarget, nil)
										})
										input.Text(wb.PackSFXBanner, input.TextOptions{
											Placeholder: wb.tPeek("pack.sfx_banner_ph"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
										})
									})
								}
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								curFmt := wb.PackPreset.Get()
								if (strings.HasPrefix(curFmt, "zip") || curFmt == "7z") && wb.PackEncryptAES.Get() {
									ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
										ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
											ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
												input.Password(wb.PackPassword, input.PasswordOptions{
													Placeholder: wb.tPeek("pack.pwd_placeholder"),
													OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
												})
											})
											ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
												input.Password(wb.PackPasswordConfirm, input.PasswordOptions{
													Placeholder: wb.tPeek("pack.pwd_placeholder") + " (Confirm)",
													OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
												})
											})
										})
										ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Justify(s.End)).Children(func() {
											if entries := wb.PasswordBook.Get(); len(entries) > 0 {
												ui.ButtonBase().
													Label("Pick Saved Password").
													PopoverMenu(func(m *ui.Menu) {
														applySquareMenuTheme(m)
														for _, pe := range entries {
															entryCopy := pe
															lbl := entryCopy.Label
															if lbl == "" {
																lbl = "Saved Password"
															}
															m.Item(lbl).OnClick(func() {
																wb.PackPassword.Set(entryCopy.Password)
																wb.PackPasswordConfirm.Set(entryCopy.Password)
															})
														}
													}).
													Style(
														s.Height(24), s.Padding(0, 8), s.Radius(0),
														s.Align(s.Center), s.Justify(s.Center),
														s.Background(s.Palette.Background),
														s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
														s.TextColor(s.Palette.Text),
														s.Cursor(s.CursorPointer),
													).
													Children(func() {
														ui.Text(wb.tPeek("pwdbook.pick")).Style(s.FontSize(10), s.FontWeight(s.Medium))
													})
											}
											if curPwd := wb.PackPassword.Get(); len(curPwd) >= 4 {
												renderSquareToolbarButton(wb.tPeek("pwdbook.save_this"), wb.tPeek("pwdbook.save_this"), icons.Lock, false, func() {
													wb.AddPasswordBookEntry("Pack", wb.PackPassword.Peek(), true)
												})
											}
										})
									})
								}
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								if strings.HasPrefix(wb.PackPreset.Get(), "zip") {
									ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
										ui.Text(wb.tPeek("pack.comment_label")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.PackComment, input.TextOptions{
											Placeholder: wb.tPeek("pack.comment_placeholder"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
										})
									})
								}
							})
						})

						// Modal Footer
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							_ = wb.ArchiveEpoch.Get()
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(10, 16),
								s.Gap(8),
								s.Align(s.Center),
								s.Justify(s.End),
								s.Background(s.Palette.Background),
								s.BorderWidth(1, 0, 0, 0),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("pack.close.tip"), nil, false, func() {
									wb.PackModal.Set(false)
								})
								if writable, _, _ := wb.Session.CanMutateInPlace(); writable {
									renderSquareToolbarButton(wb.tPeek("pack.add_to_open"), wb.tPeek("pack.add_to_open.tip"), icons.FilePlus, false, func() {
										wb.AddQueuedPackSourcesToActiveArchive()
									})
								}
								renderSquareToolbarButton(wb.tPeek("pack.save_archive"), wb.tPeek("pack.save_archive.tip"), icons.ArchiveZip, true, func() {
									wb.triggerSaveAndExecutePack()
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) renderOnDemandPasswordModal() {
	ui.Show(wb.PasswordModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.SubmitPasswordModal(true) }).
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
						s.Width(420),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Icon(icons.Lock).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Warning))
								ui.Text(wb.tPeek("pwd.title")).
									Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(8)).Children(func() {
								ui.Text(func() string { return wb.PasswordTarget.Get() }).
									Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								ui.Text(func() string { return wb.PasswordHint.Get() }).
									Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								input.Password(wb.PasswordInput, input.PasswordOptions{
									Placeholder: wb.tPeek("pwd.placeholder"),
									AutoFocus:   true,
									OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
									OnSubmit: func() {
										wb.SubmitPasswordModal(false)
									},
								})
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pwd.cancel"), wb.tPeek("pwd.cancel"), nil, false, func() {
									wb.SubmitPasswordModal(true)
								})
								renderSquareToolbarButton(wb.tPeek("pwd.unlock"), wb.tPeek("pwd.unlock.tip"), icons.Lock, true, func() {
									wb.SubmitPasswordModal(false)
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) runWorkbenchExtractWithKeys(dest string, explicitKeys []string) {
	wb.runWorkbenchExtractWithOptions(
		dest,
		explicitKeys,
		wb.SettingConflictPolicy.Peek(),
		false,
		0,
		"",
		false,
		false,
	)
}

func (wb *Workbench) runWorkbenchExtractWithOptions(
	dest string,
	explicitKeys []string,
	policyStr string,
	flatPaths bool,
	stripComponents int,
	trimPrefix string,
	keepBroken bool,
	deleteSource bool,
) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return
	}
	wb.setLastDir(dest)
	smart := wb.ExtractSmartRoot.Peek()
	strict := wb.SettingStrictThreats.Peek()
	policy, conflictInfoFn := wb.buildRichConflictResolver(policyStr)
	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}

	keys := explicitKeys
	if len(keys) == 0 {
		selMap := wb.SelectedRows.Peek()
		for k, on := range selMap {
			if on && k != ParentNavRowKey {
				keys = append(keys, k)
			}
		}
	}
	targets := wb.Session.ResolveSelectionTargets(keys)

	totalBytes := max(meta.Audit.TotalUncompressed, 0)
	jobID := wb.XferQueue.Enqueue(transfer.Job{
		Title:      "Extract " + meta.Name,
		Subtitle:   "-> " + dest,
		Direction:  transfer.DirDownload,
		BytesTotal: max(totalBytes, 1),
		Status:     transfer.StatusRunning,
	})
	wb.StatusText.Set(wb.tPeek("status.extracting", meta.Name, dest))
	xferCtx, xferSeq := wb.BeginTransfer("extract", meta.Name, "-> "+dest, totalBytes, int64(meta.RegularFiles))

	var lastUIEmitNs atomic.Int64
	run := func() {
		start := time.Now()
		res, err := wb.Session.ExtractActiveWithOptions(xferCtx, engine.ExtractOptions{
			DestDir:         dest,
			UseSmartDir:     smart,
			Targets:         targets,
			FlattenPaths:    flatPaths,
			StripComponents: stripComponents,
			TrimPrefix:      trimPrefix,
			SourceCleanup:   deleteSource,
			WriterOpts: security.RootWriterOptions{
				StrictThreats:  strict,
				FastOverwrite:  policy == security.ConflictPolicyOverwriteAll,
				KeepBroken:     keepBroken,
				Policy:         policy,
				OnConflictInfo: conflictInfoFn,
				OnProgress: func(_, _ int64) {
					// Strict 40ms (~25 FPS) atomic throttle eliminates 100,000+ cross-thread UI event posts!
					now := time.Now().UnixNano()
					prev := lastUIEmitNs.Load()
					if now-prev < int64(40*time.Millisecond) || !lastUIEmitNs.CompareAndSwap(prev, now) {
						return
					}
					snap := wb.Session.Telemetry().Snapshot()
					wb.UpdateTransferProgress(xferSeq, snap)
					wb.postUI(func() {
						wb.XferQueue.UpdateProgress(jobID, snap.BytesDone, int64(snap.MBPerSec*1024*1024))
					})
				},
			},
		})
		elapsed := time.Since(start)
		wb.FinishTransfer(xferSeq)
		wb.postUI(func() {
			if err != nil {
				if errors.Is(err, context.Canceled) {
					wb.StatusText.Set(wb.tPeek("status.extract_canceled"))
					return
				}
				wb.ToastMgr.Push(wb.tPeek("toast.extract_fail.title"), err.Error(), feedback.ToneDanger)
				wb.StatusText.Set(wb.tPeek("status.extract_failed", err.Error()))
				return
			}
			wb.XferQueue.UpdateProgress(jobID, max(meta.Audit.TotalUncompressed, 1), 0)
			if res.SourceCleaned {
				wb.afterLayerChanged()
			}
			wb.ToastMgr.Push(
				wb.tPeek("toast.extract_done.title"),
				wb.tPeek("toast.extract_done.msg", res.FinalDestDir, elapsed.Round(time.Millisecond)),
				feedback.ToneSuccess,
			)
			wb.StatusText.Set(wb.tPeek("status.extracted", meta.Name, res.FinalDestDir, elapsed.Round(time.Millisecond)))
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func (wb *Workbench) renderExtractModal() {
	ui.Show(wb.ExtractModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.ExtractModal.Set(false) }).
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
						s.Width(600),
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
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									ui.Icon(icons.Download).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
									ui.Text(wb.tPeek("extract.title")).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() { wb.ExtractModal.Set(false) })
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10)).Children(func() {
								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Text(wb.tPeek("extract.dest_label")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
										ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
											input.Text(wb.ExtractDestDir, input.TextOptions{
												OuterStyle: []s.Attr{s.Width(s.Fill), s.Radius(0)},
											})
										})
										renderSquareToolbarButton(wb.tPeek("extract.browse"), wb.tPeek("extract.browse"), icons.FolderOpen, false, func() {
											if wb.PickExtractDir == nil {
												return
											}
											go func() {
												chosen, err := wb.PickExtractDir(wb.ExtractDestDir.Peek())
												if err == nil && strings.TrimSpace(chosen) != "" {
													wb.postUI(func() { wb.ExtractDestDir.Set(chosen) })
												}
											}()
										})
									})
								})

								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Text(wb.tPeek("extract.conflict_label")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "overwrite", Label: wb.tPeek("extract.conflict.overwrite")},
										{Key: "skip", Label: wb.tPeek("extract.conflict.skip")},
										{Key: "autorename", Label: wb.tPeek("extract.conflict.autorename")},
										{Key: "older", Label: wb.tPeek("extract.conflict.older")},
										{Key: "identical", Label: wb.tPeek("extract.conflict.identical")},
										{Key: "ask", Label: wb.tPeek("extract.conflict.ask")},
									}, wb.ExtractPolicy, nil)
								})

								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Text(wb.tPeek("extract.path_mode_label")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "full", Label: wb.tPeek("extract.path.full")},
										{Key: "relative", Label: wb.tPeek("extract.path.relative")},
										{Key: "flat", Label: wb.tPeek("extract.path.flat")},
									}, wb.ExtractPathMode, nil)
								})

								ui.Column().Style(s.Width(s.Fill), s.Gap(6), s.Padding(8, 10), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
									renderSquareSwitch(wb.ExtractSmartRoot, wb.tPeek("extract.smart_root"), nil)
									renderSquareSwitch(wb.ExtractKeepBroken, wb.tPeek("extract.keep_broken"), nil)
									renderSquareSwitch(wb.ExtractDeleteSource, wb.tPeek("extract.delete_source"), nil)
								})
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("search.close"), nil, false, func() {
									wb.ExtractModal.Set(false)
								})
								renderSquareToolbarButton(wb.tPeek("extract.start_btn"), wb.tPeek("extract.start_btn"), icons.Download, true, func() {
									wb.ExecuteExtractOptionsModal()
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) renderConflictPromptModal() {
	ui.Show(wb.ConflictModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.ResolveConflictPrompt(security.ConflictSkip) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.62)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(480),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.55)}),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Icon(icons.Warning).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Warning))
								ui.Text(wb.tPeek("conflict.title")).
									Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
							})
							ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(10)).Children(func() {
								ui.Text(func() string { return wb.ConflictPromptPath.Get() }).
									Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
								renderSquareSwitch(wb.ConflictApplyAll, wb.tPeek("conflict.apply_all"), nil)
							})
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(6), s.Justify(s.End), s.Wrap(true),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("conflict.btn.abort"), wb.tPeek("conflict.btn.abort"), nil, false, func() {
									wb.ResolveConflictPrompt(security.ConflictAbort)
								})
								renderSquareToolbarButton(wb.tPeek("conflict.btn.skip"), wb.tPeek("conflict.btn.skip"), nil, false, func() {
									wb.ResolveConflictPrompt(security.ConflictSkip)
								})
								renderSquareToolbarButton(wb.tPeek("conflict.btn.rename"), wb.tPeek("conflict.btn.rename"), nil, false, func() {
									wb.ResolveConflictPrompt(security.ConflictAutoRename)
								})
								renderSquareToolbarButton(wb.tPeek("conflict.btn.overwrite"), wb.tPeek("conflict.btn.overwrite"), icons.Check, true, func() {
									wb.ResolveConflictPrompt(security.ConflictOverwrite)
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) triggerSaveAndExecutePack() {
	sources := slices.Clone(wb.PackSources.Peek())
	if len(sources) == 0 {
		wb.ToastMgr.Push(wb.tPeek("toast.no_items.title"), wb.tPeek("toast.no_items.msg"), feedback.ToneWarning)
		return
	}

	preset := wb.PackPreset.Peek()
	is7z := preset == "7z"
	encryptAES := (strings.HasPrefix(preset, "zip") || is7z) && wb.PackEncryptAES.Peek()
	solid7z := is7z && (wb.PackSolid == nil || wb.PackSolid.Peek())
	encHdrs7z := is7z && encryptAES && (wb.PackEncryptHeaders == nil || wb.PackEncryptHeaders.Peek())
	pwd := wb.PackPassword.Peek()
	if encryptAES {
		if len(pwd) < 4 {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("toast.pwd_short.msg"), feedback.ToneWarning)
			return
		}
		if pwd != wb.PackPasswordConfirm.Peek() {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("pack.pwd_mismatch"), feedback.ToneWarning)
			return
		}
	}

	createSFX := strings.HasPrefix(preset, "zip") && wb.PackCreateSFX != nil && wb.PackCreateSFX.Peek()
	sfxTarget := "auto"
	sfxBanner := ""
	if wb.PackSFXTarget != nil {
		sfxTarget = wb.PackSFXTarget.Peek()
	}
	if wb.PackSFXBanner != nil {
		sfxBanner = wb.PackSFXBanner.Peek()
	}

	ext := "." + preset
	if preset == "zip.zst" {
		ext = ".zip"
	}
	if createSFX {
		switch sfxTarget {
		case "windows":
			ext = ".exe"
		case "posix":
			ext = ".sh"
		default:
			ext = ".sfx"
		}
	}
	baseStem := strings.TrimSuffix(sources[0].Name, filepath.Ext(sources[0].Name))
	if sources[0].IsDir || baseStem == "" {
		baseStem = sources[0].Name
	}
	if len(sources) > 1 {
		baseStem += "-bundle"
	}
	defaultOut := filepath.Join(filepath.Dir(sources[0].Path), baseStem+ext)

	lvl := speedPresetToLevel(wb.PackSpeed.Peek())
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	comment := ""
	if strings.HasPrefix(preset, "zip") {
		comment = wb.PackComment.Peek()
	}
	createRecovery := wb.PackCreateRecovery.Peek()

	var formatID, codecID string
	switch preset {
	case "zip":
		formatID, codecID = "zip", "deflate"
	case "zip.zst":
		formatID, codecID = "zip", "zstd"
	case "7z":
		formatID, codecID = "7z", "lzma2"
	case "tar.xz":
		formatID, codecID = "tar", "xz"
	case "tar.gz":
		formatID, codecID = "tar", "gzip"
	default:
		formatID, codecID = "tar", "zstd"
	}

	inputs := make([]string, len(sources))
	for i, s := range sources {
		inputs[i] = s.Path
	}

	if wb.PickSaveArchive == nil {
		return
	}

	go func() {
		outPath, err := wb.PickSaveArchive(defaultOut)
		if err != nil || strings.TrimSpace(outPath) == "" {
			return
		}
		wb.setLastDir(filepath.Dir(outPath))

		var jobID string
		wb.postUI(func() {
			wb.PackPassword.Set("")
			wb.PackPasswordConfirm.Set("")
			wb.PackComment.Set("")
			wb.PackCreateRecovery.Set(false)
			wb.PackModal.Set(false)
			jobID = wb.XferQueue.Enqueue(transfer.Job{
				Title:     "Pack " + filepath.Base(outPath),
				Subtitle:  fmt.Sprintf("%d source(s) · %s/%s", len(inputs), formatID, codecID),
				Direction: transfer.DirUpload,
				Status:    transfer.StatusRunning,
			})
			wb.StatusText.Set(wb.tPeek("status.packing", filepath.Base(outPath)))
		})

		encMode := vfs.EncryptNone
		var pwdBytes []byte
		if encryptAES {
			encMode = vfs.EncryptAES256
			pwdBytes = []byte(pwd)
		}

		var totalSrcBytes int64
		for _, src := range sources {
			totalSrcBytes += max(src.Bytes, 0)
		}

		splitBytes := parseSplitVolumeBytes(wb.PackSplitSize.Peek())
		packCtx, xferSeq := wb.BeginTransfer(
			"pack",
			filepath.Base(outPath),
			fmt.Sprintf("%d item(s) · %s/%s", len(inputs), formatID, codecID),
			totalSrcBytes,
			int64(len(inputs)),
		)
		stopTicker := make(chan struct{})
		go func() {
			ticker := time.NewTicker(45 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stopTicker:
					return
				case <-ticker.C:
					snap := wb.Session.Telemetry().Snapshot()
					wb.UpdateTransferProgress(xferSeq, snap)
					wb.postUI(func() {
						wb.XferQueue.UpdateProgress(jobID, snap.BytesDone, int64(snap.MBPerSec*1024*1024))
					})
				}
			}
		}()

		res, pErr := engine.ExecutePack(packCtx, engine.PackJob{
			OutputPath: outPath,
			FormatID:   formatID,
			Inputs:     inputs,
			Comment:    comment,
			CreateSFX:  createSFX,
			SFXTarget:  sfxTarget,
			SFXBanner:  sfxBanner,
			WriteOpts: vfs.WriteOptions{
				CodecID:        codecID,
				Level:          lvl,
				Concurrency:    max(workers, 0),
				Encryption:     encMode,
				EncryptHeaders: encHdrs7z,
				Solid:          solid7z,
				Password:       pwdBytes,
				SplitBytes:     splitBytes,
			},
			Telemetry: wb.Session.Telemetry(),
		})
		close(stopTicker)
		if pErr == nil && createRecovery && splitBytes <= 0 {
			_ = wb.createSidecarRecoveryForFile(outPath, 10)
		}
		wb.FinishTransfer(xferSeq)

		wb.postUI(func() {
			if pErr != nil {
				if errors.Is(pErr, context.Canceled) {
					wb.StatusText.Set(wb.tPeek("status.pack_canceled"))
					return
				}
				wb.ToastMgr.Push(wb.tPeek("toast.pack_fail.title"), pErr.Error(), feedback.ToneDanger)
				wb.StatusText.Set(wb.tPeek("status.pack_failed", pErr.Error()))
				return
			}
			wb.XferQueue.UpdateProgress(jobID, max(res.RawBytes, 1), 0)
			wb.ToastMgr.Push(
				wb.tPeek("toast.pack_done.title"),
				wb.tPeek("toast.pack_done.msg", res.EntriesCount, filepath.Base(outPath)),
				feedback.ToneSuccess,
			)
			wb.StatusText.Set(wb.tPeek("status.packed", outPath, res.EntriesCount))
		})
	}()
}

// HUDPhase represents the lifecycle stage of the Quick-Extract floating capsule.
type HUDPhase string

const (
	HUDRunning  HUDPhase = "running"
	HUDPassword HUDPhase = "password"
	HUDDone     HUDPhase = "done"
	HUDError    HUDPhase = "error"
)

// HUDCapsuleState holds isolated reactive signals for the frameless square-cornered Quick-Extract HUD.
type HUDCapsuleState struct {
	ThemeMgr     *theme.Manager
	ZoomCtrl     *zoom.Controller
	Language     string
	ArchivePath  string
	ArchiveTitle string
	DestDir      string
	Phase        *ui.Signal[HUDPhase]
	TargetBadge  *ui.Signal[string]
	Percent      *ui.Signal[float32]
	DetailLine   *ui.Signal[string]
	RateWave     *ui.Signal[[]float64]
	PasswordBuf  *ui.Signal[string]
	ErrorText    *ui.Signal[string]
	OnSubmitPwd  func(pwd string)
	OnCancel     func()
}

func (h *HUDCapsuleState) lang() string {
	if h == nil || h.Language == "" {
		return i18n.LangAuto
	}
	return i18n.Normalize(h.Language)
}

// NewHUDCapsuleState initializes state for a Quick-Extract HUD capsule.
func NewHUDCapsuleState(archivePath, destDir string) *HUDCapsuleState {
	base := filepath.Base(archivePath)
	if base == "" || base == "." {
		base = "packvector-release-bundle.zip"
	}
	mgr := nothing.NewThemeManager("Catppuccin Mocha")
	mgr.SetRadius(theme.RadiusSharp)
	return &HUDCapsuleState{
		ThemeMgr:     mgr,
		ZoomCtrl:     nothing.NewZoomController(100),
		Language:     i18n.LangAuto,
		ArchivePath:  archivePath,
		ArchiveTitle: base,
		DestDir:      destDir,
		Phase:        ui.NewSignal(HUDRunning),
		TargetBadge:  ui.NewSignal("./" + security.StripArchiveExtensions(base) + "/"),
		Percent:      ui.NewSignal[float32](68.0),
		DetailLine:   ui.NewSignal("1,420.5 MB/s"),
		RateWave:     ui.NewSignalFunc([]float64{620, 890, 1140, 1280, 1360, 1410, 1395, 1420}, slices.Equal),
		PasswordBuf:  ui.NewSignal(""),
		ErrorText:    ui.NewSignal(""),
	}
}

// RenderView renders the frameless square-cornered Quick-Extract HUD capsule.
func (h *HUDCapsuleState) RenderView() {
	if c := ui.Current(); c != nil {
		c.SetMenuPresentation(ui.PopoverMenus)
	}
	nothing.BindThemeAndZoom(h.ThemeMgr, h.ZoomCtrl)
	loc := h.lang()

	ui.Column().
		DragWindow().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Radius(0),
			s.Padding(12, 14),
			s.Gap(8),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
		).
		Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Overflow(s.Clip)).Children(func() {
					ui.Icon(icons.ArchiveZip).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(h.ArchiveTitle).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
				})
				ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					ui.Dynamic(func() {
						badge.Pill(h.TargetBadge.Get(), badge.ToneAccent)
					})
					renderSquareHeaderBtn("", icons.Close, i18n.T(loc, "hud.cancel.tip"), func() {
						if h.OnCancel != nil {
							h.OnCancel()
						}
					})
				})
			})

			ui.Dynamic(func() {
				pct := h.Percent.Get()
				ph := h.Phase.Get()
				tone := feedback.ToneAccent
				label := i18n.T(loc, "hud.extracting")
				if ph == HUDDone {
					tone = feedback.ToneSuccess
					label = i18n.T(loc, "hud.done")
				} else if ph == HUDError {
					tone = feedback.ToneDanger
					label = i18n.T(loc, "hud.blocked")
				}
				feedback.Progress(pct, tone, label)
			})

			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
				ui.Text(func() string { return h.DetailLine.Get() }).
					Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.Dynamic(func() {
					chart.Sparkline(h.RateWave.Get(), s.Hex("#10b981"), chart.SparklineOptions{
						Width:       86,
						Height:      16,
						Smooth:      true,
						FillArea:    true,
						StrokeWidth: 1.5,
					})
				})
			})

			ui.DynamicOn(h.Phase.Get, func(ph HUDPhase) {
				switch ph {
				case HUDPassword:
					ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.Box().Style(s.Grow(1)).Children(func() {
							input.Password(h.PasswordBuf, input.PasswordOptions{
								Placeholder: i18n.T(loc, "hud.pwd_placeholder"),
								AutoFocus:   true,
								OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
								OnSubmit: func() {
									if h.OnSubmitPwd != nil {
										h.OnSubmitPwd(h.PasswordBuf.Peek())
									}
								},
							})
						})
						renderSquareToolbarButton(i18n.T(loc, "pwd.unlock"), i18n.T(loc, "pwd.unlock.tip"), nil, true, func() {
							if h.OnSubmitPwd != nil {
								h.OnSubmitPwd(h.PasswordBuf.Peek())
							}
						})
					})
				case HUDError:
					ui.Text(func() string { return h.ErrorText.Get() }).
						Style(s.FontSize(11), s.TextColor(s.Palette.Danger))
				}
			})
		})
}

// CaptureVerificationScreenshots renders Retina PNG snapshots verifying:
// 01: Clean zero-sample Welcome Drop Canvas on default startup
// 02: Browser with collapsed lazy tree + floating square-cornered Hex/Markdown Inspector
// 03: Structure space & largest-files analytics (without topology graph)
// 04: YAML Malware & Security Audit (PackVector / Sigma / Nuclei compatible)
// 05: Zero-path-input visual Pack sheet
// 06: Square-cornered Quick-Extract HUD
func CaptureVerificationScreenshots(outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	const (
		w     = 1360
		h     = 840
		scale = float32(1.5)
	)

	savePNG := func(filename string, renderFn func(), width, height int) error {
		img := ui.Render(renderFn, width, height, scale)
		dest := filepath.Join(outDir, filename)
		f, err := os.Create(dest)
		if err != nil {
			return err
		}
		if err := png.Encode(f, img); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}

	// 01: Default clean startup (no sample archive mounted)
	wb0 := NewWorkbench("", ViewBrowser)
	defer wb0.Session.Close()
	if err := savePNG("01-clean-welcome-dropzone.png", wb0.RenderRootView, w, h); err != nil {
		return err
	}

	// 02: Browser with collapsed tree + floating Preview Inspector
	wb2 := NewWorkbench("", ViewBrowser)
	defer wb2.Session.Close()
	_ = wb2.MountSampleArchive()
	wb2.PreviewPreferFloat.Set(true)
	if frame, _, _, ok := wb2.Session.ActiveLayerSnapshot(); ok {
		for _, e := range frame.Entries {
			if strings.HasSuffix(e.Path, "rootfs.tar.zst") {
				_ = wb2.Session.DrillIntoNested(context.Background(), e.ID, nil)
				wb2.afterLayerChanged()
				wb2.FloatPanel(PanePreview)
				wb2.SelectEntryByPath("bin/packvector-agent")
				break
			}
		}
	}
	if err := savePNG("02-composable-floating-inspector.png", wb2.RenderRootView, w, h); err != nil {
		return err
	}

	// 03: Structure space & largest-files analytics (no topology DAG)
	wb3 := NewWorkbench("", ViewStructure)
	defer wb3.Session.Close()
	_ = wb3.MountSampleArchive()
	if err := savePNG("03-structure-space-analytics.png", wb3.RenderRootView, w, h); err != nil {
		return err
	}

	// 04: YAML Malware & Security Audit (Virtualized Findings & Scoped Stream Scan)
	wb4 := NewWorkbench("", ViewAudit)
	defer wb4.Session.Close()
	_ = wb4.MountSampleArchive()
	if res, err := wb4.Session.RunScopedSecurityAudit(context.Background(), "bundles", 20, nil); err == nil {
		wb4.AuditScope.Set("bundles")
		wb4.AuditTab.Set("streams")
		wb4.HashRows.Set(res.Rows)
	}
	if err := savePNG("04-yaml-malware-security-audit.png", wb4.RenderRootView, w, h); err != nil {
		return err
	}

	// 04b: YAML Rules CRUD Manager
	wbRules := NewWorkbench("", ViewAudit)
	defer wbRules.Session.Close()
	_ = wbRules.MountSampleArchive()
	wbRules.AuditTab.Set("rules")
	if err := savePNG("04b-yaml-rules-crud-manager.png", wbRules.RenderRootView, w, h); err != nil {
		return err
	}

	// 05: Zero-path-input visual Pack sheet
	wb5 := NewWorkbench("", ViewBrowser)
	defer wb5.Session.Close()
	wb5.PackSources.Set([]PackSourceItem{
		{Path: "/workspace/cmd", Name: "cmd", IsDir: true, Bytes: 18432},
		{Path: "/workspace/README.md", Name: "README.md", IsDir: false, Bytes: 3620},
	})
	wb5.PackPreset.Set("zip.zst")
	wb5.PackEncryptAES.Set(true)
	wb5.PackModal.Set(true)
	if err := savePNG("05-zero-path-pack-dialog.png", wb5.RenderRootView, w, h); err != nil {
		return err
	}

	// 06: Square-cornered Quick-Extract HUD
	hud := NewHUDCapsuleState("linux-6.12.8.tar.zst", ".")
	if err := savePNG("06-quick-extract-hud.png", hud.RenderView, 440, 132); err != nil {
		return err
	}

	// 07: Live non-blocking Archive Loading Progress Bar overlay
	wbLoad := NewWorkbench("", ViewBrowser)
	defer wbLoad.Session.Close()
	wbLoad.LoadingActive.Set(true)
	wbLoad.LoadingTitle.Set("Loading linux-6.12.8-source.tar.zst")
	wbLoad.LoadingStage.Set("Reading & decompressing archive headers...")
	wbLoad.LoadingPercent.Set(64.0)
	wbLoad.LoadingDetail.Set("198.4 MB / 310.0 MB · 54,784 entries indexed")
	if err := savePNG("07-nonblocking-loading-progress.png", wbLoad.RenderRootView, w, h); err != nil {
		return err
	}

	// 08: Dedicated Settings & Preferences Panel
	wbSet := NewWorkbench("", ViewSettings)
	defer wbSet.Session.Close()
	if err := savePNG("08-settings-preferences-panel.png", wbSet.RenderRootView, w, h); err != nil {
		return err
	}

	return nil
}
