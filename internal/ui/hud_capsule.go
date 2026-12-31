// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/chart"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/security"
)

func (wb *Workbench) renderBottomStatusBar() {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(28),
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
						s.Height(24),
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

			// UI5: Unsaved preview edits indicator pill
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				dirtyText := wb.PreviewEditText != nil && wb.PreviewEditOrig != nil && wb.PreviewEditText.Get() != wb.PreviewEditOrig.Get()
				dirtyHex := wb.PreviewHexDirty != nil && len(wb.PreviewHexDirty.Get()) > 0
				if !dirtyText && !dirtyHex {
					return
				}
				badge.Pill(wb.tPeek("status.unsaved_edits"), badge.ToneWarning)
			})

			// UI3: Recent Notifications History button (24px hit target) powered by nothing/feedback ToastManager.Recent()
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				var recent []feedback.Toast
				if wb.ToastMgr != nil {
					hist := wb.ToastMgr.History.Get()
					active := wb.ToastMgr.Items.Get()
					recent = make([]feedback.Toast, 0, len(hist)+len(active))
					recent = append(recent, hist...)
					recent = append(recent, active...)
				}
				tip := wb.tPeek("status.notifications")
				if len(recent) > 0 {
					tip = fmt.Sprintf("%s (%d)", tip, len(recent))
				}
				ui.ButtonBase().
					Label("Recent Notifications").
					Tooltip(tip).
					PopoverMenuButton(func(m *ui.Menu) {
						applySquareMenuTheme(m)
						if len(recent) == 0 {
							m.Item(wb.tPeek("status.notifications_empty")).Disabled(true)
							return
						}
						for i := len(recent) - 1; i >= 0 && i >= len(recent)-8; i-- {
							tItem := recent[i]
							line := strings.TrimSpace(tItem.Title)
							if msg := strings.TrimSpace(tItem.Message); msg != "" {
								if line != "" {
									line += ": " + msg
								} else {
									line = msg
								}
							}
							if len(line) > 72 {
								line = line[:69] + "..."
							}
							m.Item(line).Disabled(true)
						}
						m.Separator()
						m.Item(wb.tPeek("status.notifications_clear")).OnClick(func() {
							if wb.ToastMgr != nil {
								wb.ToastMgr.Clear()
								wb.ToastMgr.History.Set(nil)
							}
						})
					}).
					Style(
						s.MinWidth(24),
						s.Height(24),
						s.Padding(0, 5),
						s.Gap(4),
						s.Radius(0),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Icon(icons.Info).Style(s.Width(12), s.Height(12), s.Shrink(0))
						if len(recent) > 0 {
							ui.Text(fmt.Sprintf("%d", len(recent))).
								Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
						}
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
						s.Width(24),
						s.Height(24),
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
