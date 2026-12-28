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
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/button"
	"github.com/scriptk1d/nothing/chart"
	"github.com/scriptk1d/nothing/dialog"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/form"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/panel"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/transfer"
	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/void/internal/engine"
	"github.com/scriptk1d/void/internal/security"
	"github.com/scriptk1d/void/pkg/vfs"
)

func (wb *Workbench) renderBottomStatusBar() {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(26),
		s.Shrink(0),
		s.Padding(0, 12),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(func() string { return wb.StatusText.Get() }).
			Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))

		ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
			ui.Dynamic(func() {
				wave := wb.RateHistory.Get()
				chart.Sparkline(wave, s.Hex("#10b981"), chart.SparklineOptions{
					Width:       72,
					Height:      15,
					Smooth:      true,
					FillArea:    true,
					StrokeWidth: 1.4,
				})
			})
			button.GhostIconTextPill(
				icons.PanelBottom,
				"Transfers (Ctrl+J)",
				"Open background transfer queue drawer",
				wb.DrawerOpen.Peek(),
				func() { wb.DrawerOpen.Update(func(v bool) bool { return !v }) },
			)
			ui.Text(func() string {
				return fmt.Sprintf("Theme: %s · %d%%", wb.ThemeMgr.Name.Get(), wb.ZoomCtrl.Percent.Get())
			}).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		})
	})
}

func (wb *Workbench) renderModalsAndDrawers() {
	droppedSig := input.NewTagList()
	dialog.Render(dialog.Config{
		Open:     wb.OpenArchiveModal,
		Title:    "Open Archive",
		Subtitle: "Mount .zip, .tar.zst, .tar.xz, .tar.gz, .7z, .rar, .deb, .rpm, .cpio, .ar, or single streams",
		Width:    500,
		Body: func() {
			ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
				input.Field("Archive File Path", "Absolute or relative local file path", "", func() {
					input.Text(wb.OpenPathInput, input.TextOptions{
						Placeholder: "/path/to/archive.tar.zst",
					})
				})
				input.Field("Optional Password", "Leave empty unless archive header is encrypted", "", func() {
					input.Password(wb.OpenPwdInput, input.PasswordOptions{
						Placeholder: "Password for encrypted 7z / RAR / ZIP",
					})
				})
				input.Dropzone(droppedSig, input.DropzoneOptions{
					Title:       "Or Drop Archive File Here",
					Hint:        "Drag any archive directly from your desktop file manager",
					ActionLabel: "Clear",
					OnDrop: func(paths []string) {
						if len(paths) > 0 {
							wb.OpenPathInput.Set(paths[0])
						}
					},
				})
			})
		},
		Footer: func() {
			button.Secondary("Cancel", func() { wb.OpenArchiveModal.Set(false) })
			button.Primary("Mount VFS", func() {
				targetPath := strings.TrimSpace(wb.OpenPathInput.Peek())
				if targetPath == "" {
					return
				}
				pwd := wb.OpenPwdInput.Peek()
				wb.OpenPwdInput.Set("")
				err := wb.Session.OpenRootFile(context.Background(), targetPath, vfs.StaticPassword(pwd))
				if err != nil {
					if errors.Is(err, vfs.ErrPasswordRequired) || errors.Is(err, vfs.ErrInvalidPassword) {
						wb.ToastMgr.Push("Password Required", "Supply the valid password to decrypt archive headers", feedback.ToneWarning)
						return
					}
					wb.ToastMgr.Push("Open Failed", err.Error(), feedback.ToneDanger)
					return
				}
				wb.OpenArchiveModal.Set(false)
				wb.afterLayerChanged()
			})
		},
	})

	dialog.Render(dialog.Config{
		Open:     wb.ExtractModal,
		Title:    "Extract Archive",
		Subtitle: "Confined inside Go os.OpenRoot with real-time decompression bomb protection",
		Width:    480,
		Body: func() {
			ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
				input.Field("Destination Directory", "Base directory for extracted output", "", func() {
					input.Text(wb.ExtractDestInput, input.TextOptions{
						Placeholder: "/path/to/destination",
					})
				})
				input.Switch(wb.ExtractSmartRoot, "SmartRoot Guard (auto-wrap scattered top-level files; never double-nest single root folder)", nil)
			})
		},
		Footer: func() {
			button.Secondary("Cancel", func() { wb.ExtractModal.Set(false) })
			button.Primary("Extract Now", func() {
				wb.ExtractModal.Set(false)
				wb.runWorkbenchExtract()
			})
		},
	})

	dialog.Render(dialog.Config{
		Open:     wb.PackModal,
		Title:    "Create New Archive",
		Subtitle: "Multi-core pure-Go compression (.tar.zst, .zip WinZip AE-2 AES-256, .tar.xz, .tar.gz)",
		Width:    540,
		Body: func() {
			ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(540)).Children(func() {
				form.Render(wb.PackForm, form.RenderOptions{
					OnSubmit: func(values map[string]string) {
						wb.PackModal.Set(false)
						wb.runWorkbenchPack(values)
					},
				})
			})
		},
	})

	panel.Drawer(panel.DrawerConfig{
		Open:     wb.DrawerOpen,
		Side:     panel.DrawerBottom,
		Size:     260,
		Title:    "Background Extraction & Packing Queue",
		Subtitle: "Live multi-core throughput and job lifecycle management",
		Body: func() {
			transfer.Render(wb.XferQueue, transfer.Options{
				Title: "Active & Completed Archive Operations",
			})
		},
	})
}

func (wb *Workbench) runWorkbenchExtract() {
	dest := strings.TrimSpace(wb.ExtractDestInput.Peek())
	smart := wb.ExtractSmartRoot.Peek()
	frame, _, _, ok := wb.Session.ActiveLayerSnapshot()
	if !ok {
		return
	}

	var targets []vfs.EntryID
	selMap := wb.SelectedRows.Peek()
	for k, on := range selMap {
		if !on {
			continue
		}
		var id uint32
		if _, err := fmt.Sscanf(k, "id:%d", &id); err == nil {
			targets = append(targets, vfs.EntryID(id))
		}
	}

	jobID := wb.XferQueue.Enqueue(transfer.Job{
		Title:      "Extract " + frame.Name,
		Subtitle:   "-> " + dest,
		Direction:  transfer.DirDownload,
		BytesTotal: max(frame.Audit.TotalUncompressed, 1),
		Status:     transfer.StatusRunning,
	})

	c := ui.Current()
	go func() {
		start := time.Now()
		res, err := wb.Session.ExtractActive(context.Background(), dest, smart, targets, security.RootWriterOptions{
			OnProgress: func(_, _ int64) {
				snap := wb.Session.Telemetry().Snapshot()
				if c != nil {
					c.Post(func() {
						wb.XferQueue.UpdateProgress(jobID, snap.BytesDone, int64(snap.MBPerSec*1024*1024))
						wb.ThroughputMB.Set(snap.MBPerSec)
						wb.RateHistory.Update(func(prev []float64) []float64 {
							next := slices.Clone(prev)
							if len(next) >= 24 {
								next = next[1:]
							}
							return append(next, max(snap.MBPerSec, 0.1))
						})
					})
				}
			},
		})
		elapsed := time.Since(start)
		postUI := func(fn func()) {
			if c != nil {
				c.Post(fn)
			} else {
				fn()
			}
		}
		postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Extraction Failed", err.Error(), feedback.ToneDanger)
				wb.StatusText.Set("Extract failed: " + err.Error())
				return
			}
			wb.XferQueue.UpdateProgress(jobID, max(frame.Audit.TotalUncompressed, 1), 0)
			wb.ToastMgr.Push(
				"Extraction Complete",
				fmt.Sprintf("Saved to %s in %s", res.FinalDestDir, elapsed.Round(time.Millisecond)),
				feedback.ToneSuccess,
			)
			wb.StatusText.Set(fmt.Sprintf("Extracted %s -> %s", frame.Name, res.FinalDestDir))
		})
	}()
}

func (wb *Workbench) runWorkbenchPack(vals map[string]string) {
	srcPath := strings.TrimSpace(vals["source_path"])
	outPath := strings.TrimSpace(vals["output_path"])
	preset := vals["preset"]
	lvl := wb.PackForm.Int("level", 5)

	var formatID, codecID string
	switch preset {
	case "zip":
		formatID, codecID = "zip", "deflate"
	case "zip.zst":
		formatID, codecID = "zip", "zstd"
	case "tar.xz":
		formatID, codecID = "tar", "xz"
	case "tar.gz":
		formatID, codecID = "tar", "gzip"
	default:
		formatID, codecID = "tar", "zstd"
	}

	encMode := vfs.EncryptNone
	var pwdBytes []byte
	if strings.HasPrefix(preset, "zip") && vals["encrypt_aes"] == "true" {
		encMode = vfs.EncryptAES256
		pwdBytes = []byte(vals["password"])
	}

	jobID := wb.XferQueue.Enqueue(transfer.Job{
		Title:     "Pack " + filepath.Base(outPath),
		Subtitle:  fmt.Sprintf("%s (%s, level %d)", preset, srcPath, lvl),
		Direction: transfer.DirUpload,
		Status:    transfer.StatusRunning,
	})

	c := ui.Current()
	go func() {
		res, err := engine.ExecutePack(context.Background(), engine.PackJob{
			OutputPath: outPath,
			FormatID:   formatID,
			Inputs:     []string{srcPath},
			WriteOpts: vfs.WriteOptions{
				CodecID:    codecID,
				Level:      lvl,
				Encryption: encMode,
				Password:   pwdBytes,
			},
			Telemetry: wb.Session.Telemetry(),
		})
		postUI := func(fn func()) {
			if c != nil {
				c.Post(fn)
			} else {
				fn()
			}
		}
		postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Packing Failed", err.Error(), feedback.ToneDanger)
				return
			}
			wb.XferQueue.UpdateProgress(jobID, max(res.RawBytes, 1), 0)
			wb.ToastMgr.Push(
				"Archive Created",
				fmt.Sprintf("Packed %d entries -> %s", res.EntriesCount, outPath),
				feedback.ToneSuccess,
			)
			wb.StatusText.Set(fmt.Sprintf("Created %s (%d entries)", outPath, res.EntriesCount))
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

// HUDCapsuleState holds isolated reactive signals for the frameless right-click Quick-Extract HUD.
type HUDCapsuleState struct {
	ThemeMgr     *theme.Manager
	ZoomCtrl     *zoom.Controller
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

// NewHUDCapsuleState initializes state for a Quick-Extract HUD capsule.
func NewHUDCapsuleState(archivePath, destDir string) *HUDCapsuleState {
	base := filepath.Base(archivePath)
	if base == "" || base == "." {
		base = "void-release-bundle.zip"
	}
	return &HUDCapsuleState{
		ThemeMgr:     nothing.NewThemeManager("Catppuccin Mocha"),
		ZoomCtrl:     nothing.NewZoomController(100),
		ArchivePath:  archivePath,
		ArchiveTitle: base,
		DestDir:      destDir,
		Phase:        ui.NewSignal(HUDRunning),
		TargetBadge:  ui.NewSignal("SmartRoot -> ./" + security.StripArchiveExtensions(base) + "/"),
		Percent:      ui.NewSignal[float32](68.0),
		DetailLine:   ui.NewSignal("1,420.5 MB/s · os.OpenRoot confined"),
		RateWave:     ui.NewSignalFunc([]float64{620, 890, 1140, 1280, 1360, 1410, 1395, 1420}, slices.Equal),
		PasswordBuf:  ui.NewSignal(""),
		ErrorText:    ui.NewSignal(""),
	}
}

// RenderView renders the frameless floating Quick-Extract HUD capsule.
func (h *HUDCapsuleState) RenderView() {
	nothing.BindThemeAndZoom(h.ThemeMgr, h.ZoomCtrl)

	ui.Column().
		DragWindow().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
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
					button.GhostIcon(icons.Close, "Cancel Extraction (Esc)", false, func() {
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
				label := "Extracting via multi-core pipeline"
				if ph == HUDDone {
					tone = feedback.ToneSuccess
					label = "Extraction complete"
				} else if ph == HUDError {
					tone = feedback.ToneDanger
					label = "Blocked by security gate"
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
								Placeholder: "Encrypted archive - enter password",
								AutoFocus:   true,
								OnSubmit: func() {
									if h.OnSubmitPwd != nil {
										h.OnSubmitPwd(h.PasswordBuf.Peek())
									}
								},
							})
						})
						button.PrimarySM("Unlock", func() {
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

// CaptureVerificationScreenshots renders Retina PNG snapshots of all three Workbench views,
// drilled nested tar.zst inspection, Create Archive modal, and Quick-Extract HUD capsule.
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

	wb1 := NewWorkbench("", ViewBrowser)
	defer wb1.Session.Close()
	if err := savePNG("01-browser-markdown.png", wb1.RenderRootView, w, h); err != nil {
		return err
	}

	wb2 := NewWorkbench("", ViewBrowser)
	defer wb2.Session.Close()
	if frame, _, _, ok := wb2.Session.ActiveLayerSnapshot(); ok {
		for _, e := range frame.Entries {
			if strings.HasSuffix(e.Path, "rootfs.tar.zst") {
				_ = wb2.Session.DrillIntoNested(context.Background(), e.ID, nil)
				wb2.afterLayerChanged()
				wb2.SelectEntryByPath("bin/void-agent")
				break
			}
		}
	}
	if err := savePNG("02-nested-drill-hexview.png", wb2.RenderRootView, w, h); err != nil {
		return err
	}

	wb3 := NewWorkbench("", ViewStructure)
	defer wb3.Session.Close()
	if err := savePNG("03-structure-topology.png", wb3.RenderRootView, w, h); err != nil {
		return err
	}

	wb4 := NewWorkbench("", ViewAudit)
	defer wb4.Session.Close()
	if frame, _, _, ok := wb4.Session.ActiveLayerSnapshot(); ok {
		if rows, err := security.AuditHashes(context.Background(), frame.Reader, nil, 20); err == nil {
			wb4.HashRows.Set(rows)
		}
	}
	if err := savePNG("04-security-charset-audit.png", wb4.RenderRootView, w, h); err != nil {
		return err
	}

	wb5 := NewWorkbench("", ViewBrowser)
	defer wb5.Session.Close()
	wb5.PackForm.Set("preset", "zip.zst")
	wb5.PackForm.Set("encrypt_aes", "true")
	wb5.PackModal.Set(true)
	if err := savePNG("05-pack-aes256-modal.png", wb5.RenderRootView, w, h); err != nil {
		return err
	}

	hud := NewHUDCapsuleState("linux-6.12.8.tar.zst", ".")
	if err := savePNG("06-quick-extract-hud.png", hud.RenderView, 440, 132); err != nil {
		return err
	}

	return nil
}
