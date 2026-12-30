// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func (wb *Workbench) createSidecarRecoveryForFile(diskPath string, redPct int) error {
	if strings.TrimSpace(diskPath) == "" {
		return nil
	}
	if redPct < 1 || redPct > 50 {
		redPct = 10
	}
	_, err := recovery.Create(context.Background(), diskPath, diskPath+".pvrec", recovery.CreateOptions{
		RedundancyPercent: redPct,
	})
	return err
}

func (wb *Workbench) beginRecoveryCtx() context.Context {
	wb.recoveryMu.Lock()
	defer wb.recoveryMu.Unlock()
	if wb.recoveryCancel != nil {
		wb.recoveryCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	wb.recoveryCancel = cancel
	return ctx
}

func (wb *Workbench) cancelRecoveryOp() {
	wb.recoveryMu.Lock()
	cancel := wb.recoveryCancel
	wb.recoveryCancel = nil
	wb.recoveryMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (wb *Workbench) activeVolumePaths() []string {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" {
		return nil
	}
	src, err := vfs.OpenLocalArchiveSource(diskPath)
	if err != nil {
		return []string{diskPath}
	}
	defer src.Close()
	if len(src.VolumePaths) > 1 {
		return src.VolumePaths
	}
	return []string{diskPath}
}

// OpenRecoveryModal opens the SIMD Reed-Solomon (.pvrec / .pvrev) protection & repair dialog
// and inspects any existing recovery records for the active archive or volume set.
func (wb *Workbench) OpenRecoveryModal() {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" {
		wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), wb.tPeek("modal.recovery.no_disk"), feedback.ToneWarning)
		return
	}
	wb.RecoveryBusy.Set(false)
	wb.RecoveryCanRepair.Set(false)
	wb.RecoveryStatus.Set("none")
	wb.RecoverySummary.Set("")
	wb.RecoveryModal.Set(true)

	recPath := diskPath + ".pvrec"
	par2Path := diskPath + ".par2"
	if _, err := os.Stat(par2Path); err == nil {
		if _, pErr := os.Stat(recPath); pErr != nil {
			wb.RecoveryUsePAR2.Set(true)
			wb.TriggerVerifyRecoveryRecord()
			return
		}
	}
	if revs, err := recovery.DiscoverRecoveryVolumes(diskPath); err == nil && len(revs) > 0 {
		wb.TriggerVerifyRecoveryRecord()
		return
	}
	if _, err := os.Stat(recPath); err == nil {
		wb.TriggerVerifyRecoveryRecord()
	} else if vols := wb.activeVolumePaths(); len(vols) > 1 {
		wb.RecoverySummary.Set(fmt.Sprintf("%d split volumes detected — click Create to protect with .pvrev recovery volumes", len(vols)))
	} else {
		wb.RecoverySummary.Set(wb.tPeek("modal.recovery.missing_hint", filepath.Base(recPath)))
	}
}

func (wb *Workbench) activeRootDiskPath() string {
	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return ""
	}
	return meta.DiskPath
}

// TriggerCreateRecoveryRecord generates a SIMD Reed-Solomon .pvrec file (or .pvrev set for split volumes).
func (wb *Workbench) TriggerCreateRecoveryRecord() {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" || wb.RecoveryBusy.Peek() {
		return
	}
	redPct, err := strconv.Atoi(wb.RecoveryRedundancy.Peek())
	if err != nil || redPct < 1 || redPct > 50 {
		redPct = 10
	}
	vols := wb.activeVolumePaths()
	recPath := diskPath + ".pvrec"
	par2Mode := wb.RecoveryUsePAR2 != nil && wb.RecoveryUsePAR2.Peek()
	wb.RecoveryBusy.Set(true)
	wb.RecoverySummary.Set(wb.tPeek("modal.recovery.working"))
	ctx := wb.beginRecoveryCtx()

	run := func() {
		if par2Mode {
			par2Idx := diskPath + ".par2"
			inFiles := []string{diskPath}
			if len(vols) > 1 {
				inFiles = vols
			}
			pRep, pErr := recovery.CreatePAR2(ctx, inFiles, par2Idx, recovery.PAR2Options{
				RedundancyPercent: redPct,
			})
			wb.postUI(func() {
				wb.RecoveryBusy.Set(false)
				if pErr != nil {
					if errors.Is(pErr, context.Canceled) {
						wb.RecoveryStatus.Set("none")
						wb.RecoverySummary.Set("Canceled.")
						return
					}
					wb.RecoveryStatus.Set("error")
					wb.RecoverySummary.Set(pErr.Error())
					wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), pErr.Error(), feedback.ToneDanger)
					return
				}
				wb.RecoveryStatus.Set("healthy")
				wb.RecoveryCanRepair.Set(false)
				msg := fmt.Sprintf("Created PAR 2.0 set %s (%d data + %d parity slices, slice=%d B, %s)", filepath.Base(pRep.IndexPath), pRep.DataSlices, pRep.ParitySlices, pRep.SliceSize, pRep.Elapsed.Round(1e5))
				wb.RecoverySummary.Set(msg)
				wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), msg, feedback.ToneSuccess)
			})
			return
		}
		if len(vols) > 1 {
			vRep, vErr := recovery.CreateVolumeSet(ctx, vols, filepath.Dir(diskPath), recovery.VolumeOptions{
				RedundancyPercent: redPct,
			})
			wb.postUI(func() {
				wb.RecoveryBusy.Set(false)
				if vErr != nil {
					if errors.Is(vErr, context.Canceled) {
						wb.RecoveryStatus.Set("none")
						wb.RecoverySummary.Set("Canceled.")
						return
					}
					wb.RecoveryStatus.Set("error")
					wb.RecoverySummary.Set(vErr.Error())
					wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), vErr.Error(), feedback.ToneDanger)
					return
				}
				wb.RecoveryStatus.Set("healthy")
				wb.RecoveryCanRepair.Set(false)
				msg := fmt.Sprintf("Created %d .pvrev recovery volumes (%d data volumes, SIMD=%s, %s)", len(vRep.RecoveryPaths), vRep.DataVolumes, vRep.SIMDUsed, vRep.Elapsed.Round(1e5))
				wb.RecoverySummary.Set(msg)
				wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), msg, feedback.ToneSuccess)
			})
			return
		}
		rep, rErr := recovery.Create(ctx, diskPath, recPath, recovery.CreateOptions{
			RedundancyPercent: redPct,
		})
		wb.postUI(func() {
			wb.RecoveryBusy.Set(false)
			if rErr != nil {
				if errors.Is(rErr, context.Canceled) {
					wb.RecoveryStatus.Set("none")
					wb.RecoverySummary.Set("Canceled.")
					return
				}
				wb.RecoveryStatus.Set("error")
				wb.RecoverySummary.Set(rErr.Error())
				wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), rErr.Error(), feedback.ToneDanger)
				return
			}
			wb.RecoveryStatus.Set("healthy")
			wb.RecoveryCanRepair.Set(false)
			msg := wb.tPeek(
				"modal.recovery.created_msg",
				filepath.Base(rep.RecordPath),
				rep.DataShards,
				rep.ParityShards,
				rep.SIMDUsed,
				rep.Elapsed.Round(1e5).String(),
			)
			wb.RecoverySummary.Set(msg)
			wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), msg, feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// TriggerVerifyRecoveryRecord verifies every data and parity shard against <archive>.pvrec or .pvrev volume set.
func (wb *Workbench) TriggerVerifyRecoveryRecord() {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" || wb.RecoveryBusy.Peek() {
		return
	}
	if wb.RecoveryUsePAR2 != nil && wb.RecoveryUsePAR2.Peek() {
		par2Path := diskPath + ".par2"
		if _, err := os.Stat(par2Path); err != nil {
			wb.RecoveryStatus.Set("none")
			wb.RecoveryCanRepair.Set(false)
			wb.RecoverySummary.Set(wb.tPeek("modal.recovery.missing_hint", filepath.Base(par2Path)))
			return
		}
		wb.RecoveryBusy.Set(true)
		wb.RecoverySummary.Set(wb.tPeek("modal.recovery.verifying"))
		ctx := wb.beginRecoveryCtx()
		runP := func() {
			vRep, vErr := recovery.VerifyPAR2(ctx, par2Path)
			wb.postUI(func() {
				wb.RecoveryBusy.Set(false)
				if vErr != nil {
					wb.RecoveryStatus.Set("error")
					wb.RecoveryCanRepair.Set(false)
					wb.RecoverySummary.Set(vErr.Error())
					return
				}
				if vRep.NeededRecovery == 0 {
					wb.RecoveryStatus.Set("healthy")
					wb.RecoveryCanRepair.Set(false)
					wb.RecoverySummary.Set(fmt.Sprintf("PAR2: %d/%d slices healthy, %d parity slices available", vRep.HealthySlices, vRep.TotalDataSlices, vRep.RecoverySlices))
				} else if vRep.Repairable {
					wb.RecoveryStatus.Set("repairable")
					wb.RecoveryCanRepair.Set(true)
					wb.RecoverySummary.Set(fmt.Sprintf("PAR2: %d damaged slices repairable using %d parity slices", vRep.NeededRecovery, vRep.RecoverySlices))
				} else {
					wb.RecoveryStatus.Set("unrepairable")
					wb.RecoveryCanRepair.Set(false)
					wb.RecoverySummary.Set(fmt.Sprintf("PAR2: %d damaged slices exceed %d available parity slices", vRep.NeededRecovery, vRep.RecoverySlices))
				}
			})
		}
		if wb.MainWin == nil {
			runP()
		} else {
			go runP()
		}
		return
	}
	if revs, err := recovery.DiscoverRecoveryVolumes(diskPath); err == nil && len(revs) > 0 {
		wb.RecoveryBusy.Set(true)
		wb.RecoverySummary.Set(wb.tPeek("modal.recovery.verifying"))
		ctx := wb.beginRecoveryCtx()
		runVol := func() {
			vRep, vErr := recovery.VerifyVolumeSet(ctx, diskPath)
			wb.postUI(func() {
				wb.RecoveryBusy.Set(false)
				if vErr != nil {
					if errors.Is(vErr, context.Canceled) {
						wb.RecoveryStatus.Set("none")
						wb.RecoverySummary.Set("Canceled.")
						return
					}
					wb.RecoveryStatus.Set("error")
					wb.RecoveryCanRepair.Set(false)
					wb.RecoverySummary.Set(vErr.Error())
					return
				}
				broken := len(vRep.MissingData) + len(vRep.DamagedData)
				if broken == 0 {
					wb.RecoveryStatus.Set("healthy")
					wb.RecoveryCanRepair.Set(false)
					wb.RecoverySummary.Set(fmt.Sprintf("%d/%d data volumes + %d/%d .pvrev recovery volumes healthy", vRep.HealthyData, vRep.DataVolumes, vRep.HealthyRecovery, vRep.RecoveryVolumes))
				} else if vRep.Repairable {
					wb.RecoveryStatus.Set("repairable")
					wb.RecoveryCanRepair.Set(true)
					wb.RecoverySummary.Set(fmt.Sprintf("%d damaged/missing volume(s) can be repaired using %d healthy .pvrev volumes", broken, vRep.HealthyRecovery))
				} else {
					wb.RecoveryStatus.Set("unrepairable")
					wb.RecoveryCanRepair.Set(false)
					wb.RecoverySummary.Set(fmt.Sprintf("%d damaged/missing volume(s) exceed %d recovery volumes", broken, vRep.HealthyRecovery))
				}
			})
		}
		if wb.MainWin == nil {
			runVol()
		} else {
			go runVol()
		}
		return
	}

	recPath := diskPath + ".pvrec"
	if _, err := os.Stat(recPath); err != nil {
		wb.RecoveryStatus.Set("none")
		wb.RecoveryCanRepair.Set(false)
		wb.RecoverySummary.Set(wb.tPeek("modal.recovery.missing_hint", filepath.Base(recPath)))
		return
	}
	wb.RecoveryBusy.Set(true)
	wb.RecoverySummary.Set(wb.tPeek("modal.recovery.verifying"))
	ctx := wb.beginRecoveryCtx()

	run := func() {
		rep, err := recovery.Verify(ctx, diskPath, recPath)
		wb.postUI(func() {
			wb.RecoveryBusy.Set(false)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					wb.RecoveryStatus.Set("none")
					wb.RecoverySummary.Set("Canceled.")
					return
				}
				wb.RecoveryStatus.Set("error")
				wb.RecoveryCanRepair.Set(false)
				wb.RecoverySummary.Set(err.Error())
				return
			}
			if len(rep.DamagedData) == 0 {
				wb.RecoveryStatus.Set("healthy")
				wb.RecoveryCanRepair.Set(false)
				wb.RecoverySummary.Set(wb.tPeek(
					"modal.recovery.healthy_msg",
					rep.HealthyData, rep.DataShards, rep.HealthyParity, rep.ParityShards,
					hex.EncodeToString(rep.OriginalSHA256[:8]),
				))
			} else if rep.Repairable {
				wb.RecoveryStatus.Set("repairable")
				wb.RecoveryCanRepair.Set(true)
				wb.RecoverySummary.Set(wb.tPeek(
					"modal.recovery.repairable_msg",
					len(rep.DamagedData), rep.DataShards, rep.HealthyParity, rep.ParityShards,
				))
			} else {
				wb.RecoveryStatus.Set("unrepairable")
				wb.RecoveryCanRepair.Set(false)
				wb.RecoverySummary.Set(wb.tPeek(
					"modal.recovery.unrepairable_msg",
					len(rep.DamagedData), rep.ParityShards,
				))
			}
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// TriggerRepairWithRecoveryRecord reconstructs damaged shards/volumes in-place and reloads the archive.
func (wb *Workbench) TriggerRepairWithRecoveryRecord() {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" || wb.RecoveryBusy.Peek() {
		return
	}
	wb.RecoveryBusy.Set(true)
	wb.RecoverySummary.Set(wb.tPeek("modal.recovery.repairing"))
	ctx := wb.beginRecoveryCtx()
	// Release any open archive file descriptor so atomic replace/rename succeeds on Windows.
	if wb.Session != nil {
		_ = wb.Session.Close()
	}

	if wb.RecoveryUsePAR2 != nil && wb.RecoveryUsePAR2.Peek() {
		par2Path := diskPath + ".par2"
		runP := func() {
			rRep, rErr := recovery.RepairPAR2(ctx, par2Path)
			wb.postUI(func() {
				wb.RecoveryBusy.Set(false)
				if rErr != nil {
					wb.RecoveryStatus.Set("error")
					wb.RecoverySummary.Set(rErr.Error())
					wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), rErr.Error(), feedback.ToneDanger)
					return
				}
				wb.RecoveryStatus.Set("healthy")
				wb.RecoveryCanRepair.Set(false)
				msg := fmt.Sprintf("PAR2: Repaired %d slice(s) across %v in %s", rRep.RecoveredSlices, rRep.RepairedFiles, rRep.Elapsed.Round(1e5))
				wb.RecoverySummary.Set(msg)
				wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), msg, feedback.ToneSuccess)
				wb.OpenArchivePathAsync(diskPath)
			})
		}
		if wb.MainWin == nil {
			runP()
		} else {
			go runP()
		}
		return
	}

	if revs, err := recovery.DiscoverRecoveryVolumes(diskPath); err == nil && len(revs) > 0 {
		runVol := func() {
			vRep, vErr := recovery.RepairVolumeSet(ctx, diskPath, 0)
			wb.postUI(func() {
				wb.RecoveryBusy.Set(false)
				if vErr != nil {
					if errors.Is(vErr, context.Canceled) {
						wb.RecoveryStatus.Set("none")
						wb.RecoverySummary.Set("Canceled.")
						return
					}
					wb.RecoveryStatus.Set("error")
					wb.RecoverySummary.Set(vErr.Error())
					wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), vErr.Error(), feedback.ToneDanger)
					return
				}
				wb.RecoveryStatus.Set("healthy")
				wb.RecoveryCanRepair.Set(false)
				msg := fmt.Sprintf("Repaired %d volume(s) via .pvrev (SIMD=%s, %s)", vRep.RecoveredCount, vRep.SIMDUsed, vRep.Elapsed.Round(1e5))
				wb.RecoverySummary.Set(msg)
				wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), msg, feedback.ToneSuccess)
				wb.OpenArchivePathAsync(diskPath)
			})
		}
		if wb.MainWin == nil {
			runVol()
		} else {
			go runVol()
		}
		return
	}

	recPath := diskPath + ".pvrec"
	run := func() {
		rep, err := recovery.Repair(ctx, diskPath, recPath, diskPath)
		wb.postUI(func() {
			wb.RecoveryBusy.Set(false)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					wb.RecoveryStatus.Set("none")
					wb.RecoverySummary.Set("Canceled.")
					return
				}
				wb.RecoveryStatus.Set("error")
				wb.RecoverySummary.Set(err.Error())
				wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), err.Error(), feedback.ToneDanger)
				return
			}
			wb.RecoveryStatus.Set("healthy")
			wb.RecoveryCanRepair.Set(false)
			msg := wb.tPeek(
				"modal.recovery.repaired_msg",
				rep.RecoveredCount,
				rep.SIMDUsed,
				rep.Elapsed.Round(1e5).String(),
			)
			wb.RecoverySummary.Set(msg)
			wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), msg, feedback.ToneSuccess)
			wb.OpenArchivePathAsync(diskPath)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func (wb *Workbench) renderRecoveryModal() {
	ui.Show(wb.RecoveryModal.Get, func() {
		ui.Box().
			OnClick(func() {
				if !wb.RecoveryBusy.Peek() {
					wb.RecoveryModal.Set(false)
				}
			}).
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
					Style(
						s.Width(580),
						s.MaxWidth(s.Percent(94)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						// Header
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Shield).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Column().Style(s.Gap(1)).Children(func() {
									ui.Text(wb.tPeek("modal.recovery.title")).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
									ui.Text(wb.tPeek("modal.recovery.subtitle")).
										Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								})
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("modal.close"), func() {
								if wb.RecoveryBusy.Peek() {
									wb.cancelRecoveryOp()
								} else {
									wb.RecoveryModal.Set(false)
								}
							})
						})

						// Body
						ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(12)).Children(func() {
							// SIMD Engine & Target Archive info row
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(8, 10), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(filepath.Base(wb.activeRootDiskPath())).
									Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
								caps := simd.Capabilities()
								tone := badge.ToneSuccess
								if caps.VectorBits <= 64 {
									tone = badge.ToneNeutral
								}
								badge.Pill(fmt.Sprintf("SIMD: %s", strings.TrimSuffix(caps.PrimarySIMD, " (Goasm)")), tone)
							})

							// Redundancy selector + PAR 2.0 mode toggle
							ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
								ui.Column().Style(s.Gap(5)).Children(func() {
									ui.Text(wb.tPeek("modal.recovery.redundancy")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "5", Label: "5%"},
										{Key: "10", Label: "10%"},
										{Key: "15", Label: "15%"},
										{Key: "20", Label: "20%"},
										{Key: "30", Label: "30%"},
									}, wb.RecoveryRedundancy, nil)
								})
								if wb.RecoveryUsePAR2 != nil {
									renderSquareSwitch(wb.RecoveryUsePAR2, wb.tPeek("modal.recovery.use_par2"), func(_ bool) {
										wb.TriggerVerifyRecoveryRecord()
									})
								}
							})

							// Live verification / status box
							ui.Dynamic(func() {
								st := wb.RecoveryStatus.Get()
								summary := strings.TrimSpace(wb.RecoverySummary.Get())
								if summary == "" {
									return
								}
								borderCol := s.Palette.Border
								txtCol := s.Palette.TextMuted
								switch st {
								case "healthy":
									borderCol = s.Hex("#10b981")
									txtCol = s.Palette.Text
								case "repairable":
									borderCol = s.Hex("#f59e0b")
									txtCol = s.Palette.Text
								case "unrepairable", "error":
									borderCol = s.Hex("#ef4444")
									txtCol = s.Palette.Text
								}
								ui.Box().Style(
									s.Width(s.Fill), s.Padding(10, 12),
									s.Background(s.Palette.Background),
									s.BorderWidth(1), s.BorderColor(borderCol),
								).Children(func() {
									ui.Text(summary).Style(s.FontSize(11), s.TextColor(txtCol))
								})
							})
						})

						// Footer action buttons
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								renderSquareToolbarButton(wb.tPeek("modal.recovery.btn_verify"), wb.tPeek("modal.recovery.btn_verify"), icons.Check, false, func() {
									wb.TriggerVerifyRecoveryRecord()
								})
								ui.Dynamic(func() {
									if wb.RecoveryCanRepair.Get() {
										renderSquareToolbarButton(wb.tPeek("modal.recovery.btn_repair"), wb.tPeek("modal.recovery.btn_repair"), icons.Shield, true, func() {
											wb.TriggerRepairWithRecoveryRecord()
										})
									}
								})
							})

							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								renderSquareToolbarButton(wb.tPeek("modal.cancel"), wb.tPeek("modal.close"), nil, false, func() {
									if wb.RecoveryBusy.Peek() {
										wb.cancelRecoveryOp()
									} else {
										wb.RecoveryModal.Set(false)
									}
								})
								renderSquareToolbarButton(wb.tPeek("modal.recovery.btn_create"), wb.tPeek("modal.recovery.btn_create"), icons.Save, true, func() {
									wb.TriggerCreateRecoveryRecord()
								})
							})
						})
					})
			})
	})
}
