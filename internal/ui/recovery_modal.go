// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/simd"
)

// OpenRecoveryModal opens the SIMD Reed-Solomon (.pvrec) protection & repair dialog
// and inspects any existing sidecar recovery record for the active archive.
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
	if _, err := os.Stat(recPath); err == nil {
		wb.TriggerVerifyRecoveryRecord()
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

// TriggerCreateRecoveryRecord generates a SIMD Reed-Solomon .pvrec file alongside the active archive.
func (wb *Workbench) TriggerCreateRecoveryRecord() {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" || wb.RecoveryBusy.Peek() {
		return
	}
	redPct, err := strconv.Atoi(wb.RecoveryRedundancy.Peek())
	if err != nil || redPct < 1 || redPct > 50 {
		redPct = 10
	}
	recPath := diskPath + ".pvrec"
	wb.RecoveryBusy.Set(true)
	wb.RecoverySummary.Set(wb.tPeek("modal.recovery.working"))

	run := func() {
		rep, err := recovery.Create(context.Background(), diskPath, recPath, recovery.CreateOptions{
			RedundancyPercent: redPct,
		})
		wb.postUI(func() {
			wb.RecoveryBusy.Set(false)
			if err != nil {
				wb.RecoveryStatus.Set("error")
				wb.RecoverySummary.Set(err.Error())
				wb.ToastMgr.Push(wb.tPeek("modal.recovery.title"), err.Error(), feedback.ToneDanger)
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

// TriggerVerifyRecoveryRecord verifies every data and parity shard against <archive>.pvrec.
func (wb *Workbench) TriggerVerifyRecoveryRecord() {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" || wb.RecoveryBusy.Peek() {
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

	run := func() {
		rep, err := recovery.Verify(context.Background(), diskPath, recPath)
		wb.postUI(func() {
			wb.RecoveryBusy.Set(false)
			if err != nil {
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

// TriggerRepairWithRecoveryRecord reconstructs damaged shards in-place and reloads the archive.
func (wb *Workbench) TriggerRepairWithRecoveryRecord() {
	diskPath := wb.activeRootDiskPath()
	if diskPath == "" || wb.RecoveryBusy.Peek() {
		return
	}
	recPath := diskPath + ".pvrec"
	wb.RecoveryBusy.Set(true)
	wb.RecoverySummary.Set(wb.tPeek("modal.recovery.repairing"))

	run := func() {
		rep, err := recovery.Repair(context.Background(), diskPath, recPath, diskPath)
		wb.postUI(func() {
			wb.RecoveryBusy.Set(false)
			if err != nil {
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
								if !wb.RecoveryBusy.Peek() {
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
								badge.Pill(fmt.Sprintf("SIMD: %s", caps.PrimarySIMD), tone)
							})

							// Redundancy selector
							ui.Column().Style(s.Width(s.Fill), s.Gap(5)).Children(func() {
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

							// Live verification / status box
							ui.Dynamic(func() {
								st := wb.RecoveryStatus.Get()
								summary := wb.RecoverySummary.Get()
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
									if !wb.RecoveryBusy.Peek() {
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
