// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/button"
	"github.com/scriptk1d/nothing/card"
	"github.com/scriptk1d/nothing/chart"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"
	"github.com/scriptk1d/nothing/table"
	"github.com/scriptk1d/nothing/topology"

	"github.com/scriptk1d/void/internal/charset"
	"github.com/scriptk1d/void/internal/security"
)

var slicePalette = []s.Color{
	s.Hex("#3b82f6"),
	s.Hex("#10b981"),
	s.Hex("#a78bfa"),
	s.Hex("#f59e0b"),
	s.Hex("#38bdf8"),
	s.Hex("#f43f5e"),
	s.Hex("#64748b"),
}

func (wb *Workbench) renderStructureView() {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(10, 12),
		s.Gap(10),
		s.Overflow(s.Clip),
	).Children(func() {
		// Upper row: Archive KPI cards + DonutChart by top-level directory + BarChart by extension.
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			frame, caps, stackNames, ok := wb.Session.ActiveLayerSnapshot()
			if !ok {
				return
			}
			byDir, byExt := wb.Session.SpaceBreakdown(6)

			ui.Row().Style(s.Width(s.Fill), s.Height(228), s.Shrink(0), s.Gap(10), s.Align(s.Stretch)).Children(func() {
				// KPI summary column
				ui.Column().Style(s.Width(250), s.Shrink(0), s.Gap(8)).Children(func() {
					card.Metric(
						"Uncompressed Payload",
						explorer.FormatSize(frame.Audit.TotalUncompressed),
						fmt.Sprintf("%d indexed entries · %s", len(frame.Entries), caps.Topology.String()),
						s.Hex("#3b82f6"),
					)
					savedRatio := "Streamed"
					if frame.Audit.TotalCompressed > 0 && frame.Audit.TotalUncompressed > 0 {
						pct := (1.0 - float64(frame.Audit.TotalCompressed)/float64(frame.Audit.TotalUncompressed)) * 100.0
						savedRatio = fmt.Sprintf("%s (%.1f%% saved)", explorer.FormatSize(frame.Audit.TotalCompressed), max(pct, 0))
					}
					card.Metric(
						"Compressed Footprint",
						savedRatio,
						fmt.Sprintf("Mounted depth: %d layer(s)", len(stackNames)),
						s.Hex("#10b981"),
					)
				})

				// DonutChart: Top-level directories
				card.Card(func() {
					card.Header(icons.Folder, "Directory Footprint", "Uncompressed byte distribution", nil)
					var donutSlices []chart.DonutSlice
					for i, item := range byDir {
						donutSlices = append(donutSlices, chart.DonutSlice{
							Label: item.Label,
							Value: float64(item.Bytes),
							Color: slicePalette[i%len(slicePalette)],
						})
					}
					if len(donutSlices) == 0 {
						ui.Text("No regular file payload").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					} else {
						chart.DonutChart(donutSlices, chart.DonutChartOptions{
							Diameter:    112,
							Thickness:   18,
							CenterTitle: explorer.FormatSize(frame.Audit.TotalUncompressed),
							CenterSub:   "Total",
							FormatValue: func(v float64) string { return explorer.FormatSize(int64(v)) },
						})
					}
				}, s.Grow(1), s.Basis(0), s.Padding(10, 12), s.Gap(6))

				// BarChart: File extension breakdown
				card.Card(func() {
					card.Header(icons.Cpu, "File Type Distribution", "Top extensions by uncompressed bytes", nil)
					var bars []chart.BarItem
					for i, item := range byExt {
						bars = append(bars, chart.BarItem{
							Label: item.Label,
							Value: float64(item.Bytes),
							Color: slicePalette[i%len(slicePalette)],
						})
					}
					if len(bars) == 0 {
						ui.Text("No extension metrics").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					} else {
						chart.BarChart(bars, chart.BarChartOptions{
							Height:      116,
							FormatValue: func(v float64) string { return explorer.FormatSize(int64(v)) },
						})
					}
				}, s.Grow(1), s.Basis(0), s.Padding(10, 12), s.Gap(6))
			})
		})

		// Lower canvas: Sugiyama DAG Topology visualizer of nested containers, directories, and symlinks.
		ui.Box().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Radius(8),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Overflow(s.Clip),
		).Children(func() {
			cfg := topology.DefaultConfig()
			cfg.Editable = false
			cfg.ShowNodePalette = false
			cfg.ShowToolbar = true
			cfg.ShowZoomBar = true
			cfg.ShowMiniMap = true
			cfg.ShowInspector = true
			cfg.InspectorWidth = 250
			topology.Render(wb.TopoState, cfg)
		})
	})
}

func (wb *Workbench) renderAuditView() {
	sortBy := ui.NewSignal("path")
	sortDesc := ui.NewSignal(false)

	ui.ScrollView().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(10, 14),
	).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
			// 1. Pre-flight static threat posture banner.
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				frame, _, _, ok := wb.Session.ActiveLayerSnapshot()
				if !ok {
					return
				}
				rep := frame.Audit
				tone := feedback.ToneSuccess
				title := "Pre-Flight Security Gate: CLEAN"
				msg := fmt.Sprintf(
					"0 path traversals, 0 escaping symlinks, 0 bomb ratio violations across %d entries. Extraction remains confined inside os.OpenRoot.",
					rep.TotalEntries,
				)
				if rep.Level == security.RiskBlocked {
					tone = feedback.ToneDanger
					title = "Pre-Flight Security Gate: THREATS INTERCEPTED"
					msg = fmt.Sprintf(
						"Detected %d ZipSlip path traversals and %d escaping link targets. RootWriter automatically neutralizes escaping members during extraction.",
						rep.TraversalCount, rep.LinkEscapeCount,
					)
				} else if rep.Level == security.RiskWarning {
					tone = feedback.ToneWarning
					title = "Pre-Flight Security Gate: WARNING"
					msg = fmt.Sprintf(
						"Detected %d high-ratio entries (peak %.1fx) and %d privileged setuid/setgid mode bits (automatically stripped).",
						rep.BombSuspectCount, rep.MaxRatio, rep.SetuidModeCount,
					)
				}
				feedback.Alert(title, msg, tone, nil)
			})

			// 2. Zero-I/O Legacy Filename Charset Healer with live Side-by-Side LCS DiffViewer.
			card.Card(func() {
				card.Header(
					icons.Globe,
					"Zero-I/O Filename Charset Healer",
					"Preview and transcode legacy GB18030 / Shift-JIS / Big5 / CP437 header bytes in memory before extraction",
					func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
							var encOpts []input.SelectOption
							for _, name := range charset.SupportedEncodings() {
								encOpts = append(encOpts, input.SelectOption{
									Key:   name,
									Label: name,
								})
							}
							input.Select(encOpts, wb.CharsetChoice, input.SelectOptions{})
							button.PrimarySM("Apply Charset", func() {
								chosen := wb.CharsetChoice.Peek()
								resolved, changed := wb.Session.SetCharset(chosen)
								wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
								wb.ToastMgr.Push(
									"Filename Charset Applied",
									fmt.Sprintf("Decoded headers as %s (%d paths updated, 0 disk I/O)", resolved, changed),
									feedback.ToneSuccess,
								)
							})
						})
					},
				)

				ui.Dynamic(func() {
					_ = wb.ArchiveEpoch.Get()
					targetEnc := wb.CharsetChoice.Get()
					frame, _, _, ok := wb.Session.ActiveLayerSnapshot()
					if !ok {
						return
					}
					beforeTxt, afterTxt, resolved := charset.PreviewDiff(frame.Entries, targetEnc, 24)
					inspector.DiffViewer(beforeTxt, afterTxt, inspector.DiffOptions{
						Title:     fmt.Sprintf("Current Decoded Paths vs %s Preview", resolved),
						SplitView: true,
						MaxHeight: 170,
					})
				})
			}, s.Width(s.Fill), s.Padding(12), s.Gap(8))

			// 3. Streaming in-memory CRC-32 & SHA-256 Integrity Auditor.
			card.Card(func() {
				card.Header(
					icons.Shield,
					"In-Memory Stream Integrity & SHA-256 Audit",
					"Verify archive member payloads and compute cryptographic digests without writing files to disk",
					func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
							button.PrimarySM("Run Stream Hash Audit", func() {
								frame, _, _, ok := wb.Session.ActiveLayerSnapshot()
								if !ok {
									return
								}
								rows, err := security.AuditHashes(context.Background(), frame.Reader, nil, 100)
								wb.HashRows.Set(rows)
								if err != nil {
									wb.ToastMgr.Push("Integrity Audit Error", err.Error(), feedback.ToneDanger)
								} else {
									wb.ToastMgr.Push("Integrity Audit Complete",
										fmt.Sprintf("Verified %d regular file streams in memory", len(rows)),
										feedback.ToneSuccess)
								}
							})
						})
					},
				)

				ui.Dynamic(func() {
					rows := wb.HashRows.Get()
					table.Render(table.Config[security.HashAuditRow]{
						Rows:      rows,
						SortBy:    sortBy,
						SortDesc:  sortDesc,
						RowKey:    func(r security.HashAuditRow) string { return r.Path },
						EmptyText: "Click 'Run Stream Hash Audit' to compute CRC-32 and SHA-256 digests across archive streams.",
						Columns: []table.Column[security.HashAuditRow]{
							{
								ID: "status", Title: "Integrity", Width: 110,
								RenderCell: func(r security.HashAuditRow) {
									tone := badge.ToneSuccess
									if r.Status != "OK" {
										tone = badge.ToneDanger
									}
									badge.Status(r.Status, tone)
								},
							},
							{
								ID: "path", Title: "Entry Path", Grow: true,
								Less: func(a, b security.HashAuditRow) bool { return a.Path < b.Path },
								RenderCell: func(r security.HashAuditRow) {
									ui.Text(r.Path).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
								},
							},
							{
								ID: "crc", Title: "CRC-32", Width: 96,
								RenderCell: func(r security.HashAuditRow) {
									ui.Text(r.ActualCRC).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								},
							},
							{
								ID: "sha256", Title: "SHA-256 Digest", Width: 320,
								RenderCell: func(r security.HashAuditRow) {
									ui.Text(r.SHA256).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								},
							},
						},
					})
				})
			}, s.Width(s.Fill), s.Padding(12), s.Gap(8))
		})
	})
}
