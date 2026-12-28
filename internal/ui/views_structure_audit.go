// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/chart"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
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

func renderSquareSectionCard(title, subtitle string, ic *ui.SVG, rightActions func(), body func(), extraStyles ...s.Attr) {
	col := ui.Column().Style(
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Padding(10, 12),
		s.Gap(8),
	)
	if len(extraStyles) > 0 {
		col.Style(extraStyles...)
	}
	col.Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(7), s.Grow(1), s.MinWidth(0)).Children(func() {
				if ic != nil {
					ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
				}
				ui.Column().Style(s.Gap(1), s.MinWidth(0)).Children(func() {
					ui.Text(title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					if subtitle != "" {
						ui.Text(subtitle).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				})
			})
			if rightActions != nil {
				rightActions()
			}
		})
		if body != nil {
			body()
		}
	})
}

func renderSquareMetricBox(label, value, detail string, accent s.Color) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Grow(1),
		s.Padding(10, 12),
		s.Gap(3),
		s.Radius(0),
		s.Background(s.Palette.Background),
		s.BorderWidth(1, 1, 1, 3),
		s.BorderColor(accent),
	).Children(func() {
		ui.Text(label).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		ui.Text(value).Style(s.Font("monospace"), s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(accent), s.SingleLine(true))
		ui.Text(detail).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
	})
}

// renderStructureView renders high-density Space, Extension, Codec, and Largest-Files analytics (without any topology graph).
func (wb *Workbench) renderStructureView() {
	largestMemo := ui.NewMemoFunc(func() []engine.EntryRow {
		_ = wb.ArchiveEpoch.Get()
		return wb.Session.LargestFiles(200)
	}, slices.Equal)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(10),
		s.Gap(10),
		s.Overflow(s.Clip),
	).Children(func() {
		// Upper row: KPI metrics + Directory Footprint Donut + File Extension BarChart
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			meta, caps, stackNames, ok := wb.Session.ActiveLayerMeta()
			if !ok {
				ui.Text("Open an archive to inspect space and compression efficiency.").
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				return
			}
			byDir, byExt := wb.Session.SpaceBreakdown(6)
			byCodec := wb.Session.CodecBreakdown(4)

			codecParts := make([]string, 0, len(byCodec))
			for _, c := range byCodec {
				codecParts = append(codecParts, fmt.Sprintf("%s (%d)", c.Label, c.Count))
			}
			codecSummary := strings.Join(codecParts, " · ")
			if codecSummary == "" {
				codecSummary = strings.ToUpper(caps.FormatID)
			}

			ui.Row().Style(s.Width(s.Fill), s.Height(206), s.Shrink(0), s.Gap(10), s.Align(s.Stretch)).Children(func() {
				ui.Column().Style(s.Width(256), s.Shrink(0), s.Gap(8)).Children(func() {
					renderSquareMetricBox(
						"UNCOMPRESSED PAYLOAD",
						explorer.FormatSize(meta.Audit.TotalUncompressed),
						fmt.Sprintf("%d files · %d folders · %s", meta.RegularFiles, meta.TotalDirs, caps.Topology.String()),
						s.Hex("#3b82f6"),
					)
					savedRatio := "Streamed"
					if meta.Audit.TotalCompressed > 0 && meta.Audit.TotalUncompressed > 0 {
						pct := (1.0 - float64(meta.Audit.TotalCompressed)/float64(meta.Audit.TotalUncompressed)) * 100.0
						savedRatio = fmt.Sprintf("%s (%.1f%% saved)", explorer.FormatSize(meta.Audit.TotalCompressed), max(pct, 0))
					}
					renderSquareMetricBox(
						"COMPRESSED FOOTPRINT",
						savedRatio,
						fmt.Sprintf("Layer %d · %s", len(stackNames), codecSummary),
						s.Hex("#10b981"),
					)
				})

				renderSquareSectionCard(
					"Directory Footprint",
					"Top-level folders by uncompressed bytes",
					icons.Folder,
					nil,
					func() {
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
								CenterTitle: explorer.FormatSize(meta.Audit.TotalUncompressed),
								CenterSub:   "Total",
								FormatValue: func(v float64) string { return explorer.FormatSize(int64(v)) },
							})
						}
					},
					s.Grow(1), s.Basis(0),
				)

				renderSquareSectionCard(
					"File Type Distribution",
					"Top extensions by uncompressed bytes",
					icons.Cpu,
					nil,
					func() {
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
					},
					s.Grow(1), s.Basis(0),
				)
			})
		})

		// Lower section: Virtualized Largest Files & Compression Ratio Ranking Table
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Radius(0),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text("LARGEST FILES & CODEC EFFICIENCY RANKING").
					Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				ui.Text(func() string {
					return fmt.Sprintf("Top %d files", len(largestMemo.Get()))
				}).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
			})

			// Table Column Headers
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(26),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text("PATH").Style(s.Grow(1), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				ui.Text("RAW SIZE").Style(s.Width(86), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				ui.Text("PACKED").Style(s.Width(86), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				ui.Text("SAVED").Style(s.Width(64), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				ui.Text("CODEC").Style(s.Width(90), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				ui.Text("ACTION").Style(s.Width(104), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			})

			ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.List(
					largestMemo.Get,
					func(r engine.EntryRow) string { return "largest:" + r.Key },
					func(r engine.EntryRow, _ ui.ListRow) {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Height(28),
							s.Padding(0, 10),
							s.Gap(8),
							s.Align(s.Center),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
						).Children(func() {
							ui.Text(r.FullPath).Style(
								s.Grow(1), s.MinWidth(0), s.Font("monospace"), s.FontSize(11),
								s.TextColor(s.Palette.Text), s.SingleLine(true),
							)
							ui.Text(explorer.FormatSize(max(r.RawSize, 0))).Style(
								s.Width(86), s.Shrink(0), s.TextAlign(s.End),
								s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text),
							)
							compTxt := "-"
							savedTxt := "-"
							if r.CompSize >= 0 {
								compTxt = explorer.FormatSize(r.CompSize)
								if r.RawSize > 0 {
									savedTxt = fmt.Sprintf("%.0f%%", r.RatioPct)
								}
							}
							ui.Text(compTxt).Style(
								s.Width(86), s.Shrink(0), s.TextAlign(s.End),
								s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted),
							)
							ui.Text(savedTxt).Style(
								s.Width(64), s.Shrink(0), s.TextAlign(s.End),
								s.Font("monospace"), s.FontSize(11), s.TextColor(s.Hex("#10b981")),
							)
							ui.Text(r.Method).Style(
								s.Width(90), s.Shrink(0), s.FontSize(10.5),
								s.TextColor(s.Palette.TextMuted), s.SingleLine(true),
							)
							ui.Row().Style(s.Width(104), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
								renderSquareHeaderBtn("Locate", nil, "Jump to folder in Browser", func() {
									parent := path.Dir(r.FullPath)
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.CurrentDir.Set(parent)
									wb.ExpandAncestorsOf(parent)
									wb.SelectedRow.Set(r.Key)
								})
								renderSquareHeaderBtn("Inspect", nil, "Open in Preview Inspector", func() {
									wb.SelectEntryByPath(r.FullPath)
								})
							})
						})
					},
				).RowHeight(28).Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		})
	})
}

// renderAuditView renders the YAML Malware Detection Engine (PackVector / Sigma / Nuclei compatible),
// Multi-Core In-Memory Payload & SHA-256 Stream Scanner, and Zero-I/O Legacy Charset Healer.
func (wb *Workbench) renderAuditView() {
	ui.ScrollView().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(10, 12),
	).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
			// 1. Pre-flight + YAML Threat Posture Banner & Findings Table
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				_ = wb.RulesEpoch.Get()
				meta, _, _, ok := wb.Session.ActiveLayerMeta()
				if !ok {
					feedback.Alert(
						"YAML Malware & Archive Security Engine Ready",
						"Built-in YAML rules (plus Sigma & Nuclei file rule compatibility) are active. Open or drop an archive to scan, or import custom .yaml rule packs below.",
						feedback.ToneAccent,
						nil,
					)
					return
				}
				rep := meta.Audit
				tone := feedback.ToneSuccess
				title := "Security & YAML Malware Gate: CLEAN"
				msg := fmt.Sprintf(
					"0 traversals, 0 escaping links, 0 bomb violations, 0 YAML rule hits across %d entries. Extraction remains confined inside os.OpenRoot.",
					rep.TotalEntries,
				)
				if rep.Level == security.RiskBlocked {
					tone = feedback.ToneDanger
					title = "Security & YAML Malware Gate: HIGH-RISK THREATS DETECTED"
					msg = fmt.Sprintf(
						"Intercepted %d YAML malware rule hit(s), %d ZipSlip traversal(s), and %d escaping link(s).",
						rep.RuleHitCount, rep.TraversalCount, rep.LinkEscapeCount,
					)
				} else if rep.Level == security.RiskWarning {
					tone = feedback.ToneWarning
					title = "Security & YAML Malware Gate: WARNING"
					msg = fmt.Sprintf(
						"Flagged %d YAML rule warning(s), %d high-ratio bomb suspect(s) (peak %.1fx), and %d setuid/setgid entries.",
						rep.RuleHitCount, rep.BombSuspectCount, rep.MaxRatio, rep.SetuidModeCount,
					)
				}
				feedback.Alert(title, msg, tone, nil)

				if len(rep.Issues) > 0 {
					renderSquareSectionCard(
						fmt.Sprintf("Detected Threat & Malware Findings (%d)", len(rep.Issues)),
						"Static archive pre-flight and YAML detection rule matches",
						icons.Shield,
						nil,
						func() {
							ui.Column().Style(
								s.Width(s.Fill),
								s.MaxHeight(190),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Overflow(s.Scroll),
							).Children(func() {
								for _, iss := range rep.Issues {
									item := iss
									sevTone := badge.ToneWarning
									if item.Severity == security.RiskBlocked {
										sevTone = badge.ToneDanger
									}
									ui.Row().Style(
										s.Width(s.Fill), s.Padding(6, 10), s.Gap(8), s.Align(s.Center),
										s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
									).Children(func() {
										badge.Status(string(item.Severity), sevTone)
										if item.RuleID != "" {
											badge.Pill(item.RuleID, badge.ToneAccent)
										}
										ui.Text(item.Path).Style(
											s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold),
											s.TextColor(s.Palette.Text), s.SingleLine(true), s.Width(210), s.Shrink(0),
										)
										ui.Text(item.Kind+" — "+item.Detail).Style(
											s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0),
										)
									})
								}
							})
						},
						s.Width(s.Fill),
					)
				}
			})

			// 2. YAML Malware Detection Engine (PackVector / Sigma / Nuclei File Rules)
			renderSquareSectionCard(
				"YAML Malware & Threat Rule Engine",
				"Compatible with PackVector YAML, Sigma detection rules, and Nuclei file templates (drop .yaml anywhere to import)",
				icons.Shield,
				func() {
					ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
						ui.Dynamic(func() {
							_ = wb.RulesEpoch.Get()
							rules := wb.Session.RuleEngine().RulesSnapshot()
							open := wb.ShowRuleCatalog.Get()
							lbl := fmt.Sprintf("Rules (%d)", len(rules))
							if open {
								lbl = fmt.Sprintf("Hide Rules (%d)", len(rules))
							}
							renderSquareToolbarButton(lbl, "Inspect or toggle individual YAML rules", nil, false, func() {
								wb.ShowRuleCatalog.Update(func(v bool) bool { return !v })
							})
						})
						renderSquareToolbarButton("Reset Built-in", "Restore default embedded YAML rule pack", nil, false, func() {
							_ = wb.Session.RuleEngine().ResetToBuiltin()
							wb.Session.RescanMetadataRules()
							wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
							wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
						})
						renderSquareToolbarButton("Import YAML Rules...", "Choose .yaml / .yml rule file via native file picker", icons.FilePlus, true, func() {
							wb.TriggerNativeImportYAMLRules()
						})
					})
				},
				func() {
					ui.Dynamic(func() {
						_ = wb.RulesEpoch.Get()
						rules := wb.Session.RuleEngine().RulesSnapshot()

						// Group categories for 1-click toggle chips
						type catStat struct {
							name    string
							total   int
							enabled int
						}
						var cats []catStat
						catIdx := make(map[string]int)
						for _, r := range rules {
							idx, ok := catIdx[r.Category]
							if !ok {
								idx = len(cats)
								catIdx[r.Category] = idx
								cats = append(cats, catStat{name: r.Category})
							}
							cats[idx].total++
							if r.Enabled {
								cats[idx].enabled++
							}
						}

						ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
							ui.Text("CATEGORIES:").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							for _, cs := range cats {
								cCopy := cs
								allOn := cCopy.enabled == cCopy.total && cCopy.total > 0
								chipLabel := fmt.Sprintf("%s (%d/%d)", cCopy.name, cCopy.enabled, cCopy.total)
								renderSquareToolbarButton(chipLabel, "Toggle category "+cCopy.name, nil, allOn, func() {
									wb.Session.RuleEngine().SetCategoryEnabled(cCopy.name, !allOn)
									wb.Session.RescanMetadataRules()
									wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
									wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
								})
							}
						})

						if wb.ShowRuleCatalog.Get() {
							ui.Column().Style(
								s.Width(s.Fill),
								s.MaxHeight(210),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Overflow(s.Scroll),
							).Children(func() {
								for _, rule := range rules {
									rc := rule
									ui.Row().Style(
										s.Width(s.Fill), s.Padding(6, 10), s.Gap(8), s.Align(s.Center),
										s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
									).Children(func() {
										renderSquareCheck(rc.Enabled, "Enable rule "+rc.ID, func() {
											wb.Session.RuleEngine().SetRuleEnabled(rc.ID, !rc.Enabled)
											wb.Session.RescanMetadataRules()
											wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
											wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
										})
										ui.Text(rc.ID).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.Width(106), s.Shrink(0), s.SingleLine(true))
										badge.Pill(strings.ToUpper(string(rc.Format)), badge.ToneNeutral)
										sevTone := badge.ToneWarning
										if rc.Severity == security.RiskBlocked {
											sevTone = badge.ToneDanger
										}
										badge.Status(string(rc.Severity), sevTone)
										ui.Text(rc.Name).Style(s.FontSize(11), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.Width(230), s.Shrink(0), s.SingleLine(true))
										ui.Text(rc.Description).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
									})
								}
							})
						}
					})
				},
				s.Width(s.Fill),
			)

			// 3. Multi-Core Streaming Payload Malware & SHA-256 Integrity Scanner
			renderSquareSectionCard(
				"Multi-Core Stream Malware & SHA-256 Audit",
				"Single-pass parallel decompression in memory verifying CRC-32, SHA-256, Shannon entropy, and YAML payload signatures",
				icons.Cpu,
				func() {
					ui.Dynamic(func() {
						running := wb.AuditRunning.Get()
						lbl := "Run Stream Malware & Hash Audit"
						if running {
							lbl = "Scanning..."
						}
						renderSquareToolbarButton(lbl, "Execute multi-core in-memory payload malware & hash scan", icons.Shield, !running, func() {
							if wb.AuditRunning.Peek() {
								return
							}
							wb.startDeepSecurityAuditAsync()
						})
					})
				},
				func() {
					ui.Show(wb.AuditRunning.Get, func() {
						ui.Dynamic(func() {
							feedback.Progress(wb.AuditProgressPct.Get(), feedback.ToneAccent, wb.AuditProgressText.Get())
						})
					})

					ui.Dynamic(func() {
						rows := wb.HashRows.Get()
						if len(rows) == 0 {
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(14), s.Justify(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text("Click 'Run Stream Malware & Hash Audit' to stream-scan payloads and compute SHA-256 across all CPU cores.").
									Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							})
							return
						}

						ui.Column().Style(
							s.Width(s.Fill),
							s.Height(min(float32(len(rows)*28+28), 252)),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Overflow(s.Clip),
						).Children(func() {
							ui.Row().Style(
								s.Width(s.Fill), s.Height(26), s.Padding(0, 10), s.Gap(8), s.Align(s.Center),
								s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border), s.Shrink(0),
							).Children(func() {
								ui.Text("STATUS").Style(s.Width(96), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text("YAML RULE").Style(s.Width(106), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text("ENTROPY").Style(s.Width(62), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text("ENTRY PATH").Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text("CRC-32").Style(s.Width(76), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text("SHA-256").Style(s.Width(240), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							})

							ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
								ui.List(
									wb.HashRows.Get,
									func(r security.HashAuditRow) string { return fmt.Sprintf("hash:%d:%s", r.EntryID, r.Path) },
									func(r security.HashAuditRow, _ ui.ListRow) {
										ui.Row().Style(
											s.Width(s.Fill), s.Height(28), s.Padding(0, 10), s.Gap(8), s.Align(s.Center),
											s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
										).Children(func() {
											tone := badge.ToneSuccess
											if r.Status != "OK" {
												tone = badge.ToneDanger
											}
											ui.Row().Style(s.Width(96), s.Shrink(0)).Children(func() {
												badge.Status(r.Status, tone)
											})
											ruleCol := s.Palette.TextMuted
											if r.MatchedRule != "-" && r.MatchedRule != "" {
												ruleCol = s.Palette.Danger
											}
											ui.Text(r.MatchedRule).Style(s.Width(106), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(ruleCol), s.SingleLine(true))
											ui.Text(fmt.Sprintf("%.2f", r.Entropy)).Style(s.Width(62), s.Shrink(0), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
											ui.Text(r.Path).Style(s.Grow(1), s.MinWidth(0), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
											ui.Text(r.ActualCRC).Style(s.Width(76), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
											ui.Text(r.SHA256).Style(s.Width(240), s.Shrink(0), s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										})
									},
								).RowHeight(28).Style(s.Width(s.Fill), s.Height(s.Fill))
							})
						})
					})
				},
				s.Width(s.Fill),
			)

			// 4. Zero-I/O Legacy Filename Charset Healer
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				if !wb.Session.HasActive() {
					return
				}
				renderSquareSectionCard(
					"Zero-I/O Legacy Filename Charset Healer",
					"Live-preview and repair GB18030 / Shift-JIS / Big5 / EUC-KR / CP437 filenames in memory",
					icons.Globe,
					func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
							var encOpts []input.SelectOption
							for _, name := range charset.SupportedEncodings() {
								encOpts = append(encOpts, input.SelectOption{Key: name, Label: name})
							}
							input.Select(encOpts, wb.CharsetChoice, input.SelectOptions{Width: 136, Height: 26})
							renderSquareToolbarButton("Apply Charset", "Re-decode archive filenames in memory", nil, true, func() {
								chosen := wb.CharsetChoice.Peek()
								if wb.MainWin == nil {
									resolved, changed := wb.Session.SetCharset(chosen)
									wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
									wb.ToastMgr.Push(
										"Filename Charset Applied",
										fmt.Sprintf("Decoded headers as %s (%d paths updated, 0 disk I/O)", resolved, changed),
										feedback.ToneSuccess,
									)
									return
								}
								_, seq := wb.beginLoadOperation("Applying Charset "+chosen, "Transcoding filenames & rebuilding VFS directory index...")
								go func() {
									resolved, changed := wb.Session.SetCharset(chosen)
									if !wb.finishLoadOperation(seq) {
										return
									}
									wb.postUI(func() {
										wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
										wb.ToastMgr.Push(
											"Filename Charset Applied",
											fmt.Sprintf("Decoded headers as %s (%d paths updated, 0 disk I/O)", resolved, changed),
											feedback.ToneSuccess,
										)
									})
								}()
							})
						})
					},
					func() {
						ui.Dynamic(func() {
							_ = wb.ArchiveEpoch.Get()
							targetEnc := wb.CharsetChoice.Get()
							beforeTxt, afterTxt, resolved, ok := wb.Session.PreviewCharsetDiff(targetEnc, 20)
							if !ok {
								return
							}
							inspector.DiffViewer(beforeTxt, afterTxt, inspector.DiffOptions{
								Title:     fmt.Sprintf("Current Decoded Paths vs %s Preview", resolved),
								SplitView: true,
								MaxHeight: 150,
							})
						})
					},
					s.Width(s.Fill),
				)
			})
		})
	})
}

func (wb *Workbench) startDeepSecurityAuditAsync() {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push("No Archive Mounted", "Open or drop an archive first", feedback.ToneWarning)
		return
	}
	// Run synchronously when invoked from headless ui.NewTester (where UICtx is active without OS event pump)
	if wb.MainWin == nil {
		res, err := wb.Session.RunDeepSecurityAudit(context.Background(), 500, nil)
		wb.HashRows.Set(res.Rows)
		wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
		if err != nil {
			wb.ToastMgr.Push("Deep Audit Error", err.Error(), feedback.ToneDanger)
		}
		return
	}

	wb.AuditRunning.Set(true)
	wb.AuditProgressPct.Set(0)
	wb.AuditProgressText.Set("Initializing multi-core stream scanner...")

	go func() {
		res, err := wb.Session.RunDeepSecurityAudit(context.Background(), 2000, func(done, total int) {
			if total <= 0 {
				return
			}
			// Throttle UI progress updates on large archives
			if done == total || done%16 == 0 {
				pct := float32(done) / float32(total) * 100.0
				wb.postUI(func() {
					wb.AuditProgressPct.Set(pct)
					wb.AuditProgressText.Set(fmt.Sprintf("Scanned %d / %d file streams", done, total))
				})
			}
		})
		wb.postUI(func() {
			wb.AuditRunning.Set(false)
			wb.HashRows.Set(res.Rows)
			wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
			if err != nil {
				wb.ToastMgr.Push("Stream Audit Error", err.Error(), feedback.ToneDanger)
				return
			}
			tone := feedback.ToneSuccess
			msg := fmt.Sprintf("Verified %d file streams across CPU cores (0 malware rule hits)", len(res.Rows))
			if len(res.Issues) > 0 {
				tone = feedback.ToneDanger
				msg = fmt.Sprintf("Detected %d YAML malware signature hit(s) across %d streams!", len(res.Issues), len(res.Rows))
			}
			wb.ToastMgr.Push("Deep Malware & Hash Audit Complete", msg, tone)
		})
	}()
}
