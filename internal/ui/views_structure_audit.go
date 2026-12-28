// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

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

// renderStructureView renders high-density Space, Extension, Codec, and Largest-Files analytics (without topology graph).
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
				ui.Text("ACTION").Style(s.Width(134), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			})

			ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.List(
					largestMemo.Get,
					func(r engine.EntryRow) string { return "largest:" + r.Key },
					func(r engine.EntryRow, _ ui.ListRow) {
						ui.Row().
							PopoverMenu(func(m *ui.Menu) {
								applySquareMenuTheme(m)
								m.Item("Locate in Browser").OnClick(func() {
									parent := path.Dir(r.FullPath)
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(r.Key)
								})
								m.Item("Preview File").OnClick(func() {
									wb.SelectEntryByPath(r.FullPath)
								})
								m.Item("Audit Only This File").OnClick(func() {
									wb.TriggerAuditScope(r.FullPath, true)
								})
								m.Separator()
								m.Item("Copy Entry Path").OnClick(func() {
									wb.CopyTextToClipboard("Path", r.FullPath)
								})
							}).
							Style(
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
							ui.Row().Style(s.Width(134), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
								renderSquareHeaderBtn("Locate", nil, "Jump to folder in Browser", func() {
									parent := path.Dir(r.FullPath)
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(r.Key)
								})
								renderSquareHeaderBtn("Audit", nil, "Audit only this file", func() {
									wb.TriggerAuditScope(r.FullPath, true)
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

// renderAuditView renders a 100% bounded, virtualized YAML Malware & Security Audit studio.
// CRITICAL DESIGN INVARIANT: NO outer ui.ScrollView() and NO unbounded for-loops over Issues, HashRows, or Rules!
// Every dataset renders inside a bounded flex viewport via ui.List(..., RowHeight(...)) so opening Audit,
// floating the Audit panel, or restoring/docking it back mounts only ~20 visible rows (< 0.4 ms) even on 100,000+ findings!
func (wb *Workbench) renderAuditView() {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(8, 10),
		s.Gap(8),
		s.Overflow(s.Clip),
	).Children(func() {
		// 1. Compact Posture Banner + Scoped Audit Target Strip + Primary Deep Scan Action
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			_ = wb.RulesEpoch.Get()
			scope := wb.AuditScope.Get()
			meta, _, _, ok := wb.Session.ActiveLayerMeta()

			borderCol := s.Palette.Accent
			badgeTone := badge.ToneAccent
			statusLabel := "READY"
			headline := "YAML Malware & Threat Engine Ready (PackVector / Sigma / Nuclei compatible)"

			if ok {
				totalIss, highIss, warnIss, targetFiles := wb.Session.ScopedAuditCounts(scope)
				scopeName := "Entire Archive"
				if scope != "" {
					scopeName = scope
				}
				switch {
				case highIss > 0:
					borderCol = s.Palette.Danger
					badgeTone = badge.ToneDanger
					statusLabel = "HIGH RISK"
					headline = fmt.Sprintf("%s: %d high-risk threat(s) & %d warning(s) across %d regular file(s)",
						scopeName, highIss, warnIss, targetFiles)
				case totalIss > 0:
					borderCol = s.Palette.Warning
					badgeTone = badge.ToneWarning
					statusLabel = "WARNING"
					headline = fmt.Sprintf("%s: %d warning finding(s) across %d regular file(s) (peak ratio %.1fx)",
						scopeName, warnIss, targetFiles, meta.Audit.MaxRatio)
				default:
					borderCol = s.Hex("#10b981")
					badgeTone = badge.ToneSuccess
					statusLabel = "CLEAN"
					headline = fmt.Sprintf("%s: 0 static/YAML threats across %d regular file(s) (%d total entries)",
						scopeName, targetFiles, meta.TotalEntries)
				}
			}

			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(8, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Radius(0),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1, 1, 1, 3),
				s.BorderColor(borderCol),
				s.Shrink(0),
			).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Grow(1), s.MinWidth(0), s.Overflow(s.Clip)).Children(func() {
					badge.Status(statusLabel, badgeTone)
					ui.Text(headline).Style(
						s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
						s.SingleLine(true), s.Grow(1), s.MinWidth(0),
					)
				})

				// Scope Quick Controls + Primary Deep Scan Button
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
					if scope != "" {
						badge.Pill("Scope: "+path.Base(scope), badge.ToneAccent)
						renderSquareToolbarButton("All Archive", "Reset scope to entire archive", icons.Close, false, func() {
							wb.AuditScope.Set("")
						})
					} else if curDir := wb.CurrentDir.Get(); curDir != "" && ok {
						renderSquareToolbarButton("Scope: "+path.Base(curDir)+"/", "Restrict audit to current Browser folder "+curDir, icons.Folder, false, func() {
							wb.AuditScope.Set(curDir)
						})
					}

					if wb.AuditRunning.Get() {
						renderSquareToolbarButton("Cancel Scan", "Stop active stream malware scan", icons.Close, false, func() {
							wb.CancelActiveAudit()
						})
					} else {
						renderSquareToolbarButton("Run Stream Malware & Hash Audit", "Execute multi-core in-memory payload malware, SHA-256 & entropy scan", icons.Shield, true, func() {
							wb.AuditTab.Set("streams")
							wb.startScopedSecurityAuditAsync(wb.AuditScope.Peek())
						})
					}
				})
			})
		})

		// 2. Non-Blocking Live Progress Bar during Stream Malware & Hash Audit
		ui.Show(wb.AuditRunning.Get, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(6, 10),
				s.Radius(0),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Accent),
				s.Shrink(0),
			).Children(func() {
				ui.Dynamic(func() {
					feedback.Progress(wb.AuditProgressPct.Get(), feedback.ToneAccent, wb.AuditProgressText.Get())
				})
			})
		})

		// 3. Sub-Tab Switcher Bar (Threat Findings | Stream Hash & Entropy | YAML Rules CRUD | Charset Healer)
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(32),
			s.Shrink(0),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				_ = wb.RulesEpoch.Get()
				scope := wb.AuditScope.Get()
				issCount, _, _, _ := wb.Session.ScopedAuditCounts(scope)
				streamCount := len(wb.HashRows.Get())
				rules := wb.Session.RuleEngine().RulesSnapshot()
				enRules := 0
				for i := range rules {
					if rules[i].Enabled {
						enRules++
					}
				}

				renderSquareSegmented([]input.SegmentOption{
					{Key: "findings", Label: fmt.Sprintf("Threat Findings (%d)", issCount)},
					{Key: "streams", Label: fmt.Sprintf("Stream Hash & Entropy (%d)", streamCount)},
					{Key: "rules", Label: fmt.Sprintf("YAML Rules CRUD (%d/%d)", enRules, len(rules))},
					{Key: "charset", Label: "Charset Healer"},
				}, wb.AuditTab, func(tab string) {
					if tab == "charset" {
						wb.RefreshCharsetPreviewAsync()
					}
				})
			})

			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
				renderSquareToolbarButton("New Rule", "Create a new YAML malware detection rule", icons.Plus, false, func() {
					wb.AuditTab.Set("rules")
					wb.OpenNewRuleModal()
				})
				renderSquareToolbarButton("Import YAML...", "Import PackVector, Sigma, or Nuclei .yaml rules", icons.FilePlus, false, func() {
					wb.TriggerNativeImportYAMLRules()
				})
				renderSquareToolbarButton("Export YAML...", "Export active rule catalog to .yaml file", icons.Save, false, func() {
					wb.TriggerExportYAMLRules()
				})
			})
		})

		// 4. Bounded Virtualized Tab Body (Grow(1), Height(0), MinHeight(0))
		ui.Box().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.DynamicOn(wb.AuditTab.Get, func(tab string) {
				switch tab {
				case "streams":
					wb.renderVirtualizedStreamHashTab()
				case "rules":
					wb.renderVirtualizedYAMLRulesCRUDTab()
				case "charset":
					wb.renderAsyncCharsetHealerTab()
				default:
					wb.renderVirtualizedFindingsTab()
				}
			})
		})
	})
}

func (wb *Workbench) renderVirtualizedFindingsTab() {
	findingsMemo := ui.NewMemoFunc(func() []security.ThreatIssue {
		_ = wb.ArchiveEpoch.Get()
		_ = wb.RulesEpoch.Get()
		return wb.Session.AuditIssues(
			wb.AuditScope.Get(),
			wb.AuditSeverityFilter.Get(),
			wb.AuditSearchQuery.Get(),
		)
	}, slices.Equal)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Overflow(s.Clip),
	).Children(func() {
		// Filter & Search Toolbar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(34),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Gap(8),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
				renderSquareSegmented([]input.SegmentOption{
					{Key: "ALL", Label: "All Findings"},
					{Key: string(security.RiskBlocked), Label: "High Risk"},
					{Key: string(security.RiskWarning), Label: "Warnings"},
				}, wb.AuditSeverityFilter, nil)

				ui.Dynamic(func() {
					scope := wb.AuditScope.Get()
					if scope != "" {
						ui.Text("Scoped to: "+scope).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
				})
			})

			ui.Box().Style(s.Width(240), s.Shrink(0)).Children(func() {
				input.Search(wb.AuditSearchQuery, input.SearchOptions{
					Placeholder:  func() string { return "Filter path, rule ID, or detail..." },
					ClearTooltip: "Clear finding filter",
					SearchIcon:   icons.Search,
					ClearIcon:    icons.Close,
				})
			})
		})

		// Sticky Column Header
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
			ui.Text("SEVERITY").Style(s.Width(82), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("RULE ID").Style(s.Width(116), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("ENTRY PATH").Style(s.Width(250), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("DETECTION DETAIL").Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("ACTIONS").Style(s.Width(124), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		// Virtualized O(visible) Findings Viewport
		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				items := findingsMemo.Get()
				if len(items) == 0 {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
						ui.Icon(icons.Shield).Style(s.Width(24), s.Height(24), s.TextColor(s.Hex("#10b981")))
						if !wb.Session.HasActive() {
							ui.Text("Open or drop an archive to inspect static and YAML threat findings.").
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						} else {
							ui.Text("0 matching threat findings in the selected scope. Click 'Run Stream Malware & Hash Audit' above for deep payload inspection.").
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						}
					})
					return
				}

				ui.List(
					findingsMemo.Get,
					func(iss security.ThreatIssue) string {
						return fmt.Sprintf("iss:%d:%s:%s", iss.EntryID, iss.RuleID, iss.Path)
					},
					func(iss security.ThreatIssue, _ ui.ListRow) {
						sevTone := badge.ToneWarning
						if iss.Severity == security.RiskBlocked {
							sevTone = badge.ToneDanger
						}
						ui.Row().
							PopoverMenu(func(m *ui.Menu) {
								applySquareMenuTheme(m)
								m.Item("Locate File in Browser").OnClick(func() {
									parent := path.Dir(strings.Trim(iss.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", iss.EntryID))
								})
								m.Item("Inspect File in Preview").OnClick(func() {
									wb.SelectEntryByPath(iss.Path)
								})
								m.Item("Audit Only This File").OnClick(func() {
									wb.TriggerAuditScope(iss.Path, true)
								})
								if iss.RuleID != "" && !strings.HasPrefix(iss.RuleID, "PV-CORE-") {
									m.Separator()
									m.Item("Edit YAML Rule " + iss.RuleID + "...").OnClick(func() {
										wb.OpenEditRuleModal(iss.RuleID, false)
									})
									m.Item("Disable Rule " + iss.RuleID).OnClick(func() {
										wb.Session.RuleEngine().SetRuleEnabled(iss.RuleID, false)
										wb.rescanMetadataRulesAsync("Disabled rule " + iss.RuleID)
									})
								}
								m.Separator()
								m.Item("Copy Entry Path").OnClick(func() {
									wb.CopyTextToClipboard("Path", iss.Path)
								})
								m.Item("Copy Finding Detail").OnClick(func() {
									wb.CopyTextToClipboard("Finding", fmt.Sprintf("[%s] %s: %s — %s", iss.RuleID, iss.Path, iss.Kind, iss.Detail))
								})
							}).
							Style(
								s.Width(s.Fill),
								s.Height(30),
								s.Padding(0, 10),
								s.Gap(8),
								s.Align(s.Center),
								s.BorderWidth(0, 0, 1, 0),
								s.BorderColor(s.Palette.Border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
							).Children(func() {
							ui.Row().Style(s.Width(82), s.Shrink(0)).Children(func() {
								badge.Status(string(iss.Severity), sevTone)
							})
							ui.Row().Style(s.Width(116), s.Shrink(0), s.Overflow(s.Clip)).Children(func() {
								if iss.RuleID != "" {
									badge.Pill(iss.RuleID, badge.ToneAccent)
								}
							})
							ui.Text(iss.Path).Style(
								s.Width(250), s.Shrink(0), s.Font("monospace"), s.FontSize(11),
								s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true),
							)
							ui.Text(iss.Kind+" — "+iss.Detail).Style(
								s.Grow(1), s.MinWidth(0), s.FontSize(10.5),
								s.TextColor(s.Palette.TextMuted), s.SingleLine(true),
							)
							ui.Row().Style(s.Width(124), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
								renderSquareHeaderBtn("Locate", nil, "Jump to file in Browser", func() {
									parent := path.Dir(strings.Trim(iss.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", iss.EntryID))
								})
								renderSquareHeaderBtn("Inspect", nil, "Open file in Preview Inspector", func() {
									wb.SelectEntryByPath(iss.Path)
								})
							})
						})
					},
				).RowHeight(30).Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		})
	})
}

func (wb *Workbench) renderVirtualizedStreamHashTab() {
	filteredHashesMemo := ui.NewMemoFunc(func() []security.HashAuditRow {
		rows := wb.HashRows.Get()
		q := strings.ToLower(strings.TrimSpace(wb.AuditSearchQuery.Get()))
		if q == "" {
			return rows
		}
		out := make([]security.HashAuditRow, 0, min(len(rows), 128))
		for i := range rows {
			r := &rows[i]
			if strings.Contains(strings.ToLower(r.Path), q) ||
				strings.Contains(strings.ToLower(r.MatchedRule), q) ||
				strings.Contains(strings.ToLower(r.SHA256), q) ||
				strings.Contains(strings.ToLower(r.Status), q) {
				out = append(out, *r)
			}
		}
		return out
	}, slices.Equal)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Overflow(s.Clip),
	).Children(func() {
		// Filter Bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(34),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Gap(8),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text(func() string {
				scope := wb.AuditScope.Get()
				if scope == "" {
					return "Multi-Core Stream Payload Scan (CRC-32 · SHA-256 · Shannon Entropy · YAML Payload Signatures)"
				}
				return "Scoped Stream Payload Scan: " + scope
			}).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))

			ui.Box().Style(s.Width(240), s.Shrink(0)).Children(func() {
				input.Search(wb.AuditSearchQuery, input.SearchOptions{
					Placeholder:  func() string { return "Filter path, SHA-256, or rule..." },
					ClearTooltip: "Clear filter",
					SearchIcon:   icons.Search,
					ClearIcon:    icons.Close,
				})
			})
		})

		// Column Headers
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
			ui.Text("STATUS").Style(s.Width(96), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("YAML RULE").Style(s.Width(108), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("ENTROPY").Style(s.Width(62), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("ENTRY PATH").Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("CRC-32").Style(s.Width(76), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("SHA-256").Style(s.Width(236), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				rows := filteredHashesMemo.Get()
				if len(rows) == 0 {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
						ui.Icon(icons.Cpu).Style(s.Width(24), s.Height(24), s.TextColor(s.Palette.Accent))
						ui.Text("Click 'Run Stream Malware & Hash Audit' above (or right-click any file/folder in Browser -> Audit) to verify streams.").
							Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					})
					return
				}

				ui.List(
					filteredHashesMemo.Get,
					func(r security.HashAuditRow) string { return fmt.Sprintf("hash:%d:%s", r.EntryID, r.Path) },
					func(r security.HashAuditRow, _ ui.ListRow) {
						ui.Row().
							PopoverMenu(func(m *ui.Menu) {
								applySquareMenuTheme(m)
								m.Item("Copy SHA-256").OnClick(func() {
									wb.CopyTextToClipboard("SHA-256", r.SHA256)
								})
								m.Item("Copy CRC-32").OnClick(func() {
									wb.CopyTextToClipboard("CRC-32", r.ActualCRC)
								})
								m.Item("Copy Entry Path").OnClick(func() {
									wb.CopyTextToClipboard("Path", r.Path)
								})
								m.Separator()
								m.Item("Inspect File in Preview").OnClick(func() {
									wb.SelectEntryByPath(r.Path)
								})
								m.Item("Locate in Browser").OnClick(func() {
									parent := path.Dir(strings.Trim(r.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", r.EntryID))
								})
							}).
							Style(
								s.Width(s.Fill),
								s.Height(28),
								s.Padding(0, 10),
								s.Gap(8),
								s.Align(s.Center),
								s.BorderWidth(0, 0, 1, 0),
								s.BorderColor(s.Palette.Border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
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
							ui.Text(r.MatchedRule).Style(s.Width(108), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(ruleCol), s.SingleLine(true))
							ui.Text(fmt.Sprintf("%.2f", r.Entropy)).Style(s.Width(62), s.Shrink(0), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							ui.Text(r.Path).Style(s.Grow(1), s.MinWidth(0), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
							ui.Text(r.ActualCRC).Style(s.Width(76), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							ui.Text(r.SHA256).Style(s.Width(236), s.Shrink(0), s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						})
					},
				).RowHeight(28).Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		})
	})
}

func (wb *Workbench) renderVirtualizedYAMLRulesCRUDTab() {
	rulesMemo := ui.NewMemoFunc(func() []security.CompiledRule {
		_ = wb.RulesEpoch.Get()
		all := wb.Session.RuleEngine().RulesSnapshot()
		catFilter := strings.ToLower(strings.TrimSpace(wb.RuleCategoryFilter.Get()))
		q := strings.ToLower(strings.TrimSpace(wb.RuleSearchQuery.Get()))
		if catFilter == "" && q == "" {
			return all
		}
		out := make([]security.CompiledRule, 0, len(all))
		for i := range all {
			r := &all[i]
			if catFilter != "" && !strings.EqualFold(r.Category, catFilter) {
				continue
			}
			if q != "" {
				if !strings.Contains(strings.ToLower(r.ID), q) &&
					!strings.Contains(strings.ToLower(r.Name), q) &&
					!strings.Contains(strings.ToLower(r.Category), q) &&
					!strings.Contains(strings.ToLower(r.Description), q) {
					continue
				}
			}
			out = append(out, *r)
		}
		return out
	}, nil)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Overflow(s.Clip),
	).Children(func() {
		// Category Chips + Search + Reset Toolbar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(36),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(5), s.Grow(1), s.MinWidth(0), s.Overflow(s.Clip)).Children(func() {
				ui.Dynamic(func() {
					_ = wb.RulesEpoch.Get()
					activeCat := wb.RuleCategoryFilter.Get()
					rules := wb.Session.RuleEngine().RulesSnapshot()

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

					renderSquareToolbarButton("All", "Show all categories", nil, activeCat == "", func() {
						wb.RuleCategoryFilter.Set("")
					})
					for _, cs := range cats {
						cCopy := cs
						lbl := fmt.Sprintf("%s (%d/%d)", cCopy.name, cCopy.enabled, cCopy.total)
						isSelected := strings.EqualFold(activeCat, cCopy.name)
						renderSquareToolbarButton(lbl, "Filter by "+cCopy.name+" (right-click to toggle category)", nil, isSelected, func() {
							if isSelected {
								wb.RuleCategoryFilter.Set("")
							} else {
								wb.RuleCategoryFilter.Set(cCopy.name)
							}
						})
					}
				})
			})

			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
				ui.Box().Style(s.Width(200)).Children(func() {
					input.Search(wb.RuleSearchQuery, input.SearchOptions{
						Placeholder:  func() string { return "Search rules..." },
						ClearTooltip: "Clear search",
						SearchIcon:   icons.Search,
						ClearIcon:    icons.Close,
					})
				})
				renderSquareToolbarButton("Reset Built-in", "Restore embedded YAML rule set", icons.Refresh, false, func() {
					_ = wb.Session.RuleEngine().ResetToBuiltin()
					wb.rescanMetadataRulesAsync("Restored built-in YAML rule pack")
				})
			})
		})

		// Rule Table Header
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
			ui.Text("ON").Style(s.Width(24), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("RULE ID").Style(s.Width(116), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("FORMAT / SCOPE").Style(s.Width(118), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("SEVERITY").Style(s.Width(84), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("NAME & DESCRIPTION").Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("CRUD ACTIONS").Style(s.Width(154), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		// Virtualized O(visible) YAML Rule Catalog
		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.List(
				rulesMemo.Get,
				func(r security.CompiledRule) string {
					return fmt.Sprintf("rule:%s:%t:%s:%s", r.ID, r.Enabled, r.Name, r.Severity)
				},
				func(rc security.CompiledRule, _ ui.ListRow) {
					sevTone := badge.ToneWarning
					if rc.Severity == security.RiskBlocked {
						sevTone = badge.ToneDanger
					}
					modeTag := "HEADER"
					if rc.NeedsPayload() {
						modeTag = "STREAM"
					}
					ui.Row().
						PopoverMenu(func(m *ui.Menu) {
							applySquareMenuTheme(m)
							toggleLbl := "Disable Rule"
							if !rc.Enabled {
								toggleLbl = "Enable Rule"
							}
							m.Item(toggleLbl).OnClick(func() {
								wb.Session.RuleEngine().SetRuleEnabled(rc.ID, !rc.Enabled)
								wb.rescanMetadataRulesAsync("")
							})
							m.Item("Edit Rule...").OnClick(func() {
								wb.OpenEditRuleModal(rc.ID, false)
							})
							m.Item("Duplicate Rule...").OnClick(func() {
								wb.OpenEditRuleModal(rc.ID, true)
							})
							m.Item("Toggle Entire Category (" + rc.Category + ")").OnClick(func() {
								wb.Session.RuleEngine().SetCategoryEnabled(rc.Category, !rc.Enabled)
								wb.rescanMetadataRulesAsync("Updated category " + rc.Category)
							})
							m.Separator()
							m.Item("Copy Rule ID").OnClick(func() {
								wb.CopyTextToClipboard("Rule ID", rc.ID)
							})
							m.Item("Delete Rule").Danger().OnClick(func() {
								wb.DeleteRuleByID(rc.ID)
							})
						}).
						Style(
							s.Width(s.Fill),
							s.Height(32),
							s.Padding(0, 10),
							s.Gap(8),
							s.Align(s.Center),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
						).Children(func() {
						ui.Row().Style(s.Width(24), s.Shrink(0)).Children(func() {
							renderSquareCheck(rc.Enabled, "Enable rule "+rc.ID, func() {
								wb.Session.RuleEngine().SetRuleEnabled(rc.ID, !rc.Enabled)
								wb.rescanMetadataRulesAsync("")
							})
						})
						ui.Text(rc.ID).Style(
							s.Width(116), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5),
							s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true),
						)
						ui.Row().Style(s.Width(118), s.Shrink(0), s.Gap(4), s.Align(s.Center)).Children(func() {
							badge.Pill(strings.ToUpper(string(rc.Format)), badge.ToneNeutral)
							badge.Pill(modeTag, badge.ToneAccent)
						})
						ui.Row().Style(s.Width(84), s.Shrink(0)).Children(func() {
							badge.Status(string(rc.Severity), sevTone)
						})
						ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Gap(6), s.Align(s.Center), s.Overflow(s.Clip)).Children(func() {
							ui.Text(rc.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Shrink(0))
							if rc.Description != "" {
								ui.Text("— "+rc.Description).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							}
						})
						ui.Row().Style(s.Width(154), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
							renderSquareHeaderBtn("Edit", icons.Edit, "Edit rule "+rc.ID, func() {
								wb.OpenEditRuleModal(rc.ID, false)
							})
							renderSquareHeaderBtn("Clone", icons.Clone, "Duplicate rule "+rc.ID, func() {
								wb.OpenEditRuleModal(rc.ID, true)
							})
							renderSquareHeaderBtn("", icons.Trash, "Delete rule "+rc.ID, func() {
								wb.DeleteRuleByID(rc.ID)
							})
						})
					})
				},
			).RowHeight(32).Style(s.Width(s.Fill), s.Height(s.Fill))
		})
	})
}

func (wb *Workbench) renderAsyncCharsetHealerTab() {
	renderSquareSectionCard(
		"Zero-I/O Legacy Filename Charset Healer",
		"Asynchronously preview and repair GB18030 / Shift-JIS / Big5 / EUC-KR / CP437 filenames in memory",
		icons.Globe,
		func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
				var encOpts []input.SelectOption
				for _, name := range charset.SupportedEncodings() {
					encOpts = append(encOpts, input.SelectOption{Key: name, Label: name})
				}
				input.Select(encOpts, wb.CharsetChoice, input.SelectOptions{
					Width:  146,
					Height: 26,
					OnChange: func(_ string) {
						wb.RefreshCharsetPreviewAsync()
					},
				})
				renderSquareToolbarButton("Apply Charset", "Re-decode archive filenames in memory", icons.Check, true, func() {
					chosen := wb.CharsetChoice.Peek()
					if wb.MainWin == nil {
						resolved, changed := wb.Session.SetCharset(chosen)
						wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
						wb.RefreshCharsetPreviewAsync()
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
							wb.RefreshCharsetPreviewAsync()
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
				if !wb.Session.HasActive() {
					ui.Text("Open an archive first to preview legacy filename encodings.").
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					return
				}
				beforeTxt := wb.CharsetDiffBefore.Get()
				afterTxt := wb.CharsetDiffAfter.Get()
				resolved := wb.CharsetDiffResolved.Get()
				if beforeTxt == "" && afterTxt == "" {
					wb.RefreshCharsetPreviewAsync()
					ui.Text("Computing encoding preview sample...").
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					return
				}
				inspector.DiffViewer(beforeTxt, afterTxt, inspector.DiffOptions{
					Title:     fmt.Sprintf("Current Decoded Paths vs %s Sample Preview", resolved),
					SplitView: true,
					MaxHeight: 280,
				})
			})
		},
		s.Width(s.Fill),
		s.Height(s.Fill),
	)
}

func (wb *Workbench) startScopedSecurityAuditAsync(scopePath string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push("No Archive Mounted", "Open or drop an archive first", feedback.ToneWarning)
		return
	}
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")
	wb.AuditScope.Set(cleanScope)

	maxEntries, _ := strconv.Atoi(wb.SettingDeepAuditLimit.Peek())

	// Run synchronously when invoked from headless ui.NewTester (where UICtx is active without OS event pump)
	if wb.MainWin == nil {
		capLim := maxEntries
		if capLim == 0 {
			capLim = 500
		}
		res, err := wb.Session.RunScopedSecurityAudit(context.Background(), cleanScope, capLim, nil)
		wb.HashRows.Set(res.Rows)
		wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
		if err != nil {
			wb.ToastMgr.Push("Deep Audit Error", err.Error(), feedback.ToneDanger)
		}
		return
	}

	wb.auditMu.Lock()
	if wb.auditCancel != nil {
		wb.auditCancel()
	}
	auditCtx, cancel := context.WithCancel(context.Background())
	wb.auditCancel = cancel
	wb.auditMu.Unlock()

	scopeDesc := "entire archive"
	if cleanScope != "" {
		scopeDesc = cleanScope
	}
	wb.AuditRunning.Set(true)
	wb.AuditProgressPct.Set(1)
	wb.AuditProgressText.Set("Initializing multi-core stream scanner for " + scopeDesc + " ...")

	var lastEmitNs atomic.Int64
	go func() {
		res, err := wb.Session.RunScopedSecurityAudit(auditCtx, cleanScope, maxEntries, func(done, total int) {
			if total <= 0 || auditCtx.Err() != nil {
				return
			}
			now := time.Now().UnixNano()
			prev := lastEmitNs.Load()
			// Time-based 35ms UI throttle guarantees the main UI thread never floods even on 200,000 tiny files!
			if done < total && now-prev < int64(35*time.Millisecond) {
				return
			}
			if !lastEmitNs.CompareAndSwap(prev, now) && done < total {
				return
			}
			pct := float32(done) / float32(total) * 100.0
			wb.postUI(func() {
				if !wb.AuditRunning.Peek() {
					return
				}
				wb.AuditProgressPct.Set(pct)
				wb.AuditProgressText.Set(fmt.Sprintf("Scanning %s: %d / %d file streams (%.0f%%)", scopeDesc, done, total, pct))
			})
		})
		cancel()
		wb.postUI(func() {
			wb.auditMu.Lock()
			wb.auditCancel = nil
			wb.auditMu.Unlock()
			wb.AuditRunning.Set(false)
			if errors.Is(err, context.Canceled) {
				wb.StatusText.Set("Security stream audit canceled")
				return
			}
			wb.HashRows.Set(res.Rows)
			wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
			if err != nil {
				wb.ToastMgr.Push("Stream Audit Error", err.Error(), feedback.ToneDanger)
				return
			}
			tone := feedback.ToneSuccess
			msg := fmt.Sprintf("Verified %d stream(s) in %s (0 payload malware hits)", len(res.Rows), scopeDesc)
			if len(res.Issues) > 0 {
				tone = feedback.ToneDanger
				msg = fmt.Sprintf("Detected %d YAML malware hit(s) across %d stream(s) in %s!", len(res.Issues), len(res.Rows), scopeDesc)
				wb.AuditTab.Set("findings")
			}
			wb.ToastMgr.Push("Security Audit Complete", msg, tone)
		})
	}()
}
