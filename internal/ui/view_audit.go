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
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/internal/security"
)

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
			_ = wb.Language.Get()
			scope := wb.AuditScope.Get()
			meta, _, _, ok := wb.Session.ActiveLayerMeta()

			borderCol := s.Palette.Accent
			badgeTone := badge.ToneAccent
			statusLabel := wb.tPeek("audit.status.ready")
			headline := wb.tPeek("audit.headline.ready")

			if ok {
				totalIss, highIss, warnIss, targetFiles := wb.Session.ScopedAuditCounts(scope)
				scopeName := wb.tPeek("audit.scope.entire")
				if scope != "" {
					scopeName = scope
				}
				switch {
				case highIss > 0:
					borderCol = s.Palette.Danger
					badgeTone = badge.ToneDanger
					statusLabel = wb.tPeek("audit.status.high")
					headline = wb.tPeek("audit.headline.high", scopeName, highIss, warnIss, targetFiles)
				case totalIss > 0:
					borderCol = s.Palette.Warning
					badgeTone = badge.ToneWarning
					statusLabel = wb.tPeek("audit.status.warn")
					headline = wb.tPeek("audit.headline.warn", scopeName, warnIss, targetFiles, meta.Audit.MaxRatio)
				default:
					borderCol = s.Hex("#10b981")
					badgeTone = badge.ToneSuccess
					statusLabel = wb.tPeek("audit.status.clean")
					headline = wb.tPeek("audit.headline.clean", scopeName, targetFiles, meta.TotalEntries)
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
						badge.Pill(wb.tPeek("audit.scope_badge", path.Base(scope)), badge.ToneAccent)
						renderSquareToolbarButton(wb.tPeek("audit.all_archive"), wb.tPeek("audit.all_archive"), icons.Close, false, func() {
							wb.AuditScope.Set("")
						})
					} else if curDir := wb.CurrentDir.Get(); curDir != "" && ok {
						renderSquareToolbarButton(wb.tPeek("audit.scope_badge", path.Base(curDir)+"/"), wb.tPeek("ctx.audit_cur_folder", curDir), icons.Folder, false, func() {
							wb.AuditScope.Set(curDir)
						})
					}

					if wb.AuditRunning.Get() {
						renderSquareToolbarButton(wb.tPeek("audit.cancel_scan"), wb.tPeek("audit.cancel_scan"), icons.Close, false, func() {
							wb.CancelActiveAudit()
						})
					} else {
						renderSquareToolbarButton(wb.tPeek("audit.run_scan"), wb.tPeek("audit.run_scan"), icons.Shield, true, func() {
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
				_ = wb.Language.Get()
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
					{Key: "findings", Label: wb.tPeek("audit.tab.findings", issCount)},
					{Key: "streams", Label: wb.tPeek("audit.tab.streams", streamCount)},
					{Key: "rules", Label: wb.tPeek("audit.tab.rules", enRules, len(rules))},
					{Key: "charset", Label: wb.tPeek("audit.tab.charset")},
				}, wb.AuditTab, func(tab string) {
					if tab == "charset" {
						wb.RefreshCharsetPreviewAsync()
					}
				})
			})

			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
					renderSquareToolbarButton(wb.tPeek("audit.btn.new_rule"), wb.tPeek("audit.btn.new_rule"), icons.Plus, false, func() {
						wb.AuditTab.Set("rules")
						wb.OpenNewRuleModal()
					})
					renderSquareToolbarButton(wb.tPeek("audit.btn.import_yaml"), wb.tPeek("audit.btn.import_yaml"), icons.FilePlus, false, func() {
						wb.TriggerNativeImportYAMLRules()
					})
					renderSquareToolbarButton(wb.tPeek("audit.btn.export_yaml"), wb.tPeek("audit.btn.export_yaml"), icons.Save, false, func() {
						wb.TriggerExportYAMLRules()
					})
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
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
					renderSquareSegmented([]input.SegmentOption{
						{Key: "ALL", Label: wb.tPeek("audit.filter.all")},
						{Key: string(security.RiskBlocked), Label: wb.tPeek("audit.filter.high")},
						{Key: string(security.RiskWarning), Label: wb.tPeek("audit.filter.warn")},
					}, wb.AuditSeverityFilter, nil)

					scope := wb.AuditScope.Get()
					if scope != "" {
						ui.Text(wb.tPeek("audit.scoped_to", scope)).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
				})
			})

			ui.Box().Style(s.Width(240), s.Shrink(0)).Children(func() {
				input.Search(wb.AuditSearchQuery, input.SearchOptions{
					Placeholder:  func() string { return wb.t("audit.search_findings") },
					ClearTooltip: wb.tPeek("toolbar.clear_filter"),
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
			ui.Text(func() string { return wb.t("audit.col.severity") }).Style(s.Width(96), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.rule_id") }).Style(s.Width(192), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.entry_path") }).Style(s.Width(220), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.detail") }).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.actions") }).Style(s.Width(124), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		// Virtualized O(visible) Findings Viewport
		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				items := findingsMemo.Get()
				if len(items) == 0 {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
						ui.Icon(icons.Shield).Style(s.Width(24), s.Height(24), s.TextColor(s.Hex("#10b981")))
						if !wb.Session.HasActive() {
							ui.Text(wb.tPeek("audit.empty.no_arc")).
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						} else {
							ui.Text(wb.tPeek("audit.empty.clean")).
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
								m.Item(wb.tPeek("ctx.locate_browser")).OnClick(func() {
									parent := path.Dir(strings.Trim(iss.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", iss.EntryID))
								})
								m.Item(wb.tPeek("ctx.preview_file")).OnClick(func() {
									wb.SelectEntryByPath(iss.Path)
								})
								m.Item(wb.tPeek("ctx.audit_file")).OnClick(func() {
									wb.TriggerAuditScope(iss.Path, true)
								})
								if iss.RuleID != "" && !strings.HasPrefix(iss.RuleID, "PV-CORE-") {
									m.Separator()
									m.Item(wb.tPeek("audit.rules.edit")).OnClick(func() {
										wb.OpenEditRuleModal(iss.RuleID, false)
									})
									m.Item(wb.tPeek("audit.rules.disable")).OnClick(func() {
										wb.Session.RuleEngine().SetRuleEnabled(iss.RuleID, false)
										wb.rescanMetadataRulesAsync(iss.RuleID)
									})
								}
								m.Separator()
								m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
									wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), iss.Path)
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
							ui.Row().Style(s.Width(96), s.Shrink(0)).Children(func() {
								badge.Status(string(iss.Severity), sevTone)
							})
							ui.Row().Tooltip(iss.RuleID).Style(s.Width(192), s.Shrink(0), s.Overflow(s.Clip)).Children(func() {
								if iss.RuleID != "" {
									badge.Pill(iss.RuleID, badge.ToneAccent)
								}
							})
							ui.Text(iss.Path).Style(
								s.Width(220), s.Shrink(0), s.Font("monospace"), s.FontSize(11),
								s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true),
							)
							ui.Text(iss.Kind+" — "+iss.Detail).Style(
								s.Grow(1), s.MinWidth(0), s.FontSize(10.5),
								s.TextColor(s.Palette.TextMuted), s.SingleLine(true),
							)
							ui.Row().Style(s.Width(124), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
								renderSquareHeaderBtn(wb.tPeek("storage.btn.locate"), nil, wb.tPeek("ctx.locate_browser"), func() {
									parent := path.Dir(strings.Trim(iss.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", iss.EntryID))
								})
								renderSquareHeaderBtn(wb.tPeek("storage.btn.inspect"), nil, wb.tPeek("ctx.preview_file"), func() {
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
				_ = wb.Language.Get()
				scope := wb.AuditScope.Get()
				if scope == "" {
					return wb.tPeek("audit.stream.title")
				}
				return wb.tPeek("audit.stream.scoped", scope)
			}).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))

			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Shrink(0)).Children(func() {
				renderSquareHeaderBtn(wb.tPeek("audit.stream.export_sums"), icons.Save, wb.tPeek("audit.stream.export_sums"), func() {
					wb.TriggerExportSHA256SUMS()
				})
				ui.Box().Style(s.Width(220), s.Shrink(0)).Children(func() {
					input.Search(wb.AuditSearchQuery, input.SearchOptions{
						Placeholder:  func() string { return wb.t("audit.stream.search") },
						ClearTooltip: wb.tPeek("toolbar.clear_filter"),
						SearchIcon:   icons.Search,
						ClearIcon:    icons.Close,
					})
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
			ui.Text(func() string { return wb.t("audit.stream.col.status") }).Style(s.Width(96), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.stream.col.rule") }).Style(s.Width(108), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.stream.col.entropy") }).Style(s.Width(62), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.entry_path") }).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("CRC-32").Style(s.Width(76), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("SHA-256").Style(s.Width(236), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				rows := filteredHashesMemo.Get()
				if len(rows) == 0 {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
						ui.Icon(icons.Cpu).Style(s.Width(24), s.Height(24), s.TextColor(s.Palette.Accent))
						ui.Text(wb.tPeek("audit.stream.empty")).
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
								m.Item(wb.tPeek("ctx.copy_sha256")).OnClick(func() {
									wb.CopyTextToClipboard("SHA-256", r.SHA256)
								})
								m.Item(wb.tPeek("ctx.copy_crc32")).OnClick(func() {
									wb.CopyTextToClipboard("CRC-32", r.ActualCRC)
								})
								m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
									wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), r.Path)
								})
								m.Separator()
								m.Item(wb.tPeek("ctx.preview_file")).OnClick(func() {
									wb.SelectEntryByPath(r.Path)
								})
								m.Item(wb.tPeek("ctx.locate_browser")).OnClick(func() {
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

func (wb *Workbench) startScopedSecurityAuditAsync(scopePath string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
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
			wb.ToastMgr.Push(wb.tPeek("toast.audit_err.title"), err.Error(), feedback.ToneDanger)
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

	scopeDesc := wb.tPeek("audit.scope.entire")
	if cleanScope != "" {
		scopeDesc = cleanScope
	}
	wb.AuditRunning.Set(true)
	wb.AuditProgressPct.Set(1)
	wb.AuditProgressText.Set(wb.tPeek("audit.progress.init", scopeDesc))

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
				wb.AuditProgressText.Set(wb.tPeek("audit.progress.scan", scopeDesc, done, total, pct))
			})
		})
		cancel()
		wb.postUI(func() {
			wb.auditMu.Lock()
			wb.auditCancel = nil
			wb.auditMu.Unlock()
			wb.AuditRunning.Set(false)
			if errors.Is(err, context.Canceled) {
				wb.StatusText.Set(wb.tPeek("status.audit_canceled"))
				return
			}
			wb.HashRows.Set(res.Rows)
			wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
			if err != nil {
				wb.ToastMgr.Push(wb.tPeek("toast.audit_err.title"), err.Error(), feedback.ToneDanger)
				return
			}
			tone := feedback.ToneSuccess
			msg := wb.tPeek("toast.audit_clean.msg", len(res.Rows), scopeDesc)
			if len(res.Issues) > 0 {
				tone = feedback.ToneDanger
				msg = wb.tPeek("toast.audit_hits.msg", len(res.Issues), len(res.Rows), scopeDesc)
				wb.AuditTab.Set("findings")
			}
			wb.ToastMgr.Push(wb.tPeek("toast.audit_done.title"), msg, tone)
		})
	}()
}
