// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
)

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

					renderSquareToolbarButton(wb.tPeek("audit.rules.all"), wb.tPeek("audit.rules.all"), nil, activeCat == "", func() {
						wb.RuleCategoryFilter.Set("")
					})
					for _, cs := range cats {
						cCopy := cs
						lbl := fmt.Sprintf("%s (%d/%d)", cCopy.name, cCopy.enabled, cCopy.total)
						isSelected := strings.EqualFold(activeCat, cCopy.name)
						renderSquareToolbarButton(lbl, lbl, nil, isSelected, func() {
							if isSelected {
								wb.RuleCategoryFilter.Set("")
							} else {
								wb.RuleCategoryFilter.Set(cCopy.name)
							}
						})
					}
				})
			})

			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
					ui.Box().Style(s.Width(200)).Children(func() {
						input.Search(wb.RuleSearchQuery, input.SearchOptions{
							Placeholder:  func() string { return wb.t("audit.rules.search") },
							ClearTooltip: wb.tPeek("toolbar.clear_filter"),
							SearchIcon:   icons.Search,
							ClearIcon:    icons.Close,
						})
					})
					renderSquareToolbarButton(wb.tPeek("audit.rules.reset"), wb.tPeek("audit.rules.reset"), icons.Refresh, false, func() {
						_ = wb.Session.RuleEngine().ResetToBuiltin()
						wb.rescanMetadataRulesAsync(wb.tPeek("audit.rules.reset"))
					})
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
			ui.Text(func() string { return wb.t("audit.rules.col.on") }).Style(s.Width(24), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.rule_id") }).Style(s.Width(192), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.rules.col.scope") }).Style(s.Width(118), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.severity") }).Style(s.Width(96), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.rules.col.name") }).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.rules.col.actions") }).Style(s.Width(154), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		// Virtualized O(visible) YAML Rule Catalog
		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.List(
				rulesMemo.Get,
				func(r security.CompiledRule) string {
					return fmt.Sprintf("rule:%s:%t:%s:%s:%s", r.ID, r.Enabled, r.Name, r.Severity, wb.Language.Get())
				},
				func(rc security.CompiledRule, _ ui.ListRow) {
					sevTone := badge.ToneWarning
					if rc.Severity == security.RiskBlocked {
						sevTone = badge.ToneDanger
					}
					modeTag := wb.tPeek("audit.rules.header")
					if rc.NeedsPayload() {
						modeTag = wb.tPeek("audit.rules.stream")
					}
					ui.Row().
						PopoverMenu(func(m *ui.Menu) {
							applySquareMenuTheme(m)
							toggleLbl := wb.tPeek("audit.rules.disable")
							if !rc.Enabled {
								toggleLbl = wb.tPeek("audit.rules.enable")
							}
							m.Item(toggleLbl).OnClick(func() {
								wb.Session.RuleEngine().SetRuleEnabled(rc.ID, !rc.Enabled)
								wb.rescanMetadataRulesAsync("")
							})
							m.Item(wb.tPeek("audit.rules.edit")).OnClick(func() {
								wb.OpenEditRuleModal(rc.ID, false)
							})
							m.Item(wb.tPeek("audit.rules.dup")).OnClick(func() {
								wb.OpenEditRuleModal(rc.ID, true)
							})
							m.Item(wb.tPeek("audit.rules.toggle_cat", rc.Category)).OnClick(func() {
								wb.Session.RuleEngine().SetCategoryEnabled(rc.Category, !rc.Enabled)
								wb.rescanMetadataRulesAsync(rc.Category)
							})
							m.Separator()
							m.Item(wb.tPeek("audit.rules.copy_id")).OnClick(func() {
								wb.CopyTextToClipboard(wb.tPeek("audit.col.rule_id"), rc.ID)
							})
							m.Item(wb.tPeek("audit.rules.delete")).Danger().OnClick(func() {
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
							renderSquareCheck(rc.Enabled, rc.ID, func() {
								wb.Session.RuleEngine().SetRuleEnabled(rc.ID, !rc.Enabled)
								wb.rescanMetadataRulesAsync("")
							})
						})
						ui.Text(rc.ID).Tooltip(rc.ID).Style(
							s.Width(192), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5),
							s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true),
						)
						ui.Row().Style(s.Width(118), s.Shrink(0), s.Gap(4), s.Align(s.Center)).Children(func() {
							badge.Pill(strings.ToUpper(string(rc.Format)), badge.ToneNeutral)
							badge.Pill(modeTag, badge.ToneAccent)
						})
						ui.Row().Style(s.Width(96), s.Shrink(0)).Children(func() {
							badge.Status(string(rc.Severity), sevTone)
						})
						ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Gap(6), s.Align(s.Center), s.Overflow(s.Clip)).Children(func() {
							ui.Text(rc.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Shrink(0))
							if rc.Description != "" {
								ui.Text("— "+rc.Description).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							}
						})
						ui.Row().Style(s.Width(154), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
							renderSquareHeaderBtn(wb.tPeek("audit.rules.btn_edit"), icons.Edit, wb.tPeek("audit.rules.edit"), func() {
								wb.OpenEditRuleModal(rc.ID, false)
							})
							renderSquareHeaderBtn(wb.tPeek("audit.rules.btn_clone"), icons.Clone, wb.tPeek("audit.rules.dup"), func() {
								wb.OpenEditRuleModal(rc.ID, true)
							})
							renderSquareHeaderBtn("", icons.Trash, wb.tPeek("audit.rules.delete"), func() {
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
	ui.Dynamic(func() {
		_ = wb.Language.Get()
		renderSquareSectionCard(
			wb.tPeek("audit.charset.title"),
			wb.tPeek("audit.charset.sub"),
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
					renderSquareToolbarButton(wb.tPeek("audit.charset.apply"), wb.tPeek("audit.charset.apply"), icons.Check, true, func() {
						chosen := wb.CharsetChoice.Peek()
						if wb.MainWin == nil {
							resolved, changed := wb.Session.SetCharset(chosen)
							wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
							wb.RefreshCharsetPreviewAsync()
							wb.ToastMgr.Push(
								wb.tPeek("toast.charset_done.title"),
								wb.tPeek("toast.charset_done.msg", resolved, changed),
								feedback.ToneSuccess,
							)
							return
						}
						_, seq := wb.beginLoadOperation(wb.tPeek("load.applying_charset", chosen), wb.tPeek("load.converting_names"))
						go func() {
							resolved, changed := wb.Session.SetCharset(chosen)
							if !wb.finishLoadOperation(seq) {
								return
							}
							wb.postUI(func() {
								wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
								wb.RefreshCharsetPreviewAsync()
								wb.ToastMgr.Push(
									wb.tPeek("toast.charset_done.title"),
									wb.tPeek("toast.charset_done.msg", resolved, changed),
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
					_ = wb.Language.Get()
					if !wb.Session.HasActive() {
						ui.Text(wb.tPeek("audit.charset.empty")).
							Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						return
					}
					beforeTxt := wb.CharsetDiffBefore.Get()
					afterTxt := wb.CharsetDiffAfter.Get()
					resolved := wb.CharsetDiffResolved.Get()
					if beforeTxt == "" && afterTxt == "" {
						wb.RefreshCharsetPreviewAsync()
						ui.Text(wb.tPeek("audit.charset.computing")).
							Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						return
					}
					inspector.DiffViewer(beforeTxt, afterTxt, inspector.DiffOptions{
						Title:     wb.tPeek("audit.charset.diff_title", resolved),
						SplitView: true,
						MaxHeight: 280,
					})
				})
			},
			s.Width(s.Fill),
			s.Height(s.Fill),
		)
	})
}
