// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/code"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"

	"github.com/scriptk1d/packvector/internal/security"
)

// 4. WinRAR-Style Archive Info, Container SHA-256 & Comment Editor Modal
func (wb *Workbench) renderArchiveInfoModal() {
	ui.Show(wb.InfoModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.InfoModal.Set(false) }).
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
						s.Width(560),
						s.MaxWidth(s.Percent(94)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							info := wb.InfoData.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									ui.Icon(icons.Info).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
									ui.Text(wb.tPeek("info.title")).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() { wb.InfoModal.Set(false) })
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(12)).Children(func() {
								encSummary := wb.tPeek("info.enc_none")
								if info.HeaderEncrypted {
									encSummary = wb.tPeek("info.enc_header")
								} else if info.EncryptedEntries > 0 {
									encSummary = wb.tPeek("info.enc_entries", info.EncryptedEntries)
								}
								shaVal := info.ContainerSHA256
								if shaVal == "" {
									shaVal = wb.tPeek("info.sha_unavailable")
								}
								fmtDesc := fmt.Sprintf("%s (%s)", info.FormatID, info.Topology)
								if info.IsSFX {
									fmtDesc += " · SFX"
								}
								if info.IsMultiVolume && info.VolumeCount > 1 {
									fmtDesc += wb.tPeek("info.volumes_suffix", info.VolumeCount)
								}
								inspector.PropertyGrid([]inspector.PropertyGroup{
									{
										ID:    "arc-props",
										Title: wb.tPeek("info.group_title"),
										Rows: []inspector.PropertyRow{
											{Key: wb.tPeek("info.name"), Value: info.Name, Monospace: true},
											{Key: wb.tPeek("info.format"), Value: fmtDesc, Monospace: true},
											{Key: wb.tPeek("info.entries"), Value: wb.tPeek("info.entries_val", info.RegularFiles, info.TotalDirs, info.TotalEntries)},
											{Key: wb.tPeek("info.size_ratio"), Value: wb.tPeek("info.size_ratio_val", explorer.FormatSize(info.TotalUncompressed), explorer.FormatSize(max(info.TotalCompressed, info.FileSize)), info.SavedPercent), Monospace: true},
											{Key: wb.tPeek("info.encryption"), Value: encSummary},
											{Key: wb.tPeek("info.charset"), Value: info.Charset, Monospace: true},
											{Key: wb.tPeek("info.sha256"), Value: shaVal, Monospace: true},
										},
									},
								})

								if info.ContainerSHA256 != "" {
									ui.Row().Style(s.Justify(s.End)).Children(func() {
										renderSquareToolbarButton(wb.tPeek("info.copy_sha"), wb.tPeek("info.copy_sha"), icons.Copy, false, func() {
											wb.CopyTextToClipboard("SHA-256", info.ContainerSHA256)
										})
									})
								}

								// Multiline Archive Comment Editor (editable on writable ZIP archives)
								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
										ui.Text(wb.tPeek("info.comment")).
											Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										if info.WritableInPlace && info.FormatID == "ZIP" {
											badge.Pill(wb.tPeek("info.editable"), badge.ToneAccent)
										}
									})
									edOpts := code.DefaultEditorOptions("txt")
									edOpts.Height = 84
									edOpts.SoftWrap = true
									edOpts.HideLineNums = true
									edOpts.ShowToolbar = false
									edOpts.ShowStatusBar = false
									edOpts.ShowMinimap = false
									edOpts.ReadOnly = !(info.WritableInPlace && info.FormatID == "ZIP")
									edOpts.Placeholder = wb.tPeek("info.comment_placeholder")
									commentEd := code.NewEditorState(wb.InfoCommentInput.Peek(), edOpts)
									code.BindEditorSignal(commentEd, wb.InfoCommentInput, nil)
									ui.Box().Style(
										s.Width(s.Fill), s.Radius(0),
										s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
										s.Background(s.Palette.Background),
									).Children(func() {
										code.Editor(commentEd, edOpts)
									})
								})
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("search.close"), wb.tPeek("search.close"), nil, false, func() {
									wb.InfoModal.Set(false)
								})
								canEditComment := info.WritableInPlace && info.FormatID == "ZIP"
								renderSquareToolbarButtonState(wb.tPeek("info.save_comment"), wb.tPeek("info.save_comment"), icons.Save, true, !canEditComment, func() {
									wb.SaveArchiveComment()
								})
							})
						})
					})
			})
	})
}

// 5. Visual YAML Malware Detection Rule Builder Modal (Full CRUD — Zero Raw YAML Hand-Writing!)
func (wb *Workbench) renderRuleEditorModal() {
	ui.Show(wb.RuleEditorModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.RuleEditorModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.60)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(640),
						s.MaxWidth(s.Percent(95)),
						s.MaxHeight(s.Percent(90)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.55)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						// Header
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border), s.Shrink(0),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Shield).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Text(func() string {
									_ = wb.Language.Get()
									if wb.RuleEditorIsNew.Get() {
										return wb.tPeek("rule_modal.create_title")
									}
									return wb.tPeek("rule_modal.edit_title", wb.RuleEditID.Get())
								}).Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() {
								wb.RuleEditorModal.Set(false)
							})
						})

						// Form Body (Fixed ~25 fields, bounded inside modal)
						ui.ScrollView().Style(
							s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(180), s.Padding(14, 16),
						).Children(func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
									// Row 1: Rule ID + Category + Enabled
									ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.End)).Children(func() {
										ui.Column().Style(s.Width(156), s.Gap(3)).Children(func() {
											ui.Text(wb.tPeek("rule_modal.id")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditID, input.TextOptions{
												Placeholder: "PV-CUSTOM-001",
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
										ui.Column().Style(s.Grow(1), s.Gap(3)).Children(func() {
											ui.Text(wb.tPeek("rule_modal.category")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditCategory, input.TextOptions{
												Placeholder: "webshell / backdoor / persistence / secrets / custom",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
										ui.Row().Style(s.Height(28), s.Align(s.Center)).Children(func() {
											renderSquareSwitch(wb.RuleEditEnabled, wb.tPeek("rule_modal.active"), nil)
										})
									})

									// Row 2: Rule Name & Description
									ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
										ui.Text(wb.tPeek("rule_modal.name")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.RuleEditName, input.TextOptions{
											Placeholder: wb.tPeek("rule_modal.name_ph"),
											OuterStyle:  []s.Attr{s.Radius(0)},
										})
									})
									ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
										ui.Text(wb.tPeek("rule_modal.desc")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.RuleEditDesc, input.TextOptions{
											Placeholder: wb.tPeek("rule_modal.desc_ph"),
											OuterStyle:  []s.Attr{s.Radius(0)},
										})
									})

									// Row 3: Severity & Logic Condition
									ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(10)).Children(func() {
										ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
											ui.Text(wb.tPeek("rule_modal.severity")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											renderSquareSegmented([]input.SegmentOption{
												{Key: string(security.RiskWarning), Label: wb.tPeek("rule_modal.sev_warn")},
												{Key: string(security.RiskBlocked), Label: wb.tPeek("rule_modal.sev_block")},
											}, wb.RuleEditSeverity, nil)
										})
										ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
											ui.Text(wb.tPeek("rule_modal.logic")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											renderSquareSegmented([]input.SegmentOption{
												{Key: "any", Label: wb.tPeek("rule_modal.logic_any")},
												{Key: "all", Label: wb.tPeek("rule_modal.logic_all")},
											}, wb.RuleEditCondition, nil)
										})
										renderSquareSwitch(wb.RuleEditCaseInsensitive, wb.tPeek("rule_modal.ignore_case"), nil)
									})

									// Section A: Fast Metadata Matchers (Zero I/O)
									ui.Column().Style(
										s.Width(s.Fill), s.Padding(10, 12), s.Gap(8),
										s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Text(wb.tPeek("rule_modal.sec_a")).
											Style(s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))

										ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
											ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
												ui.Text(wb.tPeek("rule_modal.exts")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
												input.Text(wb.RuleEditExts, input.TextOptions{
													Placeholder: ".scr, .hta, .pif, .vbs",
													Font:        "monospace",
													OuterStyle:  []s.Attr{s.Radius(0)},
												})
											})
											ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
												ui.Text(wb.tPeek("rule_modal.path_contains")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
												input.Text(wb.RuleEditPathContains, input.TextOptions{
													Placeholder: "etc/cron, .ssh/authorized_keys, init.d/",
													Font:        "monospace",
													OuterStyle:  []s.Attr{s.Radius(0)},
												})
											})
										})
										ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
											ui.Text(wb.tPeek("rule_modal.path_regex")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditPathRegex, input.TextOptions{
												Placeholder: `(?i)\.(pdf|docx|jpg)\.(exe|bat|cmd|sh)$`,
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
									})

									// Section B: Deep Stream Payload Matchers
									ui.Column().Style(
										s.Width(s.Fill), s.Padding(10, 12), s.Gap(8),
										s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Text(wb.tPeek("rule_modal.sec_b")).
											Style(s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))

										ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
											ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
												ui.Text(wb.tPeek("rule_modal.target_exts")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
												input.Text(wb.RuleEditTargetExts, input.TextOptions{
													Placeholder: ".sh, .py, .php, .jsp, .js",
													Font:        "monospace",
													OuterStyle:  []s.Attr{s.Radius(0)},
												})
											})
											ui.Column().Style(s.Width(170), s.Gap(3)).Children(func() {
												ui.Text(wb.tPeek("rule_modal.min_entropy")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
												input.Text(wb.RuleEditMinEntropy, input.TextOptions{
													Placeholder: "0 (e.g. 7.65)",
													Font:        "monospace",
													OuterStyle:  []s.Attr{s.Radius(0)},
												})
											})
										})

										ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
											ui.Text(wb.tPeek("rule_modal.words")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditWords, input.TextOptions{
												Placeholder: "/dev/tcp/, bash -i, eval(base64_decode(, xmrig",
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})

										ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
											ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
												ui.Text(wb.tPeek("rule_modal.content_regex")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
												input.Text(wb.RuleEditContentRegex, input.TextOptions{
													Placeholder: `AKIA[0-9A-Z]{16}|BEGIN (RSA|OPENSSH) PRIVATE KEY`,
													Font:        "monospace",
													OuterStyle:  []s.Attr{s.Radius(0)},
												})
											})
											ui.Column().Style(s.Width(180), s.Gap(3)).Children(func() {
												ui.Text(wb.tPeek("rule_modal.hex_magic")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
												input.Text(wb.RuleEditHexMagic, input.TextOptions{
													Placeholder: "7F454C46, 4D5A",
													Font:        "monospace",
													OuterStyle:  []s.Attr{s.Radius(0)},
												})
											})
										})
									})
								})
							})
						})

						// Footer
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.SpaceBetween), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border), s.Shrink(0),
							).Children(func() {
								if !wb.RuleEditorIsNew.Get() {
									id := wb.RuleEditID.Get()
									renderSquareToolbarButton(wb.tPeek("rule_modal.delete"), wb.tPeek("rule_modal.delete"), icons.Trash, false, func() {
										wb.RuleEditorModal.Set(false)
										wb.DeleteRuleByID(id)
									})
								} else {
									ui.Spacer()
								}
								ui.Row().Style(s.Gap(8)).Children(func() {
									renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("pack.cancel"), nil, false, func() {
										wb.RuleEditorModal.Set(false)
									})
									renderSquareToolbarButton(wb.tPeek("rule_modal.save"), wb.tPeek("rule_modal.save"), icons.Check, true, func() {
										wb.SaveRuleEditorModal()
									})
								})
							})
						})
					})
			})
	})
}

func splitCommaList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseOptionalFloat(raw string) float64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}
