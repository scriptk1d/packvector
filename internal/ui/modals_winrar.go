// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
)

// applySquareMenuTheme applies PackVector's crisp square-cornered dark surface styling to any PopoverMenu.
func applySquareMenuTheme(m *ui.Menu) {
	m.MaxWidth(290)
	m.Style(
		s.Radius(0),
		s.Padding(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 8, Blur: 22, Color: s.RGBA(0, 0, 0, 0.45)}),
	)
	m.ItemStyle(
		s.Radius(0),
		s.FontSize(11.5),
	)
}

// renderWinRARAndSecurityModals mounts all square-cornered WinRAR-parity, search, diff, and YAML Rule CRUD modal dialogs.
func (wb *Workbench) renderWinRARAndSecurityModals() {
	wb.renderEncryptConvertModal()
	wb.renderBatchRenameModal()
	wb.renderNamePromptModal()
	wb.renderDeleteConfirmModal()
	wb.renderArchiveInfoModal()
	wb.renderRuleEditorModal()
	wb.renderGlobalSearchModal()
	wb.renderArchiveDiffModal()
	wb.renderRecoveryModal()
	wb.renderSalvageModal()
	wb.renderBenchModal()
	wb.renderDropChoiceModal()
	wb.renderAboutModal()
}

// 1. Set Password (AES-256) / Convert Archive Format / Split Volumes Modal (Zero manual path typing!)
func (wb *Workbench) renderEncryptConvertModal() {
	ui.Show(wb.EncryptModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.EncryptModal.Set(false) }).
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
					Label("Encrypt Convert Modal").
					Style(
						s.Width(740),
						s.MaxWidth(s.Percent(95)),
						s.MaxHeight(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									ui.Icon(icons.Lock).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
									ui.Column().Style(s.Gap(1)).Children(func() {
										ui.Text(wb.tPeek("enc.title")).
											Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
										ui.Text(wb.tPeek("enc.subtitle")).
											Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									})
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() { wb.EncryptModal.Set(false) })
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10), s.Grow(1), s.MinHeight(0), s.Overflow(s.Scroll)).Children(func() {
								// Target format selector
								ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
									ui.Text(wb.tPeek("enc.target_format")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									onFmtSelect := func(fmtKey string) {
										if wb.EncryptCodec != nil {
											wb.EncryptCodec.Set("")
										}
										if !strings.HasPrefix(fmtKey, "zip") && fmtKey != "7z" {
											wb.EncryptEnablePwd.Set(false)
											wb.EncryptInPlace.Set(false)
											if wb.EncryptCreateSFX != nil {
												wb.EncryptCreateSFX.Set(false)
											}
										} else {
											w, fid, _ := wb.Session.CanMutateInPlace()
											if !w || (fid == "zip" && !strings.HasPrefix(fmtKey, "zip")) || (fid == "7z" && fmtKey != "7z") {
												wb.EncryptInPlace.Set(false)
											}
										}
									}
									renderSquareSegmentedWrap([]input.SegmentOption{
										{Key: "zip", Label: wb.tPeek("enc.fmt.zip")},
										{Key: "zip.zst", Label: wb.tPeek("enc.fmt.zip_zst")},
										{Key: "7z", Label: ".7z"},
										{Key: "tar.zst", Label: ".tar.zst"},
										{Key: "tar.xz", Label: ".tar.xz"},
										{Key: "tar.gz", Label: ".tar.gz"},
										{Key: "tar.bz2", Label: ".tar.bz2"},
									}, wb.EncryptFormat, onFmtSelect)
									ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
										ui.Text(wb.tPeek("pack.more_formats")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmentedWrap(extendedFormatSegmentOptions, wb.EncryptFormat, onFmtSelect)
									})
								})

								// In-place vs Save As New File (when active archive is already a writable .zip or .7z on disk)
								ui.Dynamic(func() {
									_ = wb.ArchiveEpoch.Get()
									writable, fid, _ := wb.Session.CanMutateInPlace()
									fmtChoice := wb.EncryptFormat.Get()
									splitChoice := wb.EncryptSplitSize.Get()
									canInPlace := writable && ((fid == "zip" && strings.HasPrefix(fmtChoice, "zip")) || (fid == "7z" && fmtChoice == "7z")) && (splitChoice == "0" || splitChoice == "")
									if canInPlace {
										ui.Row().Style(
											s.Width(s.Fill), s.Padding(8, 10), s.Align(s.Center), s.Justify(s.SpaceBetween),
											s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
										).Children(func() {
											ui.Column().Style(s.Gap(1)).Children(func() {
												ui.Text(wb.tPeek("enc.inplace.title")).
													Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
												ui.Text(wb.tPeek("enc.inplace.desc")).
													Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											})
											renderSquareSwitch(wb.EncryptInPlace, wb.tPeek("enc.inplace.switch"), func(on bool) {
												if on && wb.EncryptCreateSFX != nil {
													wb.EncryptCreateSFX.Set(false)
												}
											})
										})
									}
									if wb.EncryptCodec != nil {
										if codecOpts := codecOptionsForFormat(wb.tPeek("pack.codec.default"), fmtChoice); len(codecOpts) > 0 {
											ui.Row().Style(
												s.Width(s.Fill), s.Padding(6, 10), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Wrap(true), s.Gap(6),
												s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
											).Children(func() {
												ui.Text(wb.tPeek("pack.codec_override")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
												renderSquareSegmentedWrap(codecOpts, wb.EncryptCodec, nil)
											})
										}
									}
									if fmtChoice == "7z" && wb.EncryptSolid != nil {
										ui.Row().Style(
											s.Width(s.Fill), s.Padding(8, 10), s.Align(s.Center), s.Justify(s.SpaceBetween),
											s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
										).Children(func() {
											ui.Text(wb.tPeek("pack.preset.7z")).
												Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
											renderSquareSwitch(wb.EncryptSolid, wb.tPeek("pack.solid_7z"), nil)
										})
										if wb.EncryptFilter != nil {
											ui.Row().Style(
												s.Width(s.Fill), s.Padding(6, 10), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Wrap(true), s.Gap(6),
												s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
											).Children(func() {
												ui.Text(wb.tPeek("pack.filter_7z")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
												renderSquareSegmented([]input.SegmentOption{
													{Key: "auto", Label: wb.tPeek("pack.filter.auto")},
													{Key: "none", Label: wb.tPeek("pack.filter.none")},
													{Key: "bcj", Label: wb.tPeek("pack.filter.bcj")},
													{Key: "arm64", Label: wb.tPeek("pack.filter.arm64")},
													{Key: "delta", Label: wb.tPeek("pack.filter.delta")},
												}, wb.EncryptFilter, nil)
											})
										}
									}
								})

								// Speed + Split Volume
								ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(10)).Children(func() {
									ui.Column().Style(s.Gap(4)).Children(func() {
										ui.Text(wb.tPeek("enc.speed")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "store", Label: wb.tPeek("settings.speed.store")},
											{Key: "fast", Label: wb.tPeek("settings.speed.fast")},
											{Key: "balanced", Label: wb.tPeek("settings.speed.balanced")},
											{Key: "maximum", Label: wb.tPeek("settings.speed.maximum")},
											{Key: "ultra", Label: wb.tPeek("settings.speed.ultra")},
										}, wb.EncryptSpeed, nil)
									})
									ui.Column().Style(s.Gap(4)).Children(func() {
										ui.Text(wb.tPeek("enc.split")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "0", Label: wb.tPeek("enc.split.single")},
											{Key: "100M", Label: "100M"},
											{Key: "700M", Label: "700M"},
											{Key: "2G", Label: "2G"},
											{Key: "4092M", Label: "4092M"},
											{Key: "4480M", Label: "4480M"},
											{Key: "custom", Label: wb.tPeek("pack.split.custom_mb")},
										}, wb.EncryptSplitSize, func(v string) {
											if v != "0" {
												wb.EncryptInPlace.Set(false)
												if wb.EncryptCreateSFX != nil {
													wb.EncryptCreateSFX.Set(false)
												}
											}
										})
										if wb.EncryptSplitSize.Get() == "custom" && wb.EncryptSplitCustomMB != nil {
											ui.Box().Style(s.Width(130)).Children(func() {
												input.Text(wb.EncryptSplitCustomMB, input.TextOptions{
													Placeholder: wb.tPeek("pack.custom_mb_ph"),
													OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
												})
											})
										}
									})
								})

								// AES-256 Password Section
								ui.Dynamic(func() {
									fmtChoice := wb.EncryptFormat.Get()
									isEncCapable := strings.HasPrefix(fmtChoice, "zip") || fmtChoice == "7z"
									if !isEncCapable {
										ui.Text(wb.tPeek("enc.zip_only_note")).
											Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
										return
									}
									ui.Column().Style(
										s.Width(s.Fill), s.Padding(10, 12), s.Gap(8),
										s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
											ui.Text(wb.tPeek("enc.pwd_section")).
												Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
											ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
												if fmtChoice == "7z" && wb.EncryptEnablePwd.Get() && wb.EncryptHeaders != nil {
													renderSquareSwitch(wb.EncryptHeaders, wb.tPeek("pack.encrypt_headers_7z"), nil)
												}
												renderSquareSwitch(wb.EncryptEnablePwd, wb.tPeek("enc.pwd_switch"), nil)
											})
										})
										if wb.EncryptEnablePwd.Get() {
											ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
												ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
													input.Password(wb.EncryptPassword, input.PasswordOptions{
														Placeholder: wb.tPeek("enc.pwd_placeholder"),
														AutoFocus:   true,
														OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
														OnSubmit: func() {
															wb.ExecuteEncryptConvertWithOptions()
														},
													})
												})
												ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
													input.Password(wb.EncryptPasswordConfirm, input.PasswordOptions{
														Placeholder: wb.tPeek("enc.pwd_placeholder") + " (Confirm)",
														OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
														OnSubmit: func() {
															wb.ExecuteEncryptConvertWithOptions()
														},
													})
												})
											})
											ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Justify(s.End)).Children(func() {
												if entries := wb.PasswordBook.Get(); len(entries) > 0 {
													ui.ButtonBase().
														Label("Pick Saved Encrypt Password").
														PopoverMenu(func(m *ui.Menu) {
															applySquareMenuTheme(m)
															for _, pe := range entries {
																entryCopy := pe
																lbl := entryCopy.Label
																if lbl == "" {
																	lbl = "Saved Password"
																}
																m.Item(lbl).OnClick(func() {
																	wb.EncryptPassword.Set(entryCopy.Password)
																	wb.EncryptPasswordConfirm.Set(entryCopy.Password)
																})
															}
														}).
														Style(
															s.Height(24), s.Padding(0, 8), s.Radius(0),
															s.Align(s.Center), s.Justify(s.Center),
															s.Background(s.Palette.Background),
															s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
															s.TextColor(s.Palette.Text),
															s.Cursor(s.CursorPointer),
														).
														Children(func() {
															ui.Text(wb.tPeek("pwdbook.pick")).Style(s.FontSize(10), s.FontWeight(s.Medium))
														})
												}
												if curPwd := wb.EncryptPassword.Get(); len(curPwd) >= 4 {
													renderSquareToolbarButton(wb.tPeek("pwdbook.save_this"), wb.tPeek("pwdbook.save_this"), icons.Lock, false, func() {
														wb.AddPasswordBookEntry("Encrypt", wb.EncryptPassword.Peek(), true)
													})
												}
											})
										} else {
											ui.Text(wb.tPeek("enc.pwd_unchecked")).
												Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
										}
									})
								})
								wb.renderEncryptConvertSFXAndRecoverySection()
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("search.close"), nil, false, func() {
									wb.EncryptModal.Set(false)
								})
								ui.Dynamic(func() {
									inPlace := wb.EncryptInPlace.Get()
									btnLbl := wb.tPeek("enc.save_converted")
									if inPlace {
										if wb.EncryptEnablePwd.Get() {
											btnLbl = wb.tPeek("enc.apply_pwd_now")
										} else {
											btnLbl = wb.tPeek("enc.update_inplace")
										}
									}
									renderSquareToolbarButton(btnLbl, btnLbl, icons.Lock, true, func() {
										wb.ExecuteEncryptConvertWithOptions()
									})
								})
							})
						})
					})
			})
	})
}

// 2. Rename Entry / Create New Folder Modal (Single Name Input — Zero File Path Typing!)
func (wb *Workbench) renderNamePromptModal() {
	ui.Show(wb.NamePromptModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.NamePromptModal.Set(false) }).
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
						s.Width(420),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							mode := wb.NamePromptMode.Get()
							target := wb.NamePromptTarget.Get()
							title := wb.tPeek("name.rename_title")
							ic := icons.Edit
							hint := wb.tPeek("name.rename_hint", target)
							placeholder := wb.tPeek("name.rename_placeholder")
							submitLbl := wb.tPeek("name.rename_btn")
							if mode == "new_folder" {
								title = wb.tPeek("name.new_folder_title")
								ic = icons.NewFolder
								if target == "" {
									hint = wb.tPeek("name.new_folder_root")
								} else {
									hint = wb.tPeek("name.new_folder_in", target)
								}
								placeholder = wb.tPeek("name.new_folder_placeholder")
								submitLbl = wb.tPeek("name.new_folder_btn")
							}

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent))
								ui.Text(title).Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(8)).Children(func() {
								ui.Text(hint).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								input.Text(wb.NamePromptInput, input.TextOptions{
									Placeholder: placeholder,
									OuterStyle:  []s.Attr{s.Radius(0)},
									OnSubmit: func() {
										wb.SubmitNamePromptModal()
									},
								})
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("pack.cancel"), nil, false, func() {
									wb.NamePromptModal.Set(false)
								})
								renderSquareToolbarButton(submitLbl, submitLbl, ic, true, func() {
									wb.SubmitNamePromptModal()
								})
							})
						})
					})
			})
	})
}

// 3. Delete Entries from Archive Confirmation Modal
func (wb *Workbench) renderDeleteConfirmModal() {
	ui.Show(wb.DeleteConfirmModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.DeleteConfirmModal.Set(false) }).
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
						s.Width(440),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Danger),
						s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							targets := wb.DeleteTargetPaths.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Icon(icons.Trash).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Danger))
								ui.Text(wb.tPeek("del.title")).Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(8)).Children(func() {
								ui.Text(wb.tPeek("del.prompt", len(targets))).
									Style(s.FontSize(11.5), s.TextColor(s.Palette.Text))
								preview := strings.Join(targets[:min(len(targets), 4)], ", ")
								if len(targets) > 4 {
									preview += wb.tPeek("del.more", len(targets)-4)
								}
								ui.Text(preview).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("pack.cancel"), nil, false, func() {
									wb.DeleteConfirmModal.Set(false)
								})
								renderSquareToolbarButton(wb.tPeek("del.confirm_btn"), wb.tPeek("del.confirm_btn"), icons.Trash, true, func() {
									wb.ConfirmDeletePaths()
								})
							})
						})
					})
			})
	})
}
