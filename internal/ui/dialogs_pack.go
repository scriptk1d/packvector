// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/transfer"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func (wb *Workbench) renderZeroPathPackModal() {
	ui.Show(wb.PackModal.Get, func() {
		// Square-cornered backdrop + modal sheet (zero manual path inputs!)
		ui.Box().
			OnClick(func() { wb.PackModal.Set(false) }).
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
					OnFileDrop(func(paths []string) {
						wb.AddPackSourcePaths(paths)
					}).
					Label("Create Archive Modal").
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
						// Modal Header
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(12, 16),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Column().Style(s.Gap(2)).Children(func() {
									ui.Text(wb.tPeek("pack.title")).
										Style(s.FontSize(13.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
									ui.Text(wb.tPeek("pack.subtitle")).
										Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								})
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("pack.close.tip"), func() {
								wb.PackModal.Set(false)
							})
						})

						// Modal Body
						ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10), s.Grow(1), s.MinHeight(0), s.Overflow(s.Scroll)).Children(func() {
							// 1. Visual Source Picker & Drop List (Zero path typing!)
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
									ui.Text(wb.tPeek("pack.step1")).
										Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									ui.Row().Style(s.Gap(6)).Children(func() {
										renderSquareToolbarButton(wb.tPeek("pack.add_files"), wb.tPeek("pack.add_files.tip"), icons.FilePlus, false, func() {
											if wb.PickPackFiles == nil {
												return
											}
											go func() {
												files, err := wb.PickPackFiles()
												if err == nil && len(files) > 0 {
													wb.postUI(func() { wb.AddPackSourcePaths(files) })
												}
											}()
										})
										renderSquareToolbarButton(wb.tPeek("pack.add_folder"), wb.tPeek("pack.add_folder.tip"), icons.FolderOpen, false, func() {
											if wb.PickPackFolder == nil {
												return
											}
											go func() {
												dir, err := wb.PickPackFolder()
												if err == nil && dir != "" {
													wb.postUI(func() { wb.AddPackSourcePaths([]string{dir}) })
												}
											}()
										})
										if len(wb.PackSources.Get()) > 0 {
											renderSquareToolbarButton(wb.tPeek("pack.clear"), wb.tPeek("pack.clear.tip"), icons.Close, false, func() {
												wb.PackSources.Set(nil)
											})
										}
									})
								})
							})

							ui.Box().Label("Pack Source Drop Zone").Style(
								s.Width(s.Fill),
								s.Height(124),
								s.Radius(0),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Overflow(s.Scroll),
							).Children(func() {
								ui.Dynamic(func() {
									_ = wb.Language.Get()
									items := wb.PackSources.Get()
									if len(items) == 0 {
										ui.Column().Style(
											s.Width(s.Fill), s.Height(122), s.Align(s.Center), s.Justify(s.Center), s.Gap(6),
										).Children(func() {
											ui.Icon(icons.ArchiveZip).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.TextMuted))
											ui.Text(wb.tPeek("pack.drop_hint")).
												Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
										})
										return
									}
									ui.Column().Style(s.Width(s.Fill)).Children(func() {
										for idx, src := range items {
											itemCopy := src
											rowIdx := idx
											ui.Row().Style(
												s.Width(s.Fill),
												s.Height(28),
												s.Padding(0, 10),
												s.Gap(8),
												s.Align(s.Center),
												s.BorderWidth(0, 0, 1, 0),
												s.BorderColor(s.Palette.Border),
											).Children(func() {
												ic := icons.File
												if itemCopy.IsDir {
													ic = icons.Folder
												}
												ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
												ui.Text(itemCopy.Name).
													Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
												kindTag := explorer.FormatSize(itemCopy.Bytes)
												if itemCopy.IsDir {
													kindTag = wb.tPeek("pack.folder_tag", kindTag)
												}
												ui.Text(kindTag).
													Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
												renderSquareHeaderBtn("", icons.Close, wb.tPeek("pack.remove.tip", itemCopy.Name), func() {
													cur := slices.Clone(wb.PackSources.Peek())
													if rowIdx >= 0 && rowIdx < len(cur) {
														wb.PackSources.Set(slices.Delete(cur, rowIdx, rowIdx+1))
													}
												})
											})
										}
									})
								})
							})

							// 2. Format Preset Selector
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
									ui.Text(wb.tPeek("pack.step2")).
										Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))

									presets := []struct {
										key  string
										name string
										desc string
									}{
										{"tar.zst", ".tar.zst", wb.tPeek("pack.preset.tar_zst")},
										{"zip", ".zip", wb.tPeek("pack.preset.zip")},
										{"zip.zst", ".zip (Zstd)", wb.tPeek("pack.preset.zip_zst")},
										{"7z", ".7z", wb.tPeek("pack.preset.7z")},
										{"tar.xz", ".tar.xz", wb.tPeek("pack.preset.tar_xz")},
										{"tar.gz", ".tar.gz", wb.tPeek("pack.preset.tar_gz")},
										{"tar.bz2", ".tar.bz2", "BZip2"},
									}
									curPreset := wb.PackPreset.Get()
									ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
										for _, pr := range presets {
											pCopy := pr
											active := curPreset == pCopy.key
											bg := s.Palette.Background
											border := s.Palette.Border
											fg := s.Palette.Text
											if active {
												bg = s.Palette.Accent.Alpha(0.16)
												border = s.Palette.Accent
												fg = s.Palette.Accent
											}
											ui.ButtonBase().
												Label(pCopy.name).
												OnClick(func() {
													wb.PackPreset.Set(pCopy.key)
													if wb.PackCodec != nil {
														wb.PackCodec.Set("")
													}
												}).
												Style(
													s.Grow(1), s.Basis(0), s.Padding(6, 6), s.Gap(2), s.Radius(0),
													s.Align(s.Start), s.Background(bg),
													s.BorderWidth(1), s.BorderColor(border),
													s.Hover(s.Background(s.Palette.SurfaceHover)),
													s.Cursor(s.CursorPointer),
												).
												Children(func() {
													ui.Column().Style(s.Gap(1)).Children(func() {
														ui.Text(pCopy.name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(fg), s.SingleLine(true))
														ui.Text(pCopy.desc).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
													})
												})
										}
									})
									ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
										ui.Text(wb.tPeek("pack.more_formats")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmentedWrap(extendedFormatSegmentOptions, wb.PackPreset, func(_ string) {
											if wb.PackCodec != nil {
												wb.PackCodec.Set("")
											}
										})
									})
								})
							})

							// 3. Compression Speed, Split Volumes & Optional AES-256 Encryption
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								curFmt := wb.PackPreset.Get()
								ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
									ui.Row().Style(s.Align(s.Center), s.Wrap(true), s.Gap(6)).Children(func() {
										ui.Text(wb.tPeek("pack.speed")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "store", Label: wb.tPeek("settings.speed.store")},
											{Key: "fast", Label: wb.tPeek("settings.speed.fast")},
											{Key: "balanced", Label: wb.tPeek("settings.speed.balanced")},
											{Key: "maximum", Label: wb.tPeek("settings.speed.maximum")},
											{Key: "ultra", Label: wb.tPeek("settings.speed.ultra")},
										}, wb.PackSpeed, nil)
									})

									ui.Row().Style(s.Align(s.Center), s.Wrap(true), s.Gap(8)).Children(func() {
										if curFmt == "7z" && wb.PackSolid != nil {
											renderSquareSwitch(wb.PackSolid, wb.tPeek("pack.solid_7z"), nil)
										}
										if strings.HasPrefix(curFmt, "zip") || curFmt == "7z" {
											renderSquareSwitch(wb.PackEncryptAES, wb.tPeek("pack.encrypt_aes"), nil)
										}
										if curFmt == "7z" && wb.PackEncryptAES.Get() && wb.PackEncryptHeaders != nil {
											renderSquareSwitch(wb.PackEncryptHeaders, wb.tPeek("pack.encrypt_headers_7z"), nil)
										}
									})
								})
								if wb.PackCodec != nil {
									if codecOpts := codecOptionsForFormat(wb.tPeek("pack.codec.default"), curFmt); len(codecOpts) > 0 {
										ui.Row().Style(
											s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6),
										).Children(func() {
											ui.Text(wb.tPeek("pack.codec_override")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											renderSquareSegmentedWrap(codecOpts, wb.PackCodec, nil)
										})
									}
								}
								if curFmt == "7z" && wb.PackFilter != nil {
									ui.Row().Style(
										s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6),
									).Children(func() {
										ui.Text(wb.tPeek("pack.filter_7z")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "auto", Label: wb.tPeek("pack.filter.auto")},
											{Key: "none", Label: wb.tPeek("pack.filter.none")},
											{Key: "bcj", Label: wb.tPeek("pack.filter.bcj")},
											{Key: "arm64", Label: wb.tPeek("pack.filter.arm64")},
											{Key: "delta", Label: wb.tPeek("pack.filter.delta")},
										}, wb.PackFilter, nil)
									})
								}
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Gap(6)).Children(func() {
									ui.Text(wb.tPeek("enc.split")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "0", Label: wb.tPeek("settings.split.single")},
										{Key: "100M", Label: "100M"},
										{Key: "700M", Label: "700M"},
										{Key: "2G", Label: "2G"},
										{Key: "4092M", Label: "4092M"},
										{Key: "4480M", Label: "4480M"},
										{Key: "custom", Label: wb.tPeek("pack.split.custom_mb")},
									}, wb.PackSplitSize, nil)
									if wb.PackSplitSize.Get() == "custom" && wb.PackSplitCustomMB != nil {
										ui.Box().Style(s.Width(116)).Children(func() {
											input.Text(wb.PackSplitCustomMB, input.TextOptions{
												Placeholder: wb.tPeek("pack.custom_mb_ph"),
												OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
											})
										})
									}
								})
								ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Gap(10)).Children(func() {
									renderSquareSwitch(wb.PackCreateRecovery, wb.tPeek("pack.create_pvrec"), nil)
									curPackFmt := wb.PackPreset.Get()
									if strings.HasPrefix(curPackFmt, "zip") || curPackFmt == "7z" {
										renderSquareSwitch(wb.PackCreateSFX, wb.tPeek("pack.create_sfx"), nil)
									}
									if wb.PackSeparate != nil {
										renderSquareSwitch(wb.PackSeparate, wb.tPeek("pack.separate_archives"), nil)
										renderSquareSwitch(wb.PackFlatten, wb.tPeek("pack.flatten_paths"), nil)
										renderSquareSwitch(wb.PackFollowLinks, wb.tPeek("pack.follow_symlinks"), nil)
										renderSquareSwitch(wb.PackTestAfter, wb.tPeek("pack.verify_after"), nil)
										renderSquareSwitch(wb.PackDeleteSource, wb.tPeek("pack.delete_sources"), func(on bool) {
											if on && wb.PackTestAfter != nil {
												wb.PackTestAfter.Set(true)
											}
										})
									}
								})
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								curFmt := wb.PackPreset.Get()
								if (strings.HasPrefix(curFmt, "zip") || curFmt == "7z") && wb.PackCreateSFX.Get() {
									ui.Column().Style(
										s.Width(s.Fill), s.Padding(8, 10), s.Gap(6),
										s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
											ui.Text(wb.tPeek("pack.sfx_target")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											renderSquareSegmented([]input.SegmentOption{
												{Key: "auto", Label: wb.tPeek("pack.sfx_auto")},
												{Key: "posix", Label: wb.tPeek("pack.sfx_posix")},
												{Key: "windows", Label: wb.tPeek("pack.sfx_windows")},
											}, wb.PackSFXTarget, nil)
										})
										input.Text(wb.PackSFXBanner, input.TextOptions{
											Placeholder: wb.tPeek("pack.sfx_banner_ph"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
										})
									})
								}
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								curFmt := wb.PackPreset.Get()
								if (strings.HasPrefix(curFmt, "zip") || curFmt == "7z") && wb.PackEncryptAES.Get() {
									ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
										ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
											ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
												input.Password(wb.PackPassword, input.PasswordOptions{
													Placeholder: wb.tPeek("pack.pwd_placeholder"),
													OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
												})
											})
											ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
												input.Password(wb.PackPasswordConfirm, input.PasswordOptions{
													Placeholder: wb.tPeek("pack.pwd_confirm_placeholder"),
													OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
												})
											})
										})
										ui.Dynamic(func() {
											_ = wb.Language.Get()
											p1 := wb.PackPassword.Get()
											p2 := wb.PackPasswordConfirm.Get()
											if p2 != "" && p1 != p2 {
												ui.Text(wb.tPeek("pack.err.pwd_mismatch")).
													Style(s.FontSize(10.5), s.TextColor(s.Palette.Danger))
											}
										})
										ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Justify(s.End)).Children(func() {
											if entries := wb.PasswordBook.Get(); len(entries) > 0 {
												ui.ButtonBase().
													Label("Pick Saved Password").
													PopoverMenu(func(m *ui.Menu) {
														applySquareMenuTheme(m)
														for _, pe := range entries {
															entryCopy := pe
															lbl := entryCopy.Label
															if lbl == "" {
																lbl = "Saved Password"
															}
															m.Item(lbl).OnClick(func() {
																wb.PackPassword.Set(entryCopy.Password)
																wb.PackPasswordConfirm.Set(entryCopy.Password)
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
											if curPwd := wb.PackPassword.Get(); len(curPwd) >= 4 {
												renderSquareToolbarButton(wb.tPeek("pwdbook.save_this"), wb.tPeek("pwdbook.save_this"), icons.Lock, false, func() {
													wb.AddPasswordBookEntry("Pack", wb.PackPassword.Peek(), true)
												})
											}
										})
									})
								}
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								if wb.PackExclude != nil {
									ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
										ui.Text(wb.tPeek("pack.exclude_label")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.PackExclude, input.TextOptions{
											Placeholder: wb.tPeek("pack.exclude_ph"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
										})
									})
								}
								if resolvePackFormatSpec(wb.PackPreset.Get(), "").supportsComment {
									ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
										ui.Text(wb.tPeek("pack.comment_label")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.PackComment, input.TextOptions{
											Placeholder: wb.tPeek("pack.comment_placeholder"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
										})
									})
								}
							})
						})

						// Modal Footer
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							_ = wb.ArchiveEpoch.Get()
							writable, _, _ := wb.Session.CanMutateInPlace()
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(10, 16),
								s.Gap(8),
								s.Wrap(true),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background),
								s.BorderWidth(1, 0, 0, 0),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
									if writable && wb.PackAddMode != nil {
										ui.Text(wb.tPeek("pack.add_mode")).
											Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "replace", Label: wb.tPeek("pack.add_mode.replace")},
											{Key: "update", Label: wb.tPeek("pack.add_mode.update")},
											{Key: "freshen", Label: wb.tPeek("pack.add_mode.freshen")},
											{Key: "sync", Label: wb.tPeek("pack.add_mode.sync")},
										}, wb.PackAddMode, nil)
									}
								})
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("pack.close.tip"), nil, false, func() {
										wb.PackModal.Set(false)
									})
									if writable {
										renderSquareToolbarButton(wb.tPeek("pack.add_to_open"), wb.tPeek("pack.add_to_open.tip"), icons.FilePlus, false, func() {
											wb.AddQueuedPackSourcesToActiveArchive()
										})
									}
									renderSquareToolbarButton(wb.tPeek("pack.save_archive"), wb.tPeek("pack.save_archive.tip"), icons.ArchiveZip, true, func() {
										wb.triggerSaveAndExecutePack()
									})
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) triggerSaveAndExecutePack() {
	sources := slices.Clone(wb.PackSources.Peek())
	if len(sources) == 0 {
		wb.ToastMgr.Push(wb.tPeek("toast.no_items.title"), wb.tPeek("toast.no_items.msg"), feedback.ToneWarning)
		return
	}

	preset := wb.PackPreset.Peek()
	is7z := preset == "7z"
	encryptAES := (strings.HasPrefix(preset, "zip") || is7z) && wb.PackEncryptAES.Peek()
	solid7z := is7z && (wb.PackSolid == nil || wb.PackSolid.Peek())
	encHdrs7z := is7z && encryptAES && (wb.PackEncryptHeaders == nil || wb.PackEncryptHeaders.Peek())
	pwd := wb.PackPassword.Peek()
	if encryptAES {
		if len(pwd) < 4 {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("toast.pwd_short.msg"), feedback.ToneWarning)
			return
		}
		if pwd != wb.PackPasswordConfirm.Peek() {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("pack.pwd_mismatch"), feedback.ToneWarning)
			return
		}
	}

	createSFX := (strings.HasPrefix(preset, "zip") || is7z) && wb.PackCreateSFX != nil && wb.PackCreateSFX.Peek()
	sfxTarget := "auto"
	sfxBanner := ""
	if wb.PackSFXTarget != nil {
		sfxTarget = wb.PackSFXTarget.Peek()
	}
	if wb.PackSFXBanner != nil {
		sfxBanner = wb.PackSFXBanner.Peek()
	}

	ovCodec := ""
	if wb.PackCodec != nil {
		ovCodec = wb.PackCodec.Peek()
	}
	spec := resolvePackFormatSpec(preset, ovCodec)
	formatID, codecID, ext := spec.formatID, spec.defaultCodec, spec.outExt
	if createSFX {
		switch sfxTarget {
		case "windows":
			ext = ".exe"
		case "posix":
			ext = ".sh"
		default:
			ext = ".sfx"
		}
	}
	baseStem := strings.TrimSuffix(sources[0].Name, filepath.Ext(sources[0].Name))
	if sources[0].IsDir || baseStem == "" {
		baseStem = sources[0].Name
	}
	if len(sources) > 1 {
		baseStem += "-bundle"
	}
	defaultOut := filepath.Join(filepath.Dir(sources[0].Path), baseStem+ext)

	lvl := speedPresetToLevel(wb.PackSpeed.Peek())
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	comment := ""
	if spec.supportsComment {
		comment = wb.PackComment.Peek()
	}
	createRecovery := wb.PackCreateRecovery.Peek()

	inputs := make([]string, len(sources))
	for i, s := range sources {
		inputs[i] = s.Path
	}

	var (
		filter7z    string
		excludePats []string
	)
	if is7z && wb.PackFilter != nil {
		filter7z = wb.PackFilter.Peek()
	}
	if wb.PackExclude != nil {
		excludePats = parsePatternList(wb.PackExclude.Peek())
	}

	separate := wb.PackSeparate != nil && wb.PackSeparate.Peek()
	flatPaths := wb.PackFlatten != nil && wb.PackFlatten.Peek()
	followLinks := wb.PackFollowLinks != nil && wb.PackFollowLinks.Peek()
	deleteSources := wb.PackDeleteSource != nil && wb.PackDeleteSource.Peek()
	verifyAfter := deleteSources || (wb.PackTestAfter != nil && wb.PackTestAfter.Peek())
	customSplit := ""
	if wb.PackSplitCustomMB != nil {
		customSplit = wb.PackSplitCustomMB.Peek()
	}
	splitBytes := resolveSplitVolumeBytes(wb.PackSplitSize.Peek(), customSplit)

	if !separate && wb.PickSaveArchive == nil {
		return
	}
	if separate && wb.PickExtractDir == nil && wb.MainWin != nil {
		return
	}

	run := func() {
		var outPath string
		var outDir string
		if separate {
			outDir = filepath.Dir(sources[0].Path)
			if wb.PickExtractDir != nil {
				chosenDir, err := wb.PickExtractDir(outDir)
				if err != nil || strings.TrimSpace(chosenDir) == "" {
					return
				}
				outDir = chosenDir
			}
			wb.setLastDir(outDir)
			outPath = outDir
		} else {
			picked, err := wb.PickSaveArchive(defaultOut)
			if err != nil || strings.TrimSpace(picked) == "" {
				return
			}
			outPath = picked
			wb.setLastDir(filepath.Dir(outPath))
		}

		var jobID string
		wb.postUI(func() {
			wb.PackPassword.Set("")
			wb.PackPasswordConfirm.Set("")
			wb.PackComment.Set("")
			wb.PackCreateRecovery.Set(false)
			wb.PackModal.Set(false)
			jobID = wb.XferQueue.Enqueue(transfer.Job{
				Title:     "Pack " + filepath.Base(outPath),
				Subtitle:  fmt.Sprintf("%d source(s) · %s/%s", len(inputs), formatID, codecID),
				Direction: transfer.DirUpload,
				Status:    transfer.StatusRunning,
			})
			wb.StatusText.Set(wb.tPeek("status.packing", filepath.Base(outPath)))
		})

		encMode := vfs.EncryptNone
		var pwdBytes []byte
		if encryptAES {
			encMode = vfs.EncryptAES256
			pwdBytes = []byte(pwd)
		}

		var totalSrcBytes int64
		for _, src := range sources {
			totalSrcBytes += max(src.Bytes, 0)
		}

		packCtx, xferSeq := wb.BeginTransfer(
			"pack",
			filepath.Base(outPath),
			fmt.Sprintf("%d item(s) · %s/%s", len(inputs), formatID, codecID),
			totalSrcBytes,
			int64(len(inputs)),
		)
		stopTicker := make(chan struct{})
		go func() {
			ticker := time.NewTicker(45 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stopTicker:
					return
				case <-ticker.C:
					snap := wb.Session.Telemetry().Snapshot()
					wb.UpdateTransferProgress(xferSeq, snap)
					wb.postUI(func() {
						wb.XferQueue.UpdateProgress(jobID, snap.BytesDone, int64(snap.MBPerSec*1024*1024))
					})
				}
			}
		}()

		wOpts := vfs.WriteOptions{
			CodecID:        codecID,
			Filter:         filter7z,
			Level:          lvl,
			Concurrency:    max(workers, 0),
			Encryption:     encMode,
			EncryptHeaders: encHdrs7z,
			Solid:          solid7z,
			Password:       pwdBytes,
			SplitBytes:     splitBytes,
		}

		var (
			res  engine.PackResult
			pErr error
		)
		if separate {
			eachRes, eErr := engine.ExecutePackEach(packCtx, engine.PackEachJob{
				OutputDir:           outDir,
				FormatID:            formatID,
				CreateSFX:           createSFX,
				SFXTarget:           sfxTarget,
				SFXBanner:           sfxBanner,
				FlattenPaths:        flatPaths,
				DereferenceSymlinks: followLinks,
				TestAfterPack:       verifyAfter,
				DeleteSources:       deleteSources,
				Inputs:              inputs,
				ExcludePatterns:     excludePats,
				Comment:             comment,
				WriteOpts:           wOpts,
				Telemetry:           wb.Session.Telemetry(),
			})
			pErr = eErr
			res = engine.PackResult{
				OutputFiles:  eachRes.OutputFiles,
				EntriesCount: eachRes.TotalEntries,
				RawBytes:     eachRes.TotalRawBytes,
			}
			if eErr == nil && createRecovery && splitBytes <= 0 {
				for _, of := range eachRes.OutputFiles {
					_ = wb.createSidecarRecoveryForFile(of, 10)
				}
			}
		} else {
			res, pErr = engine.ExecutePack(packCtx, engine.PackJob{
				OutputPath:          outPath,
				FormatID:            formatID,
				Inputs:              inputs,
				ExcludePatterns:     excludePats,
				Comment:             comment,
				CreateSFX:           createSFX,
				SFXTarget:           sfxTarget,
				SFXBanner:           sfxBanner,
				FlattenPaths:        flatPaths,
				DereferenceSymlinks: followLinks,
				TestAfterPack:       verifyAfter,
				DeleteSources:       deleteSources,
				WriteOpts:           wOpts,
				Telemetry:           wb.Session.Telemetry(),
			})
			if pErr == nil && createRecovery && splitBytes <= 0 {
				_ = wb.createSidecarRecoveryForFile(outPath, 10)
			}
		}
		close(stopTicker)
		wb.FinishTransfer(xferSeq)

		wb.postUI(func() {
			if pErr != nil {
				if errors.Is(pErr, context.Canceled) {
					wb.StatusText.Set(wb.tPeek("status.pack_canceled"))
					return
				}
				wb.ToastMgr.Push(wb.tPeek("toast.pack_fail.title"), pErr.Error(), feedback.ToneDanger)
				wb.StatusText.Set(wb.tPeek("status.pack_failed", pErr.Error()))
				return
			}
			wb.XferQueue.UpdateProgress(jobID, max(res.RawBytes, 1), 0)
			targetLabel := filepath.Base(outPath)
			if separate {
				targetLabel = fmt.Sprintf("%d archives in %s", len(res.OutputFiles), filepath.Base(outDir))
			}
			wb.ToastMgr.Push(
				wb.tPeek("toast.pack_done.title"),
				wb.tPeek("toast.pack_done.msg", res.EntriesCount, targetLabel),
				feedback.ToneSuccess,
			)
			wb.StatusText.Set(wb.tPeek("status.packed", outPath, res.EntriesCount))
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}
