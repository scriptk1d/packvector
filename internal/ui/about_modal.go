// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"runtime"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/updater"
)

// OpenAboutModal opens the About & Online Updates dialog and optionally starts a live check.
func (wb *Workbench) OpenAboutModal(autoCheck bool) {
	wb.AboutModal.Set(true)
	if autoCheck && !wb.Updater.Checking.Peek() && !wb.Updater.Downloading.Peek() {
		wb.CheckForUpdatesAsync(false)
	}
}

func (wb *Workbench) renderAboutModal() {
	ui.Show(wb.AboutModal.Get, func() {
		ui.Box().
			OnClick(func() {
				if !wb.Updater.Downloading.Peek() && !wb.Updater.Applying.Peek() {
					wb.AboutModal.Set(false)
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
						s.Width(640),
						s.MaxWidth(s.Percent(94)),
						s.MaxHeight(s.Percent(90)),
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
							s.Width(s.Fill),
							s.Padding(12, 16),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Shield).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Text(wb.t("about.dialog_title")).
									Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("common.close"), func() {
								if !wb.Updater.Downloading.Peek() && !wb.Updater.Applying.Peek() {
									wb.AboutModal.Set(false)
								}
							})
						})

						// Scrollable Body
						ui.ScrollView().Style(
							s.Width(s.Fill),
							s.Grow(1),
							s.MinHeight(0),
							s.Padding(14, 16),
						).Children(func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								wb.renderAboutModalBody()
							})
						})

						// Footer
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(10, 16),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(1, 0, 0, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							renderSquareToolbarButton(wb.tPeek("about.copy_info"), wb.tPeek("about.copy_info"), icons.Copy, false, func() {
								wb.CopyTextToClipboard(wb.tPeek("about.dialog_title"), FormatVersionAndSystemReport())
							})
							renderSquareToolbarButton(wb.tPeek("common.close"), wb.tPeek("common.close"), nil, false, func() {
								if !wb.Updater.Downloading.Peek() && !wb.Updater.Applying.Peek() {
									wb.AboutModal.Set(false)
								}
							})
						})
					})
			})
	})

	wb.renderPackagePickerModal()
	wb.renderUpdateRestartConfirmModal()
}

func updaterMethodBadge(wb *Workbench, m updater.InstallMethod) (string, badge.Tone) {
	switch m {
	case updater.InstallDEB:
		return wb.tPeek("upd.env_deb"), badge.ToneAccent
	case updater.InstallRPM:
		return wb.tPeek("upd.env_rpm"), badge.ToneAccent
	case updater.InstallAppImage:
		return wb.tPeek("upd.env_appimage"), badge.ToneAccent
	case updater.InstallFlatpak:
		return wb.tPeek("upd.env_flatpak"), badge.ToneWarning
	case updater.InstallWinSetup:
		return wb.tPeek("upd.env_win_setup"), badge.ToneAccent
	case updater.InstallMacApp:
		return wb.tPeek("upd.env_mac_app"), badge.ToneAccent
	case updater.InstallPortable:
		return wb.tPeek("upd.env_portable"), badge.ToneNeutral
	default:
		return "", badge.ToneNeutral
	}
}

func updaterFormatBadge(f updater.PackageFormat) string {
	switch f {
	case updater.FormatRPM:
		return "RPM"
	case updater.FormatDEB:
		return "DEB"
	case updater.FormatAppImage:
		return "AppImage"
	case updater.FormatTarZst:
		return "TAR.ZST"
	case updater.FormatPortableTar, updater.FormatStandaloneTar:
		return "TAR.GZ"
	case updater.FormatWinSetup:
		return "Setup EXE"
	case updater.FormatWinMSI:
		return "MSI"
	case updater.FormatPortableZip:
		return "Portable ZIP"
	case updater.FormatDMG:
		return "DMG"
	case updater.FormatMacAppZip:
		return "macOS ZIP"
	case updater.FormatWinExe:
		return "EXE"
	default:
		return strings.ToUpper(string(f))
	}
}

func (wb *Workbench) renderAboutModalBody() {
	u := wb.Updater
	caps := simd.Capabilities()

	ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
		// 1. Brand Hero & Live Online Update Card
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(14, 16),
			s.Gap(10),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(10), s.Wrap(true)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
					ui.Icon(svgPackVectorTitleGlyph).Style(s.Width(30), s.Height(30), s.TextColor(s.Palette.Accent))
					ui.Column().Style(s.Gap(2)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
							ui.Text(updater.AppName).Style(s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							badge.Pill("v"+updater.AppVersion, badge.ToneAccent)
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								res := u.Result.Get()
								method := res.Env.Method
								if updater.IsFlatpakBuild() {
									method = updater.InstallFlatpak
								}
								if lbl, tone := updaterMethodBadge(wb, method); lbl != "" {
									badge.Pill(lbl, tone)
								}
								if !updater.IsFlatpakBuild() && res.Env.GOOS == "linux" && res.Env.TargetDir != "" && !res.Env.DirWritable &&
									res.Env.Method != updater.InstallDEB && res.Env.Method != updater.InstallRPM && res.Env.Method != updater.InstallFlatpak {
									badge.Pill(wb.tPeek("upd.env_readonly_dir"), badge.ToneWarning)
								}
							})
						})
						ui.Text(fmt.Sprintf("%s/%s · %s", runtime.GOOS, runtime.GOARCH, strings.TrimSuffix(caps.PrimarySIMD, " (Goasm)"))).
							Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
					})
				})

				if !updater.IsFlatpakBuild() {
					ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
						renderSquareSegmented([]input.SegmentOption{
							{Key: string(updater.ChannelStable), Label: wb.tPeek("upd.channel_stable")},
							{Key: string(updater.ChannelPrerelease), Label: wb.tPeek("upd.channel_prerelease")},
						}, wb.SettingUpdateChannel, func(v string) {
							wb.SetUpdateChannel(updater.NormalizeChannel(v), true)
						})
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							busy := u.Checking.Get() || u.Downloading.Get()
							lbl := wb.tPeek("upd.btn_check")
							if u.Checking.Get() {
								lbl = wb.tPeek("upd.checking")
							}
							renderSquareToolbarButtonState(lbl, updater.DefaultReleasesURL, icons.Refresh, !busy, busy, func() {
								if !busy {
									wb.CheckForUpdatesAsync(false)
								}
							})
							if u.Checking.Get() {
								renderSquareToolbarButton(wb.tPeek("upd.cancel_check"), wb.tPeek("upd.cancel_check"), icons.Close, false, func() {
									wb.CancelUpdateCheck()
								})
							}
						})
					})
				}
			})

			ui.Text(wb.tPeek("about.tagline")).
				Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

			if updater.IsFlatpakBuild() {
				ui.Text(wb.tPeek("upd.flatpak_managed_msg")).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
			}

			// Live Online Update Result & Scrollable Visual Changelog
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				res := u.Result.Get()
				if res.Status == "" || res.Status == updater.StatusIdle {
					return
				}
				selCand := u.SelectedCand.Get()
				isDL := u.Downloading.Get()
				dlProg := u.DownloadProgress.Get()
				dlErr := u.DownloadError.Get()
				readyDL := u.Downloaded.Get()

				activeName := selCand.Asset.Name
				activeSize := selCand.Asset.Size
				if activeName == "" {
					activeName = res.AssetName
					activeSize = res.AssetSize
				}

				statusCol := s.Palette.TextMuted
				msg := wb.tPeek("upd.checking")
				switch res.Status {
				case updater.StatusUpToDate:
					statusCol = s.Palette.Success
					if res.Channel == updater.ChannelPrerelease {
						msg = wb.tPeek("upd.up_to_date_beta") + " (v" + updater.AppVersion + ")"
					} else {
						msg = wb.tPeek("upd.up_to_date") + " (v" + updater.AppVersion + ")"
					}
				case updater.StatusUpdateAvailable:
					statusCol = s.Palette.Accent
					if res.IsChannelRollback {
						msg = wb.tPeek("upd.rollback_stable_fmt", res.LatestVersion, res.CurrentVersion)
					} else if res.Prerelease {
						statusCol = s.Palette.Warning
						msg = wb.tPeek("upd.available_beta_fmt", res.LatestVersion, res.CurrentVersion)
					} else {
						msg = wb.tPeek("upd.available_fmt", res.LatestVersion, res.CurrentVersion)
					}
					if pub := strings.TrimSpace(res.PublishedAt); pub != "" {
						if len(pub) >= 10 && pub[4] == '-' && pub[7] == '-' {
							pub = pub[:10]
						}
						msg += " · " + pub
					}
				case updater.StatusNoReleaseYet:
					statusCol = s.Palette.TextMuted
					msg = wb.tPeek("upd.no_release_yet") + " (v" + updater.AppVersion + ")"
				case updater.StatusError:
					statusCol = s.Palette.Danger
					msg = wb.tPeek("upd.err_fmt", res.ErrorMessage)
				}

				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Gap(8),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					// Row 1: Status Headline + Primary Action Buttons
					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8), s.Wrap(true)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Grow(1), s.MinWidth(160), s.Wrap(true)).Children(func() {
							if res.Prerelease && res.Status == updater.StatusUpdateAvailable {
								badge.Pill(wb.tPeek("upd.badge_prerelease"), badge.ToneWarning)
							}
							ui.Text(msg).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(statusCol))
						})
						ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
							if res.Status == updater.StatusUpdateAvailable {
								if res.Env.Method == updater.InstallFlatpak {
									badge.Pill(wb.tPeek("upd.env_flatpak"), badge.ToneWarning)
								} else if isDL {
									renderSquareToolbarButton(wb.tPeek("upd.btn_cancel_dl"), wb.tPeek("upd.btn_cancel_dl"), icons.Close, false, func() {
										wb.CancelUpdateDownload()
									})
								} else if readyDL != nil && readyDL.Asset.Name == activeName && activeName != "" {
									renderSquareToolbarButton(wb.tPeek("upd.btn_restart_now"), wb.tPeek("upd.btn_restart_now"), icons.Refresh, true, func() {
										u.ApplyError.Set("")
										u.RestartModalOpen.Set(true)
									})
								} else {
									dlLbl := wb.tPeek("upd.btn_download")
									if res.IsChannelRollback {
										dlLbl = wb.tPeek("upd.btn_switch_to_stable")
									} else if res.Prerelease {
										dlLbl = wb.tPeek("upd.btn_install_prerelease")
									}
									renderSquareToolbarButton(dlLbl, activeName, icons.Check, true, func() {
										wb.StartUpdateDownload()
									})
								}
							}
							targetPage := res.HTMLURL
							if targetPage == "" {
								targetPage = updater.DefaultReleasesURL
							}
							renderSquareHeaderBtn(wb.tPeek("upd.btn_open_releases"), icons.Float, targetPage, func() {
								wb.OpenExternalURL(targetPage)
							})
						})
					})

					if res.Status == updater.StatusUpdateAvailable && res.Env.Method == updater.InstallFlatpak {
						ui.Text(wb.tPeek("upd.flatpak_managed_msg")).
							Style(s.FontSize(10.5), s.TextColor(s.Palette.Warning), s.Width(s.Fill))
					}

					// Row 1b: Proactive Pre-release hint when on Stable channel and a newer Beta exists
					if res.Channel == updater.ChannelStable && res.AltPrereleaseVersion != "" && !isDL {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(6, 8),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Gap(8),
							s.Background(s.Palette.Warning.Alpha(0.10)),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Warning.Alpha(0.30)),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Grow(1)).Children(func() {
								badge.Pill(wb.tPeek("upd.badge_prerelease"), badge.ToneWarning)
								ui.Text(wb.tPeek("upd.alt_beta_hint_fmt", res.AltPrereleaseVersion)).
									Style(s.FontSize(10.5), s.TextColor(s.Palette.Text))
							})
							renderSquareHeaderBtn(wb.tPeek("upd.btn_switch_to_beta"), icons.Refresh, wb.tPeek("upd.channel_prerelease"), func() {
								wb.SetUpdateChannel(updater.ChannelPrerelease, true)
							})
						})
					}

					// Row 2: Matched Package Metadata & Candidate Switcher
					if res.Status == updater.StatusUpdateAvailable && activeName != "" {
						goosDisp := res.Env.GOOS
						if goosDisp == "" {
							goosDisp = runtime.GOOS
						}
						goarchDisp := res.Env.GOARCH
						if goarchDisp == "" {
							goarchDisp = runtime.GOARCH
						}
						pkgText := fmt.Sprintf("%s/%s · %s", goosDisp, goarchDisp, activeName)
						if activeSize > 0 {
							pkgText += " (" + explorer.FormatSize(activeSize) + ")"
						}
						ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8), s.Wrap(true)).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Grow(1), s.MinWidth(140)).Children(func() {
								if fmtLbl := updaterFormatBadge(selCand.Format); fmtLbl != "" {
									badge.Pill(fmtLbl, badge.ToneNeutral)
								}
								ui.Text(pkgText).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							})
							if len(res.Candidates) > 1 && !isDL {
								renderSquareHeaderBtn(wb.tPeek("upd.btn_switch_pkg"), icons.Refresh, activeName, func() {
									u.PackagePickerOpen.Set(true)
								})
							}
						})
					}

					// Row 3: Live Download Progress Bar / Ready Badge / Error
					if isDL {
						ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
							progText := wb.tPeek("upd.dl_verifying")
							if !dlProg.Verifying {
								totDisp := "?"
								if dlProg.Total > 0 {
									totDisp = explorer.FormatSize(dlProg.Total)
								}
								progText = wb.tPeek("upd.dl_progress_fmt", explorer.FormatSize(dlProg.Downloaded), totDisp, dlProg.Percent)
								if dlProg.BytesPerSec > 0 {
									progText += " · " + explorer.FormatSize(dlProg.BytesPerSec) + "/s"
								}
							}
							feedback.Progress(float32(dlProg.Percent), feedback.ToneAccent, progText)
						})
					} else if dlErr != "" {
						ui.Text(dlErr).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
					} else if readyDL != nil && readyDL.Asset.Name == activeName && activeName != "" {
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							badge.Pill(wb.tPeek("upd.dl_ready_badge"), badge.ToneSuccess)
							if readyDL.SHA256Verified {
								badge.Pill(wb.tPeek("upd.sha256_verified"), badge.ToneSuccess)
							}
						})
					}

					// Row 4: Concise Scrollable Visual Changelog
					if res.Status == updater.StatusUpdateAvailable && (len(res.Changelog.Items) > 0 || res.Changelog.CompareURL != "") {
						wb.renderUpdateChangelogBox(res.Changelog)
					}
				})
			})
		})

		// 2. Author, Repository & Links Card
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(12, 16),
			s.Gap(8),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text(wb.tPeek("about.sec_author")).
				Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
			wb.renderAboutLinkRow(wb.tPeek("about.author_label"), updater.AppAuthor, "", nil, nil)
			wb.renderAboutLinkRow(
				wb.tPeek("upd.repo_label"),
				"github.com/"+updater.AppGitHubRepoSlug,
				updater.AppGitHubRepoURL,
				func() { wb.OpenExternalURL(updater.AppGitHubRepoURL) },
				func() { wb.CopyTextToClipboard(wb.tPeek("upd.repo_label"), updater.AppGitHubRepoURL) },
			)
			wb.renderAboutLinkRow(
				"GitHub",
				"github.com/"+updater.AppGitHubHandle,
				updater.AppGitHubURL,
				func() { wb.OpenExternalURL(updater.AppGitHubURL) },
				func() { wb.CopyTextToClipboard("GitHub", updater.AppGitHubURL) },
			)
			wb.renderAboutLinkRow(
				"X (Twitter)",
				"@"+updater.AppXHandle+"  (x.com/"+updater.AppXHandle+")",
				updater.AppXURL,
				func() { wb.OpenExternalURL(updater.AppXURL) },
				func() { wb.CopyTextToClipboard("X", updater.AppXURL) },
			)
		})

		// 3. Copyright & Open-Source License Card
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(12, 16),
			s.Gap(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
				ui.Text(wb.tPeek("about.sec_copyright")).
					Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
				badge.Pill(updater.AppLicenseName, badge.ToneSuccess)
			})
			ui.Text(updater.AppCopyright).
				Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			ui.Text(wb.tPeek("about.license_notice")).
				Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
		})
	})
}

func (wb *Workbench) renderUpdateChangelogBox(cl updater.ParsedChangelog) {
	ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(wb.tPeek("upd.changelog_title")).
				Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			if cl.CompareURL != "" {
				renderSquareHeaderBtn(wb.tPeek("upd.full_changelog"), icons.Float, cl.CompareURL, func() {
					wb.OpenExternalURL(cl.CompareURL)
				})
			}
		})
		ui.Box().Style(
			s.Width(s.Fill),
			s.MaxHeight(150),
			s.Padding(8, 10),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(134)).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					lastSec := ""
					for _, item := range cl.Items {
						if item.Section != "" && item.Section != lastSec {
							lastSec = item.Section
							ui.Text(item.Section).Style(s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
						}
						ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Start)).Children(func() {
							ui.Text("-").Style(s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(1)).Children(func() {
								if item.Title != "" && item.Summary != "" {
									ui.Text(item.Title).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
									ui.Text(item.Summary).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								} else if item.Title != "" {
									ui.Text(item.Title).Style(s.FontSize(10.5), s.TextColor(s.Palette.Text))
								} else {
									ui.Text(item.Summary).Style(s.FontSize(10.5), s.TextColor(s.Palette.Text))
								}
							})
						})
					}
				})
			})
		})
	})
}

func (wb *Workbench) renderAboutLinkRow(label, displayValue, tip string, onOpen, onCopy func()) {
	ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Text(label).Style(s.Width(104), s.Shrink(0), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		ui.Text(displayValue).Style(
			s.Font("monospace"),
			s.FontSize(11),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Palette.Text),
			s.SingleLine(true),
			s.Grow(1),
			s.MinWidth(0),
		)
		if onOpen != nil || onCopy != nil {
			ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
				if onOpen != nil {
					renderSquareHeaderBtn("", icons.Float, tip, onOpen)
				}
				if onCopy != nil {
					renderSquareHeaderBtn("", icons.Copy, wb.tPeek("about.copy_link"), onCopy)
				}
			})
		}
	})
}

func (wb *Workbench) renderPackagePickerModal() {
	ui.Show(wb.Updater.PackagePickerOpen.Get, func() {
		ui.Box().
			OnClick(func() {
				wb.Updater.PackagePickerOpen.Set(false)
			}).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.62)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(520),
						s.MaxWidth(s.Percent(92)),
						s.MaxHeight(s.Percent(84)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.55)}),
					).
					Children(func() {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(12, 16),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(wb.t("upd.pkg_picker_title")).
								Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("common.close"), func() {
								wb.Updater.PackagePickerOpen.Set(false)
							})
						})

						ui.Dynamic(func() {
							_ = wb.Language.Get()
							res := wb.Updater.Result.Get()
							sel := wb.Updater.SelectedCand.Get()

							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10)).Children(func() {
								ui.Text(wb.tPeek("upd.pkg_picker_desc")).
									Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

								ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(300)).Children(func() {
									ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
										for _, cand := range res.Candidates {
											c := cand
											active := sel.Asset.Name == c.Asset.Name
											borderCol := s.Palette.Border
											bgCol := s.Palette.Background
											if active {
												borderCol = s.Palette.Accent
												bgCol = s.Palette.Accent.Alpha(0.08)
											}
											ui.Row().
												OnClick(func() {
													wb.StartUpdateCandidateDownload(c)
												}).
												Style(
													s.Width(s.Fill),
													s.Padding(8, 10),
													s.Align(s.Center),
													s.Justify(s.SpaceBetween),
													s.Gap(8),
													s.Background(bgCol),
													s.BorderWidth(1),
													s.BorderColor(borderCol),
													s.Cursor(s.CursorPointer),
												).
												Children(func() {
													ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(3)).Children(func() {
														ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
															if fmtLbl := updaterFormatBadge(c.Format); fmtLbl != "" {
																badge.Pill(fmtLbl, badge.ToneAccent)
															}
															if c.Recommended {
																badge.Pill(wb.tPeek("upd.pkg_recommended"), badge.ToneSuccess)
															}
															if c.Asset.Size > 0 {
																ui.Text(explorer.FormatSize(c.Asset.Size)).
																	Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
															}
														})
														ui.Text(c.Asset.Name).
															Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
													})
													renderSquareToolbarButton(wb.tPeek("upd.btn_download"), c.Asset.Name, icons.Check, active, func() {
														wb.StartUpdateCandidateDownload(c)
													})
												})
										}
									})
								})

								ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
									renderSquareToolbarButton(wb.tPeek("common.close"), wb.tPeek("common.close"), nil, false, func() {
										wb.Updater.PackagePickerOpen.Set(false)
									})
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) renderUpdateRestartConfirmModal() {
	ui.Show(wb.Updater.RestartModalOpen.Get, func() {
		ui.Box().
			OnClick(func() {
				if !wb.Updater.Applying.Peek() {
					wb.Updater.RestartModalOpen.Set(false)
				}
			}).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.62)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(520),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.55)}),
					).
					Children(func() {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(12, 16),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(wb.t("upd.restart_title")).
								Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("common.close"), func() {
								if !wb.Updater.Applying.Peek() {
									wb.Updater.RestartModalOpen.Set(false)
								}
							})
						})

						ui.Dynamic(func() {
							_ = wb.Language.Get()
							dl := wb.Updater.Downloaded.Get()
							applying := wb.Updater.Applying.Get()
							applyErr := wb.Updater.ApplyError.Get()
							curTargetDir := strings.TrimSpace(wb.Updater.TargetInstallDir.Get())
							assetStr := ""
							desc := wb.tPeek("upd.restart_desc", updater.AppVersion)
							effectiveDir := ""
							needSudo := false
							isSysPkg := false
							isWinSetup := false
							showWinDir := false
							if dl != nil {
								assetStr = dl.Asset.Name
								desc = updaterConfirmDescription(wb, *dl, curTargetDir)
								optsPreview := updater.ApplyOptions{TargetInstallDir: curTargetDir}
								effectiveDir = updater.ResolveEffectiveInstallDir(*dl, optsPreview)
								needSudo = updater.RequiresElevation(*dl, optsPreview)
								isSysPkg = dl.Format == updater.FormatDEB || dl.Format == updater.FormatRPM
								isWinSetup = dl.Format == updater.FormatWinSetup || dl.Format == updater.FormatWinMSI
								showWinDir = dl.Env.GOOS == "windows" || isWinSetup
							}
							if looksLikeElevationError(applyErr) {
								needSudo = true
							}

							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10)).Children(func() {
								ui.Text(desc).
									Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Width(s.Fill))

								if assetStr != "" {
									ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
										if dl != nil && dl.SHA256Verified {
											badge.Pill(wb.tPeek("upd.sha256_verified"), badge.ToneSuccess)
										}
										if dl != nil {
											if fmtLbl := updaterFormatBadge(dl.Format); fmtLbl != "" {
												badge.Pill(fmtLbl, badge.ToneAccent)
											}
										}
										ui.Text(assetStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									})
								}

								if effectiveDir != "" {
									ui.Row().Style(s.Width(s.Fill), s.Padding(6, 8), s.Align(s.Center), s.Gap(6), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
										ui.Text(wb.tPeek("upd.target_dir_label")+":").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
										ui.Text(effectiveDir).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
									})
								}

								if showWinDir && dl != nil {
									ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
										input.Text(wb.Updater.TargetInstallDir, input.TextOptions{
											Label:       wb.tPeek("upd.win_dir_label"),
											Placeholder: dl.Env.TargetDir,
											Height:      30,
											Clearable:   true,
											Disabled:    applying,
										})
										ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.End), s.Gap(6)).Children(func() {
											if wb.PickExtractDir != nil {
												renderSquareHeaderBtn(wb.tPeek("common.browse"), icons.FolderOpen, wb.tPeek("upd.win_dir_label"), func() {
													if !applying {
														wb.pickUpdaterInstallDir()
													}
												})
											}
											if dl.Env.TargetDir != "" {
												renderSquareHeaderBtn(wb.tPeek("upd.btn_reset_dir"), icons.Refresh, dl.Env.TargetDir, func() {
													if !applying {
														wb.Updater.TargetInstallDir.Set(dl.Env.TargetDir)
													}
												})
											}
										})
									})
								}

								if needSudo {
									sudoHint := wb.tPeek("upd.sudo_opt_hint")
									if isSysPkg {
										sudoHint = wb.tPeek("upd.sudo_pkg_hint")
									}
									ui.Column().Style(
										s.Width(s.Fill),
										s.Padding(8, 10),
										s.Gap(8),
										s.Background(s.Palette.Warning.Alpha(0.08)),
										s.BorderWidth(1),
										s.BorderColor(s.Palette.Warning.Alpha(0.35)),
									).Children(func() {
										ui.Text(sudoHint).
											Style(s.FontSize(10.5), s.TextColor(s.Palette.Warning), s.Width(s.Fill))
										input.Password(wb.Updater.SudoPassword, input.PasswordOptions{
											Label:       wb.tPeek("upd.sudo_label"),
											Placeholder: wb.tPeek("upd.sudo_placeholder"),
											Height:      32,
											AutoFocus:   true,
											Disabled:    applying,
											OnSubmit: func() {
												if !applying {
													wb.ConfirmApplyAndRestartUpdate()
												}
											},
										})
									})
								}

								if applyErr != "" {
									ui.Text(applyErr).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
								}

								ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8), s.Wrap(true)).Children(func() {
									renderSquareToolbarButton(wb.tPeek("upd.btn_later"), wb.tPeek("upd.btn_later"), nil, false, func() {
										if !applying {
											wb.Updater.RestartModalOpen.Set(false)
										}
									})
									if isWinSetup {
										renderSquareToolbarButton(wb.tPeek("upd.btn_setup_wizard"), wb.tPeek("upd.btn_setup_wizard"), icons.Float, false, func() {
											if !applying {
												wb.ConfirmApplyWithMode(true)
											}
										})
									}
									lbl := wb.tPeek("upd.btn_restart_now")
									if applying {
										lbl = wb.tPeek("upd.applying")
									}
									renderSquareToolbarButton(lbl, lbl, icons.Refresh, !applying, func() {
										if !applying {
											wb.ConfirmApplyAndRestartUpdate()
										}
									})
								})
							})
						})
					})
			})
	})
}
