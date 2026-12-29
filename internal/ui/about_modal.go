// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/egoist/mygo"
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

// UpdaterUIState holds reactive signals for non-blocking GitHub Release update checks,
// SHA-256-verified streaming downloads, and atomic 1-click self-update & restart.
type UpdaterUIState struct {
	Checking         *ui.Signal[bool]
	Result           *ui.Signal[updater.Result]
	Downloading      *ui.Signal[bool]
	DownloadProgress *ui.Signal[updater.DownloadProgress]
	DownloadError    *ui.Signal[string]
	Downloaded       *ui.Signal[*updater.DownloadedUpdate]

	RestartModalOpen *ui.Signal[bool]
	Applying         *ui.Signal[bool]
	ApplyError       *ui.Signal[string]

	checkMu     sync.Mutex
	checkCancel context.CancelFunc
	checkGen    atomic.Uint64
	dlMu        sync.Mutex
	dlCancel    context.CancelFunc

	// Optional test overrides (nil in production).
	CheckConfigOverride *updater.Config
	ApplyUpdateOverride func(dl updater.DownloadedUpdate) (updater.ApplyResult, error)
	RelaunchOverride    func(binPath string, args []string) error
}

func newUpdaterUIState() *UpdaterUIState {
	return &UpdaterUIState{
		Checking:         ui.NewSignal(false),
		Result:           ui.NewSignalFunc(updater.Result{Status: updater.StatusIdle, CurrentVersion: updater.AppVersion}, nil),
		Downloading:      ui.NewSignal(false),
		DownloadProgress: ui.NewSignalFunc(updater.DownloadProgress{}, nil),
		DownloadError:    ui.NewSignal(""),
		Downloaded:       ui.NewSignalFunc[*updater.DownloadedUpdate](nil, nil),
		RestartModalOpen: ui.NewSignal(false),
		Applying:         ui.NewSignal(false),
		ApplyError:       ui.NewSignal(""),
	}
}

// OpenAboutModal opens the About & Online Updates dialog and optionally starts a live check.
func (wb *Workbench) OpenAboutModal(autoCheck bool) {
	wb.AboutModal.Set(true)
	if autoCheck && !wb.Updater.Checking.Peek() && !wb.Updater.Downloading.Peek() {
		wb.CheckForUpdatesAsync(false)
	}
}

// EffectiveUpdateChannel returns the persisted update channel ("stable" or "prerelease").
func (wb *Workbench) EffectiveUpdateChannel() updater.Channel {
	if wb == nil || wb.SettingUpdateChannel == nil {
		return updater.ChannelStable
	}
	return updater.NormalizeChannel(wb.SettingUpdateChannel.Peek())
}

// SetUpdateChannel switches and persists the preferred update channel ("stable" or "prerelease").
func (wb *Workbench) SetUpdateChannel(ch updater.Channel, triggerCheck bool) {
	norm := updater.NormalizeChannel(string(ch))
	if wb.SettingUpdateChannel != nil {
		wb.SettingUpdateChannel.Set(string(norm))
		wb.ApplyAndSaveSettings()
	}
	if wb.Updater.Downloading.Peek() {
		wb.CancelUpdateDownload()
	}
	wb.Updater.Downloaded.Set(nil)
	wb.Updater.DownloadError.Set("")
	wb.Updater.ApplyError.Set("")
	if triggerCheck {
		wb.CheckForUpdatesAsync(false)
	}
}

// CheckForUpdatesAsync checks GitHub Releases for the latest PackVector version without blocking UI.
func (wb *Workbench) CheckForUpdatesAsync(openAbout bool) {
	u := wb.Updater
	ch := wb.EffectiveUpdateChannel()

	cfg := updater.Config{Channel: ch}
	if u.CheckConfigOverride != nil {
		cfg = *u.CheckConfigOverride
		if cfg.Channel == "" {
			cfg.Channel = ch
		} else {
			ch = updater.NormalizeChannel(string(cfg.Channel))
			cfg.Channel = ch
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), updater.DefaultTimeout)
	u.checkMu.Lock()
	if u.checkCancel != nil {
		u.checkCancel()
	}
	u.checkCancel = cancel
	gen := u.checkGen.Add(1)
	u.checkMu.Unlock()

	wb.postUI(func() {
		if openAbout {
			wb.AboutModal.Set(true)
		}
		u.Checking.Set(true)
		u.DownloadError.Set("")
		u.ApplyError.Set("")
		u.Downloaded.Set(nil)
		u.Result.Set(updater.Result{
			Status:         updater.StatusChecking,
			Channel:        ch,
			CurrentVersion: updater.AppVersion,
		})
	})

	run := func() {
		res := updater.CheckLatestWithConfig(ctx, updater.AppVersion, cfg)
		cancel()
		if ctx.Err() != nil && u.checkGen.Load() != gen {
			return
		}
		wb.postUI(func() {
			if u.checkGen.Load() != gen {
				return
			}
			u.Checking.Set(false)
			u.Result.Set(res)
			switch res.Status {
			case updater.StatusUpdateAvailable:
				if res.IsChannelRollback {
					wb.StatusText.Set(wb.tPeek("upd.rollback_stable_fmt", res.LatestVersion, res.CurrentVersion))
				} else if res.Prerelease {
					wb.StatusText.Set(wb.tPeek("upd.available_beta_fmt", res.LatestVersion, res.CurrentVersion))
				} else {
					wb.StatusText.Set(wb.tPeek("upd.available_fmt", res.LatestVersion, res.CurrentVersion))
				}
			case updater.StatusUpToDate:
				wb.StatusText.Set(wb.tPeek("upd.up_to_date") + " (v" + updater.AppVersion + ")")
			case updater.StatusNoReleaseYet:
				wb.StatusText.Set(wb.tPeek("upd.no_release_yet"))
			case updater.StatusError:
				wb.StatusText.Set(wb.tPeek("upd.err_fmt", res.ErrorMessage))
			}
		})
	}

	if wb.MainWin == nil && u.CheckConfigOverride != nil {
		run()
	} else {
		go run()
	}
}

// StartUpdateDownload downloads the matched platform package in-app and verifies SHA-256 against SHA256SUMS.txt.
func (wb *Workbench) StartUpdateDownload() {
	u := wb.Updater
	res := u.Result.Peek()
	if res.Status != updater.StatusUpdateAvailable {
		return
	}
	if dl := u.Downloaded.Peek(); dl != nil && dl.AssetName == res.AssetName {
		u.ApplyError.Set("")
		u.RestartModalOpen.Set(true)
		return
	}
	if strings.TrimSpace(res.DownloadURL) == "" || strings.TrimSpace(res.AssetName) == "" {
		wb.OpenExternalURL(res.HTMLURL)
		return
	}
	if u.Downloading.Peek() {
		wb.CancelUpdateDownload()
	}

	u.Downloaded.Set(nil)
	u.DownloadError.Set("")
	u.ApplyError.Set("")
	u.DownloadProgress.Set(updater.DownloadProgress{Total: res.AssetSize})
	u.Downloading.Set(true)

	var hc *http.Client
	if u.CheckConfigOverride != nil {
		hc = u.CheckConfigOverride.Client
	}

	ctx, cancel := context.WithCancel(context.Background())
	u.dlMu.Lock()
	u.dlCancel = cancel
	u.dlMu.Unlock()

	run := func() {
		dl, err := updater.DownloadAndVerifyAsset(
			ctx,
			hc,
			res.LatestVersion,
			res.AssetName,
			res.DownloadURL,
			res.AssetSize,
			res.ChecksumsURL,
			func(p updater.DownloadProgress) {
				wb.postUI(func() {
					u.DownloadProgress.Set(p)
				})
			},
		)

		wb.postUI(func() {
			u.Downloading.Set(false)
			if err != nil {
				if ctx.Err() != nil {
					u.DownloadError.Set("")
					return
				}
				u.DownloadError.Set(err.Error())
				wb.ToastMgr.Push(wb.tPeek("about.dialog_title"), wb.tPeek("upd.err_fmt", err.Error()), feedback.ToneDanger)
				return
			}
			dlCopy := dl
			u.Downloaded.Set(&dlCopy)
			u.ApplyError.Set("")
			u.RestartModalOpen.Set(true)
			wb.ToastMgr.Push(wb.tPeek("upd.dl_ready_badge"), dl.AssetName, feedback.ToneSuccess)
		})
	}

	if wb.MainWin == nil && u.CheckConfigOverride != nil {
		run()
	} else {
		go run()
	}
}

// CancelUpdateDownload aborts any in-flight update package download.
func (wb *Workbench) CancelUpdateDownload() {
	u := wb.Updater
	u.dlMu.Lock()
	if u.dlCancel != nil {
		u.dlCancel()
		u.dlCancel = nil
	}
	u.dlMu.Unlock()
	u.Downloading.Set(false)
}

// ConfirmApplyAndRestartUpdate atomically swaps the running PackVector binary with the verified download and relaunches.
func (wb *Workbench) ConfirmApplyAndRestartUpdate() {
	u := wb.Updater
	if u.Applying.Peek() {
		return
	}
	dl := u.Downloaded.Peek()
	if dl == nil {
		return
	}
	u.Applying.Set(true)
	u.ApplyError.Set("")

	dlVal := *dl
	run := func() {
		var (
			ar  updater.ApplyResult
			err error
		)
		if u.ApplyUpdateOverride != nil {
			ar, err = u.ApplyUpdateOverride(dlVal)
		} else {
			ar, err = updater.ApplyUpdate(dlVal, "")
		}
		if err != nil {
			wb.postUI(func() {
				u.Applying.Set(false)
				u.ApplyError.Set(err.Error())
			})
			return
		}

		relaunch := updater.RelaunchDetached
		if u.RelaunchOverride != nil {
			relaunch = u.RelaunchOverride
		}
		if rErr := relaunch(ar.RelaunchBin, nil); rErr != nil {
			wb.postUI(func() {
				u.Applying.Set(false)
				u.ApplyError.Set(rErr.Error())
			})
			return
		}

		wb.postUI(func() {
			u.Applying.Set(false)
			u.RestartModalOpen.Set(false)
			wb.AboutModal.Set(false)
			if wb.MainWin != nil {
				mygo.App.Quit()
			}
		})
	}

	if wb.MainWin == nil && u.ApplyUpdateOverride != nil {
		run()
	} else {
		go run()
	}
}

// OpenExternalURL safely opens an http(s) URL in the OS default browser.
func (wb *Workbench) OpenExternalURL(rawURL string) {
	if err := updater.OpenBrowserURL(rawURL); err != nil {
		wb.ToastMgr.Push(wb.tPeek("about.dialog_title"), err.Error(), feedback.ToneWarning)
	}
}

// FormatVersionAndSystemReport returns a copyable diagnostic summary of PackVector, Go runtime, and SIMD backend.
func FormatVersionAndSystemReport() string {
	exe, _ := os.Executable()
	caps := simd.Capabilities()
	return fmt.Sprintf(
		"%s v%s\nPlatform: %s/%s\nGo Runtime: %s\nSIMD Backend: %s\nBinary: %s\nRepository: %s\nAuthor: %s\nLicense: %s\n%s\n",
		updater.AppName,
		updater.AppVersion,
		runtime.GOOS,
		runtime.GOARCH,
		runtime.Version(),
		caps.Summary(),
		exe,
		updater.AppGitHubRepoURL,
		updater.AppAuthor,
		updater.AppLicenseName,
		updater.AppCopyright,
	)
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

	wb.renderUpdateRestartConfirmModal()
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
						ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
							ui.Text(updater.AppName).Style(s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							badge.Pill("v"+updater.AppVersion, badge.ToneAccent)
						})
						ui.Text(fmt.Sprintf("%s/%s · %s · %s", runtime.GOOS, runtime.GOARCH, runtime.Version(), caps.PrimarySIMD)).
							Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
					})
				})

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
						renderSquareToolbarButton(lbl, updater.DefaultReleasesURL, icons.Refresh, !busy, func() {
							if !busy {
								wb.CheckForUpdatesAsync(false)
							}
						})
					})
				})
			})

			ui.Text(wb.tPeek("about.tagline")).
				Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

			// Live Online Update Result & Scrollable Visual Changelog
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				res := u.Result.Get()
				if res.Status == "" || res.Status == updater.StatusIdle {
					return
				}
				isDL := u.Downloading.Get()
				dlProg := u.DownloadProgress.Get()
				dlErr := u.DownloadError.Get()
				readyDL := u.Downloaded.Get()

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
					if res.PublishedAt != "" {
						msg += " · " + res.PublishedAt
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
								if isDL {
									renderSquareToolbarButton(wb.tPeek("upd.btn_cancel_dl"), wb.tPeek("upd.btn_cancel_dl"), icons.Close, false, func() {
										wb.CancelUpdateDownload()
									})
								} else if readyDL != nil && readyDL.AssetName == res.AssetName {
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
									renderSquareToolbarButton(dlLbl, res.AssetName, icons.Check, true, func() {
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

					// Row 2: Matched Package Metadata
					if res.Status == updater.StatusUpdateAvailable && res.AssetName != "" {
						pkgText := fmt.Sprintf("%s/%s · %s", res.GOOS, res.GOARCH, res.AssetName)
						if res.AssetSize > 0 {
							pkgText += " (" + explorer.FormatSize(res.AssetSize) + ")"
						}
						ui.Text(pkgText).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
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
					} else if readyDL != nil && readyDL.AssetName == res.AssetName {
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
						s.Width(480),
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
							verStr := ""
							assetStr := ""
							if dl != nil {
								verStr = dl.Version
								assetStr = dl.AssetName
							}
							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10)).Children(func() {
								ui.Text(wb.tPeek("upd.restart_desc", verStr)).
									Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Width(s.Fill))
								if assetStr != "" {
									ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
										badge.Pill(wb.tPeek("upd.sha256_verified"), badge.ToneSuccess)
										ui.Text(assetStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									})
								}
								if applyErr != "" {
									ui.Text(applyErr).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
								}
								ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
									renderSquareToolbarButton(wb.tPeek("upd.btn_later"), wb.tPeek("upd.btn_later"), nil, false, func() {
										if !applying {
											wb.Updater.RestartModalOpen.Set(false)
										}
									})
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
