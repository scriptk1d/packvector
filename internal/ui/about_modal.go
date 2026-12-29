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
// SHA-256-verified streaming downloads, package variant picking, elevation prompts, and atomic relaunch.
type UpdaterUIState struct {
	Checking          *ui.Signal[bool]
	Result            *ui.Signal[updater.Result]
	SelectedCand      *ui.Signal[updater.CandidateAsset]
	ChoiceConfirmed   *ui.Signal[bool]
	PackagePickerOpen *ui.Signal[bool]
	Downloading       *ui.Signal[bool]
	DownloadProgress  *ui.Signal[updater.DownloadProgress]
	DownloadError     *ui.Signal[string]
	Downloaded        *ui.Signal[*updater.DownloadedUpdate]

	RestartModalOpen *ui.Signal[bool]
	Applying         *ui.Signal[bool]
	ApplyError       *ui.Signal[string]
	SudoPassword     *ui.Signal[string]
	TargetInstallDir *ui.Signal[string]

	checkMu     sync.Mutex
	checkCancel context.CancelFunc
	checkGen    atomic.Uint64
	dlMu        sync.Mutex
	dlCancel    context.CancelFunc

	// Optional test overrides (nil in production).
	CheckConfigOverride      *updater.Config
	ApplyUpdateOverride      func(dl updater.DownloadedUpdate) (updater.ApplyResult, error)
	ApplyOptionsOverride     func(dl updater.DownloadedUpdate, opts updater.ApplyOptions) (updater.ApplyResult, error)
	PrivilegedRunnerOverride func(ctx context.Context, script string, sudoPassword string) (string, error)
	RelaunchOverride         func(binPath string, args []string) error
}

func newUpdaterUIState() *UpdaterUIState {
	return &UpdaterUIState{
		Checking:          ui.NewSignal(false),
		Result:            ui.NewSignalFunc(updater.Result{Status: updater.StatusIdle, CurrentVersion: updater.AppVersion}, nil),
		SelectedCand:      ui.NewSignalFunc(updater.CandidateAsset{}, nil),
		ChoiceConfirmed:   ui.NewSignal(false),
		PackagePickerOpen: ui.NewSignal(false),
		Downloading:       ui.NewSignal(false),
		DownloadProgress:  ui.NewSignalFunc(updater.DownloadProgress{}, nil),
		DownloadError:     ui.NewSignal(""),
		Downloaded:        ui.NewSignalFunc[*updater.DownloadedUpdate](nil, nil),
		RestartModalOpen:  ui.NewSignal(false),
		Applying:          ui.NewSignal(false),
		ApplyError:        ui.NewSignal(""),
		SudoPassword:      ui.NewSignal(""),
		TargetInstallDir:  ui.NewSignal(""),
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
	wb.Updater.SelectedCand.Set(updater.CandidateAsset{})
	wb.Updater.ChoiceConfirmed.Set(false)
	wb.Updater.PackagePickerOpen.Set(false)
	wb.Updater.Downloaded.Set(nil)
	wb.Updater.DownloadError.Set("")
	wb.Updater.ApplyError.Set("")
	wb.Updater.SudoPassword.Set("")
	if triggerCheck {
		wb.CheckForUpdatesAsync(false)
	}
}

func defaultCandidateFromResult(res updater.Result) (updater.CandidateAsset, bool) {
	if len(res.Candidates) > 0 {
		return res.Candidates[0], !res.NeedsAssetChoice
	}
	if strings.TrimSpace(res.AssetName) != "" && strings.TrimSpace(res.DownloadURL) != "" {
		_, fmtKind, _, isUni := updater.ClassifyAssetFormat(res.AssetName)
		return updater.CandidateAsset{
			Asset: updater.ReleaseAsset{
				Name:        res.AssetName,
				DownloadURL: res.DownloadURL,
				Size:        res.AssetSize,
			},
			Format:      fmtKind,
			IsUniversal: isUni,
			Recommended: true,
		}, true
	}
	return updater.CandidateAsset{}, false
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
		u.SudoPassword.Set("")
		u.Downloaded.Set(nil)
		u.SelectedCand.Set(updater.CandidateAsset{})
		u.ChoiceConfirmed.Set(false)
		u.PackagePickerOpen.Set(false)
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
			cand, confirmed := defaultCandidateFromResult(res)
			u.SelectedCand.Set(cand)
			u.ChoiceConfirmed.Set(confirmed)
			if res.Env.GOOS == "windows" {
				u.TargetInstallDir.Set(res.Env.TargetDir)
			} else {
				u.TargetInstallDir.Set("")
			}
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

// StartUpdateDownload starts downloading the selected update candidate, or prompts package choice if ambiguous.
func (wb *Workbench) StartUpdateDownload() {
	u := wb.Updater
	res := u.Result.Peek()
	if res.Status != updater.StatusUpdateAvailable {
		return
	}
	if res.Env.Method == updater.InstallFlatpak {
		wb.ToastMgr.Push(wb.tPeek("upd.env_flatpak"), wb.tPeek("upd.flatpak_managed_msg"), feedback.ToneWarning)
		if res.HTMLURL != "" {
			wb.OpenExternalURL(res.HTMLURL)
		}
		return
	}
	if !u.ChoiceConfirmed.Peek() && len(res.Candidates) > 1 {
		u.PackagePickerOpen.Set(true)
		return
	}
	cand := u.SelectedCand.Peek()
	if strings.TrimSpace(cand.Asset.DownloadURL) == "" {
		cand, _ = defaultCandidateFromResult(res)
	}
	wb.StartUpdateCandidateDownload(cand)
}

// StartUpdateCandidateDownload downloads a specific candidate package and verifies SHA-256 against SHA256SUMS.txt.
func (wb *Workbench) StartUpdateCandidateDownload(cand updater.CandidateAsset) {
	u := wb.Updater
	res := u.Result.Peek()
	if res.Status != updater.StatusUpdateAvailable {
		return
	}
	if res.Env.Method == updater.InstallFlatpak {
		wb.ToastMgr.Push(wb.tPeek("upd.env_flatpak"), wb.tPeek("upd.flatpak_managed_msg"), feedback.ToneWarning)
		return
	}
	if strings.TrimSpace(cand.Asset.DownloadURL) == "" || strings.TrimSpace(cand.Asset.Name) == "" {
		wb.OpenExternalURL(res.HTMLURL)
		return
	}

	u.SelectedCand.Set(cand)
	u.ChoiceConfirmed.Set(true)
	u.PackagePickerOpen.Set(false)

	if dl := u.Downloaded.Peek(); dl != nil && dl.Asset.Name == cand.Asset.Name {
		u.ApplyError.Set("")
		u.RestartModalOpen.Set(true)
		return
	}
	if u.Downloading.Peek() {
		wb.CancelUpdateDownload()
	}

	u.Downloaded.Set(nil)
	u.DownloadError.Set("")
	u.ApplyError.Set("")
	u.DownloadProgress.Set(updater.DownloadProgress{Total: cand.Asset.Size})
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
		dl, err := updater.DownloadAndVerifyCandidate(
			ctx,
			res,
			cand,
			hc,
			"",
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
			if dl.Env.GOOS == "windows" && strings.TrimSpace(u.TargetInstallDir.Peek()) == "" {
				u.TargetInstallDir.Set(dl.Env.TargetDir)
			}
			u.RestartModalOpen.Set(true)
			wb.ToastMgr.Push(wb.tPeek("upd.dl_ready_badge"), dl.Asset.Name, feedback.ToneSuccess)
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

// ConfirmApplyAndRestartUpdate installs the verified update package and relaunches PackVector.
func (wb *Workbench) ConfirmApplyAndRestartUpdate() {
	wb.ConfirmApplyWithMode(false)
}

// ConfirmApplyWithMode installs the verified update with optional interactive setup wizard mode.
func (wb *Workbench) ConfirmApplyWithMode(interactiveSetup bool) {
	u := wb.Updater
	if u.Applying.Peek() {
		return
	}
	dl := u.Downloaded.Peek()
	if dl == nil {
		return
	}
	res := u.Result.Peek()
	u.Applying.Set(true)
	u.ApplyError.Set("")

	dlVal := *dl
	opts := updater.ApplyOptions{
		BinaryName:       updater.DefaultRepo,
		SudoPassword:     u.SudoPassword.Peek(),
		TargetInstallDir: strings.TrimSpace(u.TargetInstallDir.Peek()),
		InteractiveSetup: interactiveSetup,
		AllowDowngrade:   res.IsChannelRollback,
		PrivilegedRunner: u.PrivilegedRunnerOverride,
	}

	run := func() {
		var (
			ar  updater.ApplyResult
			err error
		)
		if u.ApplyOptionsOverride != nil {
			ar, err = u.ApplyOptionsOverride(dlVal, opts)
		} else if u.ApplyUpdateOverride != nil {
			ar, err = u.ApplyUpdateOverride(dlVal)
		} else {
			ar, err = updater.ApplyUpdateWithOptions(context.Background(), dlVal, opts)
		}
		if err != nil {
			wb.postUI(func() {
				u.Applying.Set(false)
				u.ApplyError.Set(err.Error())
			})
			return
		}

		if !ar.ExternalAsync && strings.TrimSpace(ar.RelaunchBin) != "" {
			var rErr error
			if u.RelaunchOverride != nil {
				rErr = u.RelaunchOverride(ar.RelaunchBin, ar.RelaunchArgs)
			} else {
				rErr = updater.SpawnDetachedRelaunchAfterPIDExit(os.Getpid(), ar.RelaunchBin, ar.RelaunchArgs)
			}
			if rErr != nil {
				wb.postUI(func() {
					u.Applying.Set(false)
					u.ApplyError.Set(rErr.Error())
				})
				return
			}
		}

		wb.postUI(func() {
			u.Applying.Set(false)
			u.SudoPassword.Set("")
			u.RestartModalOpen.Set(false)
			wb.AboutModal.Set(false)
			if wb.MainWin != nil {
				mygo.App.Quit()
			}
		})
	}

	if wb.MainWin == nil && (u.CheckConfigOverride != nil || u.ApplyUpdateOverride != nil || u.ApplyOptionsOverride != nil || u.PrivilegedRunnerOverride != nil) {
		run()
	} else {
		go run()
	}
}

func (wb *Workbench) pickUpdaterInstallDir() {
	pick := wb.PickExtractDir
	curDir := strings.TrimSpace(wb.Updater.TargetInstallDir.Peek())
	if curDir == "" {
		curDir = wb.Updater.Result.Peek().Env.TargetDir
	}
	go func() {
		if pick == nil {
			return
		}
		chosen, err := pick(curDir)
		if err != nil || strings.TrimSpace(chosen) == "" {
			return
		}
		wb.postUI(func() {
			wb.Updater.TargetInstallDir.Set(updater.NormalizeWindowsInstallDir(chosen))
		})
	}()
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
								if lbl, tone := updaterMethodBadge(wb, res.Env.Method); lbl != "" {
									badge.Pill(lbl, tone)
								}
								if res.Env.GOOS == "linux" && res.Env.TargetDir != "" && !res.Env.DirWritable &&
									res.Env.Method != updater.InstallDEB && res.Env.Method != updater.InstallRPM && res.Env.Method != updater.InstallFlatpak {
									badge.Pill(wb.tPeek("upd.env_readonly_dir"), badge.ToneWarning)
								}
							})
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

func updaterConfirmDescription(wb *Workbench, dl updater.DownloadedUpdate, targetDir string) string {
	switch dl.Format {
	case updater.FormatDEB:
		return wb.tPeek("upd.restart_desc_deb", dl.Version)
	case updater.FormatRPM:
		return wb.tPeek("upd.restart_desc_rpm", dl.Version)
	case updater.FormatWinSetup, updater.FormatWinMSI:
		return wb.tPeek("upd.restart_desc_win_setup", dl.Version)
	case updater.FormatDMG, updater.FormatMacAppZip:
		return wb.tPeek("upd.restart_desc_mac", dl.Version)
	default:
		if updater.RequiresElevation(dl, updater.ApplyOptions{TargetInstallDir: targetDir}) {
			return wb.tPeek("upd.restart_desc_opt", dl.Version)
		}
		return wb.tPeek("upd.restart_desc", dl.Version)
	}
}

func looksLikeElevationError(errMsg string) bool {
	if errMsg == "" {
		return false
	}
	low := strings.ToLower(errMsg)
	return strings.Contains(low, "privilege") ||
		strings.Contains(low, "password") ||
		strings.Contains(low, "sudo") ||
		strings.Contains(low, "permission denied")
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
