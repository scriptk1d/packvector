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
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/feedback"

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

	if updater.IsFlatpakBuild() && u.CheckConfigOverride == nil {
		env := updater.DetectRuntimeEnvironment()
		env.Method = updater.InstallFlatpak
		wb.postUI(func() {
			if openAbout {
				wb.AboutModal.Set(true)
			}
			u.Checking.Set(false)
			u.Result.Set(updater.Result{
				Status:         updater.StatusIdle,
				Channel:        ch,
				CurrentVersion: updater.AppVersion,
				Env:            env,
			})
			wb.StatusText.Set(wb.tPeek("upd.flatpak_managed_msg"))
		})
		return
	}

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
	if updater.IsFlatpakBuild() {
		wb.ToastMgr.Push(wb.tPeek("upd.env_flatpak"), wb.tPeek("upd.flatpak_managed_msg"), feedback.ToneWarning)
		return
	}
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
	if updater.IsFlatpakBuild() {
		wb.ToastMgr.Push(wb.tPeek("upd.env_flatpak"), wb.tPeek("upd.flatpak_managed_msg"), feedback.ToneWarning)
		return
	}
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

// FormatVersionAndSystemReport returns a copyable system diagnostic summary of PackVector.
func FormatVersionAndSystemReport() string {
	exe, _ := os.Executable()
	caps := simd.Capabilities()
	return fmt.Sprintf(
		"%s v%s\nPlatform: %s/%s\nHardware Acceleration: %s\nExecutable: %s\nWebsite: %s\nAuthor: %s\nLicense: %s\n%s\n",
		updater.AppName,
		updater.AppVersion,
		runtime.GOOS,
		runtime.GOARCH,
		caps.Summary(),
		exe,
		updater.AppGitHubRepoURL,
		updater.AppAuthor,
		updater.AppLicenseName,
		updater.AppCopyright,
	)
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

// CancelUpdateCheck aborts an in-flight update check cleanly without blocking UI (UI3).
func (wb *Workbench) CancelUpdateCheck() {
	if wb == nil || wb.Updater == nil {
		return
	}
	u := wb.Updater
	u.checkMu.Lock()
	cancel := u.checkCancel
	u.checkCancel = nil
	u.checkGen.Add(1)
	u.checkMu.Unlock()
	if cancel != nil {
		cancel()
	}
	u.Checking.Set(false)
	if wb.ToastMgr != nil {
		wb.ToastMgr.Push(wb.tPeek("about.title"), wb.tPeek("upd.check_canceled"), feedback.ToneAccent)
	}
}
