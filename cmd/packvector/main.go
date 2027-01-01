// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/packvector/internal/appicon"
	"github.com/scriptk1d/packvector/internal/cli"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/internal/security"
	pvui "github.com/scriptk1d/packvector/internal/ui"
	"github.com/scriptk1d/packvector/pkg/updater"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func main() {
	updater.CleanupStaleUpdateArtifacts()

	if len(os.Args) > 1 && (cli.IsSubcommand(os.Args[1]) || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "-v" || os.Args[1] == "--version") {
		attachParentConsoleForCLI()
		switch os.Args[1] {
		case "-h", "--help":
			os.Exit(cli.Run(context.Background(), []string{"help"}, os.Stdout, os.Stderr))
		case "-v", "--version":
			os.Exit(cli.Run(context.Background(), []string{"version"}, os.Stdout, os.Stderr))
		default:
			os.Exit(cli.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
		}
	}

	hudMode := flag.Bool("hud", false, "extract archive with frameless Quick-Extract HUD capsule")
	packHud := flag.Bool("pack-hud", false, "compress inputs to archive with frameless HUD capsule")
	packDialog := flag.Bool("pack-dialog", false, "open Create Archive dialog pre-populated with file arguments")
	extractTo := flag.Bool("extract-to", false, "open archive and immediately prompt for extraction destination folder")
	initialView := flag.String("view", pvui.ViewBrowser, "initial workspace view (browser, structure, audit, settings)")
	shotsDir := flag.String("screenshots", "", "render UI verification screenshots into directory and exit")
	newWin := flag.Bool("new-window", false, "launch a dedicated window instead of forwarding arguments to an existing instance")
	flag.Parse()

	if *shotsDir != "" {
		if err := pvui.CaptureVerificationScreenshots(*shotsDir); err != nil {
			fmt.Fprintf(os.Stderr, "packvector: screenshot generation failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var archiveArg string
	if flag.NArg() > 0 && !*packDialog && !*extractTo && !*packHud {
		archiveArg = flag.Arg(0)
	}

	if *hudMode && flag.NArg() > 0 {
		runQuickExtractHUDWindow(flag.Arg(0))
		return
	}
	if *packHud && flag.NArg() > 0 {
		runQuickPackHUDWindow(flag.Args())
		return
	}

	if !*newWin && *shotsDir == "" && !*hudMode && !*packHud {
		ipcMsg := platform.IPCMessage{
			Action: "focus",
			View:   *initialView,
		}
		switch {
		case *packDialog && flag.NArg() > 0:
			ipcMsg.Action = "pack-dialog"
			ipcMsg.Paths = flag.Args()
		case *extractTo && flag.NArg() > 0:
			ipcMsg.Action = "extract-to"
			ipcMsg.Paths = []string{flag.Arg(0)}
		case flag.NArg() > 0:
			ipcMsg.Action = "open"
			ipcMsg.Paths = []string{flag.Arg(0)}
		}
		if platform.TrySendIPC("", ipcMsg) {
			return
		}
	}

	wb := pvui.NewWorkbench(archiveArg, *initialView)
	if *packDialog && flag.NArg() > 0 {
		wb.QueueInitialPackPaths(flag.Args())
	} else if *extractTo && flag.NArg() > 0 {
		wb.QueueInitialExtractTo(flag.Arg(0))
	}
	wb.EnableDiskSettingsPersistence("")
	defer wb.Close()
	if !*newWin && *shotsDir == "" && !*hudMode && !*packHud {
		if ipcSrv, ipcErr := platform.StartIPCServer("", wb.HandleIPCMessage); ipcErr == nil && ipcSrv != nil {
			defer ipcSrv.Close()
		}
	}

	if pvui.SharpWindowGTKCSS != "" {
		_ = mygo.Theme.SetGTKCSS(pvui.SharpWindowGTKCSS)
	}
	if runtime.GOOS != "darwin" {
		mygo.App.SetMenu(nil)
	}

	mygo.App.OnReady(func() {
		appicon.BootstrapAppIcon()
		win := mygo.NewWindow(mygo.WindowOptions{
			Title:             "PackVector Archiver",
			Width:             1360,
			Height:            840,
			MinWidth:          960,
			MinHeight:         580,
			TitleBarStyle:     mygo.TitleBarHiddenInset,
			HideWindowButtons: runtime.GOOS != "darwin",
			CornerRadius:      0,
			Page:              zoom.BuildPageOptions(false),
			Content:           ui.View(wb.RenderRootView),
		})
		if runtime.GOOS != "darwin" {
			win.SetMenu(mygo.NewMenu(nil))
		}
		pvui.EnforceNativeSquareCorners(win)
		wb.MainWin = win
		appicon.ApplyWindowIcon(win)
		win.OnMaximize(func() { wb.WinMaximized.Set(true) })
		win.OnUnmaximize(func() { wb.WinMaximized.Set(false) })
		win.OnFileDrop(func(ev *mygo.FileDropEvent) {
			if ev != nil && len(ev.Paths) > 0 {
				wb.HandleDroppedPaths(ev.Paths)
			}
		})
		if !updater.IsFlatpakBuild() && (wb.SettingAutoCheckUpdates == nil || wb.SettingAutoCheckUpdates.Peek()) {
			go func() {
				time.Sleep(3 * time.Second)
				if wb.Updater.Result.Peek().Status == updater.StatusIdle {
					wb.CheckForUpdatesAsync(false)
				}
			}()
		}
	})

	mygo.App.OnWindowAllClosed(func() {
		mygo.App.Quit()
	})
	mygo.App.Run()
}

func applyHUDUserPreferences(hud *pvui.HUDCapsuleState) pvui.UserSettings {
	cfg := pvui.LoadSettingsFromFile(pvui.DefaultSettingsFilePath())
	hud.Language = i18n.Normalize(cfg.Language)
	if cfg.ThemeName != "" {
		if mgr := nothing.NewThemeManager(cfg.ThemeName); mgr != nil {
			mgr.SetRadius(theme.RadiusSharp)
			hud.ThemeMgr = mgr
		}
	}
	if hud.ThemeMgr != nil {
		hud.ThemeMgr.SetRadius(theme.RadiusSharp)
	}
	if cfg.ZoomPercent >= 70 && cfg.ZoomPercent <= 150 {
		hud.ZoomCtrl = nothing.NewZoomController(cfg.ZoomPercent)
	}
	hud.Percent.Set(0)
	hud.RateWave.Set([]float64{})
	return cfg
}

func runQuickExtractHUDWindow(archivePath string) {
	destDir := filepath.Dir(archivePath)
	hud := pvui.NewHUDCapsuleState(archivePath, destDir)
	cfg := applyHUDUserPreferences(hud)
	hud.DetailLine.Set("Scanning VFS headers...")

	ctx, cancel := context.WithCancel(context.Background())
	pwdCh := make(chan string, 1)
	var jobOnce sync.Once

	mygo.App.OnReady(func() {
		appicon.BootstrapAppIcon()
		var win *mygo.Window
		hud.OnCancel = func() {
			cancel()
			if win != nil {
				win.Close()
			}
		}
		hud.OnSubmitPwd = func(pwd string) {
			select {
			case pwdCh <- pwd:
			default:
			}
		}

		win = mygo.NewWindow(mygo.WindowOptions{
			Title:        "PackVector Extract",
			Width:        440,
			Height:       132,
			Frameless:    true,
			CornerRadius: 0,
			AlwaysOnTop:  true,
			Page:         zoom.BuildPageOptions(false),
			Content: ui.View(func() {
				c := ui.Current()
				hud.RenderView()
				jobOnce.Do(func() {
					go executeHUDJob(ctx, c, win, hud, pwdCh, cfg)
				})
			}),
		})
		appicon.ApplyWindowIcon(win)
	})

	mygo.App.OnWindowAllClosed(func() {
		cancel()
		mygo.App.Quit()
	})
	mygo.App.Run()
}

func runQuickPackHUDWindow(inputs []string) {
	first := inputs[0]
	outPath := first + ".tar.zst"
	cfg := pvui.LoadSettingsFromFile(pvui.DefaultSettingsFilePath())
	if cfg.DefaultFormat == "zip" {
		outPath = first + ".zip"
	}
	hud := pvui.NewHUDCapsuleState(outPath, filepath.Dir(outPath))
	applyHUDUserPreferences(hud)
	hud.TargetBadge.Set("-> " + filepath.Base(outPath))
	hud.DetailLine.Set("Preparing files...")

	ctx, cancel := context.WithCancel(context.Background())
	var jobOnce sync.Once

	mygo.App.OnReady(func() {
		appicon.BootstrapAppIcon()
		var win *mygo.Window
		hud.OnCancel = func() {
			cancel()
			if win != nil {
				win.Close()
			}
		}
		win = mygo.NewWindow(mygo.WindowOptions{
			Title:        "PackVector Pack",
			Width:        440,
			Height:       132,
			Frameless:    true,
			CornerRadius: 0,
			AlwaysOnTop:  true,
			Page:         zoom.BuildPageOptions(false),
			Content: ui.View(func() {
				c := ui.Current()
				hud.RenderView()
				jobOnce.Do(func() {
					go executePackHUDJob(ctx, c, win, hud, inputs, outPath, cfg)
				})
			}),
		})
		appicon.ApplyWindowIcon(win)
	})

	mygo.App.OnWindowAllClosed(func() {
		cancel()
		mygo.App.Quit()
	})
	mygo.App.Run()
}

func pushHUDRateSample(hud *pvui.HUDCapsuleState, mbps float64) {
	cur := hud.RateWave.Peek()
	const maxSamples = 24
	next := make([]float64, 0, min(len(cur)+1, maxSamples))
	if len(cur) >= maxSamples {
		next = append(next, cur[len(cur)-(maxSamples-1):]...)
	} else {
		next = append(next, cur...)
	}
	next = append(next, mbps)
	hud.RateWave.Set(next)
}

func executeHUDJob(
	ctx context.Context,
	c *ui.Context,
	win *mygo.Window,
	hud *pvui.HUDCapsuleState,
	pwdCh <-chan string,
	cfg pvui.UserSettings,
) {
	tel := engine.NewTelemetry()

	pwdProv := func(pCtx context.Context, _ vfs.PasswordRequest) ([]byte, error) {
		c.Post(func() {
			hud.Phase.Set(pvui.HUDPassword)
			win.SetSize(440, 184)
		})
		select {
		case <-pCtx.Done():
			return nil, pCtx.Err()
		case pwd := <-pwdCh:
			c.Post(func() {
				hud.Phase.Set(pvui.HUDRunning)
				win.SetSize(440, 132)
			})
			return []byte(pwd), nil
		}
	}

	policy := security.ParseConflictPolicy(cfg.ConflictPolicy)
	fastOverwrite := policy == security.ConflictPolicyOverwriteAll || policy == security.ConflictPolicyDefault
	var lastHUDPostNs atomic.Int64
	res, err := engine.ExecuteDirectFileExtract(ctx, hud.ArchivePath, engine.DirectExtractJob{
		BaseDestDir:     hud.DestDir,
		UseSmartDir:     cfg.SmartRoot,
		CharsetOverride: cfg.DefaultCharset,
		Password:        pwdProv,
		Concurrency:     max(cfg.WorkerThreads, 0),
		Telemetry:       tel,
		WriterOpts: security.RootWriterOptions{
			MaxBombRatio:  float64(max(cfg.MaxBombRatio, 10)),
			StrictThreats: cfg.StrictThreats,
			FastOverwrite: fastOverwrite,
			Policy:        policy,
			OnProgress: func(_, _ int64) {
				now := time.Now().UnixNano()
				prev := lastHUDPostNs.Load()
				if now-prev < int64(40*time.Millisecond) || !lastHUDPostNs.CompareAndSwap(prev, now) {
					return
				}
				snap := tel.Snapshot()
				c.Post(func() {
					hud.Percent.Set(float32(snap.ProgressRatio * 100.0))
					pushHUDRateSample(hud, snap.MBPerSec)
					if snap.FilesTotal > 0 {
						hud.DetailLine.Set(fmt.Sprintf("%.1f MB/s · %d/%d files", snap.MBPerSec, snap.FilesDone, snap.FilesTotal))
					} else {
						hud.DetailLine.Set(fmt.Sprintf("%.1f MB/s · %d files", snap.MBPerSec, snap.FilesDone))
					}
				})
			},
		},
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		c.Post(func() {
			hud.Phase.Set(pvui.HUDError)
			hud.ErrorText.Set(err.Error())
			win.SetSize(440, 168)
		})
		return
	}

	c.Post(func() {
		hud.Percent.Set(100)
		hud.Phase.Set(pvui.HUDDone)
		hud.TargetBadge.Set("-> " + filepath.Base(res.FinalDestDir))
		hud.DetailLine.Set("Extraction finished cleanly")
	})
	time.Sleep(450 * time.Millisecond)
	c.Post(func() {
		win.Close()
	})
}

func executePackHUDJob(
	ctx context.Context,
	c *ui.Context,
	win *mygo.Window,
	hud *pvui.HUDCapsuleState,
	inputs []string,
	outPath string,
	cfg pvui.UserSettings,
) {
	tel := engine.NewTelemetry()
	doneCh := make(chan struct{})
	defer close(doneCh)

	go func() {
		tick := time.NewTicker(60 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				snap := tel.Snapshot()
				c.Post(func() {
					hud.Percent.Set(float32(snap.ProgressRatio * 100.0))
					pushHUDRateSample(hud, snap.MBPerSec)
					hud.DetailLine.Set(fmt.Sprintf("%.1f MB/s · %d/%d files", snap.MBPerSec, snap.FilesDone, snap.FilesTotal))
				})
			}
		}
	}()

	res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: outPath,
		Inputs:     inputs,
		WriteOpts: vfs.WriteOptions{
			Concurrency: max(cfg.WorkerThreads, 0),
			Level:       5,
		},
		Telemetry: tel,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		c.Post(func() {
			hud.Phase.Set(pvui.HUDError)
			hud.ErrorText.Set(err.Error())
			win.SetSize(440, 168)
		})
		return
	}
	c.Post(func() {
		hud.Percent.Set(100)
		hud.Phase.Set(pvui.HUDDone)
		hud.TargetBadge.Set("-> " + filepath.Base(outPath))
		hud.DetailLine.Set(fmt.Sprintf("Packed %d files cleanly", res.EntriesCount))
	})
	time.Sleep(450 * time.Millisecond)
	c.Post(func() {
		win.Close()
	})
}
