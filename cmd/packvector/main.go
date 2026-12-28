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
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/packvector/internal/appicon"
	"github.com/scriptk1d/packvector/internal/cli"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	pvui "github.com/scriptk1d/packvector/internal/ui"
	"github.com/scriptk1d/packvector/pkg/updater"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func main() {
	updater.CleanupStaleUpdateArtifacts()

	if len(os.Args) > 1 && (cli.IsSubcommand(os.Args[1]) || os.Args[1] == "-h" || os.Args[1] == "--help") {
		attachParentConsoleForCLI()
		if os.Args[1] == "-h" || os.Args[1] == "--help" {
			os.Exit(cli.Run(context.Background(), []string{"help"}, os.Stdout, os.Stderr))
		}
		os.Exit(cli.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
	}

	hudMode := flag.Bool("hud", false, "extract archive with frameless Quick-Extract HUD capsule")
	packDialog := flag.Bool("pack-dialog", false, "open Create Archive dialog pre-populated with file arguments")
	extractTo := flag.Bool("extract-to", false, "open archive and immediately prompt for extraction destination folder")
	initialView := flag.String("view", pvui.ViewBrowser, "initial workspace view (browser, structure, audit, settings)")
	shotsDir := flag.String("screenshots", "", "render UI verification screenshots into directory and exit")
	flag.Parse()

	if *shotsDir != "" {
		if err := pvui.CaptureVerificationScreenshots(*shotsDir); err != nil {
			fmt.Fprintf(os.Stderr, "packvector: screenshot generation failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var archiveArg string
	if flag.NArg() > 0 && !*packDialog && !*extractTo {
		archiveArg = flag.Arg(0)
	}

	if *hudMode && flag.NArg() > 0 {
		runQuickExtractHUDWindow(flag.Arg(0))
		return
	}

	wb := pvui.NewWorkbench(archiveArg, *initialView)
	if *packDialog && flag.NArg() > 0 {
		wb.QueueInitialPackPaths(flag.Args())
	} else if *extractTo && flag.NArg() > 0 {
		wb.QueueInitialExtractTo(flag.Arg(0))
	}
	wb.EnableDiskSettingsPersistence("")
	defer wb.Close()

	mygo.App.OnReady(func() {
		appicon.BootstrapAppIcon()
		win := mygo.NewWindow(mygo.WindowOptions{
			Title:        "PackVector Archiver",
			Width:        1360,
			Height:       840,
			MinWidth:     960,
			MinHeight:    580,
			Frameless:    true,
			CornerRadius: 0,
			Page:         zoom.BuildPageOptions(false),
			Content:      ui.View(wb.RenderRootView),
		})
		wb.MainWin = win
		appicon.ApplyWindowIcon(win)
		win.OnMaximize(func() { wb.WinMaximized.Set(true) })
		win.OnUnmaximize(func() { wb.WinMaximized.Set(false) })
		win.OnFileDrop(func(ev *mygo.FileDropEvent) {
			if ev != nil && len(ev.Paths) > 0 {
				wb.HandleDroppedPaths(ev.Paths)
			}
		})
		if wb.SettingAutoCheckUpdates == nil || wb.SettingAutoCheckUpdates.Peek() {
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

func runQuickExtractHUDWindow(archivePath string) {
	destDir := filepath.Dir(archivePath)
	hud := pvui.NewHUDCapsuleState(archivePath, destDir)
	hud.Percent.Set(0)
	hud.DetailLine.Set("Scanning VFS headers...")

	ctx, cancel := context.WithCancel(context.Background())
	pwdCh := make(chan string, 1)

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

				go executeHUDJob(ctx, c, win, hud, pwdCh)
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

func executeHUDJob(
	ctx context.Context,
	c *ui.Context,
	win *mygo.Window,
	hud *pvui.HUDCapsuleState,
	pwdCh <-chan string,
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

	var lastHUDPostNs atomic.Int64
	res, err := engine.ExecuteDirectFileExtract(ctx, hud.ArchivePath, engine.DirectExtractJob{
		BaseDestDir: hud.DestDir,
		UseSmartDir: true,
		Password:    pwdProv,
		Telemetry:   tel,
		WriterOpts: security.RootWriterOptions{
			FastOverwrite: true,
			OnProgress: func(_, _ int64) {
				now := time.Now().UnixNano()
				prev := lastHUDPostNs.Load()
				if now-prev < int64(40*time.Millisecond) || !lastHUDPostNs.CompareAndSwap(prev, now) {
					return
				}
				snap := tel.Snapshot()
				c.Post(func() {
					hud.Percent.Set(float32(snap.ProgressRatio * 100.0))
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
