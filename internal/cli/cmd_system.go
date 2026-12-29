// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/updater"
)

func runIntegrate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("integrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	execOverride := fs.String("exec", "", "override packvector binary path in generated context menus")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector integrate [-exec /path/to/packvector] [status|install|uninstall]")
		return 2
	}

	action := "status"
	if fs.NArg() > 0 {
		action = strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	}

	var (
		rep platform.IntegrationReport
		err error
	)
	switch action {
	case "status":
		rep = platform.ContextMenuStatus()
	case "install":
		rep, err = platform.InstallContextMenus(*execOverride)
	case "uninstall", "remove":
		rep, err = platform.UninstallContextMenus()
	default:
		fmt.Fprintf(stderr, "packvector integrate: unknown action %q (use status, install, or uninstall)\n", action)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "packvector integrate %s: %v\n", action, err)
		return 1
	}

	fmt.Fprintf(stdout, "Platform: %s\nBinary:   %s\nInstalled: %d/%d\n",
		rep.Platform, rep.ExecPath, rep.InstalledCount(), len(rep.Targets))
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, t := range rep.Targets {
		state := "NOT_INSTALLED"
		if t.Installed {
			state = "INSTALLED"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", state, t.Name, t.Path)
	}
	_ = tw.Flush()
	for _, note := range rep.Notes {
		fmt.Fprintf(stdout, "Note: %s\n", note)
	}
	return 0
}

func runSIMD(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("simd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	runBench := fs.Bool("bench", false, "run quick 64 MiB SIMD throughput micro-check")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector simd [-bench] [-json]")
		return 2
	}
	caps := simd.Capabilities()
	if !*asJSON {
		fmt.Fprintf(stdout, "Architecture: %s\nSIMD Backend: %s\nVector Width: %d bits\nCPU Features: %s\n",
			caps.Arch, caps.PrimarySIMD, caps.VectorBits, strings.Join(caps.Features, ", "))
	}
	if *runBench {
		const size = 64 << 10
		const iters = 1024 // 64 MiB total
		low, high := simd.BuildGF256Tables(0x53)
		dst := make([]byte, size)
		src := make([]byte, size)
		for i := range src {
			src[i] = byte(i*37 + 11)
		}
		t0 := time.Now()
		for range iters {
			simd.MulAddGF256(dst, src, &low, &high)
		}
		dGF := time.Since(t0)

		t1 := time.Now()
		for range iters {
			simd.XorBytes(dst, dst, src)
		}
		dXor := time.Since(t1)

		t2 := time.Now()
		for range iters {
			simd.ToLowerASCII(dst, src)
		}
		dLow := time.Since(t2)

		totalMB := float64(size*iters) / (1 << 20)
		gfMBs := totalMB / dGF.Seconds()
		xorMBs := totalMB / dXor.Seconds()
		lowMBs := totalMB / dLow.Seconds()
		if *asJSON {
			return writeJSON(stdout, map[string]any{
				"capabilities":    caps,
				"gf256_muladd_mb": gfMBs,
				"xor_bytes_mb":    xorMBs,
				"tolower_mb":      lowMBs,
			})
		}
		fmt.Fprintf(stdout, "Throughput (64 MiB L2-hot):\n  GF(2^8) MulAdd: %.1f MiB/s\n  XOR Bytes:      %.1f MiB/s\n  ToLowerASCII:   %.1f MiB/s\n",
			gfMBs, xorMBs, lowMBs)
		return 0
	}
	if *asJSON {
		return writeJSON(stdout, caps)
	}
	return 0
}

func selectCLICandidate(res updater.Result, pkgFilter string) (updater.CandidateAsset, error) {
	pkgFilter = strings.TrimSpace(strings.ToLower(pkgFilter))
	if pkgFilter != "" {
		for _, c := range res.Candidates {
			if strings.ToLower(string(c.Format)) == pkgFilter || strings.Contains(strings.ToLower(c.Asset.Name), pkgFilter) {
				return c, nil
			}
		}
		return updater.CandidateAsset{}, fmt.Errorf("no release asset matched -pkg=%q", pkgFilter)
	}
	if len(res.Candidates) > 0 {
		return res.Candidates[0], nil
	}
	if res.AssetName == "" || res.DownloadURL == "" {
		return updater.CandidateAsset{}, fmt.Errorf("no compatible release asset found for current platform")
	}
	_, fmtKind, _, isUni := updater.ClassifyAssetFormat(res.AssetName)
	return updater.CandidateAsset{
		Asset:       updater.ReleaseAsset{Name: res.AssetName, DownloadURL: res.DownloadURL, Size: res.AssetSize},
		Format:      fmtKind,
		IsUniversal: isUni,
		Recommended: true,
	}, nil
}

func runUpdate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ch := fs.String("channel", "stable", "update channel: stable or prerelease")
	apply := fs.Bool("apply", false, "download, verify SHA-256, and install update")
	pkgFlag := fs.String("pkg", "", "override package format or filename substring (e.g. deb, rpm, tar.gz, tar.zst)")
	dirFlag := fs.String("dir", "", "override target installation directory (portable or Windows setup)")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector update [-channel stable|prerelease] [-apply] [-pkg format] [-dir path] [-json]")
		return 2
	}

	res := updater.CheckLatestWithConfig(ctx, updater.AppVersion, updater.Config{
		Channel: updater.NormalizeChannel(*ch),
	})
	if *asJSON && !*apply {
		return writeJSON(stdout, res)
	}
	switch res.Status {
	case updater.StatusUpToDate:
		fmt.Fprintf(stdout, "PackVector v%s is up to date (channel=%s, install=%s).\n", res.CurrentVersion, res.Channel, res.Env.Method)
		return 0
	case updater.StatusNoReleaseYet:
		fmt.Fprintf(stdout, "No published release found yet on %s.\n", res.HTMLURL)
		return 0
	case updater.StatusError:
		fmt.Fprintf(stderr, "packvector update: %s\n", res.ErrorMessage)
		return 1
	case updater.StatusUpdateAvailable:
		fmt.Fprintf(stdout, "Update available: v%s -> v%s (%s)\n", res.CurrentVersion, res.LatestVersion, res.HTMLURL)
		fmt.Fprintf(stdout, "Detected install: method=%s target=%s writable=%v\n", res.Env.Method, res.Env.TargetDir, res.Env.DirWritable)
		if !*apply {
			for i, c := range res.Candidates {
				rec := ""
				if c.Recommended {
					rec = " [recommended]"
				}
				fmt.Fprintf(stdout, "  [%d] %s (%s, %d bytes)%s\n", i+1, c.Asset.Name, c.Format, c.Asset.Size, rec)
			}
			if res.Env.Method == updater.InstallFlatpak {
				fmt.Fprintln(stdout, "Updates in Flatpak are managed externally (`flatpak update io.github.scriptk1d.packvector`).")
			} else {
				fmt.Fprintln(stdout, "Run `packvector update -apply` to download, verify SHA-256, and install.")
			}
			return 0
		}
		if res.Env.Method == updater.InstallFlatpak {
			fmt.Fprintln(stderr, "packvector update: Flatpak builds must be updated via `flatpak update io.github.scriptk1d.packvector`")
			return 1
		}
		cand, err := selectCLICandidate(res, *pkgFlag)
		if err != nil {
			fmt.Fprintf(stderr, "packvector update: %v\n", err)
			return 1
		}
		dl, err := updater.DownloadAndVerifyCandidate(ctx, res, cand, nil, "", nil)
		if err != nil {
			fmt.Fprintf(stderr, "packvector update download failed: %v\n", err)
			return 1
		}
		ar, err := updater.ApplyUpdateWithOptions(ctx, dl, updater.ApplyOptions{
			BinaryName:       updater.DefaultRepo,
			TargetInstallDir: strings.TrimSpace(*dirFlag),
			AllowDowngrade:   res.IsChannelRollback,
		})
		if err != nil {
			fmt.Fprintf(stderr, "packvector update apply failed: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, ar)
		}
		fmt.Fprintf(stdout, "%s (SHA-256 verified: %s)\n", ar.Summary, dl.SHA256Hex[:16])
		return 0
	default:
		return 1
	}
}
