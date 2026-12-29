// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/icons"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// BenchRow holds one measured workload row displayed in the GUI Benchmark & SIMD modal.
type BenchRow struct {
	Label      string
	PackStr    string
	ExtractStr string
	RatioStr   string
	ElapsedStr string
}

// OpenBenchModal opens the built-in multi-core + SIMD benchmark modal.
func (wb *Workbench) OpenBenchModal() {
	wb.BenchModal.Set(true)
	if len(wb.BenchRows.Peek()) == 0 && !wb.BenchRunning.Peek() {
		wb.TriggerRunBenchmark()
	}
}

// TriggerRunBenchmark executes a non-blocking 16 MiB mixed-corpus + SIMD benchmark off the UI thread.
func (wb *Workbench) TriggerRunBenchmark() {
	if wb.BenchRunning.Peek() {
		return
	}
	wb.BenchRunning.Set(true)
	wb.BenchRows.Set(nil)

	run := func() {
		rows := executeGUIBenchmark(context.Background())
		wb.postUI(func() {
			wb.BenchRows.Set(rows)
			wb.BenchRunning.Set(false)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func executeGUIBenchmark(ctx context.Context) []BenchRow {
	var rows []BenchRow

	// 1. L2-hot SIMD micro-kernels (64 MiB each)
	const blk = 64 << 10
	const iters = 1024
	totalSIMD := float64(blk*iters) / (1 << 20)
	low, high := simd.BuildGF256Tables(0x53)
	dst := make([]byte, blk)
	src := make([]byte, blk)
	for i := range src {
		src[i] = byte(i*37 + 13)
	}

	tGF := time.Now()
	for range iters {
		simd.MulAddGF256(dst, src, &low, &high)
	}
	dGF := time.Since(tGF)
	rows = append(rows, BenchRow{
		Label:      "Recovery Encoding (64 MiB)",
		PackStr:    fmt.Sprintf("%.1f MiB/s", totalSIMD/max(dGF.Seconds(), 1e-6)),
		ExtractStr: "-",
		RatioStr:   "-",
		ElapsedStr: fmt.Sprintf("%.1f ms", float64(dGF.Microseconds())/1000.0),
	})

	tScan := time.Now()
	needle := []byte("powershell")
	for range iters {
		_ = simd.ContainsFoldASCII(src, needle)
	}
	dScan := time.Since(tScan)
	rows = append(rows, BenchRow{
		Label:      "Threat Content Scan (64 MiB)",
		PackStr:    fmt.Sprintf("%.1f MiB/s", totalSIMD/max(dScan.Seconds(), 1e-6)),
		ExtractStr: "-",
		RatioStr:   "-",
		ElapsedStr: fmt.Sprintf("%.1f ms", float64(dScan.Microseconds())/1000.0),
	})

	// 2. Real 8 MiB mixed-corpus archive pack/extract + Reed-Solomon recovery
	tmp, err := os.MkdirTemp("", "packvector-uibench-*")
	if err != nil {
		return rows
	}
	defer os.RemoveAll(tmp)

	srcDir := filepath.Join(tmp, "corpus")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return rows
	}
	const totalBytes int64 = 8 << 20
	textTotal := (totalBytes * 70) / 100
	binTotal := totalBytes - textTotal
	perText := int(textTotal / 16)
	seed := []byte("package packvector\n// Pure-Go SIMD accelerated archival & security inspection engine.\nfunc Process(dst, src []byte) { for i := range src { dst[i] ^= src[i] } }\n")
	for i := range 16 {
		buf := make([]byte, 0, perText+64)
		for len(buf) < perText {
			buf = append(buf, seed...)
			buf = fmt.Appendf(buf, "// block-%02d-%d\n", i, len(buf))
		}
		_ = os.WriteFile(filepath.Join(srcDir, fmt.Sprintf("mod_%02d.go", i)), buf[:perText], 0o644)
	}
	binData := make([]byte, binTotal)
	_, _ = rand.Read(binData)
	_ = os.WriteFile(filepath.Join(srcDir, "payload.bin"), binData, 0o644)

	totalMiB := float64(totalBytes) / (1 << 20)
	benchFormat := func(label, outName string, wOpts vfs.WriteOptions) string {
		arcPath := filepath.Join(tmp, outName)
		t0 := time.Now()
		if _, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: arcPath,
			Inputs:     []string{srcDir},
			WriteOpts:  wOpts,
		}); err != nil {
			return ""
		}
		dPack := time.Since(t0)
		st, _ := os.Stat(arcPath)
		ratio := 100.0
		if st != nil {
			ratio = float64(st.Size()) * 100.0 / float64(totalBytes)
		}

		extDir := filepath.Join(tmp, "ext-"+outName)
		t1 := time.Now()
		_, err := engine.ExecuteDirectFileExtract(ctx, arcPath, engine.DirectExtractJob{
			BaseDestDir: extDir,
			UseSmartDir: false,
			Password:    vfs.StaticPassword(string(wOpts.Password)),
			WriterOpts:  security.RootWriterOptions{FastOverwrite: true},
		})
		dExt := time.Since(t1)
		_ = os.RemoveAll(extDir)
		if err != nil {
			return arcPath
		}
		rows = append(rows, BenchRow{
			Label:      label,
			PackStr:    fmt.Sprintf("%.1f MiB/s", totalMiB/max(dPack.Seconds(), 1e-6)),
			ExtractStr: fmt.Sprintf("%.1f MiB/s", totalMiB/max(dExt.Seconds(), 1e-6)),
			RatioStr:   fmt.Sprintf("%.1f%%", ratio),
			ElapsedStr: fmt.Sprintf("%.1f ms", float64((dPack+dExt).Microseconds())/1000.0),
		})
		return arcPath
	}

	zstPath := benchFormat(".tar.zst (Zstd L3)", "b.tar.zst", vfs.WriteOptions{CodecID: "zstd", Level: 3})
	benchFormat(".zip (Deflate L5)", "b.zip", vfs.WriteOptions{Level: 5})
	if zstPath != "" {
		if st, sErr := os.Stat(zstPath); sErr == nil && st.Size() > 0 {
			t0 := time.Now()
			if _, err := recovery.Create(ctx, zstPath, zstPath+".pvrec", recovery.CreateOptions{RedundancyPercent: 10}); err == nil {
				dRec := time.Since(t0)
				rows = append(rows, BenchRow{
					Label:      "Recovery Record (.pvrec 10%)",
					PackStr:    fmt.Sprintf("%.1f MiB/s", (float64(st.Size())/(1<<20))/max(dRec.Seconds(), 1e-6)),
					ExtractStr: "-",
					RatioStr:   "+10%",
					ElapsedStr: fmt.Sprintf("%.1f ms", float64(dRec.Microseconds())/1000.0),
				})
			}
		}
	}
	return rows
}

func (wb *Workbench) renderBenchModal() {
	ui.Show(wb.BenchModal.Get, func() {
		ui.Box().
			OnClick(func() {
				if !wb.BenchRunning.Peek() {
					wb.BenchModal.Set(false)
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
						s.Width(680),
						s.MaxWidth(s.Percent(94)),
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
							s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Cpu).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Column().Style(s.Gap(1)).Children(func() {
									ui.Text(wb.tPeek("modal.bench.title")).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
									ui.Text(wb.tPeek("modal.bench.subtitle")).
										Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								})
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("modal.close"), func() {
								if !wb.BenchRunning.Peek() {
									wb.BenchModal.Set(false)
								}
							})
						})

						// Hardware & SIMD Summary Bar
						caps := simd.Capabilities()
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							hwInfo := fmt.Sprintf("%s · %d threads · %d-bit vectors", caps.Arch, runtime.GOMAXPROCS(0), caps.VectorBits)
							if len(caps.Features) > 0 {
								hwInfo += " · " + strings.Join(caps.Features, ", ")
							}
							ui.Text(hwInfo).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							tone := badge.ToneSuccess
							if caps.VectorBits <= 64 {
								tone = badge.ToneNeutral
							}
							badge.Pill(caps.PrimarySIMD, tone)
						})

						// Results table
						ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(6)).Children(func() {
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(6, 10), s.Gap(8),
								s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(wb.tPeek("modal.bench.col_workload")).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_pack")).Style(s.Width(118), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_extract")).Style(s.Width(112), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_ratio")).Style(s.Width(64), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_time")).Style(s.Width(72), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							})

							ui.Dynamic(func() {
								if wb.BenchRunning.Get() {
									ui.Box().Style(s.Width(s.Fill), s.Padding(24, 12), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
										ui.Text(wb.tPeek("modal.bench.running")).Style(s.FontSize(11.5), s.TextColor(s.Palette.Accent))
									})
									return
								}
								rows := wb.BenchRows.Get()
								for _, r := range rows {
									ui.Row().Style(
										s.Width(s.Fill), s.Padding(7, 10), s.Gap(8),
										s.Background(s.Palette.Background),
										s.BorderWidth(0, 1, 1, 1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Text(r.Label).Style(s.Grow(1), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
										ui.Text(r.PackStr).Style(s.Width(118), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
										ui.Text(r.ExtractStr).Style(s.Width(112), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
										ui.Text(r.RatioStr).Style(s.Width(64), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
										ui.Text(r.ElapsedStr).Style(s.Width(72), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
									})
								}
							})
						})

						// Footer
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Align(s.Center), s.Justify(s.End), s.Gap(8),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							renderSquareToolbarButton(wb.tPeek("modal.close"), wb.tPeek("modal.close"), nil, false, func() {
								if !wb.BenchRunning.Peek() {
									wb.BenchModal.Set(false)
								}
							})
							renderSquareToolbarButton(wb.tPeek("modal.bench.btn_rerun"), wb.tPeek("modal.bench.btn_rerun"), icons.Cpu, true, func() {
								wb.TriggerRunBenchmark()
							})
						})
					})
			})
	})
}
