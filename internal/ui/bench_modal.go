// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/simd"
)

// BenchRow holds one formatted workload row displayed in the GUI Benchmark modal.
type BenchRow struct {
	Category   engine.BenchCategory
	Label      string
	Detail     string
	PackStr    string
	ExtractStr string
	RatioStr   string
	RateStr    string
	AllocStr   string
	ElapsedStr string
}

// OpenBenchModal opens the multi-category performance benchmark modal.
func (wb *Workbench) OpenBenchModal() {
	wb.BenchModal.Set(true)
	if len(wb.BenchRows.Peek()) == 0 && !wb.BenchRunning.Peek() {
		wb.TriggerRunBenchmark()
	}
}

// TriggerRunBenchmark runs engine.RunBenchmarkSuite off the UI thread covering all registered
// stream codecs, containers, filesystems, security/recovery primitives, and hardware SIMD kernels.
func (wb *Workbench) TriggerRunBenchmark() {
	if wb.BenchRunning.Peek() {
		return
	}
	wb.BenchRunning.Set(true)
	wb.BenchRows.Set(nil)
	wb.BenchProgress.Set(wb.tPeek("modal.bench.running"))

	run := func() {
		rep, err := engine.RunBenchmarkSuite(context.Background(), engine.BenchSuiteOptions{
			CorpusMiB:   4,
			Category:    engine.BenchCatAll,
			IncludeSlow: false,
			OnProgress: func(done, total int, cur string) {
				if wb.MainWin != nil {
					wb.postUI(func() {
						wb.BenchProgress.Set(fmt.Sprintf("%s (%d/%d: %s)", wb.tPeek("modal.bench.running"), done, total, cur))
					})
				}
			},
		})
		rows := formatBenchMetrics(rep.Metrics)
		summary := ""
		if err == nil {
			summary = wb.tPeek("modal.bench.summary_fmt", len(rows), rep.CorpusMiB, rep.ElapsedMs)
		} else {
			summary = err.Error()
		}
		wb.postUI(func() {
			wb.BenchLastReport.Set(rep)
			wb.BenchRows.Set(rows)
			wb.BenchProgress.Set(summary)
			wb.BenchRunning.Set(false)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func formatBenchMetrics(metrics []engine.BenchMetric) []BenchRow {
	rows := make([]BenchRow, 0, len(metrics))
	for _, m := range metrics {
		packStr := "-"
		extStr := "-"
		ratioStr := "-"
		rateStr := "-"
		allocStr := "-"

		if m.PackMBs > 0 {
			packStr = fmt.Sprintf("%.1f MiB/s", m.PackMBs)
		} else if m.Throughput > 0 {
			packStr = fmt.Sprintf("%.1f MiB/s", m.Throughput)
		}
		if m.ExtractMBs > 0 {
			extStr = fmt.Sprintf("%.1f MiB/s", m.ExtractMBs)
		}
		if m.RatioPct > 0 {
			ratioStr = fmt.Sprintf("%.1f%%", m.RatioPct)
		}
		if m.FilesPerSec > 0 {
			if m.FilesPerSec >= 1000 {
				rateStr = fmt.Sprintf("%.1fk/s", m.FilesPerSec/1000.0)
			} else {
				rateStr = fmt.Sprintf("%.0f/s", m.FilesPerSec)
			}
		}
		if m.AllocKiB > 0 {
			if m.AllocKiB >= 1024 {
				allocStr = fmt.Sprintf("%.1f MiB", float64(m.AllocKiB)/1024.0)
			} else {
				allocStr = fmt.Sprintf("%d KiB", m.AllocKiB)
			}
		}

		rows = append(rows, BenchRow{
			Category:   m.Category,
			Label:      m.Name,
			Detail:     m.Detail,
			PackStr:    packStr,
			ExtractStr: extStr,
			RatioStr:   ratioStr,
			RateStr:    rateStr,
			AllocStr:   allocStr,
			ElapsedStr: fmt.Sprintf("%.1f ms", m.ElapsedMs),
		})
	}
	return rows
}

func (wb *Workbench) copyBenchMarkdownReport() {
	rep := wb.BenchLastReport.Peek()
	rows := wb.BenchRows.Peek()
	cat := engine.NormalizeBenchCategory(wb.BenchCategory.Peek())
	var b strings.Builder
	fmt.Fprintf(&b, "# PackVector Benchmark (%s, %d threads, %s, %d MiB)\n\n",
		rep.Arch, rep.CPUs, rep.SIMDBackend, rep.CorpusMiB)
	b.WriteString("| Category | Workload | Pack / Speed | Extract | Ratio | Files/s | Alloc | Elapsed |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|\n")
	count := 0
	for _, r := range rows {
		if cat != engine.BenchCatAll && r.Category != cat {
			continue
		}
		count++
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Category, r.Label, r.PackStr, r.ExtractStr, r.RatioStr, r.RateStr, r.AllocStr, r.ElapsedStr)
	}
	wb.CopyTextToClipboard("Benchmark Report", b.String())
	_ = count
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
						s.Width(860),
						s.MaxWidth(s.Percent(95)),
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

						// Hardware + Category Filter Strip
						caps := simd.Capabilities()
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(8, 16), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Wrap(true), s.Gap(8),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							hwInfo := fmt.Sprintf("%s · %d threads · %d-bit vectors", caps.Arch, runtime.GOMAXPROCS(0), caps.VectorBits)
							if len(caps.Features) > 0 {
								hwInfo += " · " + strings.Join(caps.Features, ", ")
							}
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Text(hwInfo).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								tone := badge.ToneSuccess
								if caps.VectorBits <= 64 {
									tone = badge.ToneNeutral
								}
								badge.Pill(strings.TrimSuffix(caps.PrimarySIMD, " (Goasm)"), tone)
							})

							renderSquareSegmented([]input.SegmentOption{
								{Key: "all", Label: wb.tPeek("modal.bench.cat_all")},
								{Key: "codec", Label: wb.tPeek("modal.bench.cat_codec")},
								{Key: "container", Label: wb.tPeek("modal.bench.cat_container")},
								{Key: "filesystem", Label: wb.tPeek("modal.bench.cat_filesystem")},
								{Key: "security", Label: wb.tPeek("modal.bench.cat_security")},
								{Key: "simd", Label: wb.tPeek("modal.bench.cat_simd")},
							}, wb.BenchCategory, nil)
						})

						// Results table with all metrics
						ui.Column().Style(s.Width(s.Fill), s.Padding(12, 16), s.Gap(4)).Children(func() {
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(6, 10), s.Gap(8),
								s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(wb.tPeek("modal.bench.col_workload")).Style(s.Grow(1), s.MinWidth(180), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_pack")).Style(s.Width(96), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_extract")).Style(s.Width(92), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_ratio")).Style(s.Width(58), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_files_s")).Style(s.Width(88), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								ui.Text(wb.tPeek("modal.bench.col_alloc")).Style(s.Width(72), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								ui.Text(wb.tPeek("modal.bench.col_time")).Style(s.Width(68), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							})

							ui.Box().Style(s.Width(s.Fill), s.Height(360), s.Overflow(s.Scroll)).Children(func() {
								ui.Dynamic(func() {
									if wb.BenchRunning.Get() {
										prog := wb.BenchProgress.Get()
										ui.Box().Style(s.Width(s.Fill), s.Padding(36, 12), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
											ui.Text(prog).Style(s.FontSize(11.5), s.TextColor(s.Palette.Accent))
										})
										return
									}
									cat := engine.NormalizeBenchCategory(wb.BenchCategory.Get())
									rows := wb.BenchRows.Get()
									ui.Column().Style(s.Width(s.Fill)).Children(func() {
										for _, r := range rows {
											if cat != engine.BenchCatAll && r.Category != cat {
												continue
											}
											ui.Row().Style(
												s.Width(s.Fill), s.Padding(6, 10), s.Gap(8), s.Align(s.Center),
												s.Background(s.Palette.Background),
												s.BorderWidth(0, 1, 1, 1), s.BorderColor(s.Palette.Border),
											).Children(func() {
												ui.Column().Style(s.Grow(1), s.MinWidth(180), s.Gap(1)).Children(func() {
													ui.Text(r.Label).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
													if r.Detail != "" {
														ui.Text(string(r.Category)+" · "+r.Detail).Style(s.Font("monospace"), s.FontSize(9), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
													}
												})
												ui.Text(r.PackStr).Style(s.Width(96), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
												ui.Text(r.ExtractStr).Style(s.Width(92), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
												ui.Text(r.RatioStr).Style(s.Width(58), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
												ui.Text(r.RateStr).Style(s.Width(88), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
												ui.Text(r.AllocStr).Style(s.Width(72), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
												ui.Text(r.ElapsedStr).Style(s.Width(68), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
											})
										}
									})
								})
							})
						})

						// Footer
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								ui.Text(wb.BenchProgress.Get()).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							})
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								renderSquareToolbarButton(wb.tPeek("modal.bench.copy_report"), wb.tPeek("modal.bench.copy_report"), icons.Copy, false, func() {
									wb.copyBenchMarkdownReport()
								})
								renderSquareToolbarButton(wb.tPeek("modal.close"), wb.tPeek("modal.close"), nil, false, func() {
									if !wb.BenchRunning.Peek() {
										wb.BenchModal.Set(false)
									}
								})
								ui.Dynamic(func() {
									running := wb.BenchRunning.Get()
									renderSquareToolbarButtonState(wb.tPeek("modal.bench.btn_rerun"), wb.tPeek("modal.bench.btn_rerun"), icons.Cpu, true, running, func() {
										wb.TriggerRunBenchmark()
									})
								})
							})
						})
					})
			})
	})
}
