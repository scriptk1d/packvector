// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/chart"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/internal/engine"
)

var slicePalette = []s.Color{
	s.Hex("#3b82f6"),
	s.Hex("#10b981"),
	s.Hex("#a78bfa"),
	s.Hex("#f59e0b"),
	s.Hex("#38bdf8"),
	s.Hex("#f43f5e"),
	s.Hex("#64748b"),
}

func renderSquareSectionCard(title, subtitle string, ic *ui.SVG, rightActions func(), body func(), extraStyles ...s.Attr) {
	col := ui.Column().Style(
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Padding(10, 12),
		s.Gap(8),
	)
	if len(extraStyles) > 0 {
		col.Style(extraStyles...)
	}
	col.Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(7), s.Grow(1), s.MinWidth(0)).Children(func() {
				if ic != nil {
					ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
				}
				ui.Column().Style(s.Gap(1), s.MinWidth(0)).Children(func() {
					ui.Text(title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					if subtitle != "" {
						ui.Text(subtitle).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				})
			})
			if rightActions != nil {
				rightActions()
			}
		})
		if body != nil {
			body()
		}
	})
}

func renderSquareMetricBox(label, value, detail string, accent s.Color) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Grow(1),
		s.Padding(10, 12),
		s.Gap(3),
		s.Radius(0),
		s.Background(s.Palette.Background),
		s.BorderWidth(1, 1, 1, 3),
		s.BorderColor(accent),
	).Children(func() {
		ui.Text(label).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		ui.Text(value).Style(s.Font("monospace"), s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(accent), s.SingleLine(true))
		ui.Text(detail).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
	})
}

// renderStructureView renders high-density Space, Extension, Codec, and Largest-Files analytics (without topology graph).
func (wb *Workbench) renderStructureView() {
	largestMemo := ui.NewMemoFunc(func() []engine.EntryRow {
		_ = wb.ArchiveEpoch.Get()
		return wb.Session.LargestFiles(200)
	}, slices.Equal)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(10),
		s.Gap(10),
		s.Overflow(s.Clip),
	).Children(func() {
		// Upper row: KPI metrics + Directory Footprint Donut + File Extension BarChart
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			_ = wb.Language.Get()
			meta, caps, stackNames, ok := wb.Session.ActiveLayerMeta()
			if !ok {
				ui.Text(wb.tPeek("storage.empty")).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				return
			}
			byDir, byExt := wb.Session.SpaceBreakdown(6)
			byCodec := wb.Session.CodecBreakdown(4)

			codecParts := make([]string, 0, len(byCodec))
			for _, c := range byCodec {
				codecParts = append(codecParts, fmt.Sprintf("%s (%d)", c.Label, c.Count))
			}
			codecSummary := strings.Join(codecParts, " · ")
			if codecSummary == "" {
				codecSummary = strings.ToUpper(caps.FormatID)
			}

			ui.Row().Style(s.Width(s.Fill), s.Height(206), s.Shrink(0), s.Gap(10), s.Align(s.Stretch)).Children(func() {
				ui.Column().Style(s.Width(256), s.Shrink(0), s.Gap(8)).Children(func() {
					renderSquareMetricBox(
						wb.tPeek("storage.uncompressed"),
						explorer.FormatSize(meta.Audit.TotalUncompressed),
						wb.tPeek("storage.uncompressed_detail", meta.RegularFiles, meta.TotalDirs, caps.Topology.String()),
						s.Hex("#3b82f6"),
					)
					savedRatio := wb.tPeek("storage.streamed")
					if meta.Audit.TotalCompressed > 0 && meta.Audit.TotalUncompressed > 0 {
						pct := (1.0 - float64(meta.Audit.TotalCompressed)/float64(meta.Audit.TotalUncompressed)) * 100.0
						savedRatio = wb.tPeek("storage.saved_val", explorer.FormatSize(meta.Audit.TotalCompressed), max(pct, 0))
					}
					renderSquareMetricBox(
						wb.tPeek("storage.compressed"),
						savedRatio,
						wb.tPeek("storage.layer_detail", len(stackNames), codecSummary),
						s.Hex("#10b981"),
					)
				})

				renderSquareSectionCard(
					wb.tPeek("storage.dir_title"),
					wb.tPeek("storage.dir_sub"),
					icons.Folder,
					nil,
					func() {
						var donutSlices []chart.DonutSlice
						for i, item := range byDir {
							donutSlices = append(donutSlices, chart.DonutSlice{
								Label: item.Label,
								Value: float64(item.Bytes),
								Color: slicePalette[i%len(slicePalette)],
							})
						}
						if len(donutSlices) == 0 {
							ui.Text(wb.tPeek("storage.no_files")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						} else {
							chart.DonutChart(donutSlices, chart.DonutChartOptions{
								Diameter:    112,
								Thickness:   18,
								CenterTitle: explorer.FormatSize(meta.Audit.TotalUncompressed),
								CenterSub:   wb.tPeek("storage.total"),
								FormatValue: func(v float64) string { return explorer.FormatSize(int64(v)) },
							})
						}
					},
					s.Grow(1), s.Basis(0),
				)

				renderSquareSectionCard(
					wb.tPeek("storage.ext_title"),
					wb.tPeek("storage.ext_sub"),
					icons.Cpu,
					nil,
					func() {
						var bars []chart.BarItem
						for i, item := range byExt {
							bars = append(bars, chart.BarItem{
								Label: item.Label,
								Value: float64(item.Bytes),
								Color: slicePalette[i%len(slicePalette)],
							})
						}
						if len(bars) == 0 {
							ui.Text(wb.tPeek("storage.no_ext")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						} else {
							chart.BarChart(bars, chart.BarChartOptions{
								Height:      116,
								FormatValue: func(v float64) string { return explorer.FormatSize(int64(v)) },
							})
						}
					},
					s.Grow(1), s.Basis(0),
				)
			})
		})

		// Lower section: Switchable Virtualized Largest Files | Duplicate Files Analyzer
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Radius(0),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(34),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.Language.Get()
					ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
						ui.Text(wb.tPeek("storage.largest_title")).
							Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
						renderSquareSegmented([]input.SegmentOption{
							{Key: "largest", Label: wb.tPeek("storage.tab.largest")},
							{Key: "dups", Label: wb.tPeek("storage.tab.dups")},
						}, wb.StorageSubTab, func(chosen string) {
							if chosen == "dups" && wb.DedupEpoch.Peek() != wb.ArchiveEpoch.Peek() {
								wb.TriggerScanDuplicates()
							}
						})
					})
				})

				ui.Dynamic(func() {
					_ = wb.Language.Get()
					if wb.StorageSubTab.Get() == "dups" {
						rep := wb.DedupReport.Get()
						running := wb.DedupRunning.Get()
						ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
							if running {
								ui.Text(wb.tPeek("storage.dups.scanning")).Style(s.FontSize(10.5), s.TextColor(s.Palette.Accent))
							} else if wb.DedupEpoch.Get() == wb.ArchiveEpoch.Get() {
								ui.Text(wb.tPeek("storage.dups.summary", rep.DuplicateGroups, rep.DuplicateFiles, explorer.FormatSize(rep.WastedBytes))).
									Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							}
							renderSquareHeaderBtn(wb.tPeek("storage.dups.btn_scan"), icons.Search, wb.tPeek("storage.dups.btn_scan"), func() {
								wb.TriggerScanDuplicates()
							})
						})
						return
					}
					ui.Text(wb.tPeek("storage.top_files", len(largestMemo.Get()))).
						Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
				})
			})

			ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.DynamicOn(wb.StorageSubTab.Get, func(tab string) {
					if tab == "dups" {
						wb.renderDuplicatesSubTab()
						return
					}
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Height(26),
							s.Shrink(0),
							s.Padding(0, 10),
							s.Gap(8),
							s.Align(s.Center),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(func() string { return wb.t("storage.col.path") }).Style(s.Grow(1), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							ui.Text(func() string { return wb.t("storage.col.raw") }).Style(s.Width(86), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							ui.Text(func() string { return wb.t("storage.col.packed") }).Style(s.Width(86), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							ui.Text(func() string { return wb.t("storage.col.saved") }).Style(s.Width(64), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							ui.Text(func() string { return wb.t("storage.col.codec") }).Style(s.Width(90), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							ui.Text(func() string { return wb.t("storage.col.action") }).Style(s.Width(134), s.TextAlign(s.End), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
						})

						ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
							ui.List(
								largestMemo.Get,
								func(r engine.EntryRow) string { return "largest:" + r.Key },
								func(r engine.EntryRow, _ ui.ListRow) {
									ui.Row().
										PopoverMenu(func(m *ui.Menu) {
											applySquareMenuTheme(m)
											m.Item(wb.tPeek("ctx.locate_browser")).OnClick(func() {
												parent := path.Dir(r.FullPath)
												if parent == "." {
													parent = ""
												}
												wb.ApplyWorkspacePreset(ViewBrowser)
												wb.NavigateToDir(parent)
												wb.SelectedRow.Set(r.Key)
											})
											m.Item(wb.tPeek("ctx.preview_file")).OnClick(func() {
												wb.SelectEntryByPath(r.FullPath)
											})
											m.Item(wb.tPeek("ctx.audit_file")).OnClick(func() {
												wb.TriggerAuditScope(r.FullPath, true)
											})
											m.Separator()
											m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
												wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), r.FullPath)
											})
										}).
										Style(
											s.Width(s.Fill),
											s.Height(28),
											s.Padding(0, 10),
											s.Gap(8),
											s.Align(s.Center),
											s.BorderWidth(0, 0, 1, 0),
											s.BorderColor(s.Palette.Border),
											s.Hover(s.Background(s.Palette.SurfaceHover)),
										).Children(func() {
										ui.Text(r.FullPath).Style(
											s.Grow(1), s.MinWidth(0), s.Font("monospace"), s.FontSize(11),
											s.TextColor(s.Palette.Text), s.SingleLine(true),
										)
										ui.Text(explorer.FormatSize(max(r.RawSize, 0))).Style(
											s.Width(86), s.Shrink(0), s.TextAlign(s.End),
											s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text),
										)
										compTxt := "-"
										savedTxt := "-"
										if r.CompSize >= 0 {
											compTxt = explorer.FormatSize(r.CompSize)
											if r.RawSize > 0 {
												savedTxt = fmt.Sprintf("%.0f%%", r.RatioPct)
											}
										}
										ui.Text(compTxt).Style(
											s.Width(86), s.Shrink(0), s.TextAlign(s.End),
											s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted),
										)
										ui.Text(savedTxt).Style(
											s.Width(64), s.Shrink(0), s.TextAlign(s.End),
											s.Font("monospace"), s.FontSize(11), s.TextColor(s.Hex("#10b981")),
										)
										ui.Text(r.Method).Style(
											s.Width(90), s.Shrink(0), s.FontSize(10.5),
											s.TextColor(s.Palette.TextMuted), s.SingleLine(true),
										)
										ui.Row().Style(s.Width(134), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
											renderSquareHeaderBtn(wb.tPeek("storage.btn.locate"), nil, wb.tPeek("ctx.locate_browser"), func() {
												parent := path.Dir(r.FullPath)
												if parent == "." {
													parent = ""
												}
												wb.ApplyWorkspacePreset(ViewBrowser)
												wb.NavigateToDir(parent)
												wb.SelectedRow.Set(r.Key)
											})
											renderSquareHeaderBtn(wb.tPeek("storage.btn.audit"), nil, wb.tPeek("ctx.audit_file"), func() {
												wb.TriggerAuditScope(r.FullPath, true)
											})
											renderSquareHeaderBtn(wb.tPeek("storage.btn.inspect"), nil, wb.tPeek("ctx.preview_file"), func() {
												wb.SelectEntryByPath(r.FullPath)
											})
										})
									})
								},
							).RowHeight(28).Style(s.Width(s.Fill), s.Height(s.Fill))
						})
					})
				})
			})
		})
	})
}

// TriggerScanDuplicates runs O(1) size-grouped parallel SHA-256 deduplication analysis on the active archive.
func (wb *Workbench) TriggerScanDuplicates() {
	if !wb.Session.HasActive() || wb.DedupRunning.Peek() {
		return
	}
	epoch := wb.ArchiveEpoch.Peek()
	wb.DedupRunning.Set(true)
	run := func() {
		rep, err := wb.Session.FindDuplicatesActive(context.Background(), 1)
		wb.postUI(func() {
			wb.DedupRunning.Set(false)
			if err != nil {
				wb.ToastMgr.Push(wb.tPeek("storage.tab.dups"), err.Error(), feedback.ToneDanger)
				return
			}
			wb.DedupEpoch.Set(epoch)
			wb.DedupReport.Set(rep)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func (wb *Workbench) renderDuplicatesSubTab() {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		ui.Row().Style(
			s.Width(s.Fill), s.Height(26), s.Shrink(0), s.Padding(0, 10), s.Gap(8), s.Align(s.Center),
			s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text("SHA-256").Style(s.Width(116), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(wb.tPeek("storage.dups.col_copies")).Style(s.Width(64), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(wb.tPeek("storage.dups.col_wasted")).Style(s.Width(96), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(wb.tPeek("storage.dups.col_paths")).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(wb.tPeek("storage.col.action")).Style(s.Width(86), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				if wb.DedupRunning.Get() {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
						ui.Text(wb.tPeek("storage.dups.scanning")).Style(s.FontSize(11.5), s.TextColor(s.Palette.Accent))
					})
					return
				}
				rep := wb.DedupReport.Get()
				if wb.DedupEpoch.Get() != wb.ArchiveEpoch.Get() || len(rep.Groups) == 0 {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
						ui.Icon(icons.Check).Style(s.Width(20), s.Height(20), s.TextColor(s.Hex("#10b981")))
						ui.Text(wb.tPeek("storage.dups.none")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					})
					return
				}
				groups := rep.Groups
				ui.List(
					func() []engine.DuplicateGroup { return groups },
					func(g engine.DuplicateGroup) string { return "dup:" + g.SHA256 },
					func(g engine.DuplicateGroup, _ ui.ListRow) {
						firstPath := ""
						if len(g.Paths) > 0 {
							firstPath = g.Paths[0]
						}
						shaShort := g.SHA256
						if len(shaShort) > 14 {
							shaShort = shaShort[:14]
						}
						ui.Row().Style(
							s.Width(s.Fill), s.Height(28), s.Padding(0, 10), s.Gap(8), s.Align(s.Center),
							s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
						).Children(func() {
							ui.Text(shaShort).Style(s.Width(116), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent))
							ui.Text(fmt.Sprintf("%dx", g.Count)).Style(s.Width(64), s.Shrink(0), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
							ui.Text(explorer.FormatSize(g.WastedBytes)).Style(s.Width(96), s.Shrink(0), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Hex("#f59e0b")))
							ui.Text(strings.Join(g.Paths, "  |  ")).Style(s.Grow(1), s.MinWidth(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
							ui.Row().Style(s.Width(86), s.Shrink(0), s.Justify(s.End)).Children(func() {
								renderSquareHeaderBtn(wb.tPeek("storage.btn.inspect"), nil, wb.tPeek("ctx.preview_file"), func() {
									if firstPath != "" {
										wb.SelectEntryByPath(firstPath)
									}
								})
							})
						})
					},
				).RowHeight(28).Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		})
	})
}

// TriggerExportSHA256SUMS writes computed stream SHA-256 hashes to a standard SHA256SUMS.txt manifest file off the UI thread.
func (wb *Workbench) TriggerExportSHA256SUMS() {
	rows := wb.HashRows.Peek()
	if len(rows) == 0 {
		wb.ToastMgr.Push(wb.tPeek("audit.stream.export_sums"), wb.tPeek("audit.stream.empty"), feedback.ToneWarning)
		return
	}
	var sb strings.Builder
	for _, r := range rows {
		if r.SHA256 != "" {
			fmt.Fprintf(&sb, "%s  %s\n", strings.ToLower(r.SHA256), r.Path)
		}
	}
	payload := []byte(sb.String())
	defaultOut := filepath.Join(wb.getLastDir(), "SHA256SUMS.txt")
	if diskP := wb.activeRootDiskPath(); diskP != "" {
		defaultOut = diskP + ".sha256sums.txt"
	}
	title := wb.tPeek("audit.stream.export_sums")

	run := func() {
		var (
			outPath string
			err     error
		)
		if wb.PickExportSHA256Path != nil {
			outPath, err = wb.PickExportSHA256Path(defaultOut)
		} else if wb.MainWin != nil {
			outPath, err = mygo.Dialog.Save(mygo.SaveDialogOptions{
				Parent:            wb.MainWin,
				Title:             title,
				DefaultPath:       defaultOut,
				CreateDirectories: true,
			})
		} else {
			return
		}
		if err != nil || strings.TrimSpace(outPath) == "" {
			return
		}
		wb.setLastDir(filepath.Dir(outPath))
		if wErr := os.WriteFile(outPath, payload, 0o644); wErr != nil {
			wb.postUI(func() {
				wb.ToastMgr.Push(wb.tPeek("audit.stream.export_sums"), wErr.Error(), feedback.ToneDanger)
			})
			return
		}
		wb.postUI(func() {
			wb.ToastMgr.Push(wb.tPeek("audit.stream.export_sums"), filepath.Base(outPath), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}
