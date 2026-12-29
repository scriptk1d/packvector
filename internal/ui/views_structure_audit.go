// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/chart"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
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

// renderAuditView renders a 100% bounded, virtualized YAML Malware & Security Audit studio.
// CRITICAL DESIGN INVARIANT: NO outer ui.ScrollView() and NO unbounded for-loops over Issues, HashRows, or Rules!
// Every dataset renders inside a bounded flex viewport via ui.List(..., RowHeight(...)) so opening Audit,
// floating the Audit panel, or restoring/docking it back mounts only ~20 visible rows (< 0.4 ms) even on 100,000+ findings!
func (wb *Workbench) renderAuditView() {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(8, 10),
		s.Gap(8),
		s.Overflow(s.Clip),
	).Children(func() {
		// 1. Compact Posture Banner + Scoped Audit Target Strip + Primary Deep Scan Action
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			_ = wb.RulesEpoch.Get()
			_ = wb.Language.Get()
			scope := wb.AuditScope.Get()
			meta, _, _, ok := wb.Session.ActiveLayerMeta()

			borderCol := s.Palette.Accent
			badgeTone := badge.ToneAccent
			statusLabel := wb.tPeek("audit.status.ready")
			headline := wb.tPeek("audit.headline.ready")

			if ok {
				totalIss, highIss, warnIss, targetFiles := wb.Session.ScopedAuditCounts(scope)
				scopeName := wb.tPeek("audit.scope.entire")
				if scope != "" {
					scopeName = scope
				}
				switch {
				case highIss > 0:
					borderCol = s.Palette.Danger
					badgeTone = badge.ToneDanger
					statusLabel = wb.tPeek("audit.status.high")
					headline = wb.tPeek("audit.headline.high", scopeName, highIss, warnIss, targetFiles)
				case totalIss > 0:
					borderCol = s.Palette.Warning
					badgeTone = badge.ToneWarning
					statusLabel = wb.tPeek("audit.status.warn")
					headline = wb.tPeek("audit.headline.warn", scopeName, warnIss, targetFiles, meta.Audit.MaxRatio)
				default:
					borderCol = s.Hex("#10b981")
					badgeTone = badge.ToneSuccess
					statusLabel = wb.tPeek("audit.status.clean")
					headline = wb.tPeek("audit.headline.clean", scopeName, targetFiles, meta.TotalEntries)
				}
			}

			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(8, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Radius(0),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1, 1, 1, 3),
				s.BorderColor(borderCol),
				s.Shrink(0),
			).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Grow(1), s.MinWidth(0), s.Overflow(s.Clip)).Children(func() {
					badge.Status(statusLabel, badgeTone)
					ui.Text(headline).Style(
						s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
						s.SingleLine(true), s.Grow(1), s.MinWidth(0),
					)
				})

				// Scope Quick Controls + Primary Deep Scan Button
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
					if scope != "" {
						badge.Pill(wb.tPeek("audit.scope_badge", path.Base(scope)), badge.ToneAccent)
						renderSquareToolbarButton(wb.tPeek("audit.all_archive"), wb.tPeek("audit.all_archive"), icons.Close, false, func() {
							wb.AuditScope.Set("")
						})
					} else if curDir := wb.CurrentDir.Get(); curDir != "" && ok {
						renderSquareToolbarButton(wb.tPeek("audit.scope_badge", path.Base(curDir)+"/"), wb.tPeek("ctx.audit_cur_folder", curDir), icons.Folder, false, func() {
							wb.AuditScope.Set(curDir)
						})
					}

					if wb.AuditRunning.Get() {
						renderSquareToolbarButton(wb.tPeek("audit.cancel_scan"), wb.tPeek("audit.cancel_scan"), icons.Close, false, func() {
							wb.CancelActiveAudit()
						})
					} else {
						renderSquareToolbarButton(wb.tPeek("audit.run_scan"), wb.tPeek("audit.run_scan"), icons.Shield, true, func() {
							wb.AuditTab.Set("streams")
							wb.startScopedSecurityAuditAsync(wb.AuditScope.Peek())
						})
					}
				})
			})
		})

		// 2. Non-Blocking Live Progress Bar during Stream Malware & Hash Audit
		ui.Show(wb.AuditRunning.Get, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(6, 10),
				s.Radius(0),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Accent),
				s.Shrink(0),
			).Children(func() {
				ui.Dynamic(func() {
					feedback.Progress(wb.AuditProgressPct.Get(), feedback.ToneAccent, wb.AuditProgressText.Get())
				})
			})
		})

		// 3. Sub-Tab Switcher Bar (Threat Findings | Stream Hash & Entropy | YAML Rules CRUD | Charset Healer)
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(32),
			s.Shrink(0),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				_ = wb.RulesEpoch.Get()
				_ = wb.Language.Get()
				scope := wb.AuditScope.Get()
				issCount, _, _, _ := wb.Session.ScopedAuditCounts(scope)
				streamCount := len(wb.HashRows.Get())
				rules := wb.Session.RuleEngine().RulesSnapshot()
				enRules := 0
				for i := range rules {
					if rules[i].Enabled {
						enRules++
					}
				}

				renderSquareSegmented([]input.SegmentOption{
					{Key: "findings", Label: wb.tPeek("audit.tab.findings", issCount)},
					{Key: "streams", Label: wb.tPeek("audit.tab.streams", streamCount)},
					{Key: "rules", Label: wb.tPeek("audit.tab.rules", enRules, len(rules))},
					{Key: "charset", Label: wb.tPeek("audit.tab.charset")},
				}, wb.AuditTab, func(tab string) {
					if tab == "charset" {
						wb.RefreshCharsetPreviewAsync()
					}
				})
			})

			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
					renderSquareToolbarButton(wb.tPeek("audit.btn.new_rule"), wb.tPeek("audit.btn.new_rule"), icons.Plus, false, func() {
						wb.AuditTab.Set("rules")
						wb.OpenNewRuleModal()
					})
					renderSquareToolbarButton(wb.tPeek("audit.btn.import_yaml"), wb.tPeek("audit.btn.import_yaml"), icons.FilePlus, false, func() {
						wb.TriggerNativeImportYAMLRules()
					})
					renderSquareToolbarButton(wb.tPeek("audit.btn.export_yaml"), wb.tPeek("audit.btn.export_yaml"), icons.Save, false, func() {
						wb.TriggerExportYAMLRules()
					})
				})
			})
		})

		// 4. Bounded Virtualized Tab Body (Grow(1), Height(0), MinHeight(0))
		ui.Box().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.DynamicOn(wb.AuditTab.Get, func(tab string) {
				switch tab {
				case "streams":
					wb.renderVirtualizedStreamHashTab()
				case "rules":
					wb.renderVirtualizedYAMLRulesCRUDTab()
				case "charset":
					wb.renderAsyncCharsetHealerTab()
				default:
					wb.renderVirtualizedFindingsTab()
				}
			})
		})
	})
}

func (wb *Workbench) renderVirtualizedFindingsTab() {
	findingsMemo := ui.NewMemoFunc(func() []security.ThreatIssue {
		_ = wb.ArchiveEpoch.Get()
		_ = wb.RulesEpoch.Get()
		return wb.Session.AuditIssues(
			wb.AuditScope.Get(),
			wb.AuditSeverityFilter.Get(),
			wb.AuditSearchQuery.Get(),
		)
	}, slices.Equal)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Overflow(s.Clip),
	).Children(func() {
		// Filter & Search Toolbar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(34),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Gap(8),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
					renderSquareSegmented([]input.SegmentOption{
						{Key: "ALL", Label: wb.tPeek("audit.filter.all")},
						{Key: string(security.RiskBlocked), Label: wb.tPeek("audit.filter.high")},
						{Key: string(security.RiskWarning), Label: wb.tPeek("audit.filter.warn")},
					}, wb.AuditSeverityFilter, nil)

					scope := wb.AuditScope.Get()
					if scope != "" {
						ui.Text(wb.tPeek("audit.scoped_to", scope)).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
				})
			})

			ui.Box().Style(s.Width(240), s.Shrink(0)).Children(func() {
				input.Search(wb.AuditSearchQuery, input.SearchOptions{
					Placeholder:  func() string { return wb.t("audit.search_findings") },
					ClearTooltip: wb.tPeek("toolbar.clear_filter"),
					SearchIcon:   icons.Search,
					ClearIcon:    icons.Close,
				})
			})
		})

		// Sticky Column Header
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
			ui.Text(func() string { return wb.t("audit.col.severity") }).Style(s.Width(82), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.rule_id") }).Style(s.Width(116), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.entry_path") }).Style(s.Width(250), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.detail") }).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.actions") }).Style(s.Width(124), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		// Virtualized O(visible) Findings Viewport
		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				items := findingsMemo.Get()
				if len(items) == 0 {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
						ui.Icon(icons.Shield).Style(s.Width(24), s.Height(24), s.TextColor(s.Hex("#10b981")))
						if !wb.Session.HasActive() {
							ui.Text(wb.tPeek("audit.empty.no_arc")).
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						} else {
							ui.Text(wb.tPeek("audit.empty.clean")).
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						}
					})
					return
				}

				ui.List(
					findingsMemo.Get,
					func(iss security.ThreatIssue) string {
						return fmt.Sprintf("iss:%d:%s:%s", iss.EntryID, iss.RuleID, iss.Path)
					},
					func(iss security.ThreatIssue, _ ui.ListRow) {
						sevTone := badge.ToneWarning
						if iss.Severity == security.RiskBlocked {
							sevTone = badge.ToneDanger
						}
						ui.Row().
							PopoverMenu(func(m *ui.Menu) {
								applySquareMenuTheme(m)
								m.Item(wb.tPeek("ctx.locate_browser")).OnClick(func() {
									parent := path.Dir(strings.Trim(iss.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", iss.EntryID))
								})
								m.Item(wb.tPeek("ctx.preview_file")).OnClick(func() {
									wb.SelectEntryByPath(iss.Path)
								})
								m.Item(wb.tPeek("ctx.audit_file")).OnClick(func() {
									wb.TriggerAuditScope(iss.Path, true)
								})
								if iss.RuleID != "" && !strings.HasPrefix(iss.RuleID, "PV-CORE-") {
									m.Separator()
									m.Item(wb.tPeek("audit.rules.edit")).OnClick(func() {
										wb.OpenEditRuleModal(iss.RuleID, false)
									})
									m.Item(wb.tPeek("audit.rules.disable")).OnClick(func() {
										wb.Session.RuleEngine().SetRuleEnabled(iss.RuleID, false)
										wb.rescanMetadataRulesAsync(iss.RuleID)
									})
								}
								m.Separator()
								m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
									wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), iss.Path)
								})
							}).
							Style(
								s.Width(s.Fill),
								s.Height(30),
								s.Padding(0, 10),
								s.Gap(8),
								s.Align(s.Center),
								s.BorderWidth(0, 0, 1, 0),
								s.BorderColor(s.Palette.Border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
							).Children(func() {
							ui.Row().Style(s.Width(82), s.Shrink(0)).Children(func() {
								badge.Status(string(iss.Severity), sevTone)
							})
							ui.Row().Style(s.Width(116), s.Shrink(0), s.Overflow(s.Clip)).Children(func() {
								if iss.RuleID != "" {
									badge.Pill(iss.RuleID, badge.ToneAccent)
								}
							})
							ui.Text(iss.Path).Style(
								s.Width(250), s.Shrink(0), s.Font("monospace"), s.FontSize(11),
								s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true),
							)
							ui.Text(iss.Kind+" — "+iss.Detail).Style(
								s.Grow(1), s.MinWidth(0), s.FontSize(10.5),
								s.TextColor(s.Palette.TextMuted), s.SingleLine(true),
							)
							ui.Row().Style(s.Width(124), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
								renderSquareHeaderBtn(wb.tPeek("storage.btn.locate"), nil, wb.tPeek("ctx.locate_browser"), func() {
									parent := path.Dir(strings.Trim(iss.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", iss.EntryID))
								})
								renderSquareHeaderBtn(wb.tPeek("storage.btn.inspect"), nil, wb.tPeek("ctx.preview_file"), func() {
									wb.SelectEntryByPath(iss.Path)
								})
							})
						})
					},
				).RowHeight(30).Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		})
	})
}

func (wb *Workbench) renderVirtualizedStreamHashTab() {
	filteredHashesMemo := ui.NewMemoFunc(func() []security.HashAuditRow {
		rows := wb.HashRows.Get()
		q := strings.ToLower(strings.TrimSpace(wb.AuditSearchQuery.Get()))
		if q == "" {
			return rows
		}
		out := make([]security.HashAuditRow, 0, min(len(rows), 128))
		for i := range rows {
			r := &rows[i]
			if strings.Contains(strings.ToLower(r.Path), q) ||
				strings.Contains(strings.ToLower(r.MatchedRule), q) ||
				strings.Contains(strings.ToLower(r.SHA256), q) ||
				strings.Contains(strings.ToLower(r.Status), q) {
				out = append(out, *r)
			}
		}
		return out
	}, slices.Equal)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Overflow(s.Clip),
	).Children(func() {
		// Filter Bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(34),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Gap(8),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text(func() string {
				_ = wb.Language.Get()
				scope := wb.AuditScope.Get()
				if scope == "" {
					return wb.tPeek("audit.stream.title")
				}
				return wb.tPeek("audit.stream.scoped", scope)
			}).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))

			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Shrink(0)).Children(func() {
				renderSquareHeaderBtn(wb.tPeek("audit.stream.export_sums"), icons.Save, wb.tPeek("audit.stream.export_sums"), func() {
					wb.TriggerExportSHA256SUMS()
				})
				ui.Box().Style(s.Width(220), s.Shrink(0)).Children(func() {
					input.Search(wb.AuditSearchQuery, input.SearchOptions{
						Placeholder:  func() string { return wb.t("audit.stream.search") },
						ClearTooltip: wb.tPeek("toolbar.clear_filter"),
						SearchIcon:   icons.Search,
						ClearIcon:    icons.Close,
					})
				})
			})
		})

		// Column Headers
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
			ui.Text(func() string { return wb.t("audit.stream.col.status") }).Style(s.Width(96), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.stream.col.rule") }).Style(s.Width(108), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.stream.col.entropy") }).Style(s.Width(62), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.entry_path") }).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("CRC-32").Style(s.Width(76), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text("SHA-256").Style(s.Width(236), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				rows := filteredHashesMemo.Get()
				if len(rows) == 0 {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
						ui.Icon(icons.Cpu).Style(s.Width(24), s.Height(24), s.TextColor(s.Palette.Accent))
						ui.Text(wb.tPeek("audit.stream.empty")).
							Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					})
					return
				}

				ui.List(
					filteredHashesMemo.Get,
					func(r security.HashAuditRow) string { return fmt.Sprintf("hash:%d:%s", r.EntryID, r.Path) },
					func(r security.HashAuditRow, _ ui.ListRow) {
						ui.Row().
							PopoverMenu(func(m *ui.Menu) {
								applySquareMenuTheme(m)
								m.Item(wb.tPeek("ctx.copy_sha256")).OnClick(func() {
									wb.CopyTextToClipboard("SHA-256", r.SHA256)
								})
								m.Item(wb.tPeek("ctx.copy_crc32")).OnClick(func() {
									wb.CopyTextToClipboard("CRC-32", r.ActualCRC)
								})
								m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
									wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), r.Path)
								})
								m.Separator()
								m.Item(wb.tPeek("ctx.preview_file")).OnClick(func() {
									wb.SelectEntryByPath(r.Path)
								})
								m.Item(wb.tPeek("ctx.locate_browser")).OnClick(func() {
									parent := path.Dir(strings.Trim(r.Path, "/"))
									if parent == "." {
										parent = ""
									}
									wb.ApplyWorkspacePreset(ViewBrowser)
									wb.NavigateToDir(parent)
									wb.SelectedRow.Set(fmt.Sprintf("id:%d", r.EntryID))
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
							tone := badge.ToneSuccess
							if r.Status != "OK" {
								tone = badge.ToneDanger
							}
							ui.Row().Style(s.Width(96), s.Shrink(0)).Children(func() {
								badge.Status(r.Status, tone)
							})
							ruleCol := s.Palette.TextMuted
							if r.MatchedRule != "-" && r.MatchedRule != "" {
								ruleCol = s.Palette.Danger
							}
							ui.Text(r.MatchedRule).Style(s.Width(108), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(ruleCol), s.SingleLine(true))
							ui.Text(fmt.Sprintf("%.2f", r.Entropy)).Style(s.Width(62), s.Shrink(0), s.TextAlign(s.End), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							ui.Text(r.Path).Style(s.Grow(1), s.MinWidth(0), s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
							ui.Text(r.ActualCRC).Style(s.Width(76), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							ui.Text(r.SHA256).Style(s.Width(236), s.Shrink(0), s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						})
					},
				).RowHeight(28).Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		})
	})
}

func (wb *Workbench) renderVirtualizedYAMLRulesCRUDTab() {
	rulesMemo := ui.NewMemoFunc(func() []security.CompiledRule {
		_ = wb.RulesEpoch.Get()
		all := wb.Session.RuleEngine().RulesSnapshot()
		catFilter := strings.ToLower(strings.TrimSpace(wb.RuleCategoryFilter.Get()))
		q := strings.ToLower(strings.TrimSpace(wb.RuleSearchQuery.Get()))
		if catFilter == "" && q == "" {
			return all
		}
		out := make([]security.CompiledRule, 0, len(all))
		for i := range all {
			r := &all[i]
			if catFilter != "" && !strings.EqualFold(r.Category, catFilter) {
				continue
			}
			if q != "" {
				if !strings.Contains(strings.ToLower(r.ID), q) &&
					!strings.Contains(strings.ToLower(r.Name), q) &&
					!strings.Contains(strings.ToLower(r.Category), q) &&
					!strings.Contains(strings.ToLower(r.Description), q) {
					continue
				}
			}
			out = append(out, *r)
		}
		return out
	}, nil)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Overflow(s.Clip),
	).Children(func() {
		// Category Chips + Search + Reset Toolbar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(36),
			s.Shrink(0),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(5), s.Grow(1), s.MinWidth(0), s.Overflow(s.Clip)).Children(func() {
				ui.Dynamic(func() {
					_ = wb.RulesEpoch.Get()
					activeCat := wb.RuleCategoryFilter.Get()
					rules := wb.Session.RuleEngine().RulesSnapshot()

					type catStat struct {
						name    string
						total   int
						enabled int
					}
					var cats []catStat
					catIdx := make(map[string]int)
					for _, r := range rules {
						idx, ok := catIdx[r.Category]
						if !ok {
							idx = len(cats)
							catIdx[r.Category] = idx
							cats = append(cats, catStat{name: r.Category})
						}
						cats[idx].total++
						if r.Enabled {
							cats[idx].enabled++
						}
					}

					renderSquareToolbarButton(wb.tPeek("audit.rules.all"), wb.tPeek("audit.rules.all"), nil, activeCat == "", func() {
						wb.RuleCategoryFilter.Set("")
					})
					for _, cs := range cats {
						cCopy := cs
						lbl := fmt.Sprintf("%s (%d/%d)", cCopy.name, cCopy.enabled, cCopy.total)
						isSelected := strings.EqualFold(activeCat, cCopy.name)
						renderSquareToolbarButton(lbl, lbl, nil, isSelected, func() {
							if isSelected {
								wb.RuleCategoryFilter.Set("")
							} else {
								wb.RuleCategoryFilter.Set(cCopy.name)
							}
						})
					}
				})
			})

			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
					ui.Box().Style(s.Width(200)).Children(func() {
						input.Search(wb.RuleSearchQuery, input.SearchOptions{
							Placeholder:  func() string { return wb.t("audit.rules.search") },
							ClearTooltip: wb.tPeek("toolbar.clear_filter"),
							SearchIcon:   icons.Search,
							ClearIcon:    icons.Close,
						})
					})
					renderSquareToolbarButton(wb.tPeek("audit.rules.reset"), wb.tPeek("audit.rules.reset"), icons.Refresh, false, func() {
						_ = wb.Session.RuleEngine().ResetToBuiltin()
						wb.rescanMetadataRulesAsync(wb.tPeek("audit.rules.reset"))
					})
				})
			})
		})

		// Rule Table Header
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
			ui.Text(func() string { return wb.t("audit.rules.col.on") }).Style(s.Width(24), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.rule_id") }).Style(s.Width(116), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.rules.col.scope") }).Style(s.Width(118), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.col.severity") }).Style(s.Width(84), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.rules.col.name") }).Style(s.Grow(1), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return wb.t("audit.rules.col.actions") }).Style(s.Width(154), s.TextAlign(s.End), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
		})

		// Virtualized O(visible) YAML Rule Catalog
		ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.List(
				rulesMemo.Get,
				func(r security.CompiledRule) string {
					return fmt.Sprintf("rule:%s:%t:%s:%s:%s", r.ID, r.Enabled, r.Name, r.Severity, wb.Language.Get())
				},
				func(rc security.CompiledRule, _ ui.ListRow) {
					sevTone := badge.ToneWarning
					if rc.Severity == security.RiskBlocked {
						sevTone = badge.ToneDanger
					}
					modeTag := wb.tPeek("audit.rules.header")
					if rc.NeedsPayload() {
						modeTag = wb.tPeek("audit.rules.stream")
					}
					ui.Row().
						PopoverMenu(func(m *ui.Menu) {
							applySquareMenuTheme(m)
							toggleLbl := wb.tPeek("audit.rules.disable")
							if !rc.Enabled {
								toggleLbl = wb.tPeek("audit.rules.enable")
							}
							m.Item(toggleLbl).OnClick(func() {
								wb.Session.RuleEngine().SetRuleEnabled(rc.ID, !rc.Enabled)
								wb.rescanMetadataRulesAsync("")
							})
							m.Item(wb.tPeek("audit.rules.edit")).OnClick(func() {
								wb.OpenEditRuleModal(rc.ID, false)
							})
							m.Item(wb.tPeek("audit.rules.dup")).OnClick(func() {
								wb.OpenEditRuleModal(rc.ID, true)
							})
							m.Item(wb.tPeek("audit.rules.toggle_cat", rc.Category)).OnClick(func() {
								wb.Session.RuleEngine().SetCategoryEnabled(rc.Category, !rc.Enabled)
								wb.rescanMetadataRulesAsync(rc.Category)
							})
							m.Separator()
							m.Item(wb.tPeek("audit.rules.copy_id")).OnClick(func() {
								wb.CopyTextToClipboard(wb.tPeek("audit.col.rule_id"), rc.ID)
							})
							m.Item(wb.tPeek("audit.rules.delete")).Danger().OnClick(func() {
								wb.DeleteRuleByID(rc.ID)
							})
						}).
						Style(
							s.Width(s.Fill),
							s.Height(32),
							s.Padding(0, 10),
							s.Gap(8),
							s.Align(s.Center),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
						).Children(func() {
						ui.Row().Style(s.Width(24), s.Shrink(0)).Children(func() {
							renderSquareCheck(rc.Enabled, rc.ID, func() {
								wb.Session.RuleEngine().SetRuleEnabled(rc.ID, !rc.Enabled)
								wb.rescanMetadataRulesAsync("")
							})
						})
						ui.Text(rc.ID).Style(
							s.Width(116), s.Shrink(0), s.Font("monospace"), s.FontSize(10.5),
							s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true),
						)
						ui.Row().Style(s.Width(118), s.Shrink(0), s.Gap(4), s.Align(s.Center)).Children(func() {
							badge.Pill(strings.ToUpper(string(rc.Format)), badge.ToneNeutral)
							badge.Pill(modeTag, badge.ToneAccent)
						})
						ui.Row().Style(s.Width(84), s.Shrink(0)).Children(func() {
							badge.Status(string(rc.Severity), sevTone)
						})
						ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Gap(6), s.Align(s.Center), s.Overflow(s.Clip)).Children(func() {
							ui.Text(rc.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Shrink(0))
							if rc.Description != "" {
								ui.Text("— "+rc.Description).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							}
						})
						ui.Row().Style(s.Width(154), s.Shrink(0), s.Justify(s.End), s.Gap(4)).Children(func() {
							renderSquareHeaderBtn(wb.tPeek("audit.rules.btn_edit"), icons.Edit, wb.tPeek("audit.rules.edit"), func() {
								wb.OpenEditRuleModal(rc.ID, false)
							})
							renderSquareHeaderBtn(wb.tPeek("audit.rules.btn_clone"), icons.Clone, wb.tPeek("audit.rules.dup"), func() {
								wb.OpenEditRuleModal(rc.ID, true)
							})
							renderSquareHeaderBtn("", icons.Trash, wb.tPeek("audit.rules.delete"), func() {
								wb.DeleteRuleByID(rc.ID)
							})
						})
					})
				},
			).RowHeight(32).Style(s.Width(s.Fill), s.Height(s.Fill))
		})
	})
}

func (wb *Workbench) renderAsyncCharsetHealerTab() {
	ui.Dynamic(func() {
		_ = wb.Language.Get()
		renderSquareSectionCard(
			wb.tPeek("audit.charset.title"),
			wb.tPeek("audit.charset.sub"),
			icons.Globe,
			func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
					var encOpts []input.SelectOption
					for _, name := range charset.SupportedEncodings() {
						encOpts = append(encOpts, input.SelectOption{Key: name, Label: name})
					}
					input.Select(encOpts, wb.CharsetChoice, input.SelectOptions{
						Width:  146,
						Height: 26,
						OnChange: func(_ string) {
							wb.RefreshCharsetPreviewAsync()
						},
					})
					renderSquareToolbarButton(wb.tPeek("audit.charset.apply"), wb.tPeek("audit.charset.apply"), icons.Check, true, func() {
						chosen := wb.CharsetChoice.Peek()
						if wb.MainWin == nil {
							resolved, changed := wb.Session.SetCharset(chosen)
							wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
							wb.RefreshCharsetPreviewAsync()
							wb.ToastMgr.Push(
								wb.tPeek("toast.charset_done.title"),
								wb.tPeek("toast.charset_done.msg", resolved, changed),
								feedback.ToneSuccess,
							)
							return
						}
						_, seq := wb.beginLoadOperation(wb.tPeek("load.applying_charset", chosen), wb.tPeek("load.converting_names"))
						go func() {
							resolved, changed := wb.Session.SetCharset(chosen)
							if !wb.finishLoadOperation(seq) {
								return
							}
							wb.postUI(func() {
								wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
								wb.RefreshCharsetPreviewAsync()
								wb.ToastMgr.Push(
									wb.tPeek("toast.charset_done.title"),
									wb.tPeek("toast.charset_done.msg", resolved, changed),
									feedback.ToneSuccess,
								)
							})
						}()
					})
				})
			},
			func() {
				ui.Dynamic(func() {
					_ = wb.ArchiveEpoch.Get()
					_ = wb.Language.Get()
					if !wb.Session.HasActive() {
						ui.Text(wb.tPeek("audit.charset.empty")).
							Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						return
					}
					beforeTxt := wb.CharsetDiffBefore.Get()
					afterTxt := wb.CharsetDiffAfter.Get()
					resolved := wb.CharsetDiffResolved.Get()
					if beforeTxt == "" && afterTxt == "" {
						wb.RefreshCharsetPreviewAsync()
						ui.Text(wb.tPeek("audit.charset.computing")).
							Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						return
					}
					inspector.DiffViewer(beforeTxt, afterTxt, inspector.DiffOptions{
						Title:     wb.tPeek("audit.charset.diff_title", resolved),
						SplitView: true,
						MaxHeight: 280,
					})
				})
			},
			s.Width(s.Fill),
			s.Height(s.Fill),
		)
	})
}

func (wb *Workbench) startScopedSecurityAuditAsync(scopePath string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")
	wb.AuditScope.Set(cleanScope)

	maxEntries, _ := strconv.Atoi(wb.SettingDeepAuditLimit.Peek())

	// Run synchronously when invoked from headless ui.NewTester (where UICtx is active without OS event pump)
	if wb.MainWin == nil {
		capLim := maxEntries
		if capLim == 0 {
			capLim = 500
		}
		res, err := wb.Session.RunScopedSecurityAudit(context.Background(), cleanScope, capLim, nil)
		wb.HashRows.Set(res.Rows)
		wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
		if err != nil {
			wb.ToastMgr.Push(wb.tPeek("toast.audit_err.title"), err.Error(), feedback.ToneDanger)
		}
		return
	}

	wb.auditMu.Lock()
	if wb.auditCancel != nil {
		wb.auditCancel()
	}
	auditCtx, cancel := context.WithCancel(context.Background())
	wb.auditCancel = cancel
	wb.auditMu.Unlock()

	scopeDesc := wb.tPeek("audit.scope.entire")
	if cleanScope != "" {
		scopeDesc = cleanScope
	}
	wb.AuditRunning.Set(true)
	wb.AuditProgressPct.Set(1)
	wb.AuditProgressText.Set(wb.tPeek("audit.progress.init", scopeDesc))

	var lastEmitNs atomic.Int64
	go func() {
		res, err := wb.Session.RunScopedSecurityAudit(auditCtx, cleanScope, maxEntries, func(done, total int) {
			if total <= 0 || auditCtx.Err() != nil {
				return
			}
			now := time.Now().UnixNano()
			prev := lastEmitNs.Load()
			// Time-based 35ms UI throttle guarantees the main UI thread never floods even on 200,000 tiny files!
			if done < total && now-prev < int64(35*time.Millisecond) {
				return
			}
			if !lastEmitNs.CompareAndSwap(prev, now) && done < total {
				return
			}
			pct := float32(done) / float32(total) * 100.0
			wb.postUI(func() {
				if !wb.AuditRunning.Peek() {
					return
				}
				wb.AuditProgressPct.Set(pct)
				wb.AuditProgressText.Set(wb.tPeek("audit.progress.scan", scopeDesc, done, total, pct))
			})
		})
		cancel()
		wb.postUI(func() {
			wb.auditMu.Lock()
			wb.auditCancel = nil
			wb.auditMu.Unlock()
			wb.AuditRunning.Set(false)
			if errors.Is(err, context.Canceled) {
				wb.StatusText.Set(wb.tPeek("status.audit_canceled"))
				return
			}
			wb.HashRows.Set(res.Rows)
			wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
			if err != nil {
				wb.ToastMgr.Push(wb.tPeek("toast.audit_err.title"), err.Error(), feedback.ToneDanger)
				return
			}
			tone := feedback.ToneSuccess
			msg := wb.tPeek("toast.audit_clean.msg", len(res.Rows), scopeDesc)
			if len(res.Issues) > 0 {
				tone = feedback.ToneDanger
				msg = wb.tPeek("toast.audit_hits.msg", len(res.Issues), len(res.Rows), scopeDesc)
				wb.AuditTab.Set("findings")
			}
			wb.ToastMgr.Push(wb.tPeek("toast.audit_done.title"), msg, tone)
		})
	}()
}
