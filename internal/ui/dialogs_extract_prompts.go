// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/panel"
	"github.com/scriptk1d/nothing/transfer"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
)

// TriggerExtractHere extracts the active archive directly into its own directory (using SmartRoot anti-scatter).
func (wb *Workbench) TriggerExtractHere() {
	wb.TriggerExtractTargetsHere(nil)
}

// TriggerExtractTargetsHere extracts specific selection keys (or entire archive when keys is empty) alongside the archive.
func (wb *Workbench) TriggerExtractTargetsHere(explicitKeys []string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	diskPath := wb.Session.ActiveDiskPath()
	if diskPath != "" {
		wb.runWorkbenchExtractWithKeys(filepath.Dir(diskPath), explicitKeys)
		return
	}
	wb.TriggerExtractTargetsToFolder(explicitKeys)
}

// TriggerExtractToFolder opens the native OS directory chooser and extracts into the chosen folder.
func (wb *Workbench) TriggerExtractToFolder() {
	wb.TriggerExtractTargetsToFolder(nil)
}

// TriggerExtractTargetsToFolder opens the native OS directory chooser and extracts explicitKeys (or all entries if empty).
func (wb *Workbench) TriggerExtractTargetsToFolder(explicitKeys []string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	if wb.PickExtractDir == nil {
		return
	}
	defaultDir := wb.LastDir
	if diskPath := wb.Session.ActiveDiskPath(); diskPath != "" {
		defaultDir = filepath.Dir(diskPath)
	}
	keysCopy := slices.Clone(explicitKeys)
	go func() {
		dest, err := wb.PickExtractDir(defaultDir)
		if err != nil || strings.TrimSpace(dest) == "" {
			return
		}
		wb.LastDir = dest
		wb.postUI(func() {
			wb.runWorkbenchExtractWithKeys(dest, keysCopy)
		})
	}()
}

func (wb *Workbench) renderModalsAndDrawers() {
	wb.renderZeroPathPackModal()
	wb.renderExtractModal()
	wb.renderConflictPromptModal()
	wb.renderBatchArchiveModal()
	wb.renderEntryPropertiesModal()
	wb.renderPasswordBookModal()
	wb.renderOnDemandPasswordModal()
	wb.renderWinRARAndSecurityModals()

	panel.Drawer(panel.DrawerConfig{
		Open:     wb.DrawerOpen,
		Side:     panel.DrawerBottom,
		Size:     250,
		Title:    "Background Extraction & Packing Queue",
		Subtitle: "Multi-core throughput and job lifecycle",
		Body: func() {
			transfer.Render(wb.XferQueue, transfer.Options{
				Title: "Active & Completed Archive Operations",
			})
		},
	})
}

func (wb *Workbench) renderOnDemandPasswordModal() {
	ui.Show(wb.PasswordModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.SubmitPasswordModal(true) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.58)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(420),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Icon(icons.Lock).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Warning))
								ui.Text(wb.tPeek("pwd.title")).
									Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(8)).Children(func() {
								ui.Text(func() string { return wb.PasswordTarget.Get() }).
									Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								ui.Text(func() string { return wb.PasswordHint.Get() }).
									Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								input.Password(wb.PasswordInput, input.PasswordOptions{
									Placeholder: wb.tPeek("pwd.placeholder"),
									AutoFocus:   true,
									OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
									OnSubmit: func() {
										wb.SubmitPasswordModal(false)
									},
								})
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pwd.cancel"), wb.tPeek("pwd.cancel"), nil, false, func() {
									wb.SubmitPasswordModal(true)
								})
								renderSquareToolbarButton(wb.tPeek("pwd.unlock"), wb.tPeek("pwd.unlock.tip"), icons.Lock, true, func() {
									wb.SubmitPasswordModal(false)
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) runWorkbenchExtractWithKeys(dest string, explicitKeys []string) {
	wb.runWorkbenchExtractWithOptions(
		dest,
		explicitKeys,
		wb.SettingConflictPolicy.Peek(),
		false,
		0,
		"",
		false,
		false,
	)
}

func (wb *Workbench) runWorkbenchExtractWithOptions(
	dest string,
	explicitKeys []string,
	policyStr string,
	flatPaths bool,
	stripComponents int,
	trimPrefix string,
	keepBroken bool,
	deleteSource bool,
) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return
	}
	wb.setLastDir(dest)
	smart := wb.ExtractSmartRoot.Peek()
	strict := wb.SettingStrictThreats.Peek()
	policy, conflictInfoFn := wb.buildRichConflictResolver(policyStr)
	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}

	keys := explicitKeys
	if len(keys) == 0 {
		selMap := wb.SelectedRows.Peek()
		for k, on := range selMap {
			if on && k != ParentNavRowKey {
				keys = append(keys, k)
			}
		}
	}
	targets := wb.Session.ResolveSelectionTargets(keys)

	totalBytes := max(meta.Audit.TotalUncompressed, 0)
	jobID := wb.XferQueue.Enqueue(transfer.Job{
		Title:      "Extract " + meta.Name,
		Subtitle:   "-> " + dest,
		Direction:  transfer.DirDownload,
		BytesTotal: max(totalBytes, 1),
		Status:     transfer.StatusRunning,
	})
	wb.StatusText.Set(wb.tPeek("status.extracting", meta.Name, dest))
	xferCtx, xferSeq := wb.BeginTransfer("extract", meta.Name, "-> "+dest, totalBytes, int64(meta.RegularFiles))

	var incPats, excPats []string
	if wb.ExtractInclude != nil {
		incPats = parsePatternList(wb.ExtractInclude.Peek())
	}
	if wb.ExtractExclude != nil {
		excPats = parsePatternList(wb.ExtractExclude.Peek())
	}

	var lastUIEmitNs atomic.Int64
	run := func() {
		start := time.Now()
		res, err := wb.Session.ExtractActiveWithOptions(xferCtx, engine.ExtractOptions{
			DestDir:         dest,
			UseSmartDir:     smart,
			Targets:         targets,
			IncludePatterns: incPats,
			ExcludePatterns: excPats,
			FlattenPaths:    flatPaths,
			StripComponents: stripComponents,
			TrimPrefix:      trimPrefix,
			SourceCleanup:   deleteSource,
			UnwrapNested:    wb.ExtractUnwrapNested != nil && wb.ExtractUnwrapNested.Peek(),
			MaxNestedDepth:  4,
			NestedPassword:  wb.InteractivePasswordProvider(),
			WriterOpts: security.RootWriterOptions{
				StrictThreats:  strict,
				FastOverwrite:  policy == security.ConflictPolicyOverwriteAll,
				KeepBroken:     keepBroken,
				Policy:         policy,
				OnConflictInfo: conflictInfoFn,
				OnProgress: func(_, _ int64) {
					// Strict 40ms (~25 FPS) atomic throttle eliminates 100,000+ cross-thread UI event posts!
					now := time.Now().UnixNano()
					prev := lastUIEmitNs.Load()
					if now-prev < int64(40*time.Millisecond) || !lastUIEmitNs.CompareAndSwap(prev, now) {
						return
					}
					snap := wb.Session.Telemetry().Snapshot()
					wb.UpdateTransferProgress(xferSeq, snap)
					wb.postUI(func() {
						wb.XferQueue.UpdateProgress(jobID, snap.BytesDone, int64(snap.MBPerSec*1024*1024))
					})
				},
			},
		})
		elapsed := time.Since(start)
		wb.FinishTransfer(xferSeq)
		wb.postUI(func() {
			if err != nil {
				if errors.Is(err, context.Canceled) {
					wb.StatusText.Set(wb.tPeek("status.extract_canceled"))
					return
				}
				wb.ToastMgr.Push(wb.tPeek("toast.extract_fail.title"), err.Error(), feedback.ToneDanger)
				wb.StatusText.Set(wb.tPeek("status.extract_failed", err.Error()))
				return
			}
			wb.XferQueue.UpdateProgress(jobID, max(meta.Audit.TotalUncompressed, 1), 0)
			if res.SourceCleaned {
				wb.afterLayerChanged()
			}
			wb.ToastMgr.Push(
				wb.tPeek("toast.extract_done.title"),
				wb.tPeek("toast.extract_done.msg", res.FinalDestDir, elapsed.Round(time.Millisecond)),
				feedback.ToneSuccess,
			)
			wb.StatusText.Set(wb.tPeek("status.extracted", meta.Name, res.FinalDestDir, elapsed.Round(time.Millisecond)))
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func (wb *Workbench) renderExtractModal() {
	ui.Show(wb.ExtractModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.ExtractModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.58)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(620),
						s.MaxWidth(s.Percent(94)),
						s.MaxHeight(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									ui.Icon(icons.Download).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
									ui.Text(wb.tPeek("extract.title")).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() { wb.ExtractModal.Set(false) })
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(10), s.Grow(1), s.MinHeight(0), s.Overflow(s.Scroll)).Children(func() {
								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Text(wb.tPeek("extract.dest_label")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
										ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
											input.Text(wb.ExtractDestDir, input.TextOptions{
												OuterStyle: []s.Attr{s.Width(s.Fill), s.Radius(0)},
											})
										})
										renderSquareToolbarButton(wb.tPeek("extract.browse"), wb.tPeek("extract.browse"), icons.FolderOpen, false, func() {
											if wb.PickExtractDir == nil {
												return
											}
											go func() {
												chosen, err := wb.PickExtractDir(wb.ExtractDestDir.Peek())
												if err == nil && strings.TrimSpace(chosen) != "" {
													wb.postUI(func() { wb.ExtractDestDir.Set(chosen) })
												}
											}()
										})
									})
								})

								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Text(wb.tPeek("extract.conflict_label")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "overwrite", Label: wb.tPeek("extract.conflict.overwrite")},
										{Key: "skip", Label: wb.tPeek("extract.conflict.skip")},
										{Key: "autorename", Label: wb.tPeek("extract.conflict.autorename")},
										{Key: "older", Label: wb.tPeek("extract.conflict.older")},
										{Key: "identical", Label: wb.tPeek("extract.conflict.identical")},
										{Key: "ask", Label: wb.tPeek("extract.conflict.ask")},
									}, wb.ExtractPolicy, nil)
								})

								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Text(wb.tPeek("extract.path_mode_label")).
										Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "full", Label: wb.tPeek("extract.path.full")},
										{Key: "relative", Label: wb.tPeek("extract.path.relative")},
										{Key: "flat", Label: wb.tPeek("extract.path.flat")},
									}, wb.ExtractPathMode, nil)
									if wb.ExtractPathMode.Get() != "flat" && wb.ExtractStripText != nil {
										ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
											ui.Text(wb.tPeek("extract.strip_label")).
												Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											ui.Box().Style(s.Width(72)).Children(func() {
												input.Text(wb.ExtractStripText, input.TextOptions{
													Placeholder: "0",
													OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
												})
											})
										})
									}
								})

								if wb.ExtractInclude != nil && wb.ExtractExclude != nil {
									ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
										ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(4)).Children(func() {
											ui.Text(wb.tPeek("extract.include_label")).
												Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.ExtractInclude, input.TextOptions{
												Placeholder: wb.tPeek("extract.include_ph"),
												OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
											})
										})
										ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(4)).Children(func() {
											ui.Text(wb.tPeek("pack.exclude_label")).
												Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.ExtractExclude, input.TextOptions{
												Placeholder: wb.tPeek("pack.exclude_ph"),
												OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
											})
										})
									})
								}

								ui.Column().Style(s.Width(s.Fill), s.Gap(6), s.Padding(8, 10), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
									renderSquareSwitch(wb.ExtractSmartRoot, wb.tPeek("extract.smart_root"), nil)
									if wb.ExtractUnwrapNested != nil {
										renderSquareSwitch(wb.ExtractUnwrapNested, wb.tPeek("extract.unwrap_nested"), nil)
									}
									renderSquareSwitch(wb.ExtractKeepBroken, wb.tPeek("extract.keep_broken"), nil)
									renderSquareSwitch(wb.ExtractDeleteSource, wb.tPeek("extract.delete_source"), nil)
								})
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("pack.cancel"), wb.tPeek("search.close"), nil, false, func() {
									wb.ExtractModal.Set(false)
								})
								renderSquareToolbarButton(wb.tPeek("extract.start_btn"), wb.tPeek("extract.start_btn"), icons.Download, true, func() {
									wb.ExecuteExtractOptionsModal()
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) renderConflictPromptModal() {
	ui.Show(wb.ConflictModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.ResolveConflictPrompt(security.ConflictSkip) }).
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
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Icon(icons.Warning).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Warning))
								ui.Text(wb.tPeek("conflict.title")).
									Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
							})
							ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(10)).Children(func() {
								ui.Text(func() string { return wb.ConflictPromptPath.Get() }).
									Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
								renderSquareSwitch(wb.ConflictApplyAll, wb.tPeek("conflict.apply_all"), nil)
							})
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(6), s.Justify(s.End), s.Wrap(true),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("conflict.btn.abort"), wb.tPeek("conflict.btn.abort"), nil, false, func() {
									wb.ResolveConflictPrompt(security.ConflictAbort)
								})
								renderSquareToolbarButton(wb.tPeek("conflict.btn.skip"), wb.tPeek("conflict.btn.skip"), nil, false, func() {
									wb.ResolveConflictPrompt(security.ConflictSkip)
								})
								renderSquareToolbarButton(wb.tPeek("conflict.btn.rename"), wb.tPeek("conflict.btn.rename"), nil, false, func() {
									wb.ResolveConflictPrompt(security.ConflictAutoRename)
								})
								renderSquareToolbarButton(wb.tPeek("conflict.btn.overwrite"), wb.tPeek("conflict.btn.overwrite"), icons.Check, true, func() {
									wb.ResolveConflictPrompt(security.ConflictOverwrite)
								})
							})
						})
					})
			})
	})
}
