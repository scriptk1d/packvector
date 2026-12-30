// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
)

// OpenBatchArchiveModal opens the square-cornered Batch Archive Operations modal for 2+ dropped archive files.
func (wb *Workbench) OpenBatchArchiveModal(archivePaths []string) {
	if len(archivePaths) == 0 {
		return
	}
	wb.BatchArchivePaths.Set(slices.Clone(archivePaths))
	wb.BatchModal.Set(true)
}

// ExecuteBatchExtractHere extracts each dropped archive into its own smart subfolder next to the archive.
func (wb *Workbench) ExecuteBatchExtractHere() {
	paths := slices.Clone(wb.BatchArchivePaths.Peek())
	wb.BatchModal.Set(false)
	if len(paths) == 0 {
		return
	}
	wb.runBatchExtract(paths, "")
}

// ExecuteBatchExtractToFolder prompts for a destination folder and extracts all dropped archives there.
func (wb *Workbench) ExecuteBatchExtractToFolder() {
	paths := slices.Clone(wb.BatchArchivePaths.Peek())
	wb.BatchModal.Set(false)
	if len(paths) == 0 || wb.PickExtractDir == nil {
		return
	}
	defaultDir := wb.getLastDir()
	pickAndRun := func() {
		dest, err := wb.PickExtractDir(defaultDir)
		if err != nil || strings.TrimSpace(dest) == "" {
			return
		}
		wb.setLastDir(dest)
		wb.runBatchExtract(paths, dest)
	}
	if wb.MainWin == nil {
		pickAndRun()
	} else {
		go pickAndRun()
	}
}

func (wb *Workbench) runBatchExtract(paths []string, fixedDest string) {
	strict := wb.SettingStrictThreats.Peek()
	fastOverwrite := wb.SettingConflictPolicy.Peek() == "overwrite"
	var conflictFn security.ConflictResolver
	if !fastOverwrite {
		conflictFn = wb.buildConflictResolver()
	}
	pwdProv := wb.InteractivePasswordProvider()

	run := func() {
		ctx, xferSeq := wb.BeginTransfer("extract", wb.tPeek("batch.title", len(paths)), fmt.Sprintf("%d archive(s)", len(paths)), int64(len(paths)), int64(len(paths)))
		okCount := 0
		var firstErr error
		for _, arcPath := range paths {
			if ctx.Err() != nil {
				break
			}
			sess := engine.NewSession()
			if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", filepath.Base(arcPath), err)
				}
				_ = sess.Close()
				continue
			}
			dest := fixedDest
			if dest == "" {
				dest = filepath.Dir(arcPath)
			}
			_, err := sess.ExtractActive(ctx, dest, true, nil, security.RootWriterOptions{
				StrictThreats: strict,
				FastOverwrite: fastOverwrite,
				OnConflict:    conflictFn,
			})
			_ = sess.Close()
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", filepath.Base(arcPath), err)
				}
				continue
			}
			okCount++
		}
		wb.FinishTransfer(xferSeq)
		wb.postUI(func() {
			if firstErr != nil && okCount < len(paths) {
				wb.ToastMgr.Push(
					wb.tPeek("batch.title", len(paths)),
					fmt.Sprintf("%d/%d extracted (%v)", okCount, len(paths), firstErr),
					feedback.ToneWarning,
				)
				return
			}
			wb.ToastMgr.Push(
				wb.tPeek("toast.extract_done.title"),
				fmt.Sprintf("%d/%d archive(s) extracted", okCount, len(paths)),
				feedback.ToneSuccess,
			)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// ExecuteBatchTestIntegrity runs full stream integrity checks on every dropped archive.
func (wb *Workbench) ExecuteBatchTestIntegrity() {
	paths := slices.Clone(wb.BatchArchivePaths.Peek())
	wb.BatchModal.Set(false)
	if len(paths) == 0 {
		return
	}
	pwdProv := wb.InteractivePasswordProvider()

	run := func() {
		ctx, xferSeq := wb.BeginTransfer("test", wb.tPeek("batch.test_all"), fmt.Sprintf("%d archive(s)", len(paths)), int64(len(paths)), int64(len(paths)))
		passed := 0
		failed := 0
		var firstErr error
		for _, arcPath := range paths {
			if ctx.Err() != nil {
				break
			}
			sess := engine.NewSession()
			if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
				failed++
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", filepath.Base(arcPath), err)
				}
				_ = sess.Close()
				continue
			}
			rep, err := sess.TestActiveIntegrity(ctx, nil, nil)
			_ = sess.Close()
			if err != nil || len(rep.FailedEntries) > 0 {
				failed++
				if firstErr == nil {
					if err != nil {
						firstErr = fmt.Errorf("%s: %w", filepath.Base(arcPath), err)
					} else {
						firstErr = fmt.Errorf("%s: %d error(s)", filepath.Base(arcPath), len(rep.FailedEntries))
					}
				}
				continue
			}
			passed++
		}
		wb.FinishTransfer(xferSeq)
		wb.postUI(func() {
			if failed > 0 {
				wb.ToastMgr.Push(
					wb.tPeek("batch.test_all"),
					fmt.Sprintf("%d passed, %d failed (%v)", passed, failed, firstErr),
					feedback.ToneDanger,
				)
				return
			}
			wb.ToastMgr.Push(
				wb.tPeek("batch.test_all"),
				fmt.Sprintf("%d/%d verified OK", passed, len(paths)),
				feedback.ToneSuccess,
			)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// ExecuteBatchAudit runs static and security-rule audits across all dropped archives.
func (wb *Workbench) ExecuteBatchAudit() {
	paths := slices.Clone(wb.BatchArchivePaths.Peek())
	wb.BatchModal.Set(false)
	if len(paths) == 0 {
		return
	}
	pwdProv := wb.InteractivePasswordProvider()
	maxRatio, _, defCharset, threads := wb.Session.EnginePreferences()
	if r, err := strconv.Atoi(strings.TrimSpace(wb.SettingBombRatio.Peek())); err == nil && r >= 10 {
		maxRatio = float64(r)
	}
	if maxRatio < 10 {
		maxRatio = 100
	}
	maxEntries, _ := strconv.Atoi(strings.TrimSpace(wb.SettingDeepAuditLimit.Peek()))
	if maxEntries <= 0 {
		maxEntries = 500
	}

	run := func() {
		ctx, xferSeq := wb.BeginTransfer("audit", wb.tPeek("batch.audit_all"), fmt.Sprintf("%d archive(s)", len(paths)), int64(len(paths)), int64(len(paths)))
		flagged := 0
		totalThreats := 0
		checked := 0
		for _, arcPath := range paths {
			if ctx.Err() != nil {
				break
			}
			sess := engine.NewSession()
			sess.SetEnginePreferences(maxRatio, true, defCharset, threads)
			if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
				flagged++
				totalThreats++
				_ = sess.Close()
				continue
			}
			_, scanErr := sess.RunDeepSecurityAudit(ctx, maxEntries, nil)
			totalIssues, _, _, _ := sess.ScopedAuditCounts("")
			_ = sess.Close()
			checked++
			if scanErr != nil || totalIssues > 0 {
				flagged++
				if totalIssues > 0 {
					totalThreats += totalIssues
				} else {
					totalThreats++
				}
			}
		}
		wb.FinishTransfer(xferSeq)
		wb.postUI(func() {
			if flagged > 0 {
				wb.ToastMgr.Push(
					wb.tPeek("batch.audit_all"),
					wb.tPeek("toast.audit_flagged_done", checked, flagged, totalThreats),
					feedback.ToneDanger,
				)
				return
			}
			wb.ToastMgr.Push(
				wb.tPeek("batch.audit_all"),
				wb.tPeek("toast.audit_clean_done", checked, len(paths)),
				feedback.ToneSuccess,
			)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// ExecuteBatchPackTogether queues all dropped archives into the Pack modal to bundle into a new archive.
func (wb *Workbench) ExecuteBatchPackTogether() {
	paths := slices.Clone(wb.BatchArchivePaths.Peek())
	wb.BatchModal.Set(false)
	if len(paths) == 0 {
		return
	}
	wb.AddPackSourcePaths(paths)
	wb.PackModal.Set(true)
}

func (wb *Workbench) renderBatchArchiveModal() {
	ui.Show(wb.BatchModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.BatchModal.Set(false) }).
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
						s.Width(540),
						s.MaxWidth(s.Percent(94)),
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
							paths := wb.BatchArchivePaths.Get()

							// Header
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									ui.Icon(icons.ArchiveZip).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
									ui.Text(wb.tPeek("batch.title", len(paths))).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("modal.close"), func() {
									wb.BatchModal.Set(false)
								})
							})

							// Dropped archive list
							ui.ScrollView().Style(
								s.Width(s.Fill), s.MaxHeight(180), s.Background(s.Palette.Background),
								s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Column().Style(s.Width(s.Fill)).Children(func() {
									for _, p := range paths {
										ui.Row().Style(
											s.Width(s.Fill), s.Height(28), s.Padding(0, 12), s.Gap(8),
											s.Align(s.Center), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
										).Children(func() {
											ui.Icon(icons.ArchiveZip).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
											ui.Text(filepath.Base(p)).Style(
												s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text),
												s.SingleLine(true), s.Grow(1), s.MinWidth(0),
											)
										})
									}
								})
							})

							// Action buttons
							ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(8)).Children(func() {
								renderSquareToolbarButton(wb.tPeek("batch.extract_here"), wb.tPeek("batch.extract_here"), icons.Download, true, func() {
									wb.ExecuteBatchExtractHere()
								})
								renderSquareToolbarButton(wb.tPeek("batch.extract_to"), wb.tPeek("batch.extract_to"), icons.FolderOpen, false, func() {
									wb.ExecuteBatchExtractToFolder()
								})
								renderSquareToolbarButton(wb.tPeek("batch.test_all"), wb.tPeek("batch.test_all"), icons.Check, false, func() {
									wb.ExecuteBatchTestIntegrity()
								})
								renderSquareToolbarButton(wb.tPeek("batch.audit_all"), wb.tPeek("batch.audit_all"), icons.Shield, false, func() {
									wb.ExecuteBatchAudit()
								})
								renderSquareToolbarButton(wb.tPeek("batch.pack_together"), wb.tPeek("batch.pack_together"), icons.ArchiveZip, false, func() {
									wb.ExecuteBatchPackTogether()
								})
							})

							// Footer
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("modal.cancel"), wb.tPeek("modal.cancel"), nil, false, func() {
									wb.BatchModal.Set(false)
								})
							})
						})
					})
			})
	})
}
