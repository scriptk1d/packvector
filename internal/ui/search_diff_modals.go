// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// --- Global Archive Recursive Search (Ctrl+F) ---

// OpenGlobalSearchModal opens the full-archive recursive search modal for the active archive.
func (wb *Workbench) OpenGlobalSearchModal() {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	wb.SearchModal.Set(true)
}

// LocateSearchMatch jumps the browser straight to match's parent folder, expands ancestors, selects the row,
// and optionally opens the zero-temp-file preview inspector.
func (wb *Workbench) LocateSearchMatch(m engine.SearchMatch, openPreview bool) {
	wb.SearchModal.Set(false)
	if wb.ActiveView.Peek() != ViewBrowser {
		wb.ApplyWorkspacePreset(ViewBrowser)
	}
	if m.Row.IsDir {
		targetDir := strings.Trim(m.Row.FullPath, "/")
		wb.NavigateToDir(targetDir)
		wb.StatusText.Set(wb.tPeek("status.located_folder", targetDir))
		return
	}

	wb.NavigateToDir(m.ParentDir)
	wb.SelectedRow.Set(m.Row.Key)
	wb.SelectedRows.Set(map[string]bool{m.Row.Key: true})
	if m.Row.HasEntryID {
		wb.FocusedID.Set(int(m.Row.ID))
		if openPreview {
			wb.OpenPreviewForEntry(m.Row.ID, false)
		}
	}
	wb.StatusText.Set(wb.tPeek("status.located_file", m.Row.FullPath))
}

func (wb *Workbench) extractSearchMatches(matches []engine.SearchMatch) {
	if len(matches) == 0 {
		wb.ToastMgr.Push(wb.tPeek("toast.no_matches"), wb.tPeek("toast.no_matches_msg"), feedback.ToneWarning)
		return
	}
	keys := make([]string, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		if _, ok := seen[m.Row.Key]; ok {
			continue
		}
		seen[m.Row.Key] = struct{}{}
		keys = append(keys, m.Row.Key)
	}
	wb.SearchModal.Set(false)
	wb.TriggerExtractTargetsToFolder(keys)
}

func (wb *Workbench) renderGlobalSearchModal() {
	ui.Show(wb.SearchModal.Get, func() {
		searchResMemo := ui.NewMemoFunc(func() engine.SearchResult {
			_ = wb.ArchiveEpoch.Get()
			return wb.Session.SearchActive(engine.SearchOptions{
				Query:         wb.SearchQuery.Get(),
				UseRegex:      wb.SearchRegex.Get(),
				Scope:         engine.SearchEntryScope(wb.SearchScope.Get()),
				OnlyEncrypted: wb.SearchEncrypted.Get(),
				OnlyNested:    wb.SearchNested.Get(),
				MaxResults:    5000,
			})
		}, nil)

		locateSelected := func(openPreview bool) {
			res := searchResMemo.Get()
			if len(res.Matches) == 0 {
				return
			}
			selKey := wb.SearchSelectedKey.Peek()
			for _, m := range res.Matches {
				if m.Row.Key == selKey {
					wb.LocateSearchMatch(m, openPreview)
					return
				}
			}
			wb.LocateSearchMatch(res.Matches[0], openPreview)
		}

		ui.Box().
			OnClick(func() { wb.SearchModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.58)),
			).
			Children(func() {
				ui.Column().
					Label("Global Archive Search Modal").
					OnClick(func() {}).
					Style(
						s.Width(780),
						s.MaxWidth(s.Percent(94)),
						s.Height(560),
						s.MaxHeight(s.Percent(90)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.52)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						// Header
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(10, 14),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Shrink(0),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0), s.Grow(1)).Children(func() {
								ui.Icon(icons.Search).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent), s.Shrink(0))
								ui.Column().Style(s.Gap(1), s.MinWidth(0), s.Grow(1)).Children(func() {
									ui.Text(func() string { return wb.t("search.title") }).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
									ui.Text(func() string {
										_ = wb.ArchiveEpoch.Get()
										_ = wb.Language.Get()
										meta, _, _, ok := wb.Session.ActiveLayerMeta()
										if !ok {
											return wb.tPeek("search.no_archive")
										}
										return wb.tPeek("search.subtitle", meta.TotalEntries, meta.Name)
									}).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() {
								wb.SearchModal.Set(false)
							})
						})

						// Query input + quick filter bar
						ui.Column().Style(
							s.Width(s.Fill),
							s.Padding(10, 14),
							s.Gap(8),
							s.Shrink(0),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							input.Text(wb.SearchQuery, input.TextOptions{
								Placeholder: wb.tPeek("search.placeholder"),
								OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
								OnSubmit: func() {
									if wb.SearchContentMode.Peek() {
										wb.RunContentSearchActive()
										return
									}
									locateSelected(true)
								},
							})

							ui.Row().Style(
								s.Width(s.Fill),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Wrap(true),
								s.Gap(8),
							).Children(func() {
								ui.Dynamic(func() {
									_ = wb.Language.Get()
									contentMode := wb.SearchContentMode.Get()
									ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
										renderSquareFilterChip("Grep Contents", wb.SearchContentMode)
										if contentMode {
											renderSquareFilterChip("Aa Case", wb.SearchContentCase)
											renderSquareFilterChip(wb.tPeek("search.chip.regex"), wb.SearchContentRegex)
											renderSquareToolbarButton("Grep", "Search archive file contents", icons.Search, true, func() {
												wb.RunContentSearchActive()
											})
										} else {
											renderSquareSegmented([]input.SegmentOption{
												{Key: string(engine.SearchScopeAll), Label: wb.tPeek("search.scope.all")},
												{Key: string(engine.SearchScopeFiles), Label: wb.tPeek("search.scope.files")},
												{Key: string(engine.SearchScopeDirs), Label: wb.tPeek("search.scope.dirs")},
											}, wb.SearchScope, nil)

											renderSquareFilterChip(wb.tPeek("search.chip.regex"), wb.SearchRegex)
											renderSquareFilterChip(wb.tPeek("search.chip.encrypted"), wb.SearchEncrypted)
											renderSquareFilterChip(wb.tPeek("search.chip.nested"), wb.SearchNested)
										}
									})
								})

								ui.Text(func() string {
									_ = wb.Language.Get()
									if wb.SearchContentMode.Get() {
										cres := wb.SearchContentResults.Get()
										if cres.QueryError != "" {
											return cres.QueryError
										}
										return fmt.Sprintf("%d line hits · %d files scanned (%.1f ms)", len(cres.Matches), cres.FilesScanned, float64(cres.Elapsed.Microseconds())/1000.0)
									}
									res := searchResMemo.Get()
									if res.QueryError != "" {
										return res.QueryError
									}
									suffix := ""
									if res.Truncated {
										suffix = wb.tPeek("search.truncated")
									}
									return wb.tPeek("search.stats",
										res.TotalMatched,
										explorer.FormatSize(res.TotalBytes),
										float64(res.Elapsed.Microseconds())/1000.0,
										suffix,
									)
								}).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.Dynamic(func() s.Attr {
										if wb.SearchContentMode.Get() {
											if wb.SearchContentResults.Get().QueryError != "" {
												return s.TextColor(s.Palette.Danger)
											}
											return s.TextColor(s.Palette.TextMuted)
										}
										if searchResMemo.Get().QueryError != "" {
											return s.TextColor(s.Palette.Danger)
										}
										return s.TextColor(s.Palette.TextMuted)
									}),
								)
							})
						})

						// Virtualized search results list
						ui.Column().Style(
							s.Width(s.Fill),
							s.Height(0),
							s.Grow(1),
							s.MinHeight(0),
							s.Background(s.Palette.Background),
						).Children(func() {
							ui.Dynamic(func() {
								if wb.SearchContentMode.Get() {
									cres := wb.SearchContentResults.Get()
									if cres.QueryError != "" {
										ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
											ui.Icon(icons.Warning).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.Danger))
											ui.Text(cres.QueryError).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
										})
										return
									}
									if len(cres.Matches) == 0 {
										ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
											ui.Icon(icons.Search).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.TextMuted))
											ui.Text(wb.tPeek("search.empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
										})
										return
									}
									ui.List(
										func() []engine.SearchContentLineMatch { return wb.SearchContentResults.Get().Matches },
										func(m engine.SearchContentLineMatch) string {
											return fmt.Sprintf("id:%d:%d", m.EntryID, m.LineNumber)
										},
										func(m engine.SearchContentLineMatch, _ ui.ListRow) {
											cm := m
											rowKey := fmt.Sprintf("id:%d:%d", cm.EntryID, cm.LineNumber)
											ui.Row().
												OnClick(func() {
													wb.SearchSelectedKey.Set(rowKey)
													if wb.DblClick.RegisterClick("grep:" + rowKey) {
														wb.SearchModal.Set(false)
														wb.SelectEntryByPath(cm.Path)
														wb.OpenPreviewForEntry(cm.EntryID, false)
													}
												}).
												Style(
													s.Width(s.Fill), s.Height(28), s.Padding(0, 12), s.Gap(8), s.Align(s.Center),
													s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border.Alpha(0.55)),
													s.Cursor(s.CursorPointer), s.Hover(s.Background(s.Palette.SurfaceHover)),
													s.Dynamic(func() s.Attr {
														if wb.SearchSelectedKey.Get() == rowKey {
															return s.Background(s.Palette.Accent.Alpha(0.18))
														}
														return s.Background(s.Transparent)
													}),
												).
												Children(func() {
													ui.Icon(icons.File).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
													ui.Text(fmt.Sprintf("%s:%d", cm.Path, cm.LineNumber)).
														Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.Width(240), s.SingleLine(true), s.Shrink(0))
													ui.Text(strings.TrimSpace(cm.LineText)).
														Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
												})
										},
									).RowHeight(28).Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0))
									return
								}

								res := searchResMemo.Get()
								if res.QueryError != "" {
									ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
										ui.Icon(icons.Warning).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.Danger))
										ui.Text(res.QueryError).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
									})
									return
								}
								if len(res.Matches) == 0 {
									ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
										ui.Icon(icons.Search).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.TextMuted))
										ui.Text(wb.tPeek("search.empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
									})
									return
								}

								ui.List(
									func() []engine.SearchMatch { return searchResMemo.Get().Matches },
									func(m engine.SearchMatch) string { return m.Row.Key },
									func(m engine.SearchMatch, _ ui.ListRow) {
										matchCopy := m
										ic := icons.File
										icCol := s.Palette.TextMuted
										if matchCopy.Row.IsDir {
											ic = icons.Folder
											icCol = s.Palette.Accent
										} else if matchCopy.Row.Flags&vfs.EntryFlagNestedHint != 0 {
											ic = icons.ArchiveZip
											icCol = s.Hex("#10b981")
										}
										parentLabel := "/"
										if matchCopy.ParentDir != "" {
											parentLabel = "/" + matchCopy.ParentDir + "/"
										}
										sizeLabel := "-"
										if !matchCopy.Row.IsDir {
											sizeLabel = explorer.FormatSize(matchCopy.Row.RawSize)
										}

										ui.Row().
											OnClick(func() {
												wb.SearchSelectedKey.Set(matchCopy.Row.Key)
												if wb.DblClick.RegisterClick("search:" + matchCopy.Row.Key) {
													wb.LocateSearchMatch(matchCopy, true)
												}
											}).
											Style(
												s.Width(s.Fill),
												s.Height(28),
												s.Padding(0, 12),
												s.Gap(8),
												s.Align(s.Center),
												s.BorderWidth(0, 0, 1, 0),
												s.BorderColor(s.Palette.Border.Alpha(0.55)),
												s.Cursor(s.CursorPointer),
												s.Hover(s.Background(s.Palette.SurfaceHover)),
												s.Dynamic(func() s.Attr {
													if wb.SearchSelectedKey.Get() == matchCopy.Row.Key {
														return s.Background(s.Palette.Accent.Alpha(0.18))
													}
													return s.Background(s.Transparent)
												}),
											).
											Children(func() {
												ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(icCol), s.Shrink(0))
												ui.Text(matchCopy.Row.Name).
													Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Shrink(0))
												ui.Text(parentLabel).
													Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
												if matchCopy.Row.Flags&vfs.EntryFlagEncrypted != 0 {
													badge.Pill("AES", badge.ToneWarning)
												}
												if matchCopy.Row.Flags&vfs.EntryFlagNestedHint != 0 {
													badge.Pill(wb.tPeek("badge.nested"), badge.ToneAccent)
												}
												ui.Text(sizeLabel).
													Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(72), s.TextAlign(s.End), s.Shrink(0))
												ui.Text(matchCopy.Row.Method).
													Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(68), s.TextAlign(s.End), s.SingleLine(true), s.Shrink(0))
											})
									},
								).RowHeight(28).Style(
									s.Width(s.Fill),
									s.Height(0),
									s.Grow(1),
									s.MinHeight(0),
								)
							})
						})

						// Footer actions
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(9, 14),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Shrink(0),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1, 0, 0, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								renderSquareToolbarButton(wb.tPeek("search.extract_matches"), wb.tPeek("search.extract_matches"), icons.Download, false, func() {
									wb.extractSearchMatches(searchResMemo.Get().Matches)
								})
							})
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
									renderSquareToolbarButton(wb.tPeek("search.close"), wb.tPeek("search.close"), nil, false, func() {
										wb.SearchModal.Set(false)
									})
									renderSquareToolbarButton(wb.tPeek("search.locate"), wb.tPeek("search.locate"), icons.FolderOpen, false, func() {
										if wb.SearchContentMode.Peek() {
											selKey := wb.SearchSelectedKey.Peek()
											for _, cm := range wb.SearchContentResults.Peek().Matches {
												if fmt.Sprintf("id:%d:%d", cm.EntryID, cm.LineNumber) == selKey {
													wb.SearchModal.Set(false)
													wb.SelectEntryByPath(cm.Path)
													return
												}
											}
											return
										}
										locateSelected(false)
									})
									renderSquareToolbarButton(wb.tPeek("search.locate_preview"), wb.tPeek("search.locate_preview"), icons.Eye, true, func() {
										if wb.SearchContentMode.Peek() {
											selKey := wb.SearchSelectedKey.Peek()
											for _, cm := range wb.SearchContentResults.Peek().Matches {
												if fmt.Sprintf("id:%d:%d", cm.EntryID, cm.LineNumber) == selKey {
													wb.SearchModal.Set(false)
													wb.SelectEntryByPath(cm.Path)
													wb.OpenPreviewForEntry(cm.EntryID, false)
													return
												}
											}
											return
										}
										locateSelected(true)
									})
								})
							})
						})
					})
			})
	})
}

func renderSquareFilterChip(label string, sig *ui.Signal[bool]) {
	ui.ButtonBase().
		Label(label).
		OnClick(func() { sig.Update(func(v bool) bool { return !v }) }).
		Style(
			s.Height(24),
			s.Padding(0, 8),
			s.Radius(0),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.BorderWidth(1),
			s.Cursor(s.CursorPointer),
			s.Dynamic(func() s.Attr {
				if sig.Get() {
					return s.Background(s.Palette.Accent.Alpha(0.18))
				}
				return s.Background(s.Palette.Background)
			}),
			s.Dynamic(func() s.Attr {
				if sig.Get() {
					return s.BorderColor(s.Palette.Accent)
				}
				return s.BorderColor(s.Palette.BorderStrong)
			}),
			s.Dynamic(func() s.Attr {
				if sig.Get() {
					return s.TextColor(s.Palette.Accent)
				}
				return s.TextColor(s.Palette.TextMuted)
			}),
		).
		Children(func() {
			ui.Text(label).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.SingleLine(true))
		})
}

// --- Visual Archive Diff Modal (Ctrl+D) with Inline In-Memory Line Diff ---

// CloseDiffModal dismisses the Archive Diff modal and closes the mounted comparison session.
func (wb *Workbench) CloseDiffModal() {
	wb.DiffModal.Set(false)
	wb.closeDiffSessionB()
}

func (wb *Workbench) closeDiffSessionB() {
	wb.diffMu.Lock()
	sess := wb.diffSessionB
	wb.diffSessionB = nil
	wb.diffSeq++
	wb.diffMu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

// TriggerCompareWithArchive asks the user to choose a comparison archive via native OS file dialog
// and displays an in-memory structural + line-level diff against the active archive.
func (wb *Workbench) TriggerCompareWithArchive() {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_active_archive"), wb.tPeek("toast.no_active_archive_msg"), feedback.ToneWarning)
		return
	}
	if wb.PickOpenArchive == nil {
		return
	}
	go func() {
		chosen, err := wb.PickOpenArchive()
		if err != nil || strings.TrimSpace(chosen) == "" {
			return
		}
		wb.postUI(func() {
			wb.CompareActiveWithFile(chosen)
		})
	}()
}

// CompareActiveWithFile mounts pathB in a secondary Session off the UI thread and opens the Archive Diff modal.
func (wb *Workbench) CompareActiveWithFile(pathB string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_active_archive"), wb.tPeek("toast.no_active_archive_msg"), feedback.ToneWarning)
		return
	}

	wb.DiffModal.Set(true)
	wb.DiffLoading.Set(true)
	wb.DiffError.Set("")
	wb.DiffFilter.Set("changes")
	wb.DiffSearch.Set("")
	wb.DiffSelectedPath.Set("")
	wb.DiffLines.Set(nil)
	wb.DiffLineNote.Set("")

	wb.diffMu.Lock()
	wb.diffSeq++
	seq := wb.diffSeq
	wb.diffMu.Unlock()

	run := func() {
		sessB := engine.NewSession()
		err := sessB.OpenRootFile(context.Background(), pathB, wb.InteractivePasswordProvider())
		if err != nil {
			_ = sessB.Close()
			wb.postUI(func() {
				wb.diffMu.Lock()
				cur := wb.diffSeq == seq
				wb.diffMu.Unlock()
				if !cur {
					return
				}
				wb.DiffLoading.Set(false)
				wb.DiffError.Set(fmt.Sprintf("Failed to open %s: %v", filepath.Base(pathB), err))
			})
			return
		}
		wb.postUI(func() {
			wb.diffMu.Lock()
			cur := wb.diffSeq == seq
			wb.diffMu.Unlock()
			if !cur {
				_ = sessB.Close()
				return
			}
			wb.applyDiffSessionB(sessB)
		})
	}

	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// CompareActiveWithSession compares the active archive against an already-mounted comparison Session
// (ownership of sessB transfers to Workbench until CloseDiffModal).
func (wb *Workbench) CompareActiveWithSession(sessB *engine.Session) {
	wb.DiffModal.Set(true)
	wb.DiffFilter.Set("changes")
	wb.DiffSearch.Set("")
	wb.applyDiffSessionB(sessB)
}

func (wb *Workbench) applyDiffSessionB(sessB *engine.Session) {
	wb.diffMu.Lock()
	old := wb.diffSessionB
	wb.diffSessionB = sessB
	wb.diffMu.Unlock()
	if old != nil && old != sessB {
		_ = old.Close()
	}

	report, err := engine.DiffSessions(wb.Session, sessB)
	wb.DiffLoading.Set(false)
	if err != nil {
		wb.DiffError.Set(err.Error())
		return
	}
	wb.DiffError.Set("")
	wb.DiffReport.Set(report)
	wb.DiffLines.Set(nil)
	wb.DiffLineNote.Set(wb.tPeek("diff.select_hint"))

	// Automatically select and inspect the first modified file if present.
	for _, item := range report.Entries {
		if item.Kind == engine.DiffModified && !item.IsDir {
			wb.SelectDiffEntry(item)
			return
		}
	}
	if len(report.Entries) > 0 {
		wb.DiffSelectedPath.Set(report.Entries[0].Path)
	}
}

// SelectDiffEntry highlights entry in the Archive Diff modal and loads an in-memory unified line diff
// when both archives contain readable text payloads for a modified file.
func (wb *Workbench) SelectDiffEntry(entry engine.ArchiveDiffEntry) {
	wb.DiffSelectedPath.Set(entry.Path)
	if entry.IsDir {
		wb.DiffLines.Set(nil)
		wb.DiffLineLoading.Set(false)
		wb.DiffLineNote.Set(wb.tPeek("diff.note_dir", entry.Detail))
		return
	}
	if entry.Kind != engine.DiffModified {
		wb.DiffLines.Set(nil)
		wb.DiffLineLoading.Set(false)
		switch entry.Kind {
		case engine.DiffAdded:
			wb.DiffLineNote.Set(wb.tPeek("diff.note_added", explorer.FormatSize(entry.SizeB), entry.MethodB))
		case engine.DiffRemoved:
			wb.DiffLineNote.Set(wb.tPeek("diff.note_removed", explorer.FormatSize(entry.SizeA), entry.MethodA))
		default:
			wb.DiffLineNote.Set(wb.tPeek("diff.note_same"))
		}
		return
	}

	wb.diffMu.Lock()
	sessB := wb.diffSessionB
	wb.diffSeq++
	seq := wb.diffSeq
	wb.diffMu.Unlock()
	if sessB == nil {
		wb.DiffLineNote.Set(wb.tPeek("diff.note_not_mounted"))
		return
	}

	wb.DiffLineLoading.Set(true)
	wb.DiffLines.Set(nil)
	wb.DiffLineNote.Set(wb.tPeek("diff.computing"))

	run := func() {
		rawA, _, binA, errA := wb.Session.ReadEntryPreviewWithLimit(context.Background(), entry.EntryIDA, maxTextPreviewRenderBytes)
		rawB, _, binB, errB := sessB.ReadEntryPreviewWithLimit(context.Background(), entry.EntryIDB, maxTextPreviewRenderBytes)

		var lines []engine.UnifiedDiffLine
		var note string
		switch {
		case errA != nil || errB != nil:
			note = fmt.Sprintf("Cannot read stream for inline diff (base=%v, target=%v)", errA, errB)
		case binA || binB || !isLikelyTextDiffPayload(rawA) || !isLikelyTextDiffPayload(rawB):
			note = wb.tPeek("diff.note_binary",
				explorer.FormatSize(entry.SizeA), explorer.FormatSize(entry.SizeB), entry.CRC32A, entry.CRC32B)
		default:
			lines = engine.ComputeUnifiedLineDiff(string(rawA), string(rawB), 3)
			if len(lines) == 0 {
				note = wb.tPeek("diff.note_cap")
			}
		}

		wb.postUI(func() {
			wb.diffMu.Lock()
			cur := wb.diffSeq == seq
			wb.diffMu.Unlock()
			if !cur {
				return
			}
			wb.DiffLineLoading.Set(false)
			wb.DiffLines.Set(lines)
			wb.DiffLineNote.Set(note)
		})
	}

	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func isLikelyTextDiffPayload(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c == 0 {
			return false
		}
	}
	return true
}

func (wb *Workbench) locateDiffEntryInActive(entryPath string, isDir bool) {
	clean := strings.Trim(entryPath, "/")
	wb.CloseDiffModal()
	if wb.ActiveView.Peek() != ViewBrowser {
		wb.ApplyWorkspacePreset(ViewBrowser)
	}
	if isDir {
		wb.NavigateToDir(clean)
		return
	}
	parentDir := ""
	if slash := strings.LastIndexByte(clean, '/'); slash >= 0 {
		parentDir = clean[:slash]
	}
	wb.NavigateToDir(parentDir)
	rows := wb.Session.QueryRows(parentDir, "")
	for _, r := range rows {
		if strings.Trim(r.FullPath, "/") == clean {
			wb.SelectedRow.Set(r.Key)
			wb.SelectedRows.Set(map[string]bool{r.Key: true})
			if r.HasEntryID {
				wb.FocusedID.Set(int(r.ID))
				wb.OpenPreviewForEntry(r.ID, false)
			}
			break
		}
	}
}

func (wb *Workbench) renderArchiveDiffModal() {
	ui.Show(wb.DiffModal.Get, func() {
		filteredMemo := ui.NewMemoFunc(func() []engine.ArchiveDiffEntry {
			rep := wb.DiffReport.Get()
			filter := wb.DiffFilter.Get()
			q := strings.ToLower(strings.TrimSpace(wb.DiffSearch.Get()))
			out := make([]engine.ArchiveDiffEntry, 0, len(rep.Entries))
			for _, e := range rep.Entries {
				switch filter {
				case "changes":
					if e.Kind == engine.DiffUnchanged {
						continue
					}
				case "added":
					if e.Kind != engine.DiffAdded {
						continue
					}
				case "removed":
					if e.Kind != engine.DiffRemoved {
						continue
					}
				case "modified":
					if e.Kind != engine.DiffModified {
						continue
					}
				}
				if q != "" && !strings.Contains(strings.ToLower(e.Path), q) {
					continue
				}
				out = append(out, e)
			}
			return out
		}, nil)

		ui.Box().
			OnClick(func() { wb.CloseDiffModal() }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.58)),
			).
			Children(func() {
				ui.Column().
					Label("Archive Diff Modal").
					OnClick(func() {}).
					Style(
						s.Width(880),
						s.MaxWidth(s.Percent(95)),
						s.Height(620),
						s.MaxHeight(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.52)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						// Modal Header
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(10, 14),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Shrink(0),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0), s.Grow(1)).Children(func() {
								ui.Icon(icons.Swap).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent), s.Shrink(0))
								ui.Column().Style(s.Gap(1), s.MinWidth(0), s.Grow(1)).Children(func() {
									ui.Text(func() string { return wb.t("diff.title") }).
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
									ui.Text(func() string {
										_ = wb.Language.Get()
										rep := wb.DiffReport.Get()
										if rep.NameA == "" && rep.NameB == "" {
											return wb.tPeek("diff.comparing")
										}
										return fmt.Sprintf("%s  ->  %s", rep.NameA, rep.NameB)
									}).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})
							})
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
									renderSquareToolbarButton(wb.tPeek("diff.compare_another"), wb.tPeek("diff.compare_another"), icons.FolderOpen, false, func() {
										wb.TriggerCompareWithArchive()
									})
									renderSquareHeaderBtn("", icons.Close, wb.tPeek("search.close"), func() {
										wb.CloseDiffModal()
									})
								})
							})
						})

						// Summary metrics + Filter controls
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(8, 14),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Wrap(true),
							s.Gap(8),
							s.Shrink(0),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								rep := wb.DiffReport.Get()
								deltaStr := fmt.Sprintf("Δ %+d B", rep.NetSizeDelta)
								if rep.NetSizeDelta >= 1024 || rep.NetSizeDelta <= -1024 {
									sign := "+"
									abs := rep.NetSizeDelta
									if abs < 0 {
										sign = "-"
										abs = -abs
									}
									deltaStr = "Δ " + sign + explorer.FormatSize(abs)
								}
								ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
									badge.Pill(wb.tPeek("diff.badge.added", rep.Added), badge.ToneSuccess)
									badge.Pill(wb.tPeek("diff.badge.removed", rep.Removed), badge.ToneDanger)
									badge.Pill(wb.tPeek("diff.badge.modified", rep.Modified), badge.ToneWarning)
									badge.Pill(wb.tPeek("diff.badge.unchanged", rep.Unchanged), badge.ToneNeutral)
									ui.Text(deltaStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								})
							})

							ui.Dynamic(func() {
								_ = wb.Language.Get()
								ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "changes", Label: wb.tPeek("diff.filter.changes")},
										{Key: "added", Label: wb.tPeek("diff.filter.added")},
										{Key: "removed", Label: wb.tPeek("diff.filter.removed")},
										{Key: "modified", Label: wb.tPeek("diff.filter.modified")},
										{Key: "all", Label: wb.tPeek("diff.filter.all")},
									}, wb.DiffFilter, nil)
									ui.Box().Style(s.Width(170)).Children(func() {
										input.Text(wb.DiffSearch, input.TextOptions{
											Placeholder: wb.tPeek("diff.filter_ph"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
										})
									})
								})
							})
						})

						// Body: Upper virtualized entry diff list + Lower unified line diff pane
						ui.Column().Style(
							s.Width(s.Fill),
							s.Height(0),
							s.Grow(1),
							s.MinHeight(0),
						).Children(func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								if wb.DiffLoading.Get() {
									ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
										ui.Text(wb.tPeek("diff.comparing")).
											Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
									})
									return
								}
								if errMsg := wb.DiffError.Get(); errMsg != "" {
									ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(6), s.Padding(16)).Children(func() {
										ui.Icon(icons.Warning).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.Danger))
										ui.Text(errMsg).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
									})
									return
								}

								// Upper diff entry table (virtualized ui.List)
								ui.Column().Style(
									s.Width(s.Fill),
									s.Height(0),
									s.Grow(1),
									s.MinHeight(120),
									s.Background(s.Palette.Background),
								).Children(func() {
									rows := filteredMemo.Get()
									if len(rows) == 0 {
										ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
											ui.Text(wb.tPeek("diff.no_match")).
												Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
										})
										return
									}
									ui.List(
										filteredMemo.Get,
										func(e engine.ArchiveDiffEntry) string { return string(e.Kind) + ":" + e.Path },
										func(e engine.ArchiveDiffEntry, _ ui.ListRow) {
											entryCopy := e
											opTxt := "="
											opCol := s.Palette.TextMuted
											switch entryCopy.Kind {
											case engine.DiffAdded:
												opTxt = "+"
												opCol = s.Hex("#10b981")
											case engine.DiffRemoved:
												opTxt = "-"
												opCol = s.Palette.Danger
											case engine.DiffModified:
												opTxt = "~"
												opCol = s.Hex("#f59e0b")
											}
											ui.Row().
												OnClick(func() {
													wb.SelectDiffEntry(entryCopy)
												}).
												Style(
													s.Width(s.Fill),
													s.Height(26),
													s.Padding(0, 12),
													s.Gap(8),
													s.Align(s.Center),
													s.BorderWidth(0, 0, 1, 0),
													s.BorderColor(s.Palette.Border.Alpha(0.5)),
													s.Cursor(s.CursorPointer),
													s.Hover(s.Background(s.Palette.SurfaceHover)),
													s.Dynamic(func() s.Attr {
														if wb.DiffSelectedPath.Get() == entryCopy.Path {
															return s.Background(s.Palette.Accent.Alpha(0.18))
														}
														return s.Background(s.Transparent)
													}),
												).
												Children(func() {
													ui.Text(opTxt).Style(
														s.Width(16),
														s.Font("monospace"),
														s.FontSize(12),
														s.FontWeight(s.Bold),
														s.TextColor(opCol),
														s.TextAlign(s.Center),
														s.Shrink(0),
													)
													ui.Text(entryCopy.Path).Style(
														s.Font("monospace"),
														s.FontSize(11),
														s.TextColor(s.Palette.Text),
														s.SingleLine(true),
														s.Grow(1),
														s.MinWidth(0),
													)
													ui.Text(entryCopy.Detail).Style(
														s.Font("monospace"),
														s.FontSize(10),
														s.TextColor(s.Palette.TextMuted),
														s.SingleLine(true),
														s.Shrink(0),
													)
												})
										},
									).RowHeight(26).Style(
										s.Width(s.Fill),
										s.Height(0),
										s.Grow(1),
										s.MinHeight(0),
									)
								})

								// Lower inline unified line diff pane (zero temp files!)
								ui.Column().
									Label("Archive Diff Line Viewer").
									Style(
										s.Width(s.Fill),
										s.Height(210),
										s.Shrink(0),
										s.Background(s.Palette.Surface),
										s.BorderWidth(1, 0, 0, 0),
										s.BorderColor(s.Palette.BorderStrong),
									).
									Children(func() {
										ui.Row().Style(
											s.Width(s.Fill),
											s.Height(28),
											s.Shrink(0),
											s.Padding(0, 12),
											s.Align(s.Center),
											s.Justify(s.SpaceBetween),
											s.Background(s.Palette.Background),
											s.BorderWidth(0, 0, 1, 0),
											s.BorderColor(s.Palette.Border),
										).Children(func() {
											ui.Text(func() string {
												_ = wb.Language.Get()
												sel := wb.DiffSelectedPath.Get()
												if sel == "" {
													return wb.tPeek("diff.inline_header")
												}
												return wb.tPeek("diff.inline_prefix", path.Clean(sel))
											}).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))

											ui.Dynamic(func() {
												sel := wb.DiffSelectedPath.Get()
												if sel == "" {
													return
												}
												rep := wb.DiffReport.Get()
												for _, item := range rep.Entries {
													if item.Path == sel && item.HasA {
														itCopy := item
														renderSquareHeaderBtn(wb.tPeek("diff.locate_active"), icons.FolderOpen, wb.tPeek("diff.locate_active"), func() {
															wb.locateDiffEntryInActive(itCopy.Path, itCopy.IsDir)
														})
														break
													}
												}
											})
										})

										ui.Dynamic(func() {
											_ = wb.Language.Get()
											lines := wb.DiffLines.Get()
											if wb.DiffLineLoading.Get() {
												ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
													ui.Text(wb.tPeek("diff.computing")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
												})
												return
											}
											if len(lines) == 0 {
												ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Padding(10)).Children(func() {
													msg := wb.DiffLineNote.Get()
													if msg == "" {
														msg = wb.tPeek("diff.select_hint")
													}
													ui.Text(msg).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
												})
												return
											}

											ui.List(
												wb.DiffLines.Get,
												func(ln engine.UnifiedDiffLine) string {
													return fmt.Sprintf("%c:%d:%d:%s", ln.Op, ln.OldN, ln.NewN, ln.Text)
												},
												func(ln engine.UnifiedDiffLine, _ ui.ListRow) {
													bg := s.Palette.Background
													fg := s.Palette.Text
													prefix := " "
													switch ln.Op {
													case '+':
														bg = s.Hex("#10b981").Alpha(0.14)
														fg = s.Hex("#34d399")
														prefix = "+"
													case '-':
														bg = s.Palette.Danger.Alpha(0.14)
														fg = s.Palette.Danger
														prefix = "-"
													case '@':
														bg = s.Palette.Accent.Alpha(0.12)
														fg = s.Palette.Accent
														prefix = "@"
													}
													oldStr := "   "
													if ln.OldN > 0 {
														oldStr = fmt.Sprintf("%3d", ln.OldN)
													}
													newStr := "   "
													if ln.NewN > 0 {
														newStr = fmt.Sprintf("%3d", ln.NewN)
													}
													ui.Row().Style(
														s.Width(s.Fill),
														s.Height(18),
														s.Padding(0, 10),
														s.Gap(8),
														s.Align(s.Center),
														s.Background(bg),
													).Children(func() {
														ui.Text(oldStr+" "+newStr).Style(
															s.Width(52),
															s.Font("monospace"),
															s.FontSize(10),
															s.TextColor(s.Palette.TextMuted.Alpha(0.65)),
															s.Shrink(0),
														)
														ui.Text(prefix+" "+strings.ReplaceAll(ln.Text, "\t", "    ")).Style(
															s.Font("monospace"),
															s.FontSize(10.5),
															s.TextColor(fg),
															s.NoWrap(true),
														)
													})
												},
											).RowHeight(18).Style(
												s.Width(s.Fill),
												s.Height(0),
												s.Grow(1),
												s.MinHeight(0),
											)
										})
									})
							})
						})

						// Footer
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(9, 14),
							s.Align(s.Center),
							s.Justify(s.End),
							s.Shrink(0),
							s.Background(s.Palette.Background),
							s.BorderWidth(1, 0, 0, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							renderSquareToolbarButton(wb.tPeek("search.close"), wb.tPeek("search.close"), nil, false, func() {
								wb.CloseDiffModal()
							})
						})
					})
			})
	})
}
