// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"strings"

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
										renderSquareFilterChip(wb.tPeek("search.chip.content"), wb.SearchContentMode)
										if contentMode {
											renderSquareFilterChip(wb.tPeek("search.chip.case"), wb.SearchContentCase)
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
