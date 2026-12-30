// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"github.com/scriptk1d/nothing/code"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/markdown"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type previewCodeLine struct {
	Num   int
	Text  string
	Match bool
}

func previewTokenColor(kind code.TokenKind) s.Color {
	switch kind {
	case code.TokenKeyword:
		return s.Hex("#c084fc")
	case code.TokenTypeOrConst:
		return s.Hex("#38bdf8")
	case code.TokenString:
		return s.Hex("#34d399")
	case code.TokenNumber:
		return s.Hex("#fbbf24")
	case code.TokenComment:
		return s.Palette.TextMuted
	case code.TokenKey:
		return s.Hex("#60a5fa")
	default:
		return s.Palette.Text
	}
}

// --- 1. Full-Bleed Virtualized Syntax-Highlighted Code / Source / ASCII Viewer ---

func (wb *Workbench) renderFullHeightCodePreview() {
	type codeDoc struct {
		lines      []previewCodeLine
		matchLines []int // 0-based indices into lines
	}

	docMemo := ui.NewMemoFunc(func() codeDoc {
		raw := strings.TrimRight(wb.PreviewText.Get(), "\n")
		if raw == "" {
			return codeDoc{}
		}
		q := strings.ToLower(strings.TrimSpace(wb.PreviewSearchQuery.Get()))
		split := strings.Split(raw, "\n")
		out := make([]previewCodeLine, len(split))
		var hits []int
		for i, ln := range split {
			expanded := strings.ReplaceAll(ln, "\t", "    ")
			matched := q != "" && strings.Contains(strings.ToLower(expanded), q)
			if matched {
				hits = append(hits, i)
			}
			out[i] = previewCodeLine{
				Num:   i + 1,
				Text:  expanded,
				Match: matched,
			}
		}
		return codeDoc{lines: out, matchLines: hits}
	}, nil)

	var codeList *ui.ListElement[previewCodeLine, string]

	jumpMatch := func(delta int) {
		doc := docMemo.Get()
		if len(doc.matchLines) == 0 {
			return
		}
		idx := wb.PreviewSearchMatchIdx.Peek() + delta
		if idx < 0 {
			idx = len(doc.matchLines) - 1
		} else if idx >= len(doc.matchLines) {
			idx = 0
		}
		wb.PreviewSearchMatchIdx.Set(idx)
		if codeList != nil {
			codeList.ScrollTo(doc.matchLines[idx], s.Center)
		}
	}

	ui.Column().
		Label("Preview Code Container").
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.MinHeight(0),
			s.Background(s.Palette.Background),
		).
		Children(func() {
			// Contextual 28px Sub-Bar: In-File Search + Match Navigator + Line Count + Language Pill
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Surface.Alpha(0.65)),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Icon(icons.Search).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
					ui.TextInput(wb.PreviewSearchQuery).
						Placeholder(wb.tPeek("preview.find_placeholder")).
						OnChange(func() {
							wb.PreviewSearchMatchIdx.Set(0)
							doc := docMemo.Get()
							if len(doc.matchLines) > 0 && codeList != nil {
								codeList.ScrollTo(doc.matchLines[0], s.Center)
							}
						}).
						OnSubmit(func() { jumpMatch(1) }).
						Style(
							s.Width(160),
							s.Height(20),
							s.Padding(0, 6),
							s.Radius(0),
							s.Font("monospace"),
							s.FontSize(10),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						)

					ui.Dynamic(func() {
						q := strings.TrimSpace(wb.PreviewSearchQuery.Get())
						if q == "" {
							return
						}
						hits := docMemo.Get().matchLines
						cur := wb.PreviewSearchMatchIdx.Get()
						if cur >= len(hits) {
							cur = 0
						}
						lbl := "0 hits"
						if len(hits) > 0 {
							lbl = fmt.Sprintf("%d/%d", cur+1, len(hits))
						}
						ui.Row().Style(s.Align(s.Center), s.Gap(3), s.Shrink(0)).Children(func() {
							ui.Text(lbl).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Accent))
							renderSquareHeaderBtn("", icons.ChevronUp, "Previous match", func() { jumpMatch(-1) })
							renderSquareHeaderBtn("", icons.ChevronDown, "Next match", func() { jumpMatch(1) })
							renderSquareHeaderBtn("", icons.Close, "Clear search", func() {
								wb.PreviewSearchQuery.Set("")
								wb.PreviewSearchMatchIdx.Set(0)
							})
						})
					})
				})

				ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Shrink(0)).Children(func() {
					ui.Text(func() string {
						return fmt.Sprintf("%d lines", len(docMemo.Get().lines))
					}).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
					ui.Text(func() string {
						lang := strings.ToUpper(wb.PreviewLang.Get())
						if lang == "" {
							return "TEXT"
						}
						return lang
					}).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Semibold),
						s.TextColor(s.Palette.Accent),
						s.Background(s.Palette.Accent.Alpha(0.14)),
						s.Padding(1, 5),
						s.Radius(0),
					)
				})
			})

			// Virtualized full-bleed code viewer (Selectable across lines, line-number gutter excluded!)
			codeList = ui.List(
				func() []previewCodeLine { return docMemo.Get().lines },
				func(ln previewCodeLine) string { return fmt.Sprintf("ln:%d", ln.Num) },
				func(ln previewCodeLine, _ ui.ListRow) {
					lineIdx := ln.Num - 1
					lang := wb.PreviewLang.Peek()
					if lang == "" {
						lang = "text"
					}
					toks := code.TokenizeLine(ln.Text, lang)

					ui.Row().Style(
						s.Width(s.Fill),
						s.Height(20),
						s.Align(s.Center),
						s.Dynamic(func() s.Attr {
							if !ln.Match {
								return s.Background(s.Transparent)
							}
							doc := docMemo.Get()
							cur := wb.PreviewSearchMatchIdx.Get()
							if cur >= 0 && cur < len(doc.matchLines) && doc.matchLines[cur] == lineIdx {
								return s.Background(s.Hex("#fbbf24").Alpha(0.24))
							}
							return s.Background(s.Hex("#fbbf24").Alpha(0.10))
						}),
					).Children(func() {
						// Line number gutter (Unselectable so drag-selecting copies pure code without line numbers!)
						ui.Box().Unselectable().Style(
							s.Width(44),
							s.Height(s.Fill),
							s.Padding(0, 8, 0, 4),
							s.Align(s.Center),
							s.Justify(s.End),
							s.Background(s.Palette.Surface.Alpha(0.45)),
							s.BorderWidth(0, 1, 0, 0),
							s.BorderColor(s.Palette.Border.Alpha(0.65)),
							s.Shrink(0),
						).Children(func() {
							ui.Text(fmt.Sprintf("%d", ln.Num)).Style(
								s.Font("monospace"),
								s.FontSize(10),
								s.TextColor(s.Palette.TextMuted.Alpha(0.6)),
							)
						})

						ui.Box().Style(s.Padding(0, 10), s.Grow(1), s.MinWidth(0)).Children(func() {
							if len(toks) == 0 {
								ui.Text(" ").Style(s.Font("monospace"), s.FontSize(11))
								return
							}
							ui.RichText(func() {
								for _, tk := range toks {
									ui.Text(tk.Text).Style(s.TextColor(previewTokenColor(tk.Kind)))
								}
							}).Style(s.Font("monospace"), s.FontSize(11), s.NoWrap(true))
						})
					})
				},
			).RowHeight(20)
			codeList.Selectable().
				PopoverMenu(func(m *ui.Menu) {
					wb.populateCodePreviewContextMenu(m)
				}).
				Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.MinHeight(0),
				)
		})
}

func (wb *Workbench) activePreviewEntry() (vfs.Entry, bool) {
	fid := wb.FocusedID.Peek()
	if fid < 0 {
		return vfs.Entry{}, false
	}
	return wb.Session.EntryAt(vfs.EntryID(fid))
}

func (wb *Workbench) appendCommonPreviewFileMenuItems(m *ui.Menu, includeHex bool) {
	e, ok := wb.activePreviewEntry()
	if !ok {
		return
	}
	if includeHex {
		m.Item(wb.tPeek("ctx.inspect_hex")).OnClick(func() {
			wb.LoadPreviewHexAsync(e.ID)
		})
	}
	m.Separator()
	m.Item(wb.tPeek("ctx.preview.extract_file")).OnClick(func() {
		wb.TriggerExtractTargetsToFolder([]string{fmt.Sprintf("id:%d", e.ID)})
	})
	m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
		wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), e.Path)
	})
	m.Item(wb.tPeek("ctx.audit_file")).OnClick(func() {
		wb.TriggerAuditScope(e.Path, true)
	})
}

func (wb *Workbench) populateCodePreviewContextMenu(m *ui.Menu) {
	applySquareMenuTheme(m)
	m.EditItems()
	m.Separator()
	m.Item(wb.tPeek("ctx.preview.copy_all")).OnClick(func() {
		wb.CopyTextToClipboard(wb.tPeek("preview.mode.text"), wb.PreviewText.Peek())
	})
	if e, ok := wb.activePreviewEntry(); ok {
		writable, _, _ := wb.Session.CanMutateInPlace()
		m.Item(wb.tPeek("ctx.preview.edit_file")).Disabled(!writable).OnClick(func() {
			wb.LoadPreviewEditAsync(e.ID)
		})
	}
	wb.appendCommonPreviewFileMenuItems(m, true)
}

// --- 1b. Full-Bleed In-Memory Text / Code / Markdown / JSON Editor (Save Directly Into Archive) ---

func (wb *Workbench) renderFullHeightEditPreview() {
	ui.Column().
		Label("Preview Edit Container").
		OnKey(func(ev ui.KeyEvent) bool {
			if (ev.Mods == ui.Ctrl || ev.Mods == ui.Super) && ev.Key == ui.KeyS {
				wb.SavePreviewEditToArchive()
				return true
			}
			if ev.Mods == ui.Ctrl && ev.Key == ui.KeyY {
				return wb.HandleGlobalRedo()
			}
			return false
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.MinHeight(0),
			s.Background(s.Palette.Background),
		).
		Children(func() {
			// Contextual 28px Editor Bar: Dirty state + Wrap toggle + Revert + Save to Archive
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Surface.Alpha(0.65)),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.Language.Get()
					_ = wb.ArchiveEpoch.Get()
					dirty := wb.PreviewEditText.Get() != wb.PreviewEditOrig.Get()
					writable, _, reason := wb.Session.CanMutateInPlace()
					curText := wb.PreviewEditText.Get()
					lines := strings.Count(curText, "\n") + 1

					ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
						if !writable {
							ui.Text(wb.tPeek("preview.edit.readonly")).
								Tooltip(reason).
								Style(
									s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Semibold),
									s.TextColor(s.Hex("#f59e0b")),
									s.Background(s.Hex("#f59e0b").Alpha(0.16)),
									s.Padding(1, 6), s.Radius(0),
								)
						} else if dirty {
							ui.Text("● "+wb.tPeek("preview.edit.modified")).
								Style(
									s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Semibold),
									s.TextColor(s.Hex("#fbbf24")),
									s.Background(s.Hex("#fbbf24").Alpha(0.16)),
									s.Padding(1, 6), s.Radius(0),
								)
						} else {
							ui.Text(wb.tPeek("preview.edit.clean")).
								Style(
									s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Semibold),
									s.TextColor(s.Hex("#34d399")),
									s.Background(s.Hex("#34d399").Alpha(0.14)),
									s.Padding(1, 6), s.Radius(0),
								)
						}
						ui.Text(wb.tPeek("preview.lines_size", lines, explorer.FormatSize(int64(len(curText))))).
							Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
					})
				})

				ui.Dynamic(func() {
					_ = wb.Language.Get()
					_ = wb.ArchiveEpoch.Get()
					dirty := wb.PreviewEditText.Get() != wb.PreviewEditOrig.Get()
					wrapOn := wb.PreviewEditWrap.Get()
					writable, _, _ := wb.Session.CanMutateInPlace()

					ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
						wrapLbl := wb.t("preview.wrap_off")
						if wrapOn {
							wrapLbl = wb.t("preview.wrap_on")
						}
						renderSquareHeaderBtn(wrapLbl, nil, "Toggle soft line wrap", func() {
							wb.PreviewEditWrap.Set(!wb.PreviewEditWrap.Peek())
						})
						if dirty {
							renderSquareHeaderBtn(wb.tPeek("preview.edit.revert"), icons.Refresh, wb.tPeek("preview.edit.revert"), func() {
								wb.RevertPreviewEdits()
							})
						}

						saveDisabled := !writable || !dirty
						saveBg := s.Palette.Accent
						saveFg := s.Hex("#ffffff")
						saveBorder := s.Palette.Accent.Alpha(0.7)
						saveCursor := s.CursorPointer
						saveOpacity := float32(1)
						if saveDisabled {
							saveBg = s.Palette.Surface
							saveFg = s.Palette.TextMuted
							saveBorder = s.Palette.Border
							saveCursor = s.CursorDefault
							saveOpacity = 0.52
						}
						ui.ButtonBase().
							Label("Preview Save To Archive").
							Tooltip(wb.tPeek("preview.edit.save")+" (Ctrl+S)").
							Disabled(saveDisabled).
							OnClick(func() { wb.SavePreviewEditToArchive() }).
							Style(
								s.Height(20), s.Padding(0, 8), s.Gap(4), s.Radius(0),
								s.Align(s.Center), s.Justify(s.Center),
								s.Background(saveBg), s.TextColor(saveFg),
								s.BorderWidth(1), s.BorderColor(saveBorder),
								s.Opacity(saveOpacity),
								s.Cursor(saveCursor), s.Shrink(0),
							).
							Children(func() {
								ui.Icon(icons.Save).Style(s.Width(10), s.Height(10))
								ui.Text(wb.tPeek("preview.edit.save")).Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.SingleLine(true))
							})
					})
				})
			})

			// Upstream nothing/code GPU TextEditor (backed by MyGo ui/editor: syntax highlighting,
			// Undo/Redo, Find & Replace, SoftWrap, Line Numbers, Minimap, Bracket Colors, live Ln/Col).
			ui.Column().
				Label("Preview Text Editor").
				Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.MinHeight(0),
					s.Padding(6),
					s.Background(s.Palette.Background),
				).
				Children(func() {
					ui.Dynamic(func() {
						_ = wb.FocusedID.Get()
						_ = wb.ArchiveEpoch.Get()
						lang := wb.PreviewLang.Get()
						writable, _, _ := wb.Session.CanMutateInPlace()
						opts := code.DefaultEditorOptions(lang)
						opts.FillHeight = true
						opts.SoftWrap = wb.PreviewEditWrap.Peek()
						opts.ShowToolbar = true
						opts.ShowStatusBar = true
						opts.ReadOnly = !writable
						opts.OnCopy = func(txt string) {
							wb.CopyTextToClipboard(wb.tPeek("preview.mode.edit"), txt)
						}
						edState := code.NewEditorState(wb.PreviewEditText.Peek(), opts)
						wb.activeEditorState = edState
						ui.OnCleanup(func() {
							if wb.activeEditorState == edState {
								wb.activeEditorState = nil
							}
						})
						code.BindEditorSignal(edState, wb.PreviewEditText, nil)
						edState.Core.ContextMenu = func(m *ui.Menu) {
							applySquareMenuTheme(m)
							dirty := wb.PreviewEditText.Peek() != wb.PreviewEditOrig.Peek()
							canWrite, _, _ := wb.Session.CanMutateInPlace()
							if canWrite {
								m.Item(wb.tPeek("ctx.preview.undo")).OnClick(func() {
									if !edState.Core.Run(editor.Undo) && edState.Core.Buffer != nil {
										edState.Core.Buffer.Undo()
									}
								})
								m.Item(wb.tPeek("ctx.preview.redo")).OnClick(func() {
									if !edState.Core.Run(editor.Redo) && edState.Core.Buffer != nil {
										edState.Core.Buffer.Redo()
									}
								})
							}
							m.Item(wb.tPeek("ctx.preview.find")).OnClick(func() {
								edState.Core.Run(editor.Find)
							})
							if canWrite {
								m.Item(wb.tPeek("ctx.preview.replace")).OnClick(func() {
									edState.Core.Run(editor.FindReplace)
								})
							}
							m.Separator()
							m.Item(wb.tPeek("ctx.preview.save_archive")).Disabled(!canWrite || !dirty).OnClick(func() {
								wb.SavePreviewEditToArchive()
							})
							m.Item(wb.tPeek("ctx.preview.revert")).Disabled(!dirty).OnClick(func() {
								wb.RevertPreviewEdits()
							})
							m.Separator()
							wb.appendCommonPreviewFileMenuItems(m, true)
						}
						code.Editor(edState, opts)
					})
				})
		})
}

// --- 2. Full-Bleed Rendered Markdown Viewer ---

func (wb *Workbench) renderFullHeightMarkdownPreview() {
	populateMDMenu := func(m *ui.Menu) {
		applySquareMenuTheme(m)
		m.EditItems()
		m.Separator()
		m.Item(wb.tPeek("ctx.preview.copy_all")).OnClick(func() {
			wb.CopyTextToClipboard("Markdown", wb.PreviewText.Peek())
		})
		if e, ok := wb.activePreviewEntry(); ok {
			writable, _, _ := wb.Session.CanMutateInPlace()
			m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() {
				wb.LoadPreviewSourceAsync(e.ID)
			})
			m.Item(wb.tPeek("ctx.preview.edit_file")).Disabled(!writable).OnClick(func() {
				wb.LoadPreviewEditAsync(e.ID)
			})
		}
		wb.appendCommonPreviewFileMenuItems(m, true)
	}

	ui.Column().
		Label("Preview Markdown Container").
		PopoverMenu(populateMDMenu).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.MinHeight(0),
			s.Background(s.Palette.Background),
		).
		Children(func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Shrink(0),
				s.Padding(0, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Surface.Alpha(0.65)),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
					ui.Text("MARKDOWN").Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Semibold),
						s.TextColor(s.Palette.Accent),
						s.Background(s.Palette.Accent.Alpha(0.14)),
						s.Padding(1, 5),
						s.Radius(0),
					)
					ui.Text(func() string {
						txt := wb.PreviewText.Get()
						lines := strings.Count(txt, "\n") + 1
						words := len(strings.Fields(txt))
						return fmt.Sprintf("%d lines · %d words", lines, words)
					}).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
				})
				ui.Dynamic(func() {
					_ = wb.Language.Get()
					renderSquareHeaderBtn(wb.tPeek("preview.copy_raw"), icons.Copy, wb.tPeek("preview.copy_raw"), func() {
						wb.CopyTextToClipboard("Markdown", wb.PreviewText.Peek())
					})
				})
			})

			ui.Column().Selectable().
				Label("Preview Markdown Body").
				PopoverMenu(populateMDMenu).
				Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.MinHeight(0),
					s.Padding(10, 14),
					s.Overflow(s.Clip),
				).Children(func() {
				ui.Dynamic(func() {
					markdown.RenderView(wb.PreviewText.Get(), markdown.ViewOptions{
						OnCodeCopy: func(codeBody, _ string) {
							wb.CopyTextToClipboard("code block", codeBody)
						},
					})
				})
			})
		})
}

// --- 3. Full-Bleed GPU Image Viewer with Selectable Canvas Backdrop ---
