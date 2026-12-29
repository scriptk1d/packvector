// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"github.com/scriptk1d/nothing/code"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/hexview"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/markdown"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type previewCodeLine struct {
	Num   int
	Text  string
	Match bool
}

type jsonFlatRow struct {
	Path      string
	Depth     int
	KeyLabel  string
	ValueText string
	ValueKind string // "obj", "arr", "str", "num", "bool", "null"
	IsOpen    bool
	Summary   string
}

type previewModeTab struct {
	Key     string
	Label   string
	Tooltip string
	Active  bool
	OnClick func()
}

// renderInlinePreviewPane renders the unified, square-cornered, full-bleed Zero-Extract Preview Inspector.
// Both docked split panes and floating/detached windows use the exact same 3-zone layout:
//  1. Unified Command Bar (file identity + explicit segmented mode tabs + Copy/Extract actions)
//  2. Full-Bleed Virtualized Content Viewport (Code/Source/ASCII, Markdown, JSON Tree, Image, 16-Byte Hex)
//  3. Slim 24px VFS Status Bar with an on-demand collapsible VFS Entry Details drawer
func (wb *Workbench) renderInlinePreviewPane(_ bool) {
	ui.Column().
		Label("Preview Inspector Root").
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.MinHeight(0),
			s.Radius(0),
			s.Background(s.Palette.Background),
			s.Overflow(s.Clip),
		).
		Children(func() {
			// Zone 1: Single Unified Preview Command Bar
			wb.renderPreviewCommandBar()

			// Non-blocking loading hairline when streaming preview bytes off the UI thread
			ui.Show(wb.PreviewLoading.Get, func() {
				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(22),
					s.Shrink(0),
					s.Padding(0, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.Background(s.Palette.Accent.Alpha(0.12)),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Accent.Alpha(0.4)),
				).Children(func() {
					ui.Box().Style(s.Width(6), s.Height(6), s.Radius(0), s.Background(s.Palette.Accent), s.Shrink(0))
					ui.Text(func() string { return wb.t("preview.loading") }).
						Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent), s.SingleLine(true))
				})
			})

			// Zone 2: Full-Bleed Edge-to-Edge Content Viewport
			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(0),
				s.Grow(1),
				s.MinHeight(0),
				s.Overflow(s.Clip),
			).Children(func() {
				ui.DynamicOn(wb.PreviewKind.Get, func(kind PreviewKind) {
					switch kind {
					case PreviewImage:
						wb.renderFullHeightImagePreview()
					case PreviewHex:
						wb.renderFullHeightHexPreview()
					case PreviewEdit:
						wb.renderFullHeightEditPreview()
					case PreviewCode:
						wb.renderFullHeightCodePreview()
					case PreviewMarkdown:
						wb.renderFullHeightMarkdownPreview()
					case PreviewJSON:
						wb.renderFullHeightJSONPreview()
					default:
						wb.renderPreviewEmptyState()
					}
				})
			})

			// Zone 3: On-Demand Collapsible VFS Details Drawer + Slim 24px Status Strip
			wb.renderPreviewFooterBar()
		})
}

func (wb *Workbench) renderPreviewCommandBar() {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(34),
		s.Shrink(0),
		s.Padding(0, 10),
		s.Gap(8),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Left: File identity (icon + filename + muted parent folder)
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			fid := wb.FocusedID.Get()
			kind := wb.PreviewKind.Get()

			if fid < 0 || kind == PreviewEmpty {
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Icon(icons.Eye).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(func() string { return wb.t("preview.empty.title") }).
						Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
				})
				return
			}

			e, ok := wb.Session.EntryAt(vfs.EntryID(fid))
			if !ok {
				ui.Text(wb.PreviewTitle.Get()).
					Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				return
			}

			clean := strings.Trim(e.Path, "/")
			baseName := path.Base(clean)
			parentDir := ""
			if slash := strings.LastIndexByte(clean, '/'); slash >= 0 {
				parentDir = clean[:slash] + "/"
			}
			ic := icons.File
			icCol := s.Palette.Accent
			if e.Flags&vfs.EntryFlagEncrypted != 0 {
				ic = icons.Lock
				icCol = s.Hex("#f59e0b")
			} else if e.Flags&vfs.EntryFlagNestedHint != 0 {
				ic = icons.ArchiveZip
				icCol = s.Hex("#10b981")
			}

			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Grow(1), s.MinWidth(0)).Children(func() {
				ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(icCol), s.Shrink(0))
				ui.Text(baseName).
					Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Shrink(0))
				if parentDir != "" {
					ui.Text(parentDir).
						Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				}
			})
		})

		// Right: Explicit Segmented View Mode Tabs + Copy / Extract Icon Actions
		ui.Dynamic(func() {
			_ = wb.ArchiveEpoch.Get()
			_ = wb.Language.Get()
			fid := wb.FocusedID.Get()
			kind := wb.PreviewKind.Get()
			if fid < 0 || kind == PreviewEmpty {
				return
			}
			e, ok := wb.Session.EntryAt(vfs.EntryID(fid))
			if !ok {
				return
			}

			tabs := wb.buildPreviewModeTabs(e, kind)
			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
				// Connected square-cornered mode segmented tabs
				ui.Row().Style(
					s.Align(s.Center),
					s.Radius(0),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.Background(s.Palette.Background),
					s.Shrink(0),
				).Children(func() {
					for i, tab := range tabs {
						tCopy := tab
						bg := s.Palette.Background
						fg := s.Palette.TextMuted
						if tCopy.Active {
							bg = s.Palette.Accent
							fg = s.Hex("#ffffff")
						}
						leftBorder := float32(0)
						if i > 0 {
							leftBorder = 1
						}
						ui.ButtonBase().
							Label("Preview Mode: "+tCopy.Key).
							Tooltip(tCopy.Tooltip).
							OnClick(tCopy.OnClick).
							Style(
								s.Height(22),
								s.Padding(0, 8),
								s.Radius(0),
								s.Align(s.Center),
								s.Justify(s.Center),
								s.Background(bg),
								s.TextColor(fg),
								s.BorderWidth(0, 0, 0, leftBorder),
								s.BorderColor(s.Palette.BorderStrong),
								s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
								s.Cursor(s.CursorPointer),
								s.Shrink(0),
							).
							Children(func() {
								ui.Text(tCopy.Label).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.SingleLine(true))
							})
					}
				})

				// Quick action icons: Copy & Extract This File
				if kind != PreviewImage {
					renderSquareHeaderBtn("", icons.Copy, wb.tPeek("preview.tip.copy"), func() {
						wb.copyActivePreviewPayload()
					})
				}
				renderSquareHeaderBtn("", icons.Download, wb.tPeek("preview.tip.extract"), func() {
					wb.TriggerExtractTargetsToFolder([]string{fmt.Sprintf("id:%d", e.ID)})
				})
			})
		})
	})
}

func (wb *Workbench) buildPreviewModeTabs(e vfs.Entry, kind PreviewKind) []previewModeTab {
	id := e.ID
	ext := strings.ToLower(path.Ext(e.Path))
	isRichDoc := !e.IsDir() && !e.IsSymlink() && isRichDocumentExt(ext)
	isImg := !e.IsDir() && !e.IsSymlink() && isPreviewImageExt(ext)
	isSVG := ext == ".svg"
	isMD := ext == ".md" || ext == ".markdown"
	isJSON := ext == ".json"
	isKnownBin := !isRichDoc && (ext == ".bin" || ext == ".so" || ext == ".exe" || ext == ".o" || ext == ".zst" || ext == ".gz" ||
		(kind == PreviewCode && wb.PreviewLang.Peek() == "ascii"))

	// Also treat files whose HexState payload contains NUL / non-UTF8 bytes as binary when currently in Hex.
	if !isRichDoc && !isImg && !isMD && !isJSON && !isKnownBin && kind == PreviewHex && wb.HexState != nil {
		if raw := wb.HexState.Data.Peek(); len(raw) > 0 && !isLikelyTextDiffPayload(raw) {
			isKnownBin = true
		}
	}

	switch {
	case isRichDoc:
		return []previewModeTab{
			{
				Key:     "Document",
				Label:   wb.tPeek("preview.mode.rich_doc"),
				Tooltip: wb.tPeek("preview.mode.rich_doc"),
				Active:  kind == PreviewMarkdown || kind == PreviewCode,
				OnClick: func() { wb.LoadPreviewAsync(id) },
			},
			{
				Key:     "Hex",
				Label:   wb.tPeek("preview.mode.hex"),
				Tooltip: wb.tPeek("preview.mode.hex"),
				Active:  kind == PreviewHex,
				OnClick: func() { wb.LoadPreviewHexAsync(id) },
			},
			{
				Key:     "ASCII",
				Label:   wb.tPeek("preview.mode.ascii"),
				Tooltip: wb.tPeek("preview.mode.ascii"),
				Active:  kind == PreviewCode && wb.PreviewLang.Peek() == "ascii",
				OnClick: func() { wb.LoadPreviewASCIIAsync(id) },
			},
		}
	case isSVG:
		return []previewModeTab{
			{
				Key:     "Image",
				Label:   wb.tPeek("preview.mode.image"),
				Tooltip: wb.tPeek("preview.mode.image"),
				Active:  kind == PreviewImage,
				OnClick: func() { wb.LoadPreviewAsync(id) },
			},
			{
				Key:     "Source",
				Label:   wb.tPeek("preview.mode.source"),
				Tooltip: wb.tPeek("preview.mode.source"),
				Active:  kind == PreviewCode,
				OnClick: func() { wb.LoadPreviewSourceAsync(id) },
			},
			{
				Key:     "Edit",
				Label:   wb.tPeek("preview.mode.edit"),
				Tooltip: wb.tPeek("preview.mode.edit"),
				Active:  kind == PreviewEdit,
				OnClick: func() { wb.LoadPreviewEditAsync(id) },
			},
			{
				Key:     "Hex",
				Label:   wb.tPeek("preview.mode.hex"),
				Tooltip: wb.tPeek("preview.mode.hex"),
				Active:  kind == PreviewHex,
				OnClick: func() { wb.LoadPreviewHexAsync(id) },
			},
		}
	case isImg:
		return []previewModeTab{
			{
				Key:     "Image",
				Label:   wb.tPeek("preview.mode.image"),
				Tooltip: "View image preview",
				Active:  kind == PreviewImage,
				OnClick: func() { wb.LoadPreviewAsync(id) },
			},
			{
				Key:     "Hex",
				Label:   wb.tPeek("preview.mode.hex"),
				Tooltip: "Inspect raw 16-byte binary headers & payload",
				Active:  kind == PreviewHex,
				OnClick: func() { wb.LoadPreviewHexAsync(id) },
			},
		}
	case isMD:
		return []previewModeTab{
			{
				Key:     "Preview",
				Label:   wb.tPeek("preview.mode.preview"),
				Tooltip: "Rendered Markdown document view",
				Active:  kind == PreviewMarkdown,
				OnClick: func() { wb.LoadPreviewAsync(id) },
			},
			{
				Key:     "Source",
				Label:   wb.tPeek("preview.mode.source"),
				Tooltip: "Raw syntax-highlighted Markdown source with line search",
				Active:  kind == PreviewCode,
				OnClick: func() { wb.LoadPreviewSourceAsync(id) },
			},
			{
				Key:     "Edit",
				Label:   wb.tPeek("preview.mode.edit"),
				Tooltip: "Edit file in memory and save directly back into archive (Ctrl+S)",
				Active:  kind == PreviewEdit,
				OnClick: func() { wb.LoadPreviewEditAsync(id) },
			},
			{
				Key:     "Hex",
				Label:   wb.tPeek("preview.mode.hex"),
				Tooltip: "16-byte Hex + ASCII inspector",
				Active:  kind == PreviewHex,
				OnClick: func() { wb.LoadPreviewHexAsync(id) },
			},
		}
	case isJSON:
		return []previewModeTab{
			{
				Key:     "Tree",
				Label:   wb.tPeek("preview.mode.tree"),
				Tooltip: "Filterable interactive JSON tree view",
				Active:  kind == PreviewJSON,
				OnClick: func() { wb.LoadPreviewAsync(id) },
			},
			{
				Key:     "Source",
				Label:   wb.tPeek("preview.mode.source"),
				Tooltip: "Raw syntax-highlighted JSON text with line search",
				Active:  kind == PreviewCode,
				OnClick: func() { wb.LoadPreviewSourceAsync(id) },
			},
			{
				Key:     "Edit",
				Label:   wb.tPeek("preview.mode.edit"),
				Tooltip: "Edit JSON in memory and save directly back into archive (Ctrl+S)",
				Active:  kind == PreviewEdit,
				OnClick: func() { wb.LoadPreviewEditAsync(id) },
			},
			{
				Key:     "Hex",
				Label:   wb.tPeek("preview.mode.hex"),
				Tooltip: "16-byte Hex + ASCII inspector",
				Active:  kind == PreviewHex,
				OnClick: func() { wb.LoadPreviewHexAsync(id) },
			},
		}
	case isKnownBin:
		return []previewModeTab{
			{
				Key:     "Hex",
				Label:   wb.tPeek("preview.mode.hex"),
				Tooltip: "16-byte Hex + ASCII binary inspector",
				Active:  kind == PreviewHex,
				OnClick: func() { wb.LoadPreviewHexAsync(id) },
			},
			{
				Key:     "ASCII",
				Label:   wb.tPeek("preview.mode.ascii"),
				Tooltip: "Printable ASCII text dump (control bytes shown as '.')",
				Active:  kind == PreviewCode,
				OnClick: func() { wb.LoadPreviewASCIIAsync(id) },
			},
		}
	default:
		return []previewModeTab{
			{
				Key:     "Text",
				Label:   wb.tPeek("preview.mode.text"),
				Tooltip: "Syntax-highlighted text & source viewer",
				Active:  kind == PreviewCode,
				OnClick: func() { wb.LoadPreviewAsync(id) },
			},
			{
				Key:     "Edit",
				Label:   wb.tPeek("preview.mode.edit"),
				Tooltip: "Edit file in memory and save directly back into archive (Ctrl+S)",
				Active:  kind == PreviewEdit,
				OnClick: func() { wb.LoadPreviewEditAsync(id) },
			},
			{
				Key:     "Hex",
				Label:   wb.tPeek("preview.mode.hex"),
				Tooltip: "16-byte Hex + ASCII inspector",
				Active:  kind == PreviewHex,
				OnClick: func() { wb.LoadPreviewHexAsync(id) },
			},
		}
	}
}

func (wb *Workbench) copyActivePreviewPayload() {
	switch wb.PreviewKind.Peek() {
	case PreviewHex:
		wb.CopySelectedHexBytes(false)
	case PreviewEdit:
		wb.CopyTextToClipboard("editor text", wb.PreviewEditText.Peek())
	default:
		wb.CopyTextToClipboard("preview text", wb.PreviewText.Peek())
	}
}

func (wb *Workbench) renderPreviewEmptyState() {
	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Gap(12),
		).
		Children(func() {
			ui.Column().Style(
				s.MaxWidth(340),
				s.Padding(18),
				s.Gap(10),
				s.Align(s.Center),
				s.Radius(0),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Icon(icons.Eye).Style(s.Width(24), s.Height(24), s.TextColor(s.Palette.Accent))
				ui.Text(func() string { return wb.t("preview.empty.title") }).
					Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
				ui.Text(func() string { return wb.t("preview.empty.desc") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.TextAlign(s.Center))

				ui.Row().Style(s.Wrap(true), s.Justify(s.Center), s.Gap(5)).Children(func() {
					for _, tag := range []string{"Code & Diff", "Markdown", "JSON Tree", "PNG / SVG / WebP", "16-Byte Hex"} {
						ui.Text(tag).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.TextColor(s.Palette.TextMuted),
							s.Background(s.Palette.Background),
							s.Padding(2, 6),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Radius(0),
						)
					}
				})
			})
		})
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
		m.Item(wb.tPeek("ctx.preview.edit_file")).OnClick(func() {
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

						saveBg := s.Palette.Accent
						saveFg := s.Hex("#ffffff")
						if !writable || !dirty {
							saveBg = s.Palette.Surface
							saveFg = s.Palette.TextMuted
						}
						ui.ButtonBase().
							Label("Preview Save To Archive").
							Tooltip(wb.tPeek("preview.edit.save")+" (Ctrl+S)").
							OnClick(func() { wb.SavePreviewEditToArchive() }).
							Style(
								s.Height(20), s.Padding(0, 8), s.Gap(4), s.Radius(0),
								s.Align(s.Center), s.Justify(s.Center),
								s.Background(saveBg), s.TextColor(saveFg),
								s.BorderWidth(1), s.BorderColor(s.Palette.Accent.Alpha(0.7)),
								s.Cursor(s.CursorPointer), s.Shrink(0),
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
			m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() {
				wb.LoadPreviewSourceAsync(e.ID)
			})
			m.Item(wb.tPeek("ctx.preview.edit_file")).OnClick(func() {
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

func (wb *Workbench) renderFullHeightImagePreview() {
	ui.Column().
		Label("Preview Image Container").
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
				ui.Text(func() string { return wb.PreviewImageInfo.Get() }).
					Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.Accent),
						s.Background(s.Palette.Accent.Alpha(0.14)),
						s.Padding(1, 6),
						s.Radius(0),
						s.SingleLine(true),
					)

				ui.Dynamic(func() {
					_ = wb.Language.Get()
					ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
						renderSquareHeaderBtn("", icons.ArrowLeft, wb.tPeek("preview.prev_image"), func() {
							wb.OpenSiblingImagePreview(-1)
						})
						renderSquareHeaderBtn("", icons.ArrowRight, wb.tPeek("preview.next_image"), func() {
							wb.OpenSiblingImagePreview(1)
						})
						actual := wb.PreviewImageActual.Get()
						lbl := wb.tPeek("preview.fit")
						if actual {
							lbl = "100%"
						}
						renderSquareHeaderBtn(lbl, nil, wb.tPeek("preview.actual_fit_tip"), func() {
							wb.PreviewImageActual.Set(!wb.PreviewImageActual.Peek())
						})
						ui.Text(wb.tPeek("preview.backdrop")).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
						cur := wb.PreviewImageBackdrop.Get()
						for _, opt := range []struct {
							key, lbl string
						}{
							{"dark", wb.tPeek("preview.backdrop.dark")},
							{"neutral", wb.tPeek("preview.backdrop.neutral")},
							{"light", wb.tPeek("preview.backdrop.light")},
						} {
							o := opt
							active := cur == o.key
							bg := s.Palette.Background
							fg := s.Palette.TextMuted
							bd := s.Palette.Border
							if active {
								bg = s.Palette.Accent.Alpha(0.18)
								fg = s.Palette.Accent
								bd = s.Palette.Accent
							}
							ui.ButtonBase().
								Label("img-bg-"+o.key).
								OnClick(func() { wb.PreviewImageBackdrop.Set(o.key) }).
								Style(
									s.Height(19), s.Padding(0, 6), s.Radius(0),
									s.Align(s.Center), s.Justify(s.Center),
									s.Background(bg), s.TextColor(fg),
									s.BorderWidth(1), s.BorderColor(bd),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Text(o.lbl).Style(s.FontSize(9.5), s.FontWeight(s.Semibold))
								})
						}
					})
				})
			})

			ui.Box().
				PopoverMenu(func(m *ui.Menu) {
					applySquareMenuTheme(m)
					m.Item(wb.tPeek("ctx.preview.backdrop_dark")).OnClick(func() { wb.PreviewImageBackdrop.Set("dark") })
					m.Item(wb.tPeek("ctx.preview.backdrop_neutral")).OnClick(func() { wb.PreviewImageBackdrop.Set("neutral") })
					m.Item(wb.tPeek("ctx.preview.backdrop_light")).OnClick(func() { wb.PreviewImageBackdrop.Set("light") })
					m.Separator()
					wb.appendCommonPreviewFileMenuItems(m, true)
				}).
				Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.MinHeight(0),
					s.Padding(16),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Overflow(s.Clip),
					s.Dynamic(func() s.Attr {
						switch wb.PreviewImageBackdrop.Get() {
						case "light":
							return s.Background(s.Hex("#eef2f6"))
						case "neutral":
							return s.Background(s.Hex("#2a3242"))
						default:
							return s.Background(s.Hex("#0b101b"))
						}
					}),
				).
				Children(func() {
					ui.Dynamic(func() {
						actual := wb.PreviewImageActual.Get()
						if actual {
							ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
								ui.Image(func() ui.ImageSource { return wb.PreviewImageSrc.Get() }).
									Fit(ui.NaturalSize)
							})
							return
						}
						ui.Image(func() ui.ImageSource { return wb.PreviewImageSrc.Get() }).
							Fit(ui.Contain).
							Style(
								s.Width(s.Fill),
								s.Height(s.Fill),
								s.MinWidth(0),
								s.MinHeight(0),
							)
					})
				})
		})
}

// --- 4. Full-Bleed Filterable Virtualized JSON Tree Viewer ---

func collectAllJSONPaths(p string, v any, out map[string]bool) {
	switch tv := v.(type) {
	case map[string]any:
		out[p] = true
		for k, val := range tv {
			collectAllJSONPaths(p+"."+k, val, out)
		}
	case []any:
		out[p] = true
		for i, val := range tv {
			collectAllJSONPaths(fmt.Sprintf("%s[%d]", p, i), val, out)
		}
	}
}

func jsonSubtreeMatches(keyLabel string, v any, needle string) bool {
	if needle == "" {
		return true
	}
	if strings.Contains(strings.ToLower(keyLabel), needle) {
		return true
	}
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			if jsonSubtreeMatches(k, val, needle) {
				return true
			}
		}
		return false
	case []any:
		for i, val := range tv {
			if jsonSubtreeMatches(fmt.Sprintf("[%d]", i), val, needle) {
				return true
			}
		}
		return false
	case string:
		return strings.Contains(strings.ToLower(tv), needle)
	default:
		return strings.Contains(strings.ToLower(fmt.Sprintf("%v", v)), needle)
	}
}

func flattenJSONTree(p, keyLabel string, v any, depth int, openMap map[string]bool, needle string, out *[]jsonFlatRow) {
	if needle != "" && !jsonSubtreeMatches(keyLabel, v, needle) {
		return
	}
	switch tv := v.(type) {
	case map[string]any:
		isOpen := openMap[p] || needle != ""
		*out = append(*out, jsonFlatRow{
			Path:      p,
			Depth:     depth,
			KeyLabel:  keyLabel,
			ValueKind: "obj",
			IsOpen:    isOpen,
			Summary:   fmt.Sprintf("{%d keys}", len(tv)),
		})
		if isOpen {
			keys := make([]string, 0, len(tv))
			for k := range tv {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				flattenJSONTree(p+"."+k, k, tv[k], depth+1, openMap, needle, out)
			}
		}
	case []any:
		isOpen := openMap[p] || needle != ""
		*out = append(*out, jsonFlatRow{
			Path:      p,
			Depth:     depth,
			KeyLabel:  keyLabel,
			ValueKind: "arr",
			IsOpen:    isOpen,
			Summary:   fmt.Sprintf("[%d items]", len(tv)),
		})
		if isOpen {
			for i, item := range tv {
				flattenJSONTree(fmt.Sprintf("%s[%d]", p, i), fmt.Sprintf("[%d]", i), item, depth+1, openMap, needle, out)
			}
		}
	default:
		kind := "null"
		valTxt := "null"
		switch sv := v.(type) {
		case string:
			kind = "str"
			valTxt = fmt.Sprintf("%q", sv)
		case float64:
			kind = "num"
			valTxt = fmt.Sprintf("%g", sv)
		case bool:
			kind = "bool"
			valTxt = fmt.Sprintf("%v", sv)
		case nil:
			kind = "null"
			valTxt = "null"
		default:
			kind = "str"
			valTxt = fmt.Sprintf("%v", sv)
		}
		*out = append(*out, jsonFlatRow{
			Path:      p,
			Depth:     depth,
			KeyLabel:  keyLabel,
			ValueText: valTxt,
			ValueKind: kind,
		})
	}
}

func (wb *Workbench) renderFullHeightJSONPreview() {
	type jsonOpenState struct {
		raw  string
		open map[string]bool
	}
	openSig := ui.NewSignalFunc(jsonOpenState{}, nil)

	type parsedJSONDoc struct {
		raw      string
		parsed   any
		allPaths map[string]bool
		initOpen map[string]bool
		parseErr error
	}

	docMemo := ui.NewMemoFunc(func() parsedJSONDoc {
		raw := wb.PreviewText.Get()
		var parsed any
		err := json.Unmarshal([]byte(raw), &parsed)
		allPaths := make(map[string]bool)
		initOpen := map[string]bool{"$": true}
		if err == nil {
			collectAllJSONPaths("$", parsed, allPaths)
			if obj, ok := parsed.(map[string]any); ok {
				for k := range obj {
					initOpen["$."+k] = true
				}
			}
		}
		return parsedJSONDoc{
			raw:      raw,
			parsed:   parsed,
			allPaths: allPaths,
			initOpen: initOpen,
			parseErr: err,
		}
	}, func(a, b parsedJSONDoc) bool { return a.raw == b.raw })

	effectiveOpen := func(doc parsedJSONDoc, st jsonOpenState) map[string]bool {
		if st.raw == doc.raw && st.open != nil {
			return st.open
		}
		return doc.initOpen
	}

	rowsMemo := ui.NewMemoFunc(func() []jsonFlatRow {
		doc := docMemo.Get()
		if doc.parseErr != nil {
			return nil
		}
		openMap := effectiveOpen(doc, openSig.Get())
		needle := strings.ToLower(strings.TrimSpace(wb.PreviewJSONFilter.Get()))
		rows := make([]jsonFlatRow, 0, 64)
		flattenJSONTree("$", "root", doc.parsed, 0, openMap, needle, &rows)
		return rows
	}, slices.Equal)

	togglePath := func(p string) {
		doc := docMemo.Get()
		cur := effectiveOpen(doc, openSig.Peek())
		next := make(map[string]bool, len(cur)+1)
		for k, v := range cur {
			if v {
				next[k] = true
			}
		}
		if next[p] {
			delete(next, p)
		} else {
			next[p] = true
		}
		openSig.Set(jsonOpenState{raw: doc.raw, open: next})
	}

	ui.Column().
		Label("Preview JSON Container").
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.MinHeight(0),
			s.Background(s.Palette.Background),
		).
		Children(func() {
			// Contextual 28px Sub-Bar: Filter JSON + Expand/Collapse + Node Count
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
					ui.TextInput(wb.PreviewJSONFilter).
						Placeholder(wb.tPeek("preview.filter_json")).
						Style(
							s.Width(176),
							s.Height(20),
							s.Padding(0, 6),
							s.Radius(0),
							s.Font("monospace"),
							s.FontSize(10),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						)
					ui.Text(func() string {
						return fmt.Sprintf("%d nodes", len(rowsMemo.Get()))
					}).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
				})

				ui.Dynamic(func() {
					_ = wb.Language.Get()
					ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
						renderSquareHeaderBtn(wb.tPeek("preview.expand"), nil, wb.tPeek("preview.expand"), func() {
							doc := docMemo.Get()
							cp := make(map[string]bool, len(doc.allPaths))
							for k := range doc.allPaths {
								cp[k] = true
							}
							openSig.Set(jsonOpenState{raw: doc.raw, open: cp})
						})
						renderSquareHeaderBtn(wb.tPeek("preview.collapse"), nil, wb.tPeek("preview.collapse"), func() {
							doc := docMemo.Get()
							openSig.Set(jsonOpenState{raw: doc.raw, open: map[string]bool{"$": true}})
						})
					})
				})
			})

			ui.Dynamic(func() {
				doc := docMemo.Get()
				if doc.parseErr != nil {
					ui.Column().Style(s.Width(s.Fill), s.Padding(12), s.Gap(6)).Children(func() {
						ui.Text(wb.tPeek("preview.invalid_json", doc.parseErr.Error())).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Danger))
					})
					return
				}

				ui.List(
					rowsMemo.Get,
					func(r jsonFlatRow) string { return r.Path },
					func(r jsonFlatRow, _ ui.ListRow) {
						indent := float32(r.Depth * 14)
						isContainer := r.ValueKind == "obj" || r.ValueKind == "arr"
						if isContainer {
							chev := icons.ChevronRight
							if r.IsOpen {
								chev = icons.ChevronDown
							}
							rowPath := r.Path
							ui.ButtonBase().
								Label("json-toggle:"+rowPath).
								PopoverMenu(func(m *ui.Menu) {
									applySquareMenuTheme(m)
									m.Item(wb.tPeek("ctx.preview.copy_key_path")).OnClick(func() {
										wb.CopyTextToClipboard("JSON", rowPath)
									})
									m.Item(wb.tPeek("ctx.preview.copy_json")).OnClick(func() {
										wb.CopyTextToClipboard("JSON", wb.PreviewText.Peek())
									})
									m.Separator()
									m.Item(wb.tPeek("ctx.preview.expand_all")).OnClick(func() {
										d := docMemo.Get()
										cp := make(map[string]bool, len(d.allPaths))
										for k := range d.allPaths {
											cp[k] = true
										}
										openSig.Set(jsonOpenState{raw: d.raw, open: cp})
									})
									m.Item(wb.tPeek("ctx.preview.collapse_all")).OnClick(func() {
										d := docMemo.Get()
										openSig.Set(jsonOpenState{raw: d.raw, open: map[string]bool{"$": true}})
									})
									if e, ok := wb.activePreviewEntry(); ok {
										m.Separator()
										m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() { wb.LoadPreviewSourceAsync(e.ID) })
										m.Item(wb.tPeek("ctx.preview.edit_file")).OnClick(func() { wb.LoadPreviewEditAsync(e.ID) })
									}
									wb.appendCommonPreviewFileMenuItems(m, true)
								}).
								OnClick(func() { togglePath(rowPath) }).
								Style(
									s.Width(s.Fill),
									s.Height(22),
									s.Padding(0, 10, 0, 10+indent),
									s.Gap(5),
									s.Align(s.Center),
									s.Justify(s.Start),
									s.Radius(0),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Icon(chev).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
									if r.KeyLabel != "" {
										ui.Text(r.KeyLabel+":").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Hex("#60a5fa")), s.Shrink(0))
									}
									ui.Text(r.Summary).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								})
							return
						}

						valCol := s.Palette.TextMuted
						switch r.ValueKind {
						case "str":
							valCol = s.Hex("#34d399")
						case "num":
							valCol = s.Hex("#fbbf24")
						case "bool":
							valCol = s.Hex("#c084fc")
						}
						copyVal := r.ValueText
						copyKey := r.Path
						ui.Row().
							Label("json-leaf:"+copyKey).
							Tooltip(wb.tPeek("ctx.preview.copy_value")).
							PopoverMenu(func(m *ui.Menu) {
								applySquareMenuTheme(m)
								m.Item(wb.tPeek("ctx.preview.copy_value")).OnClick(func() {
									wb.CopyTextToClipboard(copyKey, strings.Trim(copyVal, `"`))
								})
								m.Item(wb.tPeek("ctx.preview.copy_key_path")).OnClick(func() {
									wb.CopyTextToClipboard("JSON", copyKey)
								})
								m.Item(wb.tPeek("ctx.preview.copy_json")).OnClick(func() {
									wb.CopyTextToClipboard("JSON", wb.PreviewText.Peek())
								})
								if e, ok := wb.activePreviewEntry(); ok {
									m.Separator()
									m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() { wb.LoadPreviewSourceAsync(e.ID) })
									m.Item(wb.tPeek("ctx.preview.edit_file")).OnClick(func() { wb.LoadPreviewEditAsync(e.ID) })
								}
								wb.appendCommonPreviewFileMenuItems(m, true)
							}).
							OnClick(func() {
								wb.CopyTextToClipboard(copyKey, strings.Trim(copyVal, `"`))
							}).
							Style(
								s.Width(s.Fill),
								s.Height(22),
								s.Padding(0, 10, 0, 25+indent),
								s.Gap(6),
								s.Align(s.Center),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								if r.KeyLabel != "" {
									ui.Text(r.KeyLabel+":").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Hex("#60a5fa")), s.Shrink(0))
								}
								ui.Text(r.ValueText).Style(
									s.Font("monospace"), s.FontSize(10.5), s.TextColor(valCol),
									s.SingleLine(true), s.Grow(1), s.MinWidth(0),
								)
							})
					},
				).RowHeight(22).Selectable().
					PopoverMenu(func(m *ui.Menu) {
						applySquareMenuTheme(m)
						m.EditItems()
						m.Separator()
						m.Item(wb.tPeek("ctx.preview.copy_json")).OnClick(func() {
							wb.CopyTextToClipboard("JSON", wb.PreviewText.Peek())
						})
						if e, ok := wb.activePreviewEntry(); ok {
							m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() { wb.LoadPreviewSourceAsync(e.ID) })
							m.Item(wb.tPeek("ctx.preview.edit_file")).OnClick(func() { wb.LoadPreviewEditAsync(e.ID) })
						}
						wb.appendCommonPreviewFileMenuItems(m, true)
					}).
					Style(
						s.Width(s.Fill),
						s.Height(0),
						s.Grow(1),
						s.MinHeight(0),
						s.Padding(4, 0),
					)
			})
		})
}

// --- 5. Upstream nothing/hexview 16-Byte Hex + ASCII Viewer & In-Place Byte Patching ---

func (wb *Workbench) renderFullHeightHexPreview() {
	st := wb.HexState
	if st == nil {
		return
	}

	ui.Column().
		Label("Preview Hex Container").
		Focusable().
		PopoverMenu(func(m *ui.Menu) {
			applySquareMenuTheme(m)
			raw := st.Data.Peek()
			hasData := len(raw) > 0
			writable, _, _ := wb.Session.CanMutateInPlace()
			editing := wb.PreviewHexEditMode.Peek()
			dirtyCount := len(wb.PreviewHexDirty.Peek())

			m.Item(wb.tPeek("preview.hex.copy_hex") + " (Ctrl+C)").Disabled(!hasData).OnClick(func() {
				wb.CopySelectedHexBytes(false)
			})
			m.Item(wb.tPeek("preview.hex.copy_ascii") + " (Ctrl+Shift+C)").Disabled(!hasData).OnClick(func() {
				wb.CopySelectedHexBytes(true)
			})
			m.Item(wb.tPeek("ctx.preview.paste_hex")).Disabled(!hasData || !writable).OnClick(func() {
				wb.PasteHexBytesFromClipboard()
			})
			m.Item(wb.tPeek("ctx.preview.select_all")).Disabled(!hasData).OnClick(func() {
				st.CursorOffset.Set(0)
				st.SelectEnd.Set(len(raw) - 1)
				wb.PreviewHexNibble.Set(0)
			})
			m.Separator()
			editLbl := wb.tPeek("ctx.preview.edit_bytes")
			if editing {
				editLbl = wb.tPeek("ctx.preview.stop_edit_bytes")
			}
			m.Item(editLbl).Disabled(!hasData || !writable).OnClick(func() {
				wb.ToggleHexEditMode()
			})
			m.Item(wb.tPeek("ctx.preview.undo")).Disabled(!wb.CanUndoHex()).OnClick(func() {
				wb.UndoHexEdit()
			})
			m.Item(wb.tPeek("ctx.preview.redo")).Disabled(!wb.CanRedoHex()).OnClick(func() {
				wb.RedoHexEdit()
			})
			m.Item(wb.tPeek("ctx.preview.save_archive")).Disabled(!writable || !editing || dirtyCount == 0).OnClick(func() {
				wb.SavePreviewEditToArchive()
			})
			m.Item(wb.tPeek("ctx.preview.revert")).Disabled(dirtyCount == 0).OnClick(func() {
				wb.RevertPreviewEdits()
			})
			if e, ok := wb.activePreviewEntry(); ok {
				m.Separator()
				m.Item(wb.tPeek("ctx.preview.view_ascii")).OnClick(func() {
					wb.LoadPreviewASCIIAsync(e.ID)
				})
			}
			wb.appendCommonPreviewFileMenuItems(m, false)
		}).
		OnKey(func(ev ui.KeyEvent) bool {
			raw := st.Data.Peek()
			n := len(raw)
			if n == 0 {
				return false
			}
			ctrl := ev.Mods == ui.Ctrl || ev.Mods == ui.Super
			ctrlShift := ev.Mods == (ui.Ctrl|ui.Shift) || ev.Mods == (ui.Super|ui.Shift)
			switch {
			case ctrl && ev.Key == ui.KeyC:
				wb.CopySelectedHexBytes(false)
				return true
			case ctrlShift && ev.Key == ui.KeyC:
				wb.CopySelectedHexBytes(true)
				return true
			case ctrl && ev.Key == ui.KeyV:
				wb.PasteHexBytesFromClipboard()
				return true
			case ctrl && ev.Key == ui.KeyA:
				st.CursorOffset.Set(0)
				st.SelectEnd.Set(n - 1)
				wb.PreviewHexNibble.Set(0)
				return true
			case ctrl && ev.Key == ui.KeyZ:
				return wb.UndoHexEdit()
			case (ctrlShift && ev.Key == ui.KeyZ) || (ev.Mods == ui.Ctrl && ev.Key == ui.KeyY):
				return wb.RedoHexEdit()
			case ctrl && ev.Key == ui.KeyS && wb.PreviewHexEditMode.Peek():
				wb.SavePreviewEditToArchive()
				return true
			}

			// Arrow navigation (with Shift extending selection range)
			delta := 0
			switch ev.Key {
			case ui.KeyLeft:
				delta = -1
			case ui.KeyRight:
				delta = 1
			case ui.KeyUp:
				delta = -16
			case ui.KeyDown:
				delta = 16
			}
			if delta != 0 && (ev.Mods == 0 || ev.Mods == ui.Shift) {
				if ev.Mods == ui.Shift {
					nextEnd := min(max(st.SelectEnd.Peek()+delta, 0), n-1)
					st.SelectEnd.Set(nextEnd)
				} else {
					nextCur := min(max(st.CursorOffset.Peek()+delta, 0), n-1)
					st.JumpToOffset(nextCur)
					wb.PreviewHexNibble.Set(0)
				}
				return true
			}

			// Direct hex nibble overwrite when Hex Edit Mode is active
			if wb.PreviewHexEditMode.Peek() && (ev.Mods == 0 || ev.Mods == ui.Shift) {
				if nib, ok := hexKeyToNibble(ev.Key); ok {
					if wb.ApplyHexEditNibble(nib) {
						st.JumpToOffset(st.CursorOffset.Peek())
						return true
					}
				}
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
			// Compact Archive Hex Action Bar: Copy Hex/ASCII + In-Place Edit Bytes / Revert / Save to Archive
			ui.Row().Style(
				s.Width(s.Fill),
				s.Wrap(true),
				s.Shrink(0),
				s.Padding(4, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Surface.Alpha(0.65)),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = wb.Language.Get()
					editing := wb.PreviewHexEditMode.Get()
					dirtyCount := len(wb.PreviewHexDirty.Get())
					ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Wrap(true)).Children(func() {
						renderSquareHeaderBtn(wb.tPeek("preview.hex.copy_hex"), icons.Copy, wb.tPeek("preview.hex.copy_hex")+" (Ctrl+C)", func() {
							wb.CopySelectedHexBytes(false)
						})
						renderSquareHeaderBtn(wb.tPeek("preview.hex.copy_ascii"), nil, wb.tPeek("preview.hex.copy_ascii")+" (Ctrl+Shift+C)", func() {
							wb.CopySelectedHexBytes(true)
						})
					})

					ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Wrap(true)).Children(func() {
						editBg := s.Palette.Background
						editFg := s.Palette.Text
						editBd := s.Palette.BorderStrong
						editLbl := wb.tPeek("preview.hex.edit_bytes")
						if editing {
							editBg = s.Hex("#f59e0b").Alpha(0.20)
							editFg = s.Hex("#fbbf24")
							editBd = s.Hex("#f59e0b")
							editLbl = wb.tPeek("preview.hex.editing")
						}
						ui.ButtonBase().
							Label("Hex Edit Mode Toggle").
							Tooltip(wb.tPeek("preview.hex.edit_bytes")+" (0-9 / A-F)").
							OnClick(func() { wb.ToggleHexEditMode() }).
							Style(
								s.Height(20), s.Padding(0, 6), s.Gap(4), s.Radius(0),
								s.Align(s.Center), s.Justify(s.Center),
								s.Background(editBg), s.TextColor(editFg),
								s.BorderWidth(1), s.BorderColor(editBd),
								s.Cursor(s.CursorPointer), s.Shrink(0),
							).
							Children(func() {
								ui.Icon(icons.Edit).Style(s.Width(10), s.Height(10))
								ui.Text(editLbl).Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.SingleLine(true))
							})

						if editing && dirtyCount > 0 {
							renderSquareHeaderBtn(wb.tPeek("preview.edit.revert"), icons.Refresh, wb.tPeek("preview.edit.revert"), func() {
								wb.RevertPreviewEdits()
							})
							ui.ButtonBase().
								Label("Hex Save To Archive").
								Tooltip(wb.tPeek("preview.edit.save")+" (Ctrl+S)").
								OnClick(func() { wb.SavePreviewEditToArchive() }).
								Style(
									s.Height(20), s.Padding(0, 7), s.Gap(4), s.Radius(0),
									s.Align(s.Center), s.Justify(s.Center),
									s.Background(s.Palette.Accent), s.TextColor(s.Hex("#ffffff")),
									s.BorderWidth(1), s.BorderColor(s.Palette.Accent),
									s.Cursor(s.CursorPointer), s.Shrink(0),
								).
								Children(func() {
									ui.Icon(icons.Save).Style(s.Width(10), s.Height(10))
									ui.Text(fmt.Sprintf("%s (%dB)", wb.tPeek("preview.edit.save"), dirtyCount)).
										Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.SingleLine(true))
								})
						}
					})
				})
			})

			// Upstream nothing/hexview v0.5.1 (virtualized 16-byte/row grid, glitch-free drag selection,
			// Offset Jump, HEX/ASCII pattern search, narrow-pane horizontal scroll, and LE/BE Data Inspector).
			ui.Column().Style(
				s.Width(s.Fill),
				s.Height(0),
				s.Grow(1),
				s.MinHeight(0),
				s.Padding(6),
			).Children(func() {
				ui.Dynamic(func() {
					// Only remount when in-place byte patches change (never during click/drag/scroll!)
					_ = wb.PreviewHexDirty.Get()
					opts := hexview.DefaultOptions()
					opts.ShowInspector = true
					opts.FillHeight = true
					opts.OnSelectByte = func(_ int, _ byte) {
						wb.PreviewHexNibble.Set(0)
					}
					hexview.Render(st, opts)
				})
			})
		})
}

func hexKeyToNibble(k ui.Key) (byte, bool) {
	switch k {
	case ui.Key0:
		return 0x0, true
	case ui.Key1:
		return 0x1, true
	case ui.Key2:
		return 0x2, true
	case ui.Key3:
		return 0x3, true
	case ui.Key4:
		return 0x4, true
	case ui.Key5:
		return 0x5, true
	case ui.Key6:
		return 0x6, true
	case ui.Key7:
		return 0x7, true
	case ui.Key8:
		return 0x8, true
	case ui.Key9:
		return 0x9, true
	case ui.KeyA:
		return 0xa, true
	case ui.KeyB:
		return 0xb, true
	case ui.KeyC:
		return 0xc, true
	case ui.KeyD:
		return 0xd, true
	case ui.KeyE:
		return 0xe, true
	case ui.KeyF:
		return 0xf, true
	default:
		return 0, false
	}
}

// --- Zone 3: Slim 24px VFS Status Bar + Collapsible VFS Details Drawer ---

func (wb *Workbench) renderPreviewFooterBar() {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Shrink(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Collapsible VFS Entry Details Drawer (hidden by default so content gets maximum height!)
		ui.Show(wb.PreviewShowDetails.Get, func() {
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				fid := wb.FocusedID.Get()
				if fid < 0 {
					return
				}
				e, ok := wb.Session.EntryAt(vfs.EntryID(fid))
				if !ok {
					return
				}
				renderCollapsibleVFSDetailsDrawer(wb, e)
			})
		})

		// Ultra-Slim 24px Status Strip
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(24),
			s.Padding(0, 10),
			s.Gap(8),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.ArchiveEpoch.Get()
				fid := wb.FocusedID.Get()
				if fid < 0 {
					ui.Text(func() string { return wb.t("preview.footer.ready") }).
						Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					return
				}
				e, ok := wb.Session.EntryAt(vfs.EntryID(fid))
				if !ok {
					return
				}
				rawSz := explorer.FormatSize(max(e.UncompressedSize, 0))
				compPart := ""
				if e.CompressedSize >= 0 {
					compPart = " -> " + explorer.FormatSize(e.CompressedSize)
				}
				line := fmt.Sprintf("OFF 0x%X · CRC %08X · %s · %s · %s%s",
					max(e.PhysicalOffset, 0), e.CRC32, e.Mode.String(), e.Method, rawSz, compPart)
				ui.Text(line).
					Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
			})

			ui.Dynamic(func() {
				if wb.FocusedID.Get() < 0 {
					return
				}
				open := wb.PreviewShowDetails.Get()
				ic := icons.ChevronUp
				if open {
					ic = icons.ChevronDown
				}
				ui.ButtonBase().
					Label("Preview Details Toggle").
					Tooltip(wb.tPeek("preview.tip.details")).
					OnClick(func() { wb.PreviewShowDetails.Update(func(v bool) bool { return !v }) }).
					Style(
						s.Height(18),
						s.Padding(0, 6),
						s.Gap(3),
						s.Radius(0),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Text(func() string { return wb.t("preview.details") }).Style(s.FontSize(9.5), s.FontWeight(s.Semibold))
						ui.Icon(ic).Style(s.Width(10), s.Height(10))
					})
			})
		})
	})
}

func renderCollapsibleVFSDetailsDrawer(wb *Workbench, e vfs.Entry) {
	encLabel := wb.tPeek("preview.detail.enc_none")
	if e.Flags&vfs.EntryFlagEncrypted != 0 {
		encLabel = wb.tPeek("preview.detail.enc_yes")
	}
	packedStr := "—"
	if e.CompressedSize >= 0 {
		packedStr = explorer.FormatSize(e.CompressedSize)
	}
	rows := []struct {
		k1, v1 string
		k2, v2 string
	}{
		{wb.tPeek("preview.detail.codec"), e.Method, wb.tPeek("preview.detail.stream"), fmt.Sprintf("%d", e.StreamID)},
		{wb.tPeek("preview.detail.offset"), fmt.Sprintf("0x%X (%d)", max(e.PhysicalOffset, 0), e.PhysicalOffset), wb.tPeek("preview.detail.crc32"), fmt.Sprintf("%08X", e.CRC32)},
		{wb.tPeek("preview.detail.mode"), e.Mode.String(), wb.tPeek("preview.detail.enc"), encLabel},
		{wb.tPeek("preview.detail.raw"), explorer.FormatSize(max(e.UncompressedSize, 0)), wb.tPeek("preview.detail.packed"), packedStr},
		{wb.tPeek("preview.detail.modified"), e.ModTime.Format("2006-01-02 15:04:05"), wb.tPeek("preview.detail.id"), fmt.Sprintf("#%d", e.ID)},
	}

	ui.Column().
		Label("Preview Details Drawer").
		Selectable().
		PopoverMenu(func(m *ui.Menu) {
			applySquareMenuTheme(m)
			m.EditItems()
			m.Separator()
			m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
				wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), e.Path)
			})
			m.Item(wb.tPeek("ctx.copy_crc32")).OnClick(func() {
				wb.CopyTextToClipboard("CRC-32", fmt.Sprintf("%08X", e.CRC32))
			})
		}).
		Style(
			s.Width(s.Fill),
			s.Padding(8, 10),
			s.Gap(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).
		Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
				ui.Text(e.Path).
					Style(s.Font("monospace"), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				renderSquareHeaderBtn(wb.tPeek("preview.copy_path"), icons.Copy, wb.tPeek("preview.copy_path"), func() {
					wb.CopyTextToClipboard("entry path", e.Path)
				})
			})
			for _, r := range rows {
				ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.Center)).Children(func() {
					ui.Row().Style(s.Grow(1), s.Basis(0), s.MinWidth(0), s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.Text(r.k1).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Width(68), s.Shrink(0))
						ui.Text(r.v1).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					})
					ui.Row().Style(s.Grow(1), s.Basis(0), s.MinWidth(0), s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.Text(r.k2).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Width(68), s.Shrink(0))
						ui.Text(r.v2).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					})
				})
			}
		})
}
