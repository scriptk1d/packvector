// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"path"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type previewModeTab struct {
	Key      string
	Label    string
	Tooltip  string
	Active   bool
	Disabled bool
	OnClick  func()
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
						hoverStyle := s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text))
						cursor := s.CursorPointer
						opacity := float32(1)
						if tCopy.Active {
							bg = s.Palette.Accent
							fg = s.Hex("#ffffff")
						} else if tCopy.Disabled {
							hoverStyle = s.Opacity(0.45)
							cursor = s.CursorDefault
							opacity = 0.45
						}
						leftBorder := float32(0)
						if i > 0 {
							leftBorder = 1
						}
						ui.ButtonBase().
							Label("Preview Mode: "+tCopy.Key).
							Tooltip(tCopy.Tooltip).
							Disabled(tCopy.Disabled).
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
								hoverStyle,
								s.Opacity(opacity),
								s.Cursor(cursor),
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

	writable, _, _ := wb.Session.CanMutateInPlace()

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
				Key:      "Edit",
				Label:    wb.tPeek("preview.mode.edit"),
				Tooltip:  wb.tPeek("preview.mode.edit"),
				Active:   kind == PreviewEdit,
				Disabled: !writable,
				OnClick:  func() { wb.LoadPreviewEditAsync(id) },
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
				Key:      "Edit",
				Label:    wb.tPeek("preview.mode.edit"),
				Tooltip:  "Edit file in memory and save directly back into archive (Ctrl+S)",
				Active:   kind == PreviewEdit,
				Disabled: !writable,
				OnClick:  func() { wb.LoadPreviewEditAsync(id) },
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
				Key:      "Edit",
				Label:    wb.tPeek("preview.mode.edit"),
				Tooltip:  "Edit JSON in memory and save directly back into archive (Ctrl+S)",
				Active:   kind == PreviewEdit,
				Disabled: !writable,
				OnClick:  func() { wb.LoadPreviewEditAsync(id) },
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
				Key:      "Edit",
				Label:    wb.tPeek("preview.mode.edit"),
				Tooltip:  "Edit file in memory and save directly back into archive (Ctrl+S)",
				Active:   kind == PreviewEdit,
				Disabled: !writable,
				OnClick:  func() { wb.LoadPreviewEditAsync(id) },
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
