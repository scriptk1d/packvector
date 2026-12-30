// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/hexview"
	"github.com/scriptk1d/nothing/icons"
)

type jsonFlatRow struct {
	Path      string
	Depth     int
	KeyLabel  string
	ValueText string
	ValueKind string // "obj", "arr", "str", "num", "bool", "null"
	IsOpen    bool
	Summary   string
}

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
										writable, _, _ := wb.Session.CanMutateInPlace()
										m.Separator()
										m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() { wb.LoadPreviewSourceAsync(e.ID) })
										m.Item(wb.tPeek("ctx.preview.edit_file")).Disabled(!writable).OnClick(func() { wb.LoadPreviewEditAsync(e.ID) })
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
									writable, _, _ := wb.Session.CanMutateInPlace()
									m.Separator()
									m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() { wb.LoadPreviewSourceAsync(e.ID) })
									m.Item(wb.tPeek("ctx.preview.edit_file")).Disabled(!writable).OnClick(func() { wb.LoadPreviewEditAsync(e.ID) })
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
							writable, _, _ := wb.Session.CanMutateInPlace()
							m.Item(wb.tPeek("ctx.preview.view_source")).OnClick(func() { wb.LoadPreviewSourceAsync(e.ID) })
							m.Item(wb.tPeek("ctx.preview.edit_file")).Disabled(!writable).OnClick(func() { wb.LoadPreviewEditAsync(e.ID) })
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
					_ = wb.ArchiveEpoch.Get()
					writable, _, reason := wb.Session.CanMutateInPlace()
					hasData := wb.HexState != nil && len(wb.HexState.Data.Get()) > 0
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
						hexEditDisabled := !writable || !hasData
						editTip := wb.tPeek("preview.hex.edit_bytes") + " (0-9 / A-F)"
						if !writable && reason != "" {
							editTip = reason
						}
						editBg := s.Palette.Background
						editFg := s.Palette.Text
						editBd := s.Palette.BorderStrong
						editLbl := wb.tPeek("preview.hex.edit_bytes")
						editCursor := s.CursorPointer
						editOpacity := float32(1)
						if editing && !hexEditDisabled {
							editBg = s.Hex("#f59e0b").Alpha(0.20)
							editFg = s.Hex("#fbbf24")
							editBd = s.Hex("#f59e0b")
							editLbl = wb.tPeek("preview.hex.editing")
						} else if hexEditDisabled {
							editBg = s.Palette.Surface
							editFg = s.Palette.TextMuted
							editBd = s.Palette.Border
							editCursor = s.CursorDefault
							editOpacity = 0.45
						}
						ui.ButtonBase().
							Label("Hex Edit Mode Toggle").
							Tooltip(editTip).
							Disabled(hexEditDisabled).
							OnClick(func() { wb.ToggleHexEditMode() }).
							Style(
								s.Height(20), s.Padding(0, 6), s.Gap(4), s.Radius(0),
								s.Align(s.Center), s.Justify(s.Center),
								s.Background(editBg), s.TextColor(editFg),
								s.BorderWidth(1), s.BorderColor(editBd),
								s.Opacity(editOpacity),
								s.Cursor(editCursor), s.Shrink(0),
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
