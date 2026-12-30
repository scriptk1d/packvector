// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func (wb *Workbench) beginSalvageCtx() context.Context {
	wb.salvageMu.Lock()
	defer wb.salvageMu.Unlock()
	if wb.salvageCancel != nil {
		wb.salvageCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	wb.salvageCancel = cancel
	return ctx
}

func (wb *Workbench) cancelSalvageOp() {
	wb.salvageMu.Lock()
	cancel := wb.salvageCancel
	wb.salvageCancel = nil
	wb.salvageMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// OpenSalvageModal opens the interactive archive salvage & local-header repair scanner UI.
func (wb *Workbench) OpenSalvageModal(targetPath string) {
	if strings.TrimSpace(targetPath) == "" {
		targetPath = wb.activeRootDiskPath()
	}
	wb.SalvageBusy.Set(false)
	wb.SalvageEntries.Set(nil)
	wb.SalvageSelected.Set(map[vfs.EntryID]bool{})
	if targetPath != "" {
		wb.SalvagePath.Set(targetPath)
		wb.SalvageStatus.Set(wb.tPeek("salvage.ready_scan", filepath.Base(targetPath)))
	} else {
		wb.SalvagePath.Set("")
		wb.SalvageStatus.Set(wb.tPeek("salvage.pick_prompt"))
	}
	wb.SalvageModal.Set(true)
	if targetPath != "" {
		wb.ScanArchiveForSalvage()
	}
}

// BrowseArchiveForSalvage opens a native file picker to select a damaged archive for header salvage scanning.
func (wb *Workbench) BrowseArchiveForSalvage() {
	if wb.PickOpenArchive == nil {
		return
	}
	go func() {
		p, err := wb.PickOpenArchive()
		if err != nil || strings.TrimSpace(p) == "" {
			return
		}
		wb.postUI(func() {
			wb.SalvagePath.Set(p)
			wb.ScanArchiveForSalvage()
		})
	}()
}

// ScanArchiveForSalvage invokes vfs.OpenOptions{Salvage: true} (including ZIP Local File Header
// signature recovery) on the selected file and lists all recoverable members.
func (wb *Workbench) ScanArchiveForSalvage() {
	targetPath := strings.TrimSpace(wb.SalvagePath.Peek())
	if targetPath == "" || wb.SalvageBusy.Peek() {
		return
	}
	wb.SalvageBusy.Set(true)
	wb.SalvageStatus.Set(wb.tPeek("salvage.scanning"))
	ctx := wb.beginSalvageCtx()

	run := func() {
		src, err := vfs.OpenLocalArchiveSource(targetPath)
		if err != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.SalvageStatus.Set(err.Error())
			})
			return
		}
		defer src.Close()

		ar, oErr := vfs.DefaultRegistry.Open(ctx, src.Reader, vfs.OpenOptions{
			Name:     src.LogicalName,
			Size:     src.TotalSize,
			Salvage:  true,
			Password: wb.InteractivePasswordProvider(),
		})
		if oErr != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				if errors.Is(oErr, context.Canceled) {
					wb.SalvageStatus.Set("Canceled.")
					return
				}
				wb.SalvageStatus.Set(oErr.Error())
				wb.SalvageEntries.Set(nil)
			})
			return
		}
		entries := append([]vfs.Entry(nil), ar.Entries()...)
		_ = ar.Close()

		sel := make(map[vfs.EntryID]bool, len(entries))
		for i := range entries {
			if !entries[i].IsDir() {
				sel[entries[i].ID] = true
			}
		}
		wb.postUI(func() {
			wb.SalvageBusy.Set(false)
			wb.SalvageEntries.Set(entries)
			wb.SalvageSelected.Set(sel)
			wb.SalvageStatus.Set(wb.tPeek("salvage.found_summary", len(entries), filepath.Base(targetPath)))
		})
	}

	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// MountSalvagedInSession opens the salvaged archive in the active workbench browser so every
// recovered file can be previewed, searched, audited, or extracted directly.
func (wb *Workbench) MountSalvagedInSession() {
	targetPath := strings.TrimSpace(wb.SalvagePath.Peek())
	if targetPath == "" {
		return
	}
	wb.SalvageModal.Set(false)
	wb.CancelActiveLoad()
	ctx, seq := wb.beginLoadOperation("Salvage Mount", filepath.Base(targetPath))
	go func() {
		err := wb.Session.OpenRootFileWithSalvage(ctx, targetPath, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		wb.finishLoadOperation(seq)
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push(wb.tPeek("salvage.title"), err.Error(), feedback.ToneDanger)
				return
			}
			var sz int64
			if st, sErr := os.Stat(targetPath); sErr == nil {
				sz = st.Size()
			}
			_, caps, _, _ := wb.Session.ActiveLayerMeta()
			wb.RecordRecentArchive(targetPath, caps.FormatID, sz)
			wb.afterLayerChanged()
			wb.ToastMgr.Push(wb.tPeek("salvage.title"), wb.tPeek("salvage.mounted_msg", filepath.Base(targetPath)), feedback.ToneSuccess)
		})
	}()
}

// ExtractSelectedSalvaged extracts selected entries from the salvaged archive into a target directory.
func (wb *Workbench) ExtractSelectedSalvaged() {
	targetPath := strings.TrimSpace(wb.SalvagePath.Peek())
	if targetPath == "" || wb.SalvageBusy.Peek() {
		return
	}
	selMap := wb.SalvageSelected.Peek()
	var ids []vfs.EntryID
	for _, e := range wb.SalvageEntries.Peek() {
		if selMap[e.ID] {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) == 0 {
		wb.ToastMgr.Push(wb.tPeek("salvage.title"), wb.tPeek("salvage.none_selected"), feedback.ToneWarning)
		return
	}

	pickDest := wb.PickExtractDir
	go func() {
		destDir := filepath.Dir(targetPath)
		if pickDest != nil {
			picked, err := pickDest(destDir)
			if err != nil || strings.TrimSpace(picked) == "" {
				return
			}
			destDir = picked
		}
		ctx := wb.beginSalvageCtx()
		wb.postUI(func() { wb.SalvageBusy.Set(true) })

		src, sErr := vfs.OpenLocalArchiveSource(targetPath)
		if sErr != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.ToastMgr.Push(wb.tPeek("salvage.title"), sErr.Error(), feedback.ToneDanger)
			})
			return
		}
		defer src.Close()
		ar, oErr := vfs.DefaultRegistry.Open(ctx, src.Reader, vfs.OpenOptions{
			Name:     src.LogicalName,
			Size:     src.TotalSize,
			Salvage:  true,
			Password: wb.InteractivePasswordProvider(),
		})
		if oErr != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.ToastMgr.Push(wb.tPeek("salvage.title"), oErr.Error(), feedback.ToneDanger)
			})
			return
		}
		defer ar.Close()

		rw, rwErr := security.NewRootWriter(destDir, security.RootWriterOptions{
			Policy: security.ParseConflictPolicy("rename"),
		})
		if rwErr != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.ToastMgr.Push(wb.tPeek("salvage.title"), rwErr.Error(), feedback.ToneDanger)
			})
			return
		}

		recovered := 0
		entryByID := make(map[vfs.EntryID]vfs.Entry, len(ar.Entries()))
		for _, e := range ar.Entries() {
			entryByID[e.ID] = e
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				break
			}
			e, ok := entryByID[id]
			if !ok || e.IsDir() {
				continue
			}
			rc, rErr := ar.OpenEntry(ctx, id)
			if rErr != nil {
				continue
			}
			if rw.ConsumeEntry(ctx, &e, rc) == nil {
				recovered++
			}
			_ = rc.Close()
		}
		_ = rw.Finalize(ctx)

		wb.postUI(func() {
			wb.SalvageBusy.Set(false)
			msg := wb.tPeek("salvage.extracted_msg", recovered, destDir)
			wb.SalvageStatus.Set(msg)
			wb.ToastMgr.Push(wb.tPeek("salvage.title"), msg, feedback.ToneSuccess)
		})
	}()
}

// RepackSelectedSalvaged rebuilds a clean, valid ZIP container from salvaged entries.
func (wb *Workbench) RepackSelectedSalvaged() {
	targetPath := strings.TrimSpace(wb.SalvagePath.Peek())
	if targetPath == "" || wb.SalvageBusy.Peek() {
		return
	}
	selMap := wb.SalvageSelected.Peek()
	var ids []vfs.EntryID
	for _, e := range wb.SalvageEntries.Peek() {
		if selMap[e.ID] {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) == 0 {
		wb.ToastMgr.Push(wb.tPeek("salvage.title"), wb.tPeek("salvage.none_selected"), feedback.ToneWarning)
		return
	}

	defaultOut := strings.TrimSuffix(targetPath, filepath.Ext(targetPath)) + ".repaired.zip"
	pickSave := wb.PickSaveArchive
	go func() {
		outPath := defaultOut
		if pickSave != nil {
			picked, err := pickSave(defaultOut)
			if err != nil || strings.TrimSpace(picked) == "" {
				return
			}
			outPath = picked
		}
		ctx := wb.beginSalvageCtx()
		wb.postUI(func() {
			wb.SalvageBusy.Set(true)
			wb.SalvageStatus.Set(wb.tPeek("salvage.repacking"))
		})

		src, sErr := vfs.OpenLocalArchiveSource(targetPath)
		if sErr != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.SalvageStatus.Set(sErr.Error())
			})
			return
		}
		defer src.Close()
		ar, oErr := vfs.DefaultRegistry.Open(ctx, src.Reader, vfs.OpenOptions{
			Name:     src.LogicalName,
			Size:     src.TotalSize,
			Salvage:  true,
			Password: wb.InteractivePasswordProvider(),
		})
		if oErr != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.SalvageStatus.Set(oErr.Error())
			})
			return
		}
		defer ar.Close()

		tmpF, cErr := os.CreateTemp(filepath.Dir(outPath), ".packvector-salvage-*.zip")
		if cErr != nil {
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.SalvageStatus.Set(cErr.Error())
			})
			return
		}
		tmpName := tmpF.Name()
		aw, wErr := vfs.DefaultRegistry.Create(ctx, "zip", tmpF, vfs.WriteOptions{CodecID: "deflate", Level: 6})
		if wErr != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpName)
			wb.postUI(func() {
				wb.SalvageBusy.Set(false)
				wb.SalvageStatus.Set(wErr.Error())
			})
			return
		}

		entryByID := make(map[vfs.EntryID]vfs.Entry, len(ar.Entries()))
		for _, e := range ar.Entries() {
			entryByID[e.ID] = e
		}
		buf := vfs.GetLargeBuf()
		recovered := 0
		for _, id := range ids {
			e, ok := entryByID[id]
			if !ok || e.IsDir() {
				continue
			}
			rc, rErr := ar.OpenEntry(ctx, id)
			if rErr != nil {
				continue
			}
			ew, ewErr := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             e.Path,
				UncompressedSize: max(e.UncompressedSize, 0),
				ModTime:          e.ModTime,
				Mode:             e.Mode,
			})
			if ewErr == nil {
				if _, cpErr := io.CopyBuffer(ew, rc, buf); cpErr == nil {
					recovered++
				}
				_ = ew.Close()
			}
			_ = rc.Close()
		}
		vfs.PutLargeBuf(buf)
		_ = aw.Close()
		_ = tmpF.Sync()
		_ = tmpF.Close()
		_ = os.Rename(tmpName, outPath)

		wb.postUI(func() {
			wb.SalvageBusy.Set(false)
			msg := wb.tPeek("salvage.repacked_msg", recovered, filepath.Base(outPath))
			wb.SalvageStatus.Set(msg)
			wb.ToastMgr.Push(wb.tPeek("salvage.title"), msg, feedback.ToneSuccess)
		})
	}()
}

func (wb *Workbench) renderSalvageModal() {
	ui.Show(wb.SalvageModal.Get, func() {
		ui.Box().
			OnClick(func() {
				if !wb.SalvageBusy.Peek() {
					wb.SalvageModal.Set(false)
				}
			}).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.56)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(660),
						s.MaxWidth(s.Percent(94)),
						s.MaxHeight(s.Percent(88)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						// Header
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Shield).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Text(wb.tPeek("salvage.title")).
									Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							})
							renderSquareHeaderBtn("", icons.Close, wb.tPeek("modal.close"), func() {
								if wb.SalvageBusy.Peek() {
									wb.cancelSalvageOp()
								} else {
									wb.SalvageModal.Set(false)
								}
							})
						})

						// Body
						ui.Column().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0), s.Padding(12, 16), s.Gap(10)).Children(func() {
							// Target Archive Picker Row
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
								ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
									input.Text(wb.SalvagePath, input.TextOptions{
										Placeholder: "/path/to/damaged.zip",
										Font:        "monospace",
										OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
									})
								})
								renderSquareToolbarButton(wb.tPeek("salvage.browse"), wb.tPeek("salvage.browse"), icons.FolderOpen, false, func() {
									wb.BrowseArchiveForSalvage()
								})
								renderSquareToolbarButton(wb.tPeek("salvage.scan"), wb.tPeek("salvage.scan"), icons.Search, true, func() {
									wb.ScanArchiveForSalvage()
								})
							})

							// Status banner
							ui.Dynamic(func() {
								st := strings.TrimSpace(wb.SalvageStatus.Get())
								if st == "" {
									return
								}
								ui.Box().Style(
									s.Width(s.Fill), s.Padding(8, 10),
									s.Background(s.Palette.Background),
									s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text(st).Style(s.FontSize(11), s.TextColor(s.Palette.Text))
								})
							})

							// Recoverable entries list
							ui.Column().Style(
								s.Width(s.Fill), s.Grow(1), s.Height(260), s.Overflow(s.Scroll),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Dynamic(func() {
									entries := wb.SalvageEntries.Get()
									sel := wb.SalvageSelected.Get()
									if len(entries) == 0 {
										ui.Box().Style(s.Width(s.Fill), s.Height(258), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
											ui.Text(wb.tPeek("salvage.empty")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
										})
										return
									}
									limit := min(len(entries), 300)
									for i := range limit {
										e := entries[i]
										if e.IsDir() {
											continue
										}
										checked := sel[e.ID]
										eid := e.ID
										ui.Row().
											OnClick(func() {
												cur := wb.SalvageSelected.Peek()
												next := make(map[vfs.EntryID]bool, len(cur))
												for k, v := range cur {
													next[k] = v
												}
												next[eid] = !checked
												wb.SalvageSelected.Set(next)
											}).
											Style(
												s.Width(s.Fill), s.Padding(5, 10), s.Align(s.Center), s.Justify(s.SpaceBetween),
												s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border.Alpha(0.5)),
												s.Cursor(s.CursorPointer),
											).
											Children(func() {
												ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Align(s.Center), s.Gap(8)).Children(func() {
													mark := "[ ]"
													col := s.Palette.TextMuted
													if checked {
														mark = "[x]"
														col = s.Palette.Accent
													}
													ui.Text(mark).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(col))
													ui.Text(e.Path).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
												})
												ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
													badge.Pill(e.Method, badge.ToneNeutral)
													ui.Text(explorer.FormatSize(max(e.UncompressedSize, 0))).
														Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
												})
											})
									}
								})
							})
						})

						// Footer Actions
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								renderSquareToolbarButton(wb.tPeek("salvage.btn_mount"), wb.tPeek("salvage.btn_mount"), icons.FolderOpen, false, func() {
									wb.MountSalvagedInSession()
								})
								renderSquareToolbarButton(wb.tPeek("salvage.btn_extract"), wb.tPeek("salvage.btn_extract"), icons.Download, false, func() {
									wb.ExtractSelectedSalvaged()
								})
							})
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								renderSquareToolbarButton(wb.tPeek("modal.close"), wb.tPeek("modal.close"), nil, false, func() {
									wb.SalvageModal.Set(false)
								})
								renderSquareToolbarButton(wb.tPeek("salvage.btn_repack"), wb.tPeek("salvage.btn_repack"), icons.Save, true, func() {
									wb.RepackSelectedSalvaged()
								})
							})
						})
					})
			})
	})
}
