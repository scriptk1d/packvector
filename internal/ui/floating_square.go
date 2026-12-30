// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"runtime"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/window"

	"github.com/scriptk1d/packvector/internal/appicon"
)

// Composable workspace panel identifiers.
const (
	PaneDirTree   = "dir-tree"
	PaneFiles     = "entry-table"
	PanePreview   = "inline-preview"
	PaneStructure = "structure"
	PaneAudit     = "audit"
	PaneTransfers = "transfers"
	PaneSettings  = "settings"
)

// PaneMeta returns the default English display title and vector icon for a composable workspace panel.
func PaneMeta(paneID string) (title string, icon *ui.SVG) {
	switch paneID {
	case PaneDirTree:
		return "Folders", icons.Folder
	case PaneFiles:
		return "Archive Files", icons.ArchiveZip
	case PanePreview:
		return "File Preview", icons.Eye
	case PaneStructure:
		return "Storage Analysis", icons.Cpu
	case PaneAudit:
		return "Security Check", icons.Shield
	case PaneTransfers:
		return "Transfers", icons.PanelBottom
	case PaneSettings:
		return "Settings", icons.Settings
	default:
		return paneID, icons.Explorer
	}
}

func (wb *Workbench) localizedPaneTitle(paneID string) string {
	switch paneID {
	case PaneDirTree:
		return wb.tPeek("pane.dir_tree")
	case PaneFiles:
		return wb.tPeek("pane.files")
	case PanePreview:
		return wb.tPeek("pane.preview")
	case PaneStructure:
		return wb.tPeek("pane.structure")
	case PaneAudit:
		return wb.tPeek("pane.audit")
	case PaneTransfers:
		return wb.tPeek("pane.transfers")
	case PaneSettings:
		return wb.tPeek("pane.settings")
	default:
		title, _ := PaneMeta(paneID)
		return title
	}
}

// configureFloatingManager wires square-cornered native OS window pop-out and re-docking onto wb.FloatMgr.
func (wb *Workbench) configureFloatingManager() {
	wb.FloatMgr.WrapDetachedView = func(inner func()) {
		if c := ui.Current(); c != nil {
			c.SetMenuPresentation(ui.PopoverMenus)
		}
		nothing.BindThemeAndZoom(wb.ThemeMgr, wb.ZoomCtrl)
		inner()
	}

	// Custom OnDetach preserves crisp square outer corners across platforms while using
	// TitleBarHiddenInset so macOS displays native traffic light buttons and Windows keeps Snap Layouts.
	wb.FloatMgr.OnDetach = func(sw *window.SubWindow) bool {
		if runtime.GOOS == "" {
			return false
		}
		// Only create real OS window when mygo App loop is active; otherwise let headless tests track Detached state.
		if wb.MainWin == nil {
			return true
		}

		winW := max(int(sw.Width.Peek()), max(int(sw.MinWidth), 380))
		winH := max(int(sw.Height.Peek())+32, max(int(sw.MinHeight)+32, 280))
		maxSig := ui.NewSignal(false)

		var osWin *mygo.Window
		osWin = mygo.NewWindow(mygo.WindowOptions{
			Title:             "PackVector - " + sw.Title.Peek(),
			Width:             winW,
			Height:            winH,
			MinWidth:          max(int(sw.MinWidth), 300),
			MinHeight:         max(int(sw.MinHeight)+32, 220),
			TitleBarStyle:     mygo.TitleBarHiddenInset,
			HideWindowButtons: runtime.GOOS != "darwin",
			CornerRadius:      0,
			Content: ui.View(func() {
				var dBar ui.Reader[ui.TitleBar]
				if c := ui.Current(); c != nil {
					c.SetMenuPresentation(ui.PopoverMenus)
					dBar = c.TitleBar()
				}
				nothing.BindThemeAndZoom(wb.ThemeMgr, wb.ZoomCtrl)
				ui.Column().Style(
					s.Width(s.Fill),
					s.Height(s.Fill),
					s.Radius(0),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
				).Children(func() {
					ui.Row().
						DragWindow().
						Style(
							s.Width(s.Fill),
							s.Shrink(0),
							s.Gap(8),
							s.Align(s.Center),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
							s.Dynamic(func() s.Attr {
								var db ui.TitleBar
								if dBar != nil {
									db = dBar.Get()
								}
								dh := max(db.Height, float32(30))
								dLeft := max(db.Left+10, float32(10))
								dRight := db.Right
								return s.Of(s.Height(dh), s.Padding(0, dRight, 0, dLeft))
							}),
						).Children(func() {
						if sw.Icon != nil {
							ui.Icon(sw.Icon).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent))
						}
						ui.Text(func() string { return sw.Title.Get() }).Style(
							s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true),
						)
						ui.Spacer()
						renderSquareHeaderBtn(wb.tPeek("float.dock_split"), icons.DockIn, wb.tPeek("float.dock_split.tip"), func() {
							if osWin != nil {
								osWin.Close()
							}
							wb.FloatMgr.Close(sw.ID)
							wb.DockPanel(sw.ID, layout.SplitRight)
						})
						if runtime.GOOS != "darwin" {
							window.RenderWindowControls(window.WindowControlsConfig{
								Window:    osWin,
								Maximized: maxSig,
							}, 30)
						}
					})

					ui.Box().Style(
						s.Width(s.Fill),
						s.Height(0),
						s.Grow(1),
						s.MinHeight(0),
						s.Overflow(s.Clip),
					).Children(func() {
						wb.renderComposablePaneContent(sw.ID, true)
					})
				})
			}),
		})
		if osWin != nil {
			if runtime.GOOS != "darwin" {
				osWin.SetMenu(mygo.NewMenu(nil))
			}
			EnforceNativeSquareCorners(osWin)
			osWin.OnMaximize(func() { maxSig.Set(true) })
			osWin.OnUnmaximize(func() { maxSig.Set(false) })
			osWin.OnFileDrop(func(ev *mygo.FileDropEvent) {
				if ev != nil && len(ev.Paths) > 0 {
					wb.HandleDroppedPaths(ev.Paths)
				}
			})
			appicon.ApplyWindowIcon(osWin)
			osWin.OnClosed(func() {
				wb.FloatMgr.Close(sw.ID)
			})
		}
		return true
	}
}

// IsPaneDocked reports whether paneID is currently mounted inside the main SplitTree.
func (wb *Workbench) IsPaneDocked(paneID string) bool {
	for _, id := range wb.SplitTree.LeafIDs() {
		if id == paneID {
			return true
		}
	}
	return false
}

// IsPaneFloating reports whether paneID is currently open as a floating or popped-out window.
func (wb *Workbench) IsPaneFloating(paneID string) bool {
	return wb.FloatMgr.Find(paneID) != nil || wb.FloatMgr.IsDetached(paneID)
}

// IsPaneVisible reports whether paneID is visible either docked in SplitTree or floating.
func (wb *Workbench) IsPaneVisible(paneID string) bool {
	return wb.IsPaneDocked(paneID) || wb.IsPaneFloating(paneID)
}

// DockPanel ensures paneID is docked inside the SplitTree in dir relative to the active pane.
func (wb *Workbench) DockPanel(paneID string, dir layout.Direction) {
	wb.dockPanelInternal(paneID, dir, true)
}

func (wb *Workbench) dockPanelInternal(paneID string, dir layout.Direction, triggerPreviewLoad bool) {
	wb.FloatMgr.Close(paneID)
	if wb.IsPaneDocked(paneID) {
		wb.SplitTree.ActivePaneID.Set(paneID)
		return
	}
	leaves := wb.SplitTree.LeafIDs()
	if len(leaves) == 0 {
		wb.SplitTree.Root.Set(layout.NewLeaf(paneID))
		wb.SplitTree.ActivePaneID.Set(paneID)
		return
	}
	anchor := wb.SplitTree.ActivePaneID.Peek()
	if !wb.IsPaneDocked(anchor) {
		anchor = leaves[len(leaves)-1]
	}
	if paneID == PaneDirTree {
		anchor = leaves[0]
		dir = layout.SplitLeft
	} else if paneID == PaneTransfers && dir == "" {
		dir = layout.SplitDown
	} else if dir == "" {
		dir = layout.SplitRight
	}
	wb.SplitTree.Split(anchor, paneID, dir)
	if paneID == PaneDirTree {
		if root := wb.SplitTree.Root.Peek(); root != nil && root.Pct != nil {
			root.Pct.Set(18.0)
		}
	} else if paneID == PaneTransfers {
		if root := wb.SplitTree.Root.Peek(); root != nil && root.Pct != nil && root.Second != nil && root.Second.PaneID == PaneTransfers {
			root.Pct.Set(68.0)
		}
	}
	if paneID == PanePreview {
		wb.PreviewPreferFloat.Set(false)
		if triggerPreviewLoad {
			wb.loadFocusedPreviewIfNeeded()
		}
	}
}

// FloatPanel detaches paneID from SplitTree (if docked and not the sole remaining pane) and opens it as a square floating window.
func (wb *Workbench) FloatPanel(paneID string) {
	wb.floatPanelInternal(paneID, true)
}

func (wb *Workbench) floatPanelInternal(paneID string, triggerPreviewLoad bool) {
	if wb.IsPaneDocked(paneID) && wb.SplitTree.Count() > 1 {
		wb.SplitTree.Remove(paneID)
	} else if wb.IsPaneDocked(paneID) && wb.SplitTree.Count() == 1 && paneID != PaneFiles {
		wb.SplitTree.Root.Set(layout.NewLeaf(PaneFiles))
		wb.SplitTree.ActivePaneID.Set(PaneFiles)
	}

	_, ic := PaneMeta(paneID)
	title := wb.localizedPaneTitle(paneID)
	w, h := float32(550), float32(540)
	x, y := float32(770), float32(34)
	switch paneID {
	case PaneDirTree:
		w, h, x, y = 260, 460, 24, 56
	case PaneTransfers:
		w, h, x, y = 560, 250, 380, 470
	case PaneStructure, PaneAudit, PaneSettings:
		w, h, x, y = 760, 500, 280, 52
	}

	wb.FloatMgr.Open(window.SubWindowSpec{
		ID:        paneID,
		Title:     title,
		Icon:      ic,
		X:         x,
		Y:         y,
		Width:     w,
		Height:    h,
		MinWidth:  240,
		MinHeight: 180,
	})
	if paneID == PanePreview {
		wb.PreviewPreferFloat.Set(true)
		if triggerPreviewLoad {
			wb.loadFocusedPreviewIfNeeded()
		}
	}
}

// CollapsePanel hides paneID from both SplitTree and Floating windows (keeping at least one main pane mounted).
func (wb *Workbench) CollapsePanel(paneID string) {
	wb.FloatMgr.Close(paneID)
	if wb.IsPaneDocked(paneID) {
		if wb.SplitTree.Count() > 1 {
			wb.SplitTree.Remove(paneID)
		} else if paneID != PaneFiles {
			wb.SplitTree.Root.Set(layout.NewLeaf(PaneFiles))
			wb.SplitTree.ActivePaneID.Set(PaneFiles)
		}
	}
}

// CloseDockedPane closes any docked or floating pane cleanly:
// - When 2+ panes are split, closes only that pane.
// - When the sole pane is Settings/Storage/Security/Transfers/Preview/DirTree, returns cleanly to Browser.
// - When the sole pane is Archive Files, closes the currently open archive.
func (wb *Workbench) CloseDockedPane(paneID string) {
	if wb.IsPaneFloating(paneID) {
		wb.FloatMgr.Close(paneID)
		return
	}
	if wb.SplitTree.Count() > 1 {
		wb.CollapsePanel(paneID)
		return
	}
	if paneID == PaneFiles {
		wb.CloseActiveArchive()
		return
	}
	wb.ApplyWorkspacePreset(ViewBrowser)
}

// TogglePreviewInspector toggles the preview pane according to user preference (Docked Split vs Floating Window).
func (wb *Workbench) TogglePreviewInspector() {
	if wb.IsPaneVisible(PanePreview) {
		wb.CollapsePanel(PanePreview)
		return
	}
	wb.EnsurePreviewOpen()
}

// EnsurePreviewOpen opens the Preview Inspector in floating or right-docked mode if currently collapsed.
func (wb *Workbench) EnsurePreviewOpen() {
	if wb.IsPaneVisible(PanePreview) {
		if sw := wb.FloatMgr.Find(PanePreview); sw != nil {
			sw.Minimized.Set(false)
			sw.Shaded.Set(false)
			wb.FloatMgr.BringToFront(PanePreview)
		}
		return
	}
	if wb.PreviewPreferFloat.Peek() {
		wb.FloatPanel(PanePreview)
	} else {
		wb.DockPanel(PanePreview, layout.SplitRight)
	}
}

func (wb *Workbench) ensurePreviewVisibleWithoutLoad() {
	if wb.IsPaneVisible(PanePreview) {
		if sw := wb.FloatMgr.Find(PanePreview); sw != nil {
			sw.Minimized.Set(false)
			sw.Shaded.Set(false)
			wb.FloatMgr.BringToFront(PanePreview)
		}
		return
	}
	if wb.PreviewPreferFloat.Peek() {
		wb.floatPanelInternal(PanePreview, false)
	} else {
		wb.dockPanelInternal(PanePreview, layout.SplitRight, false)
	}
}

// ApplyWorkspacePreset switches the primary workspace view cleanly while preserving floating windows
// and recording navigation history so Mouse Back/Forward and Alt+Left/Right step smoothly across views.
func (wb *Workbench) ApplyWorkspacePreset(viewID string) {
	wb.applyWorkspacePresetInternal(viewID, true)
}

func (wb *Workbench) applyWorkspacePresetInternal(viewID string, recordHistory bool) {
	if viewID == "" {
		viewID = ViewBrowser
	}
	wb.ActiveView.Set(viewID)
	wb.SplitTree.ZoomedPaneID.Set("")
	switch viewID {
	case ViewStructure:
		wb.SplitTree.Root.Set(layout.NewLeaf(PaneStructure))
		wb.SplitTree.ActivePaneID.Set(PaneStructure)
	case ViewAudit:
		wb.SplitTree.Root.Set(layout.NewLeaf(PaneAudit))
		wb.SplitTree.ActivePaneID.Set(PaneAudit)
	case ViewSettings:
		wb.SplitTree.Root.Set(layout.NewLeaf(PaneSettings))
		wb.SplitTree.ActivePaneID.Set(PaneSettings)
	default:
		// Default clean Browser layout: collapsed lazy Directory Tree (20.5%) + Archive Files (79.5%), Preview hidden until requested!
		root := &layout.SplitNode{
			ID:     "sp-default-browser",
			Axis:   "horizontal",
			Pct:    ui.NewSignal[float32](20.5),
			First:  layout.NewLeaf(PaneDirTree),
			Second: layout.NewLeaf(PaneFiles),
		}
		wb.SplitTree.Root.Set(root)
		wb.SplitTree.ActivePaneID.Set(PaneFiles)
	}
	if recordHistory {
		wb.pushViewNavHistory(viewID, wb.activeStackDepth(), wb.CurrentDir.Peek())
	}
}

// renderComposableSplitTree mounts wb.SplitTree without unmounting leaf panes when ActivePaneID changes,
// preserving first-click responsiveness and virtual list scroll state across all docked panels.
func (wb *Workbench) renderComposableSplitTree() {
	ui.Dynamic(func() {
		root := wb.SplitTree.Root.Get()
		if root == nil {
			return
		}
		if zoomID := wb.SplitTree.ZoomedPaneID.Get(); zoomID != "" && !root.IsLeaf() {
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
				wb.renderDockedPaneCard(zoomID)
			})
			return
		}
		wb.renderSplitTreeNode(root)
	})
}

func (wb *Workbench) renderSplitTreeNode(node *layout.SplitNode) {
	if node == nil {
		return
	}
	if node.IsLeaf() {
		pid := node.PaneID
		ui.Column().
			Key("dock-leaf:"+node.ID+":"+pid).
			OnPressInside(func() {
				if wb.SplitTree.ActivePaneID.Peek() != pid {
					wb.SplitTree.ActivePaneID.Set(pid)
				}
			}).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinWidth(0), s.MinHeight(0)).
			Children(func() {
				wb.renderDockedPaneCard(pid)
			})
		return
	}

	pctSig := node.Pct
	if pctSig == nil {
		pctSig = ui.NewSignal[float32](50)
	}
	first := node.First
	second := node.Second

	if node.Axis == "vertical" {
		ui.SplitVerticalPercent(pctSig,
			func() { wb.renderSplitTreeNode(first) },
			func() { wb.renderSplitTreeNode(second) },
		).Limits(ui.SplitLimits{FirstMin: 120, SecondMin: 120}).
			Reset(50).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
	} else {
		ui.SplitPercent(pctSig,
			func() { wb.renderSplitTreeNode(first) },
			func() { wb.renderSplitTreeNode(second) },
		).Limits(ui.SplitLimits{FirstMin: 150, SecondMin: 220}).
			Reset(50).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
	}
}

// renderSquareFloatingLayer renders z-ordered floating panels with strict square corners (Radius(0)),
// draggable headers, 8-edge resize handles, snap-to-half/maximize, dock-back, and OS pop-out.
func (wb *Workbench) renderSquareFloatingLayer() {
	mgr := wb.FloatMgr
	if mgr == nil {
		return
	}
	layerBox := ui.Box().
		PassThrough(true).
		Style(
			s.Position(s.Absolute),
			s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
		)

	getHostBounds := func() (ox, oy, w, h float32) {
		b := layerBox.Bounds()
		if b.W > 0 && b.H > 0 {
			return b.X, b.Y, b.W, b.H
		}
		return 0, 0, 1360, 760
	}

	layerBox.Children(func() {
		previewLayer := ui.Box().
			PassThrough(true).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
			).
			Draw(func(p *ui.Painter, r ui.Rect) {
				mgr.SetHostBounds(r.W, r.H)
				zone := mgr.SnapPreview.Peek()
				if zone == window.SnapNone {
					return
				}
				sx, sy, sw, sh := window.SnapZoneRect(zone, r.W, r.H, 6)
				rect := ui.Rect{X: r.X + sx, Y: r.Y + sy, W: sw, H: sh}
				p.Fill(rect, s.RGBA(59, 130, 246, 0.14), 0)
				p.Border(rect, s.RGBA(59, 130, 246, 0.85), 1.5, 0)
			})
		ui.Effect(func() {
			_ = mgr.SnapPreview.Get()
			previewLayer.Repaint()
		})

		ui.For(mgr.ZOrder, func(id string) string { return id }, func(id string) {
			sw := mgr.Find(id)
			if sw == nil {
				return
			}
			ui.Show(func() bool { return !sw.Minimized.Get() }, func() {
				wb.renderSingleSquareFloatingWindow(sw, getHostBounds)
			})
		})
	})
}

func (wb *Workbench) renderSingleSquareFloatingWindow(
	sw *window.SubWindow,
	getHostBounds func() (ox, oy, w, h float32),
) {
	mgr := wb.FloatMgr
	var dragActive, dragMoved bool
	var dragStartX, dragStartY, dragOrigX, dragOrigY float32

	ui.Column().
		PassThrough(false).
		OnPressInside(func() {
			mgr.BringToFront(sw.ID)
		}).
		Style(
			s.Position(s.Absolute),
			s.Radius(0),
			s.Background(s.Palette.Surface),
			s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.48)}),
			s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				active := mgr.Active.Get() == sw.ID
				borderCol := s.Palette.BorderStrong
				if active {
					borderCol = s.Palette.Accent
				}
				if sw.Maximized.Get() {
					if sw.Shaded.Get() {
						return s.Of(
							s.Left(6), s.Top(6), s.Right(6), s.Width(s.Auto), s.Height(28),
							s.BorderWidth(1), s.BorderColor(borderCol),
						)
					}
					return s.Of(
						s.Left(6), s.Top(6), s.Right(6), s.Bottom(6), s.Width(s.Auto), s.Height(s.Auto),
						s.BorderWidth(1), s.BorderColor(borderCol),
					)
				}
				h := sw.Height.Get()
				if sw.Shaded.Get() {
					h = 28
				}
				return s.Of(
					s.Left(sw.X.Get()), s.Top(sw.Y.Get()), s.Width(sw.Width.Get()), s.Height(h),
					s.BorderWidth(1), s.BorderColor(borderCol),
				)
			}),
		).
		Children(func() {
			// Square-cornered floating titlebar
			ui.Row().
				Label("float-header:"+sw.ID).
				OnPointer(func(ev ui.PointerEvent) {
					switch ev.Kind {
					case ui.PointerPress:
						if ev.Button == 0 {
							mgr.BringToFront(sw.ID)
							if ev.Clicks >= 2 {
								mgr.ToggleMaximize(sw.ID)
								dragActive = false
								return
							}
							if sw.Maximized.Peek() || sw.Snap.Peek() != window.SnapNone {
								mgr.Snap(sw.ID, window.SnapNone)
							}
							dragActive = true
							dragMoved = false
							dragStartX = ev.Window.X
							dragStartY = ev.Window.Y
							dragOrigX = sw.X.Peek()
							dragOrigY = sw.Y.Peek()
						}
					case ui.PointerMove:
						if !dragActive {
							return
						}
						dx := ev.Window.X - dragStartX
						dy := ev.Window.Y - dragStartY
						if dx*dx+dy*dy > 4 {
							dragMoved = true
						}
						if !dragMoved {
							return
						}
						ox, oy, hostW, hostH := getHostBounds()
						nx := max(0, min(dragOrigX+dx, max(0, hostW-80)))
						ny := max(0, min(dragOrigY+dy, max(0, hostH-32)))
						sw.X.Set(nx)
						sw.Y.Set(ny)
						zone := window.DetectSnapZone(ev.Window.X-ox, ev.Window.Y-oy, hostW, hostH)
						if mgr.SnapPreview.Peek() != zone {
							mgr.SnapPreview.Set(zone)
						}
					case ui.PointerRelease, ui.PointerCancel:
						if dragActive {
							zone := mgr.SnapPreview.Peek()
							mgr.SnapPreview.Set(window.SnapNone)
							wasMoved := dragMoved
							dragActive = false
							dragMoved = false
							if ev.Kind == ui.PointerRelease && wasMoved && zone != window.SnapNone {
								mgr.Snap(sw.ID, zone)
							}
						}
					}
				}).
				Style(
					s.Width(s.Fill),
					s.Height(28),
					s.Shrink(0),
					s.Padding(0, 6, 0, 8),
					s.Gap(6),
					s.Align(s.Center),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
					s.Cursor(s.CursorGrab),
				).
				Children(func() {
					if sw.Icon != nil {
						ui.Icon(sw.Icon).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
					}
					ui.Text(func() string { return sw.Title.Get() }).Style(
						s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true),
					)
					ui.Spacer()
					renderSquareHeaderBtn("", icons.DockIn, wb.tPeek("float.dock.tip"), func() {
						wb.DockPanel(sw.ID, layout.SplitRight)
					})
					if wb.MainWin != nil {
						renderSquareHeaderBtn("", icons.Float, wb.tPeek("float.popout.tip"), func() {
							mgr.Detach(sw.ID, func(_ *window.SubWindow) {
								wb.renderComposablePaneContent(sw.ID, true)
							})
						})
					}
					renderSquareHeaderBtn("", icons.Maximize, wb.tPeek("float.max.tip"), func() {
						mgr.ToggleMaximize(sw.ID)
					})
					renderSquareHeaderBtn("", icons.Close, wb.tPeek("float.collapse.tip"), func() {
						wb.CollapsePanel(sw.ID)
					})
				})

			ui.Show(func() bool { return !sw.Shaded.Get() }, func() {
				ui.Box().Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.MinHeight(0),
					s.Overflow(s.Clip),
				).Children(func() {
					wb.renderComposablePaneContent(sw.ID, true)
				})
			})

			// 4-edge + bottom-right resize handles
			ui.Show(func() bool { return !sw.Maximized.Get() && !sw.Shaded.Get() }, func() {
				bindResize := func(dir window.ResizeDir, cursor s.CursorShape, pos s.Attr) {
					var active bool
					var sx, sy, ox, oy, ow, oh float32
					ui.Box().
						PassThrough(false).
						OnPointer(func(ev ui.PointerEvent) {
							switch ev.Kind {
							case ui.PointerPress:
								if ev.Button == 0 {
									mgr.BringToFront(sw.ID)
									active = true
									sx, sy = ev.Window.X, ev.Window.Y
									ox, oy = sw.X.Peek(), sw.Y.Peek()
									ow, oh = sw.Width.Peek(), sw.Height.Peek()
								}
							case ui.PointerMove:
								if active {
									nx, ny, nw, nh := window.ComputeResizedRect(
										dir, ox, oy, ow, oh,
										ev.Window.X-sx, ev.Window.Y-sy,
										sw.MinWidth, sw.MinHeight,
									)
									sw.X.Set(nx)
									sw.Y.Set(ny)
									sw.Width.Set(nw)
									sw.Height.Set(nh)
								}
							case ui.PointerRelease, ui.PointerCancel:
								active = false
							}
						}).
						Style(s.Position(s.Absolute), s.Cursor(cursor), pos)
				}
				bindResize(window.ResizeE, s.CursorResizeEW, s.Of(s.Right(0), s.Top(28), s.Bottom(12), s.Width(5)))
				bindResize(window.ResizeW, s.CursorResizeEW, s.Of(s.Left(0), s.Top(28), s.Bottom(12), s.Width(5)))
				bindResize(window.ResizeS, s.CursorResizeNS, s.Of(s.Bottom(0), s.Left(12), s.Right(12), s.Height(5)))
				bindResize(window.ResizeSE, s.CursorResizeNWSE, s.Of(s.Bottom(0), s.Right(0), s.Width(12), s.Height(12)))
			})
		})
}

func renderSquareHeaderBtn(label string, ic *ui.SVG, tip string, onClick func()) {
	ui.ButtonBase().
		Label(tip).
		Tooltip(tip).
		OnClick(onClick).
		Style(
			s.Height(20),
			s.Padding(0, 5),
			s.Gap(4),
			s.Radius(0),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.TextColor(s.Palette.TextMuted),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			if ic != nil {
				ui.Icon(ic).Style(s.Width(11.5), s.Height(11.5), s.Shrink(0))
			}
			if label != "" {
				ui.Text(label).Style(s.FontSize(10), s.FontWeight(s.Medium), s.SingleLine(true))
			}
		})
}
