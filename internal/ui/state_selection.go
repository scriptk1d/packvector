// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"math"
	"sync"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/table"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const marqueeDragThresholdPx = 5.0

type marqueeRectSnapshot struct {
	Active bool
	Rect   ui.Rect
}

// MarqueeController tracks traditional desktop click/Ctrl-click/Shift-click and
// left-mouse drag marquee box selection state for List and Grid file browsers.
type MarqueeController struct {
	mu          sync.Mutex
	pressed     bool
	dragging    bool
	start       ui.Point
	current     ui.Point
	pressMods   ui.Modifiers
	clickedRow  *engine.EntryRow
	baseSel     map[string]bool
	preDragSel  map[string]bool
	viewportPtr *ui.Rect
	rowRects    map[string]ui.Rect
	Overlay     *ui.Signal[marqueeRectSnapshot]
}

func newMarqueeController() *MarqueeController {
	return &MarqueeController{
		rowRects: make(map[string]ui.Rect),
		Overlay:  ui.NewSignal(marqueeRectSnapshot{}),
	}
}

func (mc *MarqueeController) resetGeometry() {
	mc.mu.Lock()
	clear(mc.rowRects)
	mc.mu.Unlock()
}

func (mc *MarqueeController) recordRowRect(key string, r ui.Rect) {
	if key == "" || key == ParentNavRowKey {
		return
	}
	mc.mu.Lock()
	mc.rowRects[key] = r
	mc.mu.Unlock()
}

func cloneSelectionMap(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src))
	for k, v := range src {
		if v && k != "" && k != ParentNavRowKey {
			out[k] = true
		}
	}
	return out
}

func normalizedWindowMarqueeRect(a, b ui.Point) ui.Rect {
	x0 := min(a.X, b.X)
	y0 := min(a.Y, b.Y)
	x1 := max(a.X, b.X)
	y1 := max(a.Y, b.Y)
	return ui.Rect{X: x0, Y: y0, W: max(1, x1-x0), H: max(1, y1-y0)}
}

func rectsIntersect(a, b ui.Rect) bool {
	if a.W <= 0 || a.H <= 0 || b.W <= 0 || b.H <= 0 {
		return false
	}
	return a.X < b.X+b.W && a.X+a.W > b.X && a.Y < b.Y+b.H && a.Y+a.H > b.Y
}

// ApplyBrowserRowClick updates single/Ctrl/Shift selection state cleanly like native desktop file managers.
func (wb *Workbench) ApplyBrowserRowClick(r engine.EntryRow, visibleRows []engine.EntryRow, mods ui.Modifiers) {
	wb.SplitTree.ActivePaneID.Set(PaneFiles)
	wb.SelectedRow.Set(r.Key)

	if r.Key == ParentNavRowKey {
		if mods&(ui.Ctrl|ui.Cmd|ui.Shift) == 0 {
			wb.SelectedRows.Set(map[string]bool{})
			wb.SelectionAnchor.Set("")
		}
		return
	}

	ctrlOrCmd := mods&(ui.Ctrl|ui.Cmd) != 0
	shift := mods&ui.Shift != 0

	switch {
	case shift:
		anchor := wb.SelectionAnchor.Peek()
		if anchor == "" {
			anchor = wb.SelectedRow.Peek()
		}
		anchorIdx, targetIdx := -1, -1
		for i := range visibleRows {
			if visibleRows[i].Key == anchor {
				anchorIdx = i
			}
			if visibleRows[i].Key == r.Key {
				targetIdx = i
			}
		}
		if targetIdx < 0 {
			return
		}
		if anchorIdx < 0 {
			anchorIdx = targetIdx
		}
		lo, hi := min(anchorIdx, targetIdx), max(anchorIdx, targetIdx)
		var nextSel map[string]bool
		if ctrlOrCmd {
			nextSel = cloneSelectionMap(wb.SelectedRows.Peek())
		} else {
			nextSel = make(map[string]bool, hi-lo+1)
		}
		for i := lo; i <= hi; i++ {
			k := visibleRows[i].Key
			if k != "" && k != ParentNavRowKey {
				nextSel[k] = true
			}
		}
		wb.SelectedRows.Set(nextSel)
		if anchor == "" || anchor == ParentNavRowKey {
			wb.SelectionAnchor.Set(r.Key)
		}

	case ctrlOrCmd:
		table.ToggleRowKey(wb.SelectedRows, r.Key)
		wb.SelectionAnchor.Set(r.Key)

	default:
		wb.SelectedRows.Set(map[string]bool{r.Key: true})
		wb.SelectionAnchor.Set(r.Key)
	}

	if !r.IsDir && r.HasEntryID {
		wb.FocusedID.Set(int(r.ID))
		if wb.IsPaneVisible(PanePreview) {
			wb.LoadPreviewAsync(r.ID)
		}
	}
}

func (wb *Workbench) activateBrowserRowDoubleClick(r engine.EntryRow) {
	if r.Key == ParentNavRowKey {
		wb.NavigateUp()
		return
	}
	if r.IsDir {
		wb.NavigateToDir(r.FullPath)
		return
	}
	if r.Flags&vfs.EntryFlagNestedHint != 0 && r.HasEntryID {
		wb.drillIntoNestedAsync(r)
		return
	}
	if r.HasEntryID {
		wb.OpenPreviewForEntry(r.ID, false)
	}
}

func (wb *Workbench) handleBrowserViewportPointer(ev ui.PointerEvent, clickedRow *engine.EntryRow, visibleRows []engine.EntryRow) {
	if wb.Marquee == nil || ev.Button != 0 {
		return
	}
	mc := wb.Marquee

	switch ev.Kind {
	case ui.PointerPress:
		wb.SplitTree.ActivePaneID.Set(PaneFiles)
		var rowCopy *engine.EntryRow
		if clickedRow != nil {
			rc := *clickedRow
			rowCopy = &rc
			if ev.Clicks >= 2 {
				mc.mu.Lock()
				mc.pressed = false
				mc.dragging = false
				mc.clickedRow = nil
				mc.mu.Unlock()
				mc.Overlay.Set(marqueeRectSnapshot{})
				wb.SelectedRow.Set(rc.Key)
				wb.activateBrowserRowDoubleClick(rc)
				return
			}
		}

		preDrag := cloneSelectionMap(wb.SelectedRows.Peek())
		additive := ev.Mods&(ui.Ctrl|ui.Cmd) != 0
		var base map[string]bool
		if additive {
			base = preDrag
		}

		mc.mu.Lock()
		mc.pressed = true
		mc.dragging = false
		mc.start = ev.Window
		mc.current = ev.Window
		mc.pressMods = ev.Mods
		mc.clickedRow = rowCopy
		mc.baseSel = base
		mc.preDragSel = preDrag
		mc.mu.Unlock()

	case ui.PointerMove:
		mc.mu.Lock()
		if !mc.pressed {
			mc.mu.Unlock()
			return
		}
		mc.current = ev.Window
		if !mc.dragging {
			dx := float64(ev.Window.X - mc.start.X)
			dy := float64(ev.Window.Y - mc.start.Y)
			if math.Hypot(dx, dy) < marqueeDragThresholdPx {
				mc.mu.Unlock()
				return
			}
			mc.dragging = true
		}
		box := normalizedWindowMarqueeRect(mc.start, mc.current)
		base := mc.baseSel
		nextSel := make(map[string]bool, len(base)+len(mc.rowRects))
		for k, v := range base {
			if v {
				nextSel[k] = true
			}
		}
		firstHit := ""
		for _, r := range visibleRows {
			if r.Key == "" || r.Key == ParentNavRowKey {
				continue
			}
			rr, ok := mc.rowRects[r.Key]
			if ok && rectsIntersect(box, rr) {
				nextSel[r.Key] = true
				if firstHit == "" {
					firstHit = r.Key
				}
			}
		}
		mc.mu.Unlock()

		wb.SelectedRows.Set(nextSel)
		if firstHit != "" {
			wb.SelectedRow.Set(firstHit)
			wb.SelectionAnchor.Set(firstHit)
		}
		mc.Overlay.Set(marqueeRectSnapshot{Active: true, Rect: box})

	case ui.PointerRelease:
		mc.mu.Lock()
		wasPressed := mc.pressed
		wasDragging := mc.dragging
		pressMods := mc.pressMods
		rowCopy := mc.clickedRow
		mc.pressed = false
		mc.dragging = false
		mc.clickedRow = nil
		mc.baseSel = nil
		mc.mu.Unlock()

		mc.Overlay.Set(marqueeRectSnapshot{})
		if !wasPressed {
			return
		}
		if wasDragging {
			return
		}
		if rowCopy != nil {
			wb.ApplyBrowserRowClick(*rowCopy, visibleRows, pressMods)
		} else if pressMods&(ui.Ctrl|ui.Cmd|ui.Shift) == 0 {
			wb.SelectedRows.Set(map[string]bool{})
			wb.SelectionAnchor.Set("")
		}

	case ui.PointerCancel:
		wb.CancelMarquee()
	}
}

// CancelMarquee aborts an active marquee drag and rolls back to pre-gesture selection (UI6).
func (wb *Workbench) CancelMarquee() bool {
	if wb == nil || wb.Marquee == nil {
		return false
	}
	mc := wb.Marquee
	mc.mu.Lock()
	wasActive := mc.pressed || mc.dragging
	wasDragging := mc.dragging
	restore := mc.preDragSel
	mc.pressed = false
	mc.dragging = false
	mc.clickedRow = nil
	mc.baseSel = nil
	mc.preDragSel = nil
	mc.mu.Unlock()
	mc.Overlay.Set(marqueeRectSnapshot{})
	if wasDragging {
		if restore == nil {
			restore = map[string]bool{}
		}
		wb.SelectedRows.Set(restore)
	}
	return wasActive
}

func (wb *Workbench) drawMarqueeOverlay(p *ui.Painter, viewportRect ui.Rect) {
	if wb.Marquee == nil || p == nil {
		return
	}
	snap := wb.Marquee.Overlay.Get()
	if !snap.Active {
		return
	}
	r := snap.Rect
	x0 := max(r.X, viewportRect.X)
	y0 := max(r.Y, viewportRect.Y)
	x1 := min(r.X+r.W, viewportRect.X+viewportRect.W)
	y1 := min(r.Y+r.H, viewportRect.Y+viewportRect.H)
	if x1 <= x0 || y1 <= y0 {
		return
	}
	clipped := ui.Rect{X: x0, Y: y0, W: x1 - x0, H: y1 - y0}
	p.Fill(clipped, s.Palette.Accent.Alpha(0.18), 0)
	p.Border(clipped, s.Palette.Accent, 1, 0)
}
