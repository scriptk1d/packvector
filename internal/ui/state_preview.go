// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"github.com/scriptk1d/nothing/code"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type hexEditSnapshot struct {
	data      []byte
	cursor    int
	selectEnd int
}

// PreviewControllerState holds inline/floating preview signals, code/hex editors,
// undo/redo history stacks, and async preview cancellation tracking.
type PreviewControllerState struct {
	PreviewPreferFloat    *ui.Signal[bool]
	PreviewLoading        *ui.Signal[bool]
	PreviewKind           *ui.Signal[PreviewKind]
	PreviewTitle          *ui.Signal[string]
	PreviewLang           *ui.Signal[string]
	PreviewText           *ui.Signal[string]
	PreviewImageSrc       *ui.Signal[ui.ImageSource]
	PreviewImageInfo      *ui.Signal[string]
	PreviewImageActual    *ui.Signal[bool]
	PreviewSearchQuery    *ui.Signal[string]
	PreviewSearchMatchIdx *ui.Signal[int]
	PreviewJSONFilter     *ui.Signal[string]
	PreviewImageBackdrop  *ui.Signal[string]
	PreviewShowDetails    *ui.Signal[bool]
	PreviewEditText       *ui.Signal[string]
	PreviewEditOrig       *ui.Signal[string]
	PreviewEditWrap       *ui.Signal[bool]
	PreviewHexEditMode    *ui.Signal[bool]
	PreviewHexDirty       *ui.Signal[map[int]bool]
	PreviewHexNibble      *ui.Signal[int]
	previewHexOrig        []byte
	hexUndoStack          []hexEditSnapshot
	hexRedoStack          []hexEditSnapshot
	activeEditorState     *code.EditorState
	previewMu             sync.Mutex
	previewCancel         context.CancelFunc
	previewSeq            uint64
	previewLastID         int
}

func newPreviewControllerState() PreviewControllerState {
	return PreviewControllerState{
		PreviewPreferFloat:    ui.NewSignal(false),
		PreviewLoading:        ui.NewSignal(false),
		PreviewKind:           ui.NewSignal(PreviewEmpty),
		PreviewTitle:          ui.NewSignal("No entry selected"),
		PreviewLang:           ui.NewSignal("text"),
		PreviewText:           ui.NewSignal(""),
		PreviewImageSrc:       ui.NewSignalFunc[ui.ImageSource](nil, nil),
		PreviewImageInfo:      ui.NewSignal(""),
		PreviewImageActual:    ui.NewSignal(false),
		PreviewSearchQuery:    ui.NewSignal(""),
		PreviewSearchMatchIdx: ui.NewSignal(0),
		PreviewJSONFilter:     ui.NewSignal(""),
		PreviewImageBackdrop:  ui.NewSignal("dark"),
		PreviewShowDetails:    ui.NewSignal(false),
		PreviewEditText:       ui.NewSignal(""),
		PreviewEditOrig:       ui.NewSignal(""),
		PreviewEditWrap:       ui.NewSignal(false),
		PreviewHexEditMode:    ui.NewSignal(false),
		PreviewHexDirty:       ui.NewSignalFunc(map[int]bool{}, nil),
		PreviewHexNibble:      ui.NewSignal(0),
		previewLastID:         -1,
	}
}

// OpenSiblingImagePreview jumps to the previous (-1) or next (+1) image entry in the active folder.
func (wb *Workbench) OpenSiblingImagePreview(delta int) {
	if !wb.Session.HasActive() {
		return
	}
	rows := wb.sortedBrowserRows()
	var imgs []engine.EntryRow
	for _, r := range rows {
		if !r.IsDir && r.HasEntryID && isPreviewImageExt(strings.ToLower(path.Ext(r.Name))) {
			imgs = append(imgs, r)
		}
	}
	if len(imgs) == 0 {
		return
	}
	focused := vfs.EntryID(max(wb.FocusedID.Peek(), 0))
	curIdx := 0
	for i, im := range imgs {
		if im.ID == focused {
			curIdx = i
			break
		}
	}
	nextIdx := (curIdx + delta) % len(imgs)
	if nextIdx < 0 {
		nextIdx += len(imgs)
	}
	target := imgs[nextIdx]
	wb.SelectedRow.Set(target.Key)
	wb.FocusedID.Set(int(target.ID))
	wb.LoadPreviewAsync(target.ID)
}

func (wb *Workbench) cancelActivePreview() {
	wb.previewMu.Lock()
	wb.previewSeq++
	if wb.previewCancel != nil {
		wb.previewCancel()
		wb.previewCancel = nil
	}
	wb.previewMu.Unlock()
}

func (wb *Workbench) loadFocusedPreviewIfNeeded() {
	id := wb.FocusedID.Peek()
	if id >= 0 {
		wb.LoadPreviewAsync(vfs.EntryID(id))
	}
}

type previewLoadMode uint8

const (
	previewModeAuto previewLoadMode = iota
	previewModeForceHex
	previewModeForceASCII
	previewModeForceSource
	previewModeEditText
	previewModeEditHex
)

// OpenPreviewForEntry opens the Preview Inspector (floating or docked per preference)
// and streams entry id once without triggering a duplicate background load.
func (wb *Workbench) OpenPreviewForEntry(id vfs.EntryID, forceHex bool) {
	wb.FocusedID.Set(int(id))
	wb.ensurePreviewVisibleWithoutLoad()
	mode := previewModeAuto
	if forceHex {
		mode = previewModeForceHex
	}
	wb.loadPreview(id, mode, wb.MainWin != nil)
}

// LoadPreviewSync loads up to 64 KiB of entry id synchronously (useful for deterministic screenshot tests).
func (wb *Workbench) LoadPreviewSync(id vfs.EntryID) {
	wb.loadPreview(id, previewModeAuto, false)
}

// LoadPreviewAsync streams up to 64 KiB of entry id on a background goroutine with cancellation and loading feedback.
func (wb *Workbench) LoadPreviewAsync(id vfs.EntryID) {
	wb.loadPreview(id, previewModeAuto, wb.MainWin != nil)
}

// LoadPreviewHexAsync streams up to 64 KiB of entry id in raw 16-byte HexView mode off the UI thread.
func (wb *Workbench) LoadPreviewHexAsync(id vfs.EntryID) {
	wb.PreviewHexEditMode.Set(false)
	wb.PreviewHexDirty.Set(map[int]bool{})
	wb.PreviewHexNibble.Set(0)
	wb.clearHexHistory()
	wb.loadPreview(id, previewModeForceHex, wb.MainWin != nil)
}

// LoadPreviewSourceAsync streams up to 64 KiB of entry id as raw syntax-highlighted source text
// (e.g. raw Markdown or raw JSON text instead of rendered views).
func (wb *Workbench) LoadPreviewSourceAsync(id vfs.EntryID) {
	wb.loadPreview(id, previewModeForceSource, wb.MainWin != nil)
}

// LoadPreviewEditAsync loads the full entry (up to 4 MiB) into the multi-line text editor.
func (wb *Workbench) LoadPreviewEditAsync(id vfs.EntryID) {
	if e, ok := wb.Session.EntryAt(id); ok && e.UncompressedSize > maxEditableEntryBytes {
		wb.ToastMgr.Push(wb.tPeek("preview.file_too_large"),
			wb.tPeek("preview.file_too_large_msg", path.Base(e.Path), explorer.FormatSize(maxEditableEntryBytes)),
			feedback.ToneWarning)
		return
	}
	wb.loadPreview(id, previewModeEditText, wb.MainWin != nil)
}

// ToggleHexEditMode enables or disables live in-place hex byte patching for the currently focused entry.
func (wb *Workbench) ToggleHexEditMode() {
	fid := wb.FocusedID.Peek()
	if fid < 0 {
		return
	}
	if wb.PreviewHexEditMode.Peek() {
		wb.PreviewHexEditMode.Set(false)
		wb.PreviewHexNibble.Set(0)
		return
	}
	if e, ok := wb.Session.EntryAt(vfs.EntryID(fid)); ok && e.UncompressedSize > maxEditableEntryBytes {
		wb.ToastMgr.Push(wb.tPeek("preview.file_too_large"),
			wb.tPeek("preview.file_too_large_msg", path.Base(e.Path), explorer.FormatSize(maxEditableEntryBytes)),
			feedback.ToneWarning)
		return
	}
	wb.loadPreview(vfs.EntryID(fid), previewModeEditHex, wb.MainWin != nil)
}

func (wb *Workbench) clearHexHistory() {
	wb.hexUndoStack = nil
	wb.hexRedoStack = nil
}

func (wb *Workbench) pushHexUndoSnapshot() {
	if wb.HexState == nil {
		return
	}
	raw := wb.HexState.Data.Peek()
	if len(raw) == 0 {
		return
	}
	snap := hexEditSnapshot{
		data:      append([]byte(nil), raw...),
		cursor:    wb.HexState.CursorOffset.Peek(),
		selectEnd: wb.HexState.SelectEnd.Peek(),
	}
	wb.hexUndoStack = append(wb.hexUndoStack, snap)
	if len(wb.hexUndoStack) > 100 {
		wb.hexUndoStack = wb.hexUndoStack[len(wb.hexUndoStack)-100:]
	}
	wb.hexRedoStack = nil
}

func (wb *Workbench) recomputeHexDirty(cur []byte) {
	dirty := make(map[int]bool)
	for i := range cur {
		if i >= len(wb.previewHexOrig) || cur[i] != wb.previewHexOrig[i] {
			dirty[i] = true
		}
	}
	wb.PreviewHexDirty.Set(dirty)
}

// CanUndoHex reports whether at least one Hex byte edit can be undone.
func (wb *Workbench) CanUndoHex() bool { return len(wb.hexUndoStack) > 0 }

// CanRedoHex reports whether at least one undone Hex byte edit can be redone.
func (wb *Workbench) CanRedoHex() bool { return len(wb.hexRedoStack) > 0 }

// UndoHexEdit reverts the most recent Hex byte edit / paste operation.
func (wb *Workbench) UndoHexEdit() bool {
	if wb.HexState == nil || len(wb.hexUndoStack) == 0 {
		return false
	}
	cur := wb.HexState.Data.Peek()
	wb.hexRedoStack = append(wb.hexRedoStack, hexEditSnapshot{
		data:      append([]byte(nil), cur...),
		cursor:    wb.HexState.CursorOffset.Peek(),
		selectEnd: wb.HexState.SelectEnd.Peek(),
	})
	last := wb.hexUndoStack[len(wb.hexUndoStack)-1]
	wb.hexUndoStack = wb.hexUndoStack[:len(wb.hexUndoStack)-1]
	wb.HexState.Data.Set(append([]byte(nil), last.data...))
	wb.HexState.CursorOffset.Set(last.cursor)
	wb.HexState.SelectEnd.Set(last.selectEnd)
	wb.PreviewHexNibble.Set(0)
	wb.recomputeHexDirty(last.data)
	return true
}

// RedoHexEdit reapplies the most recently undone Hex byte edit / paste operation.
func (wb *Workbench) RedoHexEdit() bool {
	if wb.HexState == nil || len(wb.hexRedoStack) == 0 {
		return false
	}
	cur := wb.HexState.Data.Peek()
	wb.hexUndoStack = append(wb.hexUndoStack, hexEditSnapshot{
		data:      append([]byte(nil), cur...),
		cursor:    wb.HexState.CursorOffset.Peek(),
		selectEnd: wb.HexState.SelectEnd.Peek(),
	})
	next := wb.hexRedoStack[len(wb.hexRedoStack)-1]
	wb.hexRedoStack = wb.hexRedoStack[:len(wb.hexRedoStack)-1]
	wb.HexState.Data.Set(append([]byte(nil), next.data...))
	wb.HexState.CursorOffset.Set(next.cursor)
	wb.HexState.SelectEnd.Set(next.selectEnd)
	wb.PreviewHexNibble.Set(0)
	wb.recomputeHexDirty(next.data)
	return true
}

// HandleGlobalSave dispatches Ctrl+S / Cmd+S to the active modal or preview editor.
func (wb *Workbench) HandleGlobalSave() bool {
	if wb.RuleEditorModal.Peek() {
		wb.SaveRuleEditorModal()
		return true
	}
	if wb.InfoModal.Peek() {
		info := wb.InfoData.Peek()
		if info.WritableInPlace && info.FormatID == "ZIP" {
			wb.SaveArchiveComment()
			return true
		}
		return false
	}
	if wb.IsPaneVisible(PanePreview) {
		switch wb.PreviewKind.Peek() {
		case PreviewEdit:
			if wb.PreviewEditText.Peek() != wb.PreviewEditOrig.Peek() {
				wb.SavePreviewEditToArchive()
				return true
			}
		case PreviewHex:
			if wb.PreviewHexEditMode.Peek() && len(wb.PreviewHexDirty.Peek()) > 0 {
				wb.SavePreviewEditToArchive()
				return true
			}
		}
	}
	return false
}

// HandleGlobalUndo dispatches Ctrl+Z / Cmd+Z to Hex Editor or active Code Editor.
func (wb *Workbench) HandleGlobalUndo() bool {
	if wb.IsPaneVisible(PanePreview) {
		switch wb.PreviewKind.Peek() {
		case PreviewHex:
			return wb.UndoHexEdit()
		case PreviewEdit:
			if st := wb.activeEditorState; st != nil && st.Core != nil {
				if st.Core.Run(editor.Undo) {
					return true
				}
				if st.Core.Buffer != nil {
					return st.Core.Buffer.Undo()
				}
			}
		}
	}
	return false
}

// HandleGlobalRedo dispatches Ctrl+Shift+Z / Cmd+Shift+Z / Ctrl+Y to Hex Editor or active Code Editor.
func (wb *Workbench) HandleGlobalRedo() bool {
	if wb.IsPaneVisible(PanePreview) {
		switch wb.PreviewKind.Peek() {
		case PreviewHex:
			return wb.RedoHexEdit()
		case PreviewEdit:
			if st := wb.activeEditorState; st != nil && st.Core != nil {
				if st.Core.Run(editor.Redo) {
					return true
				}
				if st.Core.Buffer != nil {
					return st.Core.Buffer.Redo()
				}
			}
		}
	}
	return false
}

// ApplyHexEditNibble overwrites the high or low nibble of the currently selected byte in Hex Edit Mode
// and advances to the next byte after completing the low nibble.
func (wb *Workbench) ApplyHexEditNibble(nib byte) bool {
	if !wb.PreviewHexEditMode.Peek() || wb.HexState == nil {
		return false
	}
	cur := wb.HexState.Data.Peek()
	off := wb.HexState.CursorOffset.Peek()
	if off < 0 || off >= len(cur) {
		return false
	}
	if wb.PreviewHexNibble.Peek() == 0 {
		wb.pushHexUndoSnapshot()
	}
	next := make([]byte, len(cur))
	copy(next, cur)
	if wb.PreviewHexNibble.Peek() == 0 {
		next[off] = (nib << 4) | (next[off] & 0x0f)
		wb.PreviewHexNibble.Set(1)
	} else {
		next[off] = (next[off] & 0xf0) | (nib & 0x0f)
		wb.PreviewHexNibble.Set(0)
		if off+1 < len(next) {
			wb.HexState.CursorOffset.Set(off + 1)
			wb.HexState.SelectEnd.Set(off + 1)
		}
	}
	wb.HexState.Data.Set(next)
	wb.recomputeHexDirty(next)
	return true
}

// CopySelectedHexBytes copies the active selection range in HexView as uppercase hex bytes or printable ASCII.
func (wb *Workbench) CopySelectedHexBytes(asASCII bool) {
	if wb.HexState == nil {
		return
	}
	raw := wb.HexState.Data.Peek()
	if len(raw) == 0 {
		return
	}
	lo, hi := wb.HexState.CursorOffset.Peek(), wb.HexState.SelectEnd.Peek()
	if lo > hi {
		lo, hi = hi, lo
	}
	if lo < 0 || lo >= len(raw) {
		lo, hi = 0, min(len(raw)-1, 4095)
	}
	if hi >= len(raw) {
		hi = len(raw) - 1
	}
	slice := raw[lo : hi+1]
	var sb strings.Builder
	if asASCII {
		sb.Grow(len(slice))
		for _, b := range slice {
			if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b <= 0x7e) {
				sb.WriteByte(b)
			} else {
				sb.WriteByte('.')
			}
		}
		wb.CopyTextToClipboard(fmt.Sprintf("%d ASCII byte(s)", len(slice)), sb.String())
		return
	}
	sb.Grow(len(slice) * 3)
	for i, b := range slice {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02X", b)
	}
	wb.CopyTextToClipboard(fmt.Sprintf("%d hex byte(s)", len(slice)), sb.String())
}

// parseHexOrRawBytes parses space/comma/colon-separated hex byte strings (e.g. "4D 5A 90 00" or "deadbeef")
// and falls back to literal UTF-8 bytes when the text is not valid hex byte pairs.
func parseHexOrRawBytes(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	onlyHex := true
	var hexDigits strings.Builder
	for _, r := range trimmed {
		switch {
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			hexDigits.WriteRune(r)
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ':':
		default:
			onlyHex = false
		}
	}
	if onlyHex && hexDigits.Len() >= 2 && hexDigits.Len()%2 == 0 {
		if decoded, err := hex.DecodeString(hexDigits.String()); err == nil && len(decoded) > 0 {
			return decoded
		}
	}
	return []byte(raw)
}

// PasteHexBytesFromClipboard overwrites bytes starting at HexState.CursorOffset from clipboard hex/text.
// Automatically activates Hex Edit Mode when the active archive is writable in-place.
func (wb *Workbench) PasteHexBytesFromClipboard() int {
	if wb.HexState == nil {
		return 0
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
		return 0
	}
	payload := parseHexOrRawBytes(wb.ReadClipboardText())
	if len(payload) == 0 {
		return 0
	}
	cur := wb.HexState.Data.Peek()
	if len(cur) == 0 {
		return 0
	}
	off := wb.HexState.CursorOffset.Peek()
	if off < 0 || off >= len(cur) {
		off = 0
	}
	if !wb.PreviewHexEditMode.Peek() {
		if len(wb.previewHexOrig) == 0 {
			wb.previewHexOrig = append([]byte(nil), cur...)
		}
		wb.PreviewHexEditMode.Set(true)
	}
	count := min(len(payload), len(cur)-off)
	if count <= 0 {
		return 0
	}
	wb.pushHexUndoSnapshot()
	next := make([]byte, len(cur))
	copy(next, cur)
	copy(next[off:off+count], payload[:count])
	wb.HexState.Data.Set(next)
	wb.PreviewHexNibble.Set(0)
	wb.HexState.CursorOffset.Set(off)
	wb.HexState.SelectEnd.Set(off + count - 1)
	wb.recomputeHexDirty(next)
	wb.ToastMgr.Push(wb.tPeek("toast.pasted_hex.title"), wb.tPeek("toast.pasted_hex.msg", count, off), feedback.ToneSuccess)
	return count
}

// RevertPreviewEdits discards unsaved edits in either Text Edit mode or Hex Edit mode.
func (wb *Workbench) RevertPreviewEdits() {
	switch wb.PreviewKind.Peek() {
	case PreviewEdit:
		wb.PreviewEditText.Set(wb.PreviewEditOrig.Peek())
		wb.ToastMgr.Push("Reverted Changes", "Restored original file content", feedback.ToneNeutral)
	case PreviewHex:
		if len(wb.previewHexOrig) > 0 && wb.HexState != nil {
			wb.pushHexUndoSnapshot()
			cp := make([]byte, len(wb.previewHexOrig))
			copy(cp, wb.previewHexOrig)
			wb.HexState.SetData(cp)
		}
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		wb.ToastMgr.Push("Reverted Bytes", "Restored original binary bytes", feedback.ToneNeutral)
	}
}

// SavePreviewEditToArchive writes modified text or binary bytes from Preview Edit / Hex Edit mode
// atomically back into the currently mounted writable archive and reloads the entry preview.
func (wb *Workbench) SavePreviewEditToArchive() {
	fid := wb.FocusedID.Peek()
	if fid < 0 {
		return
	}
	e, ok := wb.Session.EntryAt(vfs.EntryID(fid))
	if !ok {
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Read-Only Archive", reason, feedback.ToneWarning)
		return
	}

	kind := wb.PreviewKind.Peek()
	var payload []byte
	switch kind {
	case PreviewEdit:
		payload = []byte(wb.PreviewEditText.Peek())
	case PreviewHex:
		if wb.HexState == nil {
			return
		}
		raw := wb.HexState.Data.Peek()
		payload = make([]byte, len(raw))
		copy(payload, raw)
	default:
		return
	}

	entryPath := strings.Trim(e.Path, "/")
	ctx, seq := wb.beginLoadOperation("Saving "+path.Base(entryPath), "Writing edited entry into archive...")
	run := func() {
		err := wb.Session.UpdateEntryBytesInActive(ctx, entryPath, payload, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Save Failed", err.Error(), feedback.ToneDanger)
				}
				return
			}
			curDir := wb.CurrentDir.Peek()
			wb.afterLayerChangedKeepHistory(curDir)
			if updated, found := wb.Session.FindEntryByPath(entryPath); found {
				wb.FocusedID.Set(int(updated.ID))
				wb.SelectedRow.Set(fmt.Sprintf("id:%d", updated.ID))
				if kind == PreviewEdit {
					wb.PreviewEditOrig.Set(string(payload))
					wb.PreviewText.Set(capPreviewTextForInstantUI(payload))
				} else if kind == PreviewHex {
					wb.previewHexOrig = append([]byte(nil), payload...)
					wb.clearHexHistory()
					wb.PreviewHexDirty.Set(map[int]bool{})
					wb.PreviewHexNibble.Set(0)
					if wb.HexState != nil {
						wb.HexState.Data.Set(append([]byte(nil), payload...))
					}
				}
			}
			wb.StatusText.Set(fmt.Sprintf("Saved %s (%s) into archive", entryPath, explorer.FormatSize(int64(len(payload)))))
			wb.ToastMgr.Push("Saved to Archive", fmt.Sprintf("Updated %s (%s)", path.Base(entryPath), explorer.FormatSize(int64(len(payload)))), feedback.ToneSuccess)
		})
	}

	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// LoadPreviewASCIIAsync streams up to 64 KiB of entry id as readable ASCII/text (smart text/Markdown/JSON
// for text files, or printable ASCII rendering for binary files) off the UI thread.
func (wb *Workbench) LoadPreviewASCIIAsync(id vfs.EntryID) {
	wb.PreviewHexEditMode.Set(false)
	wb.loadPreview(id, previewModeForceASCII, wb.MainWin != nil)
}

// LoadPreviewForceAsync forces the asynchronous background worker + postUI delivery path (used by regression tests).
func (wb *Workbench) LoadPreviewForceAsync(id vfs.EntryID, forceHex bool) <-chan struct{} {
	mode := previewModeAuto
	if forceHex {
		mode = previewModeForceHex
	}
	return wb.loadPreview(id, mode, true)
}

func isPreviewImageExt(ext string) bool {
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg":
		return true
	default:
		return false
	}
}

func (wb *Workbench) loadPreview(id vfs.EntryID, mode previewLoadMode, async bool) <-chan struct{} {
	wb.FocusedID.Set(int(id))
	if wb.previewLastID != int(id) {
		wb.previewLastID = int(id)
		wb.PreviewSearchQuery.Set("")
		wb.PreviewSearchMatchIdx.Set(0)
		wb.PreviewJSONFilter.Set("")
		wb.PreviewHexEditMode.Set(false)
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		wb.previewHexOrig = nil
	}

	wb.previewMu.Lock()
	if wb.previewCancel != nil {
		wb.previewCancel()
		wb.previewCancel = nil
	}
	wb.previewSeq++
	seq := wb.previewSeq
	pCtx, cancel := context.WithCancel(context.Background())
	wb.previewCancel = cancel
	wb.previewMu.Unlock()

	readLimit := int64(maxTextPreviewRenderBytes)
	wantImage := false
	if mode == previewModeEditText || mode == previewModeEditHex {
		readLimit = maxEditableEntryBytes
	} else if e, ok := wb.Session.EntryAt(id); ok {
		ext := strings.ToLower(path.Ext(e.Path))
		if mode == previewModeAuto && !e.IsDir() && !e.IsSymlink() {
			if isPreviewImageExt(ext) {
				wantImage = true
				readLimit = maxImagePreviewBytes
			} else if isRichDocumentExt(ext) {
				readLimit = maxEditableEntryBytes
			}
		}
	}

	readAndDecode := func() (data []byte, entry vfs.Entry, isBin bool, imgSrc ui.ImageSource, imgInfo string, err error) {
		data, entry, isBin, err = wb.Session.ReadEntryPreviewWithLimit(pCtx, id, readLimit)
		if err != nil || !wantImage || len(data) == 0 {
			return data, entry, isBin, nil, "", err
		}
		// Decode image off the UI thread so large bitmaps/SVGs never stall frame rendering.
		decoded, decErr := ui.DecodeImage(data)
		if decErr == nil && decoded != nil {
			w, h := ui.ImageSize(decoded)
			if w > 0 && h > 0 {
				extLbl := strings.ToUpper(strings.TrimPrefix(path.Ext(entry.Path), "."))
				imgInfo = fmt.Sprintf("%.0fx%.0f px · %s · %s", w, h, extLbl, explorer.FormatSize(int64(len(data))))
				return data, entry, isBin, decoded, imgInfo, nil
			}
		}
		return data, entry, isBin, nil, "", nil
	}

	doneCh := make(chan struct{})
	if !async {
		data, entry, isBin, imgSrc, imgInfo, err := readAndDecode()
		cancel()
		wb.previewMu.Lock()
		if wb.previewSeq == seq {
			wb.previewCancel = nil
		}
		wb.previewMu.Unlock()
		wb.PreviewLoading.Set(false)
		wb.applyPreviewResult(id, data, entry, isBin, mode, imgSrc, imgInfo, err)
		close(doneCh)
		return doneCh
	}

	if e, ok := wb.Session.EntryAt(id); ok {
		wb.PreviewTitle.Set("Loading " + e.Path + " ...")
	}
	wb.PreviewLoading.Set(true)

	go func() {
		defer close(doneCh)
		data, entry, isBin, imgSrc, imgInfo, err := readAndDecode()
		canceled := pCtx.Err() != nil
		cancel()
		if canceled {
			return
		}
		// Never check pCtx.Err() inside postUI after cancel() has already released the context;
		// sequence matching guarantees freshness without dropping completed previews!
		wb.postUI(func() {
			wb.previewMu.Lock()
			stale := wb.previewSeq != seq
			if !stale {
				wb.previewCancel = nil
			}
			wb.previewMu.Unlock()
			if stale || wb.FocusedID.Peek() != int(id) {
				return
			}
			wb.PreviewLoading.Set(false)
			wb.applyPreviewResult(id, data, entry, isBin, mode, imgSrc, imgInfo, err)
		})
	}()
	return doneCh
}

func formatBinaryAsPrintableASCII(data []byte) string {
	if len(data) > maxTextPreviewRenderBytes {
		data = data[:maxTextPreviewRenderBytes]
	}
	var sb strings.Builder
	sb.Grow(len(data))
	for _, b := range data {
		switch {
		case b == '\n' || b == '\r' || b == '\t':
			sb.WriteByte(b)
		case b >= 0x20 && b <= 0x7e:
			sb.WriteByte(b)
		default:
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func capPreviewTextForInstantUI(data []byte) string {
	if len(data) <= maxTextPreviewRenderBytes {
		return string(data)
	}
	cut := maxTextPreviewRenderBytes
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return string(data[:cut]) + "\n\n--- [Preview truncated at 64 KB to keep UI & Float/Restore instant; switch to Hex or Extract for full file] ---"
}

func (wb *Workbench) applyPreviewResult(
	id vfs.EntryID,
	data []byte,
	entry vfs.Entry,
	isBin bool,
	mode previewLoadMode,
	imgSrc ui.ImageSource,
	imgInfo string,
	err error,
) {
	wb.FocusedID.Set(int(id))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
		wb.PreviewTitle.Set(entry.Path)
		wb.PreviewKind.Set(PreviewCode)
		wb.PreviewLang.Set("text")
		wb.PreviewText.Set(fmt.Sprintf("Preview unavailable: %v", err))
		return
	}
	wb.PreviewTitle.Set(fmt.Sprintf("%s (%s · %s)",
		entry.Path,
		explorer.FormatSize(max(entry.UncompressedSize, int64(len(data)))),
		entry.Method,
	))

	if mode == previewModeEditText {
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
		wb.PreviewHexEditMode.Set(false)
		fullText := string(data)
		wb.PreviewLang.Set(detectCodeLanguage(strings.ToLower(path.Ext(entry.Path))))
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewEditOrig.Set(fullText)
		wb.PreviewEditText.Set(fullText)
		wb.PreviewKind.Set(PreviewEdit)
		return
	}

	if mode == previewModeEditHex {
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
		cp := append([]byte(nil), data...)
		wb.previewHexOrig = append([]byte(nil), data...)
		wb.HexState.SetData(cp)
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		wb.PreviewHexEditMode.Set(true)
		wb.PreviewKind.Set(PreviewHex)
		return
	}

	if mode == previewModeForceHex {
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
		wb.PreviewHexEditMode.Set(false)
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		hexBytes := data
		if len(hexBytes) > maxTextPreviewRenderBytes {
			hexBytes = hexBytes[:maxTextPreviewRenderBytes]
		}
		wb.HexState.SetData(hexBytes)
		wb.PreviewKind.Set(PreviewHex)
		return
	}

	if imgSrc != nil {
		wb.PreviewImageSrc.Set(imgSrc)
		wb.PreviewImageInfo.Set(imgInfo)
		wb.PreviewKind.Set(PreviewImage)
		return
	}
	wb.PreviewImageSrc.Set(nil)
	wb.PreviewImageInfo.Set("")

	ext := strings.ToLower(path.Ext(entry.Path))
	if mode == previewModeAuto && !entry.IsSymlink() && (isRichDocumentExt(ext) || ext == ".svg") {
		if rKind, rLang, rText, rInfo, ok := ExtractRichDocumentPreview(ext, data); ok {
			if rInfo != "" {
				wb.PreviewTitle.Set(fmt.Sprintf("%s (%s)", entry.Path, rInfo))
			}
			wb.PreviewLang.Set(rLang)
			wb.PreviewText.Set(rText)
			wb.PreviewKind.Set(rKind)
			return
		}
	}

	looksBinary := isBin || ext == ".bin" || ext == ".so" || ext == ".exe" || ext == ".o" || ext == ".zst" || ext == ".gz"
	switch {
	case entry.IsSymlink():
		wb.PreviewKind.Set(PreviewCode)
		wb.PreviewLang.Set("sh")
		wb.PreviewText.Set(fmt.Sprintf("# Symbolic Link\n%s -> %s", entry.Path, entry.LinkTarget))
	case looksBinary && (mode == previewModeForceASCII || mode == previewModeForceSource):
		wb.PreviewLang.Set("ascii")
		wb.PreviewText.Set(formatBinaryAsPrintableASCII(data))
		wb.PreviewKind.Set(PreviewCode)
	case looksBinary:
		hexBytes := data
		if len(hexBytes) > maxTextPreviewRenderBytes {
			hexBytes = hexBytes[:maxTextPreviewRenderBytes]
		}
		wb.HexState.SetData(hexBytes)
		wb.PreviewKind.Set(PreviewHex)
	case mode == previewModeForceSource:
		wb.PreviewLang.Set(detectCodeLanguage(ext))
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewCode)
	case ext == ".md" || ext == ".markdown":
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewMarkdown)
	case ext == ".json":
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewJSON)
	default:
		wb.PreviewLang.Set(detectCodeLanguage(ext))
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewCode)
	}
}

func detectCodeLanguage(ext string) string {
	switch ext {
	case ".go":
		return "go"
	case ".toml", ".ini", ".conf":
		return "toml"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	case ".xml", ".svg", ".html", ".htm":
		return "xml"
	case ".md", ".markdown":
		return "markdown"
	case ".sh", ".bash", ".zsh":
		return "shell"
	case ".sql":
		return "sql"
	case ".js", ".ts", ".jsx", ".tsx":
		return "js"
	case ".py":
		return "python"
	case ".rs":
		return "rust"
	case ".c", ".h", ".cpp", ".hpp", ".cc":
		return "c"
	case ".css":
		return "css"
	default:
		return "text"
	}
}
