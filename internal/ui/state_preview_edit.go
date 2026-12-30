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

	"github.com/egoist/mygo/ui/editor"

	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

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
