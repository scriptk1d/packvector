// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"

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
