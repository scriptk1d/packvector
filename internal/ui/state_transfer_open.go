// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// CloseActiveArchive closes the currently mounted archive, frees all OS file descriptors, resets preview/selection,
// and returns the workbench to the clean Welcome Drop Canvas.
func (wb *Workbench) CloseActiveArchive() {
	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}
	closedName := meta.Name

	wb.cancelActivePreview()
	wb.CancelActiveLoad()
	wb.CancelActiveAudit()
	wb.CloseDiffModal()
	_ = wb.Session.Close()
	wb.SyncTabMetadata()

	wb.SearchModal.Set(false)
	wb.EncryptModal.Set(false)
	wb.NamePromptModal.Set(false)
	wb.DeleteConfirmModal.Set(false)
	wb.InfoModal.Set(false)
	wb.RuleEditorModal.Set(false)
	wb.closeBatchRenameModal()

	wb.CurrentDir.Set("")
	wb.ExpandedDirs.Set(map[string]bool{"": true})
	wb.FilterQuery.Set("")
	wb.SelectedRow.Set("")
	wb.SelectedRows.Set(map[string]bool{})
	wb.FocusedID.Set(-1)
	wb.previewLastID = -1

	wb.PreviewLoading.Set(false)
	wb.PreviewKind.Set(PreviewEmpty)
	wb.PreviewTitle.Set(wb.tPeek("preview.no_selection"))
	wb.PreviewLang.Set("text")
	wb.PreviewText.Set("")
	wb.PreviewImageSrc.Set(nil)
	wb.PreviewImageInfo.Set("")
	wb.PreviewSearchQuery.Set("")
	wb.PreviewJSONFilter.Set("")
	wb.PreviewShowDetails.Set(false)
	wb.PreviewEditText.Set("")
	wb.PreviewEditOrig.Set("")
	wb.PreviewHexEditMode.Set(false)
	wb.PreviewHexDirty.Set(map[int]bool{})
	wb.PreviewHexNibble.Set(0)
	wb.previewHexOrig = nil
	wb.clearHexHistory()
	if wb.HexState != nil {
		wb.HexState.SetData(nil)
	}

	wb.HashRows.Set(nil)
	wb.AuditScope.Set("")

	wb.navMu.Lock()
	wb.navHistory = []navLocation{{layerDepth: 0, dir: ""}}
	wb.navIndex = 0
	wb.navMu.Unlock()

	wb.CollapsePanel(PanePreview)
	wb.ApplyWorkspacePreset(ViewBrowser)
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })

	wb.StatusText.Set(wb.tPeek("status.closed"))
	wb.ToastMgr.Push(
		wb.tPeek("toast.archive_closed.title"),
		wb.tPeek("toast.archive_closed.msg", closedName),
		feedback.ToneSuccess,
	)
}

func (wb *Workbench) beginLoadOperation(title, initialStage string) (context.Context, uint64) {
	wb.loadMu.Lock()
	if wb.loadCancel != nil {
		wb.loadCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	wb.loadCancel = cancel
	wb.loadSeq++
	seq := wb.loadSeq
	wb.loadMu.Unlock()

	wb.postUI(func() {
		wb.LoadingTitle.Set(title)
		wb.LoadingStage.Set(initialStage)
		wb.LoadingPercent.Set(2)
		wb.LoadingDetail.Set("Preparing worker pipeline...")
		wb.LoadingActive.Set(true)
		wb.StatusText.Set(title + " — " + initialStage)
	})
	return ctx, seq
}

func (wb *Workbench) updateLoadProgress(seq uint64, p engine.LoadProgress) {
	wb.loadMu.Lock()
	stillCurrent := wb.loadSeq == seq
	wb.loadMu.Unlock()
	if !stillCurrent {
		return
	}

	var detailParts []string
	if p.BytesTotal > 0 {
		detailParts = append(detailParts, fmt.Sprintf("%s / %s", explorer.FormatSize(p.BytesRead), explorer.FormatSize(p.BytesTotal)))
	} else if p.BytesRead > 0 {
		detailParts = append(detailParts, explorer.FormatSize(p.BytesRead))
	}
	if p.EntriesFound > 0 {
		detailParts = append(detailParts, fmt.Sprintf("%d entries processed", p.EntriesFound))
	}
	detail := strings.Join(detailParts, " · ")
	if detail == "" {
		detail = "Streaming in background..."
	}

	wb.postUI(func() {
		wb.loadMu.Lock()
		active := wb.loadSeq == seq
		wb.loadMu.Unlock()
		if !active {
			return
		}
		wb.LoadingStage.Set(p.Stage)
		wb.LoadingPercent.Set(min(max(p.Percent, 1), 100))
		wb.LoadingDetail.Set(detail)
	})
}

func (wb *Workbench) finishLoadOperation(seq uint64) bool {
	wb.loadMu.Lock()
	stillCurrent := wb.loadSeq == seq
	if stillCurrent {
		wb.loadCancel = nil
	}
	wb.loadMu.Unlock()
	if !stillCurrent {
		return false
	}
	wb.postUI(func() {
		wb.LoadingActive.Set(false)
		wb.LoadingPercent.Set(0)
	})
	return true
}

// CancelActiveLoad aborts any in-flight archive open, nested mount, mutation, or charset re-indexing job immediately.
func (wb *Workbench) CancelActiveLoad() {
	wb.loadMu.Lock()
	cancel := wb.loadCancel
	wb.loadCancel = nil
	wb.loadSeq++
	wb.loadMu.Unlock()

	if cancel != nil {
		cancel()
	}
	wb.postUI(func() {
		wb.LoadingActive.Set(false)
		wb.LoadingPercent.Set(0)
		wb.StatusText.Set("Operation canceled")
	})
}

// MountSampleArchive mounts the synthetic multi-layer archive in memory (used exclusively by unit tests and -screenshots).
func (wb *Workbench) MountSampleArchive() error {
	sampleBytes, err := BuildSampleWorkspaceArchive()
	if err != nil {
		return err
	}
	if err := wb.Session.OpenRootMemory(context.Background(), "packvector-release-bundle.zip", sampleBytes, nil); err != nil {
		return err
	}
	wb.afterLayerChanged()
	return nil
}

// TriggerNativeOpenArchive immediately opens the native OS file picker and mounts the chosen archive.
func (wb *Workbench) TriggerNativeOpenArchive() {
	if wb.PickOpenArchive == nil {
		return
	}
	go func() {
		chosen, err := wb.PickOpenArchive()
		if err != nil || strings.TrimSpace(chosen) == "" {
			return
		}
		wb.OpenArchivePathAsync(chosen)
	}()
}

func (wb *Workbench) returnToBrowserMainView() {
	wb.PackModal.Set(false)
	wb.EncryptModal.Set(false)
	wb.NamePromptModal.Set(false)
	wb.DeleteConfirmModal.Set(false)
	wb.InfoModal.Set(false)
	wb.RuleEditorModal.Set(false)
	wb.closeBatchRenameModal()
	if wb.ActiveView.Peek() != ViewBrowser || !wb.IsPaneDocked(PaneFiles) {
		wb.ApplyWorkspacePreset(ViewBrowser)
	}
}

// OpenArchivePathAsync mounts filePath on a worker goroutine with live byte & entry progress
// and always returns the workspace to the main Browser view.
func (wb *Workbench) OpenArchivePathAsync(filePath string) {
	wb.openArchivePathAsync(filePath, true)
}

func (wb *Workbench) openArchivePathAsync(filePath string, returnToBrowser bool) {
	cleanPath := filepath.Clean(strings.TrimSpace(filePath))
	if cleanPath == "" {
		return
	}
	if returnToBrowser {
		wb.postUI(wb.returnToBrowserMainView)
	}
	wb.setLastDir(filepath.Dir(cleanPath))
	baseName := filepath.Base(cleanPath)
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.opening", baseName), wb.tPeek("load.probing"))

	run := func() {
		err := wb.Session.OpenRootFileWithProgress(ctx, cleanPath, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		var diskSize int64
		if st, sErr := os.Stat(cleanPath); sErr == nil {
			diskSize = st.Size()
		}
		wb.postUI(func() {
			if err != nil {
				if errors.Is(err, context.Canceled) {
					wb.StatusText.Set("Loading canceled")
					return
				}
				wb.ToastMgr.Push(wb.tPeek("toast.open_failed"), err.Error(), feedback.ToneDanger)
				wb.StatusText.Set("Open failed: " + err.Error())
				return
			}
			wb.afterLayerChanged()
			wb.clearGridThumbCache()
			wb.SyncTabMetadata()
			if _, caps, _, ok := wb.Session.ActiveLayerMeta(); ok {
				wb.RecordRecentArchive(cleanPath, caps.FormatID, diskSize)
			}
			if returnToBrowser {
				wb.returnToBrowserMainView()
			}
		})
	}

	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// --- WinRAR-Parity Archive Mutation & Management Actions (100% Off Main Thread) ---

// HandleDroppedPaths routes files or directories dropped anywhere on the window off the UI thread.
func (wb *Workbench) HandleDroppedPaths(paths []string) {
	var cleaned []string
	for _, p := range paths {
		if tp := strings.TrimSpace(p); tp != "" {
			cp := filepath.Clean(tp)
			if wb.isOwnDragTempPath(cp) {
				continue
			}
			cleaned = append(cleaned, cp)
		}
	}
	if len(cleaned) == 0 {
		return
	}

	packAlreadyOpen := wb.PackModal.Peek()
	hasArc := wb.Session != nil && wb.Session.HasActive()
	process := func() {
		canOpenSingle := false
		allArchives := len(cleaned) > 1
		if len(cleaned) == 1 {
			single := cleaned[0]
			if info, err := os.Stat(single); err == nil && !info.IsDir() && looksOpenableArchive(single) {
				canOpenSingle = true
			}
			allArchives = canOpenSingle
		} else {
			for _, candidate := range cleaned {
				info, err := os.Stat(candidate)
				if err != nil || info.IsDir() || !looksOpenableArchive(candidate) {
					allArchives = false
					break
				}
			}
		}

		if !packAlreadyOpen && hasArc {
			dropPaths := slices.Clone(cleaned)
			canOpen := canOpenSingle || (len(cleaned) > 1 && allArchives)
			wb.postUI(func() {
				wb.OpenDropChoiceModal(dropPaths, wb.CurrentDir.Peek(), canOpen)
			})
			return
		}

		if !packAlreadyOpen && len(cleaned) == 1 {
			single := cleaned[0]
			lower := strings.ToLower(single)
			if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
				wb.ImportYAMLRulesFromPath(single)
				return
			}
			if canOpenSingle {
				wb.OpenArchivePathAsync(single)
				return
			}
		} else if !packAlreadyOpen && len(cleaned) > 1 && allArchives {
			batchCopy := slices.Clone(cleaned)
			wb.postUI(func() {
				wb.OpenBatchArchiveModal(batchCopy)
			})
			return
		}

		newItems := statPackSourceItems(cleaned)
		wb.postUI(func() {
			wb.mergePackSourceItems(newItems)
			wb.PackModal.Set(true)
		})
	}

	if wb.MainWin == nil {
		process()
		return
	}
	go process()
}

func looksOpenableArchive(filePath string) bool {
	if vfs.LooksLikeNestedArchive(filePath) {
		return true
	}
	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() < 4 {
		return false
	}
	probe := vfs.BuildProbeContext(filepath.Base(filePath), st.Size(), f)
	for _, drv := range vfs.DefaultRegistry.Drivers() {
		if drv.Probe(context.Background(), probe) > 0 {
			return true
		}
	}
	return false
}

// AddPackSourcePaths stats local file/directory paths on a background worker and merges them into wb.PackSources.
func (wb *Workbench) AddPackSourcePaths(paths []string) {
	if wb.MainWin == nil {
		wb.mergePackSourceItems(statPackSourceItems(paths))
		return
	}
	go func() {
		items := statPackSourceItems(paths)
		wb.postUI(func() {
			wb.mergePackSourceItems(items)
		})
	}()
}

func statPackSourceItems(paths []string) []PackSourceItem {
	var out []PackSourceItem
	for _, raw := range paths {
		p := filepath.Clean(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		sz := info.Size()
		if info.IsDir() {
			sz = quickDirSizeEstimate(p, 512)
		}
		out = append(out, PackSourceItem{
			Path:  p,
			Name:  filepath.Base(p),
			IsDir: info.IsDir(),
			Bytes: sz,
		})
	}
	return out
}

func (wb *Workbench) mergePackSourceItems(incoming []PackSourceItem) {
	if len(incoming) == 0 {
		return
	}
	cur := slices.Clone(wb.PackSources.Peek())
	seen := make(map[string]bool, len(cur))
	for _, item := range cur {
		seen[item.Path] = true
	}
	added := 0
	for _, it := range incoming {
		if seen[it.Path] {
			continue
		}
		seen[it.Path] = true
		wb.LastDir = filepath.Dir(it.Path)
		cur = append(cur, it)
		added++
	}
	if added > 0 {
		wb.PackSources.Set(cur)
	}
}

func quickDirSizeEstimate(root string, maxFiles int) int64 {
	var total int64
	count := 0
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			if info, iErr := d.Info(); iErr == nil {
				total += info.Size()
			}
			count++
			if count >= maxFiles {
				return filepath.SkipAll
			}
		}
		return nil
	})
	return total
}
