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
	"strconv"
	"strings"
	"sync"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type passwordReply struct {
	password string
	canceled bool
}

// TransferModalState holds loading/transfer HUD progress signals, pack/extract workflows,
// interactive password and overwrite conflict gates, batch queues, and archive mutation modals.
type TransferModalState struct {
	LoadingActive    *ui.Signal[bool]
	LoadingTitle     *ui.Signal[string]
	LoadingStage     *ui.Signal[string]
	LoadingPercent   *ui.Signal[float32]
	LoadingDetail    *ui.Signal[string]
	loadMu           sync.Mutex
	loadCancel       context.CancelFunc
	loadSeq          uint64
	initialPending   string
	initialPackPaths []string
	initialExtractTo string
	initialOnce      sync.Once

	TransferActive     *ui.Signal[bool]
	TransferMinimized  *ui.Signal[bool]
	TransferMode       *ui.Signal[string]
	TransferTitle      *ui.Signal[string]
	TransferSubtitle   *ui.Signal[string]
	TransferPercent    *ui.Signal[float32]
	TransferBytesDone  *ui.Signal[int64]
	TransferBytesTotal *ui.Signal[int64]
	TransferFilesDone  *ui.Signal[int64]
	TransferFilesTotal *ui.Signal[int64]
	TransferSpeedMB    *ui.Signal[float64]
	TransferPeakMB     *ui.Signal[float64]
	TransferETAText    *ui.Signal[string]
	transferMu         sync.Mutex
	transferCancel     context.CancelFunc
	transferSeq        uint64

	PackModal           *ui.Signal[bool]
	PackSources         *ui.Signal[[]PackSourceItem]
	PackPreset          *ui.Signal[string]
	PackSpeed           *ui.Signal[string]
	PackSolid           *ui.Signal[bool]
	PackEncryptAES      *ui.Signal[bool]
	PackEncryptHeaders  *ui.Signal[bool]
	PackPassword        *ui.Signal[string]
	PackPasswordConfirm *ui.Signal[string]
	PackSplitSize       *ui.Signal[string]
	PackComment         *ui.Signal[string]
	PackCreateRecovery  *ui.Signal[bool]
	PackCreateSFX       *ui.Signal[bool]
	PackSFXTarget       *ui.Signal[string]
	PackSFXBanner       *ui.Signal[string]

	ExtractSmartRoot    *ui.Signal[bool]
	ExtractModal        *ui.Signal[bool]
	ExtractDestDir      *ui.Signal[string]
	ExtractPolicy       *ui.Signal[string]
	ExtractPathMode     *ui.Signal[string]
	ExtractStripText    *ui.Signal[string]
	ExtractKeepBroken   *ui.Signal[bool]
	ExtractDeleteSource *ui.Signal[bool]
	extractExplicitKeys []string

	PasswordModal  *ui.Signal[bool]
	PasswordTarget *ui.Signal[string]
	PasswordHint   *ui.Signal[string]
	PasswordInput  *ui.Signal[string]
	pwdMu          sync.Mutex
	pwdWaitCh      chan passwordReply

	ConflictModal      *ui.Signal[bool]
	ConflictPromptPath *ui.Signal[string]
	ConflictApplyAll   *ui.Signal[bool]
	conflictMu         sync.Mutex
	conflictRespCh     chan conflictPromptReply

	EncryptModal           *ui.Signal[bool]
	EncryptInPlace         *ui.Signal[bool]
	EncryptFormat          *ui.Signal[string]
	EncryptSpeed           *ui.Signal[string]
	EncryptSolid           *ui.Signal[bool]
	EncryptEnablePwd       *ui.Signal[bool]
	EncryptHeaders         *ui.Signal[bool]
	EncryptPassword        *ui.Signal[string]
	EncryptPasswordConfirm *ui.Signal[string]
	EncryptSplitSize       *ui.Signal[string]

	NamePromptModal    *ui.Signal[bool]
	NamePromptMode     *ui.Signal[string]
	NamePromptTarget   *ui.Signal[string]
	NamePromptInput    *ui.Signal[string]
	DeleteConfirmModal *ui.Signal[bool]
	DeleteTargetPaths  *ui.Signal[[]string]
	InfoModal          *ui.Signal[bool]
	InfoData           *ui.Signal[engine.ArchivePhysicalInfo]
	InfoCommentInput   *ui.Signal[string]

	BatchModal        *ui.Signal[bool]
	BatchArchivePaths *ui.Signal[[]string]
	EntryPropModal    *ui.Signal[bool]
	EntryPropData     *ui.Signal[EntryPropertiesData]
	entryPropMu       sync.Mutex
	entryPropCancel   context.CancelFunc
	entryPropSeq      uint64

	dragMu       sync.Mutex
	dragTempDirs []string
}

func newTransferModalState(initialArchivePath string, defCfg UserSettings) TransferModalState {
	return TransferModalState{
		LoadingActive:          ui.NewSignal(false),
		LoadingTitle:           ui.NewSignal(""),
		LoadingStage:           ui.NewSignal(""),
		LoadingPercent:         ui.NewSignal[float32](0),
		LoadingDetail:          ui.NewSignal(""),
		initialPending:         strings.TrimSpace(initialArchivePath),
		TransferActive:         ui.NewSignal(false),
		TransferMinimized:      ui.NewSignal(false),
		TransferMode:           ui.NewSignal("extract"),
		TransferTitle:          ui.NewSignal(""),
		TransferSubtitle:       ui.NewSignal(""),
		TransferPercent:        ui.NewSignal[float32](0),
		TransferBytesDone:      ui.NewSignal[int64](0),
		TransferBytesTotal:     ui.NewSignal[int64](0),
		TransferFilesDone:      ui.NewSignal[int64](0),
		TransferFilesTotal:     ui.NewSignal[int64](0),
		TransferSpeedMB:        ui.NewSignal(0.0),
		TransferPeakMB:         ui.NewSignal(0.0),
		TransferETAText:        ui.NewSignal(""),
		PackModal:              ui.NewSignal(false),
		PackSources:            ui.NewSignalFunc([]PackSourceItem(nil), nil),
		PackPreset:             ui.NewSignal(defCfg.DefaultFormat),
		PackSpeed:              ui.NewSignal(defCfg.DefaultSpeed),
		PackSolid:              ui.NewSignal(true),
		PackEncryptAES:         ui.NewSignal(false),
		PackEncryptHeaders:     ui.NewSignal(true),
		PackPassword:           ui.NewSignal(""),
		PackPasswordConfirm:    ui.NewSignal(""),
		PackSplitSize:          ui.NewSignal(defCfg.DefaultSplit),
		PackComment:            ui.NewSignal(""),
		PackCreateRecovery:     ui.NewSignal(false),
		PackCreateSFX:          ui.NewSignal(false),
		PackSFXTarget:          ui.NewSignal("auto"),
		PackSFXBanner:          ui.NewSignal(""),
		ExtractSmartRoot:       ui.NewSignal(defCfg.SmartRoot),
		ExtractModal:           ui.NewSignal(false),
		ExtractDestDir:         ui.NewSignal(""),
		ExtractPolicy:          ui.NewSignal(defCfg.ConflictPolicy),
		ExtractPathMode:        ui.NewSignal("full"),
		ExtractStripText:       ui.NewSignal("0"),
		ExtractKeepBroken:      ui.NewSignal(false),
		ExtractDeleteSource:    ui.NewSignal(false),
		PasswordModal:          ui.NewSignal(false),
		PasswordTarget:         ui.NewSignal(""),
		PasswordHint:           ui.NewSignal(""),
		PasswordInput:          ui.NewSignal(""),
		ConflictModal:          ui.NewSignal(false),
		ConflictPromptPath:     ui.NewSignal(""),
		ConflictApplyAll:       ui.NewSignal(false),
		EncryptModal:           ui.NewSignal(false),
		EncryptInPlace:         ui.NewSignal(false),
		EncryptFormat:          ui.NewSignal("zip"),
		EncryptSpeed:           ui.NewSignal("balanced"),
		EncryptSolid:           ui.NewSignal(true),
		EncryptEnablePwd:       ui.NewSignal(true),
		EncryptHeaders:         ui.NewSignal(true),
		EncryptPassword:        ui.NewSignal(""),
		EncryptPasswordConfirm: ui.NewSignal(""),
		EncryptSplitSize:       ui.NewSignal("0"),
		NamePromptModal:        ui.NewSignal(false),
		NamePromptMode:         ui.NewSignal("rename"),
		NamePromptTarget:       ui.NewSignal(""),
		NamePromptInput:        ui.NewSignal(""),
		DeleteConfirmModal:     ui.NewSignal(false),
		DeleteTargetPaths:      ui.NewSignalFunc([]string(nil), slices.Equal),
		InfoModal:              ui.NewSignal(false),
		InfoData:               ui.NewSignal(engine.ArchivePhysicalInfo{}),
		InfoCommentInput:       ui.NewSignal(""),
		BatchModal:             ui.NewSignal(false),
		BatchArchivePaths:      ui.NewSignalFunc([]string(nil), nil),
		EntryPropModal:         ui.NewSignal(false),
		EntryPropData:          ui.NewSignal(EntryPropertiesData{}),
	}
}

func (wb *Workbench) openArchiveAndTriggerExtractTo(filePath string) {
	cleanPath := filepath.Clean(strings.TrimSpace(filePath))
	if cleanPath == "" {
		return
	}
	wb.LastDir = filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.opening", baseName), wb.tPeek("load.probing"))
	run := func() {
		err := wb.Session.OpenRootFileWithProgress(ctx, cleanPath, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Open Failed", err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.afterLayerChanged()
			wb.TriggerExtractToFolder()
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// BeginTransfer starts a cancellable extract or compress progress HUD session.
func (wb *Workbench) BeginTransfer(mode, title, subtitle string, bytesTotal, filesTotal int64) (context.Context, uint64) {
	ctx, cancel := context.WithCancel(context.Background())
	wb.transferMu.Lock()
	if wb.transferCancel != nil {
		wb.transferCancel()
	}
	wb.transferSeq++
	seq := wb.transferSeq
	wb.transferCancel = cancel
	wb.transferMu.Unlock()

	wb.postUI(func() {
		wb.transferMu.Lock()
		cur := wb.transferSeq == seq
		wb.transferMu.Unlock()
		if !cur {
			return
		}
		wb.TransferMode.Set(mode)
		wb.TransferTitle.Set(title)
		wb.TransferSubtitle.Set(subtitle)
		wb.TransferPercent.Set(0)
		wb.TransferBytesDone.Set(0)
		wb.TransferBytesTotal.Set(max(bytesTotal, 0))
		wb.TransferFilesDone.Set(0)
		wb.TransferFilesTotal.Set(max(filesTotal, 0))
		wb.TransferSpeedMB.Set(0)
		wb.TransferPeakMB.Set(0)
		wb.TransferETAText.Set(wb.tPeek("transfer.calculating"))
		wb.TransferMinimized.Set(false)
		wb.RateHistory.Set([]float64{0, 0, 0, 0, 0, 0, 0, 0})
		wb.TransferActive.Set(true)
	})
	return ctx, seq
}

// UpdateTransferProgress pushes live byte/file progress, speed (MB/s), peak speed, ETA, and sparkline samples.
func (wb *Workbench) UpdateTransferProgress(seq uint64, snap engine.TelemetrySnapshot) {
	wb.postUI(func() {
		wb.transferMu.Lock()
		cur := wb.transferSeq == seq
		wb.transferMu.Unlock()
		if !cur || !wb.TransferActive.Peek() {
			return
		}
		pct := float32(snap.ProgressRatio * 100.0)
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		wb.TransferPercent.Set(pct)
		wb.TransferBytesDone.Set(snap.BytesDone)
		if snap.BytesTotal > 0 {
			wb.TransferBytesTotal.Set(snap.BytesTotal)
		}
		wb.TransferFilesDone.Set(snap.FilesDone)
		if snap.FilesTotal > 0 {
			wb.TransferFilesTotal.Set(snap.FilesTotal)
		}
		wb.TransferSpeedMB.Set(snap.MBPerSec)
		if snap.MBPerSec > wb.TransferPeakMB.Peek() {
			wb.TransferPeakMB.Set(snap.MBPerSec)
		}
		wb.TransferETAText.Set(formatTransferETA(snap.ETASeconds, wb.tPeek("transfer.calculating")))
		wb.ThroughputMB.Set(snap.MBPerSec)
		wb.RateHistory.Update(func(prev []float64) []float64 {
			next := slices.Clone(prev)
			if len(next) >= 24 {
				next = next[1:]
			}
			return append(next, max(snap.MBPerSec, 0.1))
		})
	})
}

// FinishTransfer closes the live transfer progress HUD if seq is still the active transfer.
func (wb *Workbench) FinishTransfer(seq uint64) {
	wb.transferMu.Lock()
	cur := wb.transferSeq == seq
	if cur && wb.transferCancel != nil {
		wb.transferCancel()
		wb.transferCancel = nil
	}
	wb.transferMu.Unlock()
	if !cur {
		return
	}
	wb.postUI(func() {
		wb.transferMu.Lock()
		stillCur := wb.transferSeq == seq
		wb.transferMu.Unlock()
		if !stillCur {
			return
		}
		wb.TransferActive.Set(false)
		wb.TransferMinimized.Set(false)
		wb.TransferPercent.Set(100)
	})
}

// CancelActiveTransfer cancels the active extract or compress operation and hides the transfer progress HUD.
func (wb *Workbench) CancelActiveTransfer() {
	wb.transferMu.Lock()
	cancel := wb.transferCancel
	wb.transferCancel = nil
	wb.transferSeq++
	wb.transferMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if wb.TransferActive != nil {
		wb.TransferActive.Set(false)
		wb.TransferMinimized.Set(false)
	}
}

func formatTransferETA(sec int64, fallback string) string {
	if sec <= 0 {
		return fallback
	}
	if sec < 60 {
		return fmt.Sprintf("00:%02d", sec)
	}
	mins := sec / 60
	rem := sec % 60
	if mins < 60 {
		return fmt.Sprintf("%02d:%02d", mins, rem)
	}
	hrs := mins / 60
	mins = mins % 60
	return fmt.Sprintf("%d:%02d:%02d", hrs, mins, rem)
}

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
			cleaned = append(cleaned, filepath.Clean(tp))
		}
	}
	if len(cleaned) == 0 {
		return
	}

	packAlreadyOpen := wb.PackModal.Peek()
	process := func() {
		if !packAlreadyOpen && len(cleaned) == 1 {
			single := cleaned[0]
			lower := strings.ToLower(single)
			if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
				wb.ImportYAMLRulesFromPath(single)
				return
			}
			if info, err := os.Stat(single); err == nil && !info.IsDir() && looksOpenableArchive(single) {
				wb.OpenArchivePathAsync(single)
				return
			}
		} else if !packAlreadyOpen && len(cleaned) > 1 {
			allArchives := true
			for _, candidate := range cleaned {
				info, err := os.Stat(candidate)
				if err != nil || info.IsDir() || !looksOpenableArchive(candidate) {
					allArchives = false
					break
				}
			}
			if allArchives {
				batchCopy := slices.Clone(cleaned)
				wb.postUI(func() {
					wb.OpenBatchArchiveModal(batchCopy)
				})
				return
			}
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

// InteractivePasswordProvider returns a PasswordProvider that prompts the user on demand.
func (wb *Workbench) InteractivePasswordProvider() vfs.PasswordProvider {
	promptFn := func(ctx context.Context, req vfs.PasswordRequest) ([]byte, error) {
		wb.pwdMu.Lock()
		ch := make(chan passwordReply, 1)
		wb.pwdWaitCh = ch
		wb.pwdMu.Unlock()

		target := req.ArchiveName
		if req.EntryPath != "" {
			target = fmt.Sprintf("%s -> %s", req.ArchiveName, req.EntryPath)
		}
		hint := "This archive is encrypted. Enter password to unlock:"
		if req.Attempt > 1 {
			hint = fmt.Sprintf("Incorrect password (attempt %d). Please try again:", req.Attempt)
		}

		wb.postUI(func() {
			wb.PasswordTarget.Set(target)
			wb.PasswordHint.Set(hint)
			wb.PasswordInput.Set("")
			wb.PasswordModal.Set(true)
		})

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case rep := <-ch:
			if rep.canceled {
				return nil, context.Canceled
			}
			return []byte(rep.password), nil
		}
	}
	return wb.buildPasswordBookProvider(promptFn)
}

// SubmitPasswordModal resolves a pending on-demand password request.
func (wb *Workbench) SubmitPasswordModal(canceled bool) {
	pwd := wb.PasswordInput.Peek()
	wb.PasswordInput.Set("")
	wb.PasswordModal.Set(false)

	wb.pwdMu.Lock()
	ch := wb.pwdWaitCh
	wb.pwdWaitCh = nil
	wb.pwdMu.Unlock()

	if ch != nil {
		select {
		case ch <- passwordReply{password: pwd, canceled: canceled}:
		default:
		}
	}
}

type conflictPromptReply struct {
	Action   security.ConflictAction
	ApplyAll bool
}

// OpenExtractOptionsModal opens the commercial extraction options dialog with optional selected row keys.
func (wb *Workbench) OpenExtractOptionsModal(explicitKeys []string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	wb.extractExplicitKeys = slices.Clone(explicitKeys)
	dest := wb.getLastDir()
	if diskPath := wb.Session.ActiveDiskPath(); diskPath != "" {
		dest = filepath.Dir(diskPath)
	}
	if dest == "" {
		dest, _ = os.Getwd()
	}
	wb.ExtractDestDir.Set(dest)
	if pol := wb.SettingConflictPolicy.Peek(); pol != "" {
		wb.ExtractPolicy.Set(pol)
	} else {
		wb.ExtractPolicy.Set("overwrite")
	}
	wb.ExtractPathMode.Set("full")
	wb.ExtractStripText.Set("0")
	wb.ExtractKeepBroken.Set(false)
	wb.ExtractDeleteSource.Set(false)
	wb.ExtractModal.Set(true)
}

// ExecuteExtractOptionsModal validates extraction settings and launches extraction off the UI thread.
func (wb *Workbench) ExecuteExtractOptionsModal() {
	dest := strings.TrimSpace(wb.ExtractDestDir.Peek())
	if dest == "" {
		return
	}
	wb.setLastDir(dest)
	wb.ExtractModal.Set(false)

	mode := wb.ExtractPathMode.Peek()
	flat := mode == "flat"
	trimPrefix := ""
	strip := 0
	if mode == "relative" {
		trimPrefix = strings.Trim(wb.CurrentDir.Peek(), "/")
	} else if sVal, err := strconv.Atoi(strings.TrimSpace(wb.ExtractStripText.Peek())); err == nil && sVal > 0 {
		strip = sVal
	}
	wb.runWorkbenchExtractWithOptions(
		dest,
		slices.Clone(wb.extractExplicitKeys),
		wb.ExtractPolicy.Peek(),
		flat,
		strip,
		trimPrefix,
		wb.ExtractKeepBroken.Peek(),
		wb.ExtractDeleteSource.Peek(),
	)
}

// ResolveConflictPrompt unblocks a waiting RootWriter OnConflictInfo prompt with the user's decision.
func (wb *Workbench) ResolveConflictPrompt(action security.ConflictAction) {
	applyAll := wb.ConflictApplyAll.Peek()
	wb.ConflictModal.Set(false)

	wb.conflictMu.Lock()
	ch := wb.conflictRespCh
	wb.conflictRespCh = nil
	wb.conflictMu.Unlock()

	if ch != nil {
		select {
		case ch <- conflictPromptReply{Action: action, ApplyAll: applyAll}:
		default:
		}
	}
}

func (wb *Workbench) buildRichConflictResolver(policyStr string) (security.ConflictPolicy, func(context.Context, security.ConflictInfo) (security.ConflictAction, error)) {
	pol := security.ParseConflictPolicy(policyStr)
	if pol == security.ConflictPolicyDefault {
		pol = security.ConflictPolicyOverwriteAll
	}
	if pol != security.ConflictPolicyAsk {
		return pol, nil
	}
	var stickyMu sync.Mutex
	var stickyAction security.ConflictAction
	promptFn := func(ctx context.Context, info security.ConflictInfo) (security.ConflictAction, error) {
		stickyMu.Lock()
		cached := stickyAction
		stickyMu.Unlock()
		if cached != 0 {
			return cached, nil
		}

		wb.conflictMu.Lock()
		ch := make(chan conflictPromptReply, 1)
		wb.conflictRespCh = ch
		wb.conflictMu.Unlock()

		wb.postUI(func() {
			wb.ConflictPromptPath.Set(info.RelPath)
			wb.ConflictApplyAll.Set(false)
			wb.ConflictModal.Set(true)
		})

		select {
		case <-ctx.Done():
			return security.ConflictAbort, ctx.Err()
		case rep := <-ch:
			if rep.ApplyAll && rep.Action != 0 {
				stickyMu.Lock()
				stickyAction = rep.Action
				stickyMu.Unlock()
			}
			if rep.Action == 0 {
				return security.ConflictSkip, nil
			}
			return rep.Action, nil
		}
	}
	return security.ConflictPolicyAsk, promptFn
}
