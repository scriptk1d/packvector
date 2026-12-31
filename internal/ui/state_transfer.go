// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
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
	PackCodec           *ui.Signal[string]
	PackSpeed           *ui.Signal[string]
	PackSolid           *ui.Signal[bool]
	PackFilter          *ui.Signal[string]
	PackExclude         *ui.Signal[string]
	PackAddMode         *ui.Signal[string]
	PackSeparate        *ui.Signal[bool]
	PackFlatten         *ui.Signal[bool]
	PackFollowLinks     *ui.Signal[bool]
	PackTestAfter       *ui.Signal[bool]
	PackDeleteSource    *ui.Signal[bool]
	PackEncryptAES      *ui.Signal[bool]
	PackEncryptHeaders  *ui.Signal[bool]
	PackPassword        *ui.Signal[string]
	PackPasswordConfirm *ui.Signal[string]
	PackSplitSize       *ui.Signal[string]
	PackSplitCustomMB   *ui.Signal[string]
	PackComment         *ui.Signal[string]
	PackCreateRecovery  *ui.Signal[bool]
	PackCreateSFX       *ui.Signal[bool]
	PackSFXTarget       *ui.Signal[string]
	PackSFXBanner       *ui.Signal[string]

	ExtractSmartRoot    *ui.Signal[bool]
	ExtractUnwrapNested *ui.Signal[bool]
	ExtractModal        *ui.Signal[bool]
	ExtractDestDir      *ui.Signal[string]
	ExtractPolicy       *ui.Signal[string]
	ExtractPathMode     *ui.Signal[string]
	ExtractStripText    *ui.Signal[string]
	ExtractInclude      *ui.Signal[string]
	ExtractExclude      *ui.Signal[string]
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
	EncryptCodec           *ui.Signal[string]
	EncryptSpeed           *ui.Signal[string]
	EncryptSolid           *ui.Signal[bool]
	EncryptFilter          *ui.Signal[string]
	EncryptEnablePwd       *ui.Signal[bool]
	EncryptHeaders         *ui.Signal[bool]
	EncryptPassword        *ui.Signal[string]
	EncryptPasswordConfirm *ui.Signal[string]
	EncryptSplitSize       *ui.Signal[string]
	EncryptSplitCustomMB   *ui.Signal[string]
	EncryptCreateSFX       *ui.Signal[bool]
	EncryptSFXTarget       *ui.Signal[string]
	EncryptSFXBanner       *ui.Signal[string]
	EncryptCreateRecovery  *ui.Signal[bool]
	BatchRename            *BatchRenameState

	NamePromptModal    *ui.Signal[bool]
	NamePromptMode     *ui.Signal[string]
	NamePromptTarget   *ui.Signal[string]
	NamePromptInput    *ui.Signal[string]
	DeleteConfirmModal *ui.Signal[bool]
	DeleteTargetPaths  *ui.Signal[[]string]
	InfoModal          *ui.Signal[bool]
	InfoData           *ui.Signal[engine.ArchivePhysicalInfo]
	InfoCommentInput   *ui.Signal[string]

	BatchModal          *ui.Signal[bool]
	BatchArchivePaths   *ui.Signal[[]string]
	DropChoiceModal     *ui.Signal[bool]
	DropChoicePaths     *ui.Signal[[]string]
	DropChoiceTargetDir *ui.Signal[string]
	DropChoiceCanOpen   *ui.Signal[bool]
	EntryPropModal      *ui.Signal[bool]
	EntryPropData       *ui.Signal[EntryPropertiesData]
	entryPropMu         sync.Mutex
	entryPropCancel     context.CancelFunc
	entryPropSeq        uint64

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
		PackCodec:              ui.NewSignal(""),
		PackSpeed:              ui.NewSignal(defCfg.DefaultSpeed),
		PackSolid:              ui.NewSignal(true),
		PackFilter:             ui.NewSignal("auto"),
		PackExclude:            ui.NewSignal(""),
		PackAddMode:            ui.NewSignal("replace"),
		PackSeparate:           ui.NewSignal(false),
		PackFlatten:            ui.NewSignal(false),
		PackFollowLinks:        ui.NewSignal(false),
		PackTestAfter:          ui.NewSignal(false),
		PackDeleteSource:       ui.NewSignal(false),
		PackEncryptAES:         ui.NewSignal(false),
		PackEncryptHeaders:     ui.NewSignal(true),
		PackPassword:           ui.NewSignal(""),
		PackPasswordConfirm:    ui.NewSignal(""),
		PackSplitSize:          ui.NewSignal(defCfg.DefaultSplit),
		PackSplitCustomMB:      ui.NewSignal("100"),
		PackComment:            ui.NewSignal(""),
		PackCreateRecovery:     ui.NewSignal(false),
		PackCreateSFX:          ui.NewSignal(false),
		PackSFXTarget:          ui.NewSignal("auto"),
		PackSFXBanner:          ui.NewSignal(""),
		ExtractSmartRoot:       ui.NewSignal(defCfg.SmartRoot),
		ExtractUnwrapNested:    ui.NewSignal(false),
		ExtractModal:           ui.NewSignal(false),
		ExtractDestDir:         ui.NewSignal(""),
		ExtractPolicy:          ui.NewSignal(defCfg.ConflictPolicy),
		ExtractPathMode:        ui.NewSignal("full"),
		ExtractStripText:       ui.NewSignal("0"),
		ExtractInclude:         ui.NewSignal(""),
		ExtractExclude:         ui.NewSignal(""),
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
		EncryptCodec:           ui.NewSignal(""),
		EncryptSpeed:           ui.NewSignal("balanced"),
		EncryptSolid:           ui.NewSignal(true),
		EncryptFilter:          ui.NewSignal("auto"),
		EncryptEnablePwd:       ui.NewSignal(true),
		EncryptHeaders:         ui.NewSignal(true),
		EncryptPassword:        ui.NewSignal(""),
		EncryptPasswordConfirm: ui.NewSignal(""),
		EncryptSplitSize:       ui.NewSignal("0"),
		EncryptSplitCustomMB:   ui.NewSignal("100"),
		EncryptCreateSFX:       ui.NewSignal(false),
		EncryptSFXTarget:       ui.NewSignal("auto"),
		EncryptSFXBanner:       ui.NewSignal(""),
		EncryptCreateRecovery:  ui.NewSignal(false),
		BatchRename:            newBatchRenameState(),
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
		DropChoiceModal:        ui.NewSignal(false),
		DropChoicePaths:        ui.NewSignalFunc([]string(nil), slices.Equal),
		DropChoiceTargetDir:    ui.NewSignal(""),
		DropChoiceCanOpen:      ui.NewSignal(false),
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
	wb.postUI(func() {
		if wb.TransferActive != nil {
			wb.TransferActive.Set(false)
			wb.TransferMinimized.Set(false)
		}
	})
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
