// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// BatchRenameState holds reactive signals for the desktop Batch Multi-Rename modal.
type BatchRenameState struct {
	Modal         *ui.Signal[bool]
	Targets       *ui.Signal[[]string]
	Find          *ui.Signal[string]
	Replace       *ui.Signal[string]
	UseRegex      *ui.Signal[bool]
	CaseSensitive *ui.Signal[bool]
	CaseMode      *ui.Signal[string]
	Prefix        *ui.Signal[string]
	Suffix        *ui.Signal[string]
	IncludeExt    *ui.Signal[bool]
	Start         *ui.Signal[string]
	Step          *ui.Signal[string]
	Pad           *ui.Signal[string]
}

func newBatchRenameState() *BatchRenameState {
	return &BatchRenameState{
		Modal:         ui.NewSignal(false),
		Targets:       ui.NewSignalFunc([]string(nil), slices.Equal),
		Find:          ui.NewSignal(""),
		Replace:       ui.NewSignal(""),
		UseRegex:      ui.NewSignal(false),
		CaseSensitive: ui.NewSignal(false),
		CaseMode:      ui.NewSignal(""),
		Prefix:        ui.NewSignal(""),
		Suffix:        ui.NewSignal(""),
		IncludeExt:    ui.NewSignal(false),
		Start:         ui.NewSignal("1"),
		Step:          ui.NewSignal("1"),
		Pad:           ui.NewSignal("1"),
	}
}

func (wb *Workbench) closeBatchRenameModal() {
	if wb.BatchRename != nil && wb.BatchRename.Modal != nil {
		wb.BatchRename.Modal.Set(false)
	}
}

// OpenBatchRenameModal opens the desktop Batch Multi-Rename modal for explicit paths,
// active browser selection, current directory entries, or all top-level entries.
func (wb *Workbench) OpenBatchRenameModal(paths []string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push(wb.tPeek("batch_rename.err_title"), reason, feedback.ToneWarning)
		return
	}
	if wb.BatchRename == nil {
		return
	}

	rawTargets := paths
	if len(rawTargets) == 0 {
		rawTargets = wb.activeSelectedArchivePaths()
	}
	if len(rawTargets) == 0 {
		if curDir := strings.Trim(wb.CurrentDir.Peek(), "/"); curDir != "" {
			rows := wb.Session.QueryRows(curDir, "")
			rawTargets = make([]string, 0, len(rows))
			for _, r := range rows {
				if p := strings.Trim(r.FullPath, "/"); p != "" {
					rawTargets = append(rawTargets, p)
				}
			}
		}
	}

	seen := make(map[string]bool, len(rawTargets))
	cleanTargets := make([]string, 0, len(rawTargets))
	for _, raw := range rawTargets {
		cp := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if cp != "" && !seen[cp] {
			seen[cp] = true
			cleanTargets = append(cleanTargets, cp)
		}
	}

	wb.BatchRename.Targets.Set(cleanTargets)
	wb.BatchRename.Find.Set("")
	wb.BatchRename.Replace.Set("")
	wb.BatchRename.UseRegex.Set(false)
	wb.BatchRename.CaseSensitive.Set(false)
	wb.BatchRename.CaseMode.Set("")
	wb.BatchRename.Prefix.Set("")
	wb.BatchRename.Suffix.Set("")
	wb.BatchRename.IncludeExt.Set(false)
	wb.BatchRename.Start.Set("1")
	wb.BatchRename.Step.Set("1")
	wb.BatchRename.Pad.Set("1")
	wb.BatchRename.Modal.Set(true)
}

func (wb *Workbench) buildBatchRenameRule(reactive bool) engine.BatchRenameRule {
	if wb.BatchRename == nil {
		return engine.BatchRenameRule{}
	}
	br := wb.BatchRename
	readStr := func(sig *ui.Signal[string]) string {
		if sig == nil {
			return ""
		}
		if reactive {
			return sig.Get()
		}
		return sig.Peek()
	}
	readBool := func(sig *ui.Signal[bool]) bool {
		if sig == nil {
			return false
		}
		if reactive {
			return sig.Get()
		}
		return sig.Peek()
	}
	var targets []string
	if br.Targets != nil {
		if reactive {
			targets = br.Targets.Get()
		} else {
			targets = br.Targets.Peek()
		}
	}

	start, _ := strconv.Atoi(strings.TrimSpace(readStr(br.Start)))
	if start <= 0 {
		start = 1
	}
	step, _ := strconv.Atoi(strings.TrimSpace(readStr(br.Step)))
	if step <= 0 {
		step = 1
	}
	pad, _ := strconv.Atoi(strings.TrimSpace(readStr(br.Pad)))
	if pad <= 0 {
		pad = 1
	}

	return engine.BatchRenameRule{
		Paths:         slices.Clone(targets),
		Find:          readStr(br.Find),
		Replace:       readStr(br.Replace),
		UseRegex:      readBool(br.UseRegex),
		CaseSensitive: readBool(br.CaseSensitive),
		CaseMode:      readStr(br.CaseMode),
		Prefix:        readStr(br.Prefix),
		Suffix:        readStr(br.Suffix),
		IncludeExt:    readBool(br.IncludeExt),
		CounterStart:  start,
		CounterStep:   step,
		CounterPad:    pad,
	}
}

// ExecuteBatchRenameModal validates the live batch rename preview and atomically applies it to the open archive.
func (wb *Workbench) ExecuteBatchRenameModal() {
	if wb.BatchRename == nil {
		return
	}
	rule := wb.buildBatchRenameRule(false)
	items, err := wb.Session.PreviewBatchRename(rule)
	if err != nil {
		wb.ToastMgr.Push(wb.tPeek("batch_rename.err_title"), err.Error(), feedback.ToneDanger)
		return
	}
	changed := 0
	for _, it := range items {
		if it.Conflict != "" {
			wb.ToastMgr.Push(wb.tPeek("batch_rename.err_title"), fmt.Sprintf("%s -> %s: %s", it.OldPath, it.NewPath, it.Conflict), feedback.ToneWarning)
			return
		}
		if it.Changed {
			changed++
		}
	}
	if changed == 0 {
		wb.ToastMgr.Push(wb.tPeek("batch_rename.title"), wb.tPeek("batch_rename.no_changes"), feedback.ToneWarning)
		return
	}

	wb.BatchRename.Modal.Set(false)
	prevDir := strings.Trim(wb.CurrentDir.Peek(), "/")
	ctx, seq := wb.beginLoadOperation(wb.tPeek("batch_rename.loading"), wb.tPeek("load.rewriting_headers"))

	run := func() {
		count, bErr := wb.Session.BatchRenamePathsInActive(ctx, rule, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if bErr != nil {
				if !errors.Is(bErr, context.Canceled) {
					wb.ToastMgr.Push(wb.tPeek("batch_rename.err_title"), bErr.Error(), feedback.ToneDanger)
				}
				return
			}
			restoreDir := prevDir
			if restoreDir != "" && len(wb.Session.QueryRows(restoreDir, "")) == 0 {
				restoreDir = ""
			}
			wb.afterLayerChangedKeepHistory(restoreDir)
			wb.ToastMgr.Push(wb.tPeek("batch_rename.done_title"), wb.tPeek("batch_rename.done_msg", count), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// ExecuteEncryptConvertWithOptions executes Convert / Encrypt including optional SFX stub and .pvrec recovery creation.
func (wb *Workbench) ExecuteEncryptConvertWithOptions() {
	fmtKey := wb.EncryptFormat.Peek()
	is7z := fmtKey == "7z"
	enablePwd := (strings.HasPrefix(fmtKey, "zip") || is7z) && wb.EncryptEnablePwd.Peek()
	pwd := wb.EncryptPassword.Peek()
	if enablePwd {
		if len(pwd) < 4 {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("toast.pwd_short.msg"), feedback.ToneWarning)
			return
		}
		if wb.EncryptPasswordConfirm != nil && pwd != wb.EncryptPasswordConfirm.Peek() {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("pack.pwd_mismatch"), feedback.ToneWarning)
			return
		}
	}

	inPlace := wb.EncryptInPlace.Peek()
	customSplit := ""
	if wb.EncryptSplitCustomMB != nil {
		customSplit = wb.EncryptSplitCustomMB.Peek()
	}
	splitBytes := resolveSplitVolumeBytes(wb.EncryptSplitSize.Peek(), customSplit)
	if splitBytes > 0 || (!strings.HasPrefix(fmtKey, "zip") && !is7z) {
		inPlace = false
	}

	createSFX := !inPlace && splitBytes <= 0 && (strings.HasPrefix(fmtKey, "zip") || is7z) &&
		wb.EncryptCreateSFX != nil && wb.EncryptCreateSFX.Peek()
	sfxTarget := "auto"
	if wb.EncryptSFXTarget != nil {
		sfxTarget = wb.EncryptSFXTarget.Peek()
	}
	sfxBanner := ""
	if wb.EncryptSFXBanner != nil {
		sfxBanner = wb.EncryptSFXBanner.Peek()
	}
	createRecovery := !inPlace && wb.EncryptCreateRecovery != nil && wb.EncryptCreateRecovery.Peek()

	lvl := speedPresetToLevel(wb.EncryptSpeed.Peek())
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	overrideCodec := ""
	if wb.EncryptCodec != nil {
		overrideCodec = wb.EncryptCodec.Peek()
	}
	spec := resolvePackFormatSpec(fmtKey, overrideCodec)
	formatID, codecID, outExt := spec.formatID, spec.defaultCodec, spec.outExt
	if createSFX {
		switch sfxTarget {
		case "windows":
			outExt = ".exe"
		case "posix":
			outExt = ".sh"
		default:
			outExt = ".sfx"
		}
	}

	filter7z := ""
	if is7z && wb.EncryptFilter != nil {
		filter7z = wb.EncryptFilter.Peek()
	}
	wOpts := vfs.WriteOptions{
		CodecID:        codecID,
		Filter:         filter7z,
		Level:          lvl,
		Concurrency:    max(workers, 0),
		Solid:          is7z && (wb.EncryptSolid == nil || wb.EncryptSolid.Peek()),
		EncryptHeaders: is7z && enablePwd && (wb.EncryptHeaders == nil || wb.EncryptHeaders.Peek()),
		SplitBytes:     splitBytes,
	}
	if enablePwd {
		wOpts.Encryption = vfs.EncryptAES256
		wOpts.Password = []byte(pwd)
	}

	wb.EncryptPassword.Set("")
	if wb.EncryptPasswordConfirm != nil {
		wb.EncryptPasswordConfirm.Set("")
	}
	if wb.EncryptCreateSFX != nil {
		wb.EncryptCreateSFX.Set(false)
	}
	if wb.EncryptSFXBanner != nil {
		wb.EncryptSFXBanner.Set("")
	}
	if wb.EncryptCreateRecovery != nil {
		wb.EncryptCreateRecovery.Set(false)
	}
	wb.EncryptModal.Set(false)

	if inPlace {
		prevDir := wb.CurrentDir.Peek()
		ctx, seq := wb.beginLoadOperation(wb.tPeek("load.encrypting"), wb.tPeek("load.recompressing"))
		run := func() {
			_, err := wb.Session.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
				InPlace:   true,
				FormatID:  formatID,
				WriteOpts: wOpts,
			}, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
				wb.updateLoadProgress(seq, p)
			})
			if !wb.finishLoadOperation(seq) {
				return
			}
			wb.postUI(func() {
				if err != nil {
					wb.ToastMgr.Push("Encryption Failed", err.Error(), feedback.ToneDanger)
					return
				}
				wb.afterLayerChangedKeepHistory(prevDir)
				msg := "Updated archive encryption settings in-place"
				if enablePwd {
					msg = "Protected archive with WinZip AE-2 AES-256 encryption"
				}
				wb.ToastMgr.Push("Archive Updated", msg, feedback.ToneSuccess)
			})
		}
		if wb.MainWin == nil {
			run()
		} else {
			go run()
		}
		return
	}

	if wb.PickSaveArchive == nil {
		return
	}
	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}
	stem := security.StripArchiveExtensions(meta.Name)
	if enablePwd {
		stem += "-encrypted"
	} else {
		stem += "-converted"
	}
	baseDir := wb.getLastDir()
	if meta.DiskPath != "" {
		baseDir = filepath.Dir(meta.DiskPath)
	}
	defaultOut := filepath.Join(baseDir, stem+outExt)

	runFileConvert := func() {
		chosenOut, err := wb.PickSaveArchive(defaultOut)
		if err != nil || strings.TrimSpace(chosenOut) == "" {
			return
		}
		wb.setLastDir(filepath.Dir(chosenOut))
		ctx, seq := wb.beginLoadOperation(wb.tPeek("load.converting", filepath.Base(chosenOut)), wb.tPeek("load.streaming_compress"))
		res, cErr := wb.Session.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
			OutputPath:     chosenOut,
			InPlace:        false,
			FormatID:       formatID,
			WriteOpts:      wOpts,
			CreateSFX:      createSFX,
			SFXTarget:      sfxTarget,
			SFXBanner:      sfxBanner,
			CreateRecovery: createRecovery,
		}, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if cErr != nil {
				wb.ToastMgr.Push("Convert / Encrypt Failed", cErr.Error(), feedback.ToneDanger)
				return
			}
			wb.ToastMgr.Push(
				"Archive Saved",
				fmt.Sprintf("Wrote %d entries -> %s (%d volume(s))", res.EntriesCount, filepath.Base(chosenOut), max(len(res.OutputFiles), 1)),
				feedback.ToneSuccess,
			)
		})
	}
	if wb.MainWin == nil {
		runFileConvert()
	} else {
		go runFileConvert()
	}
}
