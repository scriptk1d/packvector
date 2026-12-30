// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// TriggerAddFilesToArchive picks files via native OS dialog and adds them into targetArchiveDir of the active archive.
func (wb *Workbench) TriggerAddFilesToArchive(targetArchiveDir string) {
	if !wb.Session.HasActive() {
		wb.PackModal.Set(true)
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
		wb.OpenEncryptConvertModal(false)
		return
	}
	if wb.PickPackFiles == nil {
		return
	}
	go func() {
		files, err := wb.PickPackFiles()
		if err != nil || len(files) == 0 {
			return
		}
		wb.runAddPathsToActiveAsync(targetArchiveDir, files)
	}()
}

// TriggerAddFolderToArchive picks a folder via native OS dialog and adds it into targetArchiveDir of the active archive.
func (wb *Workbench) TriggerAddFolderToArchive(targetArchiveDir string) {
	if !wb.Session.HasActive() {
		wb.PackModal.Set(true)
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
		wb.OpenEncryptConvertModal(false)
		return
	}
	if wb.PickPackFolder == nil {
		return
	}
	go func() {
		dir, err := wb.PickPackFolder()
		if err != nil || strings.TrimSpace(dir) == "" {
			return
		}
		wb.runAddPathsToActiveAsync(targetArchiveDir, []string{dir})
	}()
}

// AddQueuedPackSourcesToActiveArchive inserts or merges items queued in PackModal into the open writable archive.
func (wb *Workbench) AddQueuedPackSourcesToActiveArchive() {
	sources := slices.Clone(wb.PackSources.Peek())
	if len(sources) == 0 {
		wb.ToastMgr.Push("No Items Selected", "Add or drop files first", feedback.ToneWarning)
		return
	}
	paths := make([]string, len(sources))
	for i, s := range sources {
		paths[i] = s.Path
	}
	modeStr := "replace"
	if wb.PackAddMode != nil && strings.TrimSpace(wb.PackAddMode.Peek()) != "" {
		modeStr = wb.PackAddMode.Peek()
	}
	mode, err := engine.NormalizeAddMode(modeStr)
	if err != nil {
		mode = engine.AddModeReplace
	}
	var excl []string
	if wb.PackExclude != nil {
		excl = parsePatternList(wb.PackExclude.Peek())
	}
	wb.PackModal.Set(false)
	wb.PackSources.Set(nil)
	wb.runMergePathsToActiveAsync(wb.CurrentDir.Peek(), paths, mode, excl)
}

func (wb *Workbench) runAddPathsToActiveAsync(targetArchiveDir string, diskPaths []string) {
	wb.runMergePathsToActiveAsync(targetArchiveDir, diskPaths, engine.AddModeReplace, nil)
}

func (wb *Workbench) runMergePathsToActiveAsync(
	targetArchiveDir string,
	diskPaths []string,
	mode engine.AddMode,
	excludes []string,
) {
	prevDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.adding_files"), wb.tPeek("load.preparing_rewrite"))

	run := func() {
		res, err := wb.Session.AddPathsWithOptions(ctx, diskPaths, engine.AddOptions{
			ArchiveDir:      targetArchiveDir,
			Mode:            mode,
			ExcludePatterns: excludes,
			Password:        wb.InteractivePasswordProvider(),
			OnProgress: func(p engine.LoadProgress) {
				wb.updateLoadProgress(seq, p)
			},
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Add Files Failed", err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			if mode != engine.AddModeReplace {
				wb.ToastMgr.Push(
					wb.tPeek("toast.archive_updated.title"),
					wb.tPeek("toast.merged_items.msg", res.Added, res.Updated, res.Skipped, res.Removed),
					feedback.ToneSuccess,
				)
			} else {
				wb.ToastMgr.Push(
					wb.tPeek("toast.archive_updated.title"),
					wb.tPeek("toast.added_items.msg", res.Added+res.Updated),
					feedback.ToneSuccess,
				)
			}
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// OpenRenameModal opens the single-name Rename modal for oldRelPath.
func (wb *Workbench) OpenRenameModal(oldRelPath string) {
	clean := strings.Trim(oldRelPath, "/")
	if clean == "" {
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Cannot Rename In-Place", reason, feedback.ToneWarning)
		return
	}
	wb.NamePromptMode.Set("rename")
	wb.NamePromptTarget.Set(clean)
	wb.NamePromptInput.Set(path.Base(clean))
	wb.NamePromptModal.Set(true)
}

// OpenNewFolderModal opens the single-name Create Folder modal inside parentRelDir.
func (wb *Workbench) OpenNewFolderModal(parentRelDir string) {
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Cannot Create Folder In-Place", reason, feedback.ToneWarning)
		return
	}
	wb.NamePromptMode.Set("new_folder")
	wb.NamePromptTarget.Set(strings.Trim(parentRelDir, "/"))
	wb.NamePromptInput.Set("new-folder")
	wb.NamePromptModal.Set(true)
}

// SubmitNamePromptModal executes Rename Entry or Create New Folder asynchronously with atomic disk rewrite.
func (wb *Workbench) SubmitNamePromptModal() {
	mode := wb.NamePromptMode.Peek()
	target := wb.NamePromptTarget.Peek()
	newName := strings.TrimSpace(wb.NamePromptInput.Peek())
	if newName == "" || strings.ContainsAny(newName, `/\`) || newName == "." || newName == ".." {
		wb.ToastMgr.Push("Invalid Name", "Enter a single filename or folder name without path slashes", feedback.ToneWarning)
		return
	}
	wb.NamePromptModal.Set(false)
	prevDir := wb.CurrentDir.Peek()

	if mode == "new_folder" {
		fullFolder := newName
		if target != "" {
			fullFolder = target + "/" + newName
		}
		ctx, seq := wb.beginLoadOperation(wb.tPeek("load.creating_folder", newName), wb.tPeek("load.updating_dir"))
		run := func() {
			err := wb.Session.CreateFolderInActive(ctx, fullFolder, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
				wb.updateLoadProgress(seq, p)
			})
			if !wb.finishLoadOperation(seq) {
				return
			}
			wb.postUI(func() {
				if err != nil {
					wb.ToastMgr.Push("Create Folder Failed", err.Error(), feedback.ToneDanger)
					return
				}
				wb.afterLayerChangedKeepHistory(prevDir)
				wb.ToastMgr.Push(wb.tPeek("toast.folder_created.title"), wb.tPeek("toast.folder_created.msg", fullFolder), feedback.ToneSuccess)
			})
		}
		if wb.MainWin == nil {
			run()
		} else {
			go run()
		}
		return
	}

	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.renaming", path.Base(target)), wb.tPeek("load.rewriting_headers"))
	run := func() {
		count, err := wb.Session.RenamePathInActive(ctx, target, newName, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Rename Failed", err.Error(), feedback.ToneDanger)
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			wb.ToastMgr.Push(wb.tPeek("toast.renamed.title"), wb.tPeek("toast.renamed.msg", count, newName), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// RequestDeletePaths prompts (if ConfirmDelete is enabled) or deletes relPaths from the active writable archive.
func (wb *Workbench) RequestDeletePaths(relPaths []string) {
	var cleaned []string
	for _, p := range relPaths {
		if c := strings.Trim(p, "/"); c != "" {
			cleaned = append(cleaned, c)
		}
	}
	if len(cleaned) == 0 {
		wb.ToastMgr.Push("Nothing Selected", "Select one or more files or folders to delete", feedback.ToneWarning)
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Cannot Delete In-Place", reason, feedback.ToneWarning)
		return
	}
	wb.DeleteTargetPaths.Set(cleaned)
	if wb.SettingConfirmDelete.Peek() {
		wb.DeleteConfirmModal.Set(true)
		return
	}
	wb.ConfirmDeletePaths()
}

// ConfirmDeletePaths executes atomic archive entry deletion in the background.
func (wb *Workbench) ConfirmDeletePaths() {
	targets := slices.Clone(wb.DeleteTargetPaths.Peek())
	wb.DeleteConfirmModal.Set(false)
	if len(targets) == 0 {
		return
	}
	prevDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.deleting"), wb.tPeek("load.repacking"))

	run := func() {
		removed, err := wb.Session.DeletePathsFromActive(ctx, targets, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Delete Failed", err.Error(), feedback.ToneDanger)
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			wb.ToastMgr.Push(wb.tPeek("toast.deleted.title"), wb.tPeek("toast.deleted.msg", removed), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// OpenEncryptConvertModal opens the WinRAR-style Password Encryption (AES-256) & Format Conversion dialog.
func (wb *Workbench) OpenEncryptConvertModal(preferPassword bool) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push("No Archive Mounted", "Open an archive first, or use Pack to create an encrypted archive", feedback.ToneWarning)
		return
	}
	writable, fid, _ := wb.Session.CanMutateInPlace()
	if preferPassword {
		encFmt := "zip"
		if fid == "7z" {
			encFmt = "7z"
		}
		wb.EncryptFormat.Set(encFmt)
		wb.EncryptEnablePwd.Set(true)
		wb.EncryptInPlace.Set(writable && (fid == "zip" || fid == "7z"))
	} else {
		defFmt := wb.SettingDefaultFormat.Peek()
		wb.EncryptFormat.Set(defFmt)
		if !strings.HasPrefix(defFmt, "zip") && defFmt != "7z" {
			wb.EncryptEnablePwd.Set(false)
		}
		wb.EncryptInPlace.Set(false)
	}
	wb.EncryptSpeed.Set(wb.SettingDefaultSpeed.Peek())
	if wb.EncryptCodec != nil {
		wb.EncryptCodec.Set("")
	}
	if wb.EncryptFilter != nil {
		wb.EncryptFilter.Set("auto")
	}
	wb.EncryptSplitSize.Set(wb.SettingDefaultSplit.Peek())
	if wb.EncryptSplitCustomMB != nil {
		wb.EncryptSplitCustomMB.Set("100")
	}
	if wb.EncryptSplitSize.Peek() != "0" {
		wb.EncryptInPlace.Set(false)
	}
	wb.EncryptPassword.Set("")
	if wb.EncryptPasswordConfirm != nil {
		wb.EncryptPasswordConfirm.Set("")
	}
	wb.EncryptModal.Set(true)
}

// ExecuteEncryptConvertModal runs background AES-256 encryption and/or format conversion.
func (wb *Workbench) ExecuteEncryptConvertModal() {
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

	lvl := speedPresetToLevel(wb.EncryptSpeed.Peek())
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	overrideCodec := ""
	if wb.EncryptCodec != nil {
		overrideCodec = wb.EncryptCodec.Peek()
	}
	spec := resolvePackFormatSpec(fmtKey, overrideCodec)
	formatID, codecID, outExt := spec.formatID, spec.defaultCodec, spec.outExt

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

	go func() {
		chosenOut, err := wb.PickSaveArchive(defaultOut)
		if err != nil || strings.TrimSpace(chosenOut) == "" {
			return
		}
		wb.setLastDir(filepath.Dir(chosenOut))
		ctx, seq := wb.beginLoadOperation(wb.tPeek("load.converting", filepath.Base(chosenOut)), wb.tPeek("load.streaming_compress"))
		res, cErr := wb.Session.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
			OutputPath: chosenOut,
			InPlace:    false,
			FormatID:   formatID,
			WriteOpts:  wOpts,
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
	}()
}

// TriggerTestIntegrity verifies CRC-32 and stream decompression integrity across all or selected entries.
func (wb *Workbench) TriggerTestIntegrity(targets []vfs.EntryID) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.testing"), wb.tPeek("load.verifying_crc"))
	run := func() {
		res, err := wb.Session.TestActiveIntegrity(ctx, targets, func(done, total int, bytesVerified int64) {
			pct := float32(done) / float32(max(total, 1)) * 96.0
			wb.updateLoadProgress(seq, engine.LoadProgress{
				Stage:        fmt.Sprintf("Testing CRC-32 & stream integrity (%d / %d files)...", done, total),
				Percent:      pct,
				BytesRead:    bytesVerified,
				EntriesFound: done,
			})
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Integrity Test Aborted", err.Error(), feedback.ToneDanger)
				}
				return
			}
			if len(res.FailedEntries) > 0 {
				wb.ToastMgr.Push(
					"Integrity Errors Detected!",
					fmt.Sprintf("%d corrupted file(s): %s", len(res.FailedEntries), res.FailedEntries[0]),
					feedback.ToneDanger,
				)
				wb.StatusText.Set(wb.tPeek("status.integrity_fail", len(res.FailedEntries), res.TestedFiles))
				return
			}
			msg := fmt.Sprintf("All %d files (%s, %d CRC-32s) verified OK in %s",
				res.TestedFiles, explorer.FormatSize(res.VerifiedBytes), res.CRCChecked, res.Elapsed.Round(time.Millisecond))
			wb.ToastMgr.Push(wb.tPeek("toast.integrity_ok.title"), msg, feedback.ToneSuccess)
			wb.StatusText.Set(wb.tPeek("status.integrity_ok", msg))
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// OpenArchiveInfoModal computes physical archive properties + SHA-256 off-thread and opens the properties/comment modal.
func (wb *Workbench) OpenArchiveInfoModal() {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	run := func() {
		info, ok := wb.Session.InspectPhysicalInfo(true)
		if !ok {
			return
		}
		wb.postUI(func() {
			wb.InfoData.Set(info)
			wb.InfoCommentInput.Set(info.Comment)
			wb.InfoModal.Set(true)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// SaveArchiveComment updates the archive comment on disk atomically.
func (wb *Workbench) SaveArchiveComment() {
	comment := wb.InfoCommentInput.Peek()
	wb.InfoModal.Set(false)
	prevDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.saving_comment"), wb.tPeek("load.rewriting_comment"))

	run := func() {
		err := wb.Session.SetActiveComment(ctx, comment, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Save Comment Failed", err.Error(), feedback.ToneDanger)
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			wb.ToastMgr.Push("Comment Saved", "Updated archive comment", feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// --- Scoped Security Audit & YAML Rule CRUD Methods ---

// CleanOSJunkInActive removes OS metadata junk files (.DS_Store, __MACOSX, Thumbs.db, desktop.ini) from a writable archive.
func (wb *Workbench) CleanOSJunkInActive() {
	if !wb.Session.HasActive() {
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
		return
	}
	curDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation(wb.tPeek("menu.clean_junk"), wb.tPeek("load.rewriting"))

	run := func() {
		removed, err := wb.Session.CleanOSJunkInActive(ctx, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push(wb.tPeek("menu.clean_junk"), err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.afterLayerChangedKeepHistory(curDir)
			wb.ToastMgr.Push(wb.tPeek("menu.clean_junk"), fmt.Sprintf("Removed %d OS junk item(s)", removed), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}
