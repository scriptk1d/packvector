// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/security"
)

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
	if wb.ExtractInclude != nil {
		wb.ExtractInclude.Set("")
	}
	if wb.ExtractExclude != nil {
		wb.ExtractExclude.Set("")
	}
	wb.ExtractKeepBroken.Set(false)
	wb.ExtractDeleteSource.Set(false)
	if wb.ExtractUnwrapNested != nil {
		wb.ExtractUnwrapNested.Set(false)
	}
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

func parsePatternList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	normalized := strings.ReplaceAll(raw, ";", ",")
	parts := strings.Split(normalized, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
