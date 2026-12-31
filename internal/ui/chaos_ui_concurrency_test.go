// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// startMockUILoop simulates the single-threaded desktop UI event loop via wb.postUIHook,
// ensuring all Signal mutations run on one dedicated UI goroutine just like production mygo.UICtx.Post.
func startMockUILoop(wb *Workbench) (runOnUI func(func()), stop func()) {
	ch := make(chan func(), 1024)
	done := make(chan struct{})
	wb.postUIHook = func(fn func()) {
		if fn == nil {
			return
		}
		select {
		case ch <- fn:
		case <-done:
		}
	}
	go func() {
		for {
			select {
			case fn := <-ch:
				fn()
			case <-done:
				for {
					select {
					case fn := <-ch:
						fn()
					default:
						return
					}
				}
			}
		}
	}()
	runOnUI = func(fn func()) {
		ack := make(chan struct{})
		wb.postUIHook(func() {
			defer close(ack)
			fn()
		})
		<-ack
	}
	stop = func() {
		// Flush pending tasks before shutting down the loop.
		ack := make(chan struct{})
		select {
		case ch <- func() { close(ack) }:
			<-ack
		case <-done:
		}
		close(done)
	}
	return runOnUI, stop
}

// C20 [Reordering / Stale Transfer Callback Isolation] (P0)
// Starting Transfer #2 before Transfer #1 finishes must cancel Transfer #1's context,
// and late UpdateTransferProgress/FinishTransfer callbacks carrying seq1 must NEVER
// clobber Transfer #2's active HUD state, title, or progress percentage.
func TestChaos_C20_UIStaleTransferCallbackIsolation(t *testing.T) {
	wb := NewWorkbench("", ViewBrowser)
	defer wb.closeAllTabsCleanup()

	ctx1, seq1 := wb.BeginTransfer("extract", "Job #1", "old.zip", 1000, 10)
	if !wb.TransferActive.Peek() {
		t.Fatalf("TransferActive should be true after BeginTransfer #1")
	}

	ctx2, seq2 := wb.BeginTransfer("pack", "Job #2", "new.pck", 2000, 20)
	if seq2 <= seq1 {
		t.Fatalf("expected monotonic transfer seq: seq1=%d seq2=%d", seq1, seq2)
	}
	if ctx1.Err() == nil {
		t.Fatalf("Transfer #1 context was not canceled when Transfer #2 began")
	}
	if ctx2.Err() != nil {
		t.Fatalf("Transfer #2 context unexpectedly canceled: %v", ctx2.Err())
	}

	// Deliver stale progress and stale finish for seq1.
	wb.UpdateTransferProgress(seq1, engine.TelemetrySnapshot{
		ProgressRatio: 0.99,
		BytesDone:     990,
		BytesTotal:    1000,
		FilesDone:     9,
		FilesTotal:    10,
		MBPerSec:      123.4,
	})
	wb.FinishTransfer(seq1)

	if !wb.TransferActive.Peek() {
		t.Fatalf("P0 STALE CLOBBER: stale FinishTransfer(seq1) deactivated Transfer #2")
	}
	if got := wb.TransferTitle.Peek(); got != "Job #2" {
		t.Fatalf("TransferTitle clobbered: got %q, want %q", got, "Job #2")
	}
	if got := wb.TransferPercent.Peek(); got != 0 {
		t.Fatalf("P0 STALE CLOBBER: stale UpdateTransferProgress(seq1) overwrote Transfer #2 percent to %v", got)
	}

	// Legitimate update & finish for seq2 must work cleanly.
	wb.UpdateTransferProgress(seq2, engine.TelemetrySnapshot{
		ProgressRatio: 0.5,
		BytesDone:     1000,
		BytesTotal:    2000,
		FilesDone:     10,
		FilesTotal:    20,
		MBPerSec:      50.0,
	})
	if got := wb.TransferPercent.Peek(); got < 49 || got > 51 {
		t.Fatalf("expected Transfer #2 percent ~50, got %v", got)
	}
	wb.FinishTransfer(seq2)
	if wb.TransferActive.Peek() {
		t.Fatalf("TransferActive should be false after FinishTransfer(seq2)")
	}
}

// C21 [Reordering / Stale Load Callback After Cancel & Re-Open] (P0)
// Canceling Load #1 must cancel ctx1; starting Load #2 and then receiving stale
// updateLoadProgress(seq1) and finishLoadOperation(seq1) must reject seq1 (return false)
// and leave Load #2's active loading state untouched.
func TestChaos_C21_UIStaleLoadCallbackAfterCancelAndReopen(t *testing.T) {
	wb := NewWorkbench("", ViewBrowser)
	defer wb.closeAllTabsCleanup()

	ctx1, seq1 := wb.beginLoadOperation("Opening archive_old.zip", "Probing")
	if !wb.LoadingActive.Peek() {
		t.Fatalf("LoadingActive should be true after Load #1 starts")
	}

	wb.CancelActiveLoad()
	if ctx1.Err() == nil {
		t.Fatalf("Load #1 context was not canceled by CancelActiveLoad")
	}
	if wb.LoadingActive.Peek() {
		t.Fatalf("LoadingActive should be false immediately after CancelActiveLoad")
	}

	ctx2, seq2 := wb.beginLoadOperation("Opening archive_new.mar", "Indexing")
	if ctx2.Err() != nil {
		t.Fatalf("Load #2 context unexpectedly canceled: %v", ctx2.Err())
	}

	// Stale progress & finish from seq1 must be ignored.
	wb.updateLoadProgress(seq1, engine.LoadProgress{
		Stage:        "STALE-STAGE",
		Percent:      88,
		BytesRead:    880,
		BytesTotal:   1000,
		EntriesFound: 42,
	})
	if wb.finishLoadOperation(seq1) {
		t.Fatalf("P0 STALE CLOBBER: finishLoadOperation(seq1) returned true after seq2 became active")
	}
	if !wb.LoadingActive.Peek() {
		t.Fatalf("P0 STALE CLOBBER: stale finishLoadOperation(seq1) deactivated Load #2")
	}
	if got := wb.LoadingStage.Peek(); got == "STALE-STAGE" {
		t.Fatalf("P0 STALE CLOBBER: stale updateLoadProgress(seq1) overwrote Load #2 stage")
	}

	// Legitimate finish for seq2 must succeed.
	if !wb.finishLoadOperation(seq2) {
		t.Fatalf("finishLoadOperation(seq2) returned false; want true")
	}
	if wb.LoadingActive.Peek() {
		t.Fatalf("LoadingActive should be false after finishLoadOperation(seq2)")
	}
}

// C22 [Concurrency / Multi-Worker Transfer+Load Cancel vs UI Tab Switching Stress] (P0)
// Simulates real desktop concurrency under -race: 6 background workers aggressively starting,
// updating, finishing, and canceling transfers/loads concurrently with rapid UI-thread tab
// creation, switching, closing, dual-pane toggling, and archive closing.
// Must complete with zero panics, zero deadlocks, zero data races (-race), and TabCount() >= 1.
func TestChaos_C22_UIConcurrentTabSwitchAndCancelStress(t *testing.T) {
	wb := NewWorkbench("", ViewBrowser)
	runOnUI, stopUI := startMockUILoop(wb)
	defer func() {
		stopUI()
		wb.closeAllTabsCleanup()
	}()

	const workers = 6
	const iters = 40
	var wg sync.WaitGroup
	wg.Add(workers + 1)

	// Dedicated UI-thread driver performing aggressive tab/dual-pane/close churn.
	go func() {
		defer wg.Done()
		for i := 0; i < iters*2; i++ {
			step := i
			runOnUI(func() {
				switch step % 6 {
				case 0:
					wb.NewTab("")
				case 1:
					wb.SwitchTab(step % 4)
				case 2:
					if wb.TabCount() > 1 {
						wb.CloseTab(1)
					}
				case 3:
					wb.ToggleDualPane()
				case 4:
					wb.SetSecondaryTab(step % 3)
				case 5:
					wb.CloseActiveArchive()
				}
			})
		}
	}()

	// Background workers performing concurrent transfer/load lifecycle + cancellation.
	for w := 0; w < workers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				switch (workerID + i) % 4 {
				case 0:
					_, seq := wb.BeginTransfer("extract", "Stress", "stress.zip", 100, 1)
					wb.UpdateTransferProgress(seq, engine.TelemetrySnapshot{ProgressRatio: 0.25, BytesDone: 25, BytesTotal: 100})
					wb.FinishTransfer(seq)
				case 1:
					_, seq := wb.BeginTransfer("pack", "StressCancel", "stress.pck", 500, 5)
					wb.UpdateTransferProgress(seq, engine.TelemetrySnapshot{ProgressRatio: 0.40, BytesDone: 200, BytesTotal: 500})
					wb.CancelActiveTransfer()
				case 2:
					_, seq := wb.beginLoadOperation("Stress Load", "Probing")
					wb.updateLoadProgress(seq, engine.LoadProgress{Stage: "Reading", Percent: 30})
					wb.finishLoadOperation(seq)
				case 3:
					_, seq := wb.beginLoadOperation("Stress Load Cancel", "Probing")
					wb.updateLoadProgress(seq, engine.LoadProgress{Stage: "Indexing", Percent: 60})
					wb.CancelActiveLoad()
				}
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatalf("P0 DEADLOCK: concurrent UI tab/cancel stress did not finish within 15s")
	}

	var count int
	runOnUI(func() {
		count = wb.TabCount()
	})
	if count < 1 {
		t.Fatalf("P0 INVARIANT VIOLATION: TabCount() dropped to %d; must always be >= 1", count)
	}
}

// C23 [Repetition / Double Cancel, Unknown Seq & Out-of-Bounds Tab Ops] (P1)
// Repeated cancellation, unknown sequence IDs, out-of-bounds tab indices, and modal submissions
// when no modal is open must all behave as safe idempotent no-ops without panicking.
func TestChaos_C23_UIDoubleCancelAndOutOfBoundsNoOps(t *testing.T) {
	wb := NewWorkbench("", ViewBrowser)
	defer wb.closeAllTabsCleanup()

	// Double cancel when idle and after active transfer/load.
	wb.CancelActiveTransfer()
	wb.CancelActiveTransfer()
	wb.CancelActiveLoad()
	wb.CancelActiveLoad()

	// Unknown / stale sequence IDs.
	wb.FinishTransfer(999999)
	wb.UpdateTransferProgress(999999, engine.TelemetrySnapshot{ProgressRatio: 0.5})
	if wb.finishLoadOperation(999999) {
		t.Fatalf("finishLoadOperation(999999) returned true for unknown seq")
	}

	// Out-of-bounds tab operations.
	if wb.SwitchTab(-1) {
		t.Fatalf("SwitchTab(-1) returned true")
	}
	if wb.SwitchTab(999) {
		t.Fatalf("SwitchTab(999) returned true")
	}
	wb.CloseTab(-1)
	wb.CloseTab(999)
	wb.SetSecondaryTab(-5)
	wb.SetSecondaryTab(999)

	// Closing the only remaining tab must never drop TabCount below 1.
	wb.CloseTab(0)
	if wb.TabCount() < 1 {
		t.Fatalf("TabCount() became %d after closing last tab; must stay >= 1", wb.TabCount())
	}

	// Submitting password/conflict modals when none are pending must be safe no-ops.
	wb.SubmitPasswordModal(true)
	wb.SubmitPasswordModal(false)
	wb.ResolveConflictPrompt(security.ConflictSkip)
	wb.ResolveConflictPrompt(security.ConflictOverwrite)
}

// C24 [Reordering / Interruption — Pending Password & Conflict Prompt Unblocking] (P0)
// A worker blocked on InteractivePasswordProvider() or buildRichConflictResolver("ask")
// must unblock cleanly both when the user resolves/cancels the modal AND when ctx is canceled,
// with zero goroutine leaks, deadlocks, or data races (-race).
func TestChaos_C24_UIPendingPasswordAndConflictPromptUnblock(t *testing.T) {
	wb := NewWorkbench("", ViewBrowser)
	runOnUI, stopUI := startMockUILoop(wb)
	defer func() {
		stopUI()
		wb.closeAllTabsCleanup()
	}()

	// 1. Password provider unblocked by SubmitPasswordModal(canceled=true).
	pwdProvider := wb.InteractivePasswordProvider()
	pwdDone := make(chan error, 1)
	go func() {
		_, err := pwdProvider(context.Background(), vfs.PasswordRequest{
			ArchiveName: "secret.7z",
			Attempt:     1,
		})
		pwdDone <- err
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var open bool
		runOnUI(func() { open = wb.PasswordModal.Peek() })
		if open {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	runOnUI(func() { wb.SubmitPasswordModal(true) })

	select {
	case err := <-pwdDone:
		if err == nil {
			t.Fatalf("expected error on canceled password modal, got nil")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("P0 DEADLOCK: InteractivePasswordProvider did not unblock on SubmitPasswordModal(true)")
	}

	// 2. Password provider unblocked by context cancellation.
	pwdCtx, pwdCancel := context.WithCancel(context.Background())
	pwdCtxDone := make(chan error, 1)
	go func() {
		_, err := pwdProvider(pwdCtx, vfs.PasswordRequest{
			ArchiveName: "secret2.7z",
			Attempt:     1,
		})
		pwdCtxDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	pwdCancel()
	select {
	case err := <-pwdCtxDone:
		if err == nil {
			t.Fatalf("expected context error on canceled password request, got nil")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("P0 DEADLOCK: InteractivePasswordProvider did not unblock on ctx.Cancel()")
	}

	// 3. Conflict resolver ("ask") unblocked by ResolveConflictPrompt(ConflictSkip).
	pol, promptFn := wb.buildRichConflictResolver("ask")
	if pol != security.ConflictPolicyAsk || promptFn == nil {
		t.Fatalf("expected ConflictPolicyAsk and non-nil promptFn, got pol=%v", pol)
	}
	confDone := make(chan security.ConflictAction, 1)
	go func() {
		act, _ := promptFn(context.Background(), security.ConflictInfo{RelPath: "dir/file.txt"})
		confDone <- act
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var open bool
		runOnUI(func() { open = wb.ConflictModal.Peek() })
		if open {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	runOnUI(func() { wb.ResolveConflictPrompt(security.ConflictSkip) })
	select {
	case act := <-confDone:
		if act != security.ConflictSkip {
			t.Fatalf("expected ConflictSkip, got %v", act)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("P0 DEADLOCK: conflict prompt did not unblock on ResolveConflictPrompt")
	}

	// 4. Conflict resolver ("ask") unblocked by context cancellation.
	confCtx, confCancel := context.WithCancel(context.Background())
	confCtxDone := make(chan error, 1)
	go func() {
		_, err := promptFn(confCtx, security.ConflictInfo{RelPath: "dir/file2.txt"})
		confCtxDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	confCancel()
	select {
	case err := <-confCtxDone:
		if err == nil {
			t.Fatalf("expected context error on canceled conflict prompt, got nil")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("P0 DEADLOCK: conflict prompt did not unblock on ctx.Cancel()")
	}
}
