// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/egoist/mygo/ui"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/packvector/internal/i18n"
)

func createHCITestZip(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hci_sample.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(f)
	for name, body := range map[string]string{
		"alpha.txt":      "hello alpha\n",
		"beta.log":       "hello beta\n",
		"docs/readme.md": "# Readme\n",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		_, _ = w.Write([]byte(body))
	}
	_ = zw.Close()
	_ = f.Close()
	return p
}

func TestHCIGuidelinesUI1ToUI6(t *testing.T) {
	zipPath := createHCITestZip(t)
	wb := NewWorkbench("", ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()
	if err := wb.Session.OpenRootFile(context.Background(), zipPath, nil); err != nil {
		t.Fatalf("open test zip: %v", err)
	}
	wb.ArchiveEpoch.Set(wb.ArchiveEpoch.Peek() + 1)
	wb.Language.Set(i18n.LangEN)

	tester := ui.NewTester(wb.RenderRootView, 1280, 820)
	defer tester.Close()
	tester.Frame()

	// UI1: Selection summary bar + filter-hidden selection count + Clear Selection
	dirRows := wb.Session.QueryRows("", "")
	var alphaKey, betaKey string
	for _, r := range dirRows {
		switch r.Name {
		case "alpha.txt":
			alphaKey = r.Key
		case "beta.log":
			betaKey = r.Key
		}
	}
	if alphaKey == "" || betaKey == "" {
		t.Fatalf("expected alpha.txt and beta.log rows, got %+v", dirRows)
	}
	wb.SelectedRows.Set(map[string]bool{
		alphaKey: true,
		betaKey:  true,
	})
	wb.FilterQuery.Set("alpha")
	tester.Frame()
	if _, ok := tester.Find("Selection Summary Bar"); !ok {
		t.Fatal("UI1: expected Selection Summary Bar when rows are selected")
	}
	if _, ok := tester.Find("2 selected"); !ok {
		t.Fatalf("UI1: expected '2 selected' summary, texts=%v", tester.Texts())
	}
	if _, ok := tester.Find("1 hidden by filter"); !ok {
		t.Fatalf("UI1: expected '1 hidden by filter' warning badge, texts=%v", tester.Texts())
	}
	if err := tester.Click("Clear Selection"); err != nil {
		t.Fatalf("UI1: click Clear Selection: %v", err)
	}
	tester.Frame()
	if len(wb.SelectedRows.Peek()) != 0 {
		t.Fatalf("UI1: expected selection cleared, got %v", wb.SelectedRows.Peek())
	}
	wb.FilterQuery.Set("")
	tester.Frame()

	// UI2: Danger delete confirmation uses nothing/dialog.Confirm with Impact summary & safe Cancel
	wb.DeleteTargetPaths.Set([]string{"alpha.txt", "beta.log"})
	wb.DeleteConfirmModal.Set(true)
	tester.Frame()
	if _, ok := tester.Find(i18n.T(i18n.LangEN, "del.title")); !ok {
		t.Fatal("UI2: expected Danger delete confirmation dialog title")
	}
	if err := tester.Click(i18n.T(i18n.LangEN, "pack.cancel")); err != nil {
		t.Fatalf("UI2: click Cancel on delete dialog: %v", err)
	}
	tester.Frame()
	if wb.DeleteConfirmModal.Peek() {
		t.Fatal("UI2: expected Cancel to dismiss delete confirmation dialog")
	}

	// UI3: Interruptible update check + Recent notifications history + Close Guard
	wb.Updater.Checking.Set(true)
	wb.AboutModal.Set(true)
	tester.Frame()
	if _, ok := tester.Find(i18n.T(i18n.LangEN, "upd.cancel_check")); !ok {
		t.Fatal("UI3: expected inline Cancel button while checking for updates")
	}
	wb.CancelUpdateCheck()
	tester.Frame()
	if wb.Updater.Checking.Peek() {
		t.Fatal("UI3: expected CancelUpdateCheck to stop Checking state")
	}
	wb.AboutModal.Set(false)
	tid := wb.ToastMgr.Push("Notice", "Archive verified", feedback.ToneDanger)
	wb.ToastMgr.Dismiss(tid)
	tester.Frame()
	if len(wb.ToastMgr.Recent()) == 0 {
		t.Fatal("UI3: expected ToastMgr.Recent() to retain notification history")
	}
	if _, ok := tester.Find("Recent Notifications"); !ok {
		t.Fatal("UI3: expected Recent Notifications button in status bar")
	}

	// UI4: Minimum 24px hit targets on compact navigation & status controls
	if rect, ok := tester.Find("Back"); ok && rect.H < 24 {
		t.Fatalf("UI4: expected Back nav button height >= 24px, got %.1f", rect.H)
	}
	if rect, ok := tester.Find("Storage Analysis Button"); !ok || rect.H < 24 || rect.W < 24 {
		t.Fatalf("UI4: expected Storage Analysis Button >= 24x24, got ok=%v rect=%+v", ok, rect)
	}

	// UI5: Inline password mismatch validation (preserves input) + Unsaved edits close guard
	wb.PackModal.Set(true)
	wb.PackPreset.Set("7z")
	wb.PackEncryptAES.Set(true)
	wb.PackPassword.Set("secret123")
	wb.PackPasswordConfirm.Set("secret999")
	tester.Frame()
	if _, ok := tester.Find(i18n.T(i18n.LangEN, "pack.err.pwd_mismatch")); !ok {
		t.Fatal("UI5: expected inline password mismatch validation message")
	}
	if wb.PackPassword.Peek() != "secret123" || wb.PackPasswordConfirm.Peek() != "secret999" {
		t.Fatal("UI5: validation must preserve user-entered passwords")
	}
	wb.PackModal.Set(false)

	wb.PreviewEditOrig.Set("orig")
	wb.PreviewEditText.Set("modified")
	tester.Frame()
	if _, ok := tester.Find(i18n.T(i18n.LangEN, "status.unsaved_edits")); !ok {
		t.Fatal("UI5: expected Unsaved edits indicator pill in status bar")
	}
	if wb.RequestCloseWorkbench() {
		t.Fatal("UI5: expected RequestCloseWorkbench to block close when unsaved edits exist")
	}
	tester.Frame()
	if !wb.CloseGuardModal.Peek() {
		t.Fatal("UI5: expected CloseGuardModal to open")
	}
	wb.CloseGuardModal.Set(false)
	wb.PreviewEditText.Set("orig")

	// UI6: Marquee drag clean abort restores pre-drag selection
	wb.SelectedRows.Set(map[string]bool{alphaKey: true})
	wb.Marquee.mu.Lock()
	wb.Marquee.pressed = true
	wb.Marquee.dragging = true
	wb.Marquee.preDragSel = map[string]bool{alphaKey: true}
	wb.Marquee.mu.Unlock()
	wb.SelectedRows.Set(map[string]bool{betaKey: true})
	if !wb.handleEscapeKey() {
		t.Fatal("UI6: expected Escape key to abort active marquee drag")
	}
	sel := wb.SelectedRows.Peek()
	if !sel[alphaKey] || sel[betaKey] {
		t.Fatalf("UI6: expected pre-drag selection restored after Escape abort, got %v", sel)
	}
}
