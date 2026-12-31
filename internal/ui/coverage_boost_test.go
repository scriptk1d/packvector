// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/packvector/internal/engine"
)

func buildTestZipFile(t *testing.T, path string, files map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write zip %s: %v", path, err)
	}
}

func TestUI_DiffMutateRecoverySalvageAndPreviewHelpers(t *testing.T) {
	tmp := t.TempDir()
	zipA := filepath.Join(tmp, "a.zip")
	zipB := filepath.Join(tmp, "b.zip")
	buildTestZipFile(t, zipA, map[string]string{
		"readme.txt":     "version 1\nhello\n",
		"sub/keep.txt":   "same",
		".DS_Store":      "junk",
		"__MACOSX/a.txt": "junk2",
	})
	buildTestZipFile(t, zipB, map[string]string{
		"readme.txt":   "version 2\nhello\n",
		"sub/keep.txt": "same",
		"added.txt":    "new file",
	})

	wb := NewWorkbench("", ViewBrowser)
	defer wb.closeAllTabsCleanup()

	// Open zipA synchronously via Session so all archive modals have an active disk-backed archive.
	if err := wb.Session.OpenRootFile(context.Background(), zipA, nil); err != nil {
		t.Fatalf("OpenRootFile zipA: %v", err)
	}
	wb.afterLayerChanged()

	// 1. Archive Diff modal workflow.
	wb.CompareActiveWithFile(zipB)
	if !wb.DiffModal.Peek() {
		t.Errorf("expected DiffModal to open after CompareActiveWithFile")
	}
	if rep := wb.DiffReport.Peek(); len(rep.Entries) > 0 {
		wb.SelectDiffEntry(rep.Entries[0])
		wb.locateDiffEntryInActive(rep.Entries[0].Path, false)
	}
	if !isLikelyTextDiffPayload([]byte("hello world\n")) {
		t.Errorf("expected text payload to be detected as text")
	}
	if isLikelyTextDiffPayload([]byte{0x00, 0x01, 0x02, 0xFF, 0x00}) {
		t.Errorf("expected binary payload not to be detected as text")
	}
	wb.CloseDiffModal()

	// Also exercise CompareActiveWithSession directly.
	sessB := engine.NewSession()
	if err := sessB.OpenRootFile(context.Background(), zipB, nil); err == nil {
		wb.CompareActiveWithSession(sessB)
		wb.CloseDiffModal()
	}

	// 2. Archive mutation modals: Info/Comment, Rename, NewFolder, Delete, Encrypt/Convert, TestIntegrity, CleanOSJunk.
	wb.OpenArchiveInfoModal()
	wb.InfoCommentInput.Set("chaos-test-comment")
	wb.SaveArchiveComment()

	wb.OpenNewFolderModal("")
	wb.NamePromptInput.Set("newdir")
	wb.SubmitNamePromptModal()

	wb.OpenRenameModal("sub/keep.txt")
	wb.NamePromptInput.Set("kept.txt")
	wb.SubmitNamePromptModal()

	wb.RequestDeletePaths([]string{"sub/kept.txt"})
	wb.ConfirmDeletePaths()

	wb.OpenEncryptConvertModal(true)
	wb.EncryptModal.Set(false)

	wb.TriggerTestIntegrity(nil)
	wb.CleanOSJunkInActive()

	// 3. Recovery modal & sidecar creation.
	wb.OpenRecoveryModal()
	if err := wb.createSidecarRecoveryForFile(zipA, 10); err != nil {
		t.Errorf("createSidecarRecoveryForFile: %v", err)
	}
	rCtx := wb.beginRecoveryCtx()
	wb.cancelRecoveryOp()
	if rCtx.Err() == nil {
		t.Errorf("expected recovery ctx canceled")
	}

	// 4. Salvage modal workflow.
	wb.OpenSalvageModal(zipA)
	wb.ScanArchiveForSalvage()
	sCtx := wb.beginSalvageCtx()
	wb.cancelSalvageOp()
	if sCtx.Err() == nil {
		t.Errorf("expected salvage ctx canceled")
	}

	// 5. JSON tree & Hex nibble preview helpers.
	tree := map[string]any{
		"name": "packvector",
		"meta": map[string]any{"version": "0.9.0", "fast": true},
		"tags": []any{"zip", "7z", "pck"},
	}
	allPaths := map[string]bool{}
	collectAllJSONPaths("$", tree, allPaths)
	if len(allPaths) == 0 {
		t.Errorf("collectAllJSONPaths returned empty")
	}
	if !jsonSubtreeMatches("root", tree, "packvector") {
		t.Errorf("jsonSubtreeMatches failed to match 'packvector'")
	}
	var rows []jsonFlatRow
	flattenJSONTree("$", "root", tree, 0, allPaths, "pck", &rows)
	if len(rows) == 0 {
		t.Errorf("flattenJSONTree returned 0 rows")
	}

	for _, k := range []ui.Key{ui.Key0, ui.Key9, ui.KeyA, ui.KeyF, ui.KeyZ} {
		_, _ = hexKeyToNibble(k)
	}
}
