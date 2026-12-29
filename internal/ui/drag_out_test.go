// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/internal/ui"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func buildDragSampleZip(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		"alpha.txt":    "hello drag-out alpha",
		"sub/beta.txt": "hello drag-out beta",
	}
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDragOutPromisesStagingAndCleanup(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "drag_sample.zip")
	buildDragSampleZip(t, zipPath)

	wb := ui.NewWorkbench("", ui.ViewBrowser)
	if err := wb.Session.OpenRootFile(t.Context(), zipPath, nil); err != nil {
		t.Fatal(err)
	}

	alphaEnt, ok := wb.Session.FindEntryByPath("alpha.txt")
	if !ok {
		t.Fatal("missing alpha.txt entry")
	}
	alphaRow := engine.EntryRow{
		Key:        "id:0",
		ID:         alphaEnt.ID,
		HasEntryID: true,
		FullPath:   alphaEnt.Path,
		RawSize:    alphaEnt.UncompressedSize,
	}

	promises := wb.BuildDragOutFilePromises(alphaRow)
	if len(promises) != 1 || promises[0].Name != "alpha.txt" {
		t.Fatalf("unexpected file promises: %+v", promises)
	}
	var streamed bytes.Buffer
	if err := promises[0].Write(t.Context(), &streamed); err != nil {
		t.Fatalf("promise Write error: %v", err)
	}
	if streamed.String() != "hello drag-out alpha" {
		t.Fatalf("unexpected streamed promise payload: %q", streamed.String())
	}

	// Verify file staging + directory subtree staging + cleanup on Close().
	staged, stageDir, err := wb.StageDragOutFiles(t.Context(), alphaRow)
	if err != nil || len(staged) != 1 {
		t.Fatalf("StageDragOutFiles failed: paths=%v err=%v", staged, err)
	}
	raw, err := os.ReadFile(staged[0])
	if err != nil || string(raw) != "hello drag-out alpha" {
		t.Fatalf("staged file mismatch: data=%q err=%v", string(raw), err)
	}

	folderRow := engine.EntryRow{
		Key:      "dir:sub",
		FullPath: "sub",
		IsDir:    true,
	}
	folderStaged, folderDir, err := wb.StageDragOutFiles(t.Context(), folderRow)
	if err != nil || len(folderStaged) != 1 {
		t.Fatalf("StageDragOutFiles folder failed: paths=%v err=%v", folderStaged, err)
	}
	betaRaw, err := os.ReadFile(filepath.Join(folderStaged[0], "beta.txt"))
	if err != nil || string(betaRaw) != "hello drag-out beta" {
		t.Fatalf("staged folder child mismatch: data=%q err=%v", string(betaRaw), err)
	}

	// Parent navigation row must never produce drag data.
	parentTD := wb.DragDataForRow(engine.EntryRow{Key: ui.ParentNavRowKey})
	if files, _ := parentTD.Files(); len(files) != 0 {
		t.Fatalf("expected empty transfer data for parent row, got %+v", files)
	}

	wb.Close()
	if _, stErr := os.Stat(stageDir); !os.IsNotExist(stErr) {
		t.Fatalf("expected file drag temp dir %s to be cleaned up on Close", stageDir)
	}
	if _, stErr := os.Stat(folderDir); !os.IsNotExist(stErr) {
		t.Fatalf("expected folder drag temp dir %s to be cleaned up on Close", folderDir)
	}
}

func TestHandleIPCMessageDispatch(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "ipc_sample.zip")
	buildDragSampleZip(t, zipPath)

	srcFile := filepath.Join(tmp, "payload.txt")
	if err := os.WriteFile(srcFile, []byte("pack me"), 0o644); err != nil {
		t.Fatal(err)
	}

	wb := ui.NewWorkbench("", ui.ViewBrowser)
	defer wb.Close()

	wb.HandleIPCMessage(platform.IPCMessage{
		Action: "focus",
		View:   ui.ViewAudit,
	})
	if wb.ActiveView.Peek() != ui.ViewAudit {
		t.Fatalf("expected active view audit, got %q", wb.ActiveView.Peek())
	}

	wb.HandleIPCMessage(platform.IPCMessage{
		Action: "pack-dialog",
		Paths:  []string{srcFile},
	})
	if !wb.PackModal.Peek() || len(wb.PackSources.Peek()) != 1 {
		t.Fatalf("expected pack modal open with 1 queued source, open=%v sources=%d", wb.PackModal.Peek(), len(wb.PackSources.Peek()))
	}

	wb.HandleIPCMessage(platform.IPCMessage{
		Action: "open",
		Paths:  []string{zipPath},
		View:   ui.ViewBrowser,
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if wb.Session.ActiveDiskPath() == zipPath {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if wb.Session.ActiveDiskPath() != zipPath {
		t.Fatalf("expected IPC open to load %s, got %q", zipPath, wb.Session.ActiveDiskPath())
	}
}
