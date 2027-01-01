// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/egoist/mygo/transfer"
	myui "github.com/egoist/mygo/ui"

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
		"alpha.txt":           "hello drag-out alpha",
		"gamma.txt":           "hello drag-out gamma",
		"sub/beta.txt":        "hello drag-out beta",
		"sub/nested/deep.txt": "hello drag-out deep",
		"dup1/same.txt":       "duplicate one",
		"dup2/same.txt":       "duplicate two",
	}
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	// Explicit empty directory entry
	if _, err := zw.Create("empty_dir/"); err != nil {
		t.Fatal(err)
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
	gammaEnt, ok := wb.Session.FindEntryByPath("gamma.txt")
	if !ok {
		t.Fatal("missing gamma.txt entry")
	}
	betaEnt, ok := wb.Session.FindEntryByPath("sub/beta.txt")
	if !ok {
		t.Fatal("missing sub/beta.txt entry")
	}
	dup1Ent, ok := wb.Session.FindEntryByPath("dup1/same.txt")
	if !ok {
		t.Fatal("missing dup1/same.txt entry")
	}
	dup2Ent, ok := wb.Session.FindEntryByPath("dup2/same.txt")
	if !ok {
		t.Fatal("missing dup2/same.txt entry")
	}

	alphaRow := engine.EntryRow{
		Key:        "id:" + itoa(uint64(alphaEnt.ID)),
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
	if p := wb.BuildDragOutFilePromises(folderRow); len(p) != 0 {
		t.Fatalf("expected nil file promises when dragging a folder, got %+v", p)
	}
	folderStaged, folderDir, err := wb.StageDragOutFiles(t.Context(), folderRow)
	if err != nil || len(folderStaged) != 1 {
		t.Fatalf("StageDragOutFiles folder failed: paths=%v err=%v", folderStaged, err)
	}
	if filepath.Base(folderStaged[0]) != "sub" {
		t.Fatalf("expected staged folder basename 'sub', got %q", filepath.Base(folderStaged[0]))
	}
	betaRaw, err := os.ReadFile(filepath.Join(folderStaged[0], "beta.txt"))
	if err != nil || string(betaRaw) != "hello drag-out beta" {
		t.Fatalf("staged folder child mismatch: data=%q err=%v", string(betaRaw), err)
	}
	deepRaw, err := os.ReadFile(filepath.Join(folderStaged[0], "nested", "deep.txt"))
	if err != nil || string(deepRaw) != "hello drag-out deep" {
		t.Fatalf("staged nested folder child mismatch: data=%q err=%v", string(deepRaw), err)
	}

	// Dragging nested subfolder "sub/nested" must produce top-level basename "nested".
	nestedRow := engine.EntryRow{
		Key:      "dir:sub/nested",
		FullPath: "sub/nested",
		IsDir:    true,
	}
	nestedStaged, nestedDir, err := wb.StageDragOutFiles(t.Context(), nestedRow)
	if err != nil || len(nestedStaged) != 1 || filepath.Base(nestedStaged[0]) != "nested" {
		t.Fatalf("expected nested folder staged as 'nested', got paths=%v err=%v", nestedStaged, err)
	}
	if b, err := os.ReadFile(filepath.Join(nestedStaged[0], "deep.txt")); err != nil || string(b) != "hello drag-out deep" {
		t.Fatalf("expected nested/deep.txt readable, got %q err=%v", string(b), err)
	}

	// Multi-selection: mixed files + folder + empty folder + redundant child inside folder.
	wb.SelectedRows.Set(map[string]bool{
		alphaRow.Key:                      true,
		"id:" + itoa(uint64(gammaEnt.ID)): true,
		"dir:sub":                         true,
		"id:" + itoa(uint64(betaEnt.ID)):  true, // redundant descendant of dir:sub
		"dir:empty_dir":                   true,
	})
	if p := wb.BuildDragOutFilePromises(alphaRow); len(p) != 0 {
		t.Fatalf("expected nil file promises for mixed files+folders selection, got %+v", p)
	}
	mixedStaged, mixedDir, err := wb.StageDragOutFiles(t.Context(), alphaRow)
	if err != nil {
		t.Fatalf("StageDragOutFiles mixed failed: %v", err)
	}
	var gotBases []string
	for _, p := range mixedStaged {
		gotBases = append(gotBases, filepath.Base(p))
	}
	slices.Sort(gotBases)
	wantBases := []string{"alpha.txt", "empty_dir", "gamma.txt", "sub"}
	if !slices.Equal(gotBases, wantBases) {
		t.Fatalf("mixed drag staged bases=%v, want %v", gotBases, wantBases)
	}
	// Verify empty_dir is an actual directory.
	if info, err := os.Stat(filepath.Join(mixedDir, "empty_dir")); err != nil || !info.IsDir() {
		t.Fatalf("expected empty_dir to be staged as directory, err=%v", err)
	}

	// Duplicate basenames from different subdirectories must deduplicate cleanly.
	wb.SelectedRows.Set(map[string]bool{
		"id:" + itoa(uint64(dup1Ent.ID)): true,
		"id:" + itoa(uint64(dup2Ent.ID)): true,
	})
	dupRow := engine.EntryRow{
		Key:        "id:" + itoa(uint64(dup1Ent.ID)),
		ID:         dup1Ent.ID,
		HasEntryID: true,
		FullPath:   dup1Ent.Path,
		RawSize:    dup1Ent.UncompressedSize,
	}
	dupPromises := wb.BuildDragOutFilePromises(dupRow)
	if len(dupPromises) != 2 || dupPromises[0].Name == dupPromises[1].Name {
		t.Fatalf("expected 2 unique file promises for duplicate basenames, got %+v", dupPromises)
	}
	dupStaged, dupDir, err := wb.StageDragOutFiles(t.Context(), dupRow)
	if err != nil || len(dupStaged) != 2 {
		t.Fatalf("expected 2 staged files for duplicate basenames, got paths=%v err=%v", dupStaged, err)
	}

	// Releasing an outgoing drag back onto PackVector's own main window must be ignored (no self-drop loop).
	wb.HandleDroppedPaths(staged)
	if wb.DropChoiceModal.Peek() {
		t.Fatal("expected HandleDroppedPaths to ignore PackVector's own drag-out staging paths")
	}

	// Parent navigation row must never produce drag data.
	parentTD := wb.DragDataForRow(engine.EntryRow{Key: ui.ParentNavRowKey})
	if files, _ := parentTD.Files(); len(files) != 0 {
		t.Fatalf("expected empty transfer data for parent row, got %+v", files)
	}

	wb.Close()
	for _, d := range []string{stageDir, folderDir, nestedDir, mixedDir, dupDir} {
		if _, stErr := os.Stat(d); !os.IsNotExist(stErr) {
			t.Fatalf("expected drag temp dir %s to be cleaned up on Close", d)
		}
	}
}

func TestMouseDragOutFromListGridAndDirTree(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "mouse_drag.zip")
	buildDragSampleZip(t, zipPath)

	wb := ui.NewWorkbench("", ui.ViewBrowser)
	defer wb.Close()

	tester := myui.NewTester(wb.RenderRootView, 1280, 760)
	defer tester.Close()
	wb.OpenArchivePathAsync(zipPath)
	tester.Frame()

	dragLabel := func(label string) []string {
		t.Helper()
		r, ok := tester.Find(label)
		if !ok {
			t.Fatalf("element %q not found in viewport", label)
		}
		start := myui.Point{X: r.X + r.W/2, Y: r.Y + r.H/2}
		end := myui.Point{X: start.X + 40, Y: start.Y + 24}
		tester.Press(start, 0)
		tester.MoveTo(end)
		dd := tester.DataDrag()
		if dd == nil {
			t.Fatalf("expected native DataDrag to start when mouse-dragging %q", label)
		}
		files, err := dd.Data.Files()
		if err != nil {
			t.Fatalf("DataDrag Files() error for %q: %v", label, err)
		}
		tester.Release(end)
		tester.FinishDataDrag(transfer.Result{Operation: transfer.Copy})
		tester.Frame()
		return files
	}

	// 1. List view: mouse-drag a single file directly by its filename text.
	files := dragLabel("alpha.txt")
	if len(files) != 1 || filepath.Base(files[0]) != "alpha.txt" {
		t.Fatalf("List single-file drag expected [alpha.txt], got %v", files)
	}
	if wb.Marquee.Overlay.Peek().Active {
		t.Fatal("expected marquee overlay NOT to activate during file drag-out")
	}
	if b, err := os.ReadFile(files[0]); err != nil || string(b) != "hello drag-out alpha" {
		t.Fatalf("dragged alpha.txt content mismatch: %q err=%v", string(b), err)
	}

	// 2. List view: mouse-drag a single folder directly by its folder name text.
	files = dragLabel("sub/")
	if len(files) != 1 || filepath.Base(files[0]) != "sub" {
		t.Fatalf("List single-folder drag expected [sub], got %v", files)
	}
	if b, err := os.ReadFile(filepath.Join(files[0], "nested", "deep.txt")); err != nil || string(b) != "hello drag-out deep" {
		t.Fatalf("dragged sub/nested/deep.txt content mismatch: %q err=%v", string(b), err)
	}

	// 3. List view: multi-select file + folder via Ctrl/Cmd+Click, then mouse-drag one of them.
	if err := tester.Click("alpha.txt"); err != nil {
		t.Fatalf("click alpha.txt: %v", err)
	}
	tester.Frame()
	tester.HoldModifiers(myui.Cmd)
	if err := tester.Click("sub/"); err != nil {
		t.Fatalf("cmd-click sub: %v", err)
	}
	tester.HoldModifiers(0)
	tester.Frame()
	if len(wb.SelectedRows.Peek()) != 2 {
		t.Fatalf("expected 2 selected rows before multi-drag, got %+v", wb.SelectedRows.Peek())
	}

	files = dragLabel("sub/")
	if len(wb.SelectedRows.Peek()) != 2 {
		t.Fatalf("expected multi-selection to remain intact after drag start, got %+v", wb.SelectedRows.Peek())
	}
	var multiBases []string
	for _, f := range files {
		multiBases = append(multiBases, filepath.Base(f))
	}
	slices.Sort(multiBases)
	if !slices.Equal(multiBases, []string{"alpha.txt", "sub"}) {
		t.Fatalf("List multi-select drag expected [alpha.txt sub], got %v", multiBases)
	}

	// 4. Grid view: switch to grid and mouse-drag a folder card.
	wb.BrowserViewMode.Set("grid")
	wb.SelectedRows.Set(map[string]bool{})
	tester.Frame()
	files = dragLabel("grid-card:sub/")
	if len(files) != 1 || filepath.Base(files[0]) != "sub" {
		t.Fatalf("Grid folder card drag expected [sub], got %v", files)
	}
	if b, err := os.ReadFile(filepath.Join(files[0], "beta.txt")); err != nil || string(b) != "hello drag-out beta" {
		t.Fatalf("Grid dragged sub/beta.txt content mismatch: %q err=%v", string(b), err)
	}

	// 5. Directory Tree sidebar: mouse-drag a folder node directly from the left tree.
	wb.BrowserViewMode.Set("list")
	wb.SelectedRows.Set(map[string]bool{})
	tester.Frame()
	files = dragLabel("tree-dir:sub")
	if len(files) != 1 || filepath.Base(files[0]) != "sub" {
		t.Fatalf("DirTree folder drag expected [sub], got %v", files)
	}
	if b, err := os.ReadFile(filepath.Join(files[0], "beta.txt")); err != nil || string(b) != "hello drag-out beta" {
		t.Fatalf("DirTree dragged sub/beta.txt content mismatch: %q err=%v", string(b), err)
	}

	// 6. Navigating into 'sub' and dragging '..' parent row must NOT start a drag.
	wb.NavigateToDir("sub")
	tester.Frame()
	rParent, ok := tester.Find("..")
	if !ok {
		t.Fatal("expected '..' parent row inside subfolder")
	}
	pStart := myui.Point{X: rParent.X + rParent.W/2, Y: rParent.Y + rParent.H/2}
	tester.Press(pStart, 0)
	tester.MoveTo(myui.Point{X: pStart.X + 40, Y: pStart.Y + 20})
	if tester.DataDrag() != nil {
		t.Fatal("expected '..' parent row NOT to start an OS file drag")
	}
	tester.Release(myui.Point{X: pStart.X + 40, Y: pStart.Y + 20})
	tester.Frame()
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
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
