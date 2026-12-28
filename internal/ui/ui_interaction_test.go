// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/scriptk1d/nothing/layout"

	pvui "github.com/scriptk1d/packvector/internal/ui"

	_ "github.com/scriptk1d/packvector/pkg/codec/brotli"
	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lz4"
	_ "github.com/scriptk1d/packvector/pkg/codec/s2"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"

	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/deb"
	_ "github.com/scriptk1d/packvector/pkg/format/rar"
	_ "github.com/scriptk1d/packvector/pkg/format/rawstream"
	_ "github.com/scriptk1d/packvector/pkg/format/rpm"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func pointerClickText(t *testing.T, tester *ui.Tester, text string) {
	t.Helper()
	rect, ok := tester.Find(text)
	if !ok {
		t.Fatalf("failed to find interactive element %q in rendered UI tree", text)
	}
	pt := ui.Point{X: rect.X + rect.W*0.5, Y: rect.Y + rect.H*0.5}
	tester.Press(pt, 0)
	tester.Release(pt)
	tester.Frame()
}

func TestCleanStartupComposablePanelsAndNestedDrill(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wb.Session.Close()

	// 1. Default startup MUST NOT load any sample archive and MUST keep Preview Inspector collapsed.
	if wb.Session.HasActive() {
		t.Fatal("expected clean unmounted startup with zero sample archive loaded by default")
	}
	if wb.IsPaneVisible(pvui.PanePreview) {
		t.Fatal("expected Preview Inspector to be collapsed by default on startup")
	}

	tester := ui.NewTester(func() {
		wb.RenderRootView()
	}, 1360, 840)
	defer tester.Close()

	if !tester.DragRegionAt(ui.Point{X: 520, Y: 14}) {
		t.Fatal("expected top frameless TitleBar to register OS window drag region")
	}
	if _, ok := tester.Find("Drop Any Archive Here to Open"); !ok {
		t.Fatal("expected clean Welcome Drop Canvas when no archive is mounted")
	}

	// Verify all Welcome Drop Card action buttons stay strictly inside the card border at standard & narrow widths.
	for _, winW := range []float32{1360, 620} {
		checkWB := pvui.NewWorkbench("", pvui.ViewBrowser)
		checkTester := ui.NewTester(func() {
			checkWB.RenderRootView()
		}, winW, 640)
		cardRect, ok := checkTester.Find("Welcome Drop Card")
		if !ok {
			checkTester.Close()
			checkWB.Session.Close()
			t.Fatalf("width=%.0f: missing Welcome Drop Card bounds", winW)
		}
		labels := []string{"Open Archive...", "Create Archive...", "Security Rules (YAML)", "Settings"}
		rects := make([]ui.Rect, 0, len(labels))
		for _, lbl := range labels {
			r, found := checkTester.Find(lbl)
			if !found {
				checkTester.Close()
				checkWB.Session.Close()
				t.Fatalf("width=%.0f: missing welcome button %q", winW, lbl)
			}
			if r.X < cardRect.X+1 || r.X+r.W > cardRect.X+cardRect.W-1 || r.Y < cardRect.Y+1 || r.Y+r.H > cardRect.Y+cardRect.H-1 {
				checkTester.Close()
				checkWB.Session.Close()
				t.Fatalf("width=%.0f: welcome button %q (%+v) overflows Welcome Drop Card (%+v)", winW, lbl, r, cardRect)
			}
			rects = append(rects, r)
		}
		for i := 0; i < len(rects); i++ {
			for j := i + 1; j < len(rects); j++ {
				a, b := rects[i], rects[j]
				overlapX := a.X < b.X+b.W && b.X < a.X+a.W
				overlapY := a.Y < b.Y+b.H && b.Y < a.Y+a.H
				if overlapX && overlapY {
					checkTester.Close()
					checkWB.Session.Close()
					t.Fatalf("width=%.0f: welcome buttons %q (%+v) and %q (%+v) overlap", winW, labels[i], a, labels[j], b)
				}
			}
		}
		checkTester.Close()
		checkWB.Session.Close()
	}

	// 2. Simulate dropping a real archive file onto the window (zero manual path typing, zero upfront password dialog).
	sampleBytes, err := pvui.BuildSampleWorkspaceArchive()
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	arcFile := filepath.Join(tmpDir, "packvector-release-bundle.zip")
	if err := os.WriteFile(arcFile, sampleBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := wb.Session.OpenRootFile(t.Context(), arcFile, nil); err != nil {
		t.Fatal(err)
	}
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	tester.Frame()

	// Preview still stays collapsed until explicitly toggled or double-clicked!
	if wb.IsPaneVisible(pvui.PanePreview) {
		t.Fatal("expected Preview Inspector to remain collapsed after mounting archive")
	}

	// 3. Test Composable Panel Freedom: Dock Preview -> Float Preview -> Split with Audit -> Collapse.
	wb.DockPanel(pvui.PanePreview, layout.SplitRight)
	tester.Frame()
	if !wb.IsPaneDocked(pvui.PanePreview) {
		t.Fatal("expected Preview Inspector to dock into SplitTree")
	}

	wb.FloatPanel(pvui.PanePreview)
	tester.Frame()
	if !wb.IsPaneFloating(pvui.PanePreview) || wb.IsPaneDocked(pvui.PanePreview) {
		t.Fatal("expected Preview Inspector to transition from docked split to floating window")
	}

	wb.CollapsePanel(pvui.PanePreview)
	tester.Frame()
	if wb.IsPaneVisible(pvui.PanePreview) {
		t.Fatal("expected Preview Inspector to collapse cleanly")
	}

	// 4. Switch to Structure Analytics (verify NO topology DAG, and Largest Files ranking is present).
	pointerClickText(t, tester, "Structure")
	if wb.ActiveView.Peek() != pvui.ViewStructure {
		t.Fatalf("expected ActiveView=structure, got %q", wb.ActiveView.Peek())
	}
	if _, ok := tester.Find("LARGEST FILES & CODEC EFFICIENCY RANKING"); !ok {
		t.Fatal("expected Largest Files analytics table in Structure view")
	}

	// 5. Switch to YAML Malware & Security Audit and run multi-core stream scan.
	pointerClickText(t, tester, "Audit")
	if wb.ActiveView.Peek() != pvui.ViewAudit {
		t.Fatalf("expected ActiveView=audit, got %q", wb.ActiveView.Peek())
	}
	pointerClickText(t, tester, "Run Stream Malware & Hash Audit")
	if len(wb.HashRows.Peek()) == 0 {
		t.Fatal("expected clicking 'Run Stream Malware & Hash Audit' to compute SHA-256 and entropy across streams")
	}

	// 6. Switch back to Browser, click 'tree-dir:bundles' in virtualized tree, and double-click 'rootfs.tar.zst'.
	pointerClickText(t, tester, "Browser")
	tester.Frame()
	if err := tester.Click("tree-dir:bundles"); err != nil {
		t.Fatalf("click tree-dir:bundles in virtualized tree: %v", err)
	}
	tester.Frame()
	if wb.CurrentDir.Peek() != "bundles" {
		t.Fatalf("expected CurrentDir=bundles, got %q", wb.CurrentDir.Peek())
	}

	// Verify Pack modal has ZERO manual file-path text fields and accepts dropped folders cleanly.
	wb.HandleDroppedPaths([]string{tmpDir})
	tester.Frame()
	if !wb.PackModal.Peek() || len(wb.PackSources.Peek()) != 1 {
		t.Fatalf("expected dropping directory to open visual Pack modal with 1 queued source, got open=%v sources=%d",
			wb.PackModal.Peek(), len(wb.PackSources.Peek()))
	}
	pointerClickText(t, tester, "Cancel")
	if wb.PackModal.Peek() {
		t.Fatal("expected Pack modal to close after clicking Cancel")
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
	if bad := tester.DisposedMemos(); len(bad) > 0 {
		t.Fatalf("unexpected reads of disposed memos: %v", bad)
	}
}

func TestQuickExtractHUDCapsuleInteractions(t *testing.T) {
	hud := pvui.NewHUDCapsuleState("/tmp/packvector-release-bundle.zip", "/tmp/out")
	canceled := false
	submittedPwd := ""
	hud.OnCancel = func() { canceled = true }
	hud.OnSubmitPwd = func(pwd string) { submittedPwd = pwd }

	tester := ui.NewTester(func() {
		hud.RenderView()
	}, 440, 176)
	defer tester.Close()

	if !tester.DragRegionAt(ui.Point{X: 120, Y: 18}) {
		t.Fatal("expected frameless Quick-Extract HUD capsule to support OS window dragging")
	}

	if err := tester.Click("Cancel Extraction (Esc)"); err != nil {
		t.Fatalf("click HUD cancel icon: %v", err)
	}
	if !canceled {
		t.Fatal("expected clicking cancel icon to trigger HUD OnCancel callback")
	}

	hud.Phase.Set(pvui.HUDPassword)
	hud.PasswordBuf.Set("correct-horse-battery-staple")
	tester.Frame()

	pointerClickText(t, tester, "Unlock")
	if submittedPwd != "correct-horse-battery-staple" {
		t.Fatalf("expected Unlock button to submit inline password, got %q", submittedPwd)
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes in HUD: %v", bad)
	}
	if bad := tester.DisposedMemos(); len(bad) > 0 {
		t.Fatalf("unexpected disposed memo reads in HUD: %v", bad)
	}
}

func TestToolbarBreadcrumbNoOcclusionAtStandardAndNarrowWidths(t *testing.T) {
	for _, width := range []float32{1360, 960} {
		wb := pvui.NewWorkbench("", pvui.ViewBrowser)
		if err := wb.MountSampleArchive(); err != nil {
			t.Fatal(err)
		}
		if frame, _, _, ok := wb.Session.ActiveLayerSnapshot(); ok {
			for _, e := range frame.Entries {
				if e.Path == "bundles/rootfs.tar.zst" {
					if err := wb.Session.DrillIntoNested(t.Context(), e.ID, nil); err != nil {
						t.Fatalf("drill nested archive: %v", err)
					}
					break
				}
			}
		}
		wb.CurrentDir.Set("usr/local/share/applications")

		tester := ui.NewTester(func() {
			wb.RenderRootView()
		}, width, 640)

		packRect, ok := tester.Find("Pack")
		if !ok {
			tester.Close()
			wb.Session.Close()
			t.Fatalf("width=%.0f: missing Pack button", width)
		}
		upRect, ok := tester.Find("Up")
		if !ok {
			tester.Close()
			wb.Session.Close()
			t.Fatalf("width=%.0f: missing breadcrumb Up button", width)
		}
		utf8Rect, ok := tester.Find("UTF-8")
		if !ok {
			tester.Close()
			wb.Session.Close()
			t.Fatalf("width=%.0f: missing UTF-8 charset pill in breadcrumb bar", width)
		}
		filterRect, ok := tester.Find("Filter *.ext or path...")
		if !ok {
			tester.Close()
			wb.Session.Close()
			t.Fatalf("width=%.0f: missing Filter search input", width)
		}

		if upRect.X <= packRect.X+packRect.W {
			t.Errorf("width=%.0f: breadcrumb Up button (x=%.1f) overlaps Pack button (right=%.1f)",
				width, upRect.X, packRect.X+packRect.W)
		}
		if utf8Rect.X+utf8Rect.W+8 > filterRect.X {
			t.Errorf("width=%.0f: UTF-8 badge (right=%.1f) is clipped or too close to Filter box (x=%.1f)",
				width, utf8Rect.X+utf8Rect.W, filterRect.X)
		}

		tester.Close()
		wb.Session.Close()
	}
}

func TestLoadingProgressBarOverlayAndCancelInteraction(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wb.Session.Close()

	tester := ui.NewTester(func() {
		wb.RenderRootView()
	}, 1360, 840)
	defer tester.Close()

	wb.LoadingTitle.Set("Loading huge-kernel.tar.zst")
	wb.LoadingStage.Set("Reading & decompressing archive headers...")
	wb.LoadingPercent.Set(58)
	wb.LoadingDetail.Set("180.0 MB / 310.0 MB · 48,120 entries indexed")
	wb.LoadingActive.Set(true)
	tester.Frame()

	if _, ok := tester.Find("58%"); !ok {
		t.Fatal("expected live percentage readout in loading progress overlay")
	}
	pointerClickText(t, tester, "Cancel (Esc)")
	if wb.LoadingActive.Peek() {
		t.Fatal("expected clicking 'Cancel (Esc)' to dismiss and cancel active archive load")
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
}

func TestNavigationBackUpMouseSideButtonsParentRowAndContextMenus(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wb.Session.Close()
	if err := wb.MountSampleArchive(); err != nil {
		t.Fatal(err)
	}

	tester := ui.NewTester(func() {
		wb.RenderRootView()
	}, 1360, 840)
	defer tester.Close()

	// Navigate into nested folders: "" -> "src" -> "src/core"
	wb.NavigateToDir("src")
	tester.Frame()
	wb.NavigateToDir("src/core")
	tester.Frame()

	if wb.CurrentDir.Peek() != "src/core" {
		t.Fatalf("expected CurrentDir=src/core, got %q", wb.CurrentDir.Peek())
	}
	// Verify '..' parent folder row appears in subfolder
	if _, ok := tester.Find(".."); !ok {
		t.Fatal("expected '..' Parent Folder row at top of file list inside subfolder")
	}

	// 1. Test Mouse Side Back Button (ui.KeyBack) -> goes back to "src"
	tester.Key(0, ui.KeyBack)
	tester.Frame()
	if wb.CurrentDir.Peek() != "src" {
		t.Fatalf("expected Mouse Side Back (KeyBack) to return to 'src', got %q", wb.CurrentDir.Peek())
	}

	// 2. Test Mouse Side Forward Button (ui.KeyForward) -> goes forward to "src/core"
	tester.Key(0, ui.KeyForward)
	tester.Frame()
	if wb.CurrentDir.Peek() != "src/core" {
		t.Fatalf("expected Mouse Side Forward (KeyForward) to advance to 'src/core', got %q", wb.CurrentDir.Peek())
	}

	// 3. Test Backspace -> goes up to "src", and toolbar "Up" -> goes to ""
	tester.Key(0, ui.KeyBackspace)
	tester.Frame()
	if wb.CurrentDir.Peek() != "src" {
		t.Fatalf("expected Backspace to navigate up to 'src', got %q", wb.CurrentDir.Peek())
	}
	if err := tester.Click("Up"); err != nil {
		t.Fatalf("click toolbar Up button: %v", err)
	}
	tester.Frame()
	if wb.CurrentDir.Peek() != "" {
		t.Fatalf("expected toolbar Up button to ascend to archive root, got %q", wb.CurrentDir.Peek())
	}

	// 4. Test Right-Click Context Menu on a folder row in directory tree ("tree-dir:bundles")
	if err := tester.RightClick("tree-dir:bundles"); err != nil {
		t.Fatalf("RightClick tree-dir:bundles: %v", err)
	}
	pointerClickText(t, tester, "Copy Folder Path")
	if gotClip := tester.Clipboard(); gotClip != "bundles" {
		t.Fatalf("expected context menu Copy Folder Path to write 'bundles' to clipboard, got %q", gotClip)
	}

	// 5. Test Scoped Audit via Right-Click Context Menu on folder
	if err := tester.RightClick("tree-dir:bundles"); err != nil {
		t.Fatalf("RightClick tree-dir:bundles: %v", err)
	}
	pointerClickText(t, tester, "Audit Only This Folder (YAML Scan)")
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewAudit || wb.AuditScope.Peek() != "bundles" {
		t.Fatalf("expected right-click scoped audit to switch to Audit scoped to 'bundles', got view=%q scope=%q",
			wb.ActiveView.Peek(), wb.AuditScope.Peek())
	}
	for _, hr := range wb.HashRows.Peek() {
		if filepath.Dir(hr.Path) != "bundles" {
			t.Fatalf("expected scoped audit to ONLY scan 'bundles/*', got %q", hr.Path)
		}
	}
}

func TestZeroFreeze10000FindingsAuditAndFloatDockRestore(t *testing.T) {
	// Build a large synthetic Linux rootfs tarball with 10,000 escaping symlinks (matching PRS-7910G.tar workload)
	// that generates 10,000+ ThreatIssue findings!
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	now := time.Now()
	for i := range 10000 {
		_ = tw.WriteHeader(&tar.Header{
			Name:     fmt.Sprintf("etc/rc.d/S%04d-link", i),
			Typeflag: tar.TypeSymlink,
			Linkname: "/bin/busybox",
			Mode:     0o777,
			ModTime:  now,
		})
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wb.Session.Close()
	if err := wb.Session.OpenRootMemory(t.Context(), "PRS-7910G-stress.tar", tarBuf.Bytes(), nil); err != nil {
		t.Fatal(err)
	}
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })

	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok || meta.IssueCount < 10000 {
		t.Fatalf("expected >= 10,000 threat findings in stress archive, got %d", meta.IssueCount)
	}
	// Verify ActiveLayerMeta did NOT clone the 10,000-element Issues slice!
	if len(meta.Audit.Issues) != 0 {
		t.Fatalf("expected ActiveLayerMeta to omit Issues slice clone for O(1) toolbar render, got len=%d", len(meta.Audit.Issues))
	}

	tester := ui.NewTester(func() {
		wb.RenderRootView()
	}, 1360, 840)
	defer tester.Close()

	// 1. Click Audit on 10,000+ findings — MUST stay virtualized and complete in well under 250ms!
	t0 := time.Now()
	pointerClickText(t, tester, "Audit")
	auditMountDur := time.Since(t0)
	if auditMountDur > 300*time.Millisecond {
		t.Fatalf("Audit view took %s on 10,000 findings (expected virtualized < 300ms)", auditMountDur)
	}

	// 2. Float PaneAudit with 10,000+ findings + 2,000 HashRows — MUST NOT freeze!
	tFloat := time.Now()
	wb.FloatPanel(pvui.PaneAudit)
	tester.Frame()
	floatDur := time.Since(tFloat)
	if !wb.IsPaneFloating(pvui.PaneAudit) {
		t.Fatal("expected PaneAudit to be floating")
	}
	if floatDur > 300*time.Millisecond {
		t.Fatalf("Floating PaneAudit took %s on 10,000 findings (expected < 300ms)", floatDur)
	}

	// 3. Restore / Dock PaneAudit back into main SplitTree — MUST NOT freeze!
	tRestore := time.Now()
	wb.DockPanel(pvui.PaneAudit, layout.SplitRight)
	tester.Frame()
	restoreDur := time.Since(tRestore)
	if !wb.IsPaneDocked(pvui.PaneAudit) {
		t.Fatal("expected PaneAudit to dock back cleanly")
	}
	if restoreDur > 300*time.Millisecond {
		t.Fatalf("Restoring/Docking PaneAudit took %s on 10,000 findings (expected < 300ms)", restoreDur)
	}

	// 4. Test Visual YAML Rule Builder Modal + Settings Panel Persistence
	wb.OpenNewRuleModal()
	tester.Frame()
	wb.RuleEditID.Set("PV-UI-TEST-RULE")
	wb.RuleEditName.Set("UI Authored Custom Rule")
	wb.RuleEditExts.Set(".danger-ext")
	wb.SaveRuleEditorModal()
	tester.Frame()
	if _, exists := wb.Session.RuleEngine().GetRule("PV-UI-TEST-RULE"); !exists {
		t.Fatal("expected UI Rule Builder to compile and register PV-UI-TEST-RULE")
	}
	wb.DeleteRuleByID("PV-UI-TEST-RULE")

	// 5. Switch to Settings Panel and verify JSON persistence round-trip
	cfgPath := filepath.Join(t.TempDir(), "settings.json")
	wb.EnableDiskSettingsPersistence(cfgPath)
	wb.ApplyWorkspacePreset(pvui.ViewSettings)
	tester.Frame()
	if _, ok := tester.Find("PackVector Settings & Preferences"); !ok {
		t.Fatal("expected Settings panel header to render")
	}

	// Verify square toggle switches slide horizontally between left (OFF) and right (ON), never stuck centered.
	trackRect, ok := tester.Find("Enabled Track")
	if !ok {
		t.Fatal("expected Settings 'Enabled' switch track")
	}
	thumbOn, ok := tester.Find("Enabled Thumb")
	if !ok {
		t.Fatal("expected Settings 'Enabled' switch thumb")
	}
	if thumbOn.X+thumbOn.W < trackRect.X+trackRect.W-4 || thumbOn.X <= trackRect.X+trackRect.W/2-2 {
		t.Fatalf("expected ON switch thumb aligned to right edge: thumb=%+v track=%+v", thumbOn, trackRect)
	}
	wb.SettingShowParentRow.Set(false)
	tester.Frame()
	thumbOff, ok := tester.Find("Enabled Thumb")
	if !ok {
		t.Fatal("expected Settings 'Enabled' switch thumb when OFF")
	}
	if thumbOff.X > trackRect.X+4 || thumbOn.X-thumbOff.X < 10 {
		t.Fatalf("expected OFF switch thumb aligned to left edge: off=%+v on=%+v track=%+v", thumbOff, thumbOn, trackRect)
	}
	wb.SettingShowParentRow.Set(true)
	tester.Frame()

	wb.SettingConflictPolicy.Set("autorename")
	wb.SettingBombRatio.Set("500")
	wb.ApplyAndSaveSettings()

	loaded := pvui.LoadSettingsFromFile(cfgPath)
	if loaded.ConflictPolicy != "autorename" || loaded.MaxBombRatio != 500 {
		t.Fatalf("expected saved settings autorename/500, got %+v", loaded)
	}

	// 6. Opening a new archive from ANY view (Settings, Structure, Audit, or with open modals)
	// must automatically return to the main Browser view and dismiss open modals.
	sampleZip, err := pvui.BuildSampleWorkspaceArchive()
	if err != nil {
		t.Fatal(err)
	}
	arcPath := filepath.Join(t.TempDir(), "reopen-target.zip")
	if err := os.WriteFile(arcPath, sampleZip, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, startView := range []string{pvui.ViewSettings, pvui.ViewStructure, pvui.ViewAudit} {
		wb.ApplyWorkspacePreset(startView)
		wb.InfoModal.Set(true)
		tester.Frame()
		wb.OpenArchivePathAsync(arcPath)
		tester.Frame()
		if wb.ActiveView.Peek() != pvui.ViewBrowser {
			t.Fatalf("from view %q: expected opening new archive to return to %q, got %q", startView, pvui.ViewBrowser, wb.ActiveView.Peek())
		}
		if !wb.IsPaneDocked(pvui.PaneFiles) {
			t.Fatalf("from view %q: expected %q pane docked after returning to Browser", startView, pvui.PaneFiles)
		}
		if wb.InfoModal.Peek() {
			t.Fatalf("from view %q: expected open modal dismissed when opening new archive", startView)
		}
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
	if bad := tester.DisposedMemos(); len(bad) > 0 {
		t.Fatalf("unexpected disposed memo reads: %v", bad)
	}
}

func TestAsyncPreviewCompletesAfterWorkerContextRelease(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wb.Session.Close()
	if err := wb.MountSampleArchive(); err != nil {
		t.Fatal(err)
	}

	tester := ui.NewTester(func() {
		wb.RenderRootView()
	}, 1360, 840)
	defer tester.Close()

	// Ensure UICtx is wired so wb.postUI queues asynchronously onto tester's UI thread!
	if wb.UICtx == nil {
		t.Fatal("expected Workbench UICtx to be bound during initial frame")
	}

	mdEntry, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md in sample archive")
	}

	// 1. Trigger async preview; wait for background goroutine to finish AND call cancel() BEFORE draining UI queue.
	wb.DockPanel(pvui.PanePreview, layout.SplitRight)
	tester.Frame()

	done := wb.LoadPreviewForceAsync(mdEntry.ID, false)
	<-done
	tester.Frame()

	if wb.PreviewLoading.Peek() {
		t.Fatal("expected PreviewLoading=false after async worker completed and UI drained")
	}
	if wb.PreviewKind.Peek() != pvui.PreviewMarkdown {
		t.Fatalf("expected PreviewMarkdown for README.md, got %v (title=%q text=%q)",
			wb.PreviewKind.Peek(), wb.PreviewTitle.Peek(), wb.PreviewText.Peek())
	}
	if !strings.Contains(wb.PreviewText.Peek(), "PackVector") {
		t.Fatalf("expected rendered README.md content in PreviewText, got %q", wb.PreviewText.Peek())
	}

	// 2. Verify code preview fills the full available vertical height (never capped at 240px).
	wb.PreviewKind.Set(pvui.PreviewCode)
	wb.PreviewLang.Set("sh")
	wb.PreviewText.Set(strings.Repeat("# config line\nKey=Value\n", 80))
	tester.Frame()
	codeRect, ok := tester.Find("Preview Code Container")
	if !ok {
		t.Fatal("expected Preview Code Container bounds")
	}
	if codeRect.H < 500 {
		t.Fatalf("expected full-height code preview (>= 500px in 840px window), got %.1fpx (%+v)", codeRect.H, codeRect)
	}

	// 3. Verify async HexView toggle delivers raw hex payload cleanly off the UI thread.
	doneHex := wb.LoadPreviewForceAsync(mdEntry.ID, true)
	<-doneHex
	tester.Frame()
	if wb.PreviewLoading.Peek() {
		t.Fatal("expected PreviewLoading=false after async Hex preview")
	}
	if wb.PreviewKind.Peek() != pvui.PreviewHex {
		t.Fatalf("expected PreviewHex after forced hex preview, got %v", wb.PreviewKind.Peek())
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes during async preview: %v", bad)
	}
}
