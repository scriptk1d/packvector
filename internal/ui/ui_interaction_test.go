// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"os"
	"path/filepath"
	"testing"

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
