// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"testing"

	"github.com/egoist/mygo/ui"

	voidui "github.com/scriptk1d/void/internal/ui"

	_ "github.com/scriptk1d/void/pkg/codec/brotli"
	_ "github.com/scriptk1d/void/pkg/codec/bzip2"
	_ "github.com/scriptk1d/void/pkg/codec/deflate"
	_ "github.com/scriptk1d/void/pkg/codec/gzip"
	_ "github.com/scriptk1d/void/pkg/codec/lz4"
	_ "github.com/scriptk1d/void/pkg/codec/s2"
	_ "github.com/scriptk1d/void/pkg/codec/xz"
	_ "github.com/scriptk1d/void/pkg/codec/zstd"

	_ "github.com/scriptk1d/void/pkg/format/ar"
	_ "github.com/scriptk1d/void/pkg/format/cpio"
	_ "github.com/scriptk1d/void/pkg/format/deb"
	_ "github.com/scriptk1d/void/pkg/format/rar"
	_ "github.com/scriptk1d/void/pkg/format/rawstream"
	_ "github.com/scriptk1d/void/pkg/format/rpm"
	_ "github.com/scriptk1d/void/pkg/format/sevenz"
	_ "github.com/scriptk1d/void/pkg/format/tar"
	_ "github.com/scriptk1d/void/pkg/format/zip"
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

func TestWorkbenchRealPointerInteractionsAndNestedDrill(t *testing.T) {
	wb := voidui.NewWorkbench("", voidui.ViewBrowser)
	defer wb.Session.Close()

	tester := ui.NewTester(func() {
		wb.RenderRootView()
	}, 1360, 840)
	defer tester.Close()

	// 1. Frameless titlebar OS drag region must be active.
	if !tester.DragRegionAt(ui.Point{X: 520, Y: 14}) {
		t.Fatal("expected top frameless TitleBar to register OS window drag region")
	}

	// 2. Real pointer click on unified workspace segmented switcher: Browser -> Structure -> Audit -> Browser.
	pointerClickText(t, tester, "Structure")
	if wb.ActiveView.Peek() != voidui.ViewStructure {
		t.Fatalf("expected ActiveView=structure after clicking Structure segment, got %q", wb.ActiveView.Peek())
	}
	if _, ok := tester.Find("Directory Footprint"); !ok {
		t.Fatal("expected Structure view DonutChart card to render")
	}

	pointerClickText(t, tester, "Audit")
	if wb.ActiveView.Peek() != voidui.ViewAudit {
		t.Fatalf("expected ActiveView=audit after clicking Audit segment, got %q", wb.ActiveView.Peek())
	}
	pointerClickText(t, tester, "Run Stream Hash Audit")
	if len(wb.HashRows.Peek()) == 0 {
		t.Fatal("expected clicking 'Run Stream Hash Audit' to compute in-memory SHA-256 digests")
	}

	pointerClickText(t, tester, "Browser")
	if wb.ActiveView.Peek() != voidui.ViewBrowser {
		t.Fatalf("expected ActiveView=browser after clicking Browser segment, got %q", wb.ActiveView.Peek())
	}

	// 3. Click 'tree-dir:bundles' in directory tree, then double-click nested 'rootfs.tar.zst' row to drill in memory.
	if err := tester.Click("tree-dir:bundles"); err != nil {
		t.Fatalf("click tree-dir:bundles tree item: %v", err)
	}
	tester.Frame()
	if wb.CurrentDir.Peek() != "bundles" {
		t.Fatalf("expected CurrentDir=bundles after clicking tree folder, got %q", wb.CurrentDir.Peek())
	}

	rect, ok := tester.Find("rootfs.tar.zst")
	if !ok {
		t.Fatal("expected rootfs.tar.zst row inside bundles directory")
	}
	pt := ui.Point{X: rect.X + 40, Y: rect.Y + rect.H*0.5}
	tester.Press(pt, 0)
	tester.Release(pt)
	tester.Press(pt, 0)
	tester.Release(pt)
	tester.Frame()

	_, caps, stack, _ := wb.Session.ActiveLayerSnapshot()
	if len(stack) != 2 || caps.FormatID != "tar.zstd" {
		t.Fatalf("expected 2-layer nested stack with tar.zstd active after double-click, got stack=%v format=%s",
			stack, caps.FormatID)
	}

	// 4. Click outer breadcrumb 'void-release-bundle.zip' to pop back out to layer 0.
	pointerClickText(t, tester, "void-release-bundle.zip")
	_, _, stackAfter, _ := wb.Session.ActiveLayerSnapshot()
	if len(stackAfter) != 1 {
		t.Fatalf("expected breadcrumb click to pop back to root archive, got stack=%v", stackAfter)
	}

	// 5. Open and close Extract & Create Archive modals via real pointer/keyboard interactions.
	pointerClickText(t, tester, "Extract")
	if !wb.ExtractModal.Peek() {
		t.Fatal("expected Extract modal to open after clicking toolbar Extract button")
	}
	pointerClickText(t, tester, "Cancel")
	if wb.ExtractModal.Peek() {
		t.Fatal("expected Extract modal to close after clicking Cancel")
	}

	pointerClickText(t, tester, "Pack")
	if !wb.PackModal.Peek() {
		t.Fatal("expected Pack modal to open after clicking toolbar Pack button")
	}
	pointerClickText(t, tester, "Reset")
	tester.Key(0, ui.KeyEscape)
	tester.Frame()

	// 6. Verify MyGo reactive signal & memo lifecycle hygiene (0 cross-thread writes, 0 leaked disposed memos).
	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
	if bad := tester.DisposedMemos(); len(bad) > 0 {
		t.Fatalf("unexpected reads of disposed memos: %v", bad)
	}
}

func TestQuickExtractHUDCapsuleInteractions(t *testing.T) {
	hud := voidui.NewHUDCapsuleState("/tmp/void-release-bundle.zip", "/tmp/out")
	canceled := false
	submittedPwd := ""
	hud.OnCancel = func() { canceled = true }
	hud.OnSubmitPwd = func(pwd string) { submittedPwd = pwd }

	tester := ui.NewTester(func() {
		hud.RenderView()
	}, 430, 176)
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

	hud.Phase.Set(voidui.HUDPassword)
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
