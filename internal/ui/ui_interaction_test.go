// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/scriptk1d/nothing/layout"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/security"
	pvui "github.com/scriptk1d/packvector/internal/ui"
	"github.com/scriptk1d/packvector/pkg/updater"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/brotli"
	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lz4"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzo"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzw"
	_ "github.com/scriptk1d/packvector/pkg/codec/pbzx"
	_ "github.com/scriptk1d/packvector/pkg/codec/s2"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"

	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/arj"
	_ "github.com/scriptk1d/packvector/pkg/format/asar"
	_ "github.com/scriptk1d/packvector/pkg/format/big"
	_ "github.com/scriptk1d/packvector/pkg/format/bsa"
	_ "github.com/scriptk1d/packvector/pkg/format/cab"
	_ "github.com/scriptk1d/packvector/pkg/format/cfb"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/cramfs"
	_ "github.com/scriptk1d/packvector/pkg/format/deb"
	_ "github.com/scriptk1d/packvector/pkg/format/erofs"
	_ "github.com/scriptk1d/packvector/pkg/format/exfat"
	_ "github.com/scriptk1d/packvector/pkg/format/ext4"
	_ "github.com/scriptk1d/packvector/pkg/format/fat"
	_ "github.com/scriptk1d/packvector/pkg/format/hfsplus"
	_ "github.com/scriptk1d/packvector/pkg/format/iso"
	_ "github.com/scriptk1d/packvector/pkg/format/lzh"
	_ "github.com/scriptk1d/packvector/pkg/format/mar"
	_ "github.com/scriptk1d/packvector/pkg/format/ntfs"
	_ "github.com/scriptk1d/packvector/pkg/format/pak"
	_ "github.com/scriptk1d/packvector/pkg/format/pck"
	_ "github.com/scriptk1d/packvector/pkg/format/rar"
	_ "github.com/scriptk1d/packvector/pkg/format/rawstream"
	_ "github.com/scriptk1d/packvector/pkg/format/romfs"
	_ "github.com/scriptk1d/packvector/pkg/format/rpm"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/squashfs"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/udf"
	_ "github.com/scriptk1d/packvector/pkg/format/vpk"
	_ "github.com/scriptk1d/packvector/pkg/format/wad"
	_ "github.com/scriptk1d/packvector/pkg/format/warc"
	_ "github.com/scriptk1d/packvector/pkg/format/wim"
	_ "github.com/scriptk1d/packvector/pkg/format/xar"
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
		labels := []string{"Open Archive...", "Create Archive...", "Security Rules", "Settings"}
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

	// 4. Switch to Storage Analysis via bottom-right status bar icon button (verify Largest Files ranking is present).
	if err := tester.Click("Storage Analysis Button"); err != nil {
		t.Fatalf("click bottom-right Storage Analysis icon button: %v", err)
	}
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewStructure {
		t.Fatalf("expected ActiveView=structure, got %q", wb.ActiveView.Peek())
	}
	if _, ok := tester.Find("LARGEST FILES & CODEC EFFICIENCY RANKING"); !ok {
		t.Fatal("expected Largest Files analytics table in Structure view")
	}

	// 5. Switch to Security Check and run multi-core stream scan.
	wb.ApplyWorkspacePreset(pvui.ViewAudit)
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewAudit {
		t.Fatalf("expected ActiveView=audit, got %q", wb.ActiveView.Peek())
	}
	pointerClickText(t, tester, "Run Stream Malware & Hash Audit")
	if len(wb.HashRows.Peek()) == 0 {
		t.Fatal("expected clicking 'Run Stream Malware & Hash Audit' to compute SHA-256 and entropy across streams")
	}

	// 6. Switch back to Browser, click 'tree-dir:bundles' in virtualized tree, and double-click 'rootfs.tar.zst'.
	wb.ApplyWorkspacePreset(pvui.ViewBrowser)
	tester.Frame()
	if err := tester.Click("tree-dir:bundles"); err != nil {
		t.Fatalf("click tree-dir:bundles in virtualized tree: %v", err)
	}
	tester.Frame()
	if wb.CurrentDir.Peek() != "bundles" {
		t.Fatalf("expected CurrentDir=bundles, got %q", wb.CurrentDir.Peek())
	}

	// Verify dropping onto an already-open archive asks Add to Current vs Create New Archive,
	// and picking Create New Archive opens the visual Pack modal with queued folders cleanly.
	wb.HandleDroppedPaths([]string{tmpDir})
	tester.Frame()
	if !wb.DropChoiceModal.Peek() {
		t.Fatal("expected dropping directory while archive is open to show DropChoiceModal")
	}
	pointerClickText(t, tester, "Create New Archive...")
	tester.Frame()
	if wb.DropChoiceModal.Peek() || !wb.PackModal.Peek() || len(wb.PackSources.Peek()) != 1 {
		t.Fatalf("expected Create New Archive to open visual Pack modal with 1 queued source, got drop=%v pack=%v sources=%d",
			wb.DropChoiceModal.Peek(), wb.PackModal.Peek(), len(wb.PackSources.Peek()))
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

		moreRect, ok := tester.Find("Archive Tools")
		if !ok {
			tester.Close()
			wb.Session.Close()
			t.Fatalf("width=%.0f: missing Archive Tools button", width)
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
		filterRect, ok := tester.Find("Filter current folder...")
		if !ok {
			tester.Close()
			wb.Session.Close()
			t.Fatalf("width=%.0f: missing Filter search input", width)
		}

		if upRect.X <= moreRect.X+moreRect.W {
			t.Errorf("width=%.0f: breadcrumb Up button (x=%.1f) overlaps Archive Tools button (right=%.1f)",
				width, upRect.X, moreRect.X+moreRect.W)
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
	pointerClickText(t, tester, "Security Check This Folder")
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

	// 1. Open Audit on 10,000+ findings — MUST stay virtualized and complete in well under 250ms!
	t0 := time.Now()
	wb.ApplyWorkspacePreset(pvui.ViewAudit)
	tester.Frame()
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
	if _, ok := tester.Find("Close Settings"); !ok {
		t.Fatal("expected Settings panel header with Close button to render")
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

func TestToolsMenuStorageIconAndVisualTransferProgressSpeedHUD(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	if err := wb.MountSampleArchive(); err != nil {
		t.Fatalf("mount sample archive: %v", err)
	}

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	// 1. Verify TitleBar has 'Tools' menu and NO 'Themes' menu.
	if _, ok := tester.Find("Tools"); !ok {
		t.Fatal("expected 'Tools' menu in top TitleBar")
	}
	if _, ok := tester.Find("Themes"); ok {
		t.Fatal("expected 'Themes' menu removed from top TitleBar (moved into Settings)")
	}

	// 2. Verify bottom-right status bar has Storage Analysis icon button right beside Zoom (100%) and NO idle Transfers button.
	if _, ok := tester.Find("Transfers"); ok {
		t.Fatal("expected redundant idle 'Transfers' button removed from bottom status bar")
	}
	storageRect, ok := tester.Find("Storage Analysis Button")
	if !ok {
		t.Fatal("expected Storage Analysis icon button in bottom-right status bar")
	}
	zoomRect, ok := tester.Find("100%")
	if !ok {
		t.Fatal("expected bottom-right zoom indicator '100%'")
	}
	if storageRect.X >= zoomRect.X || zoomRect.X-(storageRect.X+storageRect.W) > 24 {
		t.Fatalf("expected Storage Analysis icon directly next to Zoom indicator: storage=%+v zoom=%+v", storageRect, zoomRect)
	}
	if err := tester.Click("Storage Analysis Button"); err != nil {
		t.Fatalf("click Storage Analysis Button: %v", err)
	}
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewStructure {
		t.Fatalf("expected ActiveView=structure after clicking bottom-right icon, got %q", wb.ActiveView.Peek())
	}
	if err := tester.Click("Storage Analysis Button"); err != nil {
		t.Fatalf("toggle Storage Analysis Button back: %v", err)
	}
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewBrowser {
		t.Fatalf("expected ActiveView=browser after toggling bottom-right icon again, got %q", wb.ActiveView.Peek())
	}

	// 3. Verify live Visual Extract/Compress Progress Bar & Speed HUD + Status Bar Pill + Minimize/Restore + Cancel.
	ctx, seq := wb.BeginTransfer("extract", "release-bundle.tar.zst", "-> /tmp/out", 200<<20, 420)
	tester.Frame()
	wb.UpdateTransferProgress(seq, engine.TelemetrySnapshot{
		BytesDone:     90 << 20,
		BytesTotal:    200 << 20,
		FilesDone:     185,
		FilesTotal:    420,
		ProgressRatio: 0.45,
		MBPerSec:      248.6,
		ETASeconds:    3,
	})
	tester.Frame()
	tester.Frame()

	if _, ok := tester.Find("Visual Transfer Progress Card"); !ok {
		t.Fatal("expected Visual Transfer Progress Card to render during active extraction")
	}
	if _, ok := tester.Find("Status Transfer Pill"); !ok {
		t.Fatal("expected live Status Transfer Pill in bottom status bar")
	}
	if _, ok := tester.Find("45.0%"); !ok {
		t.Fatal("expected live percentage '45.0%' on Visual Transfer Progress Card")
	}
	if _, ok := tester.Find("248.6 MB/s"); !ok {
		t.Fatal("expected live speed '248.6 MB/s' on Visual Transfer Progress Card")
	}

	if err := tester.Click("Minimize Transfer Card"); err != nil {
		t.Fatalf("click Minimize Transfer Card: %v", err)
	}
	tester.Frame()
	if _, ok := tester.Find("Visual Transfer Progress Card"); ok {
		t.Fatal("expected Visual Transfer Progress Card hidden when minimized")
	}
	if _, ok := tester.Find("Status Transfer Pill"); !ok {
		t.Fatal("expected Status Transfer Pill to remain visible when minimized")
	}
	if err := tester.Click("Status Transfer Pill"); err != nil {
		t.Fatalf("click Status Transfer Pill to restore: %v", err)
	}
	tester.Frame()
	if _, ok := tester.Find("Visual Transfer Progress Card"); !ok {
		t.Fatal("expected Visual Transfer Progress Card restored after clicking Status Transfer Pill")
	}

	if err := tester.Click("Cancel Transfer"); err != nil {
		t.Fatalf("click Cancel Transfer: %v", err)
	}
	tester.Frame()
	if ctx.Err() == nil {
		t.Fatal("expected Cancel Transfer button to cancel active transfer context")
	}
	if wb.TransferActive.Peek() {
		t.Fatal("expected TransferActive=false after canceling transfer")
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
}

func TestFullChineseLocalizationAndCleanStatusBar(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	zh := func(key string, args ...any) string {
		return i18n.T(i18n.LangZHCN, key, args...)
	}

	wb.SetLanguage(i18n.LangZHCN)
	if err := wb.MountSampleArchive(); err != nil {
		t.Fatalf("mount sample archive: %v", err)
	}

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	// 1. Verify idle redundant Transfers button is gone from bottom status bar.
	if _, ok := tester.Find(zh("status.transfers")); ok {
		t.Fatal("expected redundant idle localized transfers button removed from bottom status bar")
	}
	if _, ok := tester.Find("Transfers"); ok {
		t.Fatal("expected redundant idle 'Transfers' button removed from bottom status bar")
	}
	if strings.HasPrefix(wb.StatusText.Peek(), "Mounted ") {
		t.Fatalf("expected localized zh-CN mounted status bar text, got %q", wb.StatusText.Peek())
	}

	// 2. Storage Analysis view is fully localized in zh-CN (no English metric/table headings).
	wb.ApplyWorkspacePreset(pvui.ViewStructure)
	tester.Frame()
	for _, key := range []string{"storage.uncompressed", "storage.dir_title", "storage.ext_title", "storage.largest_title"} {
		want := zh(key)
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Storage view missing zh-CN label %q (key %s)", want, key)
		}
	}
	for _, forbidden := range []string{"UNCOMPRESSED PAYLOAD", "Directory Footprint", "File Type Distribution", "LARGEST FILES & CODEC EFFICIENCY RANKING"} {
		if _, ok := tester.Find(forbidden); ok {
			t.Errorf("Storage view leaked untranslated English label %q in zh-CN mode", forbidden)
		}
	}

	// 3. Security Audit view + all tabs localized in zh-CN.
	wb.ApplyWorkspacePreset(pvui.ViewAudit)
	tester.Frame()
	for _, key := range []string{"audit.run_scan", "audit.btn.new_rule", "audit.btn.import_yaml", "audit.btn.export_yaml", "audit.filter.all"} {
		want := zh(key)
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Security Audit view missing zh-CN label %q (key %s)", want, key)
		}
	}
	for _, forbidden := range []string{"Run Stream Malware & Hash Audit", "All Findings", "DETECTION DETAIL", "New Rule"} {
		if _, ok := tester.Find(forbidden); ok {
			t.Errorf("Security Audit view leaked untranslated English label %q in zh-CN mode", forbidden)
		}
	}

	wb.AuditTab.Set("rules")
	tester.Frame()
	if _, ok := tester.Find(zh("audit.rules.reset")); !ok {
		t.Error("YAML Rules tab missing zh-CN reset label")
	}
	if _, ok := tester.Find("Reset Built-in"); ok {
		t.Error("YAML Rules tab leaked English 'Reset Built-in'")
	}

	wb.AuditTab.Set("charset")
	tester.Frame()
	if _, ok := tester.Find(zh("audit.charset.apply")); !ok {
		t.Error("Charset Healer tab missing zh-CN apply label")
	}

	// 4. Create Archive modal localized in zh-CN.
	wb.ApplyWorkspacePreset(pvui.ViewBrowser)
	wb.PackModal.Set(true)
	tester.Frame()
	for _, key := range []string{"pack.title", "pack.step1", "pack.step2", "pack.save_archive"} {
		want := zh(key)
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Pack modal missing zh-CN label %q (key %s)", want, key)
		}
	}
	for _, forbidden := range []string{"Create New Archive", "1. ITEMS TO PACK", "2. ARCHIVE FORMAT", "Save Archive..."} {
		if _, ok := tester.Find(forbidden); ok {
			t.Errorf("Pack modal leaked untranslated English label %q in zh-CN mode", forbidden)
		}
	}
	wb.PackModal.Set(false)

	// 5. Global Search modal localized in zh-CN.
	wb.OpenGlobalSearchModal()
	tester.Frame()
	for _, key := range []string{"search.title", "search.scope.files", "search.scope.dirs", "search.extract_matches"} {
		want := zh(key)
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Search modal missing zh-CN label %q (key %s)", want, key)
		}
	}
	if _, ok := tester.Find("No matching entries found across archive"); ok {
		t.Error("Search modal leaked English empty message")
	}
	wb.SearchModal.Set(false)

	// 6. Archive Properties modal localized in zh-CN.
	wb.OpenArchiveInfoModal()
	tester.Frame()
	for _, key := range []string{"info.title", "info.group_title", "info.comment"} {
		want := zh(key)
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Properties modal missing zh-CN label %q (key %s)", want, key)
		}
	}
	wb.InfoModal.Set(false)

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
}

func TestUpstreamNothingHexViewAndCodeEditorIntegration(t *testing.T) {
	sampleZip, err := pvui.BuildSampleWorkspaceArchive()
	if err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "editable.zip")
	if err := os.WriteFile(zipPath, sampleZip, 0o644); err != nil {
		t.Fatal(err)
	}

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	if err := wb.Session.OpenRootFile(t.Context(), zipPath, nil); err != nil {
		t.Fatalf("open writable zip: %v", err)
	}
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()

	mdEntry, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md in sample archive")
	}

	// 1. Verify upstream nothing/code GPU TextEditor in PreviewEdit mode + atomic save back to ZIP.
	wb.DockPanel(pvui.PanePreview, layout.SplitRight)
	wb.FocusedID.Set(int(mdEntry.ID))
	wb.LoadPreviewEditAsync(mdEntry.ID)
	tester.Frame()
	tester.Frame()

	edRect, ok := tester.Find("nothing-code-editor")
	if !ok {
		t.Fatal("expected upstream nothing-code-editor to render in PreviewEdit mode")
	}
	if edRect.H < 400 {
		t.Fatalf("expected full-height nothing-code-editor (>=400px), got %.1fpx", edRect.H)
	}

	updatedText := "# Updated via nothing/code TextEditor\n"
	wb.PreviewEditText.Set(updatedText)
	tester.Frame()
	if err := tester.Click("Preview Save To Archive"); err != nil {
		t.Fatalf("click Preview Save To Archive: %v", err)
	}
	tester.Frame()

	reloadedEntry, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md after save")
	}
	rawAfter, _, _, err := wb.Session.ReadEntryPreviewWithLimit(t.Context(), reloadedEntry.ID, 4096)
	if err != nil {
		t.Fatalf("read saved README.md: %v", err)
	}
	if string(rawAfter) != updatedText {
		t.Fatalf("expected saved archive text %q, got %q", updatedText, string(rawAfter))
	}

	// 2. Verify upstream nothing/hexview in PreviewHex mode + byte patching + atomic save back to ZIP.
	wb.FocusedID.Set(int(reloadedEntry.ID))
	wb.LoadPreviewHexAsync(reloadedEntry.ID)
	tester.Frame()
	tester.Frame()

	hexRoot, ok := tester.Find("hexview-root")
	if !ok {
		t.Fatal("expected upstream nothing/hexview 'hexview-root' to render in PreviewHex mode")
	}
	if hexRoot.H < 400 {
		t.Fatalf("expected full-height upstream hexview (>=400px), got %.1fpx", hexRoot.H)
	}
	if _, ok := tester.Find("hexview-grid"); !ok {
		t.Fatal("expected upstream nothing/hexview 'hexview-grid' to render")
	}

	wb.ToggleHexEditMode()
	tester.Frame()
	wb.HexState.CursorOffset.Set(0)
	wb.HexState.SelectEnd.Set(0)
	wb.PreviewHexNibble.Set(0)
	wb.ApplyHexEditNibble(0x4)
	wb.ApplyHexEditNibble(0x1)
	tester.Frame()

	if err := tester.Click("Hex Save To Archive"); err != nil {
		t.Fatalf("click Hex Save To Archive: %v", err)
	}
	tester.Frame()

	patchedEntry, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md after hex patch")
	}
	patchedRaw, _, _, err := wb.Session.ReadEntryPreviewWithLimit(t.Context(), patchedEntry.ID, 64)
	if err != nil {
		t.Fatalf("read hex-patched README.md: %v", err)
	}
	if len(patchedRaw) == 0 || patchedRaw[0] != 'A' {
		t.Fatalf("expected first byte patched to 0x41 ('A'), got %q", string(patchedRaw))
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
}

func TestPreviewContextMenusUseInWindowPopoverAndHexPaste(t *testing.T) {
	sampleZip, err := pvui.BuildSampleWorkspaceArchive()
	if err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "ctx-preview.zip")
	if err := os.WriteFile(zipPath, sampleZip, 0o644); err != nil {
		t.Fatal(err)
	}

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	if err := wb.Session.OpenRootFile(t.Context(), zipPath, nil); err != nil {
		t.Fatalf("open writable zip: %v", err)
	}
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()

	mdEntry, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md in sample archive")
	}

	wb.DockPanel(pvui.PanePreview, layout.SplitRight)
	wb.FocusedID.Set(int(mdEntry.ID))

	// 1. Hexdump right-click menu: in-window popover (NOT OS system menu), Copy Hex + Paste Hex at Cursor.
	wb.LoadPreviewHexAsync(mdEntry.ID)
	tester.Frame()
	tester.Frame()

	origData := append([]byte(nil), wb.HexState.Data.Peek()...)
	if len(origData) < 4 {
		t.Fatalf("expected README.md hex payload >= 4 bytes, got %d", len(origData))
	}
	wb.HexState.CursorOffset.Set(0)
	wb.HexState.SelectEnd.Set(1)
	tester.Frame()

	if err := tester.RightClick("hex-byte:0"); err != nil {
		t.Fatalf("right-click hex-byte:0: %v", err)
	}
	tester.Frame()
	if sysMenu := tester.Menu(); len(sysMenu) != 0 {
		t.Fatalf("expected Hexdump to use in-window PopoverMenu, not OS system menu: %v", sysMenu)
	}
	for _, want := range []string{"Copy Hex (Ctrl+C)", "Paste Hex / Bytes at Cursor (Ctrl+V)", "Edit Bytes (In-Place)"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Hexdump context menu missing item %q", want)
		}
	}
	pointerClickText(t, tester, "Copy Hex (Ctrl+C)")
	tester.Frame()

	// Move cursor to offset 2, open right-click menu, and paste the 2 copied hex bytes!
	wb.HexState.CursorOffset.Set(2)
	wb.HexState.SelectEnd.Set(2)
	tester.Frame()
	if err := tester.RightClick("hex-byte:2"); err != nil {
		t.Fatalf("right-click hex-byte:2: %v", err)
	}
	tester.Frame()
	pointerClickText(t, tester, "Paste Hex / Bytes at Cursor (Ctrl+V)")
	tester.Frame()

	afterPaste := wb.HexState.Data.Peek()
	if afterPaste[2] != origData[0] || afterPaste[3] != origData[1] {
		t.Fatalf("expected hex paste at offset 2 to write %02X %02X, got %02X %02X",
			origData[0], origData[1], afterPaste[2], afterPaste[3])
	}

	// 2. Code Editor right-click menu: in-window popover (NOT OS system menu) with Cut/Copy/Paste + Save/Hex.
	wb.LoadPreviewEditAsync(mdEntry.ID)
	tester.Frame()
	tester.Frame()

	if err := tester.RightClick("code-editor"); err != nil {
		t.Fatalf("right-click code-editor: %v", err)
	}
	tester.Frame()
	if sysMenu := tester.Menu(); len(sysMenu) != 0 {
		t.Fatalf("expected Code Editor to use in-window PopoverMenu, not OS system menu: %v", sysMenu)
	}
	for _, want := range []string{"Select All", "Save to Archive (Ctrl+S)", "Inspect Raw Bytes (Hex)"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Code Editor context menu missing item %q", want)
		}
	}
	tester.Key(0, ui.KeyEscape)
	tester.Frame()

	// 3. Markdown Preview right-click menu: in-window popover (NOT OS system menu) with Edit File + Copy Full Text.
	wb.LoadPreviewAsync(mdEntry.ID)
	tester.Frame()
	tester.Frame()

	if err := tester.RightClick("Preview Markdown Body"); err != nil {
		t.Fatalf("right-click Preview Markdown Body: %v", err)
	}
	tester.Frame()
	if sysMenu := tester.Menu(); len(sysMenu) != 0 {
		t.Fatalf("expected Markdown preview to use in-window PopoverMenu, not OS system menu: %v", sysMenu)
	}
	if _, ok := tester.Find("Copy Full Text"); !ok {
		t.Error("Markdown preview context menu missing 'Copy Full Text'")
	}
	if _, ok := tester.Find("Edit File"); !ok {
		t.Error("Markdown preview context menu missing 'Edit File'")
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
}

func TestGlobalShortcutsMouseBackForwardSaveUndoRedoSelectAllZoom(t *testing.T) {
	sampleZip, err := pvui.BuildSampleWorkspaceArchive()
	if err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "shortcuts.zip")
	if err := os.WriteFile(zipPath, sampleZip, 0o644); err != nil {
		t.Fatal(err)
	}

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	if err := wb.Session.OpenRootFile(t.Context(), zipPath, nil); err != nil {
		t.Fatalf("open writable zip: %v", err)
	}
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	// 1. Folder + View Back/Forward via Mouse Side Buttons (KeyBack / KeyForward) & Ctrl+,.
	wb.NavigateToDir("src")
	tester.Frame()
	wb.NavigateToDir("src/core")
	tester.Frame()

	tester.Key(ui.Cmd, ui.KeyComma)
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewSettings {
		t.Fatalf("expected Cmd+, to open Settings, got %q", wb.ActiveView.Peek())
	}

	tester.Key(0, ui.KeyBack)
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewBrowser || wb.CurrentDir.Peek() != "src/core" {
		t.Fatalf("expected Mouse Back from Settings -> Browser(src/core), got view=%q dir=%q", wb.ActiveView.Peek(), wb.CurrentDir.Peek())
	}

	tester.Key(0, ui.KeyBack)
	tester.Frame()
	if wb.CurrentDir.Peek() != "src" {
		t.Fatalf("expected second Mouse Back -> src, got %q", wb.CurrentDir.Peek())
	}

	tester.Key(0, ui.KeyForward)
	tester.Frame()
	if wb.CurrentDir.Peek() != "src/core" {
		t.Fatalf("expected Mouse Forward -> src/core, got %q", wb.CurrentDir.Peek())
	}

	tester.Key(0, ui.KeyForward)
	tester.Frame()
	if wb.ActiveView.Peek() != pvui.ViewSettings {
		t.Fatalf("expected second Mouse Forward -> Settings, got %q", wb.ActiveView.Peek())
	}

	// Return to root Browser via Cmd+1, test Cmd+A (Select All) & Cmd+C (Copy Path).
	tester.Key(ui.Cmd, ui.Key1)
	tester.Frame()
	wb.NavigateToDir("")
	tester.Frame()

	tester.Key(ui.Cmd, ui.KeyA)
	tester.Frame()
	if len(wb.SelectedRows.Peek()) == 0 {
		t.Fatal("expected Cmd+A in Browser to select all entries in current folder")
	}
	tester.Key(ui.Cmd, ui.KeyC)
	tester.Frame()
	if strings.TrimSpace(tester.Clipboard()) == "" {
		t.Fatal("expected Cmd+C in Browser to copy selected entry paths to clipboard")
	}

	// 2. Test Zoom shortcuts (Cmd+=, Cmd+-, Cmd+0) and Global Search (Cmd+F).
	baseZoom := wb.ZoomCtrl.Percent.Peek()
	tester.Key(ui.Cmd, ui.KeyEqual)
	tester.Frame()
	if wb.ZoomCtrl.Percent.Peek() <= baseZoom {
		t.Fatalf("expected Cmd+= to zoom in above %d%%, got %d%%", baseZoom, wb.ZoomCtrl.Percent.Peek())
	}
	tester.Key(ui.Cmd, ui.Key0)
	tester.Frame()
	if wb.ZoomCtrl.Percent.Peek() != 100 {
		t.Fatalf("expected Cmd+0 to reset zoom to 100%%, got %d%%", wb.ZoomCtrl.Percent.Peek())
	}

	tester.Key(ui.Cmd, ui.KeyF)
	tester.Frame()
	if !wb.SearchModal.Peek() {
		t.Fatal("expected Cmd+F to open Global Search modal")
	}
	tester.Key(0, ui.KeyEscape)
	tester.Frame()
	if wb.SearchModal.Peek() {
		t.Fatal("expected Escape to close Global Search modal")
	}

	// 3. Test Hex Editor Undo (Cmd+Z), Redo (Cmd+Shift+Z & Ctrl+Y), and Global Save (Cmd+S).
	mdEntry, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md")
	}
	wb.DockPanel(pvui.PanePreview, layout.SplitRight)
	wb.FocusedID.Set(int(mdEntry.ID))
	wb.LoadPreviewHexAsync(mdEntry.ID)
	tester.Frame()
	tester.Frame()

	origByte := wb.HexState.Data.Peek()[0]
	wb.ToggleHexEditMode()
	tester.Frame()
	wb.HexState.CursorOffset.Set(0)
	wb.HexState.SelectEnd.Set(0)
	wb.PreviewHexNibble.Set(0)
	wb.ApplyHexEditNibble(0x5)
	wb.ApplyHexEditNibble(0xA) // 0x5A = 'Z'
	tester.Frame()
	if got := wb.HexState.Data.Peek()[0]; got != 0x5A {
		t.Fatalf("expected patched byte 0x5A, got 0x%02X", got)
	}

	tester.Key(ui.Cmd, ui.KeyZ)
	tester.Frame()
	if got := wb.HexState.Data.Peek()[0]; got != origByte {
		t.Fatalf("expected Cmd+Z to undo hex byte back to 0x%02X, got 0x%02X", origByte, got)
	}

	tester.Key(ui.Cmd|ui.Shift, ui.KeyZ)
	tester.Frame()
	if got := wb.HexState.Data.Peek()[0]; got != 0x5A {
		t.Fatalf("expected Cmd+Shift+Z to redo hex byte to 0x5A, got 0x%02X", got)
	}

	tester.Key(ui.Cmd, ui.KeyZ)
	tester.Frame()
	tester.Key(ui.Ctrl, ui.KeyY)
	tester.Frame()
	if got := wb.HexState.Data.Peek()[0]; got != 0x5A {
		t.Fatalf("expected Ctrl+Y to redo hex byte to 0x5A, got 0x%02X", got)
	}

	tester.Key(ui.Cmd, ui.KeyS)
	tester.Frame()

	savedEntry, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md after Cmd+S hex save")
	}
	savedRaw, _, _, err := wb.Session.ReadEntryPreviewWithLimit(t.Context(), savedEntry.ID, 64)
	if err != nil || len(savedRaw) == 0 || savedRaw[0] != 0x5A {
		t.Fatalf("expected Cmd+S to persist patched hex byte 0x5A, got %v (err=%v)", savedRaw, err)
	}

	// 4. Test Text Editor Global Save (Cmd+S).
	wb.FocusedID.Set(int(savedEntry.ID))
	wb.LoadPreviewEditAsync(savedEntry.ID)
	tester.Frame()
	tester.Frame()

	newText := "# Saved via global Cmd+S shortcut\n"
	wb.PreviewEditText.Set(newText)
	tester.Frame()
	tester.Key(ui.Cmd, ui.KeyS)
	tester.Frame()

	savedEntry2, ok := wb.Session.FindEntryByPath("README.md")
	if !ok {
		t.Fatal("expected README.md after Cmd+S text save")
	}
	savedRaw2, _, _, err := wb.Session.ReadEntryPreviewWithLimit(t.Context(), savedEntry2.ID, 256)
	if err != nil || string(savedRaw2) != newText {
		t.Fatalf("expected Cmd+S to persist edited text %q, got %q (err=%v)", newText, string(savedRaw2), err)
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
}

func TestAboutModalAndOnlineUpdaterFlow(t *testing.T) {
	var tgzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gzw)
	binPayload := []byte("MOCK_PACKVECTOR_V9_9_9")
	_ = tw.WriteHeader(&tar.Header{Name: "packvector", Mode: 0o755, Size: int64(len(binPayload))})
	_, _ = tw.Write(binPayload)
	_ = tw.Close()
	_ = gzw.Close()
	tgzBytes := tgzBuf.Bytes()
	sum := sha256.Sum256(tgzBytes)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"tag_name":     "v9.9.9",
					"name":         "PackVector v9.9.9",
					"html_url":     "https://github.com/scriptk1d/packvector/releases/tag/v9.9.9",
					"published_at": "2026-12-29T00:00:00Z",
					"body":         "## Highlights\n- **About & Auto-Update**: Verified SHA-256 in-app updates.\n",
					"assets": []map[string]any{
						{"name": "packvector-v9.9.9-linux-amd64.tar.gz", "browser_download_url": srv.URL + "/pkg.tar.gz", "size": len(tgzBytes)},
						{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/sums.txt", "size": 120},
					},
				},
			})
		case "/pkg.tar.gz":
			_, _ = w.Write(tgzBytes)
		case "/sums.txt":
			_, _ = w.Write([]byte(fmt.Sprintf("%s  packvector-v9.9.9-linux-amd64.tar.gz\n", hex.EncodeToString(sum[:]))))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	wb.Updater.CheckConfigOverride = &updater.Config{
		APIReleasesURL: srv.URL + "/releases",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Client:         srv.Client(),
	}

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	wb.OpenAboutModal(true)
	tester.Frame()
	tester.Frame()

	wantHeadline := fmt.Sprintf("New version v9.9.9 available (current v%s) · 2026-12-29", updater.AppVersion)
	for _, want := range []string{"About PackVector", "scriptk1d", "github.com/scriptk1d/packvector", wantHeadline, "About & Auto-Update"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("About modal missing expected text %q", want)
		}
	}

	wb.StartUpdateDownload()
	tester.Frame()
	tester.Frame()

	if !wb.Updater.RestartModalOpen.Peek() {
		t.Fatalf("expected Restart & Install confirmation modal to open after verified download")
	}
	if dl := wb.Updater.Downloaded.Peek(); dl == nil || !dl.SHA256Verified {
		t.Fatalf("expected SHA256Verified download, got %+v", dl)
	}
	if _, ok := tester.Find("Install Update & Restart PackVector"); !ok {
		t.Errorf("expected Restart confirmation modal title")
	}

	applied := false
	relaunched := false
	wb.Updater.ApplyUpdateOverride = func(dl updater.DownloadedUpdate) (updater.ApplyResult, error) {
		applied = true
		return updater.ApplyResult{RelaunchBin: "/tmp/packvector-new"}, nil
	}
	wb.Updater.RelaunchOverride = func(binPath string, args []string) error {
		relaunched = binPath == "/tmp/packvector-new"
		return nil
	}
	wb.ConfirmApplyAndRestartUpdate()
	tester.Frame()

	if !applied || !relaunched {
		t.Fatalf("expected apply=%v relaunch=%v both true", applied, relaunched)
	}
	if wb.AboutModal.Peek() || wb.Updater.RestartModalOpen.Peek() {
		t.Fatalf("expected About and Restart modals to close after apply")
	}
}

func TestCommercialModalsPasswordBookBatchEntryPropsExtractGrepCleanJunk(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "settings.json")

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()
	wb.EnableDiskSettingsPersistence(cfgPath)

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	// 1. Custom YAML rule disk persistence across restarts
	wb.OpenNewRuleModal()
	wb.RuleEditID.Set("PV-PERSIST-UI-1")
	wb.RuleEditName.Set("Persisted UI Test Rule")
	wb.RuleEditSeverity.Set(string(security.RiskBlocked))
	wb.RuleEditExts.Set(".persistbad")
	wb.SaveRuleEditorModal()
	tester.Frame()

	wbReopen := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wbReopen.Close()
	wbReopen.EnableDiskSettingsPersistence(cfgPath)
	if _, ok := wbReopen.Session.RuleEngine().GetRule("PV-PERSIST-UI-1"); !ok {
		t.Fatalf("expected PV-PERSIST-UI-1 to auto-load from persisted custom-rules.yaml")
	}

	// 2. PasswordBook CRUD + automatic silent unlock of AES-256 ZIP
	wb.OpenPasswordBookModal()
	tester.Frame()
	if !wb.AnyModalOpen() {
		t.Fatalf("expected AnyModalOpen true while PasswordBook modal is open")
	}
	wb.AddPasswordBookEntry("Release Key", "MySuperSecret!", true)
	tester.Frame()
	wb.PwdBookModal.Set(false)
	tester.Frame()

	srcFile := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(srcFile, []byte("top-secret-packvector-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	encZip := filepath.Join(tmp, "protected.zip")
	if _, err := engine.ExecutePack(context.Background(), engine.PackJob{
		OutputPath: encZip,
		FormatID:   "zip",
		Inputs:     []string{srcFile},
		WriteOpts: vfs.WriteOptions{
			CodecID:    "deflate",
			Level:      5,
			Encryption: vfs.EncryptAES256,
			Password:   []byte("MySuperSecret!"),
		},
	}); err != nil {
		t.Fatalf("pack encrypted zip: %v", err)
	}

	wb.OpenArchivePathAsync(encZip)
	tester.Frame()
	if wb.PasswordModal.Peek() {
		t.Fatalf("expected PasswordBook AutoTry to unlock without opening password modal")
	}
	recents := wb.RecentArchives.Peek()
	if len(recents) == 0 || recents[0].Path != encZip {
		t.Fatalf("expected encrypted zip recorded in RecentArchives, got %+v", recents)
	}

	// 3. Multi-archive drop -> BatchModal -> Test Integrity of All
	makeZip := func(name string, files map[string]string) string {
		p := filepath.Join(tmp, name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		for k, v := range files {
			w, wErr := zw.Create(k)
			if wErr != nil {
				t.Fatal(wErr)
			}
			_, _ = w.Write([]byte(v))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		return p
	}
	z1 := makeZip("work.zip", map[string]string{
		".DS_Store":     "junk",
		"src/hello.txt": "hello packvector-grep-token line",
	})
	z2 := makeZip("second.zip", map[string]string{
		"readme.txt": "second archive",
	})
	wb.HandleDroppedPaths([]string{z1, z2})
	tester.Frame()
	if !wb.DropChoiceModal.Peek() {
		t.Fatalf("expected multi-archive drop while archive is open to show DropChoiceModal")
	}
	pointerClickText(t, tester, "Batch Extract Archives...")
	tester.Frame()
	if wb.DropChoiceModal.Peek() || !wb.BatchModal.Peek() {
		t.Fatalf("expected choosing Batch Extract Archives to open BatchModal")
	}
	wb.ExecuteBatchTestIntegrity()
	wb.BatchModal.Set(false)
	tester.Frame()

	// 4. Mount work.zip -> Entry Properties modal, Content Grep, ExtractOptions (flat + autorename), Clean OS Junk, Key nav
	wb.OpenArchivePathAsync(z1)
	tester.Frame()

	wb.SelectEntryByPath("src/hello.txt")
	tester.Frame()
	wb.OpenEntryPropertiesModal("")
	tester.Frame()
	props := wb.EntryPropData.Peek()
	if props.Path != "src/hello.txt" || props.SHA256 == "" || props.Error != "" {
		t.Fatalf("unexpected EntryPropertiesData: %+v", props)
	}
	wb.CloseEntryPropertiesModal()

	// Content search (grep)
	wb.OpenGlobalSearchModal()
	wb.SearchContentMode.Set(true)
	wb.SearchQuery.Set("packvector-grep-token")
	wb.RunContentSearchActive()
	tester.Frame()
	grepRes := wb.SearchContentResults.Peek()
	if len(grepRes.Matches) != 1 || grepRes.Matches[0].Path != "src/hello.txt" {
		t.Fatalf("unexpected content grep result: %+v", grepRes)
	}
	wb.SearchModal.Set(false)

	// Extract Options (flat + autorename conflict resolution)
	extOut := filepath.Join(tmp, "out")
	if err := os.MkdirAll(extOut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extOut, "hello.txt"), []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	wb.OpenExtractOptionsModal(nil)
	wb.ExtractDestDir.Set(extOut)
	wb.ExtractSmartRoot.Set(false)
	wb.ExtractPathMode.Set("flat")
	wb.ExtractPolicy.Set("autorename")
	wb.ExecuteExtractOptionsModal()
	tester.Frame()
	if _, err := os.Stat(filepath.Join(extOut, "hello (1).txt")); err != nil {
		t.Fatalf("expected autorename flat extracted file hello (1).txt: %v", err)
	}

	// Clean OS Junk (.DS_Store) & Arrow Navigation
	wb.CleanOSJunkInActive()
	tester.Frame()
	if _, ok := wb.Session.FindEntryByPath(".DS_Store"); ok {
		t.Fatalf("expected .DS_Store to be removed after CleanOSJunkInActive")
	}
	if !wb.MoveSelectedBrowserRow(1, true) {
		t.Fatalf("expected MoveSelectedBrowserRow to select first row")
	}
}

func TestUpdaterLinuxOptSudoAndPackagePickerFlow(t *testing.T) {
	var tgzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gzw)
	binPayload := []byte("MOCK_PACKVECTOR_OPT_NEW")
	_ = tw.WriteHeader(&tar.Header{Name: "packvector", Mode: 0o755, Size: int64(len(binPayload))})
	_, _ = tw.Write(binPayload)
	_ = tw.Close()
	_ = gzw.Close()
	tgzBytes := tgzBuf.Bytes()
	tgzSum := sha256.Sum256(tgzBytes)

	debBytes := []byte("!<arch>\ndebian-binary   mock")
	debSum := sha256.Sum256(debBytes)
	rpmBytes := []byte("mock-rpm-payload")
	rpmSum := sha256.Sum256(rpmBytes)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"tag_name":     "v9.9.9",
					"name":         "PackVector v9.9.9",
					"html_url":     "https://github.com/scriptk1d/packvector/releases/tag/v9.9.9",
					"published_at": "2026-12-29T00:00:00Z",
					"body":         "## Highlights\n- **Installer Elevation**: Sudo prompt for /opt, DEB, RPM.\n",
					"assets": []map[string]any{
						{"name": "packvector-v9.9.9-linux-amd64.deb", "browser_download_url": srv.URL + "/pkg.deb", "size": len(debBytes)},
						{"name": "packvector-v9.9.9-linux-amd64.rpm", "browser_download_url": srv.URL + "/pkg.rpm", "size": len(rpmBytes)},
						{"name": "packvector-v9.9.9-linux-amd64.tar.gz", "browser_download_url": srv.URL + "/pkg.tar.gz", "size": len(tgzBytes)},
						{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/sums.txt", "size": 256},
					},
				},
			})
		case "/pkg.deb":
			_, _ = w.Write(debBytes)
		case "/pkg.rpm":
			_, _ = w.Write(rpmBytes)
		case "/pkg.tar.gz":
			_, _ = w.Write(tgzBytes)
		case "/sums.txt":
			_, _ = fmt.Fprintf(w, "%s  packvector-v9.9.9-linux-amd64.deb\n%s  packvector-v9.9.9-linux-amd64.rpm\n%s  packvector-v9.9.9-linux-amd64.tar.gz\n",
				hex.EncodeToString(debSum[:]),
				hex.EncodeToString(rpmSum[:]),
				hex.EncodeToString(tgzSum[:]),
			)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	optEnv := updater.DetectRuntimeEnvironmentWithProbe(updater.EnvProbe{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: "/opt/packvector/packvector",
		AppName:        "PackVector",
		BinaryName:     "packvector",
		DirWritableFn:  func(string) bool { return false },
		HasBinaryFn:    func(string) bool { return false },
	})
	if optEnv.DirWritable || filepath.ToSlash(optEnv.TargetDir) != "/opt/packvector" {
		t.Fatalf("unexpected mocked /opt env: %+v", optEnv)
	}
	optEnv.TargetDir = filepath.ToSlash(optEnv.TargetDir)

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	wb.Updater.CheckConfigOverride = &updater.Config{
		APIReleasesURL: srv.URL + "/releases",
		GOOS:           "linux",
		GOARCH:         "amd64",
		EnvOverride:    &optEnv,
		Client:         srv.Client(),
	}

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	wb.OpenAboutModal(true)
	tester.Frame()
	tester.Frame()

	for _, want := range []string{"Read-Only Dir", "Switch Package"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("About modal missing expected label %q", want)
		}
	}

	// Ambiguous multiple candidates on unmanaged /opt install opens Package Picker before downloading.
	wb.StartUpdateDownload()
	tester.Frame()
	if !wb.Updater.PackagePickerOpen.Peek() {
		t.Fatalf("expected PackagePickerOpen to open for multi-candidate /opt environment")
	}
	if _, ok := tester.Find("Choose Update Package"); !ok {
		t.Errorf("expected Package Picker modal title to render")
	}

	res := wb.Updater.Result.Peek()
	var tgzCand, debCand updater.CandidateAsset
	for _, c := range res.Candidates {
		switch c.Format {
		case updater.FormatPortableTar, updater.FormatStandaloneTar:
			tgzCand = c
		case updater.FormatDEB:
			debCand = c
		}
	}
	if tgzCand.Asset.Name == "" || debCand.Asset.Name == "" {
		t.Fatalf("expected both tar.gz and deb candidates, got %+v", res.Candidates)
	}

	// 1. Download tar.gz portable package targeting protected /opt/packvector.
	wb.StartUpdateCandidateDownload(tgzCand)
	tester.Frame()
	tester.Frame()

	if wb.Updater.PackagePickerOpen.Peek() || !wb.Updater.RestartModalOpen.Peek() {
		t.Fatalf("expected PackagePicker closed and RestartModalOpen true")
	}
	for _, want := range []string{"sudo Password", "/opt/packvector"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Restart confirmation modal missing /opt elevation label %q", want)
		}
	}

	var (
		gotScripts []string
		gotPwds    []string
	)
	wb.Updater.PrivilegedRunnerOverride = func(_ context.Context, script, sudoPwd string) (string, error) {
		gotScripts = append(gotScripts, script)
		gotPwds = append(gotPwds, sudoPwd)
		if sudoPwd == "" {
			return "", updater.ErrElevationRequired
		}
		return "ok", nil
	}
	relaunchedTo := ""
	wb.Updater.RelaunchOverride = func(binPath string, _ []string) error {
		relaunchedTo = binPath
		return nil
	}

	// Empty sudo password fails cleanly, keeps confirm modal open, and exposes ApplyError.
	wb.ConfirmApplyAndRestartUpdate()
	tester.Frame()
	if !wb.Updater.RestartModalOpen.Peek() || wb.Updater.ApplyError.Peek() == "" {
		t.Fatalf("expected confirmation modal to stay open with ApplyError when elevation fails")
	}

	// Supplying sudo password completes protected /opt replacement, clears password, and relaunches.
	wb.Updater.SudoPassword.Set("opt-sudo-secret")
	wb.ConfirmApplyAndRestartUpdate()
	tester.Frame()

	if len(gotScripts) < 2 || gotPwds[len(gotPwds)-1] != "opt-sudo-secret" || !strings.Contains(gotScripts[len(gotScripts)-1], "/opt/packvector/packvector") {
		t.Fatalf("expected privileged runner call with sudo password and /opt target, scripts=%v pwds=%v", gotScripts, gotPwds)
	}
	if wb.Updater.SudoPassword.Peek() != "" {
		t.Fatalf("expected SudoPassword signal cleared after successful install")
	}
	if relaunchedTo != "/opt/packvector/packvector" {
		t.Fatalf("expected relaunch to /opt/packvector/packvector, got %q", relaunchedTo)
	}

	// 2. Also verify switching to DEB candidate triggers system-package sudo prompt and dpkg script.
	wb.OpenAboutModal(false)
	wb.StartUpdateCandidateDownload(debCand)
	tester.Frame()
	tester.Frame()
	if !wb.Updater.RestartModalOpen.Peek() {
		t.Fatalf("expected RestartModalOpen after DEB candidate download")
	}
	if _, ok := tester.Find("Administrator password required to install the system package (.deb / .rpm)."); !ok {
		t.Errorf("expected DEB elevation prompt text in Restart confirmation modal")
	}
	wb.Updater.SudoPassword.Set("deb-sudo-secret")
	wb.ConfirmApplyAndRestartUpdate()
	tester.Frame()
	lastScript := gotScripts[len(gotScripts)-1]
	if !strings.Contains(lastScript, "dpkg -i") || gotPwds[len(gotPwds)-1] != "deb-sudo-secret" {
		t.Fatalf("expected dpkg -i script with deb sudo password, got script=%q", lastScript)
	}
}

func TestUIPackFilterExcludesConvertAndRecursiveExtract(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	// Build nested archive: inner.tar.zst -> outer.zip
	ws := filepath.Join(tmp, "payload")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "deep.txt"), []byte("ui-unwrap-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "other.txt"), []byte("ui-unwrap-2"), 0o644); err != nil {
		t.Fatal(err)
	}
	innerTar := filepath.Join(tmp, "inner.tar.zst")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: innerTar,
		Inputs:     []string{filepath.Join(ws, "deep.txt"), filepath.Join(ws, "other.txt")},
	}); err != nil {
		t.Fatal(err)
	}
	outerZip := filepath.Join(tmp, "outer.zip")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: outerZip,
		Inputs:     []string{innerTar},
	}); err != nil {
		t.Fatal(err)
	}

	wb := pvui.NewWorkbench(outerZip, pvui.ViewBrowser)
	wb.ToastTTL = 0
	wb.Language.Set("en")
	defer wb.Close()

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()
	if !wb.Session.HasActive() {
		t.Fatalf("expected outer.zip mounted in workbench")
	}

	// 1. Verify Pack modal renders 7z Preprocessing Filter and Exclude Patterns controls.
	wb.AddPackSourcePaths([]string{ws})
	wb.PackModal.Set(true)
	wb.PackPreset.Set("7z")
	wb.PackFilter.Set("delta")
	wb.PackExclude.Set("*.tmp")
	tester.Frame()
	tester.Frame()
	for _, want := range []string{"Preprocessing Filter", "Exclude Patterns (Optional)", "ARM64", "Delta"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Pack modal missing expected label %q", want)
		}
	}
	// Check new Pack modal options: Inner Codec, Add Mode, Custom Split MB, Separate Archives, Verify After Pack
	wb.PackSplitSize.Set("custom")
	wb.PackSplitCustomMB.Set("25")
	tester.Frame()
	for _, want := range []string{"Inner Codec", "Add Mode", "Separate Archive Per Item", "Flatten Folders (Store Filenames Only)", "Verify Integrity After Packing", "Custom (MB)"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Pack modal missing expected control %q", want)
		}
	}

	// Merge a new file (ignoring *.tmp) into active outer.zip using AddMode=update via GUI flow
	mergeFile := filepath.Join(tmp, "added_via_ui.txt")
	ignoredTmp := filepath.Join(tmp, "ignored_via_ui.tmp")
	_ = os.WriteFile(mergeFile, []byte("merged-ok"), 0o644)
	_ = os.WriteFile(ignoredTmp, []byte("ignored-ok"), 0o644)
	wb.PackSources.Set(nil)
	wb.AddPackSourcePaths([]string{mergeFile, ignoredTmp})
	wb.PackAddMode.Set("update")
	wb.PackExclude.Set("*.tmp")
	tester.Frame()
	wb.AddQueuedPackSourcesToActiveArchive()
	tester.Frame()
	if _, ok := wb.Session.FindEntryByPath("added_via_ui.txt"); !ok {
		t.Fatalf("expected added_via_ui.txt merged into open archive")
	}
	if _, ok := wb.Session.FindEntryByPath("ignored_via_ui.tmp"); ok {
		t.Fatalf("expected excluded *.tmp skipped during GUI merge")
	}

	// Execute Separate Archive pack with Zstd ZIP codec + Verify After Pack synchronously
	sepOut := filepath.Join(tmp, "ui_sep_pack")
	_ = os.MkdirAll(sepOut, 0o755)
	wb.PickExtractDir = func(string) (string, error) { return sepOut, nil }
	wb.PackSources.Set(nil)
	wb.AddPackSourcePaths([]string{mergeFile, ws})
	wb.PackPreset.Set("zip")
	wb.PackCodec.Set("zstd")
	wb.PackSplitSize.Set("0")
	wb.PackSeparate.Set(true)
	wb.PackTestAfter.Set(true)
	wb.PackModal.Set(true)
	tester.Frame()
	// Call private/exported Pack trigger indirectly isn't needed if PackModal is closed or test via Pack save flow:
	// 1b. Check More Formats strip & SquashFS/XAR codec selector in Pack modal
	wb.PackPreset.Set("squashfs")
	tester.Frame()
	for _, want := range []string{"More Formats & Disk Images", ".squashfs", ".deb", ".rpm", ".ext4", ".udf", ".ntfs", "Zstd", "LZ4"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Pack modal missing extended format/codec control %q", want)
		}
	}
	wb.PackPreset.Set("rpm")
	tester.Frame()
	for _, want := range []string{"Zstd", "XZ", "BZip2"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Pack modal missing rpm codec option %q", want)
		}
	}
	wb.PackPreset.Set("zip")
	wb.PackSeparate.Set(false)
	wb.PackModal.Set(false)
	tester.Frame()

	// 2. Verify Convert modal renders Extended Formats, Inner Codec, 7z Preprocessing Filter, and Custom (MB)
	wb.OpenEncryptConvertModal(false)
	wb.EncryptFormat.Set("xar")
	tester.Frame()
	for _, want := range []string{"More Formats & Disk Images", "Inner Codec", "Zlib", "BZip2"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Convert modal missing xar format/codec label %q", want)
		}
	}
	wb.EncryptFormat.Set("7z")
	wb.EncryptCodec.Set("zstd")
	wb.EncryptFilter.Set("bcj")
	wb.EncryptSplitSize.Set("custom")
	tester.Frame()
	tester.Frame()
	for _, want := range []string{"Preprocessing Filter", "Inner Codec", "Custom (MB)"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Convert modal missing expected label %q", want)
		}
	}
	wb.EncryptModal.Set(false)
	tester.Frame()

	// 3. Verify Extract modal renders Strip, Include, Exclude, Unwrap switch and applies Exclude filter on execute.
	destOut := filepath.Join(tmp, "ui_extract")
	wb.OpenExtractOptionsModal(nil)
	wb.ExtractDestDir.Set(destOut)
	wb.ExtractSmartRoot.Set(false)
	wb.ExtractExclude.Set("other.txt")
	wb.ExtractUnwrapNested.Set(true)
	tester.Frame()
	tester.Frame()
	for _, want := range []string{"Strip Leading Folders", "Include Patterns (Optional)", "Unwrap Nested Archives Recursively (Up to 4 Levels)"} {
		if _, ok := tester.Find(want); !ok {
			t.Errorf("Extract modal missing %q label", want)
		}
	}
	wb.ExecuteExtractOptionsModal()
	tester.Frame()

	gotDeep, err := os.ReadFile(filepath.Join(destOut, "inner", "deep.txt"))
	if err != nil || string(gotDeep) != "ui-unwrap-ok" {
		t.Fatalf("expected UI recursive extract to unwrap inner/deep.txt, err=%v got=%q", err, string(gotDeep))
	}
	if _, err := os.Stat(filepath.Join(destOut, "inner", "other.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected ExtractExclude='other.txt' to skip inner/other.txt")
	}

	// 4. Verify Batch Archive modal renders Security Check All and runs ExecuteBatchAudit cleanly
	wb.OpenBatchArchiveModal([]string{outerZip, innerTar})
	tester.Frame()
	if _, ok := tester.Find("Security Check All"); !ok {
		t.Errorf("Batch modal missing Security Check All button")
	}
	wb.ExecuteBatchAudit()
	tester.Frame()
}

func TestTitleBarTrafficLightInsetAndOSControls(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wb.Close()

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	brandDefault, ok := tester.Find("packvector")
	if !ok {
		t.Fatal("expected packvector brand label in TitleBar")
	}
	if brandDefault.X >= 60 {
		t.Fatalf("expected brand near left without traffic light inset, got X=%.1f", brandDefault.X)
	}
	for _, ctrl := range []string{"Minimize Window", "Maximize Window", "Close Window"} {
		_, hasCtrl := tester.Find(ctrl)
		if runtime.GOOS == "darwin" && hasCtrl {
			t.Fatalf("macOS should use native traffic lights instead of custom %q button", ctrl)
		}
		if runtime.GOOS != "darwin" && !hasCtrl {
			t.Fatalf("expected custom %q button on non-macOS titlebar", ctrl)
		}
	}

	// Simulate macOS TitleBarHiddenInset native traffic-light metrics (Left=78, Height=38).
	tester.SetTitleBar(ui.TitleBar{Height: 38, Left: 78, Bottom: 28})
	tester.Frame()

	insetRect, ok := tester.Find("Window Controls Inset")
	if !ok {
		t.Fatal("expected Window Controls Inset spacer when TitleBar.Left > 0")
	}
	if insetRect.W != 78 || insetRect.H != 38 {
		t.Fatalf("expected Window Controls Inset 78x38, got %.1fx%.1f", insetRect.W, insetRect.H)
	}
	brandMac, ok := tester.Find("packvector")
	if !ok {
		t.Fatal("expected packvector brand label after setting macOS TitleBar inset")
	}
	if brandMac.X < 78 {
		t.Fatalf("expected packvector brand shifted right of macOS traffic lights (>= 78), got X=%.1f", brandMac.X)
	}
	if !tester.DragRegionAt(ui.Point{X: 800, Y: 18}) {
		t.Fatal("expected TitleBar OS drag region active under macOS traffic-light height")
	}
}

func TestUI7zSFXConvertRecoveryAndBatchRenameModal(t *testing.T) {
	sampleZip, err := pvui.BuildSampleWorkspaceArchive()
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	zipPath := filepath.Join(tmpDir, "editable.zip")
	if err := os.WriteFile(zipPath, sampleZip, 0o644); err != nil {
		t.Fatal(err)
	}

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	if err := wb.Session.OpenRootFile(t.Context(), zipPath, nil); err != nil {
		t.Fatalf("open writable zip: %v", err)
	}
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	// 1. Pack modal: selecting "7z" reveals SFX switch and toggling SFX ON reveals target + banner options.
	wb.PackPreset.Set("7z")
	wb.PackCreateSFX.Set(false)
	wb.PackModal.Set(true)
	tester.Frame()
	sfxLbl := i18n.T(i18n.LangEN, "pack.create_sfx")
	if _, ok := tester.Find(sfxLbl); !ok {
		t.Fatal("expected SFX switch visible in Pack modal when 7z format is selected")
	}
	if err := tester.Click(sfxLbl); err != nil {
		t.Fatalf("click Pack SFX switch: %v", err)
	}
	tester.Frame()
	if !wb.PackCreateSFX.Peek() {
		t.Fatal("expected PackCreateSFX enabled after clicking SFX switch")
	}
	if _, ok := tester.Find(i18n.T(i18n.LangEN, "pack.sfx_target")); !ok {
		t.Fatal("expected SFX target selector after enabling 7z SFX in Pack modal")
	}
	wb.PackCreateSFX.Set(false)
	wb.PackModal.Set(false)
	tester.Frame()

	// 2. Convert modal: hides file-only options during in-place mode, then shows .pvrec and SFX toggles for zip and 7z file output.
	wb.OpenEncryptConvertModal(false)
	tester.Frame()
	pvrecLbl := i18n.T(i18n.LangEN, "pack.create_pvrec")
	if wb.EncryptInPlace.Peek() {
		if _, ok := tester.Find(pvrecLbl); ok {
			t.Fatal("expected .pvrec toggle hidden while InPlace mode is active")
		}
		wb.EncryptInPlace.Set(false)
		tester.Frame()
	}
	if _, ok := tester.Find(pvrecLbl); !ok {
		t.Fatalf("expected %q toggle in Convert modal", pvrecLbl)
	}
	wb.EncryptFormat.Set("tar.zst")
	tester.Frame()
	if _, ok := tester.Find(sfxLbl); ok {
		t.Fatal("expected SFX switch hidden for tar.zst in Convert modal")
	}

	wb.EncryptFormat.Set("zip")
	tester.Frame()
	if _, ok := tester.Find(sfxLbl); !ok {
		t.Fatalf("expected SFX switch visible for zip in Convert modal (fmt=%q split=%q texts=%v)", wb.EncryptFormat.Peek(), wb.EncryptSplitSize.Peek(), tester.Texts())
	}

	wb.EncryptFormat.Set("7z")
	tester.Frame()
	if _, ok := tester.Find(sfxLbl); !ok {
		t.Fatal("expected SFX switch visible for 7z in Convert modal")
	}
	if err := tester.Click(sfxLbl); err != nil {
		t.Fatalf("click Convert SFX switch: %v", err)
	}
	tester.Frame()
	if !wb.EncryptCreateSFX.Peek() {
		t.Fatal("expected EncryptCreateSFX enabled after clicking SFX switch")
	}
	if _, ok := tester.Find(i18n.T(i18n.LangEN, "pack.sfx_target")); !ok {
		t.Fatal("expected SFX target options in Convert modal when 7z SFX is enabled")
	}

	outSFX := filepath.Join(tmpDir, "converted.7z.sh")
	wb.EncryptSFXTarget.Set("posix")
	wb.EncryptSFXBanner.Set("UI 7z SFX Banner")
	wb.EncryptCreateRecovery.Set(true)
	wb.PickSaveArchive = func(string) (string, error) {
		return outSFX, nil
	}
	wb.ExecuteEncryptConvertWithOptions()
	tester.Frame()

	rawSFX, err := os.ReadFile(outSFX)
	if err != nil {
		t.Fatalf("read converted 7z SFX: %v", err)
	}
	if !strings.Contains(string(rawSFX), "PACKVECTOR_7Z_PAYLOAD_BELOW") || !strings.Contains(string(rawSFX), "UI 7z SFX Banner") {
		t.Fatal("expected converted 7z POSIX SFX stub and banner in output")
	}
	if st, err := os.Stat(outSFX + ".pvrec"); err != nil || st.Size() == 0 {
		t.Fatalf("expected non-empty .pvrec recovery sidecar alongside converted 7z SFX: %v", err)
	}

	// Verify converted 7z SFX archive opens cleanly in PackVector.
	checkWB := pvui.NewWorkbench("", pvui.ViewBrowser)
	checkWB.ToastTTL = 0
	defer checkWB.Close()
	if err := checkWB.Session.OpenRootFile(t.Context(), outSFX, nil); err != nil {
		t.Fatalf("reopen converted 7z SFX archive: %v", err)
	}
	if _, fmtID, _ := checkWB.Session.CanMutateInPlace(); fmtID != "7z" {
		t.Fatalf("expected reopened SFX formatID=7z, got %q", fmtID)
	}

	// 3. Batch Rename modal: open, verify live preview, trigger collision warning, resolve conflict, and apply atomically.
	rows := wb.Session.QueryRows("", "")
	if len(rows) < 2 {
		t.Fatalf("expected at least 2 root entries in sample archive, got %d", len(rows))
	}
	targets := []string{rows[0].FullPath, rows[1].FullPath}
	wb.OpenBatchRenameModal(targets)
	tester.Frame()

	if _, ok := tester.Find(i18n.T(i18n.LangEN, "batch_rename.title")); !ok {
		t.Fatal("expected Batch Rename modal title to render")
	}
	if _, ok := tester.Find(targets[0] + " -> " + targets[0]); !ok {
		t.Fatalf("expected initial unchanged preview row for %q", targets[0])
	}

	// Trigger collision between both targets.
	wb.BatchRename.UseRegex.Set(true)
	wb.BatchRename.Find.Set(".*")
	wb.BatchRename.Replace.Set("same_name")
	wb.BatchRename.IncludeExt.Set(true)
	tester.Frame()

	conflictBadge := i18n.T(i18n.LangEN, "batch_rename.conflicts_badge", 2)
	if _, ok := tester.Find(conflictBadge); !ok {
		t.Fatalf("expected conflict badge %q when two targets collide", conflictBadge)
	}

	// Resolve collision with counter + suffix while preserving extensions.
	wb.BatchRename.IncludeExt.Set(false)
	wb.BatchRename.Replace.Set("item_{num}")
	wb.BatchRename.Pad.Set("3")
	wb.BatchRename.Suffix.Set("_v2")
	tester.Frame()

	if _, ok := tester.Find(conflictBadge); ok {
		t.Fatalf("expected conflict badge %q cleared after resolving collision", conflictBadge)
	}

	if err := tester.Click(i18n.T(i18n.LangEN, "batch_rename.apply")); err != nil {
		t.Fatalf("click Apply Batch Rename: %v", err)
	}
	tester.Frame()

	if wb.BatchRename.Modal.Peek() {
		t.Fatal("expected Batch Rename modal to close after applying valid batch rename")
	}
	if _, ok := wb.Session.FindEntryByPath(targets[0]); ok {
		t.Fatalf("expected old entry %q removed after atomic batch rename", targets[0])
	}
	foundNew := false
	for _, r := range wb.Session.QueryRows("", "") {
		if strings.HasPrefix(r.Name, "item_001_v2") {
			foundNew = true
			break
		}
	}
	if !foundNew {
		t.Fatal("expected renamed entry starting with item_001_v2 in active archive")
	}
	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
	if dm := tester.DisposedMemos(); len(dm) > 0 {
		t.Fatalf("unexpected disposed memo accesses: %v", dm)
	}
}

func TestTraditionalMultiSelectMarqueeAndDisabledControls(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "select_and_edit.zip")
	roSFXPath := filepath.Join(tmp, "readonly.zip.sh")

	// Build writable .zip with 4 sorted files + notes.md
	if zf, err := os.Create(zipPath); err != nil {
		t.Fatal(err)
	} else {
		zw := zip.NewWriter(zf)
		for _, name := range []string{"a_one.txt", "b_two.txt", "c_three.txt", "d_four.txt", "notes.md"} {
			w, wErr := zw.Create(name)
			if wErr != nil {
				t.Fatal(wErr)
			}
			_, _ = w.Write([]byte("payload for " + name + "\n"))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		_ = zf.Close()
	}

	// Build read-only SFX ZIP (.zip.sh) containing notes.md and binary.bin
	roSrcDir := filepath.Join(tmp, "ro_src")
	if err := os.MkdirAll(roSrcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(roSrcDir, "notes.md"), []byte("# Read-only SFX\n"), 0o644)
	_ = os.WriteFile(filepath.Join(roSrcDir, "binary.bin"), []byte("\x00\x01\x02\x03"), 0o644)
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: roSFXPath,
		FormatID:   "zip",
		Inputs:     []string{filepath.Join(roSrcDir, "notes.md"), filepath.Join(roSrcDir, "binary.bin")},
		CreateSFX:  true,
		SFXTarget:  "posix",
	}); err != nil {
		t.Fatalf("pack readonly sfx: %v", err)
	}

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	pickCalled := false
	wb.PickPackFiles = func() ([]string, error) {
		pickCalled = true
		return nil, nil
	}
	wb.PickExtractDir = func(string) (string, error) {
		pickCalled = true
		return "", nil
	}

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	// 1. Before opening any archive: Extract Here, Extract To, and Global Search toolbar buttons are disabled.
	_ = tester.Click(i18n.T(i18n.LangEN, "toolbar.extract_here"))
	_ = tester.Click(i18n.T(i18n.LangEN, "toolbar.extract_to"))
	_ = tester.Click(i18n.T(i18n.LangEN, "toolbar.global_search.tip"))
	tester.Frame()
	if pickCalled || wb.SearchModal.Peek() || wb.ExtractModal.Peek() {
		t.Fatalf("expected Extract/Search controls disabled when no archive open (pickCalled=%v search=%v)", pickCalled, wb.SearchModal.Peek())
	}

	// Open writable ZIP for selection & marquee tests
	wb.OpenArchivePathAsync(zipPath)
	tester.Frame()

	keyFor := func(name string) string {
		for _, r := range wb.Session.QueryRows("", "") {
			if r.Name == name {
				return r.Key
			}
		}
		t.Fatalf("row %q not found", name)
		return ""
	}
	kA := keyFor("a_one.txt")
	kB := keyFor("b_two.txt")
	kC := keyFor("c_three.txt")
	kD := keyFor("d_four.txt")

	// 2a. Ctrl+Click (Cmd+Click on macOS) multi-select toggle
	if err := tester.Click("a_one.txt"); err != nil {
		t.Fatalf("click a_one.txt: %v", err)
	}
	tester.Frame()
	tester.HoldModifiers(ui.Cmd)
	if err := tester.Click("c_three.txt"); err != nil {
		t.Fatalf("ctrl/cmd-click c_three.txt: %v", err)
	}
	tester.Frame()
	sel := wb.SelectedRows.Peek()
	if !sel[kA] || !sel[kC] || sel[kB] || len(sel) != 2 {
		t.Fatalf("expected Ctrl/Cmd+Click to select a_one and c_three only, got %+v", sel)
	}

	// Ctrl/Cmd+Click again toggles a_one off cleanly
	if err := tester.Click("a_one.txt"); err != nil {
		t.Fatalf("ctrl/cmd-click toggle off a_one.txt: %v", err)
	}
	tester.Frame()
	sel = wb.SelectedRows.Peek()
	if sel[kA] || !sel[kC] || len(sel) != 1 {
		t.Fatalf("expected Ctrl/Cmd+Click to deselect a_one leaving c_three, got %+v", sel)
	}

	// 2b. Shift+Click range selection (anchor=a_one -> click d_four spans all 4)
	tester.HoldModifiers(0)
	if err := tester.Click("a_one.txt"); err != nil {
		t.Fatalf("plain click a_one.txt: %v", err)
	}
	tester.Frame()
	tester.HoldModifiers(ui.Shift)
	if err := tester.Click("d_four.txt"); err != nil {
		t.Fatalf("shift-click d_four.txt: %v", err)
	}
	tester.HoldModifiers(0)
	tester.Frame()
	sel = wb.SelectedRows.Peek()
	if !sel[kA] || !sel[kB] || !sel[kC] || !sel[kD] {
		t.Fatalf("expected Shift+Click range selection across a..d, got %+v", sel)
	}

	// 2c. Left-Click drag marquee box selection in List view across rows b..c
	rB, okB := tester.Find("b_two.txt")
	rC, okC := tester.Find("c_three.txt")
	if !okB || !okC {
		t.Fatalf("expected b_two.txt (%v) and c_three.txt (%v) in viewport", okB, okC)
	}
	startPt := ui.Point{X: rB.X + rB.W + 36, Y: rB.Y + rB.H/2}
	endPt := ui.Point{X: rC.X + rC.W + 64, Y: rC.Y + rC.H/2}
	tester.PressButton(startPt, 0, 1)
	tester.MoveTo(ui.Point{X: (startPt.X + endPt.X) / 2, Y: (startPt.Y + endPt.Y) / 2})
	tester.MoveTo(endPt)
	tester.Frame()
	if !wb.Marquee.Overlay.Peek().Active {
		t.Fatal("expected marquee overlay Active during left-button drag across rows")
	}
	tester.ReleaseButton(endPt, 0)
	tester.Frame()
	if wb.Marquee.Overlay.Peek().Active {
		t.Fatal("expected marquee overlay cleared after mouse button release")
	}
	sel = wb.SelectedRows.Peek()
	if !sel[kB] || !sel[kC] || sel[kA] || sel[kD] {
		t.Fatalf("expected marquee drag from b_two to c_three to select only b_two and c_three, got %+v", sel)
	}

	// 2d. Switch to Grid view and verify Ctrl/Cmd+Click works identically
	wb.BrowserViewMode.Set("grid")
	tester.Frame()
	wb.SelectedRows.Set(map[string]bool{})
	wb.SelectedRow.Set("")
	wb.SelectionAnchor.Set("")
	tester.Frame()
	if err := tester.Click("a_one.txt"); err != nil {
		t.Fatalf("grid click a_one.txt: %v", err)
	}
	tester.Frame()
	tester.HoldModifiers(ui.Cmd)
	if err := tester.Click("d_four.txt"); err != nil {
		t.Fatalf("grid ctrl/cmd-click d_four.txt: %v", err)
	}
	tester.HoldModifiers(0)
	tester.Frame()
	sel = wb.SelectedRows.Peek()
	if !sel[kA] || !sel[kD] || len(sel) != 2 {
		t.Fatalf("expected Grid Ctrl+Click to select a_one and d_four, got %+v", sel)
	}
	wb.BrowserViewMode.Set("list")
	tester.Frame()

	// 3. Open read-only SFX archive and verify mutation controls (Add Files, Preview Edit tab, Hex Edit) are disabled.
	wb.OpenArchivePathAsync(roSFXPath)
	tester.Frame()

	if writable, _, _ := wb.Session.CanMutateInPlace(); writable {
		t.Fatal("expected SFX archive to be read-only")
	}

	// Open Overflow/Tools popover menu and try clicking disabled "Add Files..." and "New Folder..."
	if err := tester.Click("Archive Tools"); err != nil {
		t.Fatalf("click Archive Tools menu button: %v", err)
	}
	tester.Frame()
	_ = tester.Click(i18n.T(i18n.LangEN, "menu.add_files"))
	_ = tester.Click(i18n.T(i18n.LangEN, "menu.new_folder"))
	tester.Frame()
	if pickCalled || wb.NamePromptModal.Peek() || wb.EncryptModal.Peek() {
		t.Fatalf("expected read-only Add Files / New Folder menu items disabled (pick=%v prompt=%v enc=%v)",
			pickCalled, wb.NamePromptModal.Peek(), wb.EncryptModal.Peek())
	}
	tester.Key(0, ui.KeyEscape)
	tester.Frame()

	// Preview notes.md and click disabled "Preview Mode: Edit" -> must NOT switch to PreviewEdit.
	mdEntry, ok := wb.Session.FindEntryByPath("notes.md")
	if !ok {
		t.Fatal("missing notes.md in readonly.zip.sh")
	}
	wb.OpenPreviewForEntry(mdEntry.ID, false)
	tester.Frame()
	_ = tester.Click("Preview Mode: Edit")
	tester.Frame()
	if wb.PreviewKind.Peek() == pvui.PreviewEdit {
		t.Fatal("expected Preview Mode: Edit tab disabled for read-only archive")
	}

	// Switch to Hex view and try clicking disabled "Hex Edit Mode Toggle" -> must stay false.
	binEntry, ok := wb.Session.FindEntryByPath("binary.bin")
	if !ok {
		t.Fatal("missing binary.bin in readonly.zip.sh")
	}
	wb.LoadPreviewHexAsync(binEntry.ID)
	tester.Frame()
	_ = tester.Click("Hex Edit Mode Toggle")
	tester.Frame()
	if wb.PreviewHexEditMode.Peek() {
		t.Fatal("expected Hex Edit Mode Toggle disabled for read-only archive")
	}

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
	if dm := tester.DisposedMemos(); len(dm) > 0 {
		t.Fatalf("unexpected disposed memo accesses: %v", dm)
	}
}

func TestDropPromptDiskPartitionsAndComprehensiveGUIBenchmark(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	// 1. Build writable .zip with folder "sub/" and a read-only SFX archive
	zipPath := filepath.Join(tmp, "work.zip")
	if zf, err := os.Create(zipPath); err != nil {
		t.Fatal(err)
	} else {
		zw := zip.NewWriter(zf)
		w, _ := zw.Create("sub/existing.txt")
		_, _ = w.Write([]byte("initial\n"))
		_ = zw.Close()
		_ = zf.Close()
	}

	roSFXPath := filepath.Join(tmp, "readonly.zip.sh")
	origFile := filepath.Join(tmp, "orig.txt")
	_ = os.WriteFile(origFile, []byte("orig"), 0o644)
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: roSFXPath,
		FormatID:   "zip",
		Inputs:     []string{origFile},
		CreateSFX:  true,
		SFXTarget:  "posix",
	}); err != nil {
		t.Fatalf("pack readonly sfx: %v", err)
	}

	dropFile1 := filepath.Join(tmp, "dropped_add.txt")
	dropFile2 := filepath.Join(tmp, "dropped_pack.txt")
	_ = os.WriteFile(dropFile1, []byte("added-from-drop"), 0o644)
	_ = os.WriteFile(dropFile2, []byte("packed-from-drop"), 0o644)

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	tester := ui.NewTester(wb.RenderRootView, 1360, 840)
	defer tester.Close()
	tester.Frame()

	// 2. Drop file onto open writable archive -> Add to Current Directory ("sub")
	wb.OpenArchivePathAsync(zipPath)
	tester.Frame()
	wb.NavigateToDir("sub")
	tester.Frame()

	wb.HandleDroppedPaths([]string{dropFile1})
	tester.Frame()
	if !wb.DropChoiceModal.Peek() {
		t.Fatal("expected DropChoiceModal when dropping file onto open archive")
	}
	pointerClickText(t, tester, i18n.T(i18n.LangEN, "drop_choice.add_current"))
	tester.Frame()
	if wb.DropChoiceModal.Peek() {
		t.Fatal("expected DropChoiceModal to close after Add to Current Directory")
	}
	if _, ok := wb.Session.FindEntryByPath("sub/dropped_add.txt"); !ok {
		t.Fatal("expected dropped_add.txt added into active folder sub/dropped_add.txt")
	}

	// Drop another file onto open writable archive -> Create New Archive
	wb.HandleDroppedPaths([]string{dropFile2})
	tester.Frame()
	if !wb.DropChoiceModal.Peek() {
		t.Fatal("expected DropChoiceModal on second drop onto open archive")
	}
	pointerClickText(t, tester, i18n.T(i18n.LangEN, "drop_choice.create_new"))
	tester.Frame()
	if wb.DropChoiceModal.Peek() || !wb.PackModal.Peek() || len(wb.PackSources.Peek()) != 1 {
		t.Fatalf("expected Create New Archive to open PackModal with dropped source, drop=%v pack=%v src=%d",
			wb.DropChoiceModal.Peek(), wb.PackModal.Peek(), len(wb.PackSources.Peek()))
	}
	pointerClickText(t, tester, i18n.T(i18n.LangEN, "pack.cancel"))
	tester.Frame()

	// Drop file onto open read-only archive -> Add to Current Directory must be disabled
	wb.OpenArchivePathAsync(roSFXPath)
	tester.Frame()
	wb.HandleDroppedPaths([]string{dropFile1})
	tester.Frame()
	if !wb.DropChoiceModal.Peek() {
		t.Fatal("expected DropChoiceModal when dropping onto read-only archive")
	}
	_ = tester.Click(i18n.T(i18n.LangEN, "drop_choice.add_current"))
	tester.Frame()
	if !wb.DropChoiceModal.Peek() {
		t.Fatal("expected Add to Current Directory button disabled on read-only archive")
	}
	pointerClickText(t, tester, i18n.T(i18n.LangEN, "pack.cancel"))
	tester.Frame()

	// 3. Multi-partition GPT disk image shows ALL discovered partitions in the left directory tree.
	buildFS := func(fmtID string, files map[string]string) []byte {
		var buf bytes.Buffer
		aw, err := vfs.DefaultRegistry.Create(ctx, fmtID, &buf, vfs.WriteOptions{})
		if err != nil {
			t.Fatalf("create %s: %v", fmtID, err)
		}
		for p, c := range files {
			w, wErr := aw.CreateEntry(ctx, vfs.EntryHeader{Path: p, UncompressedSize: int64(len(c)), Mode: 0o644})
			if wErr != nil {
				t.Fatal(wErr)
			}
			_, _ = w.Write([]byte(c))
			_ = w.Close()
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		if rem := len(raw) % 512; rem != 0 {
			raw = append(raw, make([]byte, 512-rem)...)
		}
		return raw
	}
	p1 := buildFS("fat", map[string]string{"EFI/BOOT/boot.nsh": "echo efi"})
	p2 := buildFS("ext4", map[string]string{"etc/os-release": "ID=packvector"})
	const p1LBA = 34
	p1Secs := len(p1) / 512
	p2LBA := p1LBA + p1Secs
	p2Secs := len(p2) / 512
	totalSecs := p2LBA + p2Secs + 4
	disk := make([]byte, totalSecs*512)
	// Protective MBR
	disk[446+4] = 0xEE
	binary.LittleEndian.PutUint32(disk[446+8:], 1)
	binary.LittleEndian.PutUint32(disk[446+12:], uint32(totalSecs-1))
	disk[510], disk[511] = 0x55, 0xAA
	// GPT Header at LBA 1
	copy(disk[512:], "EFI PART")
	binary.LittleEndian.PutUint32(disk[512+8:], 0x00010000)
	binary.LittleEndian.PutUint32(disk[512+12:], 92)
	binary.LittleEndian.PutUint64(disk[512+72:], 2)
	binary.LittleEndian.PutUint32(disk[512+80:], 128)
	binary.LittleEndian.PutUint32(disk[512+84:], 128)
	writeGPTPart := func(idx int, firstLBA, lastLBA uint64, name string) {
		e := disk[1024+idx*128:]
		e[0] = byte(idx + 1)
		e[16] = byte(idx + 10)
		binary.LittleEndian.PutUint64(e[32:], firstLBA)
		binary.LittleEndian.PutUint64(e[40:], lastLBA)
		for ci, r := range []rune(name) {
			if 56+ci*2+1 < 128 {
				binary.LittleEndian.PutUint16(e[56+ci*2:], uint16(r))
			}
		}
	}
	writeGPTPart(0, p1LBA, uint64(p1LBA+p1Secs-1), "EFI System")
	writeGPTPart(1, uint64(p2LBA), uint64(p2LBA+p2Secs-1), "Linux Root")
	copy(disk[p1LBA*512:], p1)
	copy(disk[p2LBA*512:], p2)

	diskPath := filepath.Join(tmp, "multi_gpt.img")
	if err := os.WriteFile(diskPath, disk, 0o644); err != nil {
		t.Fatal(err)
	}
	wb.OpenArchivePathAsync(diskPath)
	tester.Frame()

	nodes := wb.Session.VisibleDirectoryNodes(wb.ExpandedDirs.Peek())
	var treeLabels []string
	for _, n := range nodes {
		if n.Depth == 1 {
			treeLabels = append(treeLabels, n.Path)
			if _, ok := tester.Find("tree-dir:" + n.Path); !ok {
				t.Errorf("expected left directory tree node tree-dir:%q visible", n.Path)
			}
		}
	}
	if len(treeLabels) != 2 {
		t.Fatalf("expected 2 partitions in left directory tree, got %v", treeLabels)
	}

	// 4. Open Comprehensive GUI Benchmark modal and verify all categories and metrics render cleanly.
	wb.OpenBenchModal()
	tester.Frame()
	benchRows := wb.BenchRows.Peek()
	seenCats := map[engine.BenchCategory]int{}
	for _, r := range benchRows {
		seenCats[r.Category]++
	}
	for _, want := range []engine.BenchCategory{
		engine.BenchCatCodec,
		engine.BenchCatContainer,
		engine.BenchCatFilesystem,
		engine.BenchCatSecurity,
		engine.BenchCatSIMD,
	} {
		if seenCats[want] == 0 {
			t.Errorf("expected GUI benchmark rows for category %q", want)
		}
	}
	pointerClickText(t, tester, i18n.T(i18n.LangEN, "modal.bench.cat_codec"))
	tester.Frame()
	if engine.NormalizeBenchCategory(wb.BenchCategory.Peek()) != engine.BenchCatCodec {
		t.Fatalf("expected BenchCategory=codec after clicking Codecs filter")
	}
	pointerClickText(t, tester, i18n.T(i18n.LangEN, "modal.bench.copy_report"))
	tester.Frame()

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
	if dm := tester.DisposedMemos(); len(dm) > 0 {
		t.Fatalf("unexpected disposed memo accesses: %v", dm)
	}
}

func TestPackAndEncryptModalExtendedFormatsStayWithinBounds(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	wb.Language.Set(i18n.LangZHCN)
	wb.PackModal.Set(true)

	tester := ui.NewTester(wb.RenderRootView, 1200, 820)
	defer tester.Close()
	tester.Frame()

	extLabels := []string{
		".deb", ".rpm", ".xar", ".lzh", ".arj", ".cab", ".wim", ".cfb",
		".tar.Z", ".tar.lz", ".iso", ".udf", ".squashfs", ".erofs",
		".ext4", ".fat", ".exfat", ".hfs", ".ntfs",
	}

	assertModalBounds := func(modalLabel, belowLabel string) {
		t.Helper()
		modalRect, ok := tester.Find(modalLabel)
		if !ok {
			t.Fatalf("missing modal %q", modalLabel)
		}
		var maxExtBottom float32
		for _, lbl := range extLabels {
			r, found := tester.Find(lbl)
			if !found {
				t.Errorf("%s: missing extended format button %q", modalLabel, lbl)
				continue
			}
			if r.X < modalRect.X || r.X+r.W > modalRect.X+modalRect.W {
				t.Errorf("%s: format %q overflows horizontally (btn=[%.1f..%.1f] modal=[%.1f..%.1f])",
					modalLabel, lbl, r.X, r.X+r.W, modalRect.X, modalRect.X+modalRect.W)
			}
			if r.Y+r.H > maxExtBottom {
				maxExtBottom = r.Y + r.H
			}
		}
		if belowLabel != "" {
			br, ok := tester.Find(belowLabel)
			if !ok {
				t.Errorf("%s: missing lower control %q", modalLabel, belowLabel)
			} else if maxExtBottom > br.Y+1 {
				t.Errorf("%s: extended formats bottom (%.1f) overlaps %q top (%.1f)",
					modalLabel, maxExtBottom, belowLabel, br.Y)
			}
		}
	}

	assertModalBounds("Create Archive Modal", i18n.T(i18n.LangZHCN, "settings.speed.store"))

	// Click an item that previously overflowed out of the dialog (.ntfs) to verify it is selectable.
	if err := tester.Click(".ntfs"); err != nil {
		t.Fatalf("click .ntfs in PackModal: %v", err)
	}
	tester.Frame()
	if wb.PackPreset.Peek() != "ntfs" {
		t.Fatalf("expected PackPreset=ntfs after clicking .ntfs, got %q", wb.PackPreset.Peek())
	}

	wb.PackModal.Set(false)
	wb.EncryptModal.Set(true)
	tester.Frame()
	assertModalBounds("Encrypt Convert Modal", i18n.T(i18n.LangZHCN, "settings.speed.store"))

	if bad := tester.OwnedWrites(); len(bad) > 0 {
		t.Fatalf("unexpected off-thread signal writes: %v", bad)
	}
}

func TestPackModalEmptyDropZoneVerticallyCentered(t *testing.T) {
	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()

	wb.Language.Set(i18n.LangZHCN)
	wb.PackSources.Set(nil)
	wb.PackModal.Set(true)

	tester := ui.NewTester(wb.RenderRootView, 1200, 820)
	defer tester.Close()
	tester.Frame()

	zoneRect, ok := tester.Find("Pack Source Drop Zone")
	if !ok {
		t.Fatalf("missing Pack Source Drop Zone container")
	}
	hintText := i18n.T(i18n.LangZHCN, "pack.drop_hint")
	hintRect, ok := tester.Find(hintText)
	if !ok {
		t.Fatalf("missing drop hint text %q", hintText)
	}

	// The hint sits just below the 20px icon (+6px gap) inside the 124px box, so its
	// center should be slightly below the box midpoint (not pinned near the top edge).
	zoneMidY := zoneRect.Y + zoneRect.H/2
	hintMidY := hintRect.Y + hintRect.H/2
	if hintMidY < zoneMidY-6 || hintMidY > zoneMidY+28 {
		t.Fatalf("drop hint not vertically centered in drop zone: zone=[Y=%.1f..%.1f mid=%.1f] hint=[Y=%.1f..%.1f mid=%.1f]",
			zoneRect.Y, zoneRect.Y+zoneRect.H, zoneMidY, hintRect.Y, hintRect.Y+hintRect.H, hintMidY)
	}
	// Also ensure horizontal centering inside the drop zone.
	zoneMidX := zoneRect.X + zoneRect.W/2
	hintMidX := hintRect.X + hintRect.W/2
	if hintMidX < zoneMidX-8 || hintMidX > zoneMidX+8 {
		t.Fatalf("drop hint not horizontally centered in drop zone: zoneMidX=%.1f hintMidX=%.1f", zoneMidX, hintMidX)
	}
}

func TestGridViewClickAndDoubleClickEntersFolder(t *testing.T) {
	tmp := t.TempDir()
	zipPath := buildDemoArchive(t, tmp)

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	wb.ToastTTL = 0
	defer wb.Close()
	wb.Language.Set(i18n.LangEN)
	wb.OpenArchivePathAsync(zipPath)
	wb.CurrentDir.Set("")
	wb.BrowserViewMode.Set("grid")

	tester := ui.NewTester(wb.RenderRootView, 1280, 820)
	defer tester.Close()
	tester.Frame()

	// Table column headers must be hidden in Grid view.
	if _, ok := tester.Find("Column Header: raw_size"); ok {
		t.Fatal("table column headers should be hidden in Grid view")
	}

	cardRect, ok := tester.Find("grid-card:docs/")
	if !ok {
		t.Fatal("missing grid-card:docs/ in Grid view")
	}
	center := ui.Point{X: cardRect.X + cardRect.W/2, Y: cardRect.Y + cardRect.H/2}

	// Single-click directly on the thumbnail center must select the card.
	tester.ClickAt(center)
	tester.Frame()
	if !wb.SelectedRows.Peek()["dir:docs"] && !wb.SelectedRows.Peek()["docs/"] && len(wb.SelectedRows.Peek()) == 0 {
		t.Fatalf("expected single-click on grid card center to select docs/, SelectedRows=%v SelectedRow=%q",
			wb.SelectedRows.Peek(), wb.SelectedRow.Peek())
	}

	// Double-click directly on the thumbnail center must enter the folder.
	tester.ClickCount(center, 2)
	tester.Frame()
	if got := wb.CurrentDir.Peek(); got != "docs" {
		t.Fatalf("expected double-click on grid card center to enter docs/, got CurrentDir=%q", got)
	}
}
