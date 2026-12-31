// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"bytes"
	"context"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/i18n"
	pvui "github.com/scriptk1d/packvector/internal/ui"
	"github.com/scriptk1d/packvector/pkg/format/zip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func saveTesterPNG(t *testing.T, tester *ui.Tester, outPath string) {
	t.Helper()
	tester.Frame()
	tester.Frame()
	img := tester.Image()
	if img == nil {
		t.Fatalf("tester.Image() returned nil for %s", outPath)
	}
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create %s: %v", outPath, err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatalf("encode png %s: %v", outPath, err)
	}
}

func buildDemoArchive(t *testing.T, dir string) string {
	t.Helper()
	arcPath := filepath.Join(dir, "packvector-demo-v0.8.2.zip")
	var buf bytes.Buffer
	ctx := context.Background()
	aw, err := (zip.Driver{}).Create(ctx, &buf, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 29, 10, 30, 0, 0, time.UTC)
	entries := []struct {
		path string
		body string
	}{
		{"docs/README.md", "# PackVector Demo Archive\n\nWelcome to PackVector.\n\n## Features\n- Fast multi-core archive browsing and creation\n- Instant file preview and text editing\n- Built-in security audit and recovery tools\n"},
		{"docs/changelog.txt", "v0.8.2\n- Improved archive creation speed\n- Added ARJ self-extracting archive support\n- Refined user interface layout\n"},
		{"src/config.json", "{\n  \"name\": \"packvector-demo\",\n  \"version\": \"0.8.2\",\n  \"compression\": \"balanced\",\n  \"verify\": true\n}\n"},
		{"src/main.py", "def main():\n    print(\"Hello from PackVector!\")\n\nif __name__ == \"__main__\":\n    main()\n"},
		{"assets/notes.csv", "id,category,item,size_kb\n1,docs,README.md,12\n2,src,config.json,4\n3,src,main.py,8\n4,assets,report.bin,256\n"},
		{"assets/report.bin", string(bytes.Repeat([]byte("PACKVECTOR-SAMPLE-DATA-0123456789ABCDEF\n"), 200))},
	}
	for _, e := range entries {
		w, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             e.path,
			UncompressedSize: int64(len(e.body)),
			Mode:             0o644,
			ModTime:          now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arcPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return arcPath
}

func TestCaptureAllScreens(t *testing.T) {
	outDir := os.Getenv("PACKVECTOR_CAPTURE_DIR")
	if outDir == "" {
		t.Skip("set PACKVECTOR_CAPTURE_DIR to capture UI screenshots")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lang := os.Getenv("PACKVECTOR_CAPTURE_LANG")
	if lang == "" {
		lang = i18n.LangEN
	}

	tmpDir := t.TempDir()
	demoArc := buildDemoArchive(t, tmpDir)

	wb := pvui.NewWorkbench("", pvui.ViewBrowser)
	defer wb.Close()
	wb.ToastTTL = 0
	defer wb.Close()
	wb.Language.Set(lang)

	tester := ui.NewTester(wb.RenderRootView, 1280, 820)
	tester.SetDark(true)
	defer tester.Close()

	// 1. Empty home screen
	saveTesterPNG(t, tester, filepath.Join(outDir, "01_home_empty.png"))

	// Open demo archive synchronously for all archive-dependent screens
	wb.OpenArchivePathAsync(demoArc)
	wb.CurrentDir.Set("")

	// 2. Browser List view with archive open + preview pane
	wb.BrowserViewMode.Set("list")
	if rows := wb.Session.QueryRows("docs", ""); len(rows) > 0 {
		wb.CurrentDir.Set("docs")
		wb.SelectedRow.Set(rows[0].Key)
		wb.SelectedRows.Set(map[string]bool{rows[0].Key: true})
		if rows[0].HasEntryID {
			wb.OpenPreviewForEntry(rows[0].ID, false)
			time.Sleep(80 * time.Millisecond)
		}
	}
	saveTesterPNG(t, tester, filepath.Join(outDir, "02_browser_list_preview.png"))

	// 3. Browser Grid view (root folder)
	wb.CurrentDir.Set("")
	wb.BrowserViewMode.Set("grid")
	saveTesterPNG(t, tester, filepath.Join(outDir, "03_browser_grid.png"))
	wb.BrowserViewMode.Set("list")

	// 4. Create Archive modal (default .tar.zst)
	wb.PackPreset.Set("tar.zst")
	wb.PackModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "04_modal_create_archive.png"))

	// 5. Create Archive modal (.7z + AES-256 + SFX expanded)
	wb.PackPreset.Set("7z")
	wb.PackEncryptAES.Set(true)
	wb.PackCreateSFX.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "05_modal_create_archive_7z.png"))
	wb.PackEncryptAES.Set(false)
	wb.PackCreateSFX.Set(false)
	wb.PackModal.Set(false)

	// 6. Encrypt / Convert modal
	wb.EncryptModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "06_modal_encrypt_convert.png"))
	wb.EncryptModal.Set(false)

	// 7. Structure Analytics view
	wb.ApplyWorkspacePreset(pvui.ViewStructure)
	saveTesterPNG(t, tester, filepath.Join(outDir, "07_view_structure.png"))

	// 8. Security Audit view
	wb.ApplyWorkspacePreset(pvui.ViewAudit)
	saveTesterPNG(t, tester, filepath.Join(outDir, "08_view_security_audit.png"))

	// 9. Settings view
	wb.ApplyWorkspacePreset(pvui.ViewSettings)
	saveTesterPNG(t, tester, filepath.Join(outDir, "09_view_settings.png"))

	// Return to Browser for remaining modals
	wb.ApplyWorkspacePreset(pvui.ViewBrowser)

	// 10. Benchmark modal (with sample completed rows)
	wb.BenchRows.Set([]pvui.BenchRow{
		{Category: engine.BenchCatCodec, Label: "Zstd (Level 3)", Detail: "Multi-core streaming codec", PackStr: "612.4 MB/s", ExtractStr: "1480.2 MB/s", RatioStr: "31.2%", RateStr: "612.4 MB/s", AllocStr: "128 KB", ElapsedStr: "13.1 ms"},
		{Category: engine.BenchCatCodec, Label: "LZ4", Detail: "High-speed frame codec", PackStr: "1240.0 MB/s", ExtractStr: "2840.0 MB/s", RatioStr: "48.5%", RateStr: "2840.0 MB/s", AllocStr: "32 KB", ElapsedStr: "2.8 ms"},
		{Category: engine.BenchCatContainer, Label: "TAR + Zstd", Detail: "Archive container roundtrip", PackStr: "520.8 MB/s", ExtractStr: "980.4 MB/s", RatioStr: "31.5%", RateStr: "520.8 MB/s", AllocStr: "256 KB", ElapsedStr: "15.4 ms"},
		{Category: engine.BenchCatFilesystem, Label: "SquashFS", Detail: "Read-only compressed image", PackStr: "318.2 MB/s", ExtractStr: "745.1 MB/s", RatioStr: "33.8%", RateStr: "318.2 MB/s", AllocStr: "512 KB", ElapsedStr: "25.1 ms"},
	})
	wb.BenchModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "10_modal_benchmark.png"))
	wb.BenchModal.Set(false)

	// 11. Salvage modal
	wb.SalvageModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "11_modal_salvage.png"))
	wb.SalvageModal.Set(false)

	// 12. Recovery modal
	wb.RecoveryModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "12_modal_recovery.png"))
	wb.RecoveryModal.Set(false)

	// 13. Archive Info & Comment modal
	wb.OpenArchiveInfoModal()
	saveTesterPNG(t, tester, filepath.Join(outDir, "13_modal_archive_info.png"))
	wb.InfoModal.Set(false)

	// 14. Drop Choice modal
	wb.DropChoicePaths.Set([]string{"/tmp/report.pdf", "/tmp/photos"})
	wb.DropChoiceCanOpen.Set(false)
	wb.DropChoiceModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "14_modal_drop_choice.png"))
	wb.DropChoiceModal.Set(false)

	// 15. Search modal
	wb.SearchModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "15_modal_search.png"))
	wb.SearchModal.Set(false)

	// 16. About modal
	wb.AboutModal.Set(true)
	saveTesterPNG(t, tester, filepath.Join(outDir, "16_modal_about.png"))
	wb.AboutModal.Set(false)
}
