// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui_test

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/ui"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func buildRichDocsZip(t *testing.T, zipPath string) {
	t.Helper()
	var outer bytes.Buffer
	zw := zip.NewWriter(&outer)

	writeMember := func(name string, payload []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Build a minimal DOCX package
	var docxBuf bytes.Buffer
	dz := zip.NewWriter(&docxBuf)
	dw, _ := dz.Create("word/document.xml")
	_, _ = dw.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Architecture Brief</w:t></w:r></w:p>
    <w:p><w:r><w:t>Zero-temp-file inspection works directly from stream bytes.</w:t></w:r></w:p>
    <w:tbl><w:tr><w:tc><w:p><w:r><w:t>Codec</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Status</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
  </w:body>
</w:document>`))
	_ = dz.Close()
	writeMember("docs/spec.docx", docxBuf.Bytes())

	// 2. Build a minimal XLSX workbook
	var xlsxBuf bytes.Buffer
	xz := zip.NewWriter(&xlsxBuf)
	ss, _ := xz.Create("xl/sharedStrings.xml")
	_, _ = ss.Write([]byte(`<?xml version="1.0"?><sst><si><t>Metric</t></si><si><t>Throughput</t></si></sst>`))
	sh1, _ := xz.Create("xl/worksheets/sheet1.xml")
	_, _ = sh1.Write([]byte(`<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>LZMA2</t></is></c><c r="B2"><v>420</v></c></row></sheetData></worksheet>`))
	_ = xz.Close()
	writeMember("sheets/benchmarks.xlsx", xlsxBuf.Bytes())

	// 3. Build a minimal PPTX deck
	var pptxBuf bytes.Buffer
	pz := zip.NewWriter(&pptxBuf)
	s1, _ := pz.Create("ppt/slides/slide1.xml")
	_, _ = s1.Write([]byte(`<?xml version="1.0"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Release Overview</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>`))
	_ = pz.Close()
	writeMember("slides/deck.pptx", pptxBuf.Bytes())

	// 4. Build a PDF containing a FlateDecode compressed text stream
	var zStream bytes.Buffer
	zlw := zlib.NewWriter(&zStream)
	_, _ = zlw.Write([]byte("BT /F1 12 Tf 72 720 Td (Quarterly Parity Milestone) Tj ET"))
	_ = zlw.Close()
	var pdfBuf bytes.Buffer
	pdfBuf.WriteString("%PDF-1.7\n")
	pdfBuf.WriteString("1 0 obj << /Type /Catalog >> endobj\n")
	pdfBuf.WriteString("2 0 obj << /Type /Page >> endobj\n")
	pdfBuf.WriteString("3 0 obj << /Title (Engineering Digest) /Author (PackVector) >> endobj\n")
	fmt.Fprintf(&pdfBuf, "4 0 obj << /Length %d /Filter /FlateDecode >>\nstream\n", zStream.Len())
	pdfBuf.Write(zStream.Bytes())
	pdfBuf.WriteString("\nendstream\nendobj\n%%EOF\n")
	writeMember("reports/digest.pdf", pdfBuf.Bytes())

	// 5. SVG vector asset
	writeMember("assets/logo.svg", []byte(`<svg width="128" height="64" viewBox="0 0 128 64"><rect x="0" y="0" width="128" height="64"/><path d="M0 0 L64 64"/></svg>`))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, outer.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMultiTabLifecycleAndDualPane(t *testing.T) {
	tmp := t.TempDir()
	zipA := filepath.Join(tmp, "alpha.zip")
	zipB := filepath.Join(tmp, "beta.zip")
	buildDragSampleZip(t, zipA)
	buildRichDocsZip(t, zipB)

	wb := ui.NewWorkbench("", ui.ViewBrowser)
	defer wb.Close()

	if wb.TabCount() != 1 {
		t.Fatalf("expected 1 initial tab, got %d", wb.TabCount())
	}

	// Open first archive in initial empty tab
	wb.OpenArchiveInNewTab(zipA)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && wb.Session.ActiveDiskPath() != zipA {
		time.Sleep(15 * time.Millisecond)
	}
	if wb.Session.ActiveDiskPath() != zipA || wb.TabCount() != 1 {
		t.Fatalf("expected active tab to reuse empty slot for %s (tabs=%d, path=%s)", zipA, wb.TabCount(), wb.Session.ActiveDiskPath())
	}

	wb.NavigateToDir("sub")
	wb.FilterQuery.Set("beta")

	// Open second archive in a brand new tab
	wb.OpenArchiveInNewTab(zipB)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && wb.Session.ActiveDiskPath() != zipB {
		time.Sleep(15 * time.Millisecond)
	}
	if wb.TabCount() != 2 || wb.ActiveTabIndex.Peek() != 1 || wb.Session.ActiveDiskPath() != zipB {
		t.Fatalf("expected 2 tabs with tab 1 active on %s, got count=%d idx=%d path=%s", zipB, wb.TabCount(), wb.ActiveTabIndex.Peek(), wb.Session.ActiveDiskPath())
	}

	// Opening zipA again focuses Tab 0 without creating Tab 2, preserving Tab 0 nav state.
	wb.OpenArchiveInNewTab(zipA)
	if wb.TabCount() != 2 || wb.ActiveTabIndex.Peek() != 0 {
		t.Fatalf("expected dedup switch to Tab 0, got count=%d idx=%d", wb.TabCount(), wb.ActiveTabIndex.Peek())
	}
	if wb.CurrentDir.Peek() != "sub" || wb.FilterQuery.Peek() != "beta" {
		t.Fatalf("expected preserved Tab 0 dir='sub' filter='beta', got dir=%q filter=%q", wb.CurrentDir.Peek(), wb.FilterQuery.Peek())
	}

	// Verify Grid/List & Dual Pane state transitions
	wb.ToggleBrowserViewMode()
	if wb.BrowserViewMode.Peek() != "grid" {
		t.Fatalf("expected grid mode, got %q", wb.BrowserViewMode.Peek())
	}
	wb.ToggleDualPane()
	if !wb.DualPaneEnabled.Peek() || wb.SecondaryTabIndex.Peek() != 1 {
		t.Fatalf("expected dual pane enabled pointing at Tab 1, got enabled=%v sec=%d", wb.DualPaneEnabled.Peek(), wb.SecondaryTabIndex.Peek())
	}

	wb.CloseTab(1)
	if wb.TabCount() != 1 {
		t.Fatalf("expected 1 tab after CloseTab(1), got %d", wb.TabCount())
	}
}

func TestRichDocumentAndSVGPreviewsInWorkbench(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "docs.zip")
	buildRichDocsZip(t, zipPath)

	wb := ui.NewWorkbench("", ui.ViewBrowser)
	defer wb.Close()

	if err := wb.Session.OpenRootFile(t.Context(), zipPath, nil); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		entryPath string
		wantKind  ui.PreviewKind
		wantSub   string
	}{
		{"docs/spec.docx", ui.PreviewMarkdown, "Architecture Brief"},
		{"sheets/benchmarks.xlsx", ui.PreviewMarkdown, "LZMA2"},
		{"slides/deck.pptx", ui.PreviewMarkdown, "Release Overview"},
		{"reports/digest.pdf", ui.PreviewMarkdown, "Quarterly Parity Milestone"},
	}

	for _, tc := range cases {
		ent, ok := wb.Session.FindEntryByPath(tc.entryPath)
		if !ok {
			t.Fatalf("missing archive entry %s", tc.entryPath)
		}
		wb.LoadPreviewAsync(ent.ID)
		if wb.PreviewKind.Peek() != tc.wantKind {
			t.Fatalf("%s: expected preview kind %q, got %q", tc.entryPath, tc.wantKind, wb.PreviewKind.Peek())
		}
		if !strings.Contains(wb.PreviewText.Peek(), tc.wantSub) {
			t.Fatalf("%s: expected %q inside preview text:\n%s", tc.entryPath, tc.wantSub, wb.PreviewText.Peek())
		}
	}

	svgEnt, ok := wb.Session.FindEntryByPath("assets/logo.svg")
	if !ok {
		t.Fatal("missing assets/logo.svg")
	}
	wb.LoadPreviewAsync(svgEnt.ID)
	if wb.PreviewKind.Peek() != ui.PreviewCode && wb.PreviewKind.Peek() != ui.PreviewImage {
		t.Fatalf("logo.svg: expected PreviewCode or PreviewImage, got %q", wb.PreviewKind.Peek())
	}
	if wb.PreviewKind.Peek() == ui.PreviewCode && !strings.Contains(wb.PreviewTitle.Peek(), "128x64") {
		t.Fatalf("expected SVG metadata dimensions in title, got %q", wb.PreviewTitle.Peek())
	}
}

func TestStep7LocalizationKeysPresentAcrossAllLocales(t *testing.T) {
	keys := []string{
		"tabs.empty", "tabs.new", "dual_pane.toggle", "browser.mode.grid",
		"preview.wrap_on", "preview.wrap_off", "settings.shell_extensions_btn",
		"toast.no_matches", "toast.no_active_archive",
	}
	langs := []string{i18n.LangEN, i18n.LangZHCN, i18n.LangZHTW, i18n.LangJA}
	for _, lang := range langs {
		for _, k := range keys {
			val := i18n.T(lang, k)
			if val == "" || val == k {
				t.Fatalf("locale %q missing translation for %q (got %q)", lang, k, val)
			}
		}
	}
}

func TestRecentAndPinnedArchivesStateAndSorting(t *testing.T) {
	wb := ui.NewWorkbench("", ui.ViewBrowser)
	defer wb.Close()

	wb.RecordRecentArchive("/tmp/alpha.zip", "zip", 1024)
	wb.RecordRecentArchive("/tmp/beta.7z", "7z", 2048)
	wb.TogglePinRecentArchive("/tmp/alpha.zip")

	got := wb.RecentArchives.Peek()
	if len(got) != 2 || got[0].Path != filepath.Clean("/tmp/alpha.zip") || !got[0].Pinned {
		t.Fatalf("expected pinned alpha.zip sorted first, got %+v", got)
	}
	wb.RemoveRecentArchive("/tmp/beta.7z")
	got = wb.RecentArchives.Peek()
	if len(got) != 1 || got[0].Path != filepath.Clean("/tmp/alpha.zip") {
		t.Fatalf("expected alpha.zip remaining after removal, got %+v", got)
	}
	wb.ClearRecentArchives()
	if len(wb.RecentArchives.Peek()) != 0 {
		t.Fatalf("expected cleared recent list")
	}
}
