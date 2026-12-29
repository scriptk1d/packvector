// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform_test

import (
	"bytes"
	"encoding/xml"
	"image/png"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/assets"
	"github.com/scriptk1d/packvector/internal/platform"
)

func assertValidStrictXML(t *testing.T, label, xmlDoc string) {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(xmlDoc))
	dec.Strict = true
	depth := 0
	seenElem := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("%s failed strict encoding/xml parse: %v\n--- XML ---\n%s", label, err, xmlDoc)
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
			seenElem = true
		case xml.EndElement:
			depth--
		}
	}
	if !seenElem || depth != 0 {
		t.Fatalf("%s invalid element structure (seenElem=%v, depth=%d)", label, seenElem, depth)
	}
}

func TestEmbeddedAppIconsValidAcrossAllFormats(t *testing.T) {
	img256, err := png.Decode(bytes.NewReader(assets.IconPNG256()))
	if err != nil {
		t.Fatalf("decode IconPNG256: %v", err)
	}
	if b := img256.Bounds(); b.Dx() != 256 || b.Dy() != 256 {
		t.Fatalf("expected 256x256 PNG, got %dx%d", b.Dx(), b.Dy())
	}

	img64, err := png.Decode(bytes.NewReader(assets.IconPNG64()))
	if err != nil {
		t.Fatalf("decode IconPNG64: %v", err)
	}
	if b := img64.Bounds(); b.Dx() != 64 || b.Dy() != 64 {
		t.Fatalf("expected 64x64 PNG, got %dx%d", b.Dx(), b.Dy())
	}

	svg := assets.IconSVG()
	if !bytes.Contains(svg, []byte("<svg")) || !bytes.Contains(svg, []byte("</svg>")) {
		t.Fatal("invalid embedded SVG")
	}

	ico := assets.IconICO()
	if len(ico) < 22 || ico[0] != 0 || ico[1] != 0 || ico[2] != 1 || ico[3] != 0 {
		t.Fatalf("invalid Windows ICO header (len=%d)", len(ico))
	}

	icns := assets.IconICNS()
	if len(icns) < 16 || string(icns[:4]) != "icns" {
		t.Fatalf("invalid Apple ICNS header (len=%d)", len(icns))
	}
}

func TestMacWorkflowAndThunarXMLParseCleanlyWithSpecialChars(t *testing.T) {
	execPaths := []string{
		"/Applications/PackVector.app/Contents/MacOS/packvector",
		`/Users/Alice & Bob/Apps <"Pack'Vector">/packvector`,
	}

	for _, execPath := range execPaths {
		specs := platform.BuildMacWorkflowSpecs(execPath)
		if len(specs) != 5 {
			t.Fatalf("expected 5 macOS Finder Quick Action workflows, got %d", len(specs))
		}

		wantBundles := map[string]string{
			"PackVector - Extract Here.workflow":      `--hud "$f"`,
			"PackVector - Extract To Folder.workflow": `--extract-to "$f"`,
			"PackVector - Open Archive.workflow":      `"$1"`,
			"PackVector - Compress.workflow":          `--pack-dialog "$@"`,
			"PackVector - Security Audit.workflow":    `--view=audit "$f"`,
		}
		for _, sp := range specs {
			wantSub, ok := wantBundles[sp.BundleName]
			if !ok {
				t.Errorf("unexpected macOS workflow bundle %q", sp.BundleName)
			} else if !strings.Contains(sp.ShellCmd, wantSub) {
				t.Errorf("workflow %q command %q missing %q", sp.BundleName, sp.ShellCmd, wantSub)
			}
			delete(wantBundles, sp.BundleName)

			plistXML := platform.BuildMacServiceInfoPlist(sp.MenuTitle)
			assertValidStrictXML(t, sp.BundleName+"/Info.plist", plistXML)

			wflowXML := platform.BuildMacDocumentWflow(sp.ShellCmd)
			assertValidStrictXML(t, sp.BundleName+"/document.wflow", wflowXML)
		}
		if len(wantBundles) != 0 {
			t.Fatalf("missing expected macOS workflows: %v", wantBundles)
		}

		// Also verify Info.plist escaping when MenuTitle itself contains all 5 XML entities.
		trickyPlist := platform.BuildMacServiceInfoPlist(`PackVector: Extract & Inspect <"Archive's">`)
		assertValidStrictXML(t, "tricky Info.plist", trickyPlist)

		// Verify Thunar uca.xml block wrapped in <actions>...</actions> parses strictly to io.EOF.
		ucaDoc := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n" +
			platform.BuildThunarUCABlock(execPath) + "\n</actions>\n"
		assertValidStrictXML(t, "Thunar uca.xml ("+execPath+")", ucaDoc)
	}
}

func TestArchiveExtensionsAndMIMECoverage(t *testing.T) {
	exts := platform.SupportedArchiveExtensions()
	requiredExts := []string{
		"zip", "7z", "rar", "tar", "zst", "tzst", "gz", "tgz", "xz", "txz",
		"lzma", "tlz", "bz2", "tbz2", "lz4", "br", "s2", "z",
		"iso", "udf", "hfs", "dmg", "vhd", "vhdx", "qcow2", "vmdk",
		"cab", "msi", "xar", "pkg", "squashfs", "sqfs", "appimage", "erofs",
		"deb", "rpm", "cpio", "ar", "lzh", "lha", "arj", "jar", "apk", "001",
	}
	for _, want := range requiredExts {
		if !slices.Contains(exts, want) {
			t.Errorf("SupportedArchiveExtensions missing %q", want)
		}
	}

	desktop := platform.FreedesktopEntry("/usr/bin/packvector")
	requiredMIMEs := []string{
		"application/x-cd-image",
		"application/x-udf-image",
		"application/x-apple-diskimage",
		"application/x-hfs",
		"application/x-vhd-disk",
		"application/x-vhdx-disk",
		"application/x-qemu-disk",
		"application/x-vmdk-disk",
		"application/vnd.ms-cab-compressed",
		"application/x-msi",
		"application/x-xar",
		"application/vnd.squashfs",
		"application/x-erofs",
		"application/x-lha",
		"application/x-arj",
		"application/x-lzma",
		"application/x-brotli",
		"application/java-archive",
		"application/vnd.android.package-archive",
	}
	for _, mime := range requiredMIMEs {
		if !strings.Contains(desktop, mime+";") {
			t.Errorf("FreedesktopEntry missing MIME type %q", mime)
		}
	}
}
