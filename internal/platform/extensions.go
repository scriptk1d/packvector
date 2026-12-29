// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Win11SparsePackageConfig defines identity and COM CLSIDs for the Windows 11 Explorer
// Modern Context Menu Sparse Package (IExplorerCommand + AllowExternalContent).
type Win11SparsePackageConfig struct {
	PackageName      string
	Publisher        string
	DisplayName      string
	PublisherDisplay string
	Version          string
	ExecPath         string
	ComDllRelPath    string
	CLSIDTopMenu     string
	CLSIDExtractHere string
	CLSIDExtractTo   string
	CLSIDCompress    string
	CLSIDAudit       string
}

// DefaultWin11SparsePackageConfig returns ready-to-deploy deterministic package identity values.
func DefaultWin11SparsePackageConfig(execPath string) Win11SparsePackageConfig {
	return Win11SparsePackageConfig{
		PackageName:      "PackVector.ShellExtensions",
		Publisher:        "CN=PackVector",
		DisplayName:      "PackVector Archiver",
		PublisherDisplay: "PackVector Contributors",
		Version:          "1.0.0.0",
		ExecPath:         ResolveExecutablePath(execPath),
		ComDllRelPath:    "PackVectorShellExt.dll",
		CLSIDTopMenu:     "7E9A1D01-4C5E-4B18-8E11-A72E440B1001",
		CLSIDExtractHere: "7E9A1D02-4C5E-4B18-8E11-A72E440B1002",
		CLSIDExtractTo:   "7E9A1D03-4C5E-4B18-8E11-A72E440B1003",
		CLSIDCompress:    "7E9A1D04-4C5E-4B18-8E11-A72E440B1004",
		CLSIDAudit:       "7E9A1D05-4C5E-4B18-8E11-A72E440B1005",
	}
}

// BuildWin11SparseManifest renders a Windows 11 MSIX Sparse Package AppxManifest.xml binding
// desktop4:FileExplorerContextMenus (IExplorerCommand COM verbs) onto modern Explorer context menus.
func BuildWin11SparseManifest(cfg Win11SparsePackageConfig) string {
	var extItems strings.Builder
	extItems.WriteString("            <desktop5:ItemType Type=\"*\">\n")
	extItems.WriteString(fmt.Sprintf("              <desktop5:Verb Id=\"PackVectorMenu\" Clsid=\"%s\" />\n", escapeXML(cfg.CLSIDTopMenu)))
	extItems.WriteString("            </desktop5:ItemType>\n")
	extItems.WriteString("            <desktop5:ItemType Type=\"Directory\">\n")
	extItems.WriteString(fmt.Sprintf("              <desktop5:Verb Id=\"PackVectorDirMenu\" Clsid=\"%s\" />\n", escapeXML(cfg.CLSIDCompress)))
	extItems.WriteString("            </desktop5:ItemType>\n")
	extItems.WriteString("            <desktop5:ItemType Type=\"Directory\\Background\">\n")
	extItems.WriteString(fmt.Sprintf("              <desktop5:Verb Id=\"PackVectorDirBg\" Clsid=\"%s\" />\n", escapeXML(cfg.CLSIDCompress)))
	extItems.WriteString("            </desktop5:ItemType>\n")
	for _, ext := range supportedArchiveExtensions {
		extItems.WriteString(fmt.Sprintf("            <desktop5:ItemType Type=\".%s\">\n", escapeXML(ext)))
		extItems.WriteString(fmt.Sprintf("              <desktop5:Verb Id=\"PackVector_%s\" Clsid=\"%s\" />\n", escapeXML(ext), escapeXML(cfg.CLSIDTopMenu)))
		extItems.WriteString("            </desktop5:ItemType>\n")
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<Package
  xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
  xmlns:desktop4="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4"
  xmlns:desktop5="http://schemas.microsoft.com/appx/manifest/desktop/windows10/5"
  xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
  IgnorableNamespaces="uap uap10 desktop4 desktop5 com rescap">
  <Identity Name="%s" Publisher="%s" Version="%s" ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>%s</DisplayName>
    <PublisherDisplayName>%s</PublisherDisplayName>
    <Logo>packvector.png</Logo>
    <uap10:AllowExternalContent>true</uap10:AllowExternalContent>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.26100.0" />
  </Dependencies>
  <Capabilities>
    <rescap:Capability Name="runFullTrust" />
    <rescap:Capability Name="unvirtualizedResources" />
  </Capabilities>
  <Applications>
    <Application Id="PackVectorApp" Executable="%s" uap10:TrustLevel="mediumIL" uap10:RuntimeBehavior="packagedClassicApp">
      <uap:VisualElements DisplayName="%s" Description="High-Speed GPU Archive Inspector and Security Workbench" Square150x150Logo="packvector.png" Square44x44Logo="packvector.png" BackgroundColor="transparent" />
      <Extensions>
        <desktop4:Extension Category="windows.fileExplorerContextMenus">
          <desktop4:FileExplorerContextMenus>
%s          </desktop4:FileExplorerContextMenus>
        </desktop4:Extension>
        <com:Extension Category="windows.comServer">
          <com:ComServer>
            <com:SurrogateServer DisplayName="PackVector Explorer IExplorerCommand Host">
              <com:Class Id="%s" Path="%s" ThreadingModel="STA" />
              <com:Class Id="%s" Path="%s" ThreadingModel="STA" />
              <com:Class Id="%s" Path="%s" ThreadingModel="STA" />
              <com:Class Id="%s" Path="%s" ThreadingModel="STA" />
              <com:Class Id="%s" Path="%s" ThreadingModel="STA" />
            </com:SurrogateServer>
          </com:ComServer>
        </com:Extension>
      </Extensions>
    </Application>
  </Applications>
</Package>
`,
		escapeXML(cfg.PackageName), escapeXML(cfg.Publisher), escapeXML(cfg.Version),
		escapeXML(cfg.DisplayName), escapeXML(cfg.PublisherDisplay),
		escapeXML(filepath.Base(cfg.ExecPath)), escapeXML(cfg.DisplayName),
		extItems.String(),
		escapeXML(cfg.CLSIDTopMenu), escapeXML(cfg.ComDllRelPath),
		escapeXML(cfg.CLSIDExtractHere), escapeXML(cfg.ComDllRelPath),
		escapeXML(cfg.CLSIDExtractTo), escapeXML(cfg.ComDllRelPath),
		escapeXML(cfg.CLSIDCompress), escapeXML(cfg.ComDllRelPath),
		escapeXML(cfg.CLSIDAudit), escapeXML(cfg.ComDllRelPath),
	)
}

// BuildWin11SparseInstallPowerShell emits an elevated-free PowerShell registration script for Windows 11.
func BuildWin11SparseInstallPowerShell(cfg Win11SparsePackageConfig) string {
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$ExtDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ExeDir = Split-Path -Parent '%s'
if (-not (Test-Path $ExeDir)) { $ExeDir = $ExtDir }
Add-AppxPackage -Path (Join-Path $ExtDir 'AppxManifest.xml') -ExternalLocation $ExeDir
Write-Host "Registered Windows 11 Sparse Package '%s' using ExternalLocation '$ExeDir'."
`, cfg.ExecPath, cfg.PackageName)
}

// BuildMacFinderSyncInfoPlist renders a valid NSExtension Info.plist for com.apple.FinderSync.
func BuildMacFinderSyncInfoPlist(bundleID, hostBundleID string) string {
	if bundleID == "" {
		bundleID = "dev.packvector.app.findersync"
	}
	if hostBundleID == "" {
		hostBundleID = "dev.packvector.app"
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleIdentifier</key>
	<string>%s</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>PackVectorFinderSync</string>
	<key>CFBundlePackageType</key>
	<string>XPC!</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>NSExtension</key>
	<dict>
		<key>NSExtensionAttributes</key>
		<dict>
			<key>HostBundleIdentifier</key>
			<string>%s</string>
		</dict>
		<key>NSExtensionPointIdentifier</key>
		<string>com.apple.FinderSync</string>
		<key>NSExtensionPrincipalClass</key>
		<string>$(PRODUCT_MODULE_NAME).FinderSync</string>
	</dict>
</dict>
</plist>
`, escapeXML(bundleID), escapeXML(hostBundleID))
}

// BuildMacFinderSyncSwift generates Swift source for a macOS FinderSync extension delegating
// right-click context actions and toolbar menus to the host PackVector CLI/GUI binary.
func BuildMacFinderSyncSwift(execPath string) string {
	cleanExec := strings.ReplaceAll(ResolveExecutablePath(execPath), `"`, `\"`)
	return fmt.Sprintf(`import Cocoa
import FinderSync

final class FinderSync: FIFinderSync {
    private let hostExec = "%s"

    override init() {
        super.init()
        FIFinderSyncController.default().directoryURLs = [URL(fileURLWithPath: "/")]
    }

    override func menu(for menuKind: FIMenuKind) -> NSMenu {
        let menu = NSMenu(title: "PackVector")
        let sub = NSMenu(title: "PackVector")
        let openItem = NSMenuItem(title: "Open in PackVector", action: #selector(openAction(_:)), keyEquivalent: "")
        let hudItem = NSMenuItem(title: "Extract Here (Quick HUD)", action: #selector(extractHereAction(_:)), keyEquivalent: "")
        let packItem = NSMenuItem(title: "Compress with PackVector...", action: #selector(compressAction(_:)), keyEquivalent: "")
        let auditItem = NSMenuItem(title: "YAML Security Audit", action: #selector(auditAction(_:)), keyEquivalent: "")
        for item in [openItem, hudItem, packItem, auditItem] {
            item.target = self
            sub.addItem(item)
        }
        let parent = NSMenuItem(title: "PackVector", action: nil, keyEquivalent: "")
        menu.setSubmenu(sub, for: parent)
        menu.addItem(parent)
        return menu
    }

    private func selectedPaths() -> [String] {
        return FIFinderSyncController.default().selectedItemURLs()?.map { $0.path } ?? []
    }

    private func spawnHost(args: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: hostExec)
        p.arguments = args
        try? p.run()
    }

    @objc private func openAction(_ sender: AnyObject?) {
        if let first = selectedPaths().first { spawnHost(args: [first]) }
    }
    @objc private func extractHereAction(_ sender: AnyObject?) {
        for p in selectedPaths() { spawnHost(args: ["--hud", p]) }
    }
    @objc private func compressAction(_ sender: AnyObject?) {
        let paths = selectedPaths()
        if !paths.isEmpty { spawnHost(args: ["--pack-dialog"] + paths) }
    }
    @objc private func auditAction(_ sender: AnyObject?) {
        if let first = selectedPaths().first { spawnHost(args: ["--view=audit", first]) }
    }
}
`, cleanExec)
}

// BuildMacQuickLookInfoPlist generates the NSExtension Info.plist for com.apple.quicklook.preview.
func BuildMacQuickLookInfoPlist(bundleID string) string {
	if bundleID == "" {
		bundleID = "dev.packvector.app.quicklook"
	}
	utis := []string{
		"public.zip-archive",
		"public.archive",
		"org.gnu.gnu-zip-archive",
		"org.gnu.gnu-tar-archive",
		"public.tar-archive",
		"org.7-zip.7-zip-archive",
		"com.rarlab.rar-archive",
		"com.apple.disk-image",
		"com.microsoft.cab-archive",
		"org.tukaani.xz-archive",
	}
	var utiXML strings.Builder
	for _, u := range utis {
		utiXML.WriteString(fmt.Sprintf("\t\t\t\t<string>%s</string>\n", escapeXML(u)))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleIdentifier</key>
	<string>%s</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>PackVectorQuickLook</string>
	<key>CFBundlePackageType</key>
	<string>XPC!</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>NSExtension</key>
	<dict>
		<key>NSExtensionAttributes</key>
		<dict>
			<key>QLIsDataBasedPreview</key>
			<true/>
			<key>QLSupportedContentTypes</key>
			<array>
%s			</array>
		</dict>
		<key>NSExtensionPointIdentifier</key>
		<string>com.apple.quicklook.preview</string>
		<key>NSExtensionPrincipalClass</key>
		<string>$(PRODUCT_MODULE_NAME).PreviewProvider</string>
	</dict>
</dict>
</plist>
`, escapeXML(bundleID), utiXML.String())
}

// BuildMacQuickLookSwift renders a native QuickLook QLPreviewProvider Swift module that displays
// archive entry tables, compression ratios, and security indicators in Finder Spacebar Preview.
func BuildMacQuickLookSwift(execPath string) string {
	cleanExec := strings.ReplaceAll(ResolveExecutablePath(execPath), `"`, `\"`)
	return fmt.Sprintf(`import Quartz
import Foundation
import UniformTypeIdentifiers

final class PreviewProvider: QLPreviewProvider, QLPreviewingController {
    private let hostExec = "%s"

    func providePreview(for request: QLFilePreviewRequest) async throws -> QLPreviewReply {
        let p = Process()
        let outPipe = Pipe()
        p.executableURL = URL(fileURLWithPath: hostExec)
        p.arguments = ["l", "--json", request.fileURL.path]
        p.standardOutput = outPipe
        try p.run()
        p.waitUntilExit()
        let raw = outPipe.fileHandleForReading.readDataToEndOfFile()
        let text = String(data: raw, encoding: .utf8) ?? "{}"
        let html = "<!doctype html><html><body style='font-family:monospace;padding:12px;'><h3>" +
            request.fileURL.lastPathComponent + "</h3><pre>" + text + "</pre></body></html>"
        return QLPreviewReply(dataOfContentType: .html, contentSize: CGSize(width: 720, height: 520)) { _ in
            return Data(html.utf8)
        }
    }
}
`, cleanExec)
}

// ExportNativeShellExtensions writes the Windows 11 Sparse Package (IExplorerCommand) and macOS
// FinderSync + QuickLook extension bundles/manifests cleanly into outDir.
func ExportNativeShellExtensions(outDir, execPath string) ([]string, error) {
	cfg := DefaultWin11SparsePackageConfig(execPath)
	files := map[string]string{
		filepath.Join(outDir, "win11-sparse", "AppxManifest.xml"):         BuildWin11SparseManifest(cfg),
		filepath.Join(outDir, "win11-sparse", "Install-Win11-Sparse.ps1"): BuildWin11SparseInstallPowerShell(cfg),
		filepath.Join(outDir, "macos-findersync", "Info.plist"):           BuildMacFinderSyncInfoPlist("", ""),
		filepath.Join(outDir, "macos-findersync", "FinderSync.swift"):     BuildMacFinderSyncSwift(execPath),
		filepath.Join(outDir, "macos-quicklook", "Info.plist"):            BuildMacQuickLookInfoPlist(""),
		filepath.Join(outDir, "macos-quicklook", "PreviewProvider.swift"): BuildMacQuickLookSwift(execPath),
	}
	var written []string
	for p, content := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return nil, err
		}
		written = append(written, p)
	}
	return written, nil
}
