// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform

import (
	"fmt"
	"strings"
)

// supportedArchiveExtensions enumerates all archive, compressed-stream, package,
// and disk-image extensions (without leading dot) handled by PackVector.
var supportedArchiveExtensions = []string{
	"zip", "7z", "rar", "tar",
	"zst", "tzst", "gz", "tgz", "xz", "txz", "lz", "lzma", "tlz",
	"bz2", "tbz2", "lz4", "br", "s2", "z",
	"iso", "udf", "hfs", "dmg",
	"vhd", "vhdx", "qcow2", "vmdk",
	"cab", "msi", "xar", "pkg",
	"squashfs", "sqfs", "appimage", "erofs",
	"deb", "rpm", "cpio", "ar",
	"lzh", "lha", "arj",
	"jar", "apk", "001",
}

var supportedMIMETypes = []string{
	"application/zip",
	"application/x-zip-compressed",
	"application/java-archive",
	"application/x-java-archive",
	"application/vnd.android.package-archive",
	"application/x-tar",
	"application/x-compressed-tar",
	"application/x-zstd-compressed-tar",
	"application/x-xz-compressed-tar",
	"application/x-lzip-compressed-tar",
	"application/x-lzma-compressed-tar",
	"application/x-bzip-compressed-tar",
	"application/x-lz4-compressed-tar",
	"application/x-7z-compressed",
	"application/vnd.rar",
	"application/x-rar-compressed",
	"application/zstd",
	"application/gzip",
	"application/x-xz",
	"application/x-lzip",
	"application/x-lzma",
	"application/x-bzip2",
	"application/x-lz4",
	"application/x-brotli",
	"application/x-compress",
	"application/x-cpio",
	"application/x-archive",
	"application/vnd.debian.binary-package",
	"application/x-rpm",
	"application/x-cd-image",
	"application/x-iso9660-image",
	"application/vnd.efi.iso",
	"application/x-udf-image",
	"application/x-apple-diskimage",
	"application/x-hfs",
	"application/x-raw-disk-image",
	"application/x-vhd-disk",
	"application/x-vhdx-disk",
	"application/x-virtualbox-vhd",
	"application/x-qemu-disk",
	"application/x-vmdk-disk",
	"application/x-virtualbox-vmdk",
	"application/vnd.ms-cab-compressed",
	"application/x-msi",
	"application/x-xar",
	"application/vnd.squashfs",
	"application/x-iso9660-appimage",
	"application/vnd.appimage",
	"application/x-erofs",
	"application/x-lha",
	"application/x-lzh-compressed",
	"application/x-arj",
	"application/x-generic-split",
}

// SupportedArchiveExtensions returns a copy of all archive and disk-image extensions (without leading dot).
func SupportedArchiveExtensions() []string {
	out := make([]string, len(supportedArchiveExtensions))
	copy(out, supportedArchiveExtensions)
	return out
}

// SupportedMIMETypes returns a copy of all XDG MIME types registered for PackVector archives and disk images.
func SupportedMIMETypes() []string {
	out := make([]string, len(supportedMIMETypes))
	copy(out, supportedMIMETypes)
	return out
}

// FreedesktopEntry generates an XDG-compliant .desktop specification providing both
// main workbench launch and right-click Quick-Extract HUD desktop actions on Linux.
func FreedesktopEntry(execPath string) string {
	if strings.TrimSpace(execPath) == "" {
		execPath = "packvector"
	}
	quoted := quotePosixExec(execPath)
	mimes := strings.Join(supportedMIMETypes, ";") + ";"
	return fmt.Sprintf(`[Desktop Entry]
Type=Application
Version=1.5
Name=PackVector Archiver
GenericName=Archive Manager
Comment=Zero-wrapper GPU archive inspector and high-speed extractor
Exec=%s %%F
Icon=packvector
Terminal=false
Categories=Utility;Archiving;Compression;FileTools;
MimeType=%s
Actions=ExtractHere;ExtractTo;InspectAudit;
StartupNotify=true
StartupWMClass=packvector

[Desktop Action ExtractHere]
Name=Extract Here (PackVector HUD)
Exec=%s --hud %%f

[Desktop Action ExtractTo]
Name=Extract To Folder (PackVector)
Exec=%s --extract-to %%f

[Desktop Action InspectAudit]
Name=Inspect Security & Hashes
Exec=%s --view=audit %%f
`, quoted, mimes, quoted, quoted, quoted)
}
