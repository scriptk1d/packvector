// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform

import (
	"fmt"
	"strings"
)

var supportedMIMETypes = []string{
	"application/zip",
	"application/x-tar",
	"application/x-compressed-tar",
	"application/x-zstd-compressed-tar",
	"application/x-xz-compressed-tar",
	"application/x-bzip-compressed-tar",
	"application/x-lz4-compressed-tar",
	"application/x-7z-compressed",
	"application/vnd.rar",
	"application/x-rar-compressed",
	"application/zstd",
	"application/gzip",
	"application/x-xz",
	"application/x-bzip2",
	"application/x-lz4",
	"application/x-cpio",
	"application/x-archive",
	"application/vnd.debian.binary-package",
	"application/x-rpm",
}

// FreedesktopEntry generates an XDG-compliant .desktop specification providing both
// main workbench launch and right-click Quick-Extract HUD desktop actions on Linux.
func FreedesktopEntry(execPath string) string {
	if execPath == "" {
		execPath = "packvector"
	}
	mimes := strings.Join(supportedMIMETypes, ";") + ";"
	return fmt.Sprintf(`[Desktop Entry]
Type=Application
Version=1.5
Name=PackVector Archiver
GenericName=Archive Manager
Comment=Zero-wrapper GPU archive inspector and high-speed extractor
Exec=%s %%F
Icon=package-x-generic
Terminal=false
Categories=Utility;Archiving;Compression;FileTools;
MimeType=%s
Actions=ExtractHere;InspectAudit;
StartupNotify=true

[Desktop Action ExtractHere]
Name=Extract Here (PackVector HUD)
Exec=%s --hud %%f

[Desktop Action InspectAudit]
Name=Inspect Security & Hashes
Exec=%s --view=audit %%f
`, execPath, mimes, execPath, execPath)
}
