// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package security

import "os"

// CaptureOriginStamp reads the Windows NTFS :Zone.Identifier Alternate Data Stream
// from srcArchivePath if present.
func CaptureOriginStamp(srcArchivePath string) OriginStamp {
	if srcArchivePath == "" {
		return OriginStamp{}
	}
	data, err := os.ReadFile(srcArchivePath + ":Zone.Identifier")
	if err != nil || len(data) == 0 {
		return OriginStamp{}
	}
	return OriginStamp{ZoneIdentifier: data}
}

// ApplyOriginStamp writes the Windows :Zone.Identifier ADS onto dstFilePath.
func ApplyOriginStamp(dstFilePath string, stamp OriginStamp) {
	if dstFilePath == "" || len(stamp.ZoneIdentifier) == 0 {
		return
	}
	_ = os.WriteFile(dstFilePath+":Zone.Identifier", stamp.ZoneIdentifier, 0o600)
}
