// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package security

import "golang.org/x/sys/unix"

const darwinQuarantineAttr = "com.apple.quarantine"

// CaptureOriginStamp reads macOS com.apple.quarantine xattr from srcArchivePath if present.
func CaptureOriginStamp(srcArchivePath string) OriginStamp {
	if srcArchivePath == "" {
		return OriginStamp{}
	}
	sz, err := unix.Getxattr(srcArchivePath, darwinQuarantineAttr, nil)
	if err != nil || sz <= 0 || sz > 4096 {
		return OriginStamp{}
	}
	buf := make([]byte, sz)
	n, err := unix.Getxattr(srcArchivePath, darwinQuarantineAttr, buf)
	if err != nil || n <= 0 {
		return OriginStamp{}
	}
	return OriginStamp{Quarantine: buf[:n]}
}

// ApplyOriginStamp propagates com.apple.quarantine to extracted macOS files.
func ApplyOriginStamp(dstFilePath string, stamp OriginStamp) {
	if dstFilePath == "" || len(stamp.Quarantine) == 0 {
		return
	}
	_ = unix.Setxattr(dstFilePath, darwinQuarantineAttr, stamp.Quarantine, 0)
}
