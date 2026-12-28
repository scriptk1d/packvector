// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package security

import "golang.org/x/sys/unix"

const (
	linuxOriginURLAttr   = "user.xdg.origin.url"
	linuxReferrerURLAttr = "user.xdg.referrer.url"
)

func readLinuxXattr(path, attr string) []byte {
	sz, err := unix.Getxattr(path, attr, nil)
	if err != nil || sz <= 0 || sz > 4096 {
		return nil
	}
	buf := make([]byte, sz)
	n, err := unix.Getxattr(path, attr, buf)
	if err != nil || n <= 0 {
		return nil
	}
	return buf[:n]
}

// CaptureOriginStamp reads Freedesktop user.xdg.origin.url / referrer.url xattrs from srcArchivePath.
func CaptureOriginStamp(srcArchivePath string) OriginStamp {
	if srcArchivePath == "" {
		return OriginStamp{}
	}
	return OriginStamp{
		OriginURL:   readLinuxXattr(srcArchivePath, linuxOriginURLAttr),
		ReferrerURL: readLinuxXattr(srcArchivePath, linuxReferrerURLAttr),
	}
}

// ApplyOriginStamp propagates Freedesktop origin xattrs onto extracted files (best-effort on filesystems supporting xattrs).
func ApplyOriginStamp(dstFilePath string, stamp OriginStamp) {
	if dstFilePath == "" || stamp.Empty() {
		return
	}
	if len(stamp.OriginURL) > 0 {
		_ = unix.Setxattr(dstFilePath, linuxOriginURLAttr, stamp.OriginURL, 0)
	}
	if len(stamp.ReferrerURL) > 0 {
		_ = unix.Setxattr(dstFilePath, linuxReferrerURLAttr, stamp.ReferrerURL, 0)
	}
}
