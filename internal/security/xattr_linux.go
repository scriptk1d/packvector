// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package security

import (
	"bytes"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	maxCapturedXattrs    = 64
	maxSingleXattrBytes  = 4096
	maxListXattrBufBytes = 16384
)

func isSafeUserXattrName(name string) bool {
	if !strings.HasPrefix(name, "user.") || len(name) <= len("user.") || len(name) > 255 {
		return false
	}
	// Block Freedesktop user.xdg.* attributes (e.g. user.xdg.origin.url) so archives cannot spoof or strip MotW.
	if strings.HasPrefix(strings.ToLower(name), "user.xdg.") {
		return false
	}
	return true
}

// ReadSafeUserXattrs reads non-privileged user.* extended attributes from filePath.
func ReadSafeUserXattrs(filePath string) map[string][]byte {
	if filePath == "" {
		return nil
	}
	sz, err := unix.Listxattr(filePath, nil)
	if err != nil || sz <= 0 || sz > maxListXattrBufBytes {
		return nil
	}
	buf := make([]byte, sz)
	n, err := unix.Listxattr(filePath, buf)
	if err != nil || n <= 0 {
		return nil
	}

	var out map[string][]byte
	for _, rawName := range bytes.Split(buf[:n], []byte{0}) {
		if len(rawName) == 0 {
			continue
		}
		name := string(rawName)
		if !isSafeUserXattrName(name) {
			continue
		}
		vsz, err := unix.Getxattr(filePath, name, nil)
		if err != nil || vsz < 0 || vsz > maxSingleXattrBytes {
			continue
		}
		val := make([]byte, vsz)
		if vsz > 0 {
			vn, err := unix.Getxattr(filePath, name, val)
			if err != nil {
				continue
			}
			val = val[:vn]
		}
		if out == nil {
			out = make(map[string][]byte)
		}
		out[name] = val
		if len(out) >= maxCapturedXattrs {
			break
		}
	}
	return out
}

// RestoreSafeUserXattrs applies only non-privileged user.* xattrs to dstPath (best-effort).
func RestoreSafeUserXattrs(dstPath string, xattrs map[string][]byte) {
	if dstPath == "" || len(xattrs) == 0 {
		return
	}
	for k, v := range xattrs {
		if !isSafeUserXattrName(k) || len(v) > maxSingleXattrBytes {
			continue
		}
		_ = unix.Setxattr(dstPath, k, v, 0)
	}
}
