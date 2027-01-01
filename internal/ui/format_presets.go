// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"strings"

	"github.com/scriptk1d/nothing/input"
)

type packFormatSpec struct {
	formatID        string
	defaultCodec    string
	outExt          string
	supportsCodec   bool
	supportsComment bool
}

var extendedFormatSegmentOptions = []input.SegmentOption{
	{Key: "deb", Label: ".deb"},
	{Key: "rpm", Label: ".rpm"},
	{Key: "xar", Label: ".xar"},
	{Key: "lzh", Label: ".lzh"},
	{Key: "arj", Label: ".arj"},
	{Key: "cab", Label: ".cab"},
	{Key: "wim", Label: ".wim"},
	{Key: "cfb", Label: ".cfb"},
	{Key: "asar", Label: ".asar"},
	{Key: "big", Label: ".big"},
	{Key: "bsa", Label: ".bsa"},
	{Key: "mar", Label: ".mar"},
	{Key: "pck", Label: ".pck"},
	{Key: "vpk", Label: ".vpk"},
	{Key: "pak", Label: ".pak"},
	{Key: "wad", Label: ".wad"},
	{Key: "warc", Label: ".warc"},
	{Key: "tar.Z", Label: ".tar.Z"},
	{Key: "tar.lz", Label: ".tar.lz"},
	{Key: "tar.lzo", Label: ".tar.lzo"},
	{Key: "iso", Label: ".iso"},
	{Key: "udf", Label: ".udf"},
	{Key: "squashfs", Label: ".squashfs"},
	{Key: "erofs", Label: ".erofs"},
	{Key: "cramfs", Label: ".cramfs"},
	{Key: "romfs", Label: ".romfs"},
	{Key: "ext4", Label: ".ext4"},
	{Key: "fat", Label: ".fat"},
	{Key: "exfat", Label: ".exfat"},
	{Key: "hfsplus", Label: ".hfs"},
	{Key: "ntfs", Label: ".ntfs"},
}

func resolvePackFormatSpec(presetKey, overrideCodec string) packFormatSpec {
	var spec packFormatSpec
	switch strings.TrimSpace(presetKey) {
	case "zip":
		spec = packFormatSpec{"zip", "deflate", ".zip", true, true}
	case "zip.zst":
		spec = packFormatSpec{"zip", "zstd", ".zip", true, true}
	case "7z":
		spec = packFormatSpec{"7z", "lzma2", ".7z", true, false}
	case "tar.xz":
		spec = packFormatSpec{"tar", "xz", ".tar.xz", false, false}
	case "tar.gz":
		spec = packFormatSpec{"tar", "gzip", ".tar.gz", false, false}
	case "tar.bz2":
		spec = packFormatSpec{"tar", "bzip2", ".tar.bz2", false, false}
	case "tar.Z":
		spec = packFormatSpec{"tar", "compress", ".tar.Z", false, false}
	case "tar.lz":
		spec = packFormatSpec{"tar", "lzip", ".tar.lz", false, false}
	case "tar.lzo":
		spec = packFormatSpec{"tar", "lzo", ".tar.lzo", false, false}
	case "deb":
		spec = packFormatSpec{"deb", "zstd", ".deb", true, false}
	case "rpm":
		spec = packFormatSpec{"rpm", "zstd", ".rpm", true, false}
	case "xar":
		spec = packFormatSpec{"xar", "zlib", ".xar", true, false}
	case "lzh":
		spec = packFormatSpec{"lzh", "", ".lzh", true, false}
	case "arj":
		spec = packFormatSpec{"arj", "", ".arj", true, true}
	case "cab":
		spec = packFormatSpec{"cab", "mszip", ".cab", true, false}
	case "wim":
		spec = packFormatSpec{"wim", "xpress", ".wim", true, false}
	case "cfb":
		spec = packFormatSpec{"cfb", "", ".cfb", false, false}
	case "asar":
		spec = packFormatSpec{"asar", "", ".asar", false, false}
	case "big":
		spec = packFormatSpec{"big", "", ".big", false, false}
	case "bsa":
		spec = packFormatSpec{"bsa", "", ".bsa", false, false}
	case "mar":
		spec = packFormatSpec{"mar", "", ".mar", false, false}
	case "pck":
		spec = packFormatSpec{"pck", "", ".pck", false, false}
	case "vpk":
		spec = packFormatSpec{"vpk", "", ".vpk", false, false}
	case "pak":
		spec = packFormatSpec{"pak", "", ".pak", false, false}
	case "wad":
		spec = packFormatSpec{"wad", "", ".wad", false, false}
	case "warc":
		spec = packFormatSpec{"warc", "", ".warc", false, false}
	case "iso":
		spec = packFormatSpec{"iso", "", ".iso", false, true}
	case "udf":
		spec = packFormatSpec{"udf", "", ".udf", false, true}
	case "squashfs":
		spec = packFormatSpec{"squashfs", "gzip", ".squashfs", true, false}
	case "erofs":
		spec = packFormatSpec{"erofs", "", ".erofs", false, true}
	case "cramfs":
		spec = packFormatSpec{"cramfs", "", ".cramfs", false, true}
	case "romfs":
		spec = packFormatSpec{"romfs", "", ".romfs", false, true}
	case "ext4":
		spec = packFormatSpec{"ext4", "", ".ext4", false, true}
	case "fat":
		spec = packFormatSpec{"fat", "", ".fat", false, true}
	case "exfat":
		spec = packFormatSpec{"exfat", "", ".exfat", false, true}
	case "hfsplus":
		spec = packFormatSpec{"hfsplus", "", ".hfs", false, true}
	case "ntfs":
		spec = packFormatSpec{"ntfs", "", ".ntfs", false, true}
	default:
		spec = packFormatSpec{"tar", "zstd", ".tar.zst", false, false}
	}
	if spec.supportsCodec {
		if ov := strings.TrimSpace(overrideCodec); ov != "" {
			spec.defaultCodec = ov
		}
	}
	return spec
}

func codecOptionsForFormat(defaultLabel, formatKey string) []input.SegmentOption {
	def := input.SegmentOption{Key: "", Label: defaultLabel}
	switch strings.TrimSpace(formatKey) {
	case "zip", "zip.zst":
		return []input.SegmentOption{
			def,
			{Key: "deflate", Label: "Deflate"},
			{Key: "zstd", Label: "Zstd"},
			{Key: "lzma", Label: "LZMA"},
			{Key: "bzip2", Label: "BZip2"},
			{Key: "store", Label: "Store"},
		}
	case "7z":
		return []input.SegmentOption{
			def,
			{Key: "lzma2", Label: "LZMA2"},
			{Key: "lzma", Label: "LZMA"},
			{Key: "zstd", Label: "Zstd"},
			{Key: "bzip2", Label: "BZip2"},
			{Key: "lz4", Label: "LZ4"},
			{Key: "brotli", Label: "Brotli"},
			{Key: "store", Label: "Store"},
		}
	case "squashfs":
		return []input.SegmentOption{
			def,
			{Key: "gzip", Label: "Gzip"},
			{Key: "zstd", Label: "Zstd"},
			{Key: "xz", Label: "XZ"},
			{Key: "lz4", Label: "LZ4"},
			{Key: "store", Label: "Store"},
		}
	case "xar":
		return []input.SegmentOption{
			def,
			{Key: "zlib", Label: "Zlib"},
			{Key: "xz", Label: "XZ"},
			{Key: "bzip2", Label: "BZip2"},
			{Key: "store", Label: "Store"},
		}
	case "deb":
		return []input.SegmentOption{
			def,
			{Key: "zstd", Label: "Zstd"},
			{Key: "gzip", Label: "Gzip"},
			{Key: "xz", Label: "XZ"},
			{Key: "store", Label: "Store"},
		}
	case "rpm":
		return []input.SegmentOption{
			def,
			{Key: "zstd", Label: "Zstd"},
			{Key: "gzip", Label: "Gzip"},
			{Key: "xz", Label: "XZ"},
			{Key: "bzip2", Label: "BZip2"},
			{Key: "store", Label: "Store"},
		}
	case "wim":
		return []input.SegmentOption{
			def,
			{Key: "xpress", Label: "XPRESS"},
			{Key: "store", Label: "Store"},
		}
	case "cab":
		return []input.SegmentOption{
			def,
			{Key: "mszip", Label: "MSZIP"},
			{Key: "store", Label: "Store"},
		}
	case "lzh", "arj":
		return []input.SegmentOption{
			def,
			{Key: "store", Label: "Store"},
		}
	default:
		return nil
	}
}
