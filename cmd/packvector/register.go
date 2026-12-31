// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package main

import (
	// Register all pure-Go stream codecs.
	_ "github.com/scriptk1d/packvector/pkg/codec/brotli"
	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lz4"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzo"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzw"
	_ "github.com/scriptk1d/packvector/pkg/codec/pbzx"
	_ "github.com/scriptk1d/packvector/pkg/codec/s2"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"

	// Register all pure-Go archive container drivers.
	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/arj"
	_ "github.com/scriptk1d/packvector/pkg/format/asar"
	_ "github.com/scriptk1d/packvector/pkg/format/cab"
	_ "github.com/scriptk1d/packvector/pkg/format/cfb"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/cramfs"
	_ "github.com/scriptk1d/packvector/pkg/format/deb"
	_ "github.com/scriptk1d/packvector/pkg/format/erofs"
	_ "github.com/scriptk1d/packvector/pkg/format/exfat"
	_ "github.com/scriptk1d/packvector/pkg/format/ext4"
	_ "github.com/scriptk1d/packvector/pkg/format/fat"
	_ "github.com/scriptk1d/packvector/pkg/format/hfsplus"
	_ "github.com/scriptk1d/packvector/pkg/format/iso"
	_ "github.com/scriptk1d/packvector/pkg/format/lzh"
	_ "github.com/scriptk1d/packvector/pkg/format/ntfs"
	_ "github.com/scriptk1d/packvector/pkg/format/pak"
	_ "github.com/scriptk1d/packvector/pkg/format/rar"
	_ "github.com/scriptk1d/packvector/pkg/format/rawstream"
	_ "github.com/scriptk1d/packvector/pkg/format/romfs"
	_ "github.com/scriptk1d/packvector/pkg/format/rpm"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/squashfs"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/udf"
	_ "github.com/scriptk1d/packvector/pkg/format/vpk"
	_ "github.com/scriptk1d/packvector/pkg/format/wad"
	_ "github.com/scriptk1d/packvector/pkg/format/warc"
	_ "github.com/scriptk1d/packvector/pkg/format/wim"
	_ "github.com/scriptk1d/packvector/pkg/format/xar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)
