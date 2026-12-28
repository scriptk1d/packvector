// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package main

import (
	// Register all pure-Go stream codecs.
	_ "github.com/scriptk1d/void/pkg/codec/brotli"
	_ "github.com/scriptk1d/void/pkg/codec/bzip2"
	_ "github.com/scriptk1d/void/pkg/codec/deflate"
	_ "github.com/scriptk1d/void/pkg/codec/gzip"
	_ "github.com/scriptk1d/void/pkg/codec/lz4"
	_ "github.com/scriptk1d/void/pkg/codec/s2"
	_ "github.com/scriptk1d/void/pkg/codec/xz"
	_ "github.com/scriptk1d/void/pkg/codec/zstd"

	// Register all pure-Go archive container drivers.
	_ "github.com/scriptk1d/void/pkg/format/ar"
	_ "github.com/scriptk1d/void/pkg/format/cpio"
	_ "github.com/scriptk1d/void/pkg/format/deb"
	_ "github.com/scriptk1d/void/pkg/format/rar"
	_ "github.com/scriptk1d/void/pkg/format/rawstream"
	_ "github.com/scriptk1d/void/pkg/format/rpm"
	_ "github.com/scriptk1d/void/pkg/format/sevenz"
	_ "github.com/scriptk1d/void/pkg/format/tar"
	_ "github.com/scriptk1d/void/pkg/format/zip"
)
