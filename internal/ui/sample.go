// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"io"
	"io/fs"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildSamplePNGLogo() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 128, 128))
	for y := 0; y < 128; y++ {
		for x := 0; x < 128; x++ {
			c := color.RGBA{R: 15, G: 23, B: 42, A: 255}
			if x < 4 || x >= 124 || y < 4 || y >= 124 {
				c = color.RGBA{R: 59, G: 130, B: 246, A: 255}
			} else if (x >= 24 && x < 56 && y >= 24 && y < 104) ||
				(x >= 56 && x < 104 && y >= 24 && y < 56) ||
				(x >= 72 && x < 104 && y >= 56 && y < 104 && ((x-72)+(y-56))%8 < 4) {
				c = color.RGBA{R: 56, G: 189, B: 248, A: 255}
			}
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// BuildSampleWorkspaceArchive generates an in-memory multi-layer .zip archive containing
// source files, Markdown docs, JSON manifests, binary ELF headers, symlinks, and a nested .tar.zst bundle.
func BuildSampleWorkspaceArchive() ([]byte, error) {
	ctx := context.Background()
	ts := time.Date(2026, 12, 28, 8, 30, 0, 0, time.UTC)

	// 1. Build an inner rootfs.tar.zst payload to demonstrate zero-temp-file nested drilling.
	var innerBuf bytes.Buffer
	innerW, err := vfs.DefaultRegistry.Create(ctx, "tar", &innerBuf, vfs.WriteOptions{
		CodecID: "zstd",
		Level:   3,
	})
	if err != nil {
		return nil, err
	}

	writeMember := func(aw vfs.ArchiveWriter, p string, mode fs.FileMode, link string, body []byte) error {
		ew, cErr := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             p,
			LinkTarget:       link,
			UncompressedSize: int64(len(body)),
			ModTime:          ts,
			Mode:             mode,
		})
		if cErr != nil {
			return cErr
		}
		if len(body) > 0 {
			if _, wErr := io.Copy(ew, bytes.NewReader(body)); wErr != nil {
				_ = ew.Close()
				return wErr
			}
		}
		return ew.Close()
	}

	_ = writeMember(innerW, "etc/", fs.ModeDir|0o755, "", nil)
	_ = writeMember(innerW, "etc/packvector.toml", 0o644, "", []byte(`# Embedded RootFS Runtime Policy
[sandbox]
use_open_root = true
max_bomb_ratio = 200.0
strip_setuid = true
`))
	// Synthetic 64-byte ELF64 header stub for HexView inspection.
	elfStub := []byte{
		0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 0x00, 0x3E, 0x00, 0x01, 0x00, 0x00, 0x00, 0x40, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'P', 'A', 'C', 'K', 'V', 'E', 'C', 'T', 'O', 'R', '-', 'E', 'L', 'F', '6', '4',
	}
	_ = writeMember(innerW, "bin/", fs.ModeDir|0o755, "", nil)
	_ = writeMember(innerW, "bin/packvector-agent", 0o755, "", elfStub)
	_ = writeMember(innerW, "bin/agent-current", fs.ModeSymlink|0o777, "packvector-agent", nil)
	if err := innerW.Close(); err != nil {
		return nil, err
	}

	// 2. Build the outer packvector-release-bundle.zip archive with Zstd compression.
	var outerBuf bytes.Buffer
	outerW, err := vfs.DefaultRegistry.Create(ctx, "zip", &outerBuf, vfs.WriteOptions{
		CodecID: "zstd",
		Level:   5,
	})
	if err != nil {
		return nil, err
	}
	_ = outerW.SetComment("PackVector Archiver v0.3.0 Sample Multi-Layer Release Bundle")

	_ = writeMember(outerW, "README.md", 0o644, "", []byte(`# PackVector Release Bundle

> [!TIP]
> Double-click **bundles/rootfs.tar.zst** in the table to drill directly into the nested Zstandard tarball in memory without writing temporary files.

## Key Capabilities
- **Inspect-First VFS**: Syntax-highlighted source, CommonMark + GFM preview, JSON tree, and 16-byte/row binary HexView.
- **Kernel Confinement**: Extraction isolated inside Go `+"`os.OpenRoot`"+` with automatic SmartRoot anti-scatter protection.
- **Native WinZip AE-2**: Zero-fork pure-Go AES-256-CTR + HMAC-SHA1-80 encryption and decryption.
`))

	_ = writeMember(outerW, "manifest.json", 0o644, "", []byte(`{
  "product": "packvector",
  "version": "0.3.0",
  "cgo_enabled": false,
  "ui_framework": "github.com/scriptk1d/nothing@v0.5.1",
  "codecs": ["zstd", "gzip/pgzip", "deflate", "xz", "lzma", "lz4", "bzip2", "brotli", "s2"],
  "containers": ["zip", "tar.*", "7z", "rar4/rar5", "deb", "rpm", "cpio", "ar"]
}`))

	_ = writeMember(outerW, "src/", fs.ModeDir|0o755, "", nil)
	_ = writeMember(outerW, "src/dispatcher.go", 0o644, "", []byte(`package engine

import "github.com/scriptk1d/packvector/pkg/vfs"

// SelectStrategy picks the multi-core worker layout matching the archive topology.
func SelectStrategy(top vfs.TopologyKind) string {
	switch top {
	case vfs.TopologyRandomAccess:
		return "offset-sorted dual-bucket parallel workers"
	case vfs.TopologySolidStream:
		return "per-StreamID sequential solid workers"
	default:
		return "single-pass pipelined stream demuxer"
	}
}
`))
	_ = writeMember(outerW, "assets/", fs.ModeDir|0o755, "", nil)
	_ = writeMember(outerW, "assets/packvector-badge.png", 0o644, "", buildSamplePNGLogo())
	_ = writeMember(outerW, "firmware/", fs.ModeDir|0o755, "", nil)
	_ = writeMember(outerW, "firmware/bootloader.bin", 0o644, "", elfStub)
	_ = writeMember(outerW, "bundles/", fs.ModeDir|0o755, "", nil)
	_ = writeMember(outerW, "bundles/rootfs.tar.zst", 0o644, "", innerBuf.Bytes())

	if err := outerW.Close(); err != nil {
		return nil, err
	}
	return outerBuf.Bytes(), nil
}
