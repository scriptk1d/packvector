// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package packvector_test

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/format/ar"
	"github.com/scriptk1d/packvector/pkg/format/arj"
	"github.com/scriptk1d/packvector/pkg/format/cab"
	"github.com/scriptk1d/packvector/pkg/format/cfb"
	"github.com/scriptk1d/packvector/pkg/format/cpio"
	"github.com/scriptk1d/packvector/pkg/format/erofs"
	"github.com/scriptk1d/packvector/pkg/format/exfat"
	"github.com/scriptk1d/packvector/pkg/format/ext4"
	"github.com/scriptk1d/packvector/pkg/format/fat"
	"github.com/scriptk1d/packvector/pkg/format/hfsplus"
	"github.com/scriptk1d/packvector/pkg/format/iso"
	"github.com/scriptk1d/packvector/pkg/format/lzh"
	"github.com/scriptk1d/packvector/pkg/format/ntfs"
	"github.com/scriptk1d/packvector/pkg/format/squashfs"
	"github.com/scriptk1d/packvector/pkg/format/tar"
	"github.com/scriptk1d/packvector/pkg/format/udf"
	"github.com/scriptk1d/packvector/pkg/format/wim"
	"github.com/scriptk1d/packvector/pkg/format/xar"
	"github.com/scriptk1d/packvector/pkg/format/zip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func fuzzDriver(f *testing.F, drv vfs.FormatDriver, name string, salvage bool) {
	f.Add([]byte{})
	f.Add([]byte("PK\x03\x04\x14\x00\x00\x00\x00\x00"))
	f.Add([]byte("hsqs\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00"))
	f.Add([]byte("070701"))
	f.Add([]byte("!<arch>\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		ctx := context.Background()
		r := bytes.NewReader(data)
		arReader, err := drv.Open(ctx, r, vfs.OpenOptions{
			Name:    name,
			Size:    int64(len(data)),
			Salvage: salvage,
		})
		if err != nil {
			return
		}
		defer arReader.Close()

		entries := arReader.Entries()
		limit := min(len(entries), 8)
		for i := range limit {
			rc, oErr := arReader.OpenEntry(ctx, entries[i].ID)
			if oErr != nil {
				continue
			}
			_, _ = io.CopyN(io.Discard, rc, 4096)
			_ = rc.Close()
		}
	})
}

func FuzzZipOpen(f *testing.F)      { fuzzDriver(f, zip.Driver{}, "fuzz.zip", false) }
func FuzzZipSalvage(f *testing.F)   { fuzzDriver(f, zip.Driver{}, "fuzz.zip", true) }
func FuzzTarOpen(f *testing.F)      { fuzzDriver(f, tar.Driver{}, "fuzz.tar", false) }
func FuzzISOOpen(f *testing.F)      { fuzzDriver(f, iso.Driver{}, "fuzz.iso", false) }
func FuzzSquashFSOpen(f *testing.F) { fuzzDriver(f, squashfs.Driver{}, "fuzz.squashfs", false) }
func FuzzCPIOOpen(f *testing.F)     { fuzzDriver(f, cpio.Driver{}, "fuzz.cpio", false) }
func FuzzArOpen(f *testing.F)       { fuzzDriver(f, ar.Driver{}, "fuzz.a", false) }
func FuzzCABOpen(f *testing.F)      { fuzzDriver(f, cab.Driver{}, "fuzz.cab", false) }
func FuzzXAROpen(f *testing.F)      { fuzzDriver(f, xar.Driver{}, "fuzz.xar", false) }
func FuzzFATOpen(f *testing.F)      { fuzzDriver(f, fat.Driver{}, "fuzz.img", false) }
func FuzzExFATOpen(f *testing.F)    { fuzzDriver(f, exfat.Driver{}, "fuzz.exfat", false) }
func FuzzEXT4Open(f *testing.F)     { fuzzDriver(f, ext4.Driver{}, "fuzz.ext4", false) }
func FuzzEROFSOpen(f *testing.F)    { fuzzDriver(f, erofs.Driver{}, "fuzz.erofs", false) }
func FuzzNTFSOpen(f *testing.F)     { fuzzDriver(f, ntfs.Driver{}, "fuzz.ntfs", false) }
func FuzzCFBOpen(f *testing.F)      { fuzzDriver(f, cfb.Driver{}, "fuzz.msi", false) }
func FuzzARJOpen(f *testing.F)      { fuzzDriver(f, arj.Driver{}, "fuzz.arj", false) }
func FuzzHFSPlusOpen(f *testing.F)  { fuzzDriver(f, hfsplus.Driver{}, "fuzz.hfs", false) }
func FuzzLZHOpen(f *testing.F)      { fuzzDriver(f, lzh.Driver{}, "fuzz.lzh", false) }
func FuzzUDFOpen(f *testing.F)      { fuzzDriver(f, udf.Driver{}, "fuzz.iso", false) }
func FuzzWIMOpen(f *testing.F)      { fuzzDriver(f, wim.Driver{}, "fuzz.wim", false) }

func FuzzVHD(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		vr, vSize, err := vfs.OpenVHDReaderAt(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return
		}
		var buf [4096]byte
		_, _ = vr.ReadAt(buf[:], 0)
		if vSize > 4096 {
			_, _ = vr.ReadAt(buf[:], 4096)
		}
	})
}

func FuzzQCOW2(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{'Q', 'F', 'I', 0xfb, 0, 0, 0, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		qr, vSize, err := vfs.OpenQCOW2ReaderAt(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return
		}
		var buf [4096]byte
		_, _ = qr.ReadAt(buf[:], 0)
		if vSize > 4096 {
			_, _ = qr.ReadAt(buf[:], 4096)
		}
	})
}

func FuzzDMG(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		dr, vSize, err := vfs.OpenDMGReaderAt(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return
		}
		var buf [4096]byte
		_, _ = dr.ReadAt(buf[:], 0)
		if vSize > 4096 {
			_, _ = dr.ReadAt(buf[:], 4096)
		}
	})
}

func FuzzAndroidSparse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x3a, 0xff, 0x26, 0xed, 0x01, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x0c, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		sr, vSize, err := vfs.OpenAndroidSparseReaderAt(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return
		}
		var buf [4096]byte
		_, _ = sr.ReadAt(buf[:], 0)
		if vSize > 1024 {
			_, _ = sr.ReadAt(buf[:], 1024)
		}
	})
}
