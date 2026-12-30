// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package packvector_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/codec/lzip"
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

func fuzzDriver(f *testing.F, drv vfs.FormatDriver, name string, salvage bool, extraSeeds ...[]byte) {
	f.Add([]byte{})
	f.Add([]byte("PK\x03\x04\x14\x00\x00\x00\x00\x00"))
	f.Add([]byte("hsqs\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00"))
	f.Add([]byte("070701"))
	f.Add([]byte("!<arch>\n"))
	for _, s := range extraSeeds {
		f.Add(s)
	}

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

func makeARJSFXSeed() []byte {
	var basic bytes.Buffer
	basic.WriteByte(30) // firstHdrSize
	basic.WriteByte(11) // archiverVer
	basic.WriteByte(1)  // minExtractVer
	basic.WriteByte(2)  // UNIX hostOS
	basic.WriteByte(0)  // flags
	basic.WriteByte(0)  // method store
	basic.WriteByte(2)  // main archive header
	basic.WriteByte(0)
	_ = binary.Write(&basic, binary.LittleEndian, uint32(0x50210000))
	_ = binary.Write(&basic, binary.LittleEndian, uint32(0))
	_ = binary.Write(&basic, binary.LittleEndian, uint32(0))
	_ = binary.Write(&basic, binary.LittleEndian, uint32(0))
	_ = binary.Write(&basic, binary.LittleEndian, uint16(0))
	_ = binary.Write(&basic, binary.LittleEndian, uint16(0o100644))
	_ = binary.Write(&basic, binary.LittleEndian, uint16(0))
	basic.WriteString("sfx.arj\x00comment\x00")
	bBytes := basic.Bytes()

	var out bytes.Buffer
	stub := make([]byte, 96)
	stub[0], stub[1] = 'M', 'Z'
	copy(stub[32:], []byte{0x60, 0xea, 0x20, 0x00, 0xff, 0xff}) // decoy magic
	out.Write(stub)
	out.Write([]byte{0x60, 0xea})
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(bBytes)))
	out.Write(bBytes)
	_ = binary.Write(&out, binary.LittleEndian, crc32.ChecksumIEEE(bBytes))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	out.Write([]byte{0x60, 0xea, 0, 0})
	return out.Bytes()
}

func makeMalformedNTFSSeed() []byte {
	img := make([]byte, 8192)
	img[0], img[1], img[2] = 0xeb, 0x52, 0x90
	copy(img[3:11], "NTFS    ")
	binary.LittleEndian.PutUint16(img[11:13], 512) // bytes per sector
	img[13] = 8                                    // sectors per cluster (4096 B)
	binary.LittleEndian.PutUint64(img[40:48], 16)  // total sectors
	binary.LittleEndian.PutUint64(img[48:56], 1)   // MFT cluster
	binary.LittleEndian.PutUint64(img[56:64], 1)   // MFTMirr cluster
	img[64] = 0xf6                                 // -10 -> 1024-byte MFT records
	img[68] = 1
	img[510], img[511] = 0x55, 0xaa
	// Malformed MFT record at cluster 1 (offset 4096) with corrupt USA and attribute length.
	copy(img[4096:4100], "FILE")
	binary.LittleEndian.PutUint16(img[4100:4102], 48)   // USA offset
	binary.LittleEndian.PutUint16(img[4102:4104], 99)   // oversized USA count
	binary.LittleEndian.PutUint16(img[4116:4118], 56)   // first attribute offset
	binary.LittleEndian.PutUint16(img[4118:4120], 0x01) // in-use flag
	binary.LittleEndian.PutUint32(img[4152:4156], 0x80) // $DATA attribute type
	binary.LittleEndian.PutUint32(img[4156:4160], 0)    // zero attribute length
	return img
}

func makeMalformedEXT4Seed() []byte {
	img := make([]byte, 8192)
	sb := img[1024:2048]
	binary.LittleEndian.PutUint32(sb[0:4], 16)     // s_inodes_count
	binary.LittleEndian.PutUint32(sb[4:8], 8)      // s_blocks_count_lo
	binary.LittleEndian.PutUint32(sb[24:28], 0)    // s_log_block_size (1024 B)
	binary.LittleEndian.PutUint32(sb[32:36], 8192) // s_blocks_per_group
	binary.LittleEndian.PutUint32(sb[40:44], 16)   // s_inodes_per_group
	binary.LittleEndian.PutUint16(sb[56:58], 0xef53)
	binary.LittleEndian.PutUint32(sb[76:80], 1)   // rev 1
	binary.LittleEndian.PutUint16(sb[88:90], 256) // s_inode_size
	binary.LittleEndian.PutUint32(sb[96:100], 0x0040)
	// Block group descriptor at block 2 (offset 2048) pointing inode table to block 3.
	binary.LittleEndian.PutUint32(img[2048+8:2048+12], 3)
	// Root inode (#2) with extent magic 0xF30A and out-of-bounds entry count.
	rootInode := img[3072+256 : 3072+512]
	binary.LittleEndian.PutUint16(rootInode[0:2], 0o040755)
	binary.LittleEndian.PutUint32(rootInode[32:36], 0x80000) // EXT4_EXTENTS_FL
	binary.LittleEndian.PutUint16(rootInode[40:42], 0xf30a)  // eh_magic
	binary.LittleEndian.PutUint16(rootInode[42:44], 200)     // malformed eh_entries
	return img
}

func makeMalformedHFSPlusSeed(sig string) []byte {
	img := make([]byte, 8192)
	vh := img[1024:1536]
	copy(vh[0:2], sig)
	binary.BigEndian.PutUint16(vh[2:4], 4)      // version
	binary.BigEndian.PutUint32(vh[40:44], 4096) // blockSize
	binary.BigEndian.PutUint32(vh[44:48], 2)    // totalBlocks
	// Catalog file fork at vh[272..352]: logicalSize=4096, extent[0]=(startBlock=1, blockCount=1).
	binary.BigEndian.PutUint64(vh[272:280], 4096)
	binary.BigEndian.PutUint32(vh[284:288], 1)
	binary.BigEndian.PutUint32(vh[288:292], 1)
	binary.BigEndian.PutUint32(vh[292:296], 1)
	// Malformed B-tree header node at block 1 (offset 4096).
	node := img[4096:8192]
	node[8] = 1                                    // kBTHeaderNode
	binary.BigEndian.PutUint16(node[10:12], 1)     // numRecords
	binary.BigEndian.PutUint16(node[32:34], 4096)  // nodeSize
	binary.BigEndian.PutUint32(node[36:40], 99999) // oversized totalNodes
	return img
}

func makeLzipValidSeed(multiMember bool) []byte {
	var buf bytes.Buffer
	drv := lzip.Driver{}
	writeMember := func(payload []byte) {
		w, err := drv.NewWriter(&buf, codec.Options{Level: 1, Concurrency: 1})
		if err != nil {
			return
		}
		_, _ = w.Write(payload)
		_ = w.Close()
	}
	writeMember([]byte("PackVector lzip fuzz seed member one 0123456789"))
	if multiMember {
		writeMember([]byte("PackVector lzip fuzz seed member two ABCDEFGHIJ"))
	}
	return buf.Bytes()
}

func makeGPTDiskSeed() []byte {
	img := make([]byte, 8192)
	// Protective MBR at LBA 0.
	img[446+4] = 0xee
	binary.LittleEndian.PutUint32(img[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(img[446+12:446+16], 15)
	img[510], img[511] = 0x55, 0xaa
	// GPT header at LBA 1 (offset 512).
	copy(img[512:520], "EFI PART")
	binary.LittleEndian.PutUint32(img[512+8:512+12], 0x00010000)
	binary.LittleEndian.PutUint32(img[512+12:512+16], 92)
	binary.LittleEndian.PutUint64(img[512+72:512+80], 2)   // partEntryLBA
	binary.LittleEndian.PutUint32(img[512+80:512+84], 4)   // numEntries
	binary.LittleEndian.PutUint32(img[512+84:512+88], 128) // entrySize
	// Entry 0 at LBA 2 (offset 1024): Linux filesystem GUID spanning LBA 4..15.
	ent := img[1024 : 1024+128]
	ent[0] = 0xaf
	binary.LittleEndian.PutUint64(ent[32:40], 4)
	binary.LittleEndian.PutUint64(ent[40:48], 15)
	copy(ent[56:64], []byte{'r', 0, 'o', 0, 'o', 0, 't', 0})
	return img
}

func makeMBREBRDiskSeed() []byte {
	img := make([]byte, 8192)
	// Primary partition 0 (FAT32) + extended partition 1 (type 0x05) at LBA 2.
	img[446+4] = 0x0c
	binary.LittleEndian.PutUint32(img[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(img[446+12:446+16], 1)
	img[446+16+4] = 0x05
	binary.LittleEndian.PutUint32(img[446+16+8:446+16+12], 2)
	binary.LittleEndian.PutUint32(img[446+16+12:446+16+16], 14)
	img[510], img[511] = 0x55, 0xaa
	// EBR at LBA 2 (offset 1024) pointing to logical partition at rel LBA 1 and self-loop link.
	ebr := img[1024:1536]
	ebr[446+4] = 0x83
	binary.LittleEndian.PutUint32(ebr[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(ebr[446+12:446+16], 4)
	ebr[446+16+4] = 0x05
	binary.LittleEndian.PutUint32(ebr[446+16+8:446+16+12], 0)
	ebr[510], ebr[511] = 0x55, 0xaa
	return img
}

func makeAPMDiskSeed() []byte {
	img := make([]byte, 8192)
	// Driver Descriptor Map at block 0.
	copy(img[0:2], "ER")
	binary.BigEndian.PutUint16(img[2:4], 512)
	// APM entry 1 at block 1 (offset 512).
	pm := img[512:1024]
	copy(pm[0:2], "PM")
	binary.BigEndian.PutUint32(pm[4:8], 1) // map entries
	binary.BigEndian.PutUint32(pm[8:12], 4)
	binary.BigEndian.PutUint32(pm[12:16], 8)
	copy(pm[16:48], "Macintosh")
	copy(pm[48:80], "Apple_HFS")
	return img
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
func FuzzEXT4Open(f *testing.F) {
	fuzzDriver(f, ext4.Driver{}, "fuzz.ext4", false, makeMalformedEXT4Seed())
}
func FuzzEROFSOpen(f *testing.F) { fuzzDriver(f, erofs.Driver{}, "fuzz.erofs", false) }
func FuzzNTFSOpen(f *testing.F) {
	fuzzDriver(f, ntfs.Driver{}, "fuzz.ntfs", false, makeMalformedNTFSSeed())
}
func FuzzCFBOpen(f *testing.F) { fuzzDriver(f, cfb.Driver{}, "fuzz.msi", false) }
func FuzzARJOpen(f *testing.F) {
	fuzzDriver(f, arj.Driver{}, "fuzz.arj", false, makeARJSFXSeed())
}
func FuzzHFSPlusOpen(f *testing.F) {
	fuzzDriver(f, hfsplus.Driver{}, "fuzz.hfs", false, makeMalformedHFSPlusSeed("H+"), makeMalformedHFSPlusSeed("HX"))
}
func FuzzLZHOpen(f *testing.F) { fuzzDriver(f, lzh.Driver{}, "fuzz.lzh", false) }
func FuzzUDFOpen(f *testing.F) { fuzzDriver(f, udf.Driver{}, "fuzz.iso", false) }
func FuzzWIMOpen(f *testing.F) { fuzzDriver(f, wim.Driver{}, "fuzz.wim", false) }

func FuzzLzipDecode(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{'L', 'Z', 'I', 'P', 1, 12})
	single := makeLzipValidSeed(false)
	f.Add(single)
	f.Add(makeLzipValidSeed(true))
	if len(single) > 8 {
		trunc := append([]byte(nil), single[:len(single)-5]...)
		f.Add(trunc)
		corrupt := append([]byte(nil), single...)
		corrupt[len(corrupt)-1] ^= 0xff
		f.Add(corrupt)
	}

	drv := lzip.Driver{}
	f.Fuzz(func(t *testing.T, data []byte) {
		if rc, err := drv.NewReader(bytes.NewReader(data), 1); err == nil {
			_, _ = io.CopyN(io.Discard, rc, 64<<10)
			_ = rc.Close()
		}
		if rc, err := drv.NewReaderAt(bytes.NewReader(data), int64(len(data)), 2); err == nil {
			_, _ = io.CopyN(io.Discard, rc, 64<<10)
			_ = rc.Close()
		}
	})
}

func FuzzPartitionedDiskOpen(f *testing.F) {
	f.Add([]byte{})
	f.Add(makeGPTDiskSeed())
	f.Add(makeMBREBRDiskSeed())
	f.Add(makeAPMDiskSeed())

	reg := vfs.NewRegistry()
	reg.Register(fat.Driver{})
	reg.Register(exfat.Driver{})
	reg.Register(ext4.Driver{})
	reg.Register(ntfs.Driver{})
	reg.Register(hfsplus.Driver{})

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		size := int64(len(data))
		_ = vfs.DiscoverDiskPartitions(r, size)

		ctx := context.Background()
		arReader, err := reg.Open(ctx, r, vfs.OpenOptions{
			Name: "fuzz_disk.img",
			Size: size,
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
