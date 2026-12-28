// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package squashfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestSquashFSv4ZstdOpenAndRead(t *testing.T) {
	// Build a minimal valid SquashFS v4.0 image with zstd-compressed file block + directory + symlink.
	var img bytes.Buffer
	img.Write(make([]byte, sqfsSuperblockLen)) // reserve superblock

	payload := bytes.Repeat([]byte("PackVector-SquashFS-Zstd-Block!"), 128)
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	compPayload := enc.EncodeAll(payload, nil)
	_ = enc.Close()

	dataStart := uint64(img.Len())
	img.Write(compPayload)

	// Inode table starts here.
	inodeTableStart := uint64(img.Len())
	var inodeData bytes.Buffer

	// Inode #1 (at offset 0): Basic File ("hello.txt")
	fileInodeOff := uint64(inodeData.Len())
	var fileHdr [32]byte
	binary.LittleEndian.PutUint16(fileHdr[0:2], inodeBasicFile)
	binary.LittleEndian.PutUint16(fileHdr[2:4], 0o644)
	binary.LittleEndian.PutUint32(fileHdr[8:12], 1700000000)
	binary.LittleEndian.PutUint32(fileHdr[12:16], 1)
	binary.LittleEndian.PutUint32(fileHdr[16:20], uint32(dataStart))
	binary.LittleEndian.PutUint32(fileHdr[20:24], invalidFrag)
	binary.LittleEndian.PutUint32(fileHdr[24:28], 0)
	binary.LittleEndian.PutUint32(fileHdr[28:32], uint32(len(payload)))
	inodeData.Write(fileHdr[:])
	// 1 compressed block size word (compressed bit = 0)
	var blkWord [4]byte
	binary.LittleEndian.PutUint32(blkWord[:], uint32(len(compPayload)))
	inodeData.Write(blkWord[:])

	// Inode #2: Basic Symlink ("latest" -> "hello.txt")
	symInodeOff := uint64(inodeData.Len())
	target := "hello.txt"
	var symHdr [24]byte
	binary.LittleEndian.PutUint16(symHdr[0:2], inodeBasicSym)
	binary.LittleEndian.PutUint16(symHdr[2:4], 0o777)
	binary.LittleEndian.PutUint32(symHdr[8:12], 1700000000)
	binary.LittleEndian.PutUint32(symHdr[12:16], 2)
	binary.LittleEndian.PutUint32(symHdr[16:20], 1)
	binary.LittleEndian.PutUint32(symHdr[20:24], uint32(len(target)))
	inodeData.Write(symHdr[:])
	inodeData.WriteString(target)

	// Directory table entries for root directory (2 entries: hello.txt + latest)
	var dirData bytes.Buffer
	var dh [12]byte
	binary.LittleEndian.PutUint32(dh[0:4], 1) // count - 1 = 1 (2 entries)
	binary.LittleEndian.PutUint32(dh[4:8], 0) // start_block = 0
	binary.LittleEndian.PutUint32(dh[8:12], 1)
	dirData.Write(dh[:])

	writeDirEnt := func(off uint16, typ uint16, name string) {
		var de [8]byte
		binary.LittleEndian.PutUint16(de[0:2], off)
		binary.LittleEndian.PutUint16(de[4:6], typ)
		binary.LittleEndian.PutUint16(de[6:8], uint16(len(name)-1))
		dirData.Write(de[:])
		dirData.WriteString(name)
	}
	writeDirEnt(uint16(fileInodeOff), inodeBasicFile, "hello.txt")
	writeDirEnt(uint16(symInodeOff), inodeBasicSym, "latest")

	// Inode #3: Root Basic Dir
	rootInodeOff := uint64(inodeData.Len())
	var rootHdr [32]byte
	binary.LittleEndian.PutUint16(rootHdr[0:2], inodeBasicDir)
	binary.LittleEndian.PutUint16(rootHdr[2:4], 0o755)
	binary.LittleEndian.PutUint32(rootHdr[8:12], 1700000000)
	binary.LittleEndian.PutUint32(rootHdr[12:16], 3)
	binary.LittleEndian.PutUint32(rootHdr[16:20], 0) // dir_block_start
	binary.LittleEndian.PutUint32(rootHdr[20:24], 2) // hard links
	binary.LittleEndian.PutUint16(rootHdr[24:26], uint16(dirData.Len()+3))
	binary.LittleEndian.PutUint16(rootHdr[26:28], 0) // block_offset
	inodeData.Write(rootHdr[:])

	// Write uncompressed metadata block for inodes (high bit 0x8000 = uncompressed)
	var mHdr [2]byte
	binary.LittleEndian.PutUint16(mHdr[:], uint16(inodeData.Len())|0x8000)
	img.Write(mHdr[:])
	img.Write(inodeData.Bytes())

	// Directory table starts here.
	dirTableStart := uint64(img.Len())
	binary.LittleEndian.PutUint16(mHdr[:], uint16(dirData.Len())|0x8000)
	img.Write(mHdr[:])
	img.Write(dirData.Bytes())

	raw := img.Bytes()
	binary.LittleEndian.PutUint32(raw[0:4], sqfsMagicLE)
	binary.LittleEndian.PutUint32(raw[4:8], 3)
	binary.LittleEndian.PutUint32(raw[8:12], 1700000000)
	binary.LittleEndian.PutUint32(raw[12:16], 131072) // 128 KiB block
	binary.LittleEndian.PutUint32(raw[16:20], 0)      // fragments
	binary.LittleEndian.PutUint16(raw[20:22], compZstd)
	binary.LittleEndian.PutUint16(raw[22:24], 17)
	binary.LittleEndian.PutUint16(raw[28:30], 4) // major 4
	binary.LittleEndian.PutUint16(raw[30:32], 0) // minor 0
	binary.LittleEndian.PutUint64(raw[32:40], rootInodeOff)
	binary.LittleEndian.PutUint64(raw[40:48], uint64(len(raw)))
	binary.LittleEndian.PutUint64(raw[64:72], inodeTableStart)
	binary.LittleEndian.PutUint64(raw[72:80], dirTableStart)
	binary.LittleEndian.PutUint64(raw[80:88], ^uint64(0))

	ctx := context.Background()
	r := bytes.NewReader(raw)
	probe := vfs.BuildProbeContext("rootfs.squashfs", int64(len(raw)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected SquashFS probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "rootfs.squashfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open SquashFS: %v", err)
	}
	defer ar.Close()

	if len(ar.Entries()) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(ar.Entries()), ar.Entries())
	}
	if ar.Entries()[0].Path != "hello.txt" || ar.Entries()[1].Path != "latest" || ar.Entries()[1].LinkTarget != "hello.txt" {
		t.Fatalf("unexpected entries: %+v", ar.Entries())
	}

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("zstd payload mismatch: len got %d want %d", len(got), len(payload))
	}

	// Verify Type-2 Linux AppImage (ELF64 stub + concatenated SquashFS v4 image) opens seamlessly.
	const elfStubLen = 4096
	elfStub := make([]byte, elfStubLen)
	copy(elfStub[0:4], []byte{0x7f, 'E', 'L', 'F'})
	elfStub[4] = 2                                          // ELF64
	elfStub[5] = 1                                          // Little-Endian
	binary.LittleEndian.PutUint64(elfStub[40:48], 4096-128) // e_shoff
	binary.LittleEndian.PutUint16(elfStub[58:60], 64)       // e_shentsize
	binary.LittleEndian.PutUint16(elfStub[60:62], 2)        // e_shnum -> elfEnd = 4096
	appImg := append(elfStub, raw...)

	arReader := bytes.NewReader(appImg)
	aProbe := vfs.BuildProbeContext("PackVector.AppImage", int64(len(appImg)), arReader)
	if sc := (Driver{}).Probe(ctx, aProbe); sc != 98 {
		t.Fatalf("expected AppImage SquashFS probe score 98, got %d", sc)
	}
	aAr, err := (Driver{}).Open(ctx, arReader, vfs.OpenOptions{Name: "PackVector.AppImage", Size: int64(len(appImg))})
	if err != nil {
		t.Fatalf("Open AppImage: %v", err)
	}
	defer aAr.Close()
	if len(aAr.Entries()) != 2 || aAr.Entries()[0].Path != "hello.txt" {
		t.Fatalf("unexpected AppImage entries: %+v", aAr.Entries())
	}
	arc, err := aAr.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	aGot, _ := io.ReadAll(arc)
	_ = arc.Close()
	if !bytes.Equal(aGot, payload) {
		t.Fatalf("AppImage payload mismatch")
	}
}
