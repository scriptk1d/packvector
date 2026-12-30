// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package udf

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func verifyUDFDescriptorCRC(t *testing.T, desc []byte, wantTag uint16, wantLoc uint32) {
	t.Helper()
	if !checkUDFTag(desc, wantTag) {
		t.Fatalf("invalid UDF tag at loc %d: got tag %d want %d", wantLoc, binary.LittleEndian.Uint16(desc[0:2]), wantTag)
	}
	gotLoc := binary.LittleEndian.Uint32(desc[12:16])
	if gotLoc != wantLoc {
		t.Fatalf("TagLocation mismatch for tag %d: got %d want %d", wantTag, gotLoc, wantLoc)
	}
	crcLen := int(binary.LittleEndian.Uint16(desc[10:12]))
	if 16+crcLen > len(desc) {
		t.Fatalf("invalid CRC length %d for tag %d", crcLen, wantTag)
	}
	wantCRC := binary.LittleEndian.Uint16(desc[8:10])
	if gotCRC := udfCRCITU(desc[16 : 16+crcLen]); gotCRC != wantCRC {
		t.Fatalf("CRC-ITU mismatch for tag %d at loc %d: got %#x want %#x", wantTag, wantLoc, gotCRC, wantCRC)
	}
}

func TestUDFWriteRoundTripAndECMA167Validation(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok || caps.FormatID != "udf" || caps.MinLevel != 0 || caps.MaxLevel != 0 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected UDF WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	var out bytes.Buffer
	w, err := vfs.DefaultRegistry.Create(ctx, "udf", &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Registry.Create(udf): %v", err)
	}
	if err := w.SetComment("PV_UDF_102"); err != nil {
		t.Fatalf("SetComment: %v", err)
	}

	mtime := time.Date(2025, 9, 14, 18, 22, 40, 0, time.UTC)
	uniLatin := "docs/caf\u00e9-latin1.txt"
	uniUTF16 := "docs/unicode-\u03b1\u03b2-\u4e2d\u6587.txt"

	type fileSpec struct {
		body []byte
		mode fs.FileMode
		uid  int
		gid  int
	}
	files := map[string]fileSpec{
		"README.txt":          {body: []byte("inline udf file <= 1872B"), mode: 0o644, uid: 1000, gid: 1000},
		"empty.dat":           {body: nil, mode: 0o600, uid: 500, gid: 500},
		"bin/tool":            {body: bytes.Repeat([]byte("UDF-LONG-AD-EXTENT-"), 250), mode: fs.ModeSetuid | 0o755, uid: 0, gid: 0},
		"shared/drop":         {body: []byte("sticky test"), mode: fs.ModeSticky | 0o750, uid: 1001, gid: 1002},
		uniLatin:              {body: []byte("cs0 compression id 8 payload"), mode: 0o644, uid: 1000, gid: 1000},
		uniUTF16:              {body: []byte("cs0 compression id 16 utf16be payload"), mode: 0o640, uid: 1000, gid: 1000},
		"nested/a/b/deep.bin": {body: bytes.Repeat([]byte{0xab, 0xcd, 0xef, 0x01}, 1200), mode: 0o644, uid: 42, gid: 84},
	}

	// Add 45 entries inside "many/" so the directory FID stream exceeds 1872B and uses long_ad blocks.
	for i := range 45 {
		name := fmt.Sprintf("many/entry_%03d_with_longer_udf_fid_name.bin", i)
		files[name] = fileSpec{
			body: []byte(fmt.Sprintf("many-payload-%03d", i)),
			mode: 0o644,
			uid:  1000,
			gid:  1000,
		}
	}

	for name, spec := range files {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			UncompressedSize: int64(len(spec.body)),
			Mode:             spec.mode,
			UID:              spec.uid,
			GID:              spec.gid,
			ModTime:          mtime,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry(%s): %v", name, cErr)
		}
		if len(spec.body) > 0 {
			if _, wErr := wc.Write(spec.body); wErr != nil {
				t.Fatalf("Write(%s): %v", name, wErr)
			}
		}
		if clErr := wc.Close(); clErr != nil {
			t.Fatalf("Close(%s): %v", name, clErr)
		}
	}

	symlinks := map[string]string{
		"bin/rel-link":   "tool",
		"bin/abs-link":   "/usr/bin/env",
		"bin/par-link":   "../README.txt",
		"bin/dot-link":   "./tool",
		"bin/root-link":  "/",
		"bin/uni-\u03b1": "../" + uniUTF16,
	}
	for name, target := range symlinks {
		swc, sErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:       name,
			Mode:       fs.ModeSymlink | 0o777,
			LinkTarget: target,
			UID:        1000,
			GID:        1000,
			ModTime:    mtime,
		})
		if sErr != nil {
			t.Fatalf("CreateEntry(symlink %s): %v", name, sErr)
		}
		_ = swc.Close()
	}

	dwc, err := w.CreateEntry(ctx, vfs.EntryHeader{
		Path:    "empty_dir",
		Mode:    fs.ModeDir | 0o750,
		UID:     1000,
		GID:     1000,
		ModTime: mtime,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = dwc.Close()

	if err := w.Close(); err != nil {
		t.Fatalf("Close UDF writer: %v", err)
	}

	raw := out.Bytes()
	const secSz = 2048
	if len(raw)%secSz != 0 {
		t.Fatalf("UDF image size %d not a multiple of 2048", len(raw))
	}
	totalSectors := uint32(len(raw) / secSz)

	// 1. Validate VRS (BEA01, NSR02, TEA01) at sectors 16..18.
	if string(raw[16*secSz+1:16*secSz+6]) != "BEA01" ||
		string(raw[17*secSz+1:17*secSz+6]) != "NSR02" ||
		string(raw[18*secSz+1:18*secSz+6]) != "TEA01" {
		t.Fatalf("invalid VRS sequence at sectors 16..18")
	}

	// 2. Validate Main VDS (32..37), Reserve VDS (48..53), LVID (64), TD (65), AVDPs (256 and last LBA).
	vdsTags := []uint16{tagPrimaryVolDesc, tagImplUseVolDesc, tagPartitionDesc, tagLogicalVolDesc, tagUnallocSpaceDesc, tagTerminatingDesc}
	for i, tag := range vdsTags {
		mLBA := uint32(udfMVDSLBA + i)
		rLBA := uint32(udfRVDSLBA + i)
		verifyUDFDescriptorCRC(t, raw[mLBA*secSz:(mLBA+1)*secSz], tag, mLBA)
		verifyUDFDescriptorCRC(t, raw[rLBA*secSz:(rLBA+1)*secSz], tag, rLBA)
	}
	verifyUDFDescriptorCRC(t, raw[udfLVIDLBA*secSz:(udfLVIDLBA+1)*secSz], tagLogicalVolInteg, udfLVIDLBA)
	verifyUDFDescriptorCRC(t, raw[(udfLVIDLBA+1)*secSz:(udfLVIDLBA+2)*secSz], tagTerminatingDesc, udfLVIDLBA+1)
	verifyUDFDescriptorCRC(t, raw[udfAVDP1LBA*secSz:(udfAVDP1LBA+1)*secSz], tagAnchorVolDescPtr, udfAVDP1LBA)
	verifyUDFDescriptorCRC(t, raw[(totalSectors-1)*secSz:totalSectors*secSz], tagAnchorVolDescPtr, totalSectors-1)

	// 3. Validate FSD (Partition LBA 0) and Root FE (Partition LBA 1) + parent ".." FID.
	fsdSec := raw[udfPartStartLBA*secSz : (udfPartStartLBA+1)*secSz]
	verifyUDFDescriptorCRC(t, fsdSec, tagFileSetDesc, 0)
	rootFELBA := binary.LittleEndian.Uint32(fsdSec[404:408])
	rootFE := raw[(udfPartStartLBA+rootFELBA)*secSz : (udfPartStartLBA+rootFELBA+1)*secSz]
	verifyUDFDescriptorCRC(t, rootFE, tagFileEntry, rootFELBA)

	// Root FE uses inline FIDs, check parent ".." FID (chars=0x0A, L_FI=0, TagLocation=rootFELBA).
	rootLAD := int(binary.LittleEndian.Uint32(rootFE[172:176]))
	rootFIDs := rootFE[176 : 176+rootLAD]
	verifyUDFDescriptorCRC(t, rootFIDs[:40], tagFileIdentifier, rootFELBA)
	if rootFIDs[18] != 0x0a || rootFIDs[19] != 0 {
		t.Fatalf("invalid root parent '..' FID: chars=%#x L_FI=%d", rootFIDs[18], rootFIDs[19])
	}

	// Verify "many/" directory uses long_ad (allocMode == 1) and check its FID CRCs.
	// Find "many" FID inside rootFIDs.
	var manyFELBA uint32
	for pos := 0; pos+38 <= len(rootFIDs); {
		lFI := int(rootFIDs[pos+19])
		lIU := int(binary.LittleEndian.Uint16(rootFIDs[pos+36 : pos+38]))
		recLen := (38 + lIU + lFI + 3) &^ 3
		if rootFIDs[pos+18]&0x08 == 0 && decodeOSTACS0(rootFIDs[pos+38+lIU:pos+38+lIU+lFI]) == "many" {
			manyFELBA = binary.LittleEndian.Uint32(rootFIDs[pos+24 : pos+28])
			break
		}
		pos += recLen
	}
	if manyFELBA == 0 {
		t.Fatalf("could not locate 'many' directory FID in root")
	}
	manyFE := raw[(udfPartStartLBA+manyFELBA)*secSz : (udfPartStartLBA+manyFELBA+1)*secSz]
	verifyUDFDescriptorCRC(t, manyFE, tagFileEntry, manyFELBA)
	if binary.LittleEndian.Uint16(manyFE[34:36])&0x07 != 1 {
		t.Fatalf("expected 'many/' directory to use allocMode=1 (long_ad)")
	}
	manyDataLen := int(binary.LittleEndian.Uint32(manyFE[176:180]))
	manyDataLBA := binary.LittleEndian.Uint32(manyFE[180:184])
	manyDataOff := (int(udfPartStartLBA) + int(manyDataLBA)) * secSz
	manyFIDs := raw[manyDataOff : manyDataOff+manyDataLen]
	fidCount := 0
	for pos := 0; pos+38 <= len(manyFIDs); {
		lFI := int(manyFIDs[pos+19])
		lIU := int(binary.LittleEndian.Uint16(manyFIDs[pos+36 : pos+38]))
		recLen := (38 + lIU + lFI + 3) &^ 3
		wantTagLoc := manyDataLBA + uint32(pos/secSz)
		verifyUDFDescriptorCRC(t, manyFIDs[pos:pos+recLen], tagFileIdentifier, wantTagLoc)
		fidCount++
		pos += recLen
	}
	if fidCount != 46 { // 1 parent ".." + 45 children
		t.Fatalf("expected 46 FIDs in 'many/', got %d", fidCount)
	}

	// 4. Open via Driver and verify Probe, Comment, POSIX modes, UID/GID, ModTime, symlinks, payloads.
	r := bytes.NewReader(raw)
	if sc := drv.Probe(ctx, vfs.BuildProbeContext("disc.udf", int64(len(raw)), r)); sc != 105 {
		t.Fatalf("expected UDF probe score 105, got %d", sc)
	}
	ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "disc.udf", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open written UDF: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_UDF_102" {
		t.Fatalf("expected comment PV_UDF_102, got %q", ar.Comment())
	}

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}

	if ed, ok := byPath["empty_dir/"]; !ok || !ed.IsDir() || ed.Mode.Perm() != 0o750 || ed.UID != 1000 || ed.GID != 1000 {
		t.Fatalf("unexpected empty_dir/ entry: ok=%v entry=%+v", ok, ed)
	}

	for name, spec := range files {
		e, ok := byPath[name]
		if !ok {
			t.Fatalf("missing written entry %q", name)
		}
		if e.UncompressedSize != int64(len(spec.body)) {
			t.Fatalf("size mismatch for %q: got %d want %d", name, e.UncompressedSize, len(spec.body))
		}
		if e.Mode != spec.mode {
			t.Fatalf("mode mismatch for %q: got %v want %v", name, e.Mode, spec.mode)
		}
		if e.UID != spec.uid || e.GID != spec.gid {
			t.Fatalf("uid/gid mismatch for %q: got (%d,%d) want (%d,%d)", name, e.UID, e.GID, spec.uid, spec.gid)
		}
		if !e.ModTime.Equal(mtime) {
			t.Fatalf("modtime mismatch for %q: got %v want %v", name, e.ModTime, mtime)
		}
		rc, oErr := ar.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatalf("OpenEntry(%s): %v", name, oErr)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, spec.body) {
			t.Fatalf("payload mismatch for %q", name)
		}
	}

	for name, wantTarget := range symlinks {
		e, ok := byPath[name]
		if !ok || !e.IsSymlink() || e.LinkTarget != wantTarget {
			t.Fatalf("symlink mismatch for %q: ok=%v entry=%+v wantTarget=%q", name, ok, e, wantTarget)
		}
	}

	// 5. Verify Reserve VDS fallback works if Main VDS is wiped and first AVDP is wiped (uses trailing AVDP).
	resOnly := append([]byte(nil), raw...)
	clear(resOnly[udfMVDSLBA*secSz : (udfMVDSLBA+udfVDSSectors)*secSz])
	clear(resOnly[udfAVDP1LBA*secSz : (udfAVDP1LBA+1)*secSz])
	arRes, err := drv.Open(ctx, bytes.NewReader(resOnly), vfs.OpenOptions{Name: "reserve.udf", Size: int64(len(resOnly))})
	if err != nil {
		t.Fatalf("Open via Reserve VDS + trailing AVDP: %v", err)
	}
	defer arRes.Close()
	if len(arRes.Entries()) != len(ar.Entries()) {
		t.Fatalf("Reserve VDS entry count mismatch: got %d want %d", len(arRes.Entries()), len(ar.Entries()))
	}
}

func TestUDFEdgeCasesAndAllocExtentContinuation(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	// Empty UDF image must mount cleanly with 0 entries.
	var emptyBuf bytes.Buffer
	w, err := drv.Create(ctx, &emptyBuf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	emptyRaw := emptyBuf.Bytes()
	ear, err := drv.Open(ctx, bytes.NewReader(emptyRaw), vfs.OpenOptions{Name: "empty.udf", Size: int64(len(emptyRaw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ear.Close()
	if len(ear.Entries()) != 0 {
		t.Fatalf("expected 0 entries in empty UDF image, got %d", len(ear.Entries()))
	}

	// Verify buildLongADsWithContinuation builds valid Tag 258 continuation extents when > 117 extents are needed.
	hugeSize := uint64(120) * uint64(udfMaxLongADLen)
	inlineAD, contBlocks := buildLongADsWithContinuation(100, hugeSize, 50)
	if len(inlineAD) != 117*16 {
		t.Fatalf("expected 117 inline long_ads (1872B), got %d bytes", len(inlineAD))
	}
	contAD := parseLongAD(inlineAD[116*16 : 117*16])
	if contAD.extType() != 3 || contAD.lba != 50 {
		t.Fatalf("expected continuation long_ad (type 3, LBA 50), got %+v", contAD)
	}
	if len(contBlocks) != int(udfSectorSize) {
		t.Fatalf("expected 1 AllocExtentDesc sector, got %d bytes", len(contBlocks))
	}
	verifyUDFDescriptorCRC(t, contBlocks, tagAllocExtentDesc, 50)
	if dLen := binary.LittleEndian.Uint32(contBlocks[20:24]); dLen != 4*16 {
		t.Fatalf("expected 4 continuation long_ads (64 bytes), got %d", dLen)
	}
}

func TestUDFSpoolDiskSpillAndCleanup(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)
	t.Setenv("TMP", tempDir)
	t.Setenv("TEMP", tempDir)

	ctx := context.Background()
	drv := Driver{}
	const payloadSize = 17 << 20
	payload := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF}, payloadSize/4)

	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew1, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "big_udf.bin", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew1.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := ew1.Close(); err != nil {
		t.Fatal(err)
	}
	ew2, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "note.txt", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew2.Write([]byte("udf-tail")); err != nil {
		t.Fatal(err)
	}
	if err := ew2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	leftovers, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected all spilled UDF temp files cleaned up, found %d", len(leftovers))
	}

	raw := out.Bytes()
	r, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "spill.udf", Size: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(r.Entries()) != 2 || r.Entries()[0].UncompressedSize != payloadSize {
		t.Fatalf("unexpected UDF entries after >16MiB spill: %+v", r.Entries())
	}
	rc, err := r.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("spilled UDF payload mismatch: err=%v len=%d", err, len(got))
	}
}
