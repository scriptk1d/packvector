// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ntfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type ntfsVerifySink struct {
	payloads map[string][]byte
	dirs     map[string]bool
}

func (s *ntfsVerifySink) ThreadSafe() bool { return false }

func (s *ntfsVerifySink) ConsumeEntry(_ context.Context, entry *vfs.Entry, r io.Reader) error {
	if entry.IsDir() {
		s.dirs[entry.Path] = true
		return nil
	}
	var data []byte
	if r != nil {
		var err error
		data, err = io.ReadAll(r)
		if err != nil {
			return err
		}
	}
	s.payloads[entry.Path] = data
	return nil
}

type failAfterWriter struct {
	limit int
	wrote int
}

func (f *failAfterWriter) Write(p []byte) (int, error) {
	if f.wrote+len(p) > f.limit {
		return 0, errors.New("injected output write failure")
	}
	f.wrote += len(p)
	return len(p), nil
}

func optionalExternalNTFSVerify(t *testing.T, img []byte) {
	t.Helper()
	bin7z := ""
	for _, cand := range []string{"7zz", "7z", "7za"} {
		if p, err := exec.LookPath(cand); err == nil {
			bin7z = p
			break
		}
	}
	if bin7z == "" {
		t.Log("7z/7zz not available, skipping optional external NTFS check")
		return
	}
	p := filepath.Join(t.TempDir(), "verify.ntfs")
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin7z, "l", "-tntfs", p).CombinedOutput()
	if err != nil {
		t.Fatalf("%s l -tntfs failed: %v\n%s", bin7z, err, string(out))
	}
}

func undoINDXUSAFixup(t *testing.T, blk []byte) []byte {
	t.Helper()
	if len(blk) != ntfsIndexBlockSize || string(blk[0:4]) != "INDX" {
		t.Fatalf("invalid INDX magic: %q", blk[0:4])
	}
	cp := bytes.Clone(blk)
	usaOff := int(binary.LittleEndian.Uint16(cp[4:6]))
	usaCount := int(binary.LittleEndian.Uint16(cp[6:8]))
	if usaOff != 40 || usaCount != 9 {
		t.Fatalf("unexpected INDX USA header: off=%d count=%d", usaOff, usaCount)
	}
	usn := binary.LittleEndian.Uint16(cp[usaOff : usaOff+2])
	if usn == 0 {
		t.Fatalf("INDX USN must be non-zero")
	}
	for i := 1; i < usaCount; i++ {
		secEnd := i * ntfsSectorSize
		if got := binary.LittleEndian.Uint16(cp[secEnd-2 : secEnd]); got != usn {
			t.Fatalf("INDX sector %d end USN mismatch: got %#x want %#x", i, got, usn)
		}
		copy(cp[secEnd-2:secEnd], cp[usaOff+i*2:usaOff+i*2+2])
	}
	return cp
}

// verifyNTFSVolumeAndBTrees performs strict NTFS v3.1 specification checks on boot sectors,
// $MFT, $MFTMirr, $UpCase, $Bitmap, all USA fixups, and recursive $I30 directory B-trees.
func verifyNTFSVolumeAndBTrees(t *testing.T, raw []byte, wantLabel string) {
	t.Helper()
	if len(raw) < 40*ntfsClusterSize || len(raw)%ntfsClusterSize != 0 {
		t.Fatalf("invalid NTFS image size %d", len(raw))
	}

	// 1. Boot Sector & Backup Boot Sector.
	boot := raw[0:ntfsSectorSize]
	backupBoot := raw[len(raw)-ntfsSectorSize:]
	if !bytes.Equal(boot, backupBoot) {
		t.Fatalf("Backup Boot Sector at final sector does not match Primary Boot Sector")
	}
	if string(boot[3:11]) != "NTFS    " {
		t.Fatalf("invalid NTFS OEM ID: %q", string(boot[3:11]))
	}
	bps := binary.LittleEndian.Uint16(boot[11:13])
	spc := boot[13]
	totalSectors := binary.LittleEndian.Uint64(boot[40:48])
	mftLCN := binary.LittleEndian.Uint64(boot[48:56])
	mftMirrLCN := binary.LittleEndian.Uint64(boot[56:64])
	cpMFT := boot[64]
	cpIdx := boot[68]
	volSerial := binary.LittleEndian.Uint64(boot[72:80])

	if bps != ntfsSectorSize || spc != ntfsSPC || cpMFT != ntfsClustersPerMFT || cpIdx != ntfsClustersPerIndex {
		t.Fatalf("unexpected BPB geometry: bps=%d spc=%d cpMFT=%#x cpIdx=%d", bps, spc, cpMFT, cpIdx)
	}
	if boot[510] != 0x55 || boot[511] != 0xaa {
		t.Fatalf("missing 0xAA55 boot sector trailer")
	}
	if volSerial == 0 || mftLCN != 2 || mftMirrLCN <= mftLCN {
		t.Fatalf("invalid serial/MFT LCNs: serial=%#x mft=%d mirr=%d", volSerial, mftLCN, mftMirrLCN)
	}
	if (totalSectors+1)*ntfsSectorSize != uint64(len(raw)) {
		t.Fatalf("totalSectors=%d does not match image len=%d", totalSectors, len(raw))
	}
	totalClusters := totalSectors / ntfsSPC

	// 2. Verify $MFT records #0..#11 and $MFTMirr.
	mftRec0 := bytes.Clone(raw[mftLCN*ntfsClusterSize : mftLCN*ntfsClusterSize+ntfsMFTRecSize])
	if err := applyUSAFixup(mftRec0); err != nil {
		t.Fatalf("applyUSAFixup(rec0): %v", err)
	}
	mft0Meta, ok := parseMFTRecord(0, mftRec0)
	if !ok || mft0Meta.data.isResident || len(mft0Meta.data.runs) != 1 || mft0Meta.data.runs[0].lcn != int64(mftLCN) {
		t.Fatalf("invalid $MFT record 0: ok=%v meta=%+v", ok, mft0Meta)
	}
	mftClusters := uint64(mft0Meta.data.runs[0].clusters)
	mftBytes := mftClusters * ntfsClusterSize
	mftStart := mftLCN * ntfsClusterSize
	if !bytes.Equal(raw[mftStart:mftStart+ntfsClusterSize], raw[mftMirrLCN*ntfsClusterSize:(mftMirrLCN+1)*ntfsClusterSize]) {
		t.Fatalf("$MFTMirr does not match first 4096B of $MFT")
	}

	// Track every cluster we expect marked allocated in volume $Bitmap.
	expectedAlloc := make([]bool, totalClusters)
	markRange := func(start, count uint64) {
		for c := start; c < start+count; c++ {
			if c >= totalClusters {
				t.Fatalf("extent [%d,+%d) exceeds totalClusters=%d", start, count, totalClusters)
			}
			if expectedAlloc[c] {
				t.Fatalf("cluster %d double-allocated!", c)
			}
			expectedAlloc[c] = true
		}
	}

	totalRecords := mftBytes / ntfsMFTRecSize
	if totalRecords < ntfsFirstUserRecord {
		t.Fatalf("expected >= %d MFT records, got %d", ntfsFirstUserRecord, totalRecords)
	}

	var (
		bitmapRuns       []dataRun
		bitmapSize       int64
		upCaseRuns       []dataRun
		upCaseSize       int64
		mftBitmapRuns    []dataRun
		mftBitmapBody    []byte
		childrenByParent = make(map[uint64]map[uint64]string)
		dirIndexInfo     = make(map[uint64]struct {
			irBody []byte
			iaRuns []dataRun
			bmBody []byte
			bmRuns []dataRun
		})
	)

	// Helper to iterate all attributes in a fixed-up MFT record.
	for recNum := uint64(0); recNum < totalRecords; recNum++ {
		off := mftStart + recNum*ntfsMFTRecSize
		rec := bytes.Clone(raw[off : off+ntfsMFTRecSize])
		if string(rec[0:4]) != "FILE" {
			t.Fatalf("MFT record %d missing FILE magic", recNum)
		}
		usaOff := binary.LittleEndian.Uint16(rec[4:6])
		usaCnt := binary.LittleEndian.Uint16(rec[6:8])
		if usaOff != 48 || usaCnt != 3 {
			t.Fatalf("MFT record %d unexpected USA off=%d cnt=%d", recNum, usaOff, usaCnt)
		}
		if binary.LittleEndian.Uint32(rec[44:48]) != uint32(recNum) {
			t.Fatalf("MFT record %d bad self record number %d", recNum, binary.LittleEndian.Uint32(rec[44:48]))
		}
		if err := applyUSAFixup(rec); err != nil {
			t.Fatalf("MFT record %d USA fixup failed: %v", recNum, err)
		}
		flags := binary.LittleEndian.Uint16(rec[22:24])
		if recNum >= 12 && recNum < ntfsFirstUserRecord && flags != 0 {
			t.Fatalf("reserved MFT record %d should be unused, got flags=%#x", recNum, flags)
		}
		if recNum < 12 && flags&ntfsMFTFlagInUse == 0 {
			t.Fatalf("metafile MFT record %d not in use", recNum)
		}
		if flags&ntfsMFTFlagInUse == 0 {
			continue
		}

		meta, valid := parseMFTRecord(recNum, rec)
		if !valid {
			t.Fatalf("MFT record %d failed parseMFTRecord", recNum)
		}
		if recNum != ntfsRootRecordNum {
			for _, lnk := range meta.links {
				if childrenByParent[lnk.parentRef] == nil {
					childrenByParent[lnk.parentRef] = make(map[uint64]string)
				}
				childrenByParent[lnk.parentRef][recNum] = lnk.name
			}
		}
		if recNum == 3 {
			if gotLbl := parseVolumeName(rec); gotLbl != wantLabel {
				t.Fatalf("$Volume label = %q, want %q", gotLbl, wantLabel)
			}
			// Verify $VOLUME_INFORMATION == NTFS 3.1
			attrOff := int(binary.LittleEndian.Uint16(rec[20:22]))
			foundVolInfo := false
			for attrOff+16 <= len(rec) {
				at := binary.LittleEndian.Uint32(rec[attrOff : attrOff+4])
				if at == ntfsAttrEnd {
					break
				}
				al := int(binary.LittleEndian.Uint32(rec[attrOff+4 : attrOff+8]))
				if at == ntfsAttrVolInfo && rec[attrOff+8] == 0 {
					vo := int(binary.LittleEndian.Uint16(rec[attrOff+20 : attrOff+22]))
					vl := int(binary.LittleEndian.Uint32(rec[attrOff+16 : attrOff+20]))
					if vl >= 12 && rec[attrOff+vo+8] == 3 && rec[attrOff+vo+9] == 1 {
						foundVolInfo = true
					}
				}
				attrOff += al
			}
			if !foundVolInfo {
				t.Fatalf("$Volume missing NTFS 3.1 $VOLUME_INFORMATION")
			}
		}

		// Mark non-resident extents ($DATA, $BITMAP, $INDEX_ALLOCATION) in expectedAlloc.
		attrOff := int(binary.LittleEndian.Uint16(rec[20:22]))
		var (
			irBody []byte
			iaRuns []dataRun
			bmBody []byte
			bmRuns []dataRun
		)
		for attrOff >= 42 && attrOff+16 <= len(rec) {
			at := binary.LittleEndian.Uint32(rec[attrOff : attrOff+4])
			if at == ntfsAttrEnd {
				break
			}
			al := int(binary.LittleEndian.Uint32(rec[attrOff+4 : attrOff+8]))
			if al < 16 || attrOff+al > len(rec) {
				t.Fatalf("MFT record %d corrupt attr length %d", recNum, al)
			}
			nonRes := rec[attrOff+8]
			nameLen := rec[attrOff+9]
			var attrName string
			if nameLen > 0 {
				nOff := int(binary.LittleEndian.Uint16(rec[attrOff+10 : attrOff+12]))
				attrName = decodeUTF16LE(rec[attrOff+nOff : attrOff+nOff+int(nameLen)*2])
			}
			if nonRes == 1 {
				runsOff := int(binary.LittleEndian.Uint16(rec[attrOff+32 : attrOff+34]))
				runs := decodeDataRuns(rec[attrOff+runsOff : attrOff+al])
				realSz := int64(binary.LittleEndian.Uint64(rec[attrOff+48 : attrOff+56]))
				for _, r := range runs {
					if r.lcn >= 0 && r.clusters > 0 {
						markRange(uint64(r.lcn), uint64(r.clusters))
					}
				}
				switch {
				case recNum == 0 && at == ntfsAttrBitmap && attrName == "":
					mftBitmapRuns = runs
				case recNum == 6 && at == ntfsAttrData && attrName == "":
					bitmapRuns, bitmapSize = runs, realSz
				case recNum == 10 && at == ntfsAttrData && attrName == "":
					upCaseRuns, upCaseSize = runs, realSz
				case at == ntfsAttrIndexAlloc && attrName == "$I30":
					iaRuns = runs
				case at == ntfsAttrBitmap && attrName == "$I30":
					bmRuns = runs
				}
			} else {
				vo := int(binary.LittleEndian.Uint16(rec[attrOff+20 : attrOff+22]))
				vl := int(binary.LittleEndian.Uint32(rec[attrOff+16 : attrOff+20]))
				body := rec[attrOff+vo : attrOff+vo+vl]
				if recNum == 0 && at == ntfsAttrBitmap && attrName == "" {
					mftBitmapBody = body
				} else if at == ntfsAttrIndexRoot && attrName == "$I30" {
					irBody = body
				} else if at == ntfsAttrBitmap && attrName == "$I30" {
					bmBody = body
				}
			}
			attrOff += al
		}

		if meta.isDir && len(irBody) > 0 && binary.LittleEndian.Uint32(irBody[0:4]) == ntfsAttrFileName {
			dirIndexInfo[recNum] = struct {
				irBody []byte
				iaRuns []dataRun
				bmBody []byte
				bmRuns []dataRun
			}{irBody: irBody, iaRuns: iaRuns, bmBody: bmBody, bmRuns: bmRuns}
		}
	}

	if len(mftBitmapBody) == 0 && len(mftBitmapRuns) == 0 {
		t.Fatalf("missing $MFT $BITMAP attribute")
	}
	for dirRec, di := range dirIndexInfo {
		verifyDirectoryIndexBTree(t, dirRec, raw, di.irBody, di.iaRuns, di.bmBody, di.bmRuns, childrenByParent[dirRec])
	}

	// 3. Verify $UpCase 65536 UTF-16LE entries.
	if upCaseSize != 65536*2 || len(upCaseRuns) != 1 || upCaseRuns[0].clusters != 32 {
		t.Fatalf("unexpected $UpCase size=%d runs=%+v", upCaseSize, upCaseRuns)
	}
	upOff := uint64(upCaseRuns[0].lcn) * ntfsClusterSize
	upRaw := raw[upOff : upOff+uint64(upCaseSize)]
	if binary.LittleEndian.Uint16(upRaw['a'*2:'a'*2+2]) != 'A' ||
		binary.LittleEndian.Uint16(upRaw['\u00e9'*2:'\u00e9'*2+2]) != '\u00c9' ||
		binary.LittleEndian.Uint16(upRaw['\u03b1'*2:'\u03b1'*2+2]) != '\u0391' {
		t.Fatalf("$UpCase table entries invalid")
	}

	// 4. Verify $Bitmap matches expectedAlloc for every cluster 0..totalClusters-1 and trailing bits=1.
	if len(bitmapRuns) == 0 || bitmapSize < int64((totalClusters+7)/8) {
		t.Fatalf("invalid volume $Bitmap: size=%d runs=%+v", bitmapSize, bitmapRuns)
	}
	bmOff := uint64(bitmapRuns[0].lcn) * ntfsClusterSize
	bm := raw[bmOff : bmOff+uint64(bitmapSize)]
	for c := uint64(0); c < totalClusters; c++ {
		got := bm[c/8]&(1<<(c%8)) != 0
		if got != expectedAlloc[c] {
			t.Fatalf("$Bitmap mismatch at cluster %d: got=%v want=%v", c, got, expectedAlloc[c])
		}
	}
	for c := totalClusters; c < uint64(bitmapSize)*8; c++ {
		if bm[c/8]&(1<<(c%8)) == 0 {
			t.Fatalf("$Bitmap trailing padding bit %d should be 1", c)
		}
	}
}

func verifyDirectoryIndexBTree(t *testing.T, recNum uint64, raw, irBody []byte, iaRuns []dataRun, bmBody []byte, bmRuns []dataRun, wantChildren map[uint64]string) {
	t.Helper()
	if len(irBody) < 32 {
		t.Fatalf("dir %d $INDEX_ROOT too short: %d", recNum, len(irBody))
	}
	irFlags := irBody[28]
	entriesOff := 16 + int(binary.LittleEndian.Uint32(irBody[16:20]))

	type idxKey struct {
		ref uint64
		u16 []uint16
	}
	parseNodeEntries := func(buf []byte, off int, expectInternal bool) (keys []idxKey, childVCNs []int64) {
		for off+16 <= len(buf) {
			eLen := int(binary.LittleEndian.Uint16(buf[off+8 : off+10]))
			keyLen := int(binary.LittleEndian.Uint16(buf[off+10 : off+12]))
			eFlags := binary.LittleEndian.Uint16(buf[off+12 : off+14])
			if eLen < 16 || off+eLen > len(buf) {
				t.Fatalf("dir %d invalid index entry len %d at off %d", recNum, eLen, off)
			}
			hasNode := eFlags&ntfsIndexEntryNode != 0
			isEnd := eFlags&ntfsIndexEntryEnd != 0
			if hasNode != expectInternal {
				t.Fatalf("dir %d index entry subnode flag=%v want %v", recNum, hasNode, expectInternal)
			}
			if hasNode {
				childVCNs = append(childVCNs, int64(binary.LittleEndian.Uint64(buf[off+eLen-8:off+eLen])))
			}
			if isEnd {
				return keys, childVCNs
			}
			ref := binary.LittleEndian.Uint64(buf[off:off+8]) & 0x0000ffffffffffff
			fn := buf[off+16 : off+16+keyLen]
			fnLen := int(fn[64])
			u16 := make([]uint16, fnLen)
			for i := range fnLen {
				u16[i] = binary.LittleEndian.Uint16(fn[66+i*2 : 68+i*2])
			}
			keys = append(keys, idxKey{ref: ref, u16: u16})
			off += eLen
		}
		t.Fatalf("dir %d index node missing END entry", recNum)
		return nil, nil
	}

	var ordered []idxKey
	if irFlags == 0 {
		if len(iaRuns) > 0 {
			t.Fatalf("dir %d small index should not have $INDEX_ALLOCATION", recNum)
		}
		ordered, _ = parseNodeEntries(irBody, entriesOff, false)
	} else {
		// Spilled B-tree: load all INDX blocks from $INDEX_ALLOCATION runs and verify $BITMAP.
		if len(iaRuns) == 0 {
			t.Fatalf("dir %d large index missing $INDEX_ALLOCATION", recNum)
		}
		var indxBlocks [][]byte
		for _, r := range iaRuns {
			for c := int64(0); c < r.clusters; c++ {
				off := (r.lcn + c) * ntfsClusterSize
				fixed := undoINDXUSAFixup(t, raw[off:off+ntfsClusterSize])
				if gotVCN := binary.LittleEndian.Uint64(fixed[16:24]); gotVCN != uint64(len(indxBlocks)) {
					t.Fatalf("dir %d INDX VCN=%d want %d", recNum, gotVCN, len(indxBlocks))
				}
				indxBlocks = append(indxBlocks, fixed)
			}
		}

		bm := bmBody
		if len(bm) == 0 && len(bmRuns) > 0 {
			off := bmRuns[0].lcn * ntfsClusterSize
			bm = raw[off : off+ntfsClusterSize]
		}
		if len(bm) == 0 {
			t.Fatalf("dir %d large index missing $I30 $BITMAP", recNum)
		}
		for i := range indxBlocks {
			if bm[i/8]&(1<<(i%8)) == 0 {
				t.Fatalf("dir %d $I30 $BITMAP bit %d not set", recNum, i)
			}
		}

		visited := make([]bool, len(indxBlocks))
		var walkINDX func(vcn int64)
		walkINDX = func(vcn int64) {
			if vcn < 0 || int(vcn) >= len(indxBlocks) {
				t.Fatalf("dir %d out-of-range INDX VCN %d", recNum, vcn)
			}
			if visited[vcn] {
				t.Fatalf("dir %d cycle at INDX VCN %d", recNum, vcn)
			}
			visited[vcn] = true
			blk := indxBlocks[vcn]
			blkIsInternal := blk[36] != 0
			blkEntriesOff := 24 + int(binary.LittleEndian.Uint32(blk[24:28]))
			keys, children := parseNodeEntries(blk, blkEntriesOff, blkIsInternal)
			if !blkIsInternal {
				ordered = append(ordered, keys...)
				return
			}
			for i, k := range keys {
				walkINDX(children[i])
				ordered = append(ordered, k)
			}
			walkINDX(children[len(keys)])
		}

		rootKeys, rootChildren := parseNodeEntries(irBody, entriesOff, true)
		for i, k := range rootKeys {
			walkINDX(rootChildren[i])
			ordered = append(ordered, k)
		}
		walkINDX(rootChildren[len(rootKeys)])

		for i, v := range visited {
			if !v {
				t.Fatalf("dir %d unreferenced INDX block VCN %d", recNum, i)
			}
		}
	}

	if len(ordered) != len(wantChildren) {
		t.Fatalf("dir %d B-tree entry count=%d want %d", recNum, len(ordered), len(wantChildren))
	}
	for i, k := range ordered {
		if i > 0 && compareUTF16Upcase(ordered[i-1].u16, k.u16) >= 0 {
			t.Fatalf("dir %d B-tree keys out of order at %d", recNum, i)
		}
		gotName := string(utf16.Decode(k.u16))
		wantName, ok := wantChildren[k.ref]
		if !ok || wantName != gotName {
			t.Fatalf("dir %d B-tree entry ref=%d name=%q mismatch want=%q (ok=%v)", recNum, k.ref, gotName, wantName, ok)
		}
	}
}

func TestNTFSWriterCapsAndErrorPaths(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok || caps.FormatID != "ntfs" || caps.MinLevel != 0 || caps.MaxLevel != 0 || caps.DefaultLevel != 0 {
		t.Fatalf("unexpected WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if _, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "zstd"}); !errors.Is(err, vfs.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for zstd codec, got %v", err)
	}
	if _, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{Encryption: vfs.EncryptAES256}); !errors.Is(err, vfs.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for encryption, got %v", err)
	}

	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := drv.Create(cCtx, io.Discard, vfs.WriteOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Create, got %v", err)
	}

	var out bytes.Buffer
	w, err := vfs.DefaultRegistry.Create(ctx, "image.ntfs", &out, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatalf("Registry.Create(.ntfs): %v", err)
	}

	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "bad\x00name.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected error for NUL byte in filename")
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: strings.Repeat("a", 256), Mode: 0o644}); err == nil {
		t.Fatal("expected error for >255 UTF-16 code unit name")
	}

	// File-to-dir and non-empty dir-to-file conflicts.
	fw, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/file.txt", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("hi"))
	_ = fw.Close()

	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/file.txt/sub.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected error when parent is a regular file")
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/file.txt", Mode: fs.ModeDir | 0o755}); err == nil {
		t.Fatal("expected error replacing regular file with directory")
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "dir", Mode: 0o644}); err == nil {
		t.Fatal("expected error replacing non-empty directory with file")
	}

	// Concurrent entry stream and Close while open checks.
	openWC, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "open.txt", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "second.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected error on concurrent CreateEntry")
	}
	if err := w.Close(); err == nil {
		t.Fatal("expected error closing writer while entry stream is open")
	}
	_, _ = openWC.Write([]byte("ok"))
	if err := openWC.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openWC.Write([]byte("after")); err == nil {
		t.Fatal("expected error writing to closed entry stream")
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "late.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected error calling CreateEntry after Close")
	}
}

func TestNTFSEmptyVolumeRoundTrip(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	var out bytes.Buffer
	w, err := vfs.DefaultRegistry.Create(ctx, "ntfs", &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Registry.Create(ntfs): %v", err)
	}
	if err := w.SetComment("  PV_NTFS_EMPTY  "); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close empty NTFS: %v", err)
	}

	raw := out.Bytes()
	verifyNTFSVolumeAndBTrees(t, raw, "PV_NTFS_EMPTY")
	optionalExternalNTFSVerify(t, raw)

	r := bytes.NewReader(raw)
	if sc := drv.Probe(ctx, vfs.BuildProbeContext("empty.ntfs", int64(len(raw)), r)); sc != 100 {
		t.Fatalf("Probe score = %d, want 100", sc)
	}
	ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "empty.ntfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open empty NTFS: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_NTFS_EMPTY" {
		t.Fatalf("Comment = %q, want PV_NTFS_EMPTY", ar.Comment())
	}
	if len(ar.Entries()) != 0 {
		t.Fatalf("expected 0 user entries in empty NTFS volume, got %d: %+v", len(ar.Entries()), ar.Entries())
	}
}

func TestNTFSResidentMultiClusterDeepDirsUnicodeAndTimestamps(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetComment("PV_NTFS_V31"); err != nil {
		t.Fatal(err)
	}

	// Preserve 100ns FILETIME precision.
	mtime := time.Date(2025, 11, 5, 13, 45, 22, 123456700, time.UTC)

	type fileSpec struct {
		body     []byte
		mode     fs.FileMode
		resident bool
	}
	uniPath := "docs/caf\u00e9-\u03b1\u03b2-\u041f\u0440\u0438\u0432\u0435\u0442-\u4e2d\u6587-\U0001f680.txt"
	deepPath := "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/deep.txt"

	big100K := bytes.Repeat([]byte("NTFS-100K-RUNLIST-PATTERN-012345"), 3200) // 102,400 bytes = 25 clusters
	big2M := make([]byte, 2<<20)                                              // 2 MiB = 512 clusters -> next file has LCN > 512 (0x21 run!)
	for i := range big2M {
		big2M[i] = byte((i * 29) ^ (i >> 9))
	}

	specs := map[string]fileSpec{
		"empty.bin":                {body: nil, mode: 0o644, resident: true},
		"one.bin":                  {body: []byte{0x42}, mode: 0o644, resident: true},
		"resident500.txt":          {body: bytes.Repeat([]byte("R"), 500), mode: 0o444, resident: true},
		"resident560.bin":          {body: bytes.Repeat([]byte("X"), 560), mode: 0o644, resident: true},
		"nonres561.bin":            {body: bytes.Repeat([]byte("N"), 561), mode: 0o644, resident: false},
		"payloads/big_100k.dat":    {body: big100K, mode: 0o644, resident: false},
		"payloads/big_2m.dat":      {body: big2M, mode: 0o644, resident: false},
		"payloads/after_2m_0x21.b": {body: bytes.Repeat([]byte("AFTER2M!"), 128), mode: 0o644, resident: false},
		uniPath:                    {body: []byte("unicode-utf16le-ntfs-ok"), mode: 0o644, resident: true},
		deepPath:                   {body: []byte("deep-nested-ntfs-ok"), mode: 0o644, resident: true},
	}

	// Add and overwrite a file to ensure superseded payload is skipped cleanly.
	oldWC, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "replaced.txt", Mode: 0o644, ModTime: mtime})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = oldWC.Write(bytes.Repeat([]byte("OLD_DATA_NONRESIDENT_"), 100))
	_ = oldWC.Close()
	specs["replaced.txt"] = fileSpec{body: []byte("new-resident-value"), mode: 0o644, resident: true}

	// Deterministic write order: write big_2m before after_2m_0x21 so after_2m gets LCN > 512 (0x21).
	orderedPaths := []string{
		"empty.bin", "one.bin", "resident500.txt", "resident560.bin", "nonres561.bin",
		"payloads/big_100k.dat", "payloads/big_2m.dat", "payloads/after_2m_0x21.b",
		uniPath, deepPath, "replaced.txt",
	}
	for _, p := range orderedPaths {
		sp := specs[p]
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(sp.body)),
			Mode:             sp.mode,
			ModTime:          mtime,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry(%s): %v", p, cErr)
		}
		if len(sp.body) > 0 {
			if _, wErr := wc.Write(sp.body); wErr != nil {
				t.Fatalf("Write(%s): %v", p, wErr)
			}
		}
		if clErr := wc.Close(); clErr != nil {
			t.Fatalf("Close(%s): %v", p, clErr)
		}
	}

	// Explicit empty directory and ignored POSIX symlink.
	dwc, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "empty_dir", Mode: fs.ModeDir | 0o755, ModTime: mtime})
	if err != nil {
		t.Fatal(err)
	}
	_ = dwc.Close()

	swc, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "ignored_link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "empty.bin"})
	if err != nil {
		t.Fatal(err)
	}
	_ = swc.Close()

	if err := w.Close(); err != nil {
		t.Fatalf("Close NTFS: %v", err)
	}

	raw := out.Bytes()
	verifyNTFSVolumeAndBTrees(t, raw, "PV_NTFS_V31")
	optionalExternalNTFSVerify(t, raw)

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "test.ntfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open NTFS: %v", err)
	}
	defer ar.Close()

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}
	if _, ok := byPath["ignored_link"]; ok {
		t.Fatal("symlink should not be emitted in NTFS volume")
	}
	if ed, ok := byPath["empty_dir"]; !ok || !ed.IsDir() {
		t.Fatalf("missing empty_dir directory entry: ok=%v %+v", ok, ed)
	}
	if dd, ok := byPath["d1/d2/d3/d4/d5/d6/d7/d8/d9/d10"]; !ok || !dd.IsDir() {
		t.Fatalf("missing deep nested directory d1..d10: ok=%v %+v", ok, dd)
	}

	// Verify ExtractBatch + every file's content, residency method, and 100ns timestamp.
	sink := &ntfsVerifySink{
		payloads: make(map[string][]byte),
		dirs:     make(map[string]bool),
	}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}

	for p, sp := range specs {
		e, ok := byPath[p]
		if !ok {
			t.Fatalf("missing file %q", p)
		}
		wantMethod := "NTFS/Runlist"
		if sp.resident {
			wantMethod = "NTFS/Resident"
		}
		if e.Method != wantMethod {
			t.Fatalf("%q Method = %q, want %q", p, e.Method, wantMethod)
		}
		if e.UncompressedSize != int64(len(sp.body)) {
			t.Fatalf("%q size = %d, want %d", p, e.UncompressedSize, len(sp.body))
		}
		if !e.ModTime.Equal(mtime) {
			t.Fatalf("%q ModTime = %v, want %v", p, e.ModTime, mtime)
		}
		if got := sink.payloads[p]; !bytes.Equal(got, sp.body) {
			t.Fatalf("%q ExtractBatch payload mismatch (got %d want %d)", p, len(got), len(sp.body))
		}
	}

	// Verify fs.FS interface (fs.ReadFile + fs.ReadDir) on deep and Unicode entries.
	if b, fsErr := fs.ReadFile(ar, uniPath); fsErr != nil || string(b) != "unicode-utf16le-ntfs-ok" {
		t.Fatalf("fs.ReadFile(%s): err=%v got=%q", uniPath, fsErr, b)
	}
	if b, fsErr := fs.ReadFile(ar, deepPath); fsErr != nil || string(b) != "deep-nested-ntfs-ok" {
		t.Fatalf("fs.ReadFile(%s): err=%v got=%q", deepPath, fsErr, b)
	}

	// Verify after_2m_0x21.b actually used a 2-byte LCN delta data run (0x21).
	nr := ar.(*ntfsReader)
	afterEnt := byPath["payloads/after_2m_0x21.b"]
	loc := nr.locs[afterEnt.ID]
	if loc.isResident || len(loc.runs) != 1 || loc.runs[0].lcn < 512 {
		t.Fatalf("expected after_2m_0x21.b LCN >= 512, got %+v", loc)
	}
	encoded := encodeContiguousDataRun(uint64(loc.runs[0].lcn), uint64(loc.runs[0].clusters))
	if encoded[0] != 0x21 {
		t.Fatalf("expected 0x21 data run header for LCN %d, got %#02x", loc.runs[0].lcn, encoded[0])
	}

	// Verify small "docs" dir uses inline $INDEX_ROOT (Flags == 0) and read-only file has 0x0001 DOS attr.
	mftLCN := binary.LittleEndian.Uint64(raw[48:56])
	docsEnt := byPath["docs"]
	docsRec := bytes.Clone(raw[mftLCN*ntfsClusterSize+uint64(docsEnt.PhysicalOffset) : mftLCN*ntfsClusterSize+uint64(docsEnt.PhysicalOffset)+ntfsMFTRecSize])
	if err := applyUSAFixup(docsRec); err != nil {
		t.Fatal(err)
	}
	attrOff := int(binary.LittleEndian.Uint16(docsRec[20:22]))
	foundInlineIR := false
	for attrOff+16 <= len(docsRec) {
		at := binary.LittleEndian.Uint32(docsRec[attrOff : attrOff+4])
		if at == ntfsAttrEnd {
			break
		}
		al := int(binary.LittleEndian.Uint32(docsRec[attrOff+4 : attrOff+8]))
		if at == ntfsAttrIndexAlloc {
			t.Fatalf("small directory docs should not have $INDEX_ALLOCATION")
		}
		if at == ntfsAttrIndexRoot {
			vo := int(binary.LittleEndian.Uint16(docsRec[attrOff+20 : attrOff+22]))
			if docsRec[attrOff+vo+28] != 0 {
				t.Fatalf("small directory docs expected inline $INDEX_ROOT flags=0, got %d", docsRec[attrOff+vo+28])
			}
			foundInlineIR = true
		}
		attrOff += al
	}
	if !foundInlineIR {
		t.Fatal("missing $INDEX_ROOT on docs directory")
	}

	roEnt := byPath["resident500.txt"]
	roRec := bytes.Clone(raw[mftLCN*ntfsClusterSize+uint64(roEnt.PhysicalOffset) : mftLCN*ntfsClusterSize+uint64(roEnt.PhysicalOffset)+ntfsMFTRecSize])
	if err := applyUSAFixup(roRec); err != nil {
		t.Fatal(err)
	}
	roOff := int(binary.LittleEndian.Uint16(roRec[20:22]))
	vo := int(binary.LittleEndian.Uint16(roRec[roOff+20 : roOff+22]))
	dosAttrs := binary.LittleEndian.Uint32(roRec[roOff+vo+32 : roOff+vo+36])
	if dosAttrs&ntfsFileAttrReadOnly == 0 {
		t.Fatalf("expected read-only attribute 0x01 on resident500.txt, got %#x", dosAttrs)
	}

	// Verify $BadClus (#8) has sparse "$Bad" stream covering totalClusters.
	badRec := bytes.Clone(raw[mftLCN*ntfsClusterSize+8*ntfsMFTRecSize : mftLCN*ntfsClusterSize+9*ntfsMFTRecSize])
	if err := applyUSAFixup(badRec); err != nil {
		t.Fatal(err)
	}
	badOff := int(binary.LittleEndian.Uint16(badRec[20:22]))
	totalClusters := binary.LittleEndian.Uint64(raw[40:48]) / ntfsSPC
	foundBadSparse := false
	for badOff+16 <= len(badRec) {
		at := binary.LittleEndian.Uint32(badRec[badOff : badOff+4])
		if at == ntfsAttrEnd {
			break
		}
		al := int(binary.LittleEndian.Uint32(badRec[badOff+4 : badOff+8]))
		if at == ntfsAttrData && badRec[badOff+8] == 1 && badRec[badOff+9] == 4 {
			ro := int(binary.LittleEndian.Uint16(badRec[badOff+32 : badOff+34]))
			runs := decodeDataRuns(badRec[badOff+ro : badOff+al])
			if len(runs) == 1 && runs[0].lcn == -1 && uint64(runs[0].clusters) == totalClusters {
				foundBadSparse = true
			}
		}
		badOff += al
	}
	if !foundBadSparse {
		t.Fatal("missing valid sparse $Bad stream in $BadClus record #8")
	}
}

func TestNTFSLargeDirectoryBTreeSpillAndDataRunEncoding(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	// 1. Unit-check signed delta LCN + cluster count encoding (0x11, 0x21, 0x31, 0x32, 0x41) and sparse runs.
	cases := []struct {
		lcn      uint64
		clusters uint64
		wantHdr  byte
	}{
		{2, 5, 0x11},
		{127, 1, 0x11},
		{128, 1, 0x21}, // 128 requires 2 signed bytes so MSB isn't treated as negative!
		{32767, 200, 0x21},
		{32768, 10, 0x31}, // 32768 requires 3 signed bytes -> 0x31
		{100000, 300, 0x32},
		{0x1234567, 4, 0x41},
	}
	for _, tc := range cases {
		enc := encodeContiguousDataRun(tc.lcn, tc.clusters)
		if enc[0] != tc.wantHdr {
			t.Fatalf("encodeContiguousDataRun(%d, %d) hdr = %#02x, want %#02x", tc.lcn, tc.clusters, enc[0], tc.wantHdr)
		}
		dec := decodeDataRuns(enc)
		if len(dec) != 1 || dec[0].lcn != int64(tc.lcn) || dec[0].clusters != int64(tc.clusters) {
			t.Fatalf("decodeDataRuns(%x) = %+v, want lcn=%d clusters=%d", enc, dec, tc.lcn, tc.clusters)
		}
	}
	spEnc := encodeSparseDataRun(500)
	spDec := decodeDataRuns(spEnc)
	if len(spDec) != 1 || spDec[0].lcn != -1 || spDec[0].clusters != 500 {
		t.Fatalf("sparse run round-trip failed: %+v", spDec)
	}

	// 2. 160-entry directory triggering $INDEX_ALLOCATION + $BITMAP, plus 1,600-entry multi-level B-tree,
	//    plus worst-case 255-char directory name with 255-char child names, plus mixed-case collation.
	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}

	want := make(map[string][]byte, 1780)
	for i := range 160 {
		p := fmt.Sprintf("many160/entry_%03d_long_name_for_indx_spill_test.txt", i)
		b := []byte(fmt.Sprintf("m160-%03d", i))
		want[p] = b
	}
	for i := 1599; i >= 0; i-- {
		p := fmt.Sprintf("huge1600/Item_%04d_MultiLevel_NTFS_BTree_Entry.dat", i)
		b := []byte(fmt.Sprintf("h1600-%04d", i))
		want[p] = b
	}
	for _, mc := range []string{"case/Alpha.txt", "case/alpha.txt", "case/ALPHA_2.txt", "case/beta.txt", "case/GAMMA.txt"} {
		want[mc] = []byte("payload-" + mc)
	}
	longDir := strings.Repeat("D", 255)
	for i := range 8 {
		child := fmt.Sprintf("%s_%03d", strings.Repeat("F", 251), i)
		p := longDir + "/" + child
		want[p] = []byte("255-char-edge")
	}

	allPaths := make([]string, 0, len(want))
	for p := range want {
		allPaths = append(allPaths, p)
	}
	slices.Sort(allPaths)
	slices.Reverse(allPaths)

	for _, p := range allPaths {
		body := want[p]
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(body)),
			Mode:             0o644,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry(%s): %v", p, cErr)
		}
		if _, wErr := wc.Write(body); wErr != nil {
			t.Fatal(wErr)
		}
		if clErr := wc.Close(); clErr != nil {
			t.Fatal(clErr)
		}
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close large directory NTFS: %v", err)
	}

	raw := out.Bytes()
	verifyNTFSVolumeAndBTrees(t, raw, "")

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "large_dirs.ntfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open large_dirs.ntfs: %v", err)
	}
	defer ar.Close()

	byPath := make(map[string]vfs.Entry, len(ar.Entries()))
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}
	for p, body := range want {
		e, ok := byPath[p]
		if !ok {
			t.Fatalf("missing entry %q", p)
		}
		rc, oErr := ar.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatal(oErr)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, body) {
			t.Fatalf("content mismatch for %q: got %q want %q", p, got, body)
		}
	}

	// Explicitly confirm huge1600 produced internal INDX blocks (Flags == 1) and multi-block many160.
	mftLCN := binary.LittleEndian.Uint64(raw[48:56])
	checkDirHasINDX := func(dirPath string, wantMinBlocks int, wantInternal bool) {
		e, ok := byPath[dirPath]
		if !ok {
			t.Fatalf("missing dir %q", dirPath)
		}
		recOff := mftLCN*ntfsClusterSize + uint64(e.PhysicalOffset)
		rec := bytes.Clone(raw[recOff : recOff+ntfsMFTRecSize])
		if err := applyUSAFixup(rec); err != nil {
			t.Fatal(err)
		}
		attrOff := int(binary.LittleEndian.Uint16(rec[20:22]))
		var iaRuns []dataRun
		for attrOff+16 <= len(rec) {
			at := binary.LittleEndian.Uint32(rec[attrOff : attrOff+4])
			if at == ntfsAttrEnd {
				break
			}
			al := int(binary.LittleEndian.Uint32(rec[attrOff+4 : attrOff+8]))
			if at == ntfsAttrIndexAlloc && rec[attrOff+8] == 1 {
				ro := int(binary.LittleEndian.Uint16(rec[attrOff+32 : attrOff+34]))
				iaRuns = decodeDataRuns(rec[attrOff+ro : attrOff+al])
			}
			attrOff += al
		}
		if len(iaRuns) == 0 || int(iaRuns[0].clusters) < wantMinBlocks {
			t.Fatalf("%s expected >= %d INDX blocks, got %+v", dirPath, wantMinBlocks, iaRuns)
		}
		if wantInternal {
			foundInternal := false
			for c := int64(0); c < iaRuns[0].clusters; c++ {
				off := (iaRuns[0].lcn + c) * ntfsClusterSize
				blk := undoINDXUSAFixup(t, raw[off:off+ntfsClusterSize])
				if blk[36] == 1 {
					foundInternal = true
					break
				}
			}
			if !foundInternal {
				t.Fatalf("%s expected at least one internal INDX B-tree node (Flags=1)", dirPath)
			}
		}
	}
	checkDirHasINDX("many160", 4, false)
	checkDirHasINDX("huge1600", 30, true)
	checkDirHasINDX(longDir, 1, false)

	// 3. > 5,300 MFT records forces non-resident $MFT $BITMAP (and multi-byte $MFT $DATA runlist).
	var bigMFTBuf bytes.Buffer
	bw, err := drv.Create(ctx, &bigMFTBuf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5300 {
		p := fmt.Sprintf("b%02d/f_%04d.txt", i%20, i)
		fw, cErr := bw.CreateEntry(ctx, vfs.EntryHeader{Path: p, Mode: 0o644})
		if cErr != nil {
			t.Fatal(cErr)
		}
		_ = fw.Close()
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	bigRaw := bigMFTBuf.Bytes()
	verifyNTFSVolumeAndBTrees(t, bigRaw, "")
	bigMFTLCN := binary.LittleEndian.Uint64(bigRaw[48:56])
	rec0 := bytes.Clone(bigRaw[bigMFTLCN*ntfsClusterSize : bigMFTLCN*ntfsClusterSize+ntfsMFTRecSize])
	if err := applyUSAFixup(rec0); err != nil {
		t.Fatal(err)
	}
	ao := int(binary.LittleEndian.Uint16(rec0[20:22]))
	foundNonResMFTBitmap := false
	for ao+16 <= len(rec0) {
		at := binary.LittleEndian.Uint32(rec0[ao : ao+4])
		if at == ntfsAttrEnd {
			break
		}
		al := int(binary.LittleEndian.Uint32(rec0[ao+4 : ao+8]))
		if at == ntfsAttrBitmap && rec0[ao+8] == 1 {
			foundNonResMFTBitmap = true
		}
		ao += al
	}
	if !foundNonResMFTBitmap {
		t.Fatal("expected non-resident $MFT $BITMAP when MFT exceeds ~5,248 records")
	}
}

func TestNTFSHybridSpool16MiBCleanupOnCloseErrorAndCancel(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	spoolDir := t.TempDir()
	t.Setenv("TMPDIR", spoolDir)
	t.Setenv("TMP", spoolDir)
	t.Setenv("TEMP", spoolDir)

	assertNoTempLeaks := func(stage string) {
		t.Helper()
		entries, err := os.ReadDir(spoolDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("%s: expected 0 temp files in %s, found %+v", stage, spoolDir, entries)
		}
	}

	const payloadLen = (17 << 20) + (256 << 10) // > 16 MiB hybrid spill threshold
	payload := make([]byte, payloadLen)
	for i := range payload {
		payload[i] = byte((i * 131) ^ (i >> 8))
	}

	// 1. Success path: verify temp spool file created while >16 MiB, cleaned up on Close, and round-trips.
	tmpArc := filepath.Join(t.TempDir(), "large.ntfs")
	outFile, err := os.Create(tmpArc)
	if err != nil {
		t.Fatal(err)
	}
	defer outFile.Close()

	aw, err := drv.Create(ctx, outFile, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatal(err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "big/spilled.bin",
		UncompressedSize: payloadLen,
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}

	during, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	foundSpool := false
	for _, de := range during {
		if strings.HasPrefix(de.Name(), "packvector-ntfs-") {
			foundSpool = true
		}
	}
	if !foundSpool {
		t.Fatalf("expected >16 MiB payload to spill into a temporary spool file in %s", spoolDir)
	}

	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := outFile.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoTempLeaks("after normal Close")

	st, err := os.Stat(tmpArc)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := os.Open(tmpArc)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	ar, err := drv.Open(ctx, rf, vfs.OpenOptions{Name: tmpArc, Size: st.Size()})
	if err != nil {
		t.Fatalf("Open large NTFS: %v", err)
	}
	defer ar.Close()

	var bigID vfs.EntryID
	foundBig := false
	for _, e := range ar.Entries() {
		if e.Path == "big/spilled.bin" {
			bigID = e.ID
			foundBig = true
			break
		}
	}
	if !foundBig {
		t.Fatal("missing big/spilled.bin")
	}
	rc, err := ar.OpenEntry(ctx, bigID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("17.25 MiB NTFS round-trip mismatch: err=%v len=%d", err, len(got))
	}

	// 2. Output Write error path during Close() after spill -> guaranteed cleanup.
	failOut := &failAfterWriter{limit: 4096}
	awErr, err := drv.Create(ctx, failOut, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ewErr, err := awErr.CreateEntry(ctx, vfs.EntryHeader{Path: "err.bin", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ewErr.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := ewErr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := awErr.Close(); err == nil {
		t.Fatal("expected Close error when output writer fails")
	}
	assertNoTempLeaks("after output write error")

	// 3. Context cancellation while entry stream is still open after >16 MiB spill -> guaranteed cleanup.
	cCtx, cancel := context.WithCancel(ctx)
	awCan, err := drv.Create(cCtx, io.Discard, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ewCan, err := awCan.CreateEntry(cCtx, vfs.EntryHeader{Path: "cancel.bin", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ewCan.Write(payload); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := ewCan.Write([]byte("after-cancel")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Write after cancel, got %v", err)
	}
	if err := awCan.Close(); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Close after cancel, got %v", err)
	}
	assertNoTempLeaks("after context cancel")
}
