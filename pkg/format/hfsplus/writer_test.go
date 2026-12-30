// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package hfsplus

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
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func verifyHFSPlusVolumeAndBTree(t *testing.T, raw []byte, wantDepth uint16) {
	t.Helper()
	if len(raw) < hfsBlockSize*4 || len(raw)%hfsBlockSize != 0 {
		t.Fatalf("invalid HFS+ size %d", len(raw))
	}
	// First 1024 bytes must be zero-padded.
	for i := range 1024 {
		if raw[i] != 0 {
			t.Fatalf("non-zero byte in boot pad at offset %d: %#x", i, raw[i])
		}
	}
	vh := raw[1024 : 1024+512]
	altVH := raw[len(raw)-1024 : len(raw)-512]
	if !bytes.Equal(vh, altVH) {
		t.Fatalf("Alternate Volume Header does not match Primary Volume Header")
	}
	if binary.BigEndian.Uint16(vh[0:2]) != hfsPlusSig || binary.BigEndian.Uint16(vh[2:4]) != 4 {
		t.Fatalf("invalid HFS+ v4 signature/version")
	}
	totalBlocks := binary.BigEndian.Uint32(vh[44:48])
	if int(totalBlocks)*hfsBlockSize != len(raw) {
		t.Fatalf("totalBlocks*4096 (%d) != image size (%d)", int(totalBlocks)*hfsBlockSize, len(raw))
	}

	// Verify Allocation Bitmap marks every block 0..totalBlocks-1 allocated (MSB-first).
	allocFork := parseHFSForkData(vh[112:192])
	allocOff := int(allocFork.extents[0].startBlock) * hfsBlockSize
	allocRaw := raw[allocOff : allocOff+int(allocFork.logicalSize)]
	for b := uint32(0); b < totalBlocks; b++ {
		if allocRaw[b/8]&(0x80>>(b%8)) == 0 {
			t.Fatalf("allocation block %d not marked used in Allocation Bitmap", b)
		}
	}

	// Verify Extents Overflow B-Tree Header Node.
	extFork := parseHFSForkData(vh[192:272])
	extOff := int(extFork.extents[0].startBlock) * hfsBlockSize
	extNode0 := raw[extOff : extOff+hfsExtNodeSize]
	if int8(extNode0[8]) != btNodeHeader ||
		binary.BigEndian.Uint16(extNode0[14+18:14+20]) != hfsExtNodeSize ||
		binary.BigEndian.Uint16(extNode0[14+20:14+22]) != 10 ||
		binary.BigEndian.Uint32(extNode0[14+22:14+26]) != 1 {
		t.Fatalf("invalid Extents Overflow B-Tree Header Node")
	}

	// Verify Catalog B-Tree structure, index nodes, linked leaves, and key sort order.
	catFork := parseHFSForkData(vh[272:352])
	catOff := int(catFork.extents[0].startBlock) * hfsBlockSize
	catRaw := raw[catOff : catOff+int(catFork.logicalSize)]

	node0 := catRaw[0:hfsBTreeNodeSize]
	if int8(node0[8]) != btNodeHeader || binary.BigEndian.Uint16(node0[10:12]) != 3 {
		t.Fatalf("invalid Catalog Header Node descriptor")
	}
	treeDepth := binary.BigEndian.Uint16(node0[14+0 : 14+2])
	rootNode := binary.BigEndian.Uint32(node0[14+2 : 14+6])
	leafRecords := binary.BigEndian.Uint32(node0[14+6 : 14+10])
	firstLeaf := binary.BigEndian.Uint32(node0[14+10 : 14+14])
	lastLeaf := binary.BigEndian.Uint32(node0[14+14 : 14+18])
	nodeSize := int(binary.BigEndian.Uint16(node0[14+18 : 14+20]))
	maxKeyLen := binary.BigEndian.Uint16(node0[14+20 : 14+22])
	totalNodes := binary.BigEndian.Uint32(node0[14+22 : 14+26])
	keyCmp := node0[14+37]
	attrs := binary.BigEndian.Uint32(node0[14+38 : 14+42])

	if treeDepth != wantDepth {
		t.Fatalf("Catalog treeDepth = %d, want %d", treeDepth, wantDepth)
	}
	if nodeSize != hfsBTreeNodeSize || maxKeyLen != 516 || keyCmp != 0xcf || attrs != 0x0006 {
		t.Fatalf("unexpected Catalog BTHeaderRec params: nodeSize=%d maxKey=%d cmp=%#x attrs=%#x", nodeSize, maxKeyLen, keyCmp, attrs)
	}
	if int(totalNodes)*nodeSize != len(catRaw) {
		t.Fatalf("Catalog totalNodes*nodeSize (%d) != logicalSize (%d)", int(totalNodes)*nodeSize, len(catRaw))
	}

	// Verify node-used bitmap in Header Node 0 Map Record.
	for n := uint32(0); n < totalNodes && int(n/8) < nodeSize-256; n++ {
		if node0[248+n/8]&(0x80>>(n%8)) == 0 {
			t.Fatalf("Catalog B-Tree node %d not marked in Map Record", n)
		}
	}

	parseKeyAt := func(node []byte, recIdx int) (parentID uint32, u16 []uint16, rawKey []byte) {
		ptrOff := nodeSize - 2*(recIdx+1)
		recOff := int(binary.BigEndian.Uint16(node[ptrOff : ptrOff+2]))
		keyLen := int(binary.BigEndian.Uint16(node[recOff : recOff+2]))
		parentID = binary.BigEndian.Uint32(node[recOff+2 : recOff+6])
		charLen := int(binary.BigEndian.Uint16(node[recOff+6 : recOff+8]))
		u16 = make([]uint16, charLen)
		for i := range charLen {
			u16[i] = binary.BigEndian.Uint16(node[recOff+8+i*2 : recOff+10+i*2])
		}
		return parentID, u16, node[recOff : recOff+2+keyLen]
	}

	// Recursively descend from rootNode verifying Index Nodes point to children matching first keys.
	var descendedLeaves []uint32
	var verifyNode func(nodeID uint32, expectedHeight uint8) []byte
	verifyNode = func(nodeID uint32, expectedHeight uint8) []byte {
		nd := catRaw[int(nodeID)*nodeSize : (int(nodeID)+1)*nodeSize]
		kind := int8(nd[8])
		height := nd[9]
		numRecs := int(binary.BigEndian.Uint16(nd[10:12]))
		if height != expectedHeight || numRecs == 0 {
			t.Fatalf("node %d height=%d want %d, numRecs=%d", nodeID, height, expectedHeight, numRecs)
		}
		_, _, firstKey := parseKeyAt(nd, 0)
		if expectedHeight == 1 {
			if kind != btNodeLeaf {
				t.Fatalf("node %d expected leaf (-1), got %d", nodeID, kind)
			}
			descendedLeaves = append(descendedLeaves, nodeID)
			return firstKey
		}
		if kind != btNodeIndex {
			t.Fatalf("node %d expected index (0), got %d", nodeID, kind)
		}
		for r := range numRecs {
			ptrOff := nodeSize - 2*(r+1)
			recOff := int(binary.BigEndian.Uint16(nd[ptrOff : ptrOff+2]))
			keyLen := int(binary.BigEndian.Uint16(nd[recOff : recOff+2]))
			idxKey := nd[recOff : recOff+2+keyLen]
			childID := binary.BigEndian.Uint32(nd[recOff+2+keyLen : recOff+2+keyLen+4])
			childFirstKey := verifyNode(childID, expectedHeight-1)
			if !bytes.Equal(idxKey, childFirstKey) {
				t.Fatalf("index node %d rec %d key mismatch against child %d", nodeID, r, childID)
			}
		}
		return firstKey
	}
	verifyNode(rootNode, uint8(treeDepth))

	// Walk leaf nodes forward via fLink and verify strict monotonic sorting & thread records.
	var prevParent uint32
	var prevU16 []uint16
	hasPrev := false
	totalLeafRecs := uint32(0)
	threadCount := 0
	var walkedLeaves []uint32

	cur := firstLeaf
	var lastSeen uint32
	for cur != 0 {
		walkedLeaves = append(walkedLeaves, cur)
		nd := catRaw[int(cur)*nodeSize : (int(cur)+1)*nodeSize]
		fLink := binary.BigEndian.Uint32(nd[0:4])
		bLink := binary.BigEndian.Uint32(nd[4:8])
		if bLink != lastSeen {
			t.Fatalf("leaf %d bLink=%d want %d", cur, bLink, lastSeen)
		}
		numRecs := int(binary.BigEndian.Uint16(nd[10:12]))
		for r := range numRecs {
			totalLeafRecs++
			pID, u16, rawKey := parseKeyAt(nd, r)
			if hasPrev {
				if pID < prevParent || (pID == prevParent && hfsCompareUTF16(u16, prevU16) <= 0) {
					t.Fatalf("catalog keys out of order at leaf %d rec %d: prev=(%d,%q) cur=(%d,%q)",
						cur, r, prevParent, string(utf16.Decode(prevU16)), pID, string(utf16.Decode(u16)))
				}
			}
			prevParent, prevU16, hasPrev = pID, u16, true

			ptrOff := nodeSize - 2*(r+1)
			recOff := int(binary.BigEndian.Uint16(nd[ptrOff : ptrOff+2]))
			dataOff := recOff + len(rawKey)
			recType := binary.BigEndian.Uint16(nd[dataOff : dataOff+2])
			if recType == recFolderThread || recType == recFileThread {
				threadCount++
			}
		}
		lastSeen = cur
		cur = fLink
	}
	if lastSeen != lastLeaf {
		t.Fatalf("leaf chain ended at %d, want lastLeaf %d", lastSeen, lastLeaf)
	}
	if totalLeafRecs != leafRecords {
		t.Fatalf("counted %d leaf records, header says %d", totalLeafRecs, leafRecords)
	}
	if len(walkedLeaves) != len(descendedLeaves) {
		t.Fatalf("leaf count mismatch: walked=%d descended=%d", len(walkedLeaves), len(descendedLeaves))
	}
	for i := range walkedLeaves {
		if walkedLeaves[i] != descendedLeaves[i] {
			t.Fatalf("leaf traversal order mismatch at %d: walked=%d descended=%d", i, walkedLeaves[i], descendedLeaves[i])
		}
	}
	if threadCount == 0 {
		t.Fatalf("expected thread records in Catalog B-Tree")
	}
}

func TestHFSPlusSingleLeafWriteRoundTrip(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok || caps.FormatID != "hfsplus" || caps.MinLevel != 0 || caps.MaxLevel != 0 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected HFS+ WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	var out bytes.Buffer
	w, err := vfs.DefaultRegistry.Create(ctx, "hfsplus", &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Registry.Create(hfsplus): %v", err)
	}
	if err := w.SetComment("PV_HFS_SINGLE"); err != nil {
		t.Fatalf("SetComment: %v", err)
	}

	mtime := time.Date(2025, 10, 3, 11, 20, 30, 0, time.UTC)
	uniPath := "docs/caf\u00e9-\u03b1\u03b2-\u4e2d\u6587.txt"
	files := map[string]struct {
		body []byte
		mode fs.FileMode
		uid  int
		gid  int
	}{
		"README.txt":          {body: []byte("hello hfsplus single leaf\n"), mode: 0o644, uid: 501, gid: 20},
		"bin/run.sh":          {body: bytes.Repeat([]byte("#!/bin/sh\n"), 500), mode: fs.ModeSetuid | 0o755, uid: 0, gid: 0},
		"nested/a/empty.zero": {body: nil, mode: 0o600, uid: 501, gid: 20},
		uniPath:               {body: []byte("unicode hfsplus utf16be payload"), mode: 0o640, uid: 501, gid: 20},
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
		_ = wc.Close()
	}

	symlinks := map[string]string{
		"bin/current":   "run.sh",
		"bin/abs-shell": "/bin/sh",
		"link-\u03b1":   uniPath,
	}
	for name, target := range symlinks {
		swc, sErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:       name,
			Mode:       fs.ModeSymlink | 0o777,
			LinkTarget: target,
			UID:        501,
			GID:        20,
			ModTime:    mtime,
		})
		if sErr != nil {
			t.Fatal(sErr)
		}
		_ = swc.Close()
	}

	dwc, err := w.CreateEntry(ctx, vfs.EntryHeader{
		Path:    "empty_dir",
		Mode:    fs.ModeDir | 0o750,
		UID:     501,
		GID:     20,
		ModTime: mtime,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = dwc.Close()

	if err := w.Close(); err != nil {
		t.Fatalf("Close HFS+ writer: %v", err)
	}

	raw := out.Bytes()
	verifyHFSPlusVolumeAndBTree(t, raw, 1)

	r := bytes.NewReader(raw)
	if sc := drv.Probe(ctx, vfs.BuildProbeContext("vol.hfs", int64(len(raw)), r)); sc != 100 {
		t.Fatalf("expected HFS+ probe score 100, got %d", sc)
	}
	ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "vol.hfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open written HFS+: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_HFS_SINGLE" {
		t.Fatalf("expected comment PV_HFS_SINGLE, got %q", ar.Comment())
	}

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}

	if ed, ok := byPath["empty_dir/"]; !ok || !ed.IsDir() || ed.Mode.Perm() != 0o750 || ed.UID != 501 || ed.GID != 20 {
		t.Fatalf("unexpected empty_dir/ entry: ok=%v entry=%+v", ok, ed)
	}
	for name, spec := range files {
		e, ok := byPath[name]
		if !ok {
			t.Fatalf("missing entry %q", name)
		}
		if e.Mode != spec.mode || e.UID != spec.uid || e.GID != spec.gid {
			t.Fatalf("POSIX mismatch for %q: got (%v,%d,%d) want (%v,%d,%d)", name, e.Mode, e.UID, e.GID, spec.mode, spec.uid, spec.gid)
		}
		if !e.ModTime.Equal(mtime) {
			t.Fatalf("modtime mismatch for %q: got %v want %v", name, e.ModTime, mtime)
		}
		rc, oErr := ar.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatal(oErr)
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
			t.Fatalf("symlink mismatch for %q: ok=%v entry=%+v want=%q", name, ok, e, wantTarget)
		}
	}
}

func TestHFSPlusMultiLeafAndMultiLevelCatalogBTree(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	t.Run("MultiLeafDepth2", func(t *testing.T) {
		var out bytes.Buffer
		w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_ = w.SetComment("PV_HFS_MULTI2")

		const count = 60
		want := make(map[string][]byte, count+2)
		for i := range count {
			dir := fmt.Sprintf("bucket_%02d", i%5)
			name := fmt.Sprintf("%s/file_%03d_item_\u00e9.txt", dir, i)
			body := []byte(fmt.Sprintf("hfsplus-multi-leaf-%03d", i))
			want[name] = body
			wc, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: name, Mode: 0o644})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = wc.Write(body)
			_ = wc.Close()
		}
		swc, _ := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:       "bucket_00/latest",
			Mode:       fs.ModeSymlink | 0o777,
			LinkTarget: "file_000_item_\u00e9.txt",
		})
		_ = swc.Close()

		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		raw := out.Bytes()
		verifyHFSPlusVolumeAndBTree(t, raw, 2)

		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "multi2.hfs", Size: int64(len(raw))})
		if err != nil {
			t.Fatal(err)
		}
		defer ar.Close()

		byPath := make(map[string]vfs.Entry)
		for _, e := range ar.Entries() {
			byPath[e.Path] = e
		}
		for name, body := range want {
			e, ok := byPath[name]
			if !ok {
				t.Fatalf("missing entry %q", name)
			}
			rc, err := ar.OpenEntry(ctx, e.ID)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, body) {
				t.Fatalf("payload mismatch for %q", name)
			}
		}
		if sym, ok := byPath["bucket_00/latest"]; !ok || !sym.IsSymlink() || sym.LinkTarget != "file_000_item_\u00e9.txt" {
			t.Fatalf("unexpected symlink: ok=%v %+v", ok, sym)
		}
	})

	t.Run("MultiLevelDepth3", func(t *testing.T) {
		// ~1700 records exceeds 1 Index Node (~120 leaves) and exercises a height-3 Catalog B-Tree.
		var out bytes.Buffer
		w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		const count = 1750
		for i := range count {
			name := fmt.Sprintf("d%02d/entry_with_longer_name_%04d.dat", i%10, i)
			wc, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: name, Mode: 0o644})
			if err != nil {
				t.Fatal(err)
			}
			if i%50 == 0 {
				_, _ = wc.Write([]byte(fmt.Sprintf("v-%04d", i)))
			}
			_ = wc.Close()
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		raw := out.Bytes()
		verifyHFSPlusVolumeAndBTree(t, raw, 3)

		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "multi3.hfs", Size: int64(len(raw))})
		if err != nil {
			t.Fatal(err)
		}
		defer ar.Close()

		// 10 dirs + 1750 files = 1760 entries.
		if len(ar.Entries()) != count+10 {
			t.Fatalf("expected %d entries, got %d", count+10, len(ar.Entries()))
		}
	})
}

func TestHFSPlusEdgeCasesAndHeaderCounts(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	// Empty HFS+ image must be valid v4 single-leaf with root folder record + thread record.
	var emptyBuf bytes.Buffer
	ew, err := drv.Create(ctx, &emptyBuf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	emptyRaw := emptyBuf.Bytes()
	verifyHFSPlusVolumeAndBTree(t, emptyRaw, 1)
	vh := emptyRaw[1024 : 1024+512]
	if binary.BigEndian.Uint32(vh[32:36]) != 0 || binary.BigEndian.Uint32(vh[36:40]) != 0 {
		t.Fatalf("expected 0 files and 0 folders in empty VH")
	}
	ear, err := drv.Open(ctx, bytes.NewReader(emptyRaw), vfs.OpenOptions{Name: "empty.hfs", Size: int64(len(emptyRaw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ear.Close()
	if len(ear.Entries()) != 0 {
		t.Fatalf("expected 0 entries in empty HFS+ image, got %d", len(ear.Entries()))
	}

	// Verify VH fileCount, folderCount, and symlink FinderInfo ("slnk"/"rhap").
	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wc, _ := w.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/a.txt", Mode: 0o644})
	_, _ = wc.Write([]byte("hello"))
	_ = wc.Close()
	swc, _ := w.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "a.txt"})
	_ = swc.Close()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw := out.Bytes()
	verifyHFSPlusVolumeAndBTree(t, raw, 1)
	vh2 := raw[1024 : 1024+512]
	if gotFiles := binary.BigEndian.Uint32(vh2[32:36]); gotFiles != 2 {
		t.Fatalf("expected VH fileCount=2 (1 file + 1 symlink), got %d", gotFiles)
	}
	if gotDirs := binary.BigEndian.Uint32(vh2[36:40]); gotDirs != 1 {
		t.Fatalf("expected VH folderCount=1, got %d", gotDirs)
	}
	catFork := parseHFSForkData(vh2[272:352])
	leaf := raw[int(catFork.extents[0].startBlock)*hfsBlockSize+hfsBTreeNodeSize:]
	foundSymlinkFinder := false
	numRecs := int(binary.BigEndian.Uint16(leaf[10:12]))
	for r := range numRecs {
		recOff := int(binary.BigEndian.Uint16(leaf[hfsBTreeNodeSize-2*(r+1) : hfsBTreeNodeSize-2*r]))
		keyLen := int(binary.BigEndian.Uint16(leaf[recOff : recOff+2]))
		data := leaf[recOff+2+keyLen:]
		if binary.BigEndian.Uint16(data[0:2]) == recFile && binary.BigEndian.Uint16(data[42:44])&0xf000 == 0xa000 {
			if string(data[48:56]) == "slnkrhap" {
				foundSymlinkFinder = true
			}
		}
	}
	if !foundSymlinkFinder {
		t.Fatalf("expected symlink record to carry FinderInfo slnk/rhap")
	}
}

func TestHFSPlusSpoolDiskSpillAndCleanup(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)
	t.Setenv("TMP", tempDir)
	t.Setenv("TEMP", tempDir)

	ctx := context.Background()
	drv := Driver{}
	const payloadSize = 17 << 20
	payload := bytes.Repeat([]byte{0xCA, 0xFE, 0xBA, 0xBE}, payloadSize/4)

	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew1, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "big_hfs.bin", Mode: 0o644})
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
	if _, err := ew2.Write([]byte("hfs-tail")); err != nil {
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
		t.Fatalf("expected all spilled HFS+ temp files cleaned up, found %d", len(leftovers))
	}

	raw := out.Bytes()
	r, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "spill.hfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(r.Entries()) != 2 || r.Entries()[0].UncompressedSize != payloadSize {
		t.Fatalf("unexpected HFS+ entries after >16MiB spill: %+v", r.Entries())
	}
	rc, err := r.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("spilled HFS+ payload mismatch: err=%v len=%d", err, len(got))
	}
}
