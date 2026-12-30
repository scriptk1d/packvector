// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cfb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type cfbTestItem struct {
	path    string
	mode    fs.FileMode
	modTime time.Time
	data    []byte
}

func verifyCFBRedBlackTreesAndSpec(t *testing.T, img []byte) {
	t.Helper()
	if len(img) < cfbHeaderSize || !bytes.Equal(img[:8], cfbMagic) {
		t.Fatalf("invalid CFB header magic")
	}
	majorVer := binary.LittleEndian.Uint16(img[26:28])
	sectShift := binary.LittleEndian.Uint16(img[30:32])
	miniShift := binary.LittleEndian.Uint16(img[32:34])
	numDirSects := binary.LittleEndian.Uint32(img[40:44])
	numFATSects := int(binary.LittleEndian.Uint32(img[44:48]))
	firstDirSect := binary.LittleEndian.Uint32(img[48:52])
	firstDIFAT := binary.LittleEndian.Uint32(img[68:72])
	numDIFAT := int(binary.LittleEndian.Uint32(img[72:76]))

	if majorVer != 3 || sectShift != 9 || miniShift != 6 || numDirSects != 0 {
		t.Fatalf("unexpected v3 header fields: ver=%d sectShift=%d miniShift=%d numDir=%d", majorVer, sectShift, miniShift, numDirSects)
	}

	// Collect DIFAT chain and verify FAT sectors.
	fatSects := make([]uint32, 0, numFATSects)
	for i := range cfbHeaderDIFATCount {
		s := binary.LittleEndian.Uint32(img[76+i*4 : 76+(i+1)*4])
		if s == freeSect {
			break
		}
		fatSects = append(fatSects, s)
	}

	difatVisited := make([]uint32, 0, numDIFAT)
	curDIFAT := firstDIFAT
	for range numDIFAT {
		if curDIFAT >= fatSect {
			t.Fatalf("DIFAT chain ended prematurely at %08X", curDIFAT)
		}
		difatVisited = append(difatVisited, curDIFAT)
		off := sectorOffset(curDIFAT, cfbSectorSize)
		sec := img[off : off+cfbSectorSize]
		for i := range cfbDIFATSlotsPerSec {
			s := binary.LittleEndian.Uint32(sec[i*4 : (i+1)*4])
			if s == freeSect {
				break
			}
			fatSects = append(fatSects, s)
		}
		curDIFAT = binary.LittleEndian.Uint32(sec[cfbDIFATSlotsPerSec*4 : cfbSectorSize])
	}
	if numDIFAT > 0 && curDIFAT != endOfChain {
		t.Fatalf("final DIFAT next pointer = %08X, want ENDOFCHAIN (%08X)", curDIFAT, endOfChain)
	}
	if len(fatSects) != numFATSects {
		t.Fatalf("collected %d FAT sectors, header claims %d", len(fatSects), numFATSects)
	}

	fat := make([]uint32, 0, numFATSects*cfbEntriesPerFAT)
	for _, s := range fatSects {
		off := sectorOffset(s, cfbSectorSize)
		sec := img[off : off+cfbSectorSize]
		for i := range cfbEntriesPerFAT {
			fat = append(fat, binary.LittleEndian.Uint32(sec[i*4:(i+1)*4]))
		}
	}
	for _, ds := range difatVisited {
		if fat[ds] != difatSect {
			t.Fatalf("DIFAT sector %d marked %08X in FAT, want %08X", ds, fat[ds], difatSect)
		}
	}
	for _, fs := range fatSects {
		if fat[fs] != fatSect {
			t.Fatalf("FAT sector %d marked %08X in FAT, want %08X", fs, fat[fs], fatSect)
		}
	}

	// Read raw directory stream.
	var dirRaw bytes.Buffer
	cur := firstDirSect
	for cur < fatSect {
		off := sectorOffset(cur, cfbSectorSize)
		dirRaw.Write(img[off : off+cfbSectorSize])
		cur = fat[cur]
	}
	if cur != endOfChain {
		t.Fatalf("directory chain ended with %08X", cur)
	}

	rawBytes := dirRaw.Bytes()
	numDirs := len(rawBytes) / cfbDirEntrySize
	type rawDir struct {
		u16     []uint16
		objType uint8
		color   uint8
		leftID  uint32
		rightID uint32
		childID uint32
	}
	nodes := make([]rawDir, numDirs)
	for i := range numDirs {
		b := rawBytes[i*cfbDirEntrySize : (i+1)*cfbDirEntrySize]
		nameLen := int(binary.LittleEndian.Uint16(b[64:66]))
		var u16 []uint16
		if nameLen >= 2 {
			cnt := (nameLen / 2) - 1
			u16 = make([]uint16, cnt)
			for j := range cnt {
				u16[j] = binary.LittleEndian.Uint16(b[j*2 : (j+1)*2])
			}
		}
		nodes[i] = rawDir{
			u16:     u16,
			objType: b[66],
			color:   b[67],
			leftID:  binary.LittleEndian.Uint32(b[68:72]),
			rightID: binary.LittleEndian.Uint32(b[72:76]),
			childID: binary.LittleEndian.Uint32(b[76:80]),
		}
	}
	if nodes[0].objType != dirTypeRoot || nodes[0].color != cfbColorBlack {
		t.Fatalf("invalid Root Entry: objType=%d color=%d", nodes[0].objType, nodes[0].color)
	}

	// Verify every storage's Red-Black Tree invariants and strict ordering.
	var verifyRBTree func(rootID uint32)
	verifyRBTree = func(rootID uint32) {
		if rootID == noStream {
			return
		}
		if nodes[rootID].color != cfbColorBlack {
			t.Fatalf("RB-tree root %d is not BLACK", rootID)
		}
		var ordered [][]uint16
		var check func(id uint32, parentColor uint8) int
		check = func(id uint32, parentColor uint8) int {
			if id == noStream {
				return 1
			}
			nd := nodes[id]
			if nd.color != cfbColorRed && nd.color != cfbColorBlack {
				t.Fatalf("invalid RB color %d at dirID %d", nd.color, id)
			}
			if parentColor == cfbColorRed && nd.color == cfbColorRed {
				t.Fatalf("adjacent RED nodes in RB-tree at dirID %d", id)
			}
			lbh := check(nd.leftID, nd.color)
			ordered = append(ordered, nd.u16)
			if nd.objType == dirTypeStorage && nd.childID != noStream {
				verifyRBTree(nd.childID)
			}
			rbh := check(nd.rightID, nd.color)
			if lbh != rbh {
				t.Fatalf("black-height mismatch at dirID %d: left=%d right=%d", id, lbh, rbh)
			}
			if nd.color == cfbColorBlack {
				return lbh + 1
			}
			return lbh
		}
		check(rootID, cfbColorBlack)

		for i := 1; i < len(ordered); i++ {
			if cfbCompareUTF16Names(ordered[i-1], ordered[i]) >= 0 {
				t.Fatalf("sibling RB-tree order violation at index %d: %v >= %v", i, ordered[i-1], ordered[i])
			}
		}
	}
	verifyRBTree(nodes[0].childID)
}

func TestCFBWriterCapsMiniFATFATNestedAndEmpty(t *testing.T) {
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok {
		t.Fatal("expected CFB WriterCaps writable=true")
	}
	if caps.FormatID != "cfb" || caps.MinLevel != 0 || caps.MaxLevel != 0 || caps.DefaultLevel != 0 {
		t.Fatalf("unexpected CFB WriterCaps: %+v", caps)
	}

	ctx := context.Background()
	mtime := time.Date(2025, 12, 1, 9, 30, 15, 0, time.UTC)
	items := []cfbTestItem{
		{path: "EmptyStorage/", mode: fs.ModeDir | 0o755, modTime: mtime},
		{path: "EmptyStream.bin", mode: 0o644, modTime: mtime, data: nil},
		{path: "Mini1Byte", mode: 0o644, modTime: mtime, data: []byte("X")},
		{path: "Mini64Bytes", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("M"), 64)},
		{path: "Mini4095Bytes", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("MINI4095!"), 455)},
		{path: "FAT4096Boundary", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("F"), 4096)},
		{path: "FAT16KB.dat", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("PACKVECTOR-CFBF-FAT-16KB-PAYLOAD\n"), 512)},
		{path: "Nested/SubA/\u4e2d\u6587/Small.txt", mode: 0o644, modTime: mtime, data: []byte("Nested MiniStream UTF-16LE \u00e9\u00e8")},
		{path: "Nested/SubA/\u4e2d\u6587/Large.bin", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("NESTED-FAT-32KB-"), 2048)},
		{path: "\x05SummaryInformation", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 64)},
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := aw.SetComment("ignored"); err != nil {
		t.Fatalf("SetComment: %v", err)
	}
	for _, it := range items {
		wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             it.path,
			UncompressedSize: int64(len(it.data)),
			ModTime:          it.modTime,
			Mode:             it.mode,
		})
		if err != nil {
			t.Fatalf("CreateEntry(%q): %v", it.path, err)
		}
		// Write in multiple chunks to test streaming Mini -> FAT spill over 4096B threshold.
		for off := 0; off < len(it.data); {
			step := min(len(it.data)-off, 1000)
			if _, err := wc.Write(it.data[off : off+step]); err != nil {
				t.Fatalf("Write(%q): %v", it.path, err)
			}
			off += step
		}
		if err := wc.Close(); err != nil {
			t.Fatalf("Close(%q): %v", it.path, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close container: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("second Close container: %v", err)
	}

	img := buf.Bytes()
	verifyCFBRedBlackTreesAndSpec(t, img)

	probe := vfs.BuildProbeContext("container.msi", int64(len(img)), bytes.NewReader(img))
	if sc := drv.Probe(ctx, probe); sc != 100 {
		t.Fatalf("Probe score = %d, want 100", sc)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(img), vfs.OpenOptions{Name: "container.msi", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	gotByPath := make(map[string]vfs.Entry)
	gotData := make(map[string][]byte)
	for _, e := range ar.Entries() {
		gotByPath[e.Path] = e
		rc, err := ar.OpenEntry(ctx, e.ID)
		if err != nil {
			t.Fatalf("OpenEntry(%s): %v", e.Path, err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", e.Path, err)
		}
		gotData[e.Path] = b
	}

	// Verify explicit and implicit directories exist.
	for _, dirPath := range []string{"EmptyStorage/", "Nested/", "Nested/SubA/", "Nested/SubA/\u4e2d\u6587/"} {
		de, ok := gotByPath[dirPath]
		if !ok || !de.IsDir() {
			t.Fatalf("expected directory %q, got %+v (ok=%v)", dirPath, de, ok)
		}
	}

	// Verify every stream's Method (MiniFAT vs FAT) and exact bytes.
	for _, it := range items {
		if it.mode.IsDir() {
			continue
		}
		expectedPath := it.path
		if strings.HasPrefix(expectedPath, "\x05") {
			expectedPath = expectedPath[1:]
		}
		e, ok := gotByPath[expectedPath]
		if !ok {
			t.Fatalf("missing entry %q", expectedPath)
		}
		if len(it.data) > 0 && len(it.data) < cfbMiniCutoff {
			if e.Method != "OLE2/MiniFAT" {
				t.Fatalf("entry %q size %d expected OLE2/MiniFAT, got %s", expectedPath, len(it.data), e.Method)
			}
		} else {
			if e.Method != "OLE2/FAT" {
				t.Fatalf("entry %q size %d expected OLE2/FAT, got %s", expectedPath, len(it.data), e.Method)
			}
		}
		if !bytes.Equal(gotData[expectedPath], it.data) {
			t.Fatalf("content mismatch for %q: got len=%d want len=%d", expectedPath, len(gotData[expectedPath]), len(it.data))
		}
		if !e.ModTime.Equal(it.modTime) {
			t.Fatalf("ModTime mismatch for %q: got %v want %v", expectedPath, e.ModTime, it.modTime)
		}
	}
}

func TestCFBRedBlackTreeSizesAndOrdering(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	// Test various sibling counts (powers of two, boundaries: 1..17, 31, 32, 63) with mixed lengths & case.
	for _, count := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 63} {
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for i := range count {
			var name string
			switch i % 4 {
			case 0:
				name = fmt.Sprintf("z%d", i)
			case 1:
				name = fmt.Sprintf("A%02d", i)
			case 2:
				name = fmt.Sprintf("m%03d_item", i)
			default:
				name = fmt.Sprintf("B%d", i)
			}
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             name,
				UncompressedSize: 4,
				Mode:             0o644,
			})
			if err != nil {
				t.Fatalf("count=%d CreateEntry(%s): %v", count, name, err)
			}
			_, _ = wc.Write([]byte{byte(i), 1, 2, 3})
			if err := wc.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("count=%d Close: %v", count, err)
		}
		img := buf.Bytes()
		verifyCFBRedBlackTreesAndSpec(t, img)

		ar, err := drv.Open(ctx, bytes.NewReader(img), vfs.OpenOptions{Name: "rb.ole", Size: int64(len(img))})
		if err != nil {
			t.Fatalf("count=%d Open: %v", count, err)
		}
		if len(ar.Entries()) != count {
			_ = ar.Close()
			t.Fatalf("count=%d entries=%d", count, len(ar.Entries()))
		}
		_ = ar.Close()
	}
}

func TestCFBMultiSectorDIFATChainImage(t *testing.T) {
	// 109 inline DIFAT slots cover 109 * 127 = 13,843 non-FAT sectors (~7 MiB).
	// A second overflow DIFAT sector triggers at > (109 + 127) * 127 = 29,972 sectors (~15.3 MiB).
	// Write 16 MiB across two large FAT streams + a MiniStream so numFATSectors > 240 and numDIFATSectors >= 2!
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := vfs.DefaultRegistry.Create(ctx, "large_difat.msi", &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Registry.Create: %v", err)
	}

	miniPayload := []byte("Small MiniStream inside multi-DIFAT image!")
	largeA := bytes.Repeat([]byte("DIFAT-STREAM-A-0123456789ABCDEF!"), 262144) // 8 MiB
	largeB := bytes.Repeat([]byte("DIFAT-STREAM-B-FEDCBA9876543210!"), 262144) // 8 MiB

	for _, item := range []struct {
		name string
		data []byte
	}{
		{"mini.txt", miniPayload},
		{"big/streamA.bin", largeA},
		{"big/streamB.bin", largeB},
	} {
		wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             item.name,
			UncompressedSize: int64(len(item.data)),
			Mode:             0o644,
		})
		if err != nil {
			t.Fatalf("CreateEntry(%s): %v", item.name, err)
		}
		if _, err := wc.Write(item.data); err != nil {
			t.Fatalf("Write(%s): %v", item.name, err)
		}
		if err := wc.Close(); err != nil {
			t.Fatalf("Close(%s): %v", item.name, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	img := buf.Bytes()
	numFATSects := binary.LittleEndian.Uint32(img[44:48])
	numDIFATSects := binary.LittleEndian.Uint32(img[72:76])
	if numFATSects <= 236 || numDIFATSects < 2 {
		t.Fatalf("expected multi-sector DIFAT chain (>236 FAT, >=2 DIFAT), got numFAT=%d numDIFAT=%d", numFATSects, numDIFATSects)
	}

	verifyCFBRedBlackTreesAndSpec(t, img)

	ar, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(img), vfs.OpenOptions{
		Name: "large_difat.msi",
		Size: int64(len(img)),
	})
	if err != nil {
		t.Fatalf("Registry.Open: %v", err)
	}
	defer ar.Close()

	wantHashes := map[string][32]byte{
		"mini.txt":        sha256.Sum256(miniPayload),
		"big/streamA.bin": sha256.Sum256(largeA),
		"big/streamB.bin": sha256.Sum256(largeB),
	}
	sink := &cfbHashSink{hashes: make(map[string][32]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for p, want := range wantHashes {
		got, ok := sink.hashes[p]
		if !ok {
			t.Fatalf("missing extracted stream %q", p)
		}
		if got != want {
			t.Fatalf("SHA-256 mismatch for %q: got %x want %x", p, got, want)
		}
	}
}

type cfbHashSink struct {
	hashes map[string][32]byte
}

func (s *cfbHashSink) ThreadSafe() bool { return false }

func (s *cfbHashSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if e.IsDir() {
		return nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	s.hashes[e.Path] = sum
	return nil
}

// Keep unused utf16 import check unnecessary since used directly if needed.
var _ = utf16.Encode

func TestCFBLayoutsAndValidation(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	// 1. Empty-only container (no MiniFAT, no FAT streams).
	{
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []struct {
			path string
			dir  bool
		}{
			{"empty_dir/", true},
			{"empty_file.bin", false},
		} {
			mode := fs.FileMode(0o644)
			if p.dir {
				mode = fs.ModeDir | 0o755
			}
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: p.path, Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			if err := wc.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		img := buf.Bytes()
		verifyCFBRedBlackTreesAndSpec(t, img)
		ar, err := drv.Open(ctx, bytes.NewReader(img), vfs.OpenOptions{Name: "empty.ole", Size: int64(len(img))})
		if err != nil {
			t.Fatal(err)
		}
		if len(ar.Entries()) != 2 {
			_ = ar.Close()
			t.Fatalf("expected 2 entries, got %d", len(ar.Entries()))
		}
		_ = ar.Close()
	}

	// 2. MiniStream-only container (no large FAT streams).
	{
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte("Only MiniStream present!")
		wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "only_mini", UncompressedSize: int64(len(payload)), Mode: 0o644})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = wc.Write(payload)
		if err := wc.Close(); err != nil {
			t.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		img := buf.Bytes()
		verifyCFBRedBlackTreesAndSpec(t, img)
		ar, err := drv.Open(ctx, bytes.NewReader(img), vfs.OpenOptions{Name: "mini.ole", Size: int64(len(img))})
		if err != nil {
			t.Fatal(err)
		}
		rc, err := ar.OpenEntry(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		_ = ar.Close()
		if !bytes.Equal(got, payload) {
			t.Fatalf("mini-only mismatch: got %q want %q", got, payload)
		}
	}

	// 3. Validation errors: >31 UTF-16 code units and case-insensitive duplicate.
	{
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: strings.Repeat("A", 32)}); err == nil {
			t.Fatal("expected error for >31 UTF-16 segment")
		}
		wc1, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "CaseTest", Mode: 0o644})
		if err != nil {
			t.Fatal(err)
		}
		_ = wc1.Close()

		wc2, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "casetest", Mode: 0o644})
		if err == nil {
			if err := wc2.Close(); err == nil {
				t.Fatal("expected error on case-insensitive duplicate entry")
			}
		}
		_ = aw.Close()
	}
}
