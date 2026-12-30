// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"testing"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func makeELF64X86TestBinary(size int, salt uint64) []byte {
	out := make([]byte, size)
	copy(out[:4], []byte{0x7f, 'E', 'L', 'F'})
	out[4] = 2                                        // ELFCLASS64
	out[5] = 1                                        // ELFDATA2LSB
	binary.LittleEndian.PutUint16(out[16:18], 2)      // ET_EXEC
	binary.LittleEndian.PutUint16(out[18:20], 0x003E) // EM_X86_64
	copy(out[64:], makeNonSolidTestPayload(size-64, salt))
	// Sprinkle realistic x86 CALL rel32 patterns so BCJ transforms bytes.
	for off := 128; off+5 < size; off += 256 {
		out[off] = 0xe8
		binary.LittleEndian.PutUint32(out[off+1:off+5], uint32(0x1000+off))
	}
	return out
}

func buildMultiFolderSolid7zViaBatch(t *testing.T, wopts vfs.WriteOptions, items []vfs.BatchItem) []byte {
	t.Helper()
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, wopts)
	if err != nil {
		t.Fatalf("Create solid 7z: %v", err)
	}
	bw, ok := aw.(vfs.BatchArchiveWriter)
	if !ok {
		t.Fatal("sevenz writer must implement BatchArchiveWriter")
	}
	ch := make(chan vfs.BatchItem, len(items))
	for _, it := range items {
		ch <- it
	}
	close(ch)
	if err := bw.WriteBatch(ctx, ch, nil); err != nil {
		t.Fatalf("WriteBatch solid 7z: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close solid 7z: %v", err)
	}
	return buf.Bytes()
}

func memBatchItem(p string, mode fs.FileMode, data []byte) vfs.BatchItem {
	cp := bytes.Clone(data)
	var openFn func(context.Context) (io.ReadCloser, error)
	if !mode.IsDir() {
		openFn = func(_ context.Context) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(cp)), nil
		}
	}
	return vfs.BatchItem{
		Header: vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(cp)),
			Mode:             mode,
			ModTime:          time.Unix(1700000100, 0).UTC(),
		},
		Open: openFn,
	}
}

func verifyAll7zEntriesWithDriverAndBodgit(t *testing.T, raw []byte, pwd string, want map[string][]byte) {
	t.Helper()
	ctx := context.Background()
	var openOpts vfs.OpenOptions
	openOpts.Name = "verify.7z"
	openOpts.Size = int64(len(raw))
	if pwd != "" {
		openOpts.Password = vfs.StaticPassword(pwd)
	}
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), openOpts)
	if err != nil {
		t.Fatalf("Driver Open verify: %v", err)
	}
	defer ar.Close()

	got := make(map[string][]byte, len(ar.Entries()))
	for _, ent := range ar.Entries() {
		if ent.IsDir() {
			got[ent.Path] = nil
			continue
		}
		rc, oErr := ar.OpenEntry(ctx, ent.ID)
		if oErr != nil {
			t.Fatalf("OpenEntry(%s): %v", ent.Path, oErr)
		}
		b, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil {
			t.Fatalf("ReadAll(%s): %v", ent.Path, rErr)
		}
		got[ent.Path] = b
	}

	if len(got) != len(want) {
		t.Fatalf("entry count mismatch: got=%d want=%d", len(got), len(want))
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			t.Fatalf("missing entry %q in Driver output", k)
		}
		if !bytes.Equal(g, w) {
			t.Fatalf("Driver payload mismatch for %q: got=%dB want=%dB", k, len(g), len(w))
		}
	}

	var bz *sevenzip.Reader
	if pwd != "" {
		bz, err = sevenzip.NewReaderWithPassword(bytes.NewReader(raw), int64(len(raw)), pwd)
	} else {
		bz, err = sevenzip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	}
	if err != nil {
		t.Fatalf("bodgit NewReader: %v", err)
	}
	bzSeen := 0
	for _, bf := range bz.File {
		bzSeen++
		if bf.Mode().IsDir() {
			continue
		}
		rc, oErr := bf.Open()
		if oErr != nil {
			t.Fatalf("bodgit Open(%s): %v", bf.Name, oErr)
		}
		b, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil {
			t.Fatalf("bodgit ReadAll(%s): %v", bf.Name, rErr)
		}
		w, ok := want[bf.Name]
		if !ok {
			t.Fatalf("bodgit unexpected entry %q", bf.Name)
		}
		if !bytes.Equal(b, w) {
			t.Fatalf("bodgit payload mismatch for %q", bf.Name)
		}
		if bf.CRC32 != 0 && crc32.ChecksumIEEE(b) != bf.CRC32 {
			t.Fatalf("bodgit CRC32 mismatch for %q: got=%x want=%x", bf.Name, crc32.ChecksumIEEE(b), bf.CRC32)
		}
	}
	if bzSeen != len(want) {
		t.Fatalf("bodgit entry count mismatch: got=%d want=%d", bzSeen, len(want))
	}
}

func TestSevenZipSolidFolderRawCopyMultiFolderAndFilterAuto(t *testing.T) {
	ctx := context.Background()
	plainA := makeNonSolidTestPayload(32<<10, 0x10101010)
	plainB := makeNonSolidTestPayload(24<<10, 0x20202020)
	elf1 := makeELF64X86TestBinary(16<<10, 0x30303030)
	elf2 := makeELF64X86TestBinary(16<<10, 0x40404040)
	addedData := makeNonSolidTestPayload(8<<10, 0x50505050)

	// Level 1 + FilterAuto writes 2 solid folders: folder 0 (plainA, plainB) and folder 1 (elf1, elf2 with BCJ).
	srcBytes := buildMultiFolderSolid7zViaBatch(t, vfs.WriteOptions{
		CodecID: "lzma2",
		Level:   1,
		Solid:   true,
		Filter:  FilterAuto,
	}, []vfs.BatchItem{
		memBatchItem("docs/", fs.ModeDir|0o755, nil),
		memBatchItem("docs/empty.txt", 0o644, nil),
		memBatchItem("docs/a.txt", 0o644, plainA),
		memBatchItem("docs/b.txt", 0o644, plainB),
		memBatchItem("bin/tool1.elf", 0o755, elf1),
		memBatchItem("bin/tool2.elf", 0o755, elf2),
	})

	ar, err := (Driver{}).Open(ctx, bytes.NewReader(srcBytes), vfs.OpenOptions{
		Name: "multi.7z",
		Size: int64(len(srcBytes)),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	if ar.Caps().Topology != vfs.TopologySolidStream {
		t.Fatalf("expected TopologySolidStream, got %v", ar.Caps().Topology)
	}
	src7z := ar.(*archiveReader)
	if len(src7z.rawMeta.folders) != 2 {
		t.Fatalf("expected 2 solid folders, got %d", len(src7z.rawMeta.folders))
	}
	sf0 := src7z.rawMeta.folderAt(0)
	sf1 := src7z.rawMeta.folderAt(1)
	if sf0.numSubStreams != 2 || len(sf0.subSizes) != 2 || len(sf0.subCRCs) != 2 {
		t.Fatalf("unexpected folder 0 substream metadata: %+v", sf0)
	}
	if sf1.numSubStreams != 2 || sf1.filterKind != FilterBCJ || len(sf1.subSizes) != 2 {
		t.Fatalf("unexpected folder 1 substream/filter metadata: %+v", sf1)
	}
	origFolder0 := bytes.Clone(srcBytes[sf0.packOffset : sf0.packOffset+sf0.totalPackSize])
	origFolder1 := bytes.Clone(srcBytes[sf1.packOffset : sf1.packOffset+sf1.totalPackSize])

	var emptyIDs, f0IDs, f1IDs []vfs.EntryID
	var emptyHdrs, f0Hdrs, f1Hdrs []vfs.EntryHeader
	for _, ent := range ar.Entries() {
		hdr := entryToTestHeader(ent)
		if ent.IsDir() || ent.UncompressedSize == 0 {
			emptyIDs = append(emptyIDs, ent.ID)
			emptyHdrs = append(emptyHdrs, hdr)
			continue
		}
		if ent.StreamID == 0 {
			if ent.Path == "docs/a.txt" {
				hdr.Path = "docs/a_renamed.txt"
			} else if ent.Path == "docs/b.txt" {
				hdr.Mode = 0o600
			}
			f0IDs = append(f0IDs, ent.ID)
			f0Hdrs = append(f0Hdrs, hdr)
		} else if ent.StreamID == 1 {
			f1IDs = append(f1IDs, ent.ID)
			f1Hdrs = append(f1Hdrs, hdr)
		}
	}

	// Subtest A: Preserve Folder 0 (with rename & chmod), break Folder 1 (drop tool2.elf), add new file.
	t.Run("preserve_folder0_break_folder1", func(t *testing.T) {
		var outBuf bytes.Buffer
		aw, err := (Driver{}).Create(ctx, &outBuf, vfs.WriteOptions{
			CodecID: "lzma2",
			Level:   5,
			Solid:   true,
			Filter:  FilterAuto,
		})
		if err != nil {
			t.Fatalf("Create dst: %v", err)
		}
		sfc, ok := aw.(vfs.SolidFolderCopier)
		if !ok {
			t.Fatal("sevenz writer must implement vfs.SolidFolderCopier")
		}

		if !sfc.CanCopySolidGroup(ar, emptyIDs, emptyHdrs) {
			t.Fatal("expected CanCopySolidGroup=true for empty/dir batch")
		}
		if !sfc.CanCopySolidGroup(ar, f0IDs, f0Hdrs) {
			t.Fatal("expected CanCopySolidGroup=true for intact folder 0")
		}
		if sfc.CanCopySolidGroup(ar, f1IDs[:1], f1Hdrs[:1]) {
			t.Fatal("expected CanCopySolidGroup=false for partial folder 1")
		}

		copied, rawB, err := sfc.CopySolidGroupRaw(ctx, ar, emptyIDs, emptyHdrs)
		if err != nil || !copied || rawB != 0 {
			t.Fatalf("CopySolidGroupRaw empty: copied=%v rawB=%d err=%v", copied, rawB, err)
		}
		copied, rawB, err = sfc.CopySolidGroupRaw(ctx, ar, f0IDs, f0Hdrs)
		if err != nil || !copied || rawB != int64(len(plainA)+len(plainB)) {
			t.Fatalf("CopySolidGroupRaw folder 0: copied=%v rawB=%d err=%v", copied, rawB, err)
		}
		if cPart, _, pErr := sfc.CopySolidGroupRaw(ctx, ar, f1IDs[:1], f1Hdrs[:1]); pErr != nil || cPart {
			t.Fatalf("CopySolidGroupRaw partial folder 1 must return false, got copied=%v err=%v", cPart, pErr)
		}

		// Re-encode remaining tool1.elf and new entry into trailing solid folder.
		rc, err := ar.OpenEntry(ctx, f1IDs[0])
		if err != nil {
			t.Fatalf("OpenEntry tool1: %v", err)
		}
		ew1, err := aw.CreateEntry(ctx, f1Hdrs[0])
		if err != nil {
			_ = rc.Close()
			t.Fatalf("CreateEntry tool1: %v", err)
		}
		if _, err := io.Copy(ew1, rc); err != nil {
			_ = rc.Close()
			t.Fatalf("Copy tool1: %v", err)
		}
		_ = rc.Close()
		if err := ew1.Close(); err != nil {
			t.Fatalf("Close tool1: %v", err)
		}

		ewNew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             "extra/new.txt",
			UncompressedSize: int64(len(addedData)),
			Mode:             0o644,
		})
		if err != nil {
			t.Fatalf("CreateEntry new: %v", err)
		}
		if _, err := ewNew.Write(addedData); err != nil {
			t.Fatalf("Write new: %v", err)
		}
		if err := ewNew.Close(); err != nil {
			t.Fatalf("Close new: %v", err)
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("Close dst: %v", err)
		}

		mutBytes := outBuf.Bytes()
		verifyAll7zEntriesWithDriverAndBodgit(t, mutBytes, "", map[string][]byte{
			"docs/":              nil,
			"docs/empty.txt":     nil,
			"docs/a_renamed.txt": plainA,
			"docs/b.txt":         plainB,
			"bin/tool1.elf":      elf1,
			"extra/new.txt":      addedData,
		})

		ar2, err := (Driver{}).Open(ctx, bytes.NewReader(mutBytes), vfs.OpenOptions{Name: "mutA.7z", Size: int64(len(mutBytes))})
		if err != nil {
			t.Fatalf("Open mutA: %v", err)
		}
		defer ar2.Close()
		dst7z := ar2.(*archiveReader)
		var bPerm fs.FileMode
		var f0OutIdx int32 = -1
		for _, e := range ar2.Entries() {
			if e.Path == "docs/b.txt" {
				bPerm = e.Mode.Perm()
				f0OutIdx = e.StreamID
			}
		}
		if bPerm != 0o600 {
			t.Fatalf("expected updated perm 0600 on docs/b.txt, got %o", bPerm)
		}
		sf0Out := dst7z.rawMeta.folderAt(int(f0OutIdx))
		if sf0Out == nil {
			t.Fatal("missing output folder 0 metadata")
		}
		gotF0 := mutBytes[sf0Out.packOffset : sf0Out.packOffset+sf0Out.totalPackSize]
		if !bytes.Equal(gotF0, origFolder0) {
			t.Fatalf("folder 0 packed stream not bit-identical: orig=%dB got=%dB", len(origFolder0), len(gotF0))
		}
	})

	// Subtest B: Break Folder 0, preserve Folder 1 (BCJ solid folder) bit-identically under FilterAuto.
	t.Run("break_folder0_preserve_bcj_folder1", func(t *testing.T) {
		var outBuf bytes.Buffer
		aw, err := (Driver{}).Create(ctx, &outBuf, vfs.WriteOptions{
			CodecID: "lzma2",
			Level:   5,
			Solid:   true,
			Filter:  FilterAuto,
		})
		if err != nil {
			t.Fatalf("Create dst: %v", err)
		}
		sfc := aw.(vfs.SolidFolderCopier)

		f1RenamedHdrs := slicesCloneHeaders(f1Hdrs)
		f1RenamedHdrs[0].Path = "bin/tool1_moved.elf"

		if sfc.CanCopySolidGroup(ar, f0IDs[:1], f0Hdrs[:1]) {
			t.Fatal("expected CanCopySolidGroup=false for partial folder 0")
		}
		if !sfc.CanCopySolidGroup(ar, f1IDs, f1RenamedHdrs) {
			t.Fatal("expected CanCopySolidGroup=true for intact BCJ folder 1 under FilterAuto")
		}

		copied, rawB, err := sfc.CopySolidGroupRaw(ctx, ar, f1IDs, f1RenamedHdrs)
		if err != nil || !copied || rawB != int64(len(elf1)+len(elf2)) {
			t.Fatalf("CopySolidGroupRaw BCJ folder 1 failed: copied=%v rawB=%d err=%v", copied, rawB, err)
		}

		// Write only docs/a.txt from folder 0.
		rc, err := ar.OpenEntry(ctx, f0IDs[0])
		if err != nil {
			t.Fatalf("OpenEntry a.txt: %v", err)
		}
		ew, err := aw.CreateEntry(ctx, entryToTestHeader(ar.Entries()[int(f0IDs[0])]))
		if err != nil {
			_ = rc.Close()
			t.Fatalf("CreateEntry a.txt: %v", err)
		}
		_, _ = io.Copy(ew, rc)
		_ = rc.Close()
		if err := ew.Close(); err != nil {
			t.Fatalf("Close a.txt: %v", err)
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("Close dst: %v", err)
		}

		mutBytes := outBuf.Bytes()
		verifyAll7zEntriesWithDriverAndBodgit(t, mutBytes, "", map[string][]byte{
			"bin/tool1_moved.elf": elf1,
			"bin/tool2.elf":       elf2,
			"docs/a.txt":          plainA,
		})

		ar2, err := (Driver{}).Open(ctx, bytes.NewReader(mutBytes), vfs.OpenOptions{Name: "mutB.7z", Size: int64(len(mutBytes))})
		if err != nil {
			t.Fatalf("Open mutB: %v", err)
		}
		defer ar2.Close()
		dst7z := ar2.(*archiveReader)
		var f1OutIdx int32 = -1
		for _, e := range ar2.Entries() {
			if e.Path == "bin/tool2.elf" {
				f1OutIdx = e.StreamID
			}
		}
		sf1Out := dst7z.rawMeta.folderAt(int(f1OutIdx))
		gotF1 := mutBytes[sf1Out.packOffset : sf1Out.packOffset+sf1Out.totalPackSize]
		if !bytes.Equal(gotF1, origFolder1) {
			t.Fatalf("BCJ folder 1 packed stream not bit-identical: orig=%dB got=%dB", len(origFolder1), len(gotF1))
		}
	})
}

func slicesCloneHeaders(in []vfs.EntryHeader) []vfs.EntryHeader {
	out := make([]vfs.EntryHeader, len(in))
	copy(out, in)
	return out
}

func TestSevenZipSolidFolderRawCopyGuardrailsAndBoundaryCases(t *testing.T) {
	ctx := context.Background()
	p0 := makeNonSolidTestPayload(12<<10, 0x1111)
	p1 := makeNonSolidTestPayload(12<<10, 0x2222)
	elf := makeELF64X86TestBinary(8<<10, 0x3333)

	for _, codecID := range []string{"lzma2", "zstd"} {
		t.Run(codecID, func(t *testing.T) {
			srcBytes := buildMultiFolderSolid7zViaBatch(t, vfs.WriteOptions{
				CodecID: codecID,
				Level:   3,
				Solid:   true,
				Filter:  FilterAuto,
			}, []vfs.BatchItem{
				memBatchItem("dir/", fs.ModeDir|0o755, nil),
				memBatchItem("f0.bin", 0o644, p0),
				memBatchItem("f1.bin", 0o644, p1),
				memBatchItem("app.elf", 0o755, elf),
			})

			ar, err := (Driver{}).Open(ctx, bytes.NewReader(srcBytes), vfs.OpenOptions{Name: "guard.7z", Size: int64(len(srcBytes))})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer ar.Close()

			entries := ar.Entries() // [0]=dir/, [1]=f0.bin (stream 0), [2]=f1.bin (stream 0), [3]=app.elf (stream 1)
			dirE, f0E, f1E, elfE := entries[0], entries[1], entries[2], entries[3]
			dirH, f0H, f1H, elfH := entryToTestHeader(dirE), entryToTestHeader(f0E), entryToTestHeader(f1E), entryToTestHeader(elfE)

			// 1. Non-solid writer MUST refuse CanCopySolidGroup.
			awNS, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: codecID, Level: 3, Solid: false})
			if awNS.(vfs.SolidFolderCopier).CanCopySolidGroup(ar, []vfs.EntryID{f0E.ID, f1E.ID}, []vfs.EntryHeader{f0H, f1H}) {
				t.Fatal("CanCopySolidGroup MUST return false when writer is non-solid")
			}
			_ = awNS.Close()

			// 2. Solid matching writer checks structural/order/duplicate guardrails.
			var outBuf bytes.Buffer
			aw, _ := (Driver{}).Create(ctx, &outBuf, vfs.WriteOptions{CodecID: codecID, Level: 5, Solid: true, Filter: FilterAuto})
			sfc := aw.(vfs.SolidFolderCopier)

			if sfc.CanCopySolidGroup(ar, nil, nil) {
				t.Fatal("empty srcIDs must return false")
			}
			if sfc.CanCopySolidGroup(ar, []vfs.EntryID{f0E.ID, f1E.ID}, []vfs.EntryHeader{f0H}) {
				t.Fatal("mismatched hdr slice length must return false")
			}
			if sfc.CanCopySolidGroup(ar, []vfs.EntryID{f1E.ID, f0E.ID}, []vfs.EntryHeader{f1H, f0H}) {
				t.Fatal("out-of-order EntryIDs must return false")
			}
			if sfc.CanCopySolidGroup(ar, []vfs.EntryID{f0E.ID, f0E.ID}, []vfs.EntryHeader{f0H, f0H}) {
				t.Fatal("duplicate EntryIDs must return false")
			}
			if sfc.CanCopySolidGroup(ar, []vfs.EntryID{f0E.ID, f1E.ID, elfE.ID}, []vfs.EntryHeader{f0H, f1H, elfH}) {
				t.Fatal("cross-folder EntryIDs must return false")
			}
			if sfc.CanCopySolidGroup(ar, []vfs.EntryID{f0E.ID}, []vfs.EntryHeader{f0H}) {
				t.Fatal("partial multi-entry solid folder must return false")
			}
			badModeH := f0H
			badModeH.Mode = fs.ModeDir | 0o755
			if sfc.CanCopySolidGroup(ar, []vfs.EntryID{f0E.ID, f1E.ID}, []vfs.EntryHeader{badModeH, f1H}) {
				t.Fatal("file->dir mode change must return false")
			}
			badDirH := dirH
			badDirH.Mode = 0o644
			if sfc.CanCopySolidGroup(ar, []vfs.EntryID{dirE.ID}, []vfs.EntryHeader{badDirH}) {
				t.Fatal("dir->file mode change must return false")
			}

			// Single-entry folder (stream 1: app.elf) in solid writer MUST succeed and copy verbatim!
			if !sfc.CanCopySolidGroup(ar, []vfs.EntryID{elfE.ID}, []vfs.EntryHeader{elfH}) {
				t.Fatal("single-entry folder in solid archive should pass CanCopySolidGroup")
			}
			// Mixed empty + intact folder 0 must also succeed cleanly.
			if !sfc.CanCopySolidGroup(ar, []vfs.EntryID{dirE.ID, f0E.ID, f1E.ID}, []vfs.EntryHeader{dirH, f0H, f1H}) {
				t.Fatal("mixed empty dir + intact folder 0 should pass CanCopySolidGroup")
			}
			copied, _, err := sfc.CopySolidGroupRaw(ctx, ar, []vfs.EntryID{dirE.ID, f0E.ID, f1E.ID}, []vfs.EntryHeader{dirH, f0H, f1H})
			if err != nil || !copied {
				t.Fatalf("CopySolidGroupRaw mixed empty+folder0 failed: copied=%v err=%v", copied, err)
			}
			copied, _, err = sfc.CopySolidGroupRaw(ctx, ar, []vfs.EntryID{elfE.ID}, []vfs.EntryHeader{elfH})
			if err != nil || !copied {
				t.Fatalf("CopySolidGroupRaw single-entry folder1 failed: copied=%v err=%v", copied, err)
			}
			if err := aw.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			verifyAll7zEntriesWithDriverAndBodgit(t, outBuf.Bytes(), "", map[string][]byte{
				"dir/":    nil,
				"f0.bin":  p0,
				"f1.bin":  p1,
				"app.elf": elf,
			})

			// 3. Codec and Filter mismatches.
			otherCodec := "zstd"
			if codecID == "zstd" {
				otherCodec = "lzma2"
			}
			awCodecMismatch, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: otherCodec, Level: 3, Solid: true})
			if awCodecMismatch.(vfs.SolidFolderCopier).CanCopySolidGroup(ar, []vfs.EntryID{f0E.ID, f1E.ID}, []vfs.EntryHeader{f0H, f1H}) {
				t.Fatal("codec mismatch must return false")
			}
			_ = awCodecMismatch.Close()

			awNoFilt, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: codecID, Level: 3, Solid: true, Filter: FilterNone})
			if awNoFilt.(vfs.SolidFolderCopier).CanCopySolidGroup(ar, []vfs.EntryID{elfE.ID}, []vfs.EntryHeader{elfH}) {
				t.Fatal("FilterNone writer on BCJ folder must return false")
			}
			_ = awNoFilt.Close()

			awArm, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: codecID, Level: 3, Solid: true, Filter: FilterARM64})
			if awArm.(vfs.SolidFolderCopier).CanCopySolidGroup(ar, []vfs.EntryID{elfE.ID}, []vfs.EntryHeader{elfH}) {
				t.Fatal("FilterARM64 writer on BCJ folder must return false")
			}
			_ = awArm.Close()
		})
	}

	// Unknown filter under FilterAuto must be rejected by both CanCopyRaw and CanCopySolidGroup.
	arFake := &archiveReader{
		src: bytes.NewReader([]byte{1, 2, 3, 4}),
		rawMeta: &szRawArchiveMeta{
			folders: []szParsedFolder{{
				coders:         []szParsedCoder{{id: coderLZMA2, properties: []byte{0x10}, unpackSizes: []uint64{100}}},
				packSizes:      []uint64{4},
				totalPackSize:  4,
				unpackSize:     100,
				numSubStreams:  1,
				subSizes:       []uint64{100},
				primaryCodecID: "lzma2",
				filterUnknown:  true,
			}},
		},
		entries: []vfs.Entry{{
			ID:               0,
			StreamID:         0,
			Path:             "unk.bin",
			UncompressedSize: 100,
			Mode:             0o644,
		}},
	}
	awAuto, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Solid: false, Filter: FilterAuto})
	if awAuto.(*archiveWriter).CanCopyRaw(arFake, 0, vfs.EntryHeader{Path: "unk.bin", Mode: 0o644, UncompressedSize: 100}) {
		t.Fatal("CanCopyRaw must reject filterUnknown under FilterAuto")
	}
	_ = awAuto.Close()
	awSolidAuto, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Solid: true, Filter: FilterAuto})
	if awSolidAuto.(vfs.SolidFolderCopier).CanCopySolidGroup(arFake, []vfs.EntryID{0}, []vfs.EntryHeader{{Path: "unk.bin", Mode: 0o644, UncompressedSize: 100}}) {
		t.Fatal("CanCopySolidGroup must reject filterUnknown under FilterAuto")
	}
	_ = awSolidAuto.Close()
}

func TestSevenZipSolidFolderRawCopyEncryptionAndUnknownSubCRCs(t *testing.T) {
	ctx := context.Background()
	pwd := "SolidAes256#2026"
	p0 := makeNonSolidTestPayload(20<<10, 0xaaaa)
	p1 := makeNonSolidTestPayload(18<<10, 0xbbbb)
	p2 := makeNonSolidTestPayload(10<<10, 0xcccc)
	elf := makeELF64X86TestBinary(8<<10, 0xdddd)

	for _, encHdrs := range []bool{false, true} {
		name := "payload_aes"
		if encHdrs {
			name = "header_aes"
		}
		t.Run(name, func(t *testing.T) {
			srcBytes := buildMultiFolderSolid7zViaBatch(t, vfs.WriteOptions{
				CodecID:        "lzma2",
				Level:          3,
				Solid:          true,
				Filter:         FilterAuto,
				Encryption:     vfs.EncryptAES256,
				EncryptHeaders: encHdrs,
				Password:       []byte(pwd),
			}, []vfs.BatchItem{
				memBatchItem("vault/", fs.ModeDir|0o755, nil),
				memBatchItem("vault/s0.dat", 0o644, p0),
				memBatchItem("vault/s1.dat", 0o644, p1),
				memBatchItem("vault/tool.elf", 0o755, elf),
			})

			var openOpts vfs.OpenOptions
			openOpts.Name = "enc_solid.7z"
			openOpts.Size = int64(len(srcBytes))
			if encHdrs {
				openOpts.Password = vfs.StaticPassword(pwd)
			}
			ar, err := (Driver{}).Open(ctx, bytes.NewReader(srcBytes), openOpts)
			if err != nil {
				t.Fatalf("Open encrypted solid: %v", err)
			}
			defer ar.Close()

			src7z := ar.(*archiveReader)
			sf0 := src7z.rawMeta.folderAt(0)
			if sf0 == nil || !sf0.hasAES {
				t.Fatalf("expected AES solid folder 0, got %+v", sf0)
			}
			origCipher0 := bytes.Clone(srcBytes[sf0.packOffset : sf0.packOffset+sf0.totalPackSize])

			var dirIDs, f0IDs []vfs.EntryID
			var dirHdrs, f0Hdrs []vfs.EntryHeader
			for _, ent := range ar.Entries() {
				hdr := entryToTestHeader(ent)
				if ent.IsDir() || ent.UncompressedSize == 0 {
					dirIDs = append(dirIDs, ent.ID)
					dirHdrs = append(dirHdrs, hdr)
				} else if ent.StreamID == 0 {
					if ent.Path == "vault/s0.dat" {
						hdr.Path = "vault/s0_ren.dat"
					}
					f0IDs = append(f0IDs, ent.ID)
					f0Hdrs = append(f0Hdrs, hdr)
				}
			}

			// 1. Wrong password MUST fail CanCopySolidGroup.
			awWrong, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{
				CodecID:        "lzma2",
				Level:          5,
				Solid:          true,
				Encryption:     vfs.EncryptAES256,
				EncryptHeaders: encHdrs,
				Password:       []byte("WrongPwd!"),
			})
			if awWrong.(vfs.SolidFolderCopier).CanCopySolidGroup(ar, f0IDs, f0Hdrs) {
				t.Fatal("CanCopySolidGroup MUST return false on wrong password")
			}
			_ = awWrong.Close()

			// 2. Plain writer MUST fail CanCopySolidGroup on encrypted folder.
			awPlain, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: true})
			if awPlain.(vfs.SolidFolderCopier).CanCopySolidGroup(ar, f0IDs, f0Hdrs) {
				t.Fatal("CanCopySolidGroup MUST return false for encrypted->plain")
			}
			_ = awPlain.Close()

			// 3. Matching password MUST copy ciphertext bit-identically.
			var dstBuf bytes.Buffer
			awOK, err := (Driver{}).Create(ctx, &dstBuf, vfs.WriteOptions{
				CodecID:        "lzma2",
				Level:          5,
				Solid:          true,
				Filter:         FilterAuto,
				Encryption:     vfs.EncryptAES256,
				EncryptHeaders: encHdrs,
				Password:       []byte(pwd),
			})
			if err != nil {
				t.Fatalf("Create match: %v", err)
			}
			sfc := awOK.(vfs.SolidFolderCopier)
			if !sfc.CanCopySolidGroup(ar, f0IDs, f0Hdrs) {
				t.Fatal("expected CanCopySolidGroup=true with matching password")
			}
			if c, _, err := sfc.CopySolidGroupRaw(ctx, ar, dirIDs, dirHdrs); err != nil || !c {
				t.Fatalf("CopySolidGroupRaw dir: copied=%v err=%v", c, err)
			}
			if c, _, err := sfc.CopySolidGroupRaw(ctx, ar, f0IDs, f0Hdrs); err != nil || !c {
				t.Fatalf("CopySolidGroupRaw folder0: copied=%v err=%v", c, err)
			}
			ew2, err := awOK.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "vault/added.dat",
				UncompressedSize: int64(len(p2)),
				Mode:             0o644,
			})
			if err != nil {
				t.Fatalf("CreateEntry added: %v", err)
			}
			_, _ = ew2.Write(p2)
			if err := ew2.Close(); err != nil {
				t.Fatalf("Close added: %v", err)
			}
			if err := awOK.Close(); err != nil {
				t.Fatalf("Close dst: %v", err)
			}

			mutBytes := dstBuf.Bytes()
			verifyAll7zEntriesWithDriverAndBodgit(t, mutBytes, pwd, map[string][]byte{
				"vault/":           nil,
				"vault/s0_ren.dat": p0,
				"vault/s1.dat":     p1,
				"vault/added.dat":  p2,
			})
			arCheck, err := (Driver{}).Open(ctx, bytes.NewReader(mutBytes), vfs.OpenOptions{
				Name:     "check.7z",
				Size:     int64(len(mutBytes)),
				Password: vfs.StaticPassword(pwd),
			})
			if err != nil {
				t.Fatalf("Open mutated encrypted: %v", err)
			}
			defer arCheck.Close()
			sfCheck0 := arCheck.(*archiveReader).rawMeta.folderAt(0)
			gotCipher0 := mutBytes[sfCheck0.packOffset : sfCheck0.packOffset+sfCheck0.totalPackSize]
			if !bytes.Equal(gotCipher0, origCipher0) {
				t.Fatal("encrypted solid folder ciphertext was re-encrypted instead of raw-copied")
			}
		})
	}

	// Verify parse7zSubStreamsInfo handles official-7z-style unknownCount CRC list cleanly.
	var hdr bytes.Buffer
	// PackInfo: packPos=0, numPack=2, sizes=(10, 20)
	hdr.WriteByte(szIDPackInfo)
	write7zUint64(&hdr, 0)
	write7zUint64(&hdr, 2)
	hdr.WriteByte(szIDSize)
	write7zUint64(&hdr, 10)
	write7zUint64(&hdr, 20)
	hdr.WriteByte(szIDEnd)

	// UnpackInfo: 2 copy folders; folder 0 has hasCRC=true, folder 1 has hasCRC=false
	hdr.WriteByte(szIDUnpackInfo)
	hdr.WriteByte(szIDFolder)
	write7zUint64(&hdr, 2)
	hdr.WriteByte(0)
	for range 2 {
		write7zUint64(&hdr, 1)
		hdr.WriteByte(byte(len(coderCopy)))
		hdr.Write(coderCopy)
	}
	hdr.WriteByte(szIDCodersUnpackSize)
	write7zUint64(&hdr, 10)
	write7zUint64(&hdr, 20)
	hdr.WriteByte(szIDCRC)
	hdr.WriteByte(0)
	hdr.Write(packBools([]bool{true, false}))
	var crcLE [4]byte
	binary.LittleEndian.PutUint32(crcLE[:], 0x11223344)
	hdr.Write(crcLE[:])
	hdr.WriteByte(szIDEnd)

	// SubStreamsInfo: numUnpack=(1, 2), size=(7), kCRC with ONLY unknownCount=2 CRCs (omitting folder 0's known CRC!)
	hdr.WriteByte(szIDSubStreamsInfo)
	hdr.WriteByte(szIDNumUnpackStream)
	write7zUint64(&hdr, 1)
	write7zUint64(&hdr, 2)
	hdr.WriteByte(szIDSize)
	write7zUint64(&hdr, 7)
	hdr.WriteByte(szIDCRC)
	hdr.WriteByte(1) // allDefined = 1 for the 2 unknown streams
	binary.LittleEndian.PutUint32(crcLE[:], 0xAABBCCDD)
	hdr.Write(crcLE[:])
	binary.LittleEndian.PutUint32(crcLE[:], 0x55667788)
	hdr.Write(crcLE[:])
	hdr.WriteByte(szIDEnd)
	hdr.WriteByte(szIDEnd)

	si, err := parseStreamsInfoFromBytes(hdr.Bytes(), 32, 1000)
	if err != nil {
		t.Fatalf("parseStreamsInfoFromBytes unknownCount CRC: %v", err)
	}
	if len(si.folders) != 2 {
		t.Fatalf("expected 2 folders, got %d", len(si.folders))
	}
	if !bytesEqualU64(si.folders[0].subSizes, []uint64{10}) || !si.folders[0].subHasCRC[0] || si.folders[0].subCRCs[0] != 0x11223344 {
		t.Fatalf("unexpected folder 0 sub meta: %+v", si.folders[0])
	}
	if !bytesEqualU64(si.folders[1].subSizes, []uint64{7, 13}) || len(si.folders[1].subCRCs) != 2 || si.folders[1].subCRCs[0] != 0xAABBCCDD || si.folders[1].subCRCs[1] != 0x55667788 {
		t.Fatalf("unexpected folder 1 sub meta: %+v", si.folders[1])
	}
}

func bytesEqualU64(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestWriteStreamsInfo7zOfficialSubStreamCRCCount(t *testing.T) {
	// Folder 0 has 2 substreams, Folder 1 has 1 substream (mutated solid 7z layout).
	// Official 7-Zip counts SubStreamsInfo kCRC digests as:
	//   for each folder: if numSubStreams != 1 || !folder.DigestDefined { numDigests += numSubStreams }
	// bodgit/sevenzip always reads sum(numSubStreams).
	// Verify writeStreamsInfo emits headers where BOTH counts match the exact trailing bytes before szIDEnd.
	folders := []szFolderMeta{
		{
			coders:   []szCoderMeta{{id: coderCopy, unpackSize: 30}},
			packSize: 30,
			hasCRC:   true,
			subStreams: []szSubStreamMeta{
				{unpackSize: 10, crc: 0x11111111},
				{unpackSize: 20, crc: 0x22222222},
			},
			unpackCRC: 0xAAAAAAAA,
		},
		{
			coders:   []szCoderMeta{{id: coderCopy, unpackSize: 40}},
			packSize: 40,
			hasCRC:   true,
			subStreams: []szSubStreamMeta{
				{unpackSize: 40, crc: 0x33333333},
			},
			unpackCRC: 0x33333333,
		},
	}

	var buf bytes.Buffer
	writeStreamsInfo(&buf, folders, 0, true)
	raw := buf.Bytes()

	// Strict official 7-Zip ReadStreamsInfo walk (no fallback).
	r := bytes.NewReader(raw)
	mustByte := func(want byte, label string) {
		got, err := r.ReadByte()
		if err != nil || got != want {
			t.Fatalf("%s: got 0x%02x err=%v, want 0x%02x", label, got, err, want)
		}
	}
	mustByte(szIDPackInfo, "PackInfo")
	if _, err := read7zVarUint64(r); err != nil {
		t.Fatal(err)
	}
	numPack, err := read7zVarUint64(r)
	if err != nil || numPack != 2 {
		t.Fatalf("numPack=%d err=%v", numPack, err)
	}
	mustByte(szIDSize, "PackSize")
	for range numPack {
		if _, err := read7zVarUint64(r); err != nil {
			t.Fatal(err)
		}
	}
	mustByte(szIDEnd, "PackInfo End")

	mustByte(szIDUnpackInfo, "UnpackInfo")
	mustByte(szIDFolder, "Folder")
	numFolders, err := read7zVarUint64(r)
	if err != nil || numFolders != 2 {
		t.Fatalf("numFolders=%d err=%v", numFolders, err)
	}
	mustByte(0, "external")
	for range numFolders {
		numCoders, err := read7zVarUint64(r)
		if err != nil || numCoders != 1 {
			t.Fatalf("numCoders=%d err=%v", numCoders, err)
		}
		flags, err := r.ReadByte()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Seek(int64(flags&0x0f), io.SeekCurrent); err != nil {
			t.Fatal(err)
		}
	}
	mustByte(szIDCodersUnpackSize, "CodersUnpackSize")
	for range numFolders {
		if _, err := read7zVarUint64(r); err != nil {
			t.Fatal(err)
		}
	}
	nextID, err := r.ReadByte()
	if err != nil {
		t.Fatal(err)
	}
	folderDigestDef := make([]bool, numFolders)
	if nextID == szIDCRC {
		defs, _, err := read7zCRCList(r, int(numFolders))
		if err != nil {
			t.Fatalf("UnpackInfo kCRC: %v", err)
		}
		copy(folderDigestDef, defs)
		nextID, err = r.ReadByte()
		if err != nil {
			t.Fatal(err)
		}
	}
	if nextID != szIDEnd {
		t.Fatalf("expected UnpackInfo End, got 0x%02x", nextID)
	}

	mustByte(szIDSubStreamsInfo, "SubStreamsInfo")
	mustByte(szIDNumUnpackStream, "NumUnpackStream")
	counts := make([]uint64, numFolders)
	var totalSubs uint64
	var officialDigests int
	for i := range numFolders {
		c, err := read7zVarUint64(r)
		if err != nil {
			t.Fatal(err)
		}
		counts[i] = c
		totalSubs += c
		if c != 1 || !folderDigestDef[i] {
			officialDigests += int(c)
		}
	}
	if officialDigests != int(totalSubs) {
		t.Fatalf("7-Zip official digest count (%d) != bodgit totalSubs (%d); folderDigestDef=%v counts=%v",
			officialDigests, totalSubs, folderDigestDef, counts)
	}
	mustByte(szIDSize, "SubStreams Size")
	for _, c := range counts {
		if c > 1 {
			for range c - 1 {
				if _, err := read7zVarUint64(r); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	mustByte(szIDCRC, "SubStreams CRC")
	defs, crcs, err := read7zCRCList(r, officialDigests)
	if err != nil {
		t.Fatalf("SubStreams read7zCRCList: %v", err)
	}
	if len(crcs) != 3 || !defs[0] || !defs[1] || !defs[2] || crcs[2] != 0x33333333 {
		t.Fatalf("unexpected SubStreams CRCs: defs=%v crcs=%x", defs, crcs)
	}
	mustByte(szIDEnd, "SubStreams End")
	mustByte(szIDEnd, "StreamsInfo End")
	if r.Len() != 0 {
		t.Fatalf("unexpected %d trailing bytes in StreamsInfo", r.Len())
	}
}
