// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func entryToTestHeader(e vfs.Entry) vfs.EntryHeader {
	return vfs.EntryHeader{
		Path:             e.Path,
		LinkTarget:       e.LinkTarget,
		UncompressedSize: e.UncompressedSize,
		ModTime:          e.ModTime,
		Mode:             e.Mode,
		UID:              e.UID,
		GID:              e.GID,
		Xattrs:           e.Xattrs,
	}
}

func buildDeterministic7z(t *testing.T, wopts vfs.WriteOptions, entries []struct {
	path string
	mode fs.FileMode
	data []byte
}) []byte {
	t.Helper()
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, wopts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		w, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             e.path,
			UncompressedSize: int64(len(e.data)),
			Mode:             mode,
			ModTime:          time.Unix(1700000000, 0).UTC(),
		})
		if err != nil {
			t.Fatalf("CreateEntry(%s): %v", e.path, err)
		}
		if !mode.IsDir() && len(e.data) > 0 {
			if _, err := w.Write(e.data); err != nil {
				t.Fatalf("Write(%s): %v", e.path, err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close(%s): %v", e.path, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("archive Close: %v", err)
	}
	return buf.Bytes()
}

func makeNonSolidTestPayload(size int, salt uint64) []byte {
	out := make([]byte, size)
	tpl := []byte("packvector-sevenz-raw-copy-verification-block-0123456789abcdef\n")
	split := (size * 7) / 10
	for p := 0; p < split; {
		p += copy(out[p:split], tpl)
	}
	st := salt | 1
	for p := split; p+8 <= size; p += 8 {
		st ^= st >> 12
		st ^= st << 25
		st ^= st >> 27
		binary.LittleEndian.PutUint64(out[p:], st*0x2545F4914F6CDD1D)
	}
	return out
}

func TestSevenZipNonSolidRawCopyMetadataAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	bigPayload := makeNonSolidTestPayload(128<<10, 0x12345678)
	renamePayload := makeNonSolidTestPayload(48<<10, 0x9abcdef0)
	delPayload := []byte("to-be-deleted-payload")
	addedPayload := makeNonSolidTestPayload(16<<10, 0xdeadbeef)

	srcEntries := []struct {
		path string
		mode fs.FileMode
		data []byte
	}{
		{path: "docs/", mode: fs.ModeDir | 0o755},
		{path: "empty.txt", mode: 0o644, data: nil},
		{path: "keep.bin", mode: 0o644, data: bigPayload},
		{path: "old_name.dat", mode: 0o640, data: renamePayload},
		{path: "drop_me.txt", mode: 0o644, data: delPayload},
	}

	for _, codecID := range []string{"lzma2", "zstd", "lzma", "deflate", "store"} {
		t.Run(codecID, func(t *testing.T) {
			rawArchive := buildDeterministic7z(t, vfs.WriteOptions{
				CodecID: codecID,
				Level:   5,
				Solid:   false,
			}, srcEntries)

			ar, err := (Driver{}).Open(ctx, bytes.NewReader(rawArchive), vfs.OpenOptions{
				Name: "nonsolid.7z",
				Size: int64(len(rawArchive)),
			})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer ar.Close()

			if gotTopo := ar.Caps().Topology; gotTopo != vfs.TopologyRandomAccess {
				t.Fatalf("expected non-solid 7z TopologyRandomAccess, got %v", gotTopo)
			}

			src7z := ar.(*archiveReader)
			var keepOrigPacked []byte
			var renameOrigPacked []byte
			for _, ent := range ar.Entries() {
				if !ent.IsDir() && ent.UncompressedSize > 0 {
					if ent.CompressedSize <= 0 {
						t.Fatalf("expected positive CompressedSize for non-solid %s, got %d", ent.Path, ent.CompressedSize)
					}
					if ent.Flags&vfs.EntryFlagHasCRC32 == 0 {
						t.Fatalf("expected EntryFlagHasCRC32 on %s", ent.Path)
					}
					if ent.Method == "7z" || strings.Contains(ent.Method, "Solid") {
						t.Fatalf("unexpected non-solid method label %q for %s", ent.Method, ent.Path)
					}
					sf := src7z.rawMeta.folderAt(int(ent.StreamID))
					if sf == nil {
						t.Fatalf("missing parsed folder metadata for %s", ent.Path)
					}
					slice := rawArchive[sf.packOffset : sf.packOffset+sf.totalPackSize]
					if ent.Path == "keep.bin" {
						keepOrigPacked = bytes.Clone(slice)
					} else if ent.Path == "old_name.dat" {
						renameOrigPacked = bytes.Clone(slice)
					}
				}
			}

			var outBuf bytes.Buffer
			aw, err := (Driver{}).Create(ctx, &outBuf, vfs.WriteOptions{
				CodecID: codecID,
				Level:   5,
				Solid:   false,
			})
			if err != nil {
				t.Fatalf("Create dst: %v", err)
			}
			rcop, ok := aw.(vfs.RawEntryCopier)
			if !ok {
				t.Fatal("sevenz writer must implement vfs.RawEntryCopier")
			}
			szAW := aw.(*archiveWriter)

			for _, ent := range ar.Entries() {
				if ent.Path == "drop_me.txt" {
					continue
				}
				hdr := entryToTestHeader(ent)
				if ent.Path == "old_name.dat" {
					hdr.Path = "moved/new_name.dat"
					hdr.Mode = 0o755
				}
				if !szAW.CanCopyRaw(ar, ent.ID, hdr) {
					t.Fatalf("expected CanCopyRaw=true for %s (new=%s)", ent.Path, hdr.Path)
				}
				copied, rawB, cpErr := rcop.CopyEntryRaw(ctx, ar, ent.ID, hdr)
				if cpErr != nil {
					t.Fatalf("CopyEntryRaw(%s): %v", ent.Path, cpErr)
				}
				if !copied {
					t.Fatalf("expected CopyEntryRaw copied=true for %s", ent.Path)
				}
				if !ent.IsDir() && ent.UncompressedSize > 0 && rawB <= 0 {
					t.Fatalf("expected positive rawBytes for %s, got %d", ent.Path, rawB)
				}
			}

			ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "added.bin",
				UncompressedSize: int64(len(addedPayload)),
				Mode:             0o644,
			})
			if err != nil {
				t.Fatalf("CreateEntry added.bin: %v", err)
			}
			if _, err := ew.Write(addedPayload); err != nil {
				t.Fatalf("Write added.bin: %v", err)
			}
			if err := ew.Close(); err != nil {
				t.Fatalf("Close added.bin: %v", err)
			}
			if err := aw.Close(); err != nil {
				t.Fatalf("Close dst: %v", err)
			}

			mutBytes := outBuf.Bytes()
			ar2, err := (Driver{}).Open(ctx, bytes.NewReader(mutBytes), vfs.OpenOptions{
				Name: "mutated.7z",
				Size: int64(len(mutBytes)),
			})
			if err != nil {
				t.Fatalf("Open mutated: %v", err)
			}
			defer ar2.Close()

			if ar2.Caps().Topology != vfs.TopologyRandomAccess {
				t.Fatalf("mutated archive expected TopologyRandomAccess, got %v", ar2.Caps().Topology)
			}

			dst7z := ar2.(*archiveReader)
			got := make(map[string][]byte)
			for _, ent := range ar2.Entries() {
				if ent.IsDir() {
					got[ent.Path] = nil
					continue
				}
				rc, oErr := ar2.OpenEntry(ctx, ent.ID)
				if oErr != nil {
					t.Fatalf("OpenEntry(%s): %v", ent.Path, oErr)
				}
				data, rErr := io.ReadAll(rc)
				_ = rc.Close()
				if rErr != nil {
					t.Fatalf("ReadAll(%s): %v", ent.Path, rErr)
				}
				got[ent.Path] = data

				if ent.Path == "keep.bin" {
					sf2 := dst7z.rawMeta.folderAt(int(ent.StreamID))
					gotPacked := mutBytes[sf2.packOffset : sf2.packOffset+sf2.totalPackSize]
					if !bytes.Equal(gotPacked, keepOrigPacked) {
						t.Fatalf("keep.bin packed stream bytes differ! origLen=%d newLen=%d", len(keepOrigPacked), len(gotPacked))
					}
				}
				if ent.Path == "moved/new_name.dat" {
					sf2 := dst7z.rawMeta.folderAt(int(ent.StreamID))
					gotPacked := mutBytes[sf2.packOffset : sf2.packOffset+sf2.totalPackSize]
					if !bytes.Equal(gotPacked, renameOrigPacked) {
						t.Fatalf("moved/new_name.dat packed stream bytes differ!")
					}
					if ent.Mode.Perm() != 0o755 {
						t.Fatalf("expected updated mode 0755 on renamed entry, got %v", ent.Mode)
					}
				}
			}

			if _, exists := got["drop_me.txt"]; exists {
				t.Fatal("deleted entry drop_me.txt still present")
			}
			if _, exists := got["old_name.dat"]; exists {
				t.Fatal("old entry path old_name.dat still present")
			}
			if _, ok := got["docs/"]; !ok {
				if _, ok2 := got["docs"]; !ok2 {
					t.Fatalf("missing docs directory, keys=%v", got)
				}
			}
			if b, ok := got["empty.txt"]; !ok || len(b) != 0 {
				t.Fatalf("empty.txt mismatch: ok=%v len=%d", ok, len(b))
			}
			if !bytes.Equal(got["keep.bin"], bigPayload) {
				t.Fatalf("keep.bin extracted mismatch")
			}
			if !bytes.Equal(got["moved/new_name.dat"], renamePayload) {
				t.Fatalf("moved/new_name.dat extracted mismatch")
			}
			if !bytes.Equal(got["added.bin"], addedPayload) {
				t.Fatalf("added.bin extracted mismatch")
			}

			bz, bErr := sevenzip.NewReader(bytes.NewReader(mutBytes), int64(len(mutBytes)))
			if bErr != nil {
				t.Fatalf("bodgit NewReader: %v", bErr)
			}
			for _, bf := range bz.File {
				if bf.Mode().IsDir() {
					continue
				}
				rc, oErr := bf.Open()
				if oErr != nil {
					t.Fatalf("bodgit Open(%s): %v", bf.Name, oErr)
				}
				bdata, rErr := io.ReadAll(rc)
				_ = rc.Close()
				if rErr != nil {
					t.Fatalf("bodgit ReadAll(%s): %v", bf.Name, rErr)
				}
				if bf.CRC32 != 0 && crc32.ChecksumIEEE(bdata) != bf.CRC32 {
					t.Fatalf("CRC mismatch on %s", bf.Name)
				}
			}
		})
	}
}

func TestSevenZipRawCopyEncryptionAndBoundaries(t *testing.T) {
	ctx := context.Background()
	pwd := "CorrectHorse7z#2026"
	payloadA := makeNonSolidTestPayload(64<<10, 0x11223344)
	payloadB := makeNonSolidTestPayload(32<<10, 0x55667788)

	for _, encHdrs := range []bool{false, true} {
		modeName := "payload_aes"
		if encHdrs {
			modeName = "header_aes"
		}
		t.Run(modeName, func(t *testing.T) {
			encRaw := buildDeterministic7z(t, vfs.WriteOptions{
				CodecID:        "lzma2",
				Level:          5,
				Solid:          false,
				Encryption:     vfs.EncryptAES256,
				EncryptHeaders: encHdrs,
				Password:       []byte(pwd),
			}, []struct {
				path string
				mode fs.FileMode
				data []byte
			}{
				{path: "a.bin", mode: 0o644, data: payloadA},
				{path: "b.bin", mode: 0o644, data: payloadB},
			})

			var openOpts vfs.OpenOptions
			openOpts.Name = "enc.7z"
			openOpts.Size = int64(len(encRaw))
			if encHdrs {
				openOpts.Password = vfs.StaticPassword(pwd)
			}
			ar, err := (Driver{}).Open(ctx, bytes.NewReader(encRaw), openOpts)
			if err != nil {
				t.Fatalf("Open encrypted: %v", err)
			}
			defer ar.Close()

			if ar.Caps().Topology != vfs.TopologyRandomAccess {
				t.Fatalf("expected non-solid encrypted 7z TopologyRandomAccess, got %v", ar.Caps().Topology)
			}
			entA := ar.Entries()[0]
			hdrA := entryToTestHeader(entA)
			if entA.Flags&vfs.EntryFlagEncrypted == 0 {
				t.Fatalf("expected EntryFlagEncrypted on %s", entA.Path)
			}
			src7z := ar.(*archiveReader)
			sfA := src7z.rawMeta.folderAt(int(entA.StreamID))
			origCiphertextA := bytes.Clone(encRaw[sfA.packOffset : sfA.packOffset+sfA.totalPackSize])

			// 1. Matching password must raw-copy ciphertext verbatim.
			var dstBuf bytes.Buffer
			awOK, err := (Driver{}).Create(ctx, &dstBuf, vfs.WriteOptions{
				CodecID:        "lzma2",
				Level:          5,
				Solid:          false,
				Encryption:     vfs.EncryptAES256,
				EncryptHeaders: encHdrs,
				Password:       []byte(pwd),
			})
			if err != nil {
				t.Fatalf("Create match: %v", err)
			}
			szOK := awOK.(*archiveWriter)
			rcop := awOK.(vfs.RawEntryCopier)
			for _, ent := range ar.Entries() {
				hdr := entryToTestHeader(ent)
				if !szOK.CanCopyRaw(ar, ent.ID, hdr) {
					t.Fatalf("expected CanCopyRaw=true with matching password on %s", ent.Path)
				}
				copied, _, cpErr := rcop.CopyEntryRaw(ctx, ar, ent.ID, hdr)
				if cpErr != nil || !copied {
					t.Fatalf("CopyEntryRaw(%s) failed: copied=%v err=%v", ent.Path, copied, cpErr)
				}
			}
			if err := awOK.Close(); err != nil {
				t.Fatalf("Close match: %v", err)
			}

			mutBytes := dstBuf.Bytes()
			arCheck, err := (Driver{}).Open(ctx, bytes.NewReader(mutBytes), vfs.OpenOptions{
				Name:     "check.7z",
				Size:     int64(len(mutBytes)),
				Password: vfs.StaticPassword(pwd),
			})
			if err != nil {
				t.Fatalf("Open mutated encrypted: %v", err)
			}
			defer arCheck.Close()

			check7z := arCheck.(*archiveReader)
			for _, ent := range arCheck.Entries() {
				if ent.Path == "a.bin" {
					sf2 := check7z.rawMeta.folderAt(int(ent.StreamID))
					gotCipher := mutBytes[sf2.packOffset : sf2.packOffset+sf2.totalPackSize]
					if !bytes.Equal(gotCipher, origCiphertextA) {
						t.Fatal("AES ciphertext was re-encrypted instead of raw-copied")
					}
				}
				rc, oErr := arCheck.OpenEntry(ctx, ent.ID)
				if oErr != nil {
					t.Fatalf("OpenEntry(%s): %v", ent.Path, oErr)
				}
				plain, rErr := io.ReadAll(rc)
				_ = rc.Close()
				if rErr != nil {
					t.Fatalf("ReadAll(%s): %v", ent.Path, rErr)
				}
				if ent.Path == "a.bin" && sha256.Sum256(plain) != sha256.Sum256(payloadA) {
					t.Fatal("a.bin plaintext mismatch after encrypted raw-copy")
				}
				if ent.Path == "b.bin" && sha256.Sum256(plain) != sha256.Sum256(payloadB) {
					t.Fatal("b.bin plaintext mismatch after encrypted raw-copy")
				}
			}

			// 2. Wrong password MUST refuse raw-copy!
			awWrong, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{
				CodecID:        "lzma2",
				Level:          5,
				Solid:          false,
				Encryption:     vfs.EncryptAES256,
				EncryptHeaders: encHdrs,
				Password:       []byte("WrongPassword!"),
			})
			if err != nil {
				t.Fatalf("Create wrong: %v", err)
			}
			if awWrong.(*archiveWriter).CanCopyRaw(ar, entA.ID, hdrA) {
				t.Fatal("CanCopyRaw MUST return false on password mismatch")
			}
			if copied, _, err := awWrong.(vfs.RawEntryCopier).CopyEntryRaw(ctx, ar, entA.ID, hdrA); err != nil || copied {
				t.Fatalf("CopyEntryRaw MUST refuse on password mismatch: copied=%v err=%v", copied, err)
			}
			_ = awWrong.Close()

			// 3. Encrypted -> Unencrypted MUST refuse raw-copy!
			awPlain, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Level: 5})
			if err != nil {
				t.Fatalf("Create plain: %v", err)
			}
			if awPlain.(*archiveWriter).CanCopyRaw(ar, entA.ID, hdrA) {
				t.Fatal("CanCopyRaw MUST return false for encrypted->unencrypted")
			}
			_ = awPlain.Close()
		})
	}

	// 4. Unencrypted -> Encrypted, Method mismatch, Filter mismatch, and Solid folder refusal.
	exeELF := make([]byte, 8<<10)
	copy(exeELF[:4], []byte{0x7f, 'E', 'L', 'F'})
	binary.LittleEndian.PutUint16(exeELF[18:20], 0x003E) // EM_X86_64 -> FilterBCJ
	copy(exeELF[64:], makeNonSolidTestPayload(len(exeELF)-64, 0xabcdef01))

	plainNS := buildDeterministic7z(t, vfs.WriteOptions{
		CodecID: "lzma2",
		Level:   5,
		Solid:   false,
		Filter:  FilterBCJ,
	}, []struct {
		path string
		mode fs.FileMode
		data []byte
	}{
		{path: "app.elf", mode: 0o755, data: exeELF},
	})
	arNS, err := (Driver{}).Open(ctx, bytes.NewReader(plainNS), vfs.OpenOptions{Name: "ns.7z", Size: int64(len(plainNS))})
	if err != nil {
		t.Fatalf("Open ns: %v", err)
	}
	defer arNS.Close()
	entElf := arNS.Entries()[0]
	hdrElf := entryToTestHeader(entElf)

	// Unencrypted -> Encrypted
	awToEnc, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Encryption: vfs.EncryptAES256, Password: []byte(pwd)})
	if awToEnc.(*archiveWriter).CanCopyRaw(arNS, entElf.ID, hdrElf) {
		t.Fatal("CanCopyRaw MUST return false for unencrypted->encrypted")
	}
	_ = awToEnc.Close()

	// Method mismatch (lzma2 -> zstd)
	awZstd, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "zstd", Level: 5})
	if awZstd.(*archiveWriter).CanCopyRaw(arNS, entElf.ID, hdrElf) {
		t.Fatal("CanCopyRaw MUST return false on codec mismatch")
	}
	_ = awZstd.Close()

	// Explicit filter mismatch (FilterBCJ source -> FilterNone or FilterARM64 writer)
	awNoFilt, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Filter: FilterNone})
	if awNoFilt.(*archiveWriter).CanCopyRaw(arNS, entElf.ID, hdrElf) {
		t.Fatal("CanCopyRaw MUST return false when writer specifies FilterNone on BCJ entry")
	}
	_ = awNoFilt.Close()

	awArmFilt, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Filter: FilterARM64})
	if awArmFilt.(*archiveWriter).CanCopyRaw(arNS, entElf.ID, hdrElf) {
		t.Fatal("CanCopyRaw MUST return false when writer specifies FilterARM64 on BCJ entry")
	}
	_ = awArmFilt.Close()

	// Solid archive entries MUST refuse raw copy cleanly!
	solidRaw := buildDeterministic7z(t, vfs.WriteOptions{
		CodecID: "lzma2",
		Level:   5,
		Solid:   true,
	}, []struct {
		path string
		mode fs.FileMode
		data []byte
	}{
		{path: "s1.txt", mode: 0o644, data: payloadA},
		{path: "s2.txt", mode: 0o644, data: payloadB},
	})
	arSolid, err := (Driver{}).Open(ctx, bytes.NewReader(solidRaw), vfs.OpenOptions{Name: "solid.7z", Size: int64(len(solidRaw))})
	if err != nil {
		t.Fatalf("Open solid: %v", err)
	}
	defer arSolid.Close()
	if arSolid.Caps().Topology != vfs.TopologySolidStream {
		t.Fatalf("expected solid archive TopologySolidStream, got %v", arSolid.Caps().Topology)
	}
	awNS, _ := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: false})
	if awNS.(*archiveWriter).CanCopyRaw(arSolid, arSolid.Entries()[0].ID, entryToTestHeader(arSolid.Entries()[0])) {
		t.Fatal("CanCopyRaw MUST return false for multi-entry solid folder")
	}
	_ = awNS.Close()
}

func TestSevenZipRawCopyPackCRCDetectionAndPartialFolderCRC(t *testing.T) {
	ctx := context.Background()
	payload := makeNonSolidTestPayload(16<<10, 0x777777)
	raw := buildDeterministic7z(t, vfs.WriteOptions{CodecID: "store", Level: 0}, []struct {
		path string
		mode fs.FileMode
		data []byte
	}{
		{path: "item.bin", mode: 0o644, data: payload},
	})

	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "store.7z", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	src7z := ar.(*archiveReader)
	sf := &src7z.rawMeta.folders[0]
	sf.packCRCDefined = []bool{true}
	sf.packCRCs = []uint32{0xDEADBEEF}

	aw, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "store", Level: 0})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	ent0 := ar.Entries()[0]
	copied, _, err := aw.(vfs.RawEntryCopier).CopyEntryRaw(ctx, ar, ent0.ID, entryToTestHeader(ent0))
	if copied || !errors.Is(err, vfs.ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on pack CRC mismatch, got copied=%v err=%v", copied, err)
	}
	_ = aw.Close()

	folders := []szFolderMeta{
		{
			coders:    []szCoderMeta{{id: coderCopy, unpackSize: 100}},
			packSize:  100,
			hasCRC:    true,
			unpackCRC: 0x12345678,
		},
		{
			coders:   []szCoderMeta{{id: coderCopy, unpackSize: 50}},
			packSize: 50,
			hasCRC:   false,
		},
	}
	var hdrBuf bytes.Buffer
	writeStreamsInfo(&hdrBuf, folders, 0, false)
	si, err := parseStreamsInfoFromBytes(hdrBuf.Bytes(), 32, 1000)
	if err != nil {
		t.Fatalf("parseStreamsInfoFromBytes partial CRC: %v", err)
	}
	if len(si.folders) != 2 || !si.folders[0].hasCRC || si.folders[0].unpackCRC != 0x12345678 || si.folders[1].hasCRC {
		t.Fatalf("unexpected partial folder CRC parse result: %+v", si.folders)
	}
}

func BenchmarkSevenZipNonSolidRawCopy(b *testing.B) {
	ctx := context.Background()
	const numFiles = 12
	const perFile = 512 << 10
	items := make([]struct {
		path string
		mode fs.FileMode
		data []byte
	}, numFiles)
	for i := range numFiles {
		items[i] = struct {
			path string
			mode fs.FileMode
			data []byte
		}{
			path: "bundle/" + string(rune('a'+i)) + ".bin",
			mode: 0o644,
			data: makeNonSolidTestPayload(perFile, uint64(i+1)*0x9e3779b9),
		}
	}
	newEntry := []byte("small-incremental-readme-addition\n")

	for _, codecID := range []string{"lzma2", "zstd"} {
		var buf bytes.Buffer
		aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{
			CodecID: codecID,
			Level:   5,
			Solid:   false,
		})
		if err != nil {
			b.Fatal(err)
		}
		bw := aw.(vfs.BatchArchiveWriter)
		ch := make(chan vfs.BatchItem, numFiles)
		for _, it := range items {
			data := it.data
			p := it.path
			ch <- vfs.BatchItem{
				Header: vfs.EntryHeader{Path: p, UncompressedSize: int64(len(data)), Mode: 0o644},
				Open: func(_ context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(data)), nil
				},
			}
		}
		close(ch)
		if err := bw.WriteBatch(ctx, ch, nil); err != nil {
			b.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
		archiveBytes := buf.Bytes()
		totalBytes := int64(numFiles*perFile + len(newEntry))

		b.Run(codecID+"/RawCopy", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(totalBytes)
			for b.Loop() {
				ar, err := (Driver{}).Open(ctx, bytes.NewReader(archiveBytes), vfs.OpenOptions{
					Name: "bench.7z",
					Size: int64(len(archiveBytes)),
				})
				if err != nil {
					b.Fatal(err)
				}
				dst, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{
					CodecID: codecID,
					Level:   5,
					Solid:   false,
				})
				if err != nil {
					b.Fatal(err)
				}
				rcop := dst.(vfs.RawEntryCopier)
				for _, ent := range ar.Entries() {
					copied, _, cpErr := rcop.CopyEntryRaw(ctx, ar, ent.ID, entryToTestHeader(ent))
					if cpErr != nil || !copied {
						b.Fatalf("CopyEntryRaw failed: copied=%v err=%v", copied, cpErr)
					}
				}
				ew, err := dst.CreateEntry(ctx, vfs.EntryHeader{
					Path:             "added.txt",
					UncompressedSize: int64(len(newEntry)),
					Mode:             0o644,
				})
				if err != nil {
					b.Fatal(err)
				}
				_, _ = ew.Write(newEntry)
				if err := ew.Close(); err != nil {
					b.Fatal(err)
				}
				if err := dst.Close(); err != nil {
					b.Fatal(err)
				}
				_ = ar.Close()
			}
		})

		b.Run(codecID+"/FullRewrite", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(totalBytes)
			for b.Loop() {
				ar, err := (Driver{}).Open(ctx, bytes.NewReader(archiveBytes), vfs.OpenOptions{
					Name: "bench.7z",
					Size: int64(len(archiveBytes)),
				})
				if err != nil {
					b.Fatal(err)
				}
				dst, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{
					CodecID: codecID,
					Level:   5,
					Solid:   false,
				})
				if err != nil {
					b.Fatal(err)
				}
				for _, ent := range ar.Entries() {
					rc, err := ar.OpenEntry(ctx, ent.ID)
					if err != nil {
						b.Fatal(err)
					}
					ew, err := dst.CreateEntry(ctx, entryToTestHeader(ent))
					if err != nil {
						_ = rc.Close()
						b.Fatal(err)
					}
					_, _ = io.Copy(ew, rc)
					_ = rc.Close()
					if err := ew.Close(); err != nil {
						b.Fatal(err)
					}
				}
				ew, err := dst.CreateEntry(ctx, vfs.EntryHeader{
					Path:             "added.txt",
					UncompressedSize: int64(len(newEntry)),
					Mode:             0o644,
				})
				if err != nil {
					b.Fatal(err)
				}
				_, _ = ew.Write(newEntry)
				if err := ew.Close(); err != nil {
					b.Fatal(err)
				}
				if err := dst.Close(); err != nil {
					b.Fatal(err)
				}
				_ = ar.Close()
			}
		})
	}
}
