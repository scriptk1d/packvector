// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package exfat

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestExFATWriteRoundTripAndSpecValidation(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok || caps.FormatID != "exfat" || caps.MinLevel != 0 || caps.MaxLevel != 0 {
		t.Fatalf("unexpected exFAT WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	var out bytes.Buffer
	w, err := vfs.DefaultRegistry.Create(ctx, "exfat", &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Registry.Create(exfat): %v", err)
	}
	if err := w.SetComment("PV_EXFAT_W"); err != nil {
		t.Fatalf("SetComment: %v", err)
	}

	mtime := time.Date(2025, 11, 5, 9, 44, 12, 0, time.UTC)
	uniName := "media/caf\u00e9-\u03b1\u03b2-\u4e2d\u6587-long_name_exceeding_30_chars.dat"
	files := map[string][]byte{
		"README.md":          []byte("hello exfat writer\n"),
		"empty.zero":         nil,
		"media/multi.bin":    bytes.Repeat([]byte("EXFAT-PAYLOAD-BLOCK!"), 1200), // > 24 KiB (spans multiple 8 KiB clusters)
		uniName:              []byte("unicode utf16le entry set payload"),
		"nested/a/b/c/d.txt": []byte("deeply nested exfat file"),
	}

	// Add 100 entries in root to ensure Root Directory spans multiple clusters via FAT chain.
	for i := range 100 {
		name := fmt.Sprintf("root_entry_%03d_long_name_for_multi_cluster_root.txt", i)
		files[name] = []byte(fmt.Sprintf("root-payload-%03d", i))
	}

	for name, body := range files {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			UncompressedSize: int64(len(body)),
			Mode:             0o644,
			ModTime:          mtime,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry(%s): %v", name, cErr)
		}
		if len(body) > 0 {
			if _, wErr := wc.Write(body); wErr != nil {
				t.Fatalf("Write(%s): %v", name, wErr)
			}
		}
		if clErr := wc.Close(); clErr != nil {
			t.Fatalf("Close(%s): %v", name, clErr)
		}
	}

	dwc, err := w.CreateEntry(ctx, vfs.EntryHeader{
		Path:    "empty_folder",
		Mode:    fs.ModeDir | 0o755,
		ModTime: mtime,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = dwc.Close()

	if err := w.Close(); err != nil {
		t.Fatalf("Close exFAT writer: %v", err)
	}

	raw := out.Bytes()
	const bps = 512

	// 1. Validate 12-sector Main Boot Region == 12-sector Backup Boot Region.
	if len(raw) < 24*bps {
		t.Fatalf("exFAT image too short: %d", len(raw))
	}
	if !bytes.Equal(raw[0:12*bps], raw[12*bps:24*bps]) {
		t.Fatalf("Main Boot Region (0..11) and Backup Boot Region (12..23) differ")
	}
	// Extended Boot Sectors 1..8 must have 0xAA550000 at [508:512].
	for s := 1; s <= 8; s++ {
		if sig := binary.LittleEndian.Uint32(raw[s*bps+508 : s*bps+512]); sig != 0xaa550000 {
			t.Fatalf("sector %d missing extended boot signature 0xAA550000: got %#x", s, sig)
		}
	}
	// Sector 11 BootChecksum verification.
	var wantBootSum uint32
	for idx := 0; idx < 11*bps; idx++ {
		if idx == 106 || idx == 107 || idx == 112 {
			continue
		}
		wantBootSum = (((wantBootSum & 1) << 31) | (wantBootSum >> 1)) + uint32(raw[idx])
	}
	for off := 0; off < bps; off += 4 {
		if got := binary.LittleEndian.Uint32(raw[11*bps+off : 11*bps+off+4]); got != wantBootSum {
			t.Fatalf("sector 11 checksum mismatch at %d: got %#x want %#x", off, got, wantBootSum)
		}
	}

	// 2. Validate Allocation Bitmap (Cluster 2), Up-case Table (Cluster 3), Root Dir (Cluster 4).
	rootClus := binary.LittleEndian.Uint32(raw[96:100])
	if rootClus != 4 {
		t.Fatalf("expected Root Directory at Cluster 4, got %d", rootClus)
	}
	heapOff := int(binary.LittleEndian.Uint32(raw[88:92])) * bps
	clusterSize := 1 << (raw[108] + raw[109])

	rootDirBytes := raw[heapOff+int(rootClus-2)*clusterSize:]
	if rootDirBytes[0] != 0x81 || binary.LittleEndian.Uint32(rootDirBytes[20:24]) != 2 {
		t.Fatalf("expected 0x81 Allocation Bitmap at Cluster 2")
	}
	if rootDirBytes[32] != 0x82 || binary.LittleEndian.Uint32(rootDirBytes[32+20:32+24]) != 3 {
		t.Fatalf("expected 0x82 Up-case Table at Cluster 3")
	}
	if rootDirBytes[64] != 0x83 {
		t.Fatalf("expected 0x83 Volume Label entry at slot 2")
	}

	// Check Up-case Table CRC/checksum matches 0x82[4:8] and decompresses to 65536 entries.
	upcaseLen := int(binary.LittleEndian.Uint64(rootDirBytes[32+24 : 32+32]))
	upcaseWantSum := binary.LittleEndian.Uint32(rootDirBytes[32+4 : 32+8])
	upcaseStart := heapOff + (3-2)*clusterSize
	upcaseRaw := raw[upcaseStart : upcaseStart+upcaseLen]
	if gotSum := exfatChecksum32(upcaseRaw); gotSum != upcaseWantSum {
		t.Fatalf("Up-case table checksum mismatch: got %#x want %#x", gotSum, upcaseWantSum)
	}
	decodedUp := decodeCompressedUpcase(t, upcaseRaw)
	if len(decodedUp) != 65536 || decodedUp['a'] != 'A' || decodedUp['z'] != 'Z' || decodedUp['\u00e9'] != '\u00c9' {
		t.Fatalf("decompressed Up-case table invalid: len=%d 'a'->%c", len(decodedUp), decodedUp['a'])
	}

	// 3. Open via Driver and verify every entry, checksum, NameHash, and payload.
	r := bytes.NewReader(raw)
	if sc := drv.Probe(ctx, vfs.BuildProbeContext("disk.exfat", int64(len(raw)), r)); sc != 100 {
		t.Fatalf("expected exFAT probe score 100, got %d", sc)
	}
	ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "disk.exfat", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open written exFAT: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_EXFAT_W" {
		t.Fatalf("expected comment PV_EXFAT_W, got %q", ar.Comment())
	}

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}
	if ef, ok := byPath["empty_folder"]; !ok || !ef.IsDir() {
		t.Fatalf("missing empty_folder directory entry: ok=%v entry=%+v", ok, ef)
	}

	for name, body := range files {
		e, ok := byPath[name]
		if !ok {
			t.Fatalf("missing written entry %q", name)
		}
		if e.UncompressedSize != int64(len(body)) {
			t.Fatalf("size mismatch for %q: got %d want %d", name, e.UncompressedSize, len(body))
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
		if !bytes.Equal(got, body) {
			t.Fatalf("payload mismatch for %q", name)
		}
	}

	// Verify entry set SetChecksum and NameHash on every entry in Root Directory.
	er := ar.(*exfatReader)
	rootRaw, err := er.readDirBytes(er.rootCluster, false)
	if err != nil {
		t.Fatalf("readDirBytes root: %v", err)
	}
	if len(rootRaw) <= clusterSize {
		t.Fatalf("expected multi-cluster root directory (>%d bytes), got %d", clusterSize, len(rootRaw))
	}
	checkedSets := 0
	for pos := 0; pos+32 <= len(rootRaw); {
		et := rootRaw[pos]
		if et == 0x00 {
			break
		}
		if et != 0x85 {
			pos += 32
			continue
		}
		secCnt := int(rootRaw[pos+1])
		setLen := (1 + secCnt) * 32
		set := rootRaw[pos : pos+setLen]
		wantSum := binary.LittleEndian.Uint16(set[2:4])
		if gotSum := exfatEntrySetChecksum(set); gotSum != wantSum {
			t.Fatalf("SetChecksum mismatch at slot %d: got %#x want %#x", pos/32, gotSum, wantSum)
		}
		nameLen := int(set[32+3])
		wantHash := binary.LittleEndian.Uint16(set[32+4 : 32+6])
		var nameU16 []uint16
		for s := 2; s <= secCnt && len(nameU16) < nameLen; s++ {
			fn := set[s*32 : (s+1)*32]
			for k := 0; k < 15 && len(nameU16) < nameLen; k++ {
				nameU16 = append(nameU16, binary.LittleEndian.Uint16(fn[2+k*2:4+k*2]))
			}
		}
		if gotHash := exfatNameHash(nameU16, decodedUp); gotHash != wantHash {
			t.Fatalf("NameHash mismatch for %q: got %#x want %#x", string(utf16.Decode(nameU16)), gotHash, wantHash)
		}
		checkedSets++
		pos += setLen
	}
	if checkedSets < 100 {
		t.Fatalf("expected >= 100 checked entry sets in root, got %d", checkedSets)
	}
}

func decodeCompressedUpcase(t *testing.T, raw []byte) []uint16 {
	t.Helper()
	var out []uint16
	for i := 0; i+1 < len(raw); {
		v := binary.LittleEndian.Uint16(raw[i : i+2])
		i += 2
		if v == 0xffff {
			if i+1 >= len(raw) {
				t.Fatalf("truncated 0xFFFF run in upcase table")
			}
			run := int(binary.LittleEndian.Uint16(raw[i : i+2]))
			i += 2
			base := len(out)
			for k := 0; k < run; k++ {
				out = append(out, uint16(base+k))
			}
		} else {
			out = append(out, v)
		}
	}
	return out
}

func TestExFATAllocationBitmapAndEmptyImage(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wc, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "hello.txt", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wc.Write([]byte("exfat-bitmap-check"))
	_ = wc.Close()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	raw := out.Bytes()
	const bps = 512
	heapOff := int(binary.LittleEndian.Uint32(raw[88:92])) * bps
	clusCount := binary.LittleEndian.Uint32(raw[92:96])
	clusterSize := 1 << (raw[108] + raw[109])
	// Cluster 2 = Bitmap, Cluster 3 = Up-case, Cluster 4 = Root Dir, Cluster 5 = hello.txt => 4 used clusters (clusters 2..5)
	bm := raw[heapOff : heapOff+clusterSize]
	if bm[0] != 0x0f { // bits 0,1,2,3 set for clusters 2,3,4,5; bits 4..7 clear
		t.Fatalf("expected Allocation Bitmap byte[0] == 0x0f for 4 used clusters (total=%d), got %#02x", clusCount, bm[0])
	}

	// Empty archive test
	var emptyOut bytes.Buffer
	ew, err := drv.Create(ctx, &emptyOut, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	emptyRaw := emptyOut.Bytes()
	ear, err := drv.Open(ctx, bytes.NewReader(emptyRaw), vfs.OpenOptions{Name: "empty.exfat", Size: int64(len(emptyRaw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ear.Close()
	if len(ear.Entries()) != 0 {
		t.Fatalf("expected 0 entries in empty exFAT image, got %d", len(ear.Entries()))
	}
}
