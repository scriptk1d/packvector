// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package fat

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestFAT16WriteRoundTripAndSpecValidation(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok || caps.FormatID != "fat" || caps.MinLevel != 0 || caps.MaxLevel != 0 {
		t.Fatalf("unexpected FAT WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create FAT: %v", err)
	}
	if err := w.SetComment("PV_FAT16"); err != nil {
		t.Fatalf("SetComment: %v", err)
	}

	mtime := time.Date(2025, 8, 20, 14, 32, 10, 0, time.UTC)
	uniName := "docs/caf\u00e9-\u03b1\u03b2-\u4e2d\u6587.txt"
	files := map[string]struct {
		body []byte
		mode fs.FileMode
	}{
		"README.txt":                   {body: []byte("hello fat16 world\n"), mode: 0o644},
		"readonly.cfg":                 {body: []byte("locked=true\n"), mode: 0o444},
		"nested/deep/empty.bin":        {body: nil, mode: 0o644},
		"nested/deep/multi_sector.dat": {body: bytes.Repeat([]byte("FAT16-CHAIN-DATA!"), 120), mode: 0o644},
		uniName:                        {body: []byte("unicode vfat lfn payload"), mode: 0o644},
	}

	// Add 12 files sharing the same 8.3 prefix to verify ~1..~12 SFN deduplication + LFN checksums.
	for i := 1; i <= 12; i++ {
		name := fmt.Sprintf("coll/long_common_prefix_entry_%02d.txt", i)
		files[name] = struct {
			body []byte
			mode fs.FileMode
		}{
			body: []byte(fmt.Sprintf("collision-payload-%02d", i)),
			mode: 0o644,
		}
	}

	for name, spec := range files {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			UncompressedSize: int64(len(spec.body)),
			Mode:             spec.mode,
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

	// Empty directory + symlink (FAT ignores symlinks cleanly).
	dwc, err := w.CreateEntry(ctx, vfs.EntryHeader{
		Path:    "empty_dir",
		Mode:    fs.ModeDir | 0o755,
		ModTime: mtime,
	})
	if err != nil {
		t.Fatalf("CreateEntry(empty_dir): %v", err)
	}
	_ = dwc.Close()

	swc, err := w.CreateEntry(ctx, vfs.EntryHeader{
		Path:       "ignored_symlink",
		Mode:       fs.ModeSymlink | 0o777,
		LinkTarget: "README.txt",
	})
	if err != nil {
		t.Fatalf("CreateEntry(symlink): %v", err)
	}
	_ = swc.Close()

	if err := w.Close(); err != nil {
		t.Fatalf("Close FAT writer: %v", err)
	}

	raw := out.Bytes()
	// Verify compact FAT16 image size (should be ~2 MiB, well under 4 MiB).
	if len(raw) > 4<<20 {
		t.Fatalf("expected compact FAT16 image <= 4 MiB, got %d bytes", len(raw))
	}

	// Verify BPB, FAT1 == FAT2, and LFN/SFN binary invariants.
	if raw[510] != 0x55 || raw[511] != 0xaa {
		t.Fatalf("missing boot signature 0x55AA")
	}
	if string(raw[54:62]) != "FAT16   " {
		t.Fatalf("expected FAT16 filesystem type string, got %q", string(raw[54:62]))
	}
	bps := int(binary.LittleEndian.Uint16(raw[11:13]))
	rsvd := int(binary.LittleEndian.Uint16(raw[14:16]))
	fatSz := int(binary.LittleEndian.Uint16(raw[22:24]))
	fat1Off := rsvd * bps
	fat2Off := fat1Off + fatSz*bps
	if !bytes.Equal(raw[fat1Off:fat1Off+fatSz*bps], raw[fat2Off:fat2Off+fatSz*bps]) {
		t.Fatalf("FAT1 and FAT2 are not mirrored")
	}

	// Open and verify via Driver.
	r := bytes.NewReader(raw)
	if sc := drv.Probe(ctx, vfs.BuildProbeContext("disk.fat", int64(len(raw)), r)); sc < 95 {
		t.Fatalf("expected FAT probe score >= 95, got %d", sc)
	}
	ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "disk.fat", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open written FAT16: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_FAT16" {
		t.Fatalf("expected comment PV_FAT16, got %q", ar.Comment())
	}

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}
	if _, ok := byPath["empty_dir/"]; !ok {
		t.Fatalf("missing empty_dir/ entry")
	}
	if _, ok := byPath["ignored_symlink"]; ok {
		t.Fatalf("did not expect symlink entry in FAT image")
	}

	for name, spec := range files {
		e, ok := byPath[name]
		if !ok {
			t.Fatalf("missing written entry %q", name)
		}
		if e.Method != "FAT16" {
			t.Fatalf("expected FAT16 method for %q, got %q", name, e.Method)
		}
		if e.UncompressedSize != int64(len(spec.body)) {
			t.Fatalf("size mismatch for %q: got %d want %d", name, e.UncompressedSize, len(spec.body))
		}
		if !e.ModTime.Equal(mtime) {
			t.Fatalf("modtime mismatch for %q: got %v want %v", name, e.ModTime, mtime)
		}
		if spec.mode == 0o444 && e.Mode.Perm() != 0o444 {
			t.Fatalf("readonly perm mismatch for %q: got %o want 444", name, e.Mode.Perm())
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

	// Verify "." and ".." entries inside subdirectory "coll/" and deduplicated SFNs (~1..~12).
	fr := ar.(*fatReader)
	collEntry := byPath["coll/"]
	collClus := fr.locs[collEntry.ID].firstCluster
	collBytes, err := fr.readClusterChain(collClus, 1<<20)
	if err != nil {
		t.Fatalf("read coll/ dir: %v", err)
	}
	if string(collBytes[0:11]) != ".          " || binary.LittleEndian.Uint16(collBytes[26:28]) != uint16(collClus) {
		t.Fatalf("invalid '.' entry in subdirectory coll/")
	}
	// Parent of coll/ is root, so ".." cluster MUST be 0 per FATGen103.
	if string(collBytes[32:43]) != "..         " || binary.LittleEndian.Uint16(collBytes[32+26:32+28]) != 0 {
		t.Fatalf("invalid '..' entry in subdirectory coll/")
	}

	// Check nested/deep/ ".." points to nested/ cluster.
	nestedClus := fr.locs[byPath["nested/"].ID].firstCluster
	deepClus := fr.locs[byPath["nested/deep/"].ID].firstCluster
	deepBytes, err := fr.readClusterChain(deepClus, 1<<20)
	if err != nil {
		t.Fatalf("read nested/deep/ dir: %v", err)
	}
	if binary.LittleEndian.Uint16(deepBytes[32+26:32+28]) != uint16(nestedClus) {
		t.Fatalf("nested/deep/ '..' cluster mismatch: got %d want %d",
			binary.LittleEndian.Uint16(deepBytes[32+26:32+28]), nestedClus)
	}

	// Check deduplicated SFNs and LFN checksums inside coll/.
	seenSFN := make(map[string]bool)
	for pos := 64; pos+32 <= len(collBytes); pos += 32 {
		ent := collBytes[pos : pos+32]
		if ent[0] == 0x00 {
			break
		}
		if ent[11] == 0x0f {
			continue
		}
		sfn := string(ent[0:11])
		seenSFN[sfn] = true
		if !strings.Contains(sfn, "~") {
			t.Fatalf("expected ~N short name deduplication for long prefix file, got %q", sfn)
		}
		// Previous 32-byte slot must be LFN seq 1 with matching SFN checksum.
		prev := collBytes[pos-32 : pos]
		if prev[11] != 0x0f || prev[0]&0x1f != 1 {
			t.Fatalf("expected LFN seq 1 immediately before SFN %q", sfn)
		}
		if prev[13] != lfnShortNameChecksum(ent[0:11]) {
			t.Fatalf("LFN checksum mismatch for SFN %q", sfn)
		}
	}
	if len(seenSFN) != 12 {
		t.Fatalf("expected 12 unique SFNs in coll/, got %d", len(seenSFN))
	}
}

func TestFAT32FallbackOnRootLimitAndLargePayload(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	// Case 1: Exceed FAT16 root entry limit (512 slots) with 220 long-named files in root.
	t.Run("RootLimitTriggersFAT32", func(t *testing.T) {
		var out bytes.Buffer
		w, err := vfs.DefaultRegistry.Create(ctx, "fat", &out, vfs.WriteOptions{})
		if err != nil {
			t.Fatalf("Registry.Create(fat): %v", err)
		}
		_ = w.SetComment("PV_FAT32_RT")

		const count = 220
		for i := range count {
			name := fmt.Sprintf("root_long_file_number_%03d_extra.txt", i)
			wc, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: name, Mode: 0o644})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = wc.Write([]byte(fmt.Sprintf("item-%03d", i)))
			_ = wc.Close()
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		raw := out.Bytes()
		if string(raw[82:90]) != "FAT32   " {
			t.Fatalf("expected FAT32 boot signature when root exceeds 512 slots, got %q", string(raw[82:90]))
		}
		// Verify FSInfo (sector 1) and Backup Boot (sector 6) & Backup FSInfo (sector 7).
		if binary.LittleEndian.Uint32(raw[512:516]) != 0x41615252 ||
			binary.LittleEndian.Uint32(raw[512+484:512+488]) != 0x61417272 ||
			binary.LittleEndian.Uint32(raw[512+508:512+512]) != 0xaa550000 {
			t.Fatalf("invalid FSInfo sector signatures at sector 1")
		}
		if !bytes.Equal(raw[0:512], raw[6*512:7*512]) {
			t.Fatalf("backup boot sector 6 does not match sector 0")
		}
		if !bytes.Equal(raw[512:1024], raw[7*512:8*512]) {
			t.Fatalf("backup FSInfo sector 7 does not match sector 1")
		}

		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "bigroot.fat", Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("Open FAT32: %v", err)
		}
		defer ar.Close()

		if ar.Comment() != "PV_FAT32_RT" {
			t.Fatalf("expected PV_FAT32_RT, got %q", ar.Comment())
		}
		entries := ar.Entries()
		if len(entries) != count {
			t.Fatalf("expected %d entries, got %d", count, len(entries))
		}
		if entries[0].Method != "FAT32" {
			t.Fatalf("expected FAT32 method, got %q", entries[0].Method)
		}
		// Verify first and last file contents.
		for _, idx := range []int{0, count - 1} {
			rc, err := ar.OpenEntry(ctx, entries[idx].ID)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !strings.HasPrefix(string(got), "item-") {
				t.Fatalf("unexpected content for %s: %q", entries[idx].Path, got)
			}
		}
	})

	// Case 2: Exceed 65524 clusters (>= 33 MiB payload) triggers FAT32 automatically.
	t.Run("ClusterLimitTriggersFAT32", func(t *testing.T) {
		var out bytes.Buffer
		w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// 33 MiB payload (67,584 clusters at 512B/cluster > 65524).
		const bigSize = 33 << 20
		wc, err := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             "big/blob.bin",
			UncompressedSize: bigSize,
			Mode:             0o644,
		})
		if err != nil {
			t.Fatal(err)
		}
		chunk := bytes.Repeat([]byte("0123456789ABCDEF"), 4096) // 64 KiB
		for written := 0; written < bigSize; written += len(chunk) {
			if _, err := wc.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		if err := wc.Close(); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		raw := out.Bytes()
		if string(raw[82:90]) != "FAT32   " {
			t.Fatalf("expected FAT32 for 33 MiB payload, got %q", string(raw[82:90]))
		}
		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "bigdata.fat", Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("Open FAT32 big blob: %v", err)
		}
		defer ar.Close()

		var found *vfs.Entry
		for i := range ar.Entries() {
			if ar.Entries()[i].Path == "big/blob.bin" {
				found = &ar.Entries()[i]
				break
			}
		}
		if found == nil || found.Method != "FAT32" || found.UncompressedSize != bigSize {
			t.Fatalf("unexpected big/blob.bin entry: %+v", found)
		}
		rc, err := ar.OpenEntry(ctx, found.ID)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64<<10)
		var total int64
		for {
			n, rErr := rc.Read(buf)
			if n > 0 {
				total += int64(n)
				if buf[0] != '0' || buf[15] != 'F' {
					t.Fatalf("corrupted bytes inside FAT32 33 MiB payload")
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				t.Fatal(rErr)
			}
		}
		_ = rc.Close()
		if total != bigSize {
			t.Fatalf("read %d bytes, want %d", total, bigSize)
		}
	})
}

func TestFATEdgeCasesAndErrorPaths(t *testing.T) {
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

	// Leading-dot and special 8.3 characters must sanitize cleanly and preserve LFN.
	specials := map[string]string{
		".gitignore":            "*.tmp\n",
		"my file+v1 [2].tar.gz": "special-83-chars",
		"   padded   name .txt": "trimmed-83",
		"a.b.c.d.txt":           "multi-dot",
	}
	for name, body := range specials {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{Path: name, Mode: 0o644})
		if cErr != nil {
			t.Fatal(cErr)
		}
		_, _ = wc.Write([]byte(body))
		if clErr := wc.Close(); clErr != nil {
			t.Fatal(clErr)
		}
	}

	// Concurrent unclosed CreateEntry should fail cleanly.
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
	_, _ = openWC.Write([]byte("closed-ok"))
	_ = openWC.Close()

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}

	raw := out.Bytes()
	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "edge.fat", Size: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}
	for name, wantBody := range specials {
		e, ok := byPath[name]
		if !ok {
			t.Fatalf("missing special entry %q", name)
		}
		rc, err := ar.OpenEntry(ctx, e.ID)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != wantBody {
			t.Fatalf("mismatch for %q: got %q want %q", name, got, wantBody)
		}
	}

	// Empty FAT16 image (0 entries) must mount cleanly.
	var emptyBuf bytes.Buffer
	ew, err := drv.Create(ctx, &emptyBuf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	emptyRaw := emptyBuf.Bytes()
	ear, err := drv.Open(ctx, bytes.NewReader(emptyRaw), vfs.OpenOptions{Name: "empty.fat", Size: int64(len(emptyRaw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ear.Close()
	if len(ear.Entries()) != 0 {
		t.Fatalf("expected 0 entries in empty FAT image, got %d", len(ear.Entries()))
	}
}
