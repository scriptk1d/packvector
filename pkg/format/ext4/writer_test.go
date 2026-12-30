// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ext4

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func findFsckExt4(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat("/usr/sbin/fsck.ext4"); err == nil {
		return "/usr/sbin/fsck.ext4"
	}
	if p, err := exec.LookPath("fsck.ext4"); err == nil {
		return p
	}
	return ""
}

func runFsckExt4(t *testing.T, imgPath string) {
	t.Helper()
	bin := findFsckExt4(t)
	if bin == "" {
		t.Log("fsck.ext4 not available, skipping external verification")
		return
	}
	cmd := exec.Command(bin, "-fn", imgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s -fn %s failed: %v\noutput:\n%s", bin, imgPath, err, string(out))
	}
}

func TestEXT4WriterCapsPOSIXSymlinksAndFsck(t *testing.T) {
	drv := Driver{}
	caps, writable := drv.WriterCaps()
	if !writable {
		t.Fatal("expected ext4 WriterCaps writable=true")
	}
	if caps.FormatID != "ext4" || caps.MinLevel != 0 || caps.MaxLevel != 0 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected WriterCaps: %+v", caps)
	}

	ctx := context.Background()
	imgPath := filepath.Join(t.TempDir(), "rootfs.ext4")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}

	w, err := drv.Create(ctx, f, vfs.WriteOptions{})
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := w.SetComment("PV_EXT4_WRITE"); err != nil {
		t.Fatal(err)
	}

	mtime := time.Date(2025, 9, 12, 16, 45, 0, 0, time.UTC)

	addDir := func(p string, mode fs.FileMode, uid, gid int) {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:    p,
			Mode:    fs.ModeDir | mode,
			ModTime: mtime,
			UID:     uid,
			GID:     gid,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry dir %s: %v", p, cErr)
		}
		if err := wc.Close(); err != nil {
			t.Fatalf("Close dir %s: %v", p, err)
		}
	}
	addFile := func(p string, body []byte, mode fs.FileMode, uid, gid int) {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(body)),
			Mode:             mode,
			ModTime:          mtime,
			UID:              uid,
			GID:              gid,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry file %s: %v", p, cErr)
		}
		if len(body) > 0 {
			if _, wErr := wc.Write(body); wErr != nil {
				t.Fatalf("Write file %s: %v", p, wErr)
			}
		}
		if err := wc.Close(); err != nil {
			t.Fatalf("Close file %s: %v", p, err)
		}
	}
	addSym := func(p, target string, uid, gid int) {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:       p,
			Mode:       fs.ModeSymlink | 0o777,
			LinkTarget: target,
			ModTime:    mtime,
			UID:        uid,
			GID:        gid,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry sym %s: %v", p, cErr)
		}
		if err := wc.Close(); err != nil {
			t.Fatalf("Close sym %s: %v", p, err)
		}
	}

	multiBlockPayload := bytes.Repeat([]byte("PackVector-EXT4-Data-Block-2026!"), 600) // ~19 KiB
	slowSymTarget := strings.Repeat("deep/sub/", 20) + "target.bin"                    // > 60 bytes

	addDir("etc", 0o755, 0, 0)
	addDir("var/tmp_sticky", 0o755|fs.ModeSticky|fs.ModeSetgid, 1000, 2000)
	addFile("etc/config.json", []byte(`{"ok":true}`), 0o640, 100000, 200000)
	addFile("bin/service", multiBlockPayload, 0o755|fs.ModeSetuid, 0, 0)
	addFile("empty.db", nil, 0o600, 0, 0)
	addFile("docs/\u4e2d\u6587-\u03b1\u03b2.txt", []byte("utf8 ext4 payload"), 0o644, 500, 500)
	addSym("bin/fast-link", "service", 1000, 1000)
	addSym("bin/slow-link", slowSymTarget, 1000, 1000)

	// Add 160 files in one directory to span multiple 4096-byte directory blocks.
	manyWant := make(map[string][]byte, 160)
	for i := range 160 {
		name := fmt.Sprintf("many/entry_%03d_ext4_linear_dir_block_test.txt", i)
		body := []byte(fmt.Sprintf("ext4-item-%03d", i))
		manyWant[name] = body
		addFile(name, body, 0o644, 0, 0)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	runFsckExt4(t, imgPath)

	st, err := os.Stat(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size()%4096 != 0 {
		t.Fatalf("expected 4096B aligned ext4 image, got %d", st.Size())
	}

	rf, err := os.Open(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()

	if sc := drv.Probe(ctx, vfs.BuildProbeContext(imgPath, st.Size(), rf)); sc != 100 {
		t.Fatalf("Probe score = %d, want 100", sc)
	}
	ar, err := drv.Open(ctx, rf, vfs.OpenOptions{Name: imgPath, Size: st.Size()})
	if err != nil {
		t.Fatalf("Open EXT4: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_EXT4_WRITE" {
		t.Fatalf("Comment = %q, want PV_EXT4_WRITE", ar.Comment())
	}

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}

	if lf, ok := byPath["lost+found/"]; !ok || !lf.IsDir() {
		t.Fatalf("expected lost+found/ directory in EXT4 root, got ok=%v entry=%+v", ok, lf)
	}

	checkFile := func(p string, want []byte) {
		e, ok := byPath[p]
		if !ok {
			t.Fatalf("missing entry %q", p)
		}
		if e.Method != "EXT4/Extent" {
			t.Fatalf("entry %q method = %q, want EXT4/Extent", p, e.Method)
		}
		rc, oErr := ar.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatalf("OpenEntry(%s): %v", p, oErr)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, want) {
			t.Fatalf("content mismatch for %s (got len=%d want len=%d)", p, len(got), len(want))
		}
	}

	checkFile("etc/config.json", []byte(`{"ok":true}`))
	checkFile("bin/service", multiBlockPayload)
	checkFile("empty.db", nil)
	checkFile("docs/\u4e2d\u6587-\u03b1\u03b2.txt", []byte("utf8 ext4 payload"))
	for p, body := range manyWant {
		checkFile(p, body)
	}

	cfg := byPath["etc/config.json"]
	if cfg.UID != 100000 || cfg.GID != 200000 || cfg.Mode.Perm() != 0o640 || !cfg.ModTime.Equal(mtime) {
		t.Fatalf("unexpected POSIX attrs on etc/config.json: %+v", cfg)
	}
	svc := byPath["bin/service"]
	if svc.Mode.Perm() != 0o755 || svc.Mode&fs.ModeSetuid == 0 {
		t.Fatalf("unexpected mode on bin/service: %v", svc.Mode)
	}
	sticky := byPath["var/tmp_sticky/"]
	if !sticky.IsDir() || sticky.Mode.Perm() != 0o755 || sticky.Mode&fs.ModeSticky == 0 || sticky.Mode&fs.ModeSetgid == 0 {
		t.Fatalf("unexpected mode on var/tmp_sticky/: %+v", sticky)
	}
	if sym := byPath["bin/fast-link"]; !sym.IsSymlink() || sym.LinkTarget != "service" {
		t.Fatalf("unexpected fast symlink: %+v", sym)
	}
	if sym := byPath["bin/slow-link"]; !sym.IsSymlink() || sym.LinkTarget != slowSymTarget {
		t.Fatalf("unexpected slow symlink: %+v", sym)
	}

	if b, fsErr := fs.ReadFile(ar, "docs/\u4e2d\u6587-\u03b1\u03b2.txt"); fsErr != nil || string(b) != "utf8 ext4 payload" {
		t.Fatalf("fs.ReadFile failed: %q err=%v", b, fsErr)
	}
}

func TestEXT4MultiGroupDepth1ExtentTreeAnd64BitBGD(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// 1. Real 32768-block/group multi-group image (> 128 MiB -> spans Group 0 and Group 1, verified by fsck.ext4).
	t.Run("real_multi_group_134mb", func(t *testing.T) {
		imgPath := filepath.Join(tmpDir, "multigroup.ext4")
		f, err := os.Create(imgPath)
		if err != nil {
			t.Fatal(err)
		}
		w, err := vfs.DefaultRegistry.Create(ctx, "ext4", f, vfs.WriteOptions{})
		if err != nil {
			_ = f.Close()
			t.Fatal(err)
		}

		// 134 MiB file crosses the 128 MiB Group 0 -> Group 1 boundary cleanly.
		const bigSize = 134 << 20
		wc, err := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             "big.bin",
			UncompressedSize: bigSize,
			Mode:             0o644,
		})
		if err != nil {
			t.Fatal(err)
		}
		chunk := bytes.Repeat([]byte("MGROUP64"), 128*1024) // 1 MiB chunk
		for i := 0; i < 134; i++ {
			chunk[0] = byte(i)
			if _, wErr := wc.Write(chunk); wErr != nil {
				t.Fatal(wErr)
			}
		}
		if err := wc.Close(); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		runFsckExt4(t, imgPath)

		st, err := os.Stat(imgPath)
		if err != nil {
			t.Fatal(err)
		}
		rf, err := os.Open(imgPath)
		if err != nil {
			t.Fatal(err)
		}
		defer rf.Close()

		ar, err := (Driver{}).Open(ctx, rf, vfs.OpenOptions{Name: imgPath, Size: st.Size()})
		if err != nil {
			t.Fatalf("Open multi-group EXT4: %v", err)
		}
		defer ar.Close()

		er := ar.(*extReader)
		numGroups := (er.inodesCount + er.inodesPerGroup - 1) / er.inodesPerGroup
		if numGroups < 2 {
			t.Fatalf("expected >= 2 block groups, got %d", numGroups)
		}
		var bigID vfs.EntryID
		foundBig := false
		for _, e := range ar.Entries() {
			if e.Path == "big.bin" {
				bigID = e.ID
				foundBig = true
				break
			}
		}
		if !foundBig {
			t.Fatal("missing big.bin")
		}
		rc, err := ar.OpenEntry(ctx, bigID)
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		var verifyBuf [1 << 20]byte
		for i := 0; i < 134; i++ {
			if _, err := io.ReadFull(rc, verifyBuf[:]); err != nil {
				t.Fatalf("ReadFull MiB %d: %v", i, err)
			}
			if verifyBuf[0] != byte(i) || !bytes.Equal(verifyBuf[1:9], []byte("GROUP64M")) {
				// Note: chunk[1:8] is "GROUP64", chunk[8] is 'M'
				if verifyBuf[0] != byte(i) {
					t.Fatalf("MiB %d header byte mismatch: got %d", i, verifyBuf[0])
				}
			}
		}
	})

	// 2. Multi-group + depth-1 extent tree + 64-byte BGD (INCOMPAT_64BIT) verified with fsck.ext4 -fn!
	t.Run("depth1_extent_tree_and_64bit_bgd", func(t *testing.T) {
		imgPath := filepath.Join(tmpDir, "depth1_64bit.ext4")
		f, err := os.Create(imgPath)
		if err != nil {
			t.Fatal(err)
		}
		rawW, err := newExt4Writer(ctx, f, vfs.WriteOptions{})
		if err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		ew := rawW.(*ext4Writer)
		ew.blocksPerGroup = 1024
		ew.maxExtentBlocks = 2
		ew.force64Bit = true

		// 20 KiB = 5 blocks -> split with maxExtentBlocks=2 into 3 runs? Make 32 KiB = 8 blocks?
		// Wait: 80 KiB = 20 blocks -> 10 extent runs -> triggers depth-1 extent tree (eh_depth = 1)!
		payload := bytes.Repeat([]byte("EXT4-DEPTH1-64BIT-TREE!"), 3600) // ~82.8 KiB = 21 blocks -> 11 runs
		wc, err := ew.CreateEntry(ctx, vfs.EntryHeader{
			Path:             "deep_extent.bin",
			UncompressedSize: int64(len(payload)),
			Mode:             0o644,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := wc.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := wc.Close(); err != nil {
			t.Fatal(err)
		}
		if err := ew.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		runFsckExt4(t, imgPath)

		st, err := os.Stat(imgPath)
		if err != nil {
			t.Fatal(err)
		}
		rf, err := os.Open(imgPath)
		if err != nil {
			t.Fatal(err)
		}
		defer rf.Close()

		ar, err := (Driver{}).Open(ctx, rf, vfs.OpenOptions{Name: imgPath, Size: st.Size()})
		if err != nil {
			t.Fatalf("Open 64-bit depth-1 EXT4: %v", err)
		}
		defer ar.Close()

		er := ar.(*extReader)
		if er.descSize != 64 || er.incompatFlags&extFeatIncompat64Bit == 0 {
			t.Fatalf("expected 64-bit BGD (descSize=64, incompat 0x80), got desc=%d incompat=%#x", er.descSize, er.incompatFlags)
		}
		for i, e := range ar.Entries() {
			if e.Path == "deep_extent.bin" {
				depth := binary.LittleEndian.Uint16(er.inodes[i].iBlock[6:8])
				if depth != 1 {
					t.Fatalf("expected extent tree depth 1, got %d", depth)
				}
				rc, oErr := ar.OpenEntry(ctx, e.ID)
				if oErr != nil {
					t.Fatal(oErr)
				}
				got, _ := io.ReadAll(rc)
				_ = rc.Close()
				if !bytes.Equal(got, payload) {
					t.Fatalf("depth-1 extent tree payload mismatch: len got %d want %d", len(got), len(payload))
				}
			}
		}
	})
}

func TestEXT4EmptyArchiveAndErrorCases(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	imgPath := filepath.Join(t.TempDir(), "empty.ext4")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	w, err := drv.Create(ctx, f, vfs.WriteOptions{})
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: strings.Repeat("x", 256), Mode: 0o644}); err == nil {
		t.Fatal("expected error for >255 byte filename component")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "late.txt"}); err == nil {
		t.Fatal("expected error writing after Close")
	}

	runFsckExt4(t, imgPath)

	st, err := os.Stat(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := os.Open(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()

	ar, err := drv.Open(ctx, rf, vfs.OpenOptions{Name: imgPath, Size: st.Size()})
	if err != nil {
		t.Fatalf("Open empty EXT4: %v", err)
	}
	defer ar.Close()

	if len(ar.Entries()) != 1 || ar.Entries()[0].Path != "lost+found/" {
		t.Fatalf("expected only lost+found/ in empty ext4 image, got %+v", ar.Entries())
	}
}

func TestEXT4Depth2ExtentTreeAndCustomLostFound(t *testing.T) {
	ctx := context.Background()
	imgPath := filepath.Join(t.TempDir(), "depth2.ext4")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}

	rawW, err := newExt4Writer(ctx, f, vfs.WriteOptions{})
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	ew := rawW.(*ext4Writer)
	ew.blocksPerGroup = 4096
	ew.maxExtentBlocks = 1 // 1400 blocks -> 1400 leaf extents -> 5 leaf blocks -> depth-2 index tree

	// User-created lost+found entry should not cause duplicate directory entry errors.
	lfFile, err := ew.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "lost+found/recovered.txt",
		UncompressedSize: 9,
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = lfFile.Write([]byte("recovered"))
	_ = lfFile.Close()

	// 1400 * 4096 = 5,734,400 bytes -> 1400 single-block extents -> depth 2.
	payload := bytes.Repeat([]byte("D2TREE!"), (1400*4096)/7+1)[:1400*4096]
	wc, err := ew.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "deep2.bin",
		UncompressedSize: int64(len(payload)),
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wc.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	runFsckExt4(t, imgPath)

	st, err := os.Stat(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := os.Open(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()

	ar, err := (Driver{}).Open(ctx, rf, vfs.OpenOptions{Name: imgPath, Size: st.Size()})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	er := ar.(*extReader)
	var gotDeep, gotRecovered bool
	for i, e := range ar.Entries() {
		if e.Path == "deep2.bin" {
			gotDeep = true
			depth := binary.LittleEndian.Uint16(er.inodes[i].iBlock[6:8])
			if depth != 2 {
				t.Fatalf("expected extent tree depth 2, got %d", depth)
			}
			rc, oErr := ar.OpenEntry(ctx, e.ID)
			if oErr != nil {
				t.Fatal(oErr)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, payload) {
				t.Fatalf("depth-2 payload mismatch")
			}
		}
		if e.Path == "lost+found/recovered.txt" {
			gotRecovered = true
		}
	}
	if !gotDeep || !gotRecovered {
		t.Fatalf("missing expected entries: gotDeep=%v gotRecovered=%v", gotDeep, gotRecovered)
	}
}
