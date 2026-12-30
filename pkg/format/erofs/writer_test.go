// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package erofs

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestEROFSWriterCapsLayoutsAndPOSIX(t *testing.T) {
	drv := Driver{}
	caps, writable := drv.WriterCaps()
	if !writable {
		t.Fatal("expected erofs WriterCaps writable=true")
	}
	if caps.FormatID != "erofs" || caps.MinLevel != 0 || caps.MaxLevel != 0 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected WriterCaps: %+v", caps)
	}

	ctx := context.Background()
	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create EROFS: %v", err)
	}
	if err := w.SetComment("PV_EROFS_TEST"); err != nil {
		t.Fatal(err)
	}

	mtime := time.Date(2025, 11, 20, 9, 15, 42, 0, time.UTC)

	addDir := func(p string, mode fs.FileMode, mt time.Time, uid, gid int) {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:    p,
			Mode:    fs.ModeDir | mode,
			ModTime: mt,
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
	addFile := func(p string, body []byte, mode fs.FileMode, mt time.Time, uid, gid int) {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(body)),
			Mode:             mode,
			ModTime:          mt,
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
	addSym := func(p, target string, mt time.Time, uid, gid int) {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:       p,
			Mode:       fs.ModeSymlink | 0o777,
			LinkTarget: target,
			ModTime:    mt,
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

	inlineData := []byte("compact-inline-payload")
	exactBlocks := bytes.Repeat([]byte("EXACT4K!"), 1024)             // 8192 bytes (FLAT_PLAIN)
	multiInline := append(bytes.Repeat([]byte("B"), 4096), "tail"...) // 4100 bytes (1 block + inline tail)
	nearBlockTail := bytes.Repeat([]byte("Z"), 4096+4080)             // tail 4080 doesn't fit inline -> FLAT_PLAIN
	longSymTarget := strings.Repeat("dir/", 1020) + "target"          // > 4096 -> FLAT_PLAIN symlink

	// "-leading-dash.txt" sorts strictly before "." (0x2e) in ASCIIbetical order!
	addFile("-leading-dash.txt", []byte("dash"), 0o644, time.Time{}, 10, 20)
	addFile("compact_inline.txt", inlineData, 0o644, time.Time{}, 1000, 2000)
	addFile("exact_blocks.bin", exactBlocks, 0o755|fs.ModeSetuid, mtime, 100000, 200000)
	addFile("multi_inline.bin", multiInline, 0o640, mtime, 1000, 1000)
	addFile("near_block_tail.bin", nearBlockTail, 0o600, mtime, 0, 0)
	addFile("empty.dat", nil, 0o644, mtime, 0, 0)
	addDir("sticky_dir", 0o755|fs.ModeSticky|fs.ModeSetgid, mtime, 500, 600)
	addFile("sticky_dir/\u4e2d\u6587-\u03b1\u03b2.txt", []byte("utf8 erofs payload"), 0o644, mtime, 500, 600)
	addSym("link_short", "compact_inline.txt", mtime, 1000, 1000)
	addSym("link_long", longSymTarget, mtime, 1000, 1000)

	if err := w.Close(); err != nil {
		t.Fatalf("Close EROFS writer: %v", err)
	}

	raw := out.Bytes()
	if len(raw)%4096 != 0 {
		t.Fatalf("expected 4096-byte aligned EROFS image, got %d", len(raw))
	}
	if binary.LittleEndian.Uint32(raw[erofsSuperblockOff:erofsSuperblockOff+4]) != erofsMagic {
		t.Fatalf("bad EROFS superblock magic")
	}

	r := bytes.NewReader(raw)
	if sc := drv.Probe(ctx, vfs.BuildProbeContext("out.erofs", int64(len(raw)), r)); sc != 100 {
		t.Fatalf("Probe score = %d, want 100", sc)
	}

	ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "out.erofs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open written EROFS: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_EROFS_TEST" {
		t.Fatalf("Comment = %q, want PV_EROFS_TEST", ar.Comment())
	}

	er := ar.(*erofsReader)
	byPath := make(map[string]vfs.Entry)
	byInode := make(map[string]erofsInode)
	for i, e := range ar.Entries() {
		byPath[e.Path] = e
		byInode[e.Path] = er.inodes[i]
	}

	// Verify directory entries in root dir block are strictly sorted (including "-leading-dash.txt", ".", "..").
	rootNode, err := er.readInode(er.rootNID)
	if err != nil {
		t.Fatal(err)
	}
	rootDirData, err := er.readNodeBytes(rootNode, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	firstOff := int(binary.LittleEndian.Uint16(rootDirData[8:10]))
	nEnt := firstOff / 12
	var rawRootNames []string
	for i := range nEnt {
		nOff := int(binary.LittleEndian.Uint16(rootDirData[i*12+8 : i*12+10]))
		endOff := len(rootDirData)
		if i+1 < nEnt {
			endOff = int(binary.LittleEndian.Uint16(rootDirData[(i+1)*12+8 : (i+1)*12+10]))
		}
		rawRootNames = append(rawRootNames, string(bytes.TrimRight(rootDirData[nOff:endOff], "\x00")))
	}
	if !slices.IsSorted(rawRootNames) || rawRootNames[0] != "-leading-dash.txt" {
		t.Fatalf("root dirents not strictly sorted: %v", rawRootNames)
	}

	checkFile := func(p string, want []byte, wantLayout uint8) {
		e, ok := byPath[p]
		if !ok {
			t.Fatalf("missing entry %q", p)
		}
		if byInode[p].layout != wantLayout {
			t.Fatalf("entry %q layout = %d, want %d", p, byInode[p].layout, wantLayout)
		}
		rc, oErr := ar.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatalf("OpenEntry(%s): %v", p, oErr)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, want) {
			t.Fatalf("content mismatch on %s (got len=%d want len=%d)", p, len(got), len(want))
		}
	}

	checkFile("-leading-dash.txt", []byte("dash"), erofsLayoutFlatInline)
	checkFile("compact_inline.txt", inlineData, erofsLayoutFlatInline)
	checkFile("exact_blocks.bin", exactBlocks, erofsLayoutFlatPlain)
	checkFile("multi_inline.bin", multiInline, erofsLayoutFlatInline)
	checkFile("near_block_tail.bin", nearBlockTail, erofsLayoutFlatPlain)
	checkFile("empty.dat", nil, erofsLayoutFlatPlain)
	checkFile("sticky_dir/\u4e2d\u6587-\u03b1\u03b2.txt", []byte("utf8 erofs payload"), erofsLayoutFlatInline)

	if byInode["compact_inline.txt"].inodeSize != 32 {
		t.Fatalf("expected compact 32B inode for compact_inline.txt, got %d", byInode["compact_inline.txt"].inodeSize)
	}
	exactE := byPath["exact_blocks.bin"]
	if byInode["exact_blocks.bin"].inodeSize != 64 || exactE.UID != 100000 || exactE.GID != 200000 {
		t.Fatalf("expected extended 64B inode with 32-bit UID/GID, got entry=%+v ino=%+v", exactE, byInode["exact_blocks.bin"])
	}
	if exactE.Mode.Perm() != 0o755 || exactE.Mode&fs.ModeSetuid == 0 || !exactE.ModTime.Equal(mtime) {
		t.Fatalf("unexpected mode/mtime on exact_blocks.bin: %+v", exactE)
	}

	dirE := byPath["sticky_dir"]
	if !dirE.IsDir() || dirE.Mode.Perm() != 0o755 || dirE.Mode&fs.ModeSticky == 0 || dirE.Mode&fs.ModeSetgid == 0 {
		t.Fatalf("unexpected mode on sticky_dir: %+v", dirE)
	}

	if sym := byPath["link_short"]; !sym.IsSymlink() || sym.LinkTarget != "compact_inline.txt" {
		t.Fatalf("unexpected short symlink: %+v", sym)
	}
	if sym := byPath["link_long"]; !sym.IsSymlink() || sym.LinkTarget != longSymTarget {
		t.Fatalf("unexpected long symlink len=%d want=%d", len(sym.LinkTarget), len(longSymTarget))
	}

	if b, fsErr := fs.ReadFile(ar, "sticky_dir/\u4e2d\u6587-\u03b1\u03b2.txt"); fsErr != nil || string(b) != "utf8 erofs payload" {
		t.Fatalf("fs.ReadFile failed: %q err=%v", b, fsErr)
	}
}

func TestEROFSSeekableAndMultiBlockDirectory(t *testing.T) {
	ctx := context.Background()
	imgPath := filepath.Join(t.TempDir(), "large_dir.erofs")

	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	w, err := vfs.DefaultRegistry.Create(ctx, "erofs", f, vfs.WriteOptions{})
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}

	// Create 220 entries in one directory so dirent blocks exceed 4096 bytes (multi-block directory).
	want := make(map[string][]byte, 220)
	for i := 219; i >= 0; i-- {
		name := fmt.Sprintf("bulk/entry_%03d_with_moderately_long_filename_to_span_blocks.dat", i)
		body := []byte(fmt.Sprintf("erofs-bulk-%03d", i))
		want[name] = body
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			UncompressedSize: int64(len(body)),
			Mode:             0o644,
		})
		if cErr != nil {
			t.Fatal(cErr)
		}
		if _, wErr := wc.Write(body); wErr != nil {
			t.Fatal(wErr)
		}
		if clErr := wc.Close(); clErr != nil {
			t.Fatal(clErr)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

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
		t.Fatalf("Open seekable EROFS: %v", err)
	}
	defer ar.Close()

	found := 0
	for _, e := range ar.Entries() {
		if expected, ok := want[e.Path]; ok {
			found++
			rc, oErr := ar.OpenEntry(ctx, e.ID)
			if oErr != nil {
				t.Fatal(oErr)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, expected) {
				t.Fatalf("mismatch on %s", e.Path)
			}
		}
	}
	if found != len(want) {
		t.Fatalf("found %d entries, want %d", found, len(want))
	}
}

func TestEROFSEmptyArchiveAndErrorCases(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	var buf bytes.Buffer
	w, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	longName := strings.Repeat("a", 256)
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: longName, Mode: 0o644}); err == nil {
		t.Fatal("expected error for >255 byte filename component")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "after.txt"}); err == nil {
		t.Fatal("expected error writing after Close")
	}

	raw := buf.Bytes()
	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "empty.erofs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open empty EROFS: %v", err)
	}
	defer ar.Close()
	if len(ar.Entries()) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(ar.Entries()))
	}
}
