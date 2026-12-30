// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package squashfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestSquashFSWriterCapsAndAllCodecs(t *testing.T) {
	drv := Driver{}
	caps, writable := drv.WriterCaps()
	if !writable {
		t.Fatal("expected squashfs WriterCaps writable=true")
	}
	if caps.FormatID != "squashfs" || caps.MinLevel != 0 || caps.MaxLevel != 9 || caps.DefaultLevel != 5 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected WriterCaps: %+v", caps)
	}

	ctx := context.Background()
	mtime := time.Date(2025, 8, 19, 14, 22, 30, 0, time.UTC)

	// High-entropy random payload > 128 KiB to test multi-block + expansion fallback bit (0x01000000).
	rng := rand.New(rand.NewPCG(42, 99))
	incompressible := make([]byte, 150*1024)
	for i := range incompressible {
		incompressible[i] = byte(rng.UintN(256))
	}
	compressible := bytes.Repeat([]byte("PackVector-SquashFS-Writer-Test-Line-2026\n"), 5000)

	codecs := []struct {
		name    string
		codecID string
		level   int
		wantAlg uint16
	}{
		{"default_gzip", "", 5, compGzip},
		{"gzip_lvl9", "gzip", 9, compGzip},
		{"zstd_lvl5", "zstd", 5, compZstd},
		{"xz_lvl5", "xz", 5, compXZ},
		{"lz4_lvl2", "lz4", 2, compLZ4},
		{"lz4_hc_lvl6", "lz4", 6, compLZ4},
		{"level0_uncompressed", "zstd", 0, compZstd},
	}

	for _, tc := range codecs {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			w, err := drv.Create(ctx, &out, vfs.WriteOptions{
				CodecID: tc.codecID,
				Level:   tc.level,
			})
			if err != nil {
				t.Fatalf("Create(%s): %v", tc.name, err)
			}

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

			addDir("bin", 0o755, 0, 0)
			addDir("restricted", 0o750|fs.ModeSticky, 1000, 2000)
			addFile("bin/app", compressible, 0o755|fs.ModeSetuid, 0, 0)
			addFile("random.bin", incompressible, 0o640, 1000, 100000)
			addFile("empty.txt", nil, 0o644, 65534, 65534)
			addFile("docs/\u4e2d\u6587-\u03b1\u03b2.txt", []byte("utf8 squashfs content"), 0o644, 1000, 1000)
			addSym("bin/app-link", "app", 1000, 1000)

			if err := w.Close(); err != nil {
				t.Fatalf("Close writer: %v", err)
			}

			raw := out.Bytes()
			if len(raw)%4096 != 0 {
				t.Fatalf("expected 4 KiB tail alignment, got len=%d (mod 4096=%d)", len(raw), len(raw)%4096)
			}
			if binary.LittleEndian.Uint32(raw[0:4]) != sqfsMagicLE {
				t.Fatalf("bad superblock magic")
			}
			if gotAlg := binary.LittleEndian.Uint16(raw[20:22]); gotAlg != tc.wantAlg {
				t.Fatalf("superblock compressionID = %d, want %d", gotAlg, tc.wantAlg)
			}
			if tc.wantAlg == compLZ4 && binary.LittleEndian.Uint16(raw[24:26])&sqfsFlagCompOpts == 0 {
				t.Fatalf("expected LZ4 superblock to carry COMP_OPTS flag 0x0400")
			}

			r := bytes.NewReader(raw)
			if sc := drv.Probe(ctx, vfs.BuildProbeContext("out.squashfs", int64(len(raw)), r)); sc != 100 {
				t.Fatalf("Probe score = %d, want 100", sc)
			}

			ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "out.squashfs", Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer ar.Close()

			sq := ar.(*sqfsReader)
			byPath := make(map[string]vfs.Entry)
			byID := make(map[string]int)
			for i, e := range ar.Entries() {
				byPath[e.Path] = e
				byID[e.Path] = i
			}

			// Verify incompressible random file triggered uncompressed block bit 0x01000000.
			rndLoc := sq.locs[byID["random.bin"]]
			if len(rndLoc.blockSizes) != 2 {
				t.Fatalf("expected 2 blocks for 150 KiB file, got %d", len(rndLoc.blockSizes))
			}
			for bi, bw := range rndLoc.blockSizes {
				if bw&sqfsUncompDataBit == 0 {
					t.Fatalf("block %d of random.bin missing uncompressed bit 0x01000000: %#x", bi, bw)
				}
			}
			if tc.level == 0 {
				appLoc := sq.locs[byID["bin/app"]]
				for bi, bw := range appLoc.blockSizes {
					if bw&sqfsUncompDataBit == 0 {
						t.Fatalf("Level==0 block %d missing uncompressed bit 0x01000000: %#x", bi, bw)
					}
				}
			}

			checkContent := func(p string, want []byte) {
				e, ok := byPath[p]
				if !ok {
					t.Fatalf("missing entry %q", p)
				}
				rc, oErr := ar.OpenEntry(ctx, e.ID)
				if oErr != nil {
					t.Fatalf("OpenEntry(%s): %v", p, oErr)
				}
				got, rErr := io.ReadAll(rc)
				_ = rc.Close()
				if rErr != nil {
					t.Fatalf("ReadAll(%s): %v", p, rErr)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("content mismatch on %s (got len=%d want len=%d)", p, len(got), len(want))
				}
			}

			checkContent("bin/app", compressible)
			checkContent("random.bin", incompressible)
			checkContent("empty.txt", nil)
			checkContent("docs/\u4e2d\u6587-\u03b1\u03b2.txt", []byte("utf8 squashfs content"))

			appE := byPath["bin/app"]
			if appE.Mode.Perm() != 0o755 || appE.Mode&fs.ModeSetuid == 0 {
				t.Fatalf("unexpected mode on bin/app: %v", appE.Mode)
			}
			if !appE.ModTime.Equal(mtime) {
				t.Fatalf("mtime mismatch: got %v want %v", appE.ModTime, mtime)
			}
			rndE := byPath["random.bin"]
			if rndE.UID != 1000 || rndE.GID != 100000 || rndE.Mode.Perm() != 0o640 {
				t.Fatalf("unexpected POSIX attrs on random.bin: %+v", rndE)
			}
			restE := byPath["restricted/"]
			if !restE.IsDir() || restE.Mode.Perm() != 0o750 || restE.Mode&fs.ModeSticky == 0 || restE.UID != 1000 || restE.GID != 2000 {
				t.Fatalf("unexpected attrs on restricted/: %+v", restE)
			}
			symE := byPath["bin/app-link"]
			if !symE.IsSymlink() || symE.LinkTarget != "app" {
				t.Fatalf("unexpected symlink entry: %+v", symE)
			}

			// Verify fs.FS interface works cleanly.
			data, fsErr := fs.ReadFile(ar, "docs/\u4e2d\u6587-\u03b1\u03b2.txt")
			if fsErr != nil || string(data) != "utf8 squashfs content" {
				t.Fatalf("fs.ReadFile failed: data=%q err=%v", data, fsErr)
			}
		})
	}
}

func TestSquashFSSeekableFileManyEntriesSortedAndExtended(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	imgPath := filepath.Join(tmpDir, "many.squashfs")

	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	w, err := (Driver{}).Create(ctx, f, vfs.WriteOptions{CodecID: "zstd", Level: 5})
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}

	// Create 350 entries in unsorted order (>256 entries per directory header, crossing 8 KiB metadata blocks).
	expected := make(map[string][]byte, 350)
	var names []string
	for i := 349; i >= 0; i-- {
		name := fmt.Sprintf("many/item_%04d_long_metadata_entry_name_padding_abcdef.txt", i)
		body := []byte(fmt.Sprintf("payload-number-%04d", i))
		names = append(names, name)
		expected[name] = body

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
	if st.Size()%4096 != 0 {
		t.Fatalf("seekable image size %d not 4 KiB aligned", st.Size())
	}

	rf, err := os.Open(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()

	ar, err := (Driver{}).Open(ctx, rf, vfs.OpenOptions{Name: imgPath, Size: st.Size()})
	if err != nil {
		t.Fatalf("Open seekable squashfs: %v", err)
	}
	defer ar.Close()

	var gotManyOrder []string
	for _, e := range ar.Entries() {
		if strings.HasPrefix(e.Path, "many/") && !e.IsDir() {
			gotManyOrder = append(gotManyOrder, e.Path)
			rc, oErr := ar.OpenEntry(ctx, e.ID)
			if oErr != nil {
				t.Fatal(oErr)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, expected[e.Path]) {
				t.Fatalf("payload mismatch for %s", e.Path)
			}
		}
	}
	slices.Sort(names)
	if !slices.Equal(gotManyOrder, names) {
		t.Fatalf("directory entries were not strictly sorted ASCIIbetically (got=%d want=%d)", len(gotManyOrder), len(names))
	}
}

func TestSquashFSEmptyArchiveAndErrorCases(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if _, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "bogus"}); !errors.Is(err, vfs.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for bogus codec, got %v", err)
	}

	var emptyBuf bytes.Buffer
	w, err := vfs.DefaultRegistry.Create(ctx, "out.sqfs", &emptyBuf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Registry.Create: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close empty archive: %v", err)
	}
	if _, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "late.txt"}); err == nil {
		t.Fatal("expected error creating entry after Close")
	}

	raw := emptyBuf.Bytes()
	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "out.sqfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open empty squashfs: %v", err)
	}
	defer ar.Close()
	if len(ar.Entries()) != 0 {
		t.Fatalf("expected 0 entries in empty archive, got %d", len(ar.Entries()))
	}
}

func TestSquashFSExtendedDirectoryAndLateParentUpdate(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	w, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zstd", Level: 3})
	if err != nil {
		t.Fatal(err)
	}

	// Create child before explicit parent directory metadata.
	wc, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "late/child.txt", UncompressedSize: 2, Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wc.Write([]byte("hi"))
	_ = wc.Close()

	lateTime := time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)
	dwc, err := w.CreateEntry(ctx, vfs.EntryHeader{
		Path:    "late/",
		Mode:    fs.ModeDir | 0o750,
		ModTime: lateTime,
		UID:     1234,
		GID:     5678,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = dwc.Close()

	// Create 950 entries with ~72-byte names under extdir/ so directory payload exceeds 65535 bytes (inodeExtDir).
	const extCount = 950
	for i := range extCount {
		name := fmt.Sprintf("extdir/item_%04d_%s.dat", i, strings.Repeat("k", 56))
		ewc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{Path: name, UncompressedSize: 0, Mode: 0o644})
		if cErr != nil {
			t.Fatal(cErr)
		}
		_ = ewc.Close()
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "extdir.squashfs", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open extdir squashfs: %v", err)
	}
	defer ar.Close()

	extFound := 0
	var lateDir vfs.Entry
	for _, e := range ar.Entries() {
		if e.Path == "late/" {
			lateDir = e
		}
		if strings.HasPrefix(e.Path, "extdir/") && !e.IsDir() {
			extFound++
		}
	}
	if lateDir.UID != 1234 || lateDir.GID != 5678 || lateDir.Mode.Perm() != 0o750 || !lateDir.ModTime.Equal(lateTime) {
		t.Fatalf("late parent dir attrs not preserved: %+v", lateDir)
	}
	if extFound != extCount {
		t.Fatalf("extdir entries = %d, want %d", extFound, extCount)
	}
}

func TestSquashFSConcurrentVsSequentialParityAndWriteBatch(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	fixedNow := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	rng := rand.New(rand.NewPCG(77, 101))
	incomp := make([]byte, 300*1024)
	for i := range incomp {
		incomp[i] = byte(rng.UintN(256))
	}
	// Multi-block mixed file: compressible block + incompressible block + compressible tail (> 1 MiB).
	compChunk := bytes.Repeat([]byte("PackVector-SquashFS-Parallel-Block-Data-2026\n"), 8000)
	randChunk := make([]byte, 160*1024)
	for i := range randChunk {
		randChunk[i] = byte(rng.UintN(256))
	}
	largeMixed := append(append(bytes.Clone(compChunk), randChunk...), bytes.Repeat([]byte("tail-repeat-"), 15000)...)
	exactOneBlock := bytes.Repeat([]byte("X"), int(sqfsDefaultBlockSize))
	exactTwoBlocks := bytes.Repeat([]byte("Y"), int(sqfsDefaultBlockSize)*2)
	smallFile := []byte("small-under-128k-payload")

	type fileSpec struct {
		path  string
		data  []byte
		mode  fs.FileMode
		uid   int
		gid   int
		force bool
	}
	files := []fileSpec{
		{path: "a/large_mixed.bin", data: largeMixed, mode: 0o644, uid: 1000, gid: 1000},
		{path: "b/incomp.bin", data: incomp, mode: 0o640, uid: 1001, gid: 1002},
		{path: "c/exact1.bin", data: exactOneBlock, mode: 0o755, uid: 0, gid: 0},
		{path: "d/exact2.bin", data: exactTwoBlocks, mode: 0o600, uid: 500, gid: 500},
		{path: "e/small.txt", data: smallFile, mode: 0o644, uid: 100, gid: 200},
		{path: "f/empty.txt", data: nil, mode: 0o644, uid: 0, gid: 0},
		{path: "g/forced.bin", data: compChunk[:64*1024], mode: 0o444, uid: 0, gid: 0, force: true},
	}

	codecs := []struct {
		name    string
		codecID string
		level   int
	}{
		{"gzip", "gzip", 5},
		{"zstd", "zstd", 5},
		{"xz", "xz", 4},
		{"lz4", "lz4", 2},
		{"lz4_hc", "lz4", 6},
		{"store", "store", 0},
	}

	buildSeq := func(t *testing.T, codecID string, level int) []byte {
		t.Helper()
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{
			CodecID:     codecID,
			Level:       level,
			Concurrency: 1,
		})
		if err != nil {
			t.Fatalf("Create seq(%s): %v", codecID, err)
		}
		sw := aw.(*sqfsWriter)
		sw.now = fixedNow
		sw.root.modTime = fixedNow

		dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "dir", Mode: fs.ModeDir | 0o755, ModTime: fixedNow, UID: 10, GID: 20})
		if err != nil {
			t.Fatal(err)
		}
		_ = dw.Close()
		symW, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "../a/large_mixed.bin", ModTime: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		_ = symW.Close()

		for _, f := range files {
			ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             f.path,
				UncompressedSize: int64(len(f.data)),
				Mode:             f.mode,
				ModTime:          fixedNow,
				UID:              f.uid,
				GID:              f.gid,
				ForceStore:       f.force,
			})
			if err != nil {
				t.Fatal(err)
			}
			// Write in varied chunk sizes across 128 KiB boundaries.
			for off := 0; off < len(f.data); {
				step := min(32*1024+17, len(f.data)-off)
				if _, err := ew.Write(f.data[off : off+step]); err != nil {
					t.Fatal(err)
				}
				off += step
			}
			if err := ew.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	buildParallelEntry := func(t *testing.T, codecID string, level, workers int) []byte {
		t.Helper()
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{
			CodecID:     codecID,
			Level:       level,
			Concurrency: workers,
		})
		if err != nil {
			t.Fatalf("Create par(%s): %v", codecID, err)
		}
		sw := aw.(*sqfsWriter)
		sw.now = fixedNow
		sw.root.modTime = fixedNow

		dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "dir", Mode: fs.ModeDir | 0o755, ModTime: fixedNow, UID: 10, GID: 20})
		if err != nil {
			t.Fatal(err)
		}
		_ = dw.Close()
		symW, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "dir/link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "../a/large_mixed.bin", ModTime: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		_ = symW.Close()

		for _, f := range files {
			ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             f.path,
				UncompressedSize: int64(len(f.data)),
				Mode:             f.mode,
				ModTime:          fixedNow,
				UID:              f.uid,
				GID:              f.gid,
				ForceStore:       f.force,
			})
			if err != nil {
				t.Fatal(err)
			}
			for off := 0; off < len(f.data); {
				step := min(48*1024+13, len(f.data)-off)
				if _, err := ew.Write(f.data[off : off+step]); err != nil {
					t.Fatal(err)
				}
				off += step
			}
			if err := ew.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	buildBatch := func(t *testing.T, codecID string, level, workers int) []byte {
		t.Helper()
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{
			CodecID:     codecID,
			Level:       level,
			Concurrency: workers,
		})
		if err != nil {
			t.Fatalf("Create batch(%s): %v", codecID, err)
		}
		bw, ok := aw.(vfs.BatchArchiveWriter)
		if !ok {
			t.Fatalf("expected sqfsWriter to implement vfs.BatchArchiveWriter")
		}
		sw := aw.(*sqfsWriter)
		sw.now = fixedNow
		sw.root.modTime = fixedNow

		ch := make(chan vfs.BatchItem, len(files)+2)
		ch <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "dir", Mode: fs.ModeDir | 0o755, ModTime: fixedNow, UID: 10, GID: 20}}
		ch <- vfs.BatchItem{Header: vfs.EntryHeader{Path: "dir/link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "../a/large_mixed.bin", ModTime: fixedNow}}
		for _, f := range files {
			fc := f
			var openFn func(context.Context) (io.ReadCloser, error)
			if fc.data != nil {
				openFn = func(_ context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(fc.data)), nil
				}
			}
			ch <- vfs.BatchItem{
				Header: vfs.EntryHeader{
					Path:             fc.path,
					UncompressedSize: int64(len(fc.data)),
					Mode:             fc.mode,
					ModTime:          fixedNow,
					UID:              fc.uid,
					GID:              fc.gid,
					ForceStore:       fc.force,
				},
				Open: openFn,
			}
		}
		close(ch)

		var seenItems int
		var seenRaw int64
		if err := bw.WriteBatch(ctx, ch, func(rawDelta, _ int64) {
			seenItems++
			seenRaw += rawDelta
		}); err != nil {
			t.Fatalf("WriteBatch(%s, w=%d): %v", codecID, workers, err)
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		if seenItems != len(files)+2 {
			t.Fatalf("onBytes called %d times, want %d", seenItems, len(files)+2)
		}
		var wantRaw int64
		for _, f := range files {
			wantRaw += int64(len(f.data))
		}
		if seenRaw != wantRaw {
			t.Fatalf("onBytes rawDelta total = %d, want %d", seenRaw, wantRaw)
		}
		return buf.Bytes()
	}

	for _, tc := range codecs {
		t.Run(tc.name, func(t *testing.T) {
			seqRaw := buildSeq(t, tc.codecID, tc.level)
			parEntryRaw := buildParallelEntry(t, tc.codecID, tc.level, 4)
			batchSeqRaw := buildBatch(t, tc.codecID, tc.level, 1)
			batchParRaw := buildBatch(t, tc.codecID, tc.level, 4)

			if !bytes.Equal(seqRaw, parEntryRaw) {
				t.Fatalf("%s: sequential CreateEntry (%dB) != parallel CreateEntry (%dB)", tc.name, len(seqRaw), len(parEntryRaw))
			}
			if !bytes.Equal(seqRaw, batchSeqRaw) {
				t.Fatalf("%s: sequential CreateEntry (%dB) != sequential WriteBatch (%dB)", tc.name, len(seqRaw), len(batchSeqRaw))
			}
			if !bytes.Equal(seqRaw, batchParRaw) {
				t.Fatalf("%s: sequential CreateEntry (%dB) != parallel WriteBatch (%dB)", tc.name, len(seqRaw), len(batchParRaw))
			}

			// Verify full extraction round-trip on parallel WriteBatch image.
			ar, err := drv.Open(ctx, bytes.NewReader(batchParRaw), vfs.OpenOptions{Name: "par.squashfs", Size: int64(len(batchParRaw))})
			if err != nil {
				t.Fatalf("Open(%s): %v", tc.name, err)
			}
			defer ar.Close()

			byPath := make(map[string]vfs.Entry)
			for _, e := range ar.Entries() {
				byPath[e.Path] = e
			}
			for _, f := range files {
				e, ok := byPath[f.path]
				if !ok {
					t.Fatalf("missing entry %q", f.path)
				}
				rc, err := ar.OpenEntry(ctx, e.ID)
				if err != nil {
					t.Fatalf("OpenEntry(%s): %v", f.path, err)
				}
				got, rErr := io.ReadAll(rc)
				_ = rc.Close()
				if rErr != nil {
					t.Fatalf("ReadAll(%s): %v", f.path, rErr)
				}
				if !bytes.Equal(got, f.data) {
					t.Fatalf("round-trip mismatch for %s: got %dB want %dB", f.path, len(got), len(f.data))
				}
			}
			if sym, ok := byPath["dir/link"]; !ok || !sym.IsSymlink() || sym.LinkTarget != "../a/large_mixed.bin" {
				t.Fatalf("unexpected symlink entry: %+v", sym)
			}
		})
	}
}

func TestSquashFSSpoolCleanupOnSuccessErrorAndCancel(t *testing.T) {
	ctx := context.Background()
	spoolDir := t.TempDir()
	t.Setenv("TMPDIR", spoolDir)
	t.Setenv("TMP", spoolDir)
	t.Setenv("TEMP", spoolDir)

	// Build a >16 MiB store payload to force sqfsSpool to spill to disk.
	const payloadLen = (17 << 20) + (256 << 10)
	payload := make([]byte, payloadLen)
	for i := range payload {
		payload[i] = byte(i * 73)
	}

	assertNoTempLeaks := func(stage string) {
		t.Helper()
		entries, err := os.ReadDir(spoolDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("%s: expected 0 temp files in %s, found %d", stage, spoolDir, len(entries))
		}
	}

	// 1. WriteBatch >16 MiB success + spill verification + cleanup.
	var out bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{CodecID: "store", Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	bw := aw.(vfs.BatchArchiveWriter)
	ch := make(chan vfs.BatchItem, 1)
	ch <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "big.bin", Mode: 0o644, UncompressedSize: payloadLen},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(payload)), nil },
	}
	close(ch)
	if err := bw.WriteBatch(ctx, ch, nil); err != nil {
		t.Fatal(err)
	}
	entriesDuring, err := os.ReadDir(spoolDir)
	if err != nil || len(entriesDuring) == 0 {
		t.Fatalf("expected >16 MiB sqfsSpool spill in %s, got len=%d err=%v", spoolDir, len(entriesDuring), err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoTempLeaks("after normal Close")

	ar, err := (Driver{}).Open(ctx, bytes.NewReader(out.Bytes()), vfs.OpenOptions{Name: "big.sqfs", Size: int64(out.Len())})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	_ = ar.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("big.bin round-trip mismatch: err=%v len=%d", err, len(got))
	}

	// 2. WriteBatch error mid-batch after spill + Close cleanup.
	awErr, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "store", Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	bwErr := awErr.(vfs.BatchArchiveWriter)
	chErr := make(chan vfs.BatchItem, 2)
	chErr <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "part1.bin", Mode: 0o644, UncompressedSize: payloadLen},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(payload)), nil },
	}
	chErr <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "part2.bin", Mode: 0o644, UncompressedSize: 100},
		Open:   func(context.Context) (io.ReadCloser, error) { return nil, errors.New("injected open error") },
	}
	close(chErr)
	if err := bwErr.WriteBatch(ctx, chErr, nil); err == nil {
		t.Fatal("expected WriteBatch error")
	}
	_ = awErr.Close()
	assertNoTempLeaks("after WriteBatch error")

	// 3. Canceled context during CreateEntry multi-block write + Close cleanup.
	cCtx, cancel := context.WithCancel(ctx)
	awCan, err := (Driver{}).Create(cCtx, io.Discard, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	ewCan, err := awCan.CreateEntry(cCtx, vfs.EntryHeader{Path: "cancel.bin", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ewCan.Write(make([]byte, 512*1024)); err != nil {
		t.Fatal(err)
	}
	cancel()
	_, _ = ewCan.Write(make([]byte, 512*1024))
	_ = ewCan.Close()
	_ = awCan.Close()
	assertNoTempLeaks("after context cancel")
}

func BenchmarkSquashFSWriteParallel(b *testing.B) {
	ctx := context.Background()
	drv := Driver{}
	corpus := bytes.Repeat([]byte("PackVector-SquashFS-Benchmark-Block-Data-0123456789ABCDEF\n"), 80000)

	for _, codecID := range []string{"zstd", "gzip", "lz4"} {
		for _, conc := range []int{1, 4} {
			b.Run(fmt.Sprintf("%s_c%d", codecID, conc), func(b *testing.B) {
				b.SetBytes(int64(len(corpus)))
				b.ResetTimer()
				for range b.N {
					w, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{
						CodecID:     codecID,
						Level:       3,
						Concurrency: conc,
					})
					if err != nil {
						b.Fatal(err)
					}
					ew, err := w.CreateEntry(ctx, vfs.EntryHeader{
						Path:             "blob.dat",
						UncompressedSize: int64(len(corpus)),
						Mode:             0o644,
					})
					if err != nil {
						b.Fatal(err)
					}
					if _, err := ew.Write(corpus); err != nil {
						b.Fatal(err)
					}
					if err := ew.Close(); err != nil {
						b.Fatal(err)
					}
					if err := w.Close(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
