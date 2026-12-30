// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type lzhTestItem struct {
	path       string
	mode       fs.FileMode
	uid        int
	gid        int
	modTime    time.Time
	data       []byte
	forceStore bool
}

func verifyLZHHeaderCRC16(t *testing.T, archive []byte) {
	t.Helper()
	pos := 0
	for pos < len(archive) {
		if archive[pos] == 0 {
			break
		}
		if pos+26 > len(archive) {
			t.Fatalf("truncated LZH Level 2 header at %d", pos)
		}
		if archive[pos+20] != 2 {
			t.Fatalf("expected Level 2 header at %d, got %d", pos, archive[pos+20])
		}
		totalHdr := int(binary.LittleEndian.Uint16(archive[pos : pos+2]))
		compSize := int(binary.LittleEndian.Uint32(archive[pos+7 : pos+11]))
		if pos+totalHdr+compSize > len(archive) {
			t.Fatalf("header/payload out of bounds at %d", pos)
		}
		firstExt := int(binary.LittleEndian.Uint16(archive[pos+24 : pos+26]))
		if firstExt != 5 || archive[pos+26] != 0x00 {
			t.Fatalf("expected 0x00 common header first at %d, got size=%d typ=%02x", pos, firstExt, archive[pos+26])
		}
		wantHdrCRC := binary.LittleEndian.Uint16(archive[pos+27 : pos+29])
		hdrCopy := append([]byte(nil), archive[pos:pos+totalHdr]...)
		hdrCopy[27] = 0
		hdrCopy[28] = 0
		gotHdrCRC := computeCRC16ARC(hdrCopy)
		if gotHdrCRC != wantHdrCRC {
			t.Fatalf("LZH header CRC-16 mismatch at %d: got %04X, want %04X", pos, gotHdrCRC, wantHdrCRC)
		}
		pos += totalHdr + compSize
	}
}

func TestLZHWriterCapsAndStoreLH0(t *testing.T) {
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok {
		t.Fatal("expected LZH WriterCaps writable=true")
	}
	if caps.FormatID != "lzh" || caps.MinLevel != 0 || caps.MaxLevel != 9 || caps.DefaultLevel != 5 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected LZH WriterCaps: %+v", caps)
	}

	ctx := context.Background()
	mtime := time.Date(2025, 8, 15, 10, 20, 30, 0, time.UTC)
	items := []lzhTestItem{
		{
			path:    "docs/",
			mode:    fs.ModeDir | 0o750,
			uid:     1000,
			gid:     100,
			modTime: mtime,
		},
		{
			path:    "docs/hello.txt",
			mode:    0o640,
			uid:     1000,
			gid:     100,
			modTime: mtime,
			data:    bytes.Repeat([]byte("PackVector LZH Store Mode Test! "), 20),
		},
		{
			path:    "empty.dat",
			mode:    0o644,
			modTime: mtime,
			data:    nil,
		},
	}

	for _, opts := range []vfs.WriteOptions{
		{Level: 0},
		{CodecID: "store", Level: 5},
	} {
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, opts)
		if err != nil {
			t.Fatalf("Create(%+v): %v", opts, err)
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
				UID:              it.uid,
				GID:              it.gid,
			})
			if err != nil {
				t.Fatalf("CreateEntry(%s): %v", it.path, err)
			}
			if len(it.data) > 0 {
				if _, err := wc.Write(it.data); err != nil {
					t.Fatalf("Write(%s): %v", it.path, err)
				}
			}
			if err := wc.Close(); err != nil {
				t.Fatalf("Close(%s): %v", it.path, err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("Close archive: %v", err)
		}
		// Verify Close is idempotent.
		if err := aw.Close(); err != nil {
			t.Fatalf("second Close archive: %v", err)
		}

		raw := buf.Bytes()
		verifyLZHHeaderCRC16(t, raw)

		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "test.lzh", Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer ar.Close()

		entries := ar.Entries()
		if len(entries) != len(items) {
			t.Fatalf("got %d entries, want %d", len(entries), len(items))
		}
		for i, it := range items {
			gotE := entries[i]
			if gotE.Path != it.path {
				t.Fatalf("entry[%d].Path = %q, want %q", i, gotE.Path, it.path)
			}
			if it.mode.IsDir() {
				if !gotE.IsDir() || gotE.Method != "LHA/-lhd-" {
					t.Fatalf("entry[%d] expected dir/-lhd-, got mode=%v method=%s", i, gotE.Mode, gotE.Method)
				}
			} else if gotE.Method != "LHA/-lh0-" {
				t.Fatalf("entry[%d] expected LHA/-lh0-, got %s", i, gotE.Method)
			}
			if gotE.Mode.Perm() != it.mode.Perm() {
				t.Fatalf("entry[%d].Mode.Perm() = %o, want %o", i, gotE.Mode.Perm(), it.mode.Perm())
			}
			if gotE.UID != it.uid || gotE.GID != it.gid {
				t.Fatalf("entry[%d] uid/gid = %d/%d, want %d/%d", i, gotE.UID, gotE.GID, it.uid, it.gid)
			}
			if !gotE.ModTime.Equal(it.modTime) {
				t.Fatalf("entry[%d].ModTime = %v, want %v", i, gotE.ModTime, it.modTime)
			}

			rc, err := ar.OpenEntry(ctx, gotE.ID)
			if err != nil {
				t.Fatalf("OpenEntry(%s): %v", it.path, err)
			}
			gotData, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("ReadAll(%s): %v", it.path, err)
			}
			if !bytes.Equal(gotData, it.data) {
				t.Fatalf("data mismatch for %q", it.path)
			}
		}
	}
}

func TestLZHWriterLH5MultiBlockUnicodeAndFallback(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	mtime := time.Date(2026, 2, 10, 12, 34, 56, 0, time.UTC)

	// Generate deterministic compressible multi-block payload (> 180 KiB, > 20,000 tokens -> multiple blocks & window shifts).
	var multiBlock bytes.Buffer
	for i := range 3600 {
		multiBlock.WriteString("PACKVECTOR-LZH-LH5-MULTIBLOCK-RECORD-")
		multiBlock.WriteByte(byte('A' + (i % 26)))
		if i%7 == 0 {
			multiBlock.WriteString("-REPEATED-SUBSTRING-XYZ123")
		}
		multiBlock.WriteByte('\n')
	}

	// Deterministic incompressible payload (high entropy PRNG) -> must auto-fallback to -lh0-.
	rng := rand.New(rand.NewSource(42))
	incompressible := make([]byte, 32*1024)
	rng.Read(incompressible)

	// Very long nested UTF-8 path (> 256 bytes, non-ASCII Unicode escapes).
	longSeg := strings.Repeat("segment_", 20)
	unicodeName := "dir_\u00e9t\u00e9/\u4e2d\u6587_" + longSeg + "file_\U0001f680.txt"
	unicodePayload := bytes.Repeat([]byte("UTF-8 long path LZH payload! "), 40)

	// Edge cases for Huffman tree encoder:
	// 1. Single repeated byte of length 50 -> triggers constant P-tree (dist 0) + 2-symbol C-tree!
	rlePayload := bytes.Repeat([]byte{'K'}, 500)
	// 2. Short single byte literal -> triggers constant C-tree!
	singleByte := []byte{'Q'}
	// 3. ForceStore on compressible data -> must stay -lh0-.
	forcedStore := bytes.Repeat([]byte("FORCE-STORE-LZH-"), 100)

	items := []lzhTestItem{
		{path: "nested/\u4e2d\u6587_dir/", mode: fs.ModeDir | 0o755, modTime: mtime},
		{path: unicodeName, mode: 0o644, uid: 501, gid: 20, modTime: mtime, data: unicodePayload},
		{path: "multi_block.log", mode: 0o644, modTime: mtime, data: multiBlock.Bytes()},
		{path: "random_fallback.bin", mode: 0o600, modTime: mtime, data: incompressible},
		{path: "rle_const_ptree.bin", mode: 0o644, modTime: mtime, data: rlePayload},
		{path: "single_byte.bin", mode: 0o644, modTime: mtime, data: singleByte},
		{path: "forced_store.txt", mode: 0o644, modTime: mtime, data: forcedStore, forceStore: true},
		{path: "tiny_literal_only.txt", mode: 0o644, modTime: mtime, data: []byte("abcdef")},
	}

	for _, level := range []int{1, 5, 9} {
		var out bytes.Buffer
		aw, err := drv.Create(ctx, &out, vfs.WriteOptions{Level: level})
		if err != nil {
			t.Fatalf("Create(level=%d): %v", level, err)
		}
		for _, it := range items {
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             it.path,
				UncompressedSize: int64(len(it.data)),
				ModTime:          it.modTime,
				Mode:             it.mode,
				UID:              it.uid,
				GID:              it.gid,
				ForceStore:       it.forceStore,
			})
			if err != nil {
				t.Fatalf("CreateEntry(%s): %v", it.path, err)
			}
			// Write in irregular chunks to exercise streaming writer.
			for off := 0; off < len(it.data); {
				step := min(len(it.data)-off, 1373)
				if _, err := wc.Write(it.data[off : off+step]); err != nil {
					t.Fatalf("Write(%s): %v", it.path, err)
				}
				off += step
			}
			if err := wc.Close(); err != nil {
				t.Fatalf("Close(%s): %v", it.path, err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("Close archive: %v", err)
		}

		raw := out.Bytes()
		verifyLZHHeaderCRC16(t, raw)

		probe := vfs.BuildProbeContext("bundle.lzh", int64(len(raw)), bytes.NewReader(raw))
		if sc := drv.Probe(ctx, probe); sc < 95 {
			t.Fatalf("Probe score = %d, want >= 95", sc)
		}

		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "bundle.lzh", Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("Open(level=%d): %v", level, err)
		}

		entries := ar.Entries()
		if len(entries) != len(items) {
			_ = ar.Close()
			t.Fatalf("level=%d entries = %d, want %d", level, len(entries), len(items))
		}

		for i, it := range items {
			e := entries[i]
			if e.Path != it.path {
				t.Fatalf("entry[%d].Path = %q, want %q", i, e.Path, it.path)
			}
			if e.Flags&vfs.EntryFlagRawUTF8 == 0 {
				t.Fatalf("entry[%d] expected EntryFlagRawUTF8", i)
			}
			switch it.path {
			case "multi_block.log", "rle_const_ptree.bin", unicodeName:
				if e.Method != "LHA/-lh5-" {
					t.Fatalf("entry %q expected LHA/-lh5-, got %s (comp=%d orig=%d)", it.path, e.Method, e.CompressedSize, e.UncompressedSize)
				}
				if e.CompressedSize >= e.UncompressedSize {
					t.Fatalf("entry %q expected comp < orig, got comp=%d orig=%d", it.path, e.CompressedSize, e.UncompressedSize)
				}
			case "random_fallback.bin", "forced_store.txt", "single_byte.bin":
				if e.Method != "LHA/-lh0-" {
					t.Fatalf("entry %q expected fallback/store LHA/-lh0-, got %s (comp=%d orig=%d)", it.path, e.Method, e.CompressedSize, e.UncompressedSize)
				}
			}
		}

		// Verify round-trip extraction via ExtractBatch.
		sink := &lzhTestSink{got: make(map[string][]byte, len(items))}
		err = ar.ExtractBatch(ctx, nil, sink)
		_ = ar.Close()
		if err != nil {
			t.Fatalf("ExtractBatch(level=%d): %v", level, err)
		}
		for _, it := range items {
			got, ok := sink.got[it.path]
			if !ok {
				t.Fatalf("missing extracted entry %q", it.path)
			}
			if !bytes.Equal(got, it.data) {
				t.Fatalf("round-trip data mismatch for %q (got sha256=%x want sha256=%x)", it.path, sha256.Sum256(got), sha256.Sum256(it.data))
			}
		}
	}
}

type lzhTestSink struct {
	got map[string][]byte
}

func (s *lzhTestSink) ThreadSafe() bool { return false }

func (s *lzhTestSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if e.IsDir() {
		s.got[e.Path] = nil
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.got[e.Path] = b
	return nil
}

func TestLZHRegistryRoundTrip(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := vfs.DefaultRegistry.Create(ctx, "archive.lzh", &buf, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatalf("Registry.Create: %v", err)
	}
	payload := bytes.Repeat([]byte("Registry LZH test payload 0123456789\n"), 80)
	wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "sub/data.txt",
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
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	ar, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "archive.lzh",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Registry.Open: %v", err)
	}
	defer ar.Close()

	if ar.Caps().FormatID != "lzh" {
		t.Fatalf("unexpected FormatID: %s", ar.Caps().FormatID)
	}
	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Registry round-trip mismatch: err=%v len=%d", err, len(got))
	}
}

func TestLZHSkewedHuffmanLengths(t *testing.T) {
	// Construct a deterministic payload with exponentially skewed symbol frequencies
	// so canonical Huffman code lengths exceed 7 bits in C-tree and exercise T-tree >7 bit encoding.
	var data bytes.Buffer
	for sym := range 180 {
		cnt := 1
		if sym < 12 {
			cnt = 1 << (12 - sym)
		} else if sym < 30 {
			cnt = 4
		}
		for range cnt {
			data.WriteByte(byte(sym))
		}
	}
	plain := data.Bytes()

	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatal(err)
	}
	wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "skewed.bin",
		UncompressedSize: int64(len(plain)),
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wc.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	verifyLZHHeaderCRC16(t, raw)

	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "skewed.lzh", Size: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	if ar.Entries()[0].Method != "LHA/-lh5-" {
		t.Fatalf("expected LHA/-lh5-, got %s", ar.Entries()[0].Method)
	}
	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("skewed Huffman round-trip mismatch: err=%v len=%d want=%d", err, len(got), len(plain))
	}
}

func TestLZHWriteBatchParityAndErrorHandling(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	mtime := time.Date(2026, 7, 4, 15, 0, 0, 0, time.UTC)

	rng := rand.New(rand.NewSource(31415))
	incomp := make([]byte, 16*1024)
	rng.Read(incomp)

	multi := bytes.Repeat([]byte("PACKVECTOR-LZH-BATCH-PARITY-LINE-0123456789\n"), 4500)
	items := []lzhTestItem{
		{path: "sub/", mode: fs.ModeDir | 0o755, uid: 100, gid: 200, modTime: mtime},
		{path: "sub/empty.bin", mode: 0o644, modTime: mtime, data: nil},
		{path: "sub/one.bin", mode: 0o644, modTime: mtime, data: []byte{'A'}},
		{path: "sub/multi.log", mode: 0o644, modTime: mtime, data: multi},
		{path: "sub/incomp.bin", mode: 0o600, modTime: mtime, data: incomp},
		{path: "sub/forced.txt", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("STORE-"), 50), forceStore: true},
		{path: "sub/rle.bin", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte{'R'}, 1200)},
	}

	buildCreateEntry := func() []byte {
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: 5})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             it.path,
				UncompressedSize: int64(len(it.data)),
				ModTime:          it.modTime,
				Mode:             it.mode,
				UID:              it.uid,
				GID:              it.gid,
				ForceStore:       it.forceStore,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(it.data) > 0 {
				if _, err := wc.Write(it.data); err != nil {
					t.Fatal(err)
				}
			}
			if err := wc.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	buildBatch := func(concurrency int) ([]byte, int64) {
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: 5, Concurrency: concurrency})
		if err != nil {
			t.Fatal(err)
		}
		bw, ok := aw.(vfs.BatchArchiveWriter)
		if !ok {
			t.Fatal("expected lzhWriter to implement vfs.BatchArchiveWriter")
		}
		ch := make(chan vfs.BatchItem, len(items))
		for _, it := range items {
			itCopy := it
			var openFn func(context.Context) (io.ReadCloser, error)
			if !itCopy.mode.IsDir() {
				openFn = func(context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(itCopy.data)), nil
				}
			}
			ch <- vfs.BatchItem{
				Header: vfs.EntryHeader{
					Path:             itCopy.path,
					UncompressedSize: int64(len(itCopy.data)),
					ModTime:          itCopy.modTime,
					Mode:             itCopy.mode,
					UID:              itCopy.uid,
					GID:              itCopy.gid,
					ForceStore:       itCopy.forceStore,
				},
				Open: openFn,
			}
		}
		close(ch)
		var rawTotal int64
		if err := bw.WriteBatch(ctx, ch, func(rawDelta, _ int64) {
			rawTotal += rawDelta
		}); err != nil {
			t.Fatalf("WriteBatch(conc=%d): %v", concurrency, err)
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes(), rawTotal
	}

	wantRawBytes := int64(0)
	for _, it := range items {
		wantRawBytes += int64(len(it.data))
	}

	seqRaw := buildCreateEntry()
	batch1Raw, gotRaw1 := buildBatch(1)
	batch4Raw, gotRaw4 := buildBatch(4)

	if gotRaw1 != wantRawBytes || gotRaw4 != wantRawBytes {
		t.Fatalf("telemetry raw bytes mismatch: got1=%d got4=%d want=%d", gotRaw1, gotRaw4, wantRawBytes)
	}
	if !bytes.Equal(seqRaw, batch1Raw) {
		t.Fatalf("CreateEntry vs WriteBatch(1) archive mismatch: len %d vs %d", len(seqRaw), len(batch1Raw))
	}
	if !bytes.Equal(seqRaw, batch4Raw) {
		t.Fatalf("CreateEntry vs WriteBatch(4) archive mismatch: len %d vs %d", len(seqRaw), len(batch4Raw))
	}

	verifyLZHHeaderCRC16(t, batch4Raw)
	ar, err := drv.Open(ctx, bytes.NewReader(batch4Raw), vfs.OpenOptions{Name: "batch.lzh", Size: int64(len(batch4Raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()
	sink := &lzhTestSink{got: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if !bytes.Equal(sink.got[it.path], it.data) {
			t.Fatalf("extracted mismatch for %q", it.path)
		}
	}

	// Empty batch must succeed cleanly.
	var emptyBuf bytes.Buffer
	awEmpty, err := drv.Create(ctx, &emptyBuf, vfs.WriteOptions{Level: 5, Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	emptyCh := make(chan vfs.BatchItem)
	close(emptyCh)
	if err := awEmpty.(vfs.BatchArchiveWriter).WriteBatch(ctx, emptyCh, nil); err != nil {
		t.Fatalf("empty WriteBatch failed: %v", err)
	}
	if err := awEmpty.Close(); err != nil {
		t.Fatal(err)
	}

	// Error propagation in WriteBatch.
	var errBuf bytes.Buffer
	awErr, err := drv.Create(ctx, &errBuf, vfs.WriteOptions{Level: 5, Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan vfs.BatchItem, 3)
	sentinel := errors.New("boom-open-error")
	errCh <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "ok1.txt", Mode: 0o644},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("hello")), nil },
	}
	errCh <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "fail.txt", Mode: 0o644},
		Open:   func(context.Context) (io.ReadCloser, error) { return nil, sentinel },
	}
	errCh <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "ok2.txt", Mode: 0o644},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("world")), nil },
	}
	close(errCh)
	if gotErr := awErr.(vfs.BatchArchiveWriter).WriteBatch(ctx, errCh, nil); !errors.Is(gotErr, sentinel) {
		t.Fatalf("expected sentinel error, got %v", gotErr)
	}
	_ = awErr.Close()
}

func BenchmarkLZHWriteBatch8MiB(b *testing.B) {
	ctx := context.Background()
	const numFiles = 16
	const fileSize = (8 << 20) / numFiles
	payload := bytes.Repeat([]byte("PackVector-LZH-LH5-Benchmark-Line-0123456789ABCDEF\n"), 12000)[:fileSize]

	b.SetBytes(8 << 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		aw, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{Level: 5})
		if err != nil {
			b.Fatal(err)
		}
		ch := make(chan vfs.BatchItem, numFiles)
		for i := range numFiles {
			ch <- vfs.BatchItem{
				Header: vfs.EntryHeader{
					Path:             "dir/file_" + string(rune('a'+i)) + ".dat",
					UncompressedSize: int64(len(payload)),
					Mode:             0o644,
					ModTime:          time.Unix(1700000000, 0),
				},
				Open: func(context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(payload)), nil
				},
			}
		}
		close(ch)
		if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, ch, nil); err != nil {
			b.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
