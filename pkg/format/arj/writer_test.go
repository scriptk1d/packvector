// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package arj

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type arjTestItem struct {
	path       string
	mode       fs.FileMode
	modTime    time.Time
	data       []byte
	forceStore bool
}

func verifyARJStructureAndCRCs(t *testing.T, raw []byte) {
	t.Helper()
	if len(raw) < 4 || !bytes.Equal(raw[len(raw)-4:], []byte{arjMagic0, arjMagic1, 0x00, 0x00}) {
		t.Fatalf("expected trailing ARJ end marker 60 EA 00 00, got %x", raw[max(0, len(raw)-4):])
	}

	pos := 0
	seenMain := false
	seenEnd := false
	for pos < len(raw) {
		if pos+4 > len(raw) {
			t.Fatalf("truncated header prefix at %d", pos)
		}
		if raw[pos] != arjMagic0 || raw[pos+1] != arjMagic1 {
			t.Fatalf("invalid magic at %d: %02x %02x", pos, raw[pos], raw[pos+1])
		}
		bSize := int(binary.LittleEndian.Uint16(raw[pos+2 : pos+4]))
		if bSize == 0 {
			pos += 4
			seenEnd = true
			break
		}
		if bSize < 30 || pos+4+bSize+4+2 > len(raw) {
			t.Fatalf("invalid basic header size %d at %d", bSize, pos)
		}
		basic := raw[pos+4 : pos+4+bSize]
		gotCRC := crc32.ChecksumIEEE(basic)
		wantCRC := binary.LittleEndian.Uint32(raw[pos+4+bSize : pos+8+bSize])
		if gotCRC != wantCRC {
			t.Fatalf("header CRC-32 mismatch at %d: got %08X want %08X", pos, gotCRC, wantCRC)
		}
		if !seenMain {
			if basic[6] != arjFileTypeMain {
				t.Fatalf("expected main header fileType=2 at offset 0, got %d", basic[6])
			}
			seenMain = true
		}
		compSize := int(binary.LittleEndian.Uint32(basic[12:16]))
		extSize := int(binary.LittleEndian.Uint16(raw[pos+8+bSize : pos+10+bSize]))
		if extSize != 0 {
			t.Fatalf("expected extSize=0, got %d", extSize)
		}
		pos += 4 + bSize + 4 + 2 + compSize
	}
	if !seenMain || !seenEnd || pos != len(raw) {
		t.Fatalf("unexpected ARJ termination state: seenMain=%v seenEnd=%v pos=%d len=%d", seenMain, seenEnd, pos, len(raw))
	}
}

func TestARJWriterCapsStoreAndComment(t *testing.T) {
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok {
		t.Fatal("expected ARJ WriterCaps writable=true")
	}
	if caps.FormatID != "arj" || caps.MinLevel != 0 || caps.MaxLevel != 9 || caps.DefaultLevel != 5 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected ARJ WriterCaps: %+v", caps)
	}

	ctx := context.Background()
	mtime := time.Date(2025, 4, 5, 16, 18, 20, 0, time.UTC)
	items := []arjTestItem{
		{path: "docs/", mode: fs.ModeDir | 0o750, modTime: mtime},
		{path: "docs/readme.txt", mode: 0o640, modTime: mtime, data: bytes.Repeat([]byte("ARJ Method 0 Store Test! "), 16)},
		{path: "empty.txt", mode: 0o644, modTime: mtime, data: nil},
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
		for _, it := range items {
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             it.path,
				UncompressedSize: int64(len(it.data)),
				ModTime:          it.modTime,
				Mode:             it.mode,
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
		// SetComment after entries (must still end up in Main Header).
		const wantComment = "PackVector ARJ Archive Comment Line 1\nLine 2"
		if err := aw.SetComment(wantComment); err != nil {
			t.Fatalf("SetComment: %v", err)
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("Close archive: %v", err)
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("second Close archive: %v", err)
		}

		raw := buf.Bytes()
		verifyARJStructureAndCRCs(t, raw)

		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "test.arj", Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if ar.Comment() != wantComment {
			_ = ar.Close()
			t.Fatalf("Comment = %q, want %q", ar.Comment(), wantComment)
		}

		entries := ar.Entries()
		if len(entries) != len(items) {
			_ = ar.Close()
			t.Fatalf("entries len = %d, want %d", len(entries), len(items))
		}
		for i, it := range items {
			e := entries[i]
			if e.Path != it.path {
				t.Fatalf("entry[%d].Path = %q, want %q", i, e.Path, it.path)
			}
			if e.Method != "ARJ/M0" {
				t.Fatalf("entry[%d].Method = %s, want ARJ/M0", i, e.Method)
			}
			if e.Mode.Perm() != it.mode.Perm() {
				t.Fatalf("entry[%d].Mode.Perm = %o, want %o", i, e.Mode.Perm(), it.mode.Perm())
			}
			if !e.ModTime.Equal(it.modTime) {
				t.Fatalf("entry[%d].ModTime = %v, want %v", i, e.ModTime, it.modTime)
			}
			rc, err := ar.OpenEntry(ctx, e.ID)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || !bytes.Equal(got, it.data) {
				t.Fatalf("entry %q data mismatch: err=%v", it.path, err)
			}
		}
		_ = ar.Close()
	}
}

func TestARJWriterMethod1MultiBlockAndFallback(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	mtime := time.Date(2026, 6, 12, 8, 30, 44, 0, time.UTC)

	// Large compressible data (> 220 KiB -> multiple 16384-token blocks & > 32 KiB window shifts).
	var multiBlock bytes.Buffer
	for i := range 4200 {
		multiBlock.WriteString("PACKVECTOR-ARJ-METHOD1-LZSS-HUFFMAN-STREAM-")
		multiBlock.WriteByte(byte('0' + (i % 10)))
		if i%5 == 0 {
			multiBlock.WriteString("-REPEAT-MATCH-SEGMENT-ABCD")
		}
		multiBlock.WriteByte('\n')
	}

	// Incompressible PRNG payload -> must fall back to ARJ/M0.
	rng := rand.New(rand.NewSource(99))
	incompressible := make([]byte, 24*1024)
	rng.Read(incompressible)

	items := []arjTestItem{
		{path: "nested/\u4e2d\u6587_dir/", mode: fs.ModeDir | 0o755, modTime: mtime},
		{path: "nested/\u4e2d\u6587_dir/caf\u00e9_notes.txt", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("ARJ UTF-8 compressed content! "), 50)},
		{path: "large_multi.log", mode: 0o644, modTime: mtime, data: multiBlock.Bytes()},
		{path: "incompressible.bin", mode: 0o600, modTime: mtime, data: incompressible},
		{path: "rle_const_ptree.bin", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte{'M'}, 600)},
		{path: "single_byte.bin", mode: 0o644, modTime: mtime, data: []byte{'X'}},
		{path: "forced_store.txt", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("FORCE-M0-"), 100), forceStore: true},
	}

	for _, level := range []int{1, 5, 9} {
		var out bytes.Buffer
		aw, err := drv.Create(ctx, &out, vfs.WriteOptions{Level: level})
		if err != nil {
			t.Fatalf("Create(level=%d): %v", level, err)
		}
		if err := aw.SetComment("Method 1 archive"); err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             it.path,
				UncompressedSize: int64(len(it.data)),
				ModTime:          it.modTime,
				Mode:             it.mode,
				ForceStore:       it.forceStore,
			})
			if err != nil {
				t.Fatalf("CreateEntry(%s): %v", it.path, err)
			}
			for off := 0; off < len(it.data); {
				step := min(len(it.data)-off, 1499)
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
		verifyARJStructureAndCRCs(t, raw)

		probe := vfs.BuildProbeContext("bundle.arj", int64(len(raw)), bytes.NewReader(raw))
		if sc := drv.Probe(ctx, probe); sc != 100 {
			t.Fatalf("Probe score = %d, want 100", sc)
		}

		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "bundle.arj", Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("Open(level=%d): %v", level, err)
		}

		if ar.Comment() != "Method 1 archive" {
			_ = ar.Close()
			t.Fatalf("unexpected comment: %q", ar.Comment())
		}

		entries := ar.Entries()
		if len(entries) != len(items) {
			_ = ar.Close()
			t.Fatalf("entries = %d, want %d", len(entries), len(items))
		}
		for i, it := range items {
			e := entries[i]
			if e.Path != it.path {
				t.Fatalf("entry[%d].Path = %q, want %q", i, e.Path, it.path)
			}
			switch it.path {
			case "large_multi.log", "rle_const_ptree.bin", "nested/\u4e2d\u6587_dir/caf\u00e9_notes.txt":
				if e.Method != "ARJ/M1" {
					t.Fatalf("entry %q expected ARJ/M1, got %s", it.path, e.Method)
				}
				if e.CompressedSize >= e.UncompressedSize {
					t.Fatalf("entry %q expected comp < orig, got %d >= %d", it.path, e.CompressedSize, e.UncompressedSize)
				}
			case "incompressible.bin", "forced_store.txt", "single_byte.bin":
				if e.Method != "ARJ/M0" {
					t.Fatalf("entry %q expected ARJ/M0 fallback/store, got %s", it.path, e.Method)
				}
			}
		}

		sink := &arjTestSink{got: make(map[string][]byte, len(items))}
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
				t.Fatalf("round-trip mismatch for %q (got sha256=%x want sha256=%x)", it.path, sha256.Sum256(got), sha256.Sum256(it.data))
			}
		}
	}
}

func TestARJCommentOnlyAndRegistryRoundTrip(t *testing.T) {
	ctx := context.Background()

	// 0-entry comment-only ARJ archive.
	var commentOnly bytes.Buffer
	aw0, err := vfs.DefaultRegistry.Create(ctx, "empty.arj", &commentOnly, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatal(err)
	}
	if err := aw0.SetComment("Comment-only ARJ"); err != nil {
		t.Fatal(err)
	}
	if err := aw0.Close(); err != nil {
		t.Fatal(err)
	}
	raw0 := commentOnly.Bytes()
	verifyARJStructureAndCRCs(t, raw0)
	ar0, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(raw0), vfs.OpenOptions{Name: "empty.arj", Size: int64(len(raw0))})
	if err != nil {
		t.Fatalf("Open comment-only ARJ: %v", err)
	}
	if ar0.Comment() != "Comment-only ARJ" || len(ar0.Entries()) != 0 {
		_ = ar0.Close()
		t.Fatalf("unexpected comment-only ARJ: comment=%q entries=%d", ar0.Comment(), len(ar0.Entries()))
	}
	_ = ar0.Close()

	// Standard Registry round-trip with payload.
	var buf bytes.Buffer
	aw, err := vfs.DefaultRegistry.Create(ctx, "arj", &buf, vfs.WriteOptions{Level: 5})
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("ARJ Registry Roundtrip Payload!\n"), 90)
	wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "dir/data.bin",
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
	ar, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "test.arj", Size: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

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

type arjTestSink struct {
	got map[string][]byte
}

func (s *arjTestSink) ThreadSafe() bool { return false }

func (s *arjTestSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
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

func TestARJSkewedHuffmanLengths(t *testing.T) {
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
	verifyARJStructureAndCRCs(t, raw)

	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "skewed.arj", Size: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	if ar.Entries()[0].Method != "ARJ/M1" {
		t.Fatalf("expected ARJ/M1, got %s", ar.Entries()[0].Method)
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

func TestARJWriteBatchParityAndErrorHandling(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	mtime := time.Date(2026, 7, 4, 15, 0, 0, 0, time.UTC)
	fixedCreatedAt := time.Date(2026, 7, 4, 15, 0, 0, 0, time.UTC)

	rng := rand.New(rand.NewSource(27182))
	incomp := make([]byte, 16*1024)
	rng.Read(incomp)

	multi := bytes.Repeat([]byte("PACKVECTOR-ARJ-BATCH-PARITY-LINE-0123456789\n"), 5500)
	items := []arjTestItem{
		{path: "sub/", mode: fs.ModeDir | 0o755, modTime: mtime},
		{path: "sub/empty.bin", mode: 0o644, modTime: mtime, data: nil},
		{path: "sub/one.bin", mode: 0o644, modTime: mtime, data: []byte{'A'}},
		{path: "sub/multi.log", mode: 0o644, modTime: mtime, data: multi},
		{path: "sub/incomp.bin", mode: 0o600, modTime: mtime, data: incomp},
		{path: "sub/forced.txt", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte("STORE-"), 50), forceStore: true},
		{path: "sub/rle.bin", mode: 0o644, modTime: mtime, data: bytes.Repeat([]byte{'M'}, 1200)},
	}

	buildCreateEntry := func() []byte {
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: 5})
		if err != nil {
			t.Fatal(err)
		}
		aw.(*arjWriter).createdAt = fixedCreatedAt
		_ = aw.SetComment("Batch ARJ")
		for _, it := range items {
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             it.path,
				UncompressedSize: int64(len(it.data)),
				ModTime:          it.modTime,
				Mode:             it.mode,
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
		aw.(*arjWriter).createdAt = fixedCreatedAt
		_ = aw.SetComment("Batch ARJ")
		bw, ok := aw.(vfs.BatchArchiveWriter)
		if !ok {
			t.Fatal("expected arjWriter to implement vfs.BatchArchiveWriter")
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

	verifyARJStructureAndCRCs(t, batch4Raw)
	ar, err := drv.Open(ctx, bytes.NewReader(batch4Raw), vfs.OpenOptions{Name: "batch.arj", Size: int64(len(batch4Raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()
	if ar.Comment() != "Batch ARJ" {
		t.Fatalf("unexpected comment: %q", ar.Comment())
	}
	sink := &arjTestSink{got: make(map[string][]byte)}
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

func BenchmarkARJWriteBatch8MiB(b *testing.B) {
	ctx := context.Background()
	const numFiles = 16
	const fileSize = (8 << 20) / numFiles
	payload := bytes.Repeat([]byte("PackVector-ARJ-M1-Benchmark-Line-0123456789ABCDEF\n"), 12000)[:fileSize]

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
