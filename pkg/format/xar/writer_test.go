// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package xar

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type xarCaptureSink struct {
	files map[string][]byte
	seen  map[string]vfs.Entry
}

func (s *xarCaptureSink) ThreadSafe() bool { return false }

func (s *xarCaptureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	s.seen[e.Path] = *e
	if r == nil {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.files[e.Path] = b
	return nil
}

func TestXARWriterCapsAndValidation(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}

	caps, ok := drv.WriterCaps()
	if !ok {
		t.Fatal("expected xar WriterCaps writable=true")
	}
	if caps.FormatID != "xar" || caps.MinLevel != 0 || caps.MaxLevel != 9 || caps.DefaultLevel != 6 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected WriterCaps: %+v", caps)
	}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if _, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "nonexistent-codec"}); !errors.Is(err, vfs.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for unsupported codec, got %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := drv.Create(canceledCtx, io.Discard, vfs.WriteOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew1, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "a.txt", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "b.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected error on concurrent CreateEntry")
	}
	if err := ew1.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ew1.Write([]byte("late")); err == nil {
		t.Fatal("expected error writing to closed entry")
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("expected idempotent Close, got %v", err)
	}
	if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "c.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected error calling CreateEntry on closed writer")
	}
}

func TestXARWriteAndReadAllEncodings(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	modTime := time.Date(2026, 6, 15, 9, 30, 45, 0, time.UTC)

	largeText := bytes.Repeat([]byte("PackVector-XAR-Payload-Line-0123456789ABCDEF\n"), 2000)
	xmlName := "docs/caf\u00e9 & <tag>-\u4e2d\u6587.txt"

	codecs := []struct {
		codecID    string
		wantMethod string
	}{
		{codecID: "", wantMethod: "XAR/Zlib"},
		{codecID: "zlib", wantMethod: "XAR/Zlib"},
		{codecID: "xz", wantMethod: "XAR/XZ"},
		{codecID: "bzip2", wantMethod: "XAR/Bzip2"},
		{codecID: "store", wantMethod: "XAR/Store"},
	}

	for _, tc := range codecs {
		name := tc.codecID
		if name == "" {
			name = "default_zlib"
		}
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			aw, err := drv.Create(ctx, &out, vfs.WriteOptions{
				CodecID: tc.codecID,
				Level:   5,
			})
			if err != nil {
				t.Fatalf("Create(%q): %v", tc.codecID, err)
			}
			_ = aw.SetComment("ignored")

			// Explicit directory with custom permissions & timestamp.
			dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "bin",
				Mode:    fs.ModeDir | 0o750,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = dw.Close()

			// Executable regular file.
			binData := []byte("#!/bin/sh\necho packvector\n")
			wBin, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "bin/run.sh",
				Mode:    0o755,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wBin.Write(binData); err != nil {
				t.Fatal(err)
			}
			if err := wBin.Close(); err != nil {
				t.Fatal(err)
			}

			// Symlink with XML-sensitive characters.
			wSym, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:       "bin/current",
				Mode:       fs.ModeSymlink | 0o777,
				LinkTarget: "run.sh",
				ModTime:    modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = wSym.Close()

			// Large compressible regular file inside implicit nested directories.
			wLarge, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "nested/deep/data.log",
				Mode:    0o640,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wLarge.Write(largeText); err != nil {
				t.Fatal(err)
			}
			if err := wLarge.Close(); err != nil {
				t.Fatal(err)
			}

			// Empty 0-byte file with custom permissions.
			wEmpty, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "empty.cfg",
				Mode:    0o600,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := wEmpty.Close(); err != nil {
				t.Fatal(err)
			}

			// Unicode & XML-escaped filename.
			uniBody := []byte("unicode-xml-escaped-payload")
			wUni, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    xmlName,
				Mode:    0o644,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wUni.Write(uniBody); err != nil {
				t.Fatal(err)
			}
			if err := wUni.Close(); err != nil {
				t.Fatal(err)
			}

			// ForceStore entry regardless of archive codec.
			forcedBody := []byte("always-stored-payload")
			wForced, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:       "forced.bin",
				Mode:       0o444,
				ModTime:    modTime,
				ForceStore: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wForced.Write(forcedBody); err != nil {
				t.Fatal(err)
			}
			if err := wForced.Close(); err != nil {
				t.Fatal(err)
			}

			if err := aw.Close(); err != nil {
				t.Fatalf("Close archive: %v", err)
			}

			raw := out.Bytes()
			r := bytes.NewReader(raw)
			if sc := drv.Probe(ctx, vfs.BuildProbeContext("bundle.xar", int64(len(raw)), r)); sc != 100 {
				t.Fatalf("expected Probe score 100, got %d", sc)
			}

			ar, err := vfs.DefaultRegistry.Open(ctx, r, vfs.OpenOptions{Name: "bundle.xar", Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Open XAR: %v", err)
			}
			defer ar.Close()

			sink := &xarCaptureSink{
				files: make(map[string][]byte),
				seen:  make(map[string]vfs.Entry),
			}
			if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
				t.Fatalf("ExtractBatch: %v", err)
			}

			if e, ok := sink.seen["bin/"]; !ok || !e.IsDir() || e.Mode.Perm() != 0o750 {
				t.Fatalf("unexpected bin/ dir entry: ok=%v entry=%+v", ok, e)
			}
			if e, ok := sink.seen["bin/current"]; !ok || !e.IsSymlink() || e.LinkTarget != "run.sh" || e.Mode.Perm() != 0o777 {
				t.Fatalf("unexpected symlink entry: ok=%v entry=%+v", ok, e)
			}
			if e, ok := sink.seen["nested/deep/"]; !ok || !e.IsDir() {
				t.Fatalf("missing implicit nested/deep/ dir: ok=%v entry=%+v", ok, e)
			}

			wantFiles := map[string]struct {
				body   []byte
				perm   fs.FileMode
				method string
			}{
				"bin/run.sh":           {body: binData, perm: 0o755, method: tc.wantMethod},
				"nested/deep/data.log": {body: largeText, perm: 0o640, method: tc.wantMethod},
				"empty.cfg":            {body: nil, perm: 0o600, method: "XAR/Store"},
				xmlName:                {body: uniBody, perm: 0o644, method: tc.wantMethod},
				"forced.bin":           {body: forcedBody, perm: 0o444, method: "XAR/Store"},
			}
			for p, want := range wantFiles {
				e, ok := sink.seen[p]
				if !ok {
					t.Fatalf("missing entry %q", p)
				}
				if e.Mode.Perm() != want.perm {
					t.Fatalf("%s perm = %04o, want %04o", p, e.Mode.Perm(), want.perm)
				}
				if !e.ModTime.Equal(modTime) {
					t.Fatalf("%s mtime = %v, want %v", p, e.ModTime, modTime)
				}
				if e.Method != want.method {
					t.Fatalf("%s method = %q, want %q", p, e.Method, want.method)
				}
				if !bytes.Equal(sink.files[p], want.body) {
					t.Fatalf("%s payload mismatch: got %dB want %dB", p, len(sink.files[p]), len(want.body))
				}
			}
		})
	}
}

func TestXARBinaryHeaderTOCDigestAndFileChecksums(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zlib", Level: 6})
	if err != nil {
		t.Fatal(err)
	}

	payloadA := bytes.Repeat([]byte("checksum-verification-payload-A\n"), 200)
	payloadB := []byte("small-payload-B")

	for _, item := range []struct {
		name string
		data []byte
	}{
		{"alpha.txt", payloadA},
		{"sub/beta.bin", payloadB},
	} {
		ew, cErr := aw.CreateEntry(ctx, vfs.EntryHeader{Path: item.name, Mode: 0o644})
		if cErr != nil {
			t.Fatal(cErr)
		}
		if _, wErr := ew.Write(item.data); wErr != nil {
			t.Fatal(wErr)
		}
		if clErr := ew.Close(); clErr != nil {
			t.Fatal(clErr)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	if len(raw) < xarHeaderMinLen+xarTOCDigestLen {
		t.Fatalf("XAR too short: %d bytes", len(raw))
	}
	if string(raw[0:4]) != "xar!" {
		t.Fatalf("bad magic: %q", raw[0:4])
	}
	hdrSize := binary.BigEndian.Uint16(raw[4:6])
	ver := binary.BigEndian.Uint16(raw[6:8])
	tocCompLen := binary.BigEndian.Uint64(raw[8:16])
	tocUncompLen := binary.BigEndian.Uint64(raw[16:24])
	cksumAlg := binary.BigEndian.Uint32(raw[24:28])
	if hdrSize != 28 || ver != 1 || cksumAlg != 1 {
		t.Fatalf("unexpected header fields: hdrSize=%d ver=%d alg=%d", hdrSize, ver, cksumAlg)
	}

	tocComp := raw[hdrSize : uint64(hdrSize)+tocCompLen]
	heapStart := uint64(hdrSize) + tocCompLen
	wantTOCDigest := sha1.Sum(tocComp)
	gotTOCDigest := raw[heapStart : heapStart+xarTOCDigestLen]
	if !bytes.Equal(gotTOCDigest, wantTOCDigest[:]) {
		t.Fatalf("TOC SHA-1 digest mismatch: got %x want %x", gotTOCDigest, wantTOCDigest)
	}

	zr, err := zlib.NewReader(bytes.NewReader(tocComp))
	if err != nil {
		t.Fatal(err)
	}
	tocXML, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatal(err)
	}
	if uint64(len(tocXML)) != tocUncompLen {
		t.Fatalf("tocUncompLen=%d, actual=%d", tocUncompLen, len(tocXML))
	}

	type fullChecksum struct {
		Style string `xml:"style,attr"`
		Value string `xml:",chardata"`
	}
	type fullTOCChecksum struct {
		Style  string `xml:"style,attr"`
		Offset int64  `xml:"offset"`
		Size   int64  `xml:"size"`
	}
	type fullData struct {
		Length    int64        `xml:"length"`
		Offset    int64        `xml:"offset"`
		Size      int64        `xml:"size"`
		Extracted fullChecksum `xml:"extracted-checksum"`
		Archived  fullChecksum `xml:"archived-checksum"`
	}
	type fullFile struct {
		Name     string     `xml:"name"`
		Type     string     `xml:"type"`
		Data     *fullData  `xml:"data"`
		Children []fullFile `xml:"file"`
	}
	type fullXAR struct {
		TOC struct {
			Checksum fullTOCChecksum `xml:"checksum"`
			Files    []fullFile      `xml:"file"`
		} `xml:"toc"`
	}

	var parsed fullXAR
	if err := xml.Unmarshal(tocXML, &parsed); err != nil {
		t.Fatalf("xml.Unmarshal TOC: %v\n%s", err, string(tocXML))
	}
	if parsed.TOC.Checksum.Style != "sha1" || parsed.TOC.Checksum.Offset != 0 || parsed.TOC.Checksum.Size != 20 {
		t.Fatalf("unexpected TOC checksum tag: %+v", parsed.TOC.Checksum)
	}

	origByName := map[string][]byte{
		"alpha.txt": payloadA,
		"beta.bin":  payloadB,
	}
	var verifyFile func(f fullFile)
	verifyFile = func(f fullFile) {
		if f.Type == "file" && f.Data != nil {
			wantOrig := origByName[f.Name]
			extSum := sha1.Sum(wantOrig)
			if f.Data.Extracted.Style != "sha1" || f.Data.Extracted.Value != hex.EncodeToString(extSum[:]) {
				t.Fatalf("%s extracted-checksum mismatch: got %+v want %x", f.Name, f.Data.Extracted, extSum)
			}
			slice := raw[heapStart+uint64(f.Data.Offset) : heapStart+uint64(f.Data.Offset)+uint64(f.Data.Length)]
			arcSum := sha1.Sum(slice)
			if f.Data.Archived.Style != "sha1" || f.Data.Archived.Value != hex.EncodeToString(arcSum[:]) {
				t.Fatalf("%s archived-checksum mismatch: got %+v want %x", f.Name, f.Data.Archived, arcSum)
			}
		}
		for _, ch := range f.Children {
			verifyFile(ch)
		}
	}
	for _, f := range parsed.TOC.Files {
		verifyFile(f)
	}
}

type failAfterNWriter struct {
	limit int
	wrote int
}

func (f *failAfterNWriter) Write(p []byte) (int, error) {
	if f.wrote+len(p) > f.limit {
		return 0, errors.New("injected write error")
	}
	f.wrote += len(p)
	return len(p), nil
}

func TestXARHybridSpoolOver16MiBAndGuaranteedCleanup(t *testing.T) {
	ctx := context.Background()
	spoolDir := t.TempDir()
	t.Setenv("TMPDIR", spoolDir)
	t.Setenv("TMP", spoolDir)
	t.Setenv("TEMP", spoolDir)

	// Write 17.5 MiB with store encoding to cross the 16 MiB hybrid spool threshold.
	const payloadLen = (17 << 20) + (512 << 10)
	payload := make([]byte, payloadLen)
	for i := range payload {
		payload[i] = byte((i * 131) ^ (i >> 8))
	}
	wantSHA := sha1.Sum(payload)

	tmpArc := filepath.Join(t.TempDir(), "large.xar")
	outFile, err := os.Create(tmpArc)
	if err != nil {
		t.Fatal(err)
	}
	defer outFile.Close()

	aw, err := (Driver{}).Create(ctx, outFile, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		_ = outFile.Close()
		t.Fatal(err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "big.bin",
		UncompressedSize: payloadLen,
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify spill file actually exists in spoolDir while spooled (> 16 MiB) prior to Close().
	entriesDuring, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	foundSpool := false
	for _, de := range entriesDuring {
		if strings.HasPrefix(de.Name(), "packvector-xar-") {
			foundSpool = true
		}
	}
	if !foundSpool {
		t.Fatal("expected >16 MiB payload to spill into a temporary spool file in TMPDIR")
	}

	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := outFile.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify zero spool files remain after Close().
	entriesAfter, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entriesAfter) != 0 {
		t.Fatalf("expected spool cleanup after Close, found leftover files: %+v", entriesAfter)
	}

	// Re-open large archive and verify content hash.
	rf, err := os.Open(tmpArc)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	st, _ := rf.Stat()
	ar, err := (Driver{}).Open(ctx, rf, vfs.OpenOptions{Name: "large.xar", Size: st.Size()})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	h := sha1.New()
	n, err := io.Copy(h, rc)
	_ = rc.Close()
	if err != nil || n != payloadLen {
		t.Fatalf("read big.bin: n=%d err=%v", n, err)
	}
	if !bytes.Equal(h.Sum(nil), wantSHA[:]) {
		t.Fatalf("big.bin SHA-1 mismatch")
	}

	// Also verify guaranteed cleanup when Close() fails writing output after spilling.
	awFail, err := (Driver{}).Create(ctx, &failAfterNWriter{limit: 100}, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatal(err)
	}
	ewFail, err := awFail.CreateEntry(ctx, vfs.EntryHeader{Path: "fail.bin", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ewFail.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := ewFail.Close(); err != nil {
		t.Fatal(err)
	}
	if err := awFail.Close(); err == nil {
		t.Fatal("expected Close error on failing output writer")
	}
	entriesAfterErr, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entriesAfterErr) != 0 {
		t.Fatalf("expected spool cleanup even after Close error, found leftover files: %+v", entriesAfterErr)
	}
}

func TestXARWriteBatchConcurrentVsSequentialAndChecksums(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	fixedNow := time.Date(2026, 7, 1, 8, 30, 0, 0, time.UTC)

	largeA := bytes.Repeat([]byte("PackVector-XAR-Batch-Payload-Alpha-0123456789\n"), 5000)
	largeB := bytes.Repeat([]byte("PackVector-XAR-Batch-Payload-Beta-ABCDEF\n"), 3000)
	xmlSpecial := []byte("xml & special <data> payload")

	type itemSpec struct {
		hdr  vfs.EntryHeader
		body []byte
	}
	specs := []itemSpec{
		{hdr: vfs.EntryHeader{Path: "bin", Mode: fs.ModeDir | 0o750, ModTime: fixedNow}},
		{hdr: vfs.EntryHeader{Path: "bin/tool", Mode: 0o755, ModTime: fixedNow}, body: largeA},
		{hdr: vfs.EntryHeader{Path: "bin/link", Mode: fs.ModeSymlink | 0o777, LinkTarget: "tool", ModTime: fixedNow}},
		{hdr: vfs.EntryHeader{Path: "docs/caf\u00e9 & <note>.txt", Mode: 0o644, ModTime: fixedNow}, body: xmlSpecial},
		{hdr: vfs.EntryHeader{Path: "nested/sub/empty.dat", Mode: 0o600, ModTime: fixedNow}, body: []byte{}},
		{hdr: vfs.EntryHeader{Path: "nested/sub/nil_open.dat", Mode: 0o644, ModTime: fixedNow}},
		{hdr: vfs.EntryHeader{Path: "nested/sub/raw.bin", Mode: 0o444, ModTime: fixedNow, ForceStore: true}, body: largeB},
		{hdr: vfs.EntryHeader{Path: "logs/app.log", Mode: 0o644, ModTime: fixedNow}, body: largeB},
	}

	buildViaCreateEntry := func(t *testing.T, codecID string) []byte {
		t.Helper()
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{CodecID: codecID, Level: 5, Concurrency: 1})
		if err != nil {
			t.Fatal(err)
		}
		aw.(*xarWriter).now = fixedNow
		for _, sp := range specs {
			ew, err := aw.CreateEntry(ctx, sp.hdr)
			if err != nil {
				t.Fatal(err)
			}
			if len(sp.body) > 0 {
				if _, err := ew.Write(sp.body); err != nil {
					t.Fatal(err)
				}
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

	buildViaBatch := func(t *testing.T, codecID string, workers int) []byte {
		t.Helper()
		var buf bytes.Buffer
		aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{CodecID: codecID, Level: 5, Concurrency: workers})
		if err != nil {
			t.Fatal(err)
		}
		bw, ok := aw.(vfs.BatchArchiveWriter)
		if !ok {
			t.Fatalf("expected xarWriter to implement vfs.BatchArchiveWriter")
		}
		aw.(*xarWriter).now = fixedNow

		ch := make(chan vfs.BatchItem, len(specs))
		var wantRaw int64
		for _, sp := range specs {
			sc := sp
			wantRaw += int64(len(sc.body))
			var openFn func(context.Context) (io.ReadCloser, error)
			if !sc.hdr.Mode.IsDir() && sc.hdr.Mode&fs.ModeSymlink == 0 && sc.body != nil {
				openFn = func(context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(sc.body)), nil
				}
			}
			hdr := sc.hdr
			hdr.UncompressedSize = int64(len(sc.body))
			ch <- vfs.BatchItem{Header: hdr, Open: openFn}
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
		if seenItems != len(specs) {
			t.Fatalf("onBytes called %d times, want %d", seenItems, len(specs))
		}
		if seenRaw != wantRaw {
			t.Fatalf("onBytes rawDelta=%d, want %d", seenRaw, wantRaw)
		}
		return buf.Bytes()
	}

	for _, codecID := range []string{"zlib", "xz", "bzip2", "store"} {
		t.Run(codecID, func(t *testing.T) {
			seqCreate := buildViaCreateEntry(t, codecID)
			seqBatch := buildViaBatch(t, codecID, 1)
			parBatch := buildViaBatch(t, codecID, 4)

			if !bytes.Equal(seqCreate, seqBatch) {
				t.Fatalf("%s: CreateEntry (%dB) != WriteBatch(c=1) (%dB)", codecID, len(seqCreate), len(seqBatch))
			}
			if !bytes.Equal(seqCreate, parBatch) {
				t.Fatalf("%s: CreateEntry (%dB) != WriteBatch(c=4) (%dB)", codecID, len(seqCreate), len(parBatch))
			}

			// Verify round-trip extraction and dual SHA-1 checksums from parallel archive.
			ar, err := drv.Open(ctx, bytes.NewReader(parBatch), vfs.OpenOptions{Name: "batch.xar", Size: int64(len(parBatch))})
			if err != nil {
				t.Fatal(err)
			}
			defer ar.Close()

			sink := &xarCaptureSink{
				files: make(map[string][]byte),
				seen:  make(map[string]vfs.Entry),
			}
			if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
				t.Fatal(err)
			}
			for _, sp := range specs {
				if sp.hdr.Mode.IsDir() || sp.hdr.Mode&fs.ModeSymlink != 0 {
					continue
				}
				if !bytes.Equal(sink.files[sp.hdr.Path], sp.body) {
					t.Fatalf("%s payload mismatch for %s", codecID, sp.hdr.Path)
				}
			}
		})
	}
}

func TestXARWriteBatchSpoolLeakPreventionOnErrorAndCancel(t *testing.T) {
	ctx := context.Background()
	spoolDir := t.TempDir()
	t.Setenv("TMPDIR", spoolDir)
	t.Setenv("TMP", spoolDir)
	t.Setenv("TEMP", spoolDir)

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

	// Build two 9.5 MiB incompressible payloads so worker xarBatchSpool (> 8 MiB)
	// AND xw.spool (> 16 MiB) both spill to temp files in TMPDIR.
	const itemLen = (9 << 20) + (512 << 10)
	bigPayload := make([]byte, itemLen)
	for i := range bigPayload {
		bigPayload[i] = byte((i * 197) ^ (i >> 9))
	}

	// 1. Success path with multi-worker >8 MiB batch spill + >16 MiB archive spill.
	var out bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{CodecID: "store", Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	bw := aw.(vfs.BatchArchiveWriter)
	ch := make(chan vfs.BatchItem, 2)
	for i := range 2 {
		name := fmt.Sprintf("part_%d.bin", i)
		ch <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: name, Mode: 0o644, UncompressedSize: itemLen},
			Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(bigPayload)), nil },
		}
	}
	close(ch)
	if err := bw.WriteBatch(ctx, ch, nil); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoTempLeaks("after >16 MiB WriteBatch success")

	ar, err := (Driver{}).Open(ctx, bytes.NewReader(out.Bytes()), vfs.OpenOptions{Name: "bigbatch.xar", Size: int64(out.Len())})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ar.Entries() {
		rc, oErr := ar.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatal(oErr)
		}
		got, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil || !bytes.Equal(got, bigPayload) {
			t.Fatalf("entry %s round-trip mismatch: err=%v len=%d", e.Path, rErr, len(got))
		}
	}
	_ = ar.Close()

	// 2. Error mid-batch after worker spill & archive spill -> zero temp file leaks.
	awErr, err := (Driver{}).Create(ctx, &failAfterNWriter{limit: 64}, vfs.WriteOptions{CodecID: "store", Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	bwErr := awErr.(vfs.BatchArchiveWriter)
	chErr := make(chan vfs.BatchItem, 4)
	for i := range 3 {
		name := fmt.Sprintf("ok_%d.bin", i)
		chErr <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: name, Mode: 0o644, UncompressedSize: itemLen},
			Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(bigPayload)), nil },
		}
	}
	chErr <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "boom.bin", Mode: 0o644, UncompressedSize: 64},
		Open:   func(context.Context) (io.ReadCloser, error) { return nil, errors.New("injected batch open error") },
	}
	close(chErr)
	if err := bwErr.WriteBatch(ctx, chErr, nil); err == nil {
		t.Fatal("expected WriteBatch error")
	}
	_ = awErr.Close()
	assertNoTempLeaks("after WriteBatch error")

	// 3. Context cancellation mid-batch while large payloads are spilling -> zero temp file leaks.
	cCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	awCan, err := (Driver{}).Create(cCtx, io.Discard, vfs.WriteOptions{CodecID: "store", Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	bwCan := awCan.(vfs.BatchArchiveWriter)
	chCan := make(chan vfs.BatchItem, 4)
	for i := range 4 {
		idx := i
		chCan <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: fmt.Sprintf("c_%d.bin", idx), Mode: 0o644, UncompressedSize: itemLen},
			Open: func(context.Context) (io.ReadCloser, error) {
				if idx == 2 {
					cancel()
				}
				return io.NopCloser(bytes.NewReader(bigPayload)), nil
			},
		}
	}
	close(chCan)
	_ = bwCan.WriteBatch(cCtx, chCan, nil)
	_ = awCan.Close()
	assertNoTempLeaks("after WriteBatch cancel")
}

func BenchmarkXARWriteBatchParallel(b *testing.B) {
	ctx := context.Background()
	drv := Driver{}
	payload := bytes.Repeat([]byte("PackVector-XAR-Benchmark-Data-Line-0123456789ABCDEF\n"), 10000)
	const numFiles = 16

	for _, conc := range []int{1, 4} {
		b.Run(fmt.Sprintf("zlib_c%d", conc), func(b *testing.B) {
			b.SetBytes(int64(len(payload) * numFiles))
			b.ResetTimer()
			for range b.N {
				aw, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{
					CodecID:     "zlib",
					Level:       5,
					Concurrency: conc,
				})
				if err != nil {
					b.Fatal(err)
				}
				bw := aw.(vfs.BatchArchiveWriter)
				ch := make(chan vfs.BatchItem, numFiles)
				for i := range numFiles {
					name := fmt.Sprintf("dir/file_%02d.txt", i)
					ch <- vfs.BatchItem{
						Header: vfs.EntryHeader{Path: name, Mode: 0o644, UncompressedSize: int64(len(payload))},
						Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(payload)), nil },
					}
				}
				close(ch)
				if err := bw.WriteBatch(ctx, ch, nil); err != nil {
					b.Fatal(err)
				}
				if err := aw.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
