// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cpio

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"testing"
	"time"

	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildODCRecord(name string, mode uint32, payload []byte) []byte {
	nameBytes := append([]byte(name), 0)
	hdr := fmt.Sprintf("%s%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o",
		odcMagic,
		1,
		1,
		mode,
		1000,
		1000,
		1,
		0,
		1700000000,
		len(nameBytes),
		len(payload),
	)
	var buf bytes.Buffer
	buf.WriteString(hdr)
	buf.Write(nameBytes)
	buf.Write(payload)
	return buf.Bytes()
}

func TestCPIOODCMacOSPkgPayloadProbeAndOpen(t *testing.T) {
	ctx := context.Background()

	var odcRaw bytes.Buffer
	odcRaw.Write(buildODCRecord("./Applications", 0o040755, nil))
	odcRaw.Write(buildODCRecord("./Applications/App.txt", 0o100644, []byte("macOS pkg odc payload content!")))
	odcRaw.Write(buildODCRecord("./Applications/Link", 0o120777, []byte("App.txt")))
	odcRaw.Write(buildODCRecord(trailerName, 0, nil))

	// 1. Uncompressed odc random-access test.
	rawBytes := odcRaw.Bytes()
	r := bytes.NewReader(rawBytes)
	probe := vfs.BuildProbeContext("Payload", int64(len(rawBytes)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected odc magic probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "Payload", Size: int64(len(rawBytes))})
	if err != nil {
		t.Fatalf("Open odc CPIO: %v", err)
	}
	defer ar.Close()

	if ar.Caps().Topology != vfs.TopologyRandomAccess {
		t.Fatalf("expected TopologyRandomAccess for uncompressed CPIO, got %v", ar.Caps().Topology)
	}
	entries := ar.Entries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if entries[1].Path != "Applications/App.txt" || entries[2].LinkTarget != "App.txt" || !entries[2].IsSymlink() {
		t.Fatalf("unexpected odc entries: %+v", entries)
	}
	rc, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "macOS pkg odc payload content!" {
		t.Fatalf("odc content mismatch: %q", string(got))
	}

	// 2. Gzip-compressed extensionless "Payload" probed by stream peek (96 > rawstream 70).
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(rawBytes)
	_ = gw.Close()

	gzBytes := gzBuf.Bytes()
	gzReader := bytes.NewReader(gzBytes)
	gzProbe := vfs.BuildProbeContext("Payload", int64(len(gzBytes)), gzReader)
	if sc := (Driver{}).Probe(ctx, gzProbe); sc != 96 {
		t.Fatalf("expected compressed Payload stream-peek probe score 96, got %d", sc)
	}

	arGz, err := (Driver{}).Open(ctx, gzReader, vfs.OpenOptions{Name: "Payload", Size: int64(len(gzBytes))})
	if err != nil {
		t.Fatalf("Open compressed Payload: %v", err)
	}
	defer arGz.Close()
	rc2, err := arGz.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatalf("OpenEntry compressed: %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "macOS pkg odc payload content!" {
		t.Fatalf("compressed odc content mismatch: %q", string(got2))
	}
}

func TestCPIOConcatenatedInitramfsAndCompoundExtensions(t *testing.T) {
	ctx := context.Background()

	var part1 bytes.Buffer
	w1, err := (Driver{}).Create(ctx, &part1, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew1, _ := w1.CreateEntry(ctx, vfs.EntryHeader{Path: "kernel/x86/microcode/GenuineIntel.bin", Mode: 0o644})
	_, _ = ew1.Write([]byte("INTEL-UCODE-BLOB"))
	_ = ew1.Close()
	_ = w1.Close()

	var part2 bytes.Buffer
	w2, err := (Driver{}).Create(ctx, &part2, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew2, _ := w2.CreateEntry(ctx, vfs.EntryHeader{Path: "init", Mode: 0o755})
	_, _ = ew2.Write([]byte("#!/bin/sh\nexec /sbin/init\n"))
	_ = ew2.Close()
	ew3, _ := w2.CreateEntry(ctx, vfs.EntryHeader{Path: "bin/sh", Mode: fs.ModeSymlink | 0o777, LinkTarget: "busybox"})
	_ = ew3.Close()
	_ = w2.Close()

	// Concatenate part1 + 512-byte NUL alignment padding + part2 + trailing NUL padding.
	var initramfs bytes.Buffer
	initramfs.Write(part1.Bytes())
	if rem := initramfs.Len() % 512; rem != 0 {
		initramfs.Write(make([]byte, 512-rem))
	}
	initramfs.Write(part2.Bytes())
	initramfs.Write(make([]byte, 128))

	raw := initramfs.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "initrd.cpio",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open concatenated initramfs: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries across concatenated CPIO segments, got %d: %+v", len(entries), entries)
	}
	rcInit, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatalf("OpenEntry init: %v", err)
	}
	gotInit, _ := io.ReadAll(rcInit)
	_ = rcInit.Close()
	if string(gotInit) != "#!/bin/sh\nexec /sbin/init\n" {
		t.Fatalf("init content mismatch: %q", string(gotInit))
	}

	// Verify RPM-style compound extensions (.cpio.zstd, .cpio.gzip, .cpio.bzip2, .cpio.lzma, .cpio.pbzx).
	for _, name := range []string{"payload.cpio.zstd", "payload.cpio.gzip", "payload.cpio.bzip2", "payload.cpio.lzma", "payload.cpio.pbzx"} {
		if sc := (Driver{}).Probe(ctx, vfs.ProbeContext{Name: name}); sc < 90 {
			t.Fatalf("expected high probe score for %s, got %d", name, sc)
		}
	}
}

type cpioBufferedCaptureSink struct {
	got map[string][]byte
}

func (s *cpioBufferedCaptureSink) ThreadSafe() bool { return true }
func (s *cpioBufferedCaptureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	if r == nil {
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
func (s *cpioBufferedCaptureSink) ConsumeBufferedEntry(_ context.Context, e *vfs.Entry, payload []byte) error {
	s.got[e.Path] = append([]byte(nil), payload...)
	return nil
}

func TestCPIOWriteBatchDeterministicParityAndErrorCancel(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	mtime := time.Unix(1700000123, 0)

	specs := []struct {
		hdr  vfs.EntryHeader
		body []byte
	}{
		{vfs.EntryHeader{Path: "dir", Mode: fs.ModeDir | 0o755, UID: 1, GID: 2, ModTime: mtime}, nil},
		{vfs.EntryHeader{Path: "dir/empty.txt", Mode: 0o644, UID: 10, GID: 20, ModTime: mtime}, nil},
		{vfs.EntryHeader{Path: "dir/hello.txt", Mode: 0o644, UID: 100, GID: 200, ModTime: mtime}, []byte("hello cpio world!")},
		{vfs.EntryHeader{Path: "dir/odd_len_bin", Mode: 0o755, ModTime: mtime}, []byte("12345")},
		{vfs.EntryHeader{Path: "dir/symlink", Mode: fs.ModeSymlink | 0o777, LinkTarget: "hello.txt", ModTime: mtime}, nil},
	}

	var wantBuf bytes.Buffer
	seqW, err := drv.Create(ctx, &wantBuf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var wantRaw int64
	for _, sp := range specs {
		ew, err := seqW.CreateEntry(ctx, sp.hdr)
		if err != nil {
			t.Fatal(err)
		}
		if len(sp.body) > 0 {
			if _, err := ew.Write(sp.body); err != nil {
				t.Fatal(err)
			}
			wantRaw += int64(len(sp.body))
		}
		if err := ew.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := seqW.Close(); err != nil {
		t.Fatal(err)
	}

	for _, conc := range []int{1, 4} {
		var gotBuf bytes.Buffer
		aw, err := drv.Create(ctx, &gotBuf, vfs.WriteOptions{Concurrency: conc})
		if err != nil {
			t.Fatal(err)
		}
		bw, ok := aw.(vfs.BatchArchiveWriter)
		if !ok {
			t.Fatalf("expected cpio writer to implement vfs.BatchArchiveWriter")
		}
		ch := make(chan vfs.BatchItem, len(specs))
		for _, sp := range specs {
			body := sp.body
			hdr := sp.hdr
			ch <- vfs.BatchItem{
				Header: hdr,
				Open: func(_ context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(body)), nil
				},
			}
		}
		close(ch)
		var gotRaw int64
		if err := bw.WriteBatch(ctx, ch, func(rawDelta, _ int64) { gotRaw += rawDelta }); err != nil {
			t.Fatalf("WriteBatch(conc=%d): %v", conc, err)
		}
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
		if gotRaw != wantRaw {
			t.Fatalf("conc=%d rawDelta mismatch: got %d want %d", conc, gotRaw, wantRaw)
		}
		if !bytes.Equal(gotBuf.Bytes(), wantBuf.Bytes()) {
			t.Fatalf("conc=%d WriteBatch mismatch vs CreateEntry", conc)
		}
	}

	// Verify ExtractBatch buffered fast path on raw and zstd-compressed CPIO.
	for _, tc := range []struct {
		name    string
		codecID string
	}{
		{"test.cpio", ""},
		{"test.cpio.zst", "zstd"},
	} {
		var zBuf bytes.Buffer
		zw, err := drv.Create(ctx, &zBuf, vfs.WriteOptions{CodecID: tc.codecID, Level: 1, Concurrency: 2})
		if err != nil {
			t.Fatal(err)
		}
		zbw := zw.(vfs.BatchArchiveWriter)
		ch := make(chan vfs.BatchItem, len(specs))
		for _, sp := range specs {
			body := sp.body
			ch <- vfs.BatchItem{
				Header: sp.hdr,
				Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
			}
		}
		close(ch)
		if err := zbw.WriteBatch(ctx, ch, nil); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		raw := zBuf.Bytes()
		rd, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: tc.name, Size: int64(len(raw))})
		if err != nil {
			t.Fatal(err)
		}
		sink := &cpioBufferedCaptureSink{got: make(map[string][]byte)}
		if err := rd.ExtractBatch(ctx, nil, sink); err != nil {
			t.Fatal(err)
		}
		_ = rd.Close()
		if !bytes.Equal(sink.got["dir/hello.txt"], []byte("hello cpio world!")) || !bytes.Equal(sink.got["dir/odd_len_bin"], []byte("12345")) {
			t.Fatalf("%s buffered extract mismatch: %+v", tc.name, sink.got)
		}
	}

	// Open error propagation.
	sentinelErr := errors.New("cpio open failure")
	var errOut bytes.Buffer
	awErr, _ := drv.Create(ctx, &errOut, vfs.WriteOptions{Concurrency: 4})
	bwErr := awErr.(vfs.BatchArchiveWriter)
	errCh := make(chan vfs.BatchItem, 1)
	errCh <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "fail.bin", Mode: 0o644, ModTime: mtime},
		Open:   func(context.Context) (io.ReadCloser, error) { return nil, sentinelErr },
	}
	close(errCh)
	if err := bwErr.WriteBatch(ctx, errCh, nil); !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinel open error, got %v", err)
	}
	_ = awErr.Close()

	// Context cancellation.
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	var cancelOut bytes.Buffer
	awCancel, _ := drv.Create(ctx, &cancelOut, vfs.WriteOptions{Concurrency: 4})
	bwCancel := awCancel.(vfs.BatchArchiveWriter)
	cCh := make(chan vfs.BatchItem, 1)
	if err := bwCancel.WriteBatch(cCtx, cCh, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	_ = awCancel.Close()
}

func TestCPIOSpoolDiskSpillAndCleanup(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)
	t.Setenv("TMP", tempDir)
	t.Setenv("TEMP", tempDir)

	ctx := context.Background()
	drv := Driver{}
	const payloadSize = 17 << 20
	payload := bytes.Repeat([]byte{0x12, 0x34, 0x56, 0x78}, payloadSize/4)
	mtime := time.Unix(1700000456, 0)

	var out bytes.Buffer
	aw, err := drv.Create(ctx, &out, vfs.WriteOptions{Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	bw := aw.(vfs.BatchArchiveWriter)
	ch := make(chan vfs.BatchItem, 2)
	ch <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "big_spilled_cpio.bin", Mode: 0o644, ModTime: mtime},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(payload)), nil },
	}
	ch <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "small.txt", Mode: 0o644, ModTime: mtime},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte("ok"))), nil },
	}
	close(ch)
	if err := bw.WriteBatch(ctx, ch, nil); err != nil {
		t.Fatalf("WriteBatch >16MiB spill: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}

	leftovers, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected all spilled temp files cleaned up, found %d", len(leftovers))
	}

	raw := out.Bytes()
	r, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "spill.cpio", Size: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(r.Entries()) != 2 || r.Entries()[0].UncompressedSize != payloadSize {
		t.Fatalf("unexpected entries after >16MiB spill: %+v", r.Entries())
	}
	rc, err := r.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("spilled cpio payload mismatch: err=%v len=%d", err, len(got))
	}
}
