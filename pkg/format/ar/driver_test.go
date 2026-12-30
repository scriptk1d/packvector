// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type captureSink struct {
	got map[string][]byte
}

func (s *captureSink) ThreadSafe() bool { return true }
func (s *captureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.got[e.Path] = b
	return nil
}

type bufferedCaptureSink struct {
	got map[string][]byte
}

func (s *bufferedCaptureSink) ThreadSafe() bool { return true }
func (s *bufferedCaptureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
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
func (s *bufferedCaptureSink) ConsumeBufferedEntry(_ context.Context, e *vfs.Entry, payload []byte) error {
	s.got[e.Path] = append([]byte(nil), payload...)
	return nil
}

func TestArRoundTripLongNamesAndDebDeferral(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if caps, ok := drv.WriterCaps(); !ok || caps.FormatID != "ar" {
		t.Fatalf("unexpected WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	want := map[string][]byte{
		"short.txt":                        []byte("odd-len"),
		"very_long_member_filename_v1.bin": []byte("long-member-payload-0123456789"),
	}
	for name, body := range want {
		w, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: name, Mode: 0o644})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close entry %s: %v", name, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close archive writer: %v", err)
	}

	raw := buf.Bytes()
	if s := drv.Probe(ctx, vfs.BuildProbeContext("libfoo.a", int64(len(raw)), bytes.NewReader(raw))); s != 92 {
		t.Fatalf("expected Probe score 92 for libfoo.a, got %d", s)
	}
	if s := drv.Probe(ctx, vfs.BuildProbeContext("pkg.deb", int64(len(raw)), bytes.NewReader(raw))); s != 0 {
		t.Fatalf("expected ar Probe to defer .deb (0), got %d", s)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "libfoo.a", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(ar.Entries()) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(ar.Entries()))
	}

	sink := &captureSink{got: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for k, wv := range want {
		if !bytes.Equal(sink.got[k], wv) {
			t.Fatalf("entry %s mismatch: got %q want %q", k, sink.got[k], wv)
		}
	}

	bufSink := &bufferedCaptureSink{got: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, bufSink); err != nil {
		t.Fatalf("ExtractBatch buffered: %v", err)
	}
	for k, wv := range want {
		if !bytes.Equal(bufSink.got[k], wv) {
			t.Fatalf("buffered entry %s mismatch: got %q want %q", k, bufSink.got[k], wv)
		}
	}
}

func TestArWriteBatchDeterministicParityAndErrorCancel(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	mtime := time.Unix(1700000123, 0)

	specs := []struct {
		hdr  vfs.EntryHeader
		body []byte
	}{
		{vfs.EntryHeader{Path: "ignored_dir", Mode: fs.ModeDir | 0o755, ModTime: mtime}, nil},
		{vfs.EntryHeader{Path: "empty.txt", Mode: 0o644, UID: 100, GID: 200, ModTime: mtime}, nil},
		{vfs.EntryHeader{Path: "a.bin", Mode: 0o755, UID: 10, GID: 20, ModTime: mtime}, []byte("hello")},
		{vfs.EntryHeader{Path: "has space.txt", Mode: 0o640, ModTime: mtime}, []byte("space-body-1234")},
		{vfs.EntryHeader{Path: "very_long_deterministic_member_name_with_odd_payload.dat", Mode: 0o644, ModTime: mtime}, []byte("payload-odd")},
	}

	// Sequential baseline using CreateEntry.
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
			t.Fatalf("expected ar writer to implement vfs.BatchArchiveWriter")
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
			t.Fatalf("conc=%d raw delta mismatch: got %d want %d", conc, gotRaw, wantRaw)
		}
		if !bytes.Equal(gotBuf.Bytes(), wantBuf.Bytes()) {
			t.Fatalf("conc=%d byte-for-byte WriteBatch mismatch vs CreateEntry", conc)
		}
	}

	// Open error propagation.
	sentinelErr := errors.New("boom open")
	var errOut bytes.Buffer
	awErr, _ := drv.Create(ctx, &errOut, vfs.WriteOptions{Concurrency: 4})
	bwErr := awErr.(vfs.BatchArchiveWriter)
	errCh := make(chan vfs.BatchItem, 2)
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

func TestArSpoolDiskSpillAndCleanup(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)
	t.Setenv("TMP", tempDir)
	t.Setenv("TEMP", tempDir)

	ctx := context.Background()
	drv := Driver{}
	const payloadSize = 17 << 20
	payload := bytes.Repeat([]byte{0x5A, 0xA5, 0x3C, 0xC3}, payloadSize/4)
	mtime := time.Unix(1700000456, 0)

	var out bytes.Buffer
	aw, err := drv.Create(ctx, &out, vfs.WriteOptions{Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	bw := aw.(vfs.BatchArchiveWriter)
	ch := make(chan vfs.BatchItem, 2)
	ch <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "big_spilled_member.bin", Mode: 0o644, ModTime: mtime},
		Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(payload)), nil },
	}
	ch <- vfs.BatchItem{
		Header: vfs.EntryHeader{Path: "tail.txt", Mode: 0o644, ModTime: mtime},
		Open: func(context.Context) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader([]byte("tail"))), nil
		},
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
	r, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "spill.a", Size: int64(len(raw))})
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
		t.Fatalf("spilled ar payload mismatch: err=%v len=%d", err, len(got))
	}
}
