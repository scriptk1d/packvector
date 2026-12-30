// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package tar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"testing"

	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestCompressedTarArenaPreviewCache(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zstd", Level: 3})
	if err != nil {
		t.Fatalf("Create tar.zst: %v", err)
	}
	want := make(map[string]string)
	for i := range 50 {
		name := fmt.Sprintf("pkg/file_%02d.txt", i)
		body := fmt.Sprintf("cached preview payload #%02d for PackVector streaming tar arena", i)
		want[name] = body
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			Mode:             0o644,
			UncompressedSize: int64(len(body)),
		})
		if err != nil {
			t.Fatalf("CreateEntry %s: %v", name, err)
		}
		_, _ = ew.Write([]byte(body))
		_ = ew.Close()
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close tar.zst: %v", err)
	}

	raw := buf.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "bundle.tar.zst",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open tar.zst: %v", err)
	}
	defer ar.Close()

	tarR := ar.(*archiveReader)
	if len(tarR.cacheSpans) != 50 {
		t.Fatalf("expected all 50 small entries cached in contiguous arena, got %d", len(tarR.cacheSpans))
	}

	// Verify reverse-order random access hits arena cleanly and matches byte-for-byte.
	entries := ar.Entries()
	for i := len(entries) - 1; i >= 0; i-- {
		rc, err := ar.OpenEntry(ctx, entries[i].ID)
		if err != nil {
			t.Fatalf("OpenEntry %d: %v", i, err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != want[entries[i].Path] {
			t.Fatalf("entry %s mismatch: got %q want %q", entries[i].Path, string(got), want[entries[i].Path])
		}
	}
}

type tarTestBufferedSink struct {
	mu      sync.Mutex
	payload map[string][]byte
	bytes   int64
}

func (s *tarTestBufferedSink) ThreadSafe() bool { return true }

func (s *tarTestBufferedSink) ConsumeEntry(_ context.Context, entry *vfs.Entry, r io.Reader) error {
	var data []byte
	if r != nil {
		var err error
		data, err = io.ReadAll(r)
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	if s.payload != nil {
		s.payload[entry.Path] = data
	}
	s.bytes += int64(len(data))
	s.mu.Unlock()
	return nil
}

func (s *tarTestBufferedSink) ConsumeBufferedEntry(_ context.Context, entry *vfs.Entry, payload []byte) error {
	s.mu.Lock()
	if s.payload != nil {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		s.payload[entry.Path] = cp
	}
	s.bytes += int64(len(payload))
	s.mu.Unlock()
	return nil
}

func TestTarWriteBatchExtractDirectAndCached(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	bw := aw.(vfs.BatchArchiveWriter)

	want := make(map[string][]byte)
	items := make(chan vfs.BatchItem, 8)
	go func() {
		defer close(items)
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: "dir", Mode: 0o755 | 1<<31},
		}
		for i := range 32 {
			name := fmt.Sprintf("dir/f_%02d.bin", i)
			data := bytes.Repeat([]byte{byte(i + 1)}, (i+1)*1024)
			want[name] = data
			d := data
			items <- vfs.BatchItem{
				Header: vfs.EntryHeader{
					Path:             name,
					Mode:             0o644,
					UncompressedSize: int64(len(d)),
				},
				Open: func(context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(d)), nil
				},
			}
		}
		// Add empty file + >1 MiB file + hardlink
		big := bytes.Repeat([]byte("TARBIG"), 200*1024) // ~1.2 MB
		want["dir/big.bin"] = big
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: "dir/empty.txt", Mode: 0o644, UncompressedSize: 0},
		}
		want["dir/empty.txt"] = nil
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: "dir/big.bin", Mode: 0o644, UncompressedSize: int64(len(big))},
			Open: func(context.Context) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(big)), nil
			},
		}
	}()

	var rawSeen int64
	if err := bw.WriteBatch(ctx, items, func(rawDelta, _ int64) { rawSeen += rawDelta }); err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if rawSeen == 0 {
		t.Fatal("expected positive rawSeen bytes from WriteBatch")
	}

	raw := buf.Bytes()
	// 1. Direct extract
	directSink := &tarTestBufferedSink{payload: make(map[string][]byte)}
	if err := (Driver{}).ExtractDirect(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "test.tar.zst", Size: int64(len(raw)), Concurrency: 4,
	}, directSink); err != nil {
		t.Fatalf("ExtractDirect: %v", err)
	}
	for k, w := range want {
		if !bytes.Equal(directSink.payload[k], w) {
			t.Fatalf("ExtractDirect mismatch for %s: got %d want %d", k, len(directSink.payload[k]), len(w))
		}
	}

	// 2. Open + ExtractBatch cached subset
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "test.tar.zst", Size: int64(len(raw)), Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	cachedSink := &tarTestBufferedSink{payload: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, []vfs.EntryID{1, 2, 3}, cachedSink); err != nil {
		t.Fatalf("ExtractBatch cached subset: %v", err)
	}
	for _, id := range []vfs.EntryID{1, 2, 3} {
		e := ar.Entries()[id]
		if !bytes.Equal(cachedSink.payload[e.Path], want[e.Path]) {
			t.Fatalf("ExtractBatch cached mismatch for %s", e.Path)
		}
	}
}

func makeTARBenchPayloads() [][]byte {
	const files = 64
	const each = 128 << 10
	out := make([][]byte, files)
	for i := range out {
		b := make([]byte, each)
		for j := range b {
			b[j] = byte((i*17 + j*31 + (j >> 5)) & 0xff)
		}
		out[i] = b
	}
	return out
}

func BenchmarkTARZstWriteBatch8MiB(b *testing.B) {
	ctx := context.Background()
	payloads := makeTARBenchPayloads()
	const total = 8 << 20
	var out bytes.Buffer
	out.Grow(8 << 20)
	b.SetBytes(total)
	b.ReportAllocs()
	for b.Loop() {
		out.Reset()
		aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
		if err != nil {
			b.Fatal(err)
		}
		bw := aw.(vfs.BatchArchiveWriter)
		items := make(chan vfs.BatchItem, 16)
		go func() {
			defer close(items)
			for i, p := range payloads {
				d := p
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{
						Path:             fmt.Sprintf("f_%02d.bin", i),
						Mode:             0o644,
						UncompressedSize: int64(len(d)),
					},
					Open: func(context.Context) (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(d)), nil
					},
				}
			}
		}()
		if err := bw.WriteBatch(ctx, items, nil); err != nil {
			b.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTARZstExtractDirect8MiB(b *testing.B) {
	ctx := context.Background()
	payloads := makeTARBenchPayloads()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
	if err != nil {
		b.Fatal(err)
	}
	for i, p := range payloads {
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path: fmt.Sprintf("f_%02d.bin", i), Mode: 0o644, UncompressedSize: int64(len(p)),
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ew.Write(p); err != nil {
			b.Fatal(err)
		}
		_ = ew.Close()
	}
	if err := aw.Close(); err != nil {
		b.Fatal(err)
	}
	raw := buf.Bytes()
	sink := &tarTestBufferedSink{}
	b.SetBytes(8 << 20)
	b.ReportAllocs()
	for b.Loop() {
		if err := (Driver{}).ExtractDirect(ctx, bytes.NewReader(raw), vfs.OpenOptions{
			Name: "bench.tar.zst", Size: int64(len(raw)), Concurrency: 4,
		}, sink); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTARZstExtractBatchCached8MiB(b *testing.B) {
	ctx := context.Background()
	payloads := makeTARBenchPayloads()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
	if err != nil {
		b.Fatal(err)
	}
	for i, p := range payloads {
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path: fmt.Sprintf("f_%02d.bin", i), Mode: 0o644, UncompressedSize: int64(len(p)),
		})
		if err != nil {
			b.Fatal(err)
		}
		_, _ = ew.Write(p)
		_ = ew.Close()
	}
	_ = aw.Close()
	raw := buf.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "bench.tar.zst", Size: int64(len(raw)), Concurrency: 4,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer ar.Close()
	sink := &tarTestBufferedSink{}
	b.SetBytes(8 << 20)
	b.ReportAllocs()
	for b.Loop() {
		if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
			b.Fatal(err)
		}
	}
}
