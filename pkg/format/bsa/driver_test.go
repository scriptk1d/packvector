// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bsa

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"slices"
	"sync"
	"testing"

	"github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type memSink struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (s *memSink) ThreadSafe() bool { return true }
func (s *memSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.files[e.Path] = b
	s.mu.Unlock()
	return nil
}

func TestBSARoundTripStoreAndZlib(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if drv.ID() != "bsa" || !slices.Contains(drv.Extensions(), ".bsa") {
		t.Fatalf("unexpected BSA driver metadata: %q %v", drv.ID(), drv.Extensions())
	}
	if _, ok := drv.WriterCaps(); !ok {
		t.Fatal("expected BSA writable")
	}
	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected nil writer error")
	}

	payloads := map[string][]byte{
		"meshes/actor/hero.nif":    bytes.Repeat([]byte("NIF-VERTEX-DATA-"), 256),
		"textures/sky/cloud.dds":   bytes.Repeat([]byte{0x44, 0x44, 0x53, 0x20, 0x01, 0x02, 0x03, 0x04}, 300),
		"sound/fx/click.wav":       []byte("tiny"),
		"scripts/empty.pex":        nil,
		"readme.txt":               []byte("Bethesda Softworks Archive root file"),
	}

	for _, tc := range []struct {
		name  string
		level int
	}{
		{"store", 0},
		{"zlib", 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{Level: tc.level})
			if err != nil {
				t.Fatalf("Create failed: %v", err)
			}
			if err := aw.SetComment("ignored"); err != nil {
				t.Fatalf("SetComment failed: %v", err)
			}

			// Directory entry is skipped cleanly.
			dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "meshes/", Mode: fs.ModeDir | 0o755})
			if err != nil {
				t.Fatalf("CreateEntry dir failed: %v", err)
			}
			_, _ = dw.Write([]byte("skip"))
			_ = dw.Close()

			// Write one entry via CreateEntry and the rest via WriteBatch.
			ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "readme.txt", Mode: 0o644})
			if err != nil {
				t.Fatalf("CreateEntry readme failed: %v", err)
			}
			if _, err := ew.Write(payloads["readme.txt"]); err != nil {
				t.Fatalf("Write readme failed: %v", err)
			}
			if err := ew.Close(); err != nil {
				t.Fatalf("Close readme failed: %v", err)
			}

			items := make(chan vfs.BatchItem, 5)
			for _, p := range []string{"meshes/actor/hero.nif", "textures/sky/cloud.dds", "sound/fx/click.wav", "scripts/empty.pex"} {
				data := payloads[p]
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{Path: p, Mode: 0o644, UncompressedSize: int64(len(data))},
					Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
				}
			}
			close(items)

			var rawDeltaTotal int64
			if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, func(rawDelta, _ int64) {
				rawDeltaTotal += rawDelta
			}); err != nil {
				t.Fatalf("WriteBatch failed: %v", err)
			}
			if rawDeltaTotal == 0 {
				t.Fatal("expected non-zero rawDeltaTotal")
			}
			if err := aw.Close(); err != nil {
				t.Fatalf("Close archive failed: %v", err)
			}
			if err := aw.Close(); err != nil {
				t.Fatalf("second Close failed: %v", err)
			}

			raw := buf.Bytes()
			if score := drv.Probe(ctx, vfs.ProbeContext{Name: "test.bsa", Header: raw[:min(len(raw), 64)]}); score != 100 {
				t.Fatalf("Probe score = %d, want 100", score)
			}

			ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			defer ar.Close()

			if caps := ar.Caps(); caps.FormatID != "bsa" || caps.Topology != vfs.TopologyRandomAccess || !caps.SupportsFastIdx {
				t.Fatalf("unexpected Caps: %+v", caps)
			}
			if ar.Comment() != "BSA v104" {
				t.Fatalf("unexpected Comment: %q", ar.Comment())
			}

			// Verify fs.FS Open.
			f, err := ar.Open("meshes/actor/hero.nif")
			if err != nil {
				t.Fatalf("Open(hero.nif) failed: %v", err)
			}
			gotNif, _ := io.ReadAll(f)
			_ = f.Close()
			if !bytes.Equal(gotNif, payloads["meshes/actor/hero.nif"]) {
				t.Fatalf("hero.nif mismatch")
			}

			// Verify parallel ExtractBatch.
			sink := &memSink{files: make(map[string][]byte)}
			if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
				t.Fatalf("ExtractBatch failed: %v", err)
			}
			for name, want := range payloads {
				if !bytes.Equal(sink.files[name], want) {
					t.Fatalf("%s mismatch: got len=%d want len=%d", name, len(sink.files[name]), len(want))
				}
			}
		})
	}
}

func TestBSAV105LZ4AndEmbedFileNamesRead(t *testing.T) {
	ctx := context.Background()
	orig := bytes.Repeat([]byte("SKYRIM-SE-LZ4-PAYLOAD-"), 64)
	var lz4Buf bytes.Buffer
	zw := lz4.NewWriter(&lz4Buf)
	_, _ = zw.Write(orig)
	_ = zw.Close()

	// Build a minimal v105 BSA with bsaFlagCompressed | bsaFlagEmbedFileNames.
	dirName := "data"
	fileName := "test.txt"
	embedName := "data\\test.txt"

	var dataBlock bytes.Buffer
	dataBlock.WriteByte(byte(len(embedName)))
	dataBlock.WriteString(embedName)
	var origLen [4]byte
	binary.LittleEndian.PutUint32(origLen[:], uint32(len(orig)))
	dataBlock.Write(origLen[:])
	dataBlock.Write(lz4Buf.Bytes())

	var out bytes.Buffer
	folderRecSize := 24
	fileRecBlockSize := 1 + (len(dirName) + 1) + 16
	fileNameBlockSize := len(fileName) + 1
	dataOff := uint32(36 + folderRecSize + fileRecBlockSize + fileNameBlockSize)

	var hdr [36]byte
	binary.LittleEndian.PutUint32(hdr[0:4], bsaMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], bsaVersion105)
	binary.LittleEndian.PutUint32(hdr[8:12], 36)
	binary.LittleEndian.PutUint32(hdr[12:16], bsaFlagIncludeDirNames|bsaFlagIncludeFileNames|bsaFlagCompressed|bsaFlagEmbedFileNames)
	binary.LittleEndian.PutUint32(hdr[16:20], 1)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(dirName)+1))
	binary.LittleEndian.PutUint32(hdr[28:32], uint32(fileNameBlockSize))
	out.Write(hdr[:])

	var frec [24]byte
	binary.LittleEndian.PutUint64(frec[0:8], bsaHash(dirName, ""))
	binary.LittleEndian.PutUint32(frec[8:12], 1)
	binary.LittleEndian.PutUint64(frec[16:24], uint64(36+folderRecSize+fileNameBlockSize))
	out.Write(frec[:])

	out.WriteByte(byte(len(dirName) + 1))
	out.WriteString(dirName)
	out.WriteByte(0)

	var fileRec [16]byte
	binary.LittleEndian.PutUint64(fileRec[0:8], bsaFileHash(fileName))
	binary.LittleEndian.PutUint32(fileRec[8:12], uint32(dataBlock.Len()))
	binary.LittleEndian.PutUint32(fileRec[12:16], dataOff)
	out.Write(fileRec[:])

	out.WriteString(fileName)
	out.WriteByte(0)
	out.Write(dataBlock.Bytes())

	raw := out.Bytes()
	drv := Driver{}
	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open v105 failed: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "BSA v105" {
		t.Fatalf("unexpected v105 comment: %q", ar.Comment())
	}
	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry v105 failed: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("v105 LZ4 payload mismatch: err=%v len=%d want=%d", err, len(got), len(orig))
	}
}

func TestBSACorruptSafety(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if _, err := drv.Open(ctx, nil, vfs.OpenOptions{Size: 64}); err == nil {
		t.Fatal("expected nil reader error")
	}
	if _, err := drv.Open(ctx, bytes.NewReader([]byte("short")), vfs.OpenOptions{Size: 5}); err == nil {
		t.Fatal("expected short header error")
	}
	bad := make([]byte, 64)
	binary.LittleEndian.PutUint32(bad[0:4], bsaMagic)
	binary.LittleEndian.PutUint32(bad[4:8], 999)
	binary.LittleEndian.PutUint32(bad[8:12], 36)
	if _, err := drv.Open(ctx, bytes.NewReader(bad), vfs.OpenOptions{Size: int64(len(bad))}); err == nil {
		t.Fatal("expected unsupported version error")
	}
}
