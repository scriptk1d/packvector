// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package big

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"slices"
	"sync"
	"testing"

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

func TestBIGRoundTripAndParallelExtract(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if drv.ID() != "big" || !slices.Contains(drv.Extensions(), ".big") {
		t.Fatalf("unexpected BIG driver metadata: %q %v", drv.ID(), drv.Extensions())
	}
	if _, ok := drv.WriterCaps(); !ok {
		t.Fatal("expected BIG writable")
	}
	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected nil writer error")
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := aw.SetComment("ignored"); err != nil {
		t.Fatalf("SetComment failed: %v", err)
	}

	// Directory entry skipped cleanly.
	dw, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "Data/", Mode: fs.ModeDir | 0o755})
	if err != nil {
		t.Fatalf("CreateEntry dir failed: %v", err)
	}
	_, _ = dw.Write([]byte("skip"))
	_ = dw.Close()

	payloads := map[string][]byte{
		"Data/INI/GameData.ini":    []byte("WeaponBonus = 100%\n"),
		"Data/Audio/Voice/01.wav":  bytes.Repeat([]byte("RIFFWAVE"), 128),
		"Data/Textures/map.tga":    bytes.Repeat([]byte{0x11, 0x22, 0x33, 0x44}, 64),
		"Data/Empty.dat":           nil,
		"Data/Art/Models/tank.w3d": bytes.Repeat([]byte("W3D-MESH"), 200),
		"Data/Scripts/ai.scb":      []byte("script-bytecode"),
	}

	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "Data/INI/GameData.ini", Mode: 0o644})
	if err != nil {
		t.Fatalf("CreateEntry GameData.ini failed: %v", err)
	}
	if _, err := ew.Write(payloads["Data/INI/GameData.ini"]); err != nil {
		t.Fatalf("Write GameData.ini failed: %v", err)
	}
	if err := ew.Close(); err != nil {
		t.Fatalf("Close GameData.ini failed: %v", err)
	}

	items := make(chan vfs.BatchItem, 6)
	for _, p := range []string{"Data/Audio/Voice/01.wav", "Data/Textures/map.tga", "Data/Empty.dat", "Data/Art/Models/tank.w3d", "Data/Scripts/ai.scb"} {
		data := payloads[p]
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: p, Mode: 0o644, UncompressedSize: int64(len(data))},
			Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
		}
	}
	close(items)

	var rawDelta int64
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, items, func(r, _ int64) {
		rawDelta += r
	}); err != nil {
		t.Fatalf("WriteBatch failed: %v", err)
	}
	if rawDelta == 0 {
		t.Fatal("expected non-zero rawDelta")
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close archive failed: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	raw := buf.Bytes()
	if score := drv.Probe(ctx, vfs.ProbeContext{Name: "INI.big", Header: raw[:min(len(raw), 64)]}); score != 100 {
		t.Fatalf("Probe score = %d, want 100", score)
	}

	ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer ar.Close()

	if caps := ar.Caps(); caps.FormatID != "big" || caps.Topology != vfs.TopologyRandomAccess || !caps.SupportsFastIdx {
		t.Fatalf("unexpected Caps: %+v", caps)
	}
	if ar.Comment() != "BIGF" {
		t.Fatalf("unexpected Comment: %q", ar.Comment())
	}

	// Verify fs.FS Open.
	f, err := ar.Open("Data/INI/GameData.ini")
	if err != nil {
		t.Fatalf("Open(GameData.ini) failed: %v", err)
	}
	gotINI, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(gotINI, payloads["Data/INI/GameData.ini"]) {
		t.Fatalf("GameData.ini mismatch")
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

	// Also verify BIG4 magic variant parses identically.
	big4 := bytes.Clone(raw)
	copy(big4[0:4], "BIG4")
	ar4, err := drv.Open(ctx, bytes.NewReader(big4), vfs.OpenOptions{Size: int64(len(big4))})
	if err != nil {
		t.Fatalf("Open BIG4 failed: %v", err)
	}
	defer ar4.Close()
	if ar4.Comment() != "BIG4" || len(ar4.Entries()) != len(payloads) {
		t.Fatalf("unexpected BIG4 state: comment=%q entries=%d", ar4.Comment(), len(ar4.Entries()))
	}
}

func TestBIGCorruptSafety(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if _, err := drv.Open(ctx, nil, vfs.OpenOptions{Size: 32}); err == nil {
		t.Fatal("expected nil reader error")
	}
	if _, err := drv.Open(ctx, bytes.NewReader([]byte("short")), vfs.OpenOptions{Size: 5}); err == nil {
		t.Fatal("expected short header error")
	}
	bad := make([]byte, 32)
	binary.BigEndian.PutUint32(bad[0:4], bigMagicF)
	binary.BigEndian.PutUint32(bad[8:12], 1)
	binary.BigEndian.PutUint32(bad[12:16], 9999)
	if _, err := drv.Open(ctx, bytes.NewReader(bad), vfs.OpenOptions{Size: int64(len(bad))}); err == nil {
		t.Fatal("expected corrupt headerSize error")
	}
}
