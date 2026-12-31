// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/nwaples/rardecode/v2"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestRARDriverProbeHeaderConversionAndErrors(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if drv.ID() != "rar" || len(drv.Extensions()) != 2 || drv.Extensions()[0] != ".rar" || drv.Extensions()[1] != ".cbr" {
		t.Fatalf("unexpected RAR driver metadata: id=%q exts=%v", drv.ID(), drv.Extensions())
	}
	if _, writable := drv.WriterCaps(); writable {
		t.Fatal("expected RAR writer to report read-only")
	}
	if _, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{}); !errors.Is(err, vfs.ErrReadOnlyFormat) {
		t.Fatalf("expected ErrReadOnlyFormat from Create, got %v", err)
	}

	if s := drv.Probe(ctx, vfs.ProbeContext{Name: "a.rar", Header: append([]byte{}, rar5Magic...)}); s != 100 {
		t.Fatalf("expected RAR5 magic score 100, got %d", s)
	}
	if s := drv.Probe(ctx, vfs.ProbeContext{Name: "b.rar", Header: append([]byte{}, rar4Magic...)}); s != 100 {
		t.Fatalf("expected RAR4 magic score 100, got %d", s)
	}
	if s := drv.Probe(ctx, vfs.ProbeContext{Name: "ext_only.rar", Header: []byte("00000000")}); s != 45 {
		t.Fatalf("expected extension-only fallback score 45, got %d", s)
	}

	// Self-extracting MZ stub embedding RAR5 magic at offset 512
	sfxStub := make([]byte, 512+len(rar5Magic)+16)
	sfxStub[0], sfxStub[1] = 'M', 'Z'
	copy(sfxStub[512:], rar5Magic)
	sfxProbe := vfs.BuildProbeContext("bundle.exe", int64(len(sfxStub)), bytes.NewReader(sfxStub))
	if off := findRarSFXOffset(sfxProbe.Source, sfxProbe.Size); off != 512 {
		t.Fatalf("expected SFX offset 512, got %d", off)
	}
	if s := drv.Probe(ctx, sfxProbe); s != 88 {
		t.Fatalf("expected SFX RAR Probe score 88, got %d", s)
	}

	// Verify rarHeaderToEntry conversion metadata & security flags
	uid, gid := uint64(1000), uint64(1000)
	now := time.Unix(1700000000, 0).UTC()
	entry := rarHeaderToEntry(7, &rardecode.FileHeader{
		Name:             "folder\\sub.7z",
		PackedSize:       512,
		UnPackedSize:     2048,
		Solid:            true,
		Encrypted:        true,
		HeaderEncrypted:  true,
		Version:          5,
		ModificationTime: now,
		UnixOwnerUserID:  &uid,
		UnixOwnerGroupID: &gid,
	})
	if entry.ID != 7 || entry.Path != "folder/sub.7z" || entry.Method != "RAR5" || entry.UID != 1000 || entry.GID != 1000 {
		t.Fatalf("unexpected converted entry: %+v", entry)
	}
	if entry.Flags&vfs.EntryFlagEncrypted == 0 || entry.Flags&vfs.EntryFlagHeaderCrypt == 0 ||
		entry.Flags&vfs.EntryFlagSolid == 0 || entry.Flags&vfs.EntryFlagNestedHint == 0 {
		t.Fatalf("expected encrypted/header-crypt/solid/nested flags set, got %v", entry.Flags)
	}

	if !isRarPasswordErr(rardecode.ErrBadPassword) || isRarPasswordErr(io.EOF) {
		t.Fatal("unexpected isRarPasswordErr classification")
	}

	// Truncated RAR5 archive should fail cleanly without panics
	if _, err := drv.Open(ctx, bytes.NewReader(rar5Magic), vfs.OpenOptions{Name: "broken.rar", Size: int64(len(rar5Magic))}); err == nil {
		t.Fatal("expected error opening truncated RAR5 payload")
	}
}
