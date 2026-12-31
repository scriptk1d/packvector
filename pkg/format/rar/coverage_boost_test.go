// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type fakeVolumeOpener struct {
	vols   map[string][]byte
	closed int
}

type trackingCloser struct {
	fn func()
}

func (tc trackingCloser) Close() error {
	tc.fn()
	return nil
}

func (f *fakeVolumeOpener) OpenVolume(name string) (vfs.VolumePart, error) {
	data, ok := f.vols[name]
	if !ok {
		return vfs.VolumePart{}, fs.ErrNotExist
	}
	return vfs.VolumePart{
		Reader: bytes.NewReader(data),
		Size:   int64(len(data)),
		Closer: trackingCloser{fn: func() { f.closed++ }},
	}, nil
}

func TestRARVolumeFSAndFileInfo(t *testing.T) {
	primary := []byte("primary-vol-bytes")
	part2 := []byte("second-vol-bytes")
	opener := &fakeVolumeOpener{vols: map[string][]byte{"archive.part2.rar": part2}}

	vfsAdapter := newRarVolumeFS("", bytes.NewReader(primary), int64(len(primary)), opener)
	if vfsAdapter.primaryName != "archive.rar" {
		t.Fatalf("expected default primaryName archive.rar, got %q", vfsAdapter.primaryName)
	}
	if vfsAdapter.volumeCount() != 1 {
		t.Fatalf("expected initial volumeCount 1, got %d", vfsAdapter.volumeCount())
	}

	f1, err := vfsAdapter.Open("dir/ARCHIVE.RAR")
	if err != nil {
		t.Fatalf("Open primary failed: %v", err)
	}
	st1, err := f1.Stat()
	if err != nil {
		t.Fatalf("Stat primary failed: %v", err)
	}
	if st1.Name() != "archive.rar" || st1.Size() != int64(len(primary)) || st1.Mode() != 0o444 || !st1.ModTime().IsZero() || st1.IsDir() || st1.Sys() != nil {
		t.Fatalf("unexpected primary FileInfo: %+v", st1)
	}
	got1, _ := io.ReadAll(f1)
	if !bytes.Equal(got1, primary) {
		t.Fatalf("primary content mismatch: %q", got1)
	}
	if err := f1.Close(); err != nil {
		t.Fatalf("primary Close failed: %v", err)
	}

	f2, err := vfsAdapter.Open("archive.part2.rar")
	if err != nil {
		t.Fatalf("Open part2 failed: %v", err)
	}
	got2, _ := io.ReadAll(f2)
	if !bytes.Equal(got2, part2) {
		t.Fatalf("part2 content mismatch: %q", got2)
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("part2 Close failed: %v", err)
	}
	if opener.closed != 1 {
		t.Fatalf("expected closer called once, got %d", opener.closed)
	}
	if vfsAdapter.volumeCount() != 2 {
		t.Fatalf("expected volumeCount 2, got %d", vfsAdapter.volumeCount())
	}

	if _, err := vfsAdapter.Open("missing.rar"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected ErrNotExist for missing volume, got %v", err)
	}

	noVol := newRarVolumeFS(`C:\tmp\test.rar`, bytes.NewReader(primary), int64(len(primary)), nil)
	if _, err := noVol.Open("test.part2.rar"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected ErrNotExist when volumes nil, got %v", err)
	}
}

func TestRARArchiveReaderMetadataAndPasswordPaths(t *testing.T) {
	ctx := context.Background()
	ar := &archiveReader{
		hasSolid:      true,
		headerCrypted: true,
		volCount:      3,
		isSFX:         true,
		entries: []vfs.Entry{
			{ID: 0, Path: "secret.txt", Flags: vfs.EntryFlagEncrypted},
		},
	}

	caps := ar.Caps()
	if caps.FormatID != "rar" || caps.Topology != vfs.TopologySolidStream || !caps.HeaderEncrypted || !caps.IsMultiVolume || !caps.IsSFX || caps.VolumeCount != 3 || caps.SupportsFastIdx {
		t.Fatalf("unexpected Caps: %+v", caps)
	}
	if ar.Comment() != "" {
		t.Fatalf("expected empty comment, got %q", ar.Comment())
	}
	if len(ar.Entries()) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(ar.Entries()))
	}
	if err := ar.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := ar.Open("missing.txt"); err == nil {
		t.Fatal("expected error opening missing path")
	}

	ar.setActivePwd("s3cr3t")
	if got := ar.getActivePwd(); got != "s3cr3t" {
		t.Fatalf("getActivePwd = %q, want s3cr3t", got)
	}
	ar.setActivePwd("")

	if err := ar.ensureEntryPassword(ctx, ar.entries[0]); !errors.Is(err, vfs.ErrPasswordRequired) {
		t.Fatalf("expected ErrPasswordRequired, got %v", err)
	}

	calls := 0
	ar.pwdProv = func(_ context.Context, _ vfs.PasswordRequest) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, nil
		}
		return []byte("pw-ok"), nil
	}
	if err := ar.ensureEntryPassword(ctx, ar.entries[0]); err != nil {
		t.Fatalf("ensureEntryPassword failed: %v", err)
	}
	if ar.getActivePwd() != "pw-ok" || calls != 2 {
		t.Fatalf("unexpected password state: %q calls=%d", ar.getActivePwd(), calls)
	}

	var closed bool
	rc := &rarEntryReadCloser{Reader: bytes.NewReader(nil), closer: trackingCloser{fn: func() { closed = true }}}
	if err := rc.Close(); err != nil || !closed {
		t.Fatalf("expected closer invoked, err=%v closed=%v", err, closed)
	}
	if err := (&rarEntryReadCloser{}).Close(); err != nil {
		t.Fatalf("nil closer Close failed: %v", err)
	}

	if _, err := ar.OpenEntry(ctx, 99); !errors.Is(err, vfs.ErrEntryNotFound) {
		t.Fatalf("expected ErrEntryNotFound, got %v", err)
	}

	if isRarPasswordErr(nil) {
		t.Fatal("nil should not be password err")
	}
	if !isRarPasswordErr(errors.New("bad password")) {
		t.Fatal("expected password error match")
	}
}
