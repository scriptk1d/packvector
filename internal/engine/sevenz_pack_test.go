// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func TestExecutePackAndConvertSevenZipSolidHeaderEncrypted(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	contentA := strings.Repeat("PackVector-Engine-7z-Solid-Check\n", 100)
	contentB := "sevenzip-sub-entry-secret-payload"
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte(contentA), 0o644); err != nil {
		t.Fatalf("WriteFile a: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "b.txt"), []byte(contentB), 0o640); err != nil {
		t.Fatalf("WriteFile b: %v", err)
	}

	out7z := filepath.Join(tmp, "archive.7z")
	secret := "Strong7zHeaderPass#2026"
	res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: out7z,
		Inputs:     []string{srcDir},
		WriteOpts: vfs.WriteOptions{
			CodecID:        "lzma2",
			Level:          5,
			Solid:          true,
			Encryption:     vfs.EncryptAES256,
			EncryptHeaders: true,
			Password:       []byte(secret),
		},
	})
	if err != nil {
		t.Fatalf("ExecutePack .7z: %v", err)
	}
	if res.EntriesCount == 0 {
		t.Fatalf("expected non-zero packed entries, got %+v", res)
	}

	// Opening without password must fail with ErrPasswordRequired because headers are encrypted.
	sessNoPwd := engine.NewSession()
	defer sessNoPwd.Close()
	if err := sessNoPwd.OpenRootFile(ctx, out7z, nil); err == nil {
		t.Fatal("expected password error opening header-encrypted .7z without password")
	}

	// Opening with password mounts entries with HeaderEncrypted + Solid caps.
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, out7z, vfs.StaticPassword(secret)); err != nil {
		t.Fatalf("OpenRootFile .7z: %v", err)
	}
	_, caps, _, ok := sess.ActiveLayerMeta()
	if !ok || caps.FormatID != "7z" || !caps.HeaderEncrypted {
		t.Fatalf("unexpected 7z caps: ok=%v caps=%+v", ok, caps)
	}
	ti, err := sess.TestActiveIntegrity(ctx, nil, nil)
	if err != nil {
		t.Fatalf("TestActiveIntegrity .7z: %v", err)
	}
	if len(ti.FailedEntries) > 0 || ti.TestedFiles < 2 {
		t.Fatalf("integrity check failed or incomplete: %+v", ti)
	}

	// Convert active encrypted .7z to encrypted .zip, then back to unencrypted non-solid zstd .7z.
	outZip := filepath.Join(tmp, "converted.zip")
	if _, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: outZip,
		FormatID:   "zip",
		WriteOpts: vfs.WriteOptions{
			CodecID: "zstd",
			Level:   5,
		},
	}, vfs.StaticPassword(secret), nil); err != nil {
		t.Fatalf("ConvertOrEncryptActive 7z->zip: %v", err)
	}

	sessZip := engine.NewSession()
	defer sessZip.Close()
	if err := sessZip.OpenRootFile(ctx, outZip, nil); err != nil {
		t.Fatalf("OpenRootFile converted zip: %v", err)
	}
	out7z2 := filepath.Join(tmp, "reconverted.7z")
	if _, err := sessZip.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: out7z2,
		FormatID:   "7z",
		WriteOpts: vfs.WriteOptions{
			CodecID: "zstd",
			Level:   3,
			Solid:   false,
		},
	}, nil, nil); err != nil {
		t.Fatalf("ConvertOrEncryptActive zip->7z: %v", err)
	}

	sess2 := engine.NewSession()
	defer sess2.Close()
	if err := sess2.OpenRootFile(ctx, out7z2, nil); err != nil {
		t.Fatalf("OpenRootFile reconverted .7z: %v", err)
	}
	ti2, err := sess2.TestActiveIntegrity(ctx, nil, nil)
	if err != nil {
		t.Fatalf("TestActiveIntegrity reconverted .7z: %v", err)
	}
	if len(ti2.FailedEntries) > 0 || ti2.TestedFiles < 2 {
		t.Fatalf("reconverted integrity mismatch: %+v", ti2)
	}
}
