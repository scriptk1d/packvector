// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func TestBatchRenamePreviewCollisionsAndRoundTrip(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcRoot := filepath.Join(tmp, "ws")
	docsDir := filepath.Join(srcRoot, "docs")
	otherDir := filepath.Join(srcRoot, "other")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(srcRoot, "photo_a.jpg"), []byte("img-a"), 0o644)
	_ = os.WriteFile(filepath.Join(srcRoot, "photo_b.jpg"), []byte("img-b"), 0o644)
	_ = os.WriteFile(filepath.Join(docsDir, "Report_Draft_01.TXT"), []byte("doc-1"), 0o644)
	_ = os.WriteFile(filepath.Join(docsDir, "untouched.md"), []byte("keep-md"), 0o644)
	_ = os.WriteFile(filepath.Join(otherDir, "existing.txt"), []byte("other-1"), 0o644)

	runSuiteForFormat := func(ext, formatID string, solid bool) {
		arcPath := filepath.Join(tmp, "batch_"+formatID+ext)
		if _, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: arcPath,
			FormatID:   formatID,
			Inputs:     []string{filepath.Join(srcRoot, "photo_a.jpg"), filepath.Join(srcRoot, "photo_b.jpg"), docsDir, otherDir},
			WriteOpts:  vfs.WriteOptions{Level: 5, Solid: solid},
		}); err != nil {
			t.Fatalf("%s pack: %v", formatID, err)
		}

		sess := engine.NewSession()
		defer sess.Close()
		if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
			t.Fatalf("%s open: %v", formatID, err)
		}

		// 1. Invalid regex error
		if _, err := sess.PreviewBatchRename(engine.BatchRenameRule{
			Paths:    []string{"photo_a.jpg"},
			Find:     "[unclosed",
			UseRegex: true,
		}); err == nil {
			t.Fatalf("%s expected invalid regex error", formatID)
		}

		// 2. Collision with existing file prevents mutation
		origBytes, err := os.ReadFile(arcPath)
		if err != nil {
			t.Fatal(err)
		}
		preColl, err := sess.PreviewBatchRename(engine.BatchRenameRule{
			Paths:   []string{"photo_a.jpg"},
			Find:    "photo_a",
			Replace: "photo_b",
		})
		if err != nil || len(preColl) != 1 || preColl[0].Conflict == "" {
			t.Fatalf("%s expected collision preview, got err=%v items=%+v", formatID, err, preColl)
		}
		if _, err := sess.BatchRenamePathsInActive(ctx, engine.BatchRenameRule{
			Paths:   []string{"photo_a.jpg"},
			Find:    "photo_a",
			Replace: "photo_b",
		}, nil, nil); err == nil {
			t.Fatalf("%s expected BatchRenamePathsInActive to reject collision", formatID)
		}
		afterAbortBytes, _ := os.ReadFile(arcPath)
		if !bytes.Equal(origBytes, afterAbortBytes) {
			t.Fatalf("%s archive modified despite conflict abort", formatID)
		}

		// 3. Duplicate target among selected items + invalid slash name
		preDup, err := sess.PreviewBatchRename(engine.BatchRenameRule{
			Paths:   []string{"photo_a.jpg", "photo_b.jpg"},
			Replace: "same",
		})
		if err != nil || len(preDup) != 2 || preDup[0].Conflict == "" || preDup[1].Conflict == "" {
			t.Fatalf("%s expected duplicate target conflict on both items: %+v err=%v", formatID, preDup, err)
		}
		preBadSlash, err := sess.PreviewBatchRename(engine.BatchRenameRule{
			Paths:   []string{"photo_a.jpg"},
			Replace: "sub/evil",
		})
		if err != nil || len(preBadSlash) != 1 || preBadSlash[0].Conflict == "" {
			t.Fatalf("%s expected '/' invalid name conflict: %+v err=%v", formatID, preBadSlash, err)
		}

		// 4. Regex capture + counter padding + prefix on top-level photos
		renamedPhotos, err := sess.BatchRenamePathsInActive(ctx, engine.BatchRenameRule{
			Paths:        []string{"photo_a.jpg", "photo_b.jpg"},
			Find:         `^photo_([a-z])$`,
			Replace:      `img_$1{num}`,
			UseRegex:     true,
			Prefix:       "2026_",
			CounterStart: 10,
			CounterStep:  5,
			CounterPad:   3,
		}, nil, nil)
		if err != nil || renamedPhotos != 2 {
			t.Fatalf("%s regex+counter rename failed: count=%d err=%v", formatID, renamedPhotos, err)
		}
		if _, ok := sess.FindEntryByPath("2026_img_a010.jpg"); !ok {
			t.Fatalf("%s missing 2026_img_a010.jpg", formatID)
		}
		if _, ok := sess.FindEntryByPath("2026_img_b015.jpg"); !ok {
			t.Fatalf("%s missing 2026_img_b015.jpg", formatID)
		}

		// 5. Simultaneous nested folder + child rename + IncludeExt lowercase + Suffix
		// Renames "docs" -> "docs_archive" AND "docs/Report_Draft_01.TXT" -> "docs_archive/report_final_01.txt"
		// while untouched "docs/untouched.md" moves coherently to "docs_archive/untouched.md".
		renamedNested, err := sess.BatchRenamePathsInActive(ctx, engine.BatchRenameRule{
			Paths:         []string{"docs", "docs/Report_Draft_01.TXT"},
			Find:          "draft",
			Replace:       "final",
			CaseSensitive: false,
			CaseMode:      "lower",
			IncludeExt:    true,
			Suffix:        "_v2",
		}, nil, nil)
		if err != nil || renamedNested < 2 {
			t.Fatalf("%s nested dir+file rename failed: count=%d err=%v", formatID, renamedNested, err)
		}
		if _, ok := sess.FindEntryByPath("docs_v2/report_final_01.txt_v2"); !ok {
			t.Fatalf("%s missing expected IncludeExt suffix path docs_v2/report_final_01.txt_v2", formatID)
		}
		if _, ok := sess.FindEntryByPath("docs_v2/untouched.md"); !ok {
			t.Fatalf("%s missing moved descendant docs_v2/untouched.md", formatID)
		}

		// 6. CaseMode "title" without IncludeExt preserves extension
		if _, err := sess.BatchRenamePathsInActive(ctx, engine.BatchRenameRule{
			Paths:      []string{"other/existing.txt"},
			Find:       "existing",
			Replace:    "final_report",
			CaseMode:   "title",
			Suffix:     "_01",
			IncludeExt: false,
		}, nil, nil); err != nil {
			t.Fatalf("%s title rename failed: %v", formatID, err)
		}
		eFinal, ok := sess.FindEntryByPath("other/Final_Report_01.txt")
		if !ok {
			t.Fatalf("%s missing other/Final_Report_01.txt", formatID)
		}
		gotBody, _, _, err := sess.ReadEntryPreviewWithLimit(ctx, eFinal.ID, 1024)
		if err != nil || string(gotBody) != "other-1" {
			t.Fatalf("%s payload corrupted after rename: err=%v body=%q", formatID, err, string(gotBody))
		}

		// 7. Integrity test across entire modified archive
		ti, err := sess.TestActiveIntegrity(ctx, nil, nil)
		if err != nil || len(ti.FailedEntries) > 0 || ti.TestedFiles != 5 {
			t.Fatalf("%s integrity check failed after batch renames: err=%v ti=%+v", formatID, err, ti)
		}
	}

	runSuiteForFormat(".zip", "zip", false)
	runSuiteForFormat("_solid.7z", "7z", true)
	runSuiteForFormat("_nonsolid.7z", "7z", false)
}

func TestConvertSFXAndRecoverySidecar(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcFile := filepath.Join(tmp, "note.txt")
	const wantContent = "convert-sfx-and-pvrec-content\n"
	if err := os.WriteFile(srcFile, []byte(wantContent), 0o644); err != nil {
		t.Fatal(err)
	}

	srcTar := filepath.Join(tmp, "source.tar.zst")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: srcTar,
		Inputs:     []string{srcFile},
	}); err != nil {
		t.Fatal(err)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, srcTar, nil); err != nil {
		t.Fatal(err)
	}

	// 1. Convert .tar.zst -> encrypted .7z POSIX SFX + .pvrec
	sfx7z := filepath.Join(tmp, "converted.7z.sh")
	secret := "ConvertSFXPass#2026"
	res, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath:     sfx7z,
		FormatID:       "7z",
		CreateSFX:      true,
		SFXTarget:      "posix",
		SFXBanner:      "Converted 7z SFX",
		CreateRecovery: true,
		WriteOpts: vfs.WriteOptions{
			CodecID:        "lzma2",
			Level:          5,
			Solid:          true,
			Encryption:     vfs.EncryptAES256,
			EncryptHeaders: true,
			Password:       []byte(secret),
		},
	}, nil, nil)
	if err != nil || len(res.OutputFiles) != 1 || res.EntriesCount != 1 {
		t.Fatalf("ConvertOrEncryptActive 7z SFX+pvrec failed: err=%v res=%+v", err, res)
	}
	recPath := sfx7z + ".pvrec"
	vRep, err := recovery.Verify(ctx, sfx7z, recPath)
	if err != nil || !vRep.Repairable || len(vRep.DamagedData) > 0 {
		t.Fatalf("expected healthy .pvrec sidecar for converted 7z SFX: err=%v rep=%+v", err, vRep)
	}

	sessOut := engine.NewSession()
	defer sessOut.Close()
	if err := sessOut.OpenRootFile(ctx, sfx7z, vfs.StaticPassword(secret)); err != nil {
		t.Fatalf("OpenRootFile converted 7z SFX: %v", err)
	}
	info, ok := sessOut.InspectPhysicalInfo(false)
	if !ok || !info.IsSFX || info.FormatID != "7Z" || !info.HeaderEncrypted {
		t.Fatalf("unexpected converted 7z SFX info: ok=%v info=%+v", ok, info)
	}

	// 2. Convert -> ZIP Windows SFX + .pvrec
	sfxZip := filepath.Join(tmp, "converted_win.exe")
	if _, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath:     sfxZip,
		FormatID:       "zip",
		CreateSFX:      true,
		SFXTarget:      "windows",
		CreateRecovery: true,
		WriteOpts:      vfs.WriteOptions{CodecID: "deflate", Level: 5},
	}, nil, nil); err != nil {
		t.Fatalf("ConvertOrEncryptActive zip SFX+pvrec failed: %v", err)
	}
	if vr, err := recovery.Verify(ctx, sfxZip, sfxZip+".pvrec"); err != nil || len(vr.DamagedData) > 0 {
		t.Fatalf("expected healthy .pvrec for converted zip SFX: err=%v vr=%+v", err, vr)
	}

	// 3. Reject SFX with InPlace, SplitBytes > 0, or unsupported format ("tar")
	if _, err := sessOut.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		InPlace:   true,
		CreateSFX: true,
	}, nil, nil); err == nil {
		t.Fatal("expected error when CreateSFX and InPlace are both true")
	}
	if _, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: filepath.Join(tmp, "split_sfx.zip"),
		FormatID:   "zip",
		CreateSFX:  true,
		WriteOpts:  vfs.WriteOptions{SplitBytes: 1 << 20},
	}, nil, nil); err == nil || !strings.Contains(err.Error(), "split") {
		t.Fatalf("expected split SFX rejection, got %v", err)
	}
	if _, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: filepath.Join(tmp, "bad.tar"),
		FormatID:   "tar",
		CreateSFX:  true,
	}, nil, nil); err == nil {
		t.Fatal("expected error for SFX on tar format")
	}
}
