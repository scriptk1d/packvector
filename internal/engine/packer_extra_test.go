// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/lz4"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzw"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/arj"
	_ "github.com/scriptk1d/packvector/pkg/format/cfb"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/deb"
	_ "github.com/scriptk1d/packvector/pkg/format/erofs"
	_ "github.com/scriptk1d/packvector/pkg/format/exfat"
	_ "github.com/scriptk1d/packvector/pkg/format/ext4"
	_ "github.com/scriptk1d/packvector/pkg/format/fat"
	_ "github.com/scriptk1d/packvector/pkg/format/hfsplus"
	_ "github.com/scriptk1d/packvector/pkg/format/lzh"
	_ "github.com/scriptk1d/packvector/pkg/format/rawstream"
	_ "github.com/scriptk1d/packvector/pkg/format/squashfs"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/udf"
	_ "github.com/scriptk1d/packvector/pkg/format/xar"
)

func TestPackFlattenDereferenceVerifyDeleteAndSeparate(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	// 1. Test FlattenPaths (success + duplicate basename collision check)
	srcA := filepath.Join(tmp, "treeA")
	subA := filepath.Join(srcA, "deep", "nested")
	if err := os.MkdirAll(subA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcA, "top.txt"), []byte("top-val"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subA, "leaf.txt"), []byte("leaf-val"), 0o644); err != nil {
		t.Fatal(err)
	}

	flatZip := filepath.Join(tmp, "flat.zip")
	resFlat, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath:    flatZip,
		Inputs:        []string{srcA},
		FlattenPaths:  true,
		TestAfterPack: true,
	})
	if err != nil || !resFlat.Verified || resFlat.EntriesCount != 2 {
		t.Fatalf("ExecutePack flatten+verify failed: res=%+v err=%v", resFlat, err)
	}
	sess := engine.NewSession()
	if err := sess.OpenRootFile(ctx, flatZip, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := sess.FindEntryByPath("leaf.txt"); !ok {
		t.Fatal("expected flattened entry 'leaf.txt'")
	}
	if _, ok := sess.FindEntryByPath("top.txt"); !ok {
		t.Fatal("expected flattened entry 'top.txt'")
	}
	_ = sess.Close()

	// Flatten duplicate collision check
	if err := os.WriteFile(filepath.Join(srcA, "leaf.txt"), []byte("dup"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath:   filepath.Join(tmp, "flat_dup.zip"),
		Inputs:       []string{srcA},
		FlattenPaths: true,
	}); err == nil || !strings.Contains(err.Error(), "collision") {
		t.Fatalf("expected flattened collision error, got %v", err)
	}
	_ = os.Remove(filepath.Join(srcA, "leaf.txt"))

	// 2. Test DereferenceSymlinks + circular directory symlink cycle protection
	targetFile := filepath.Join(tmp, "external_secret.txt")
	if err := os.WriteFile(targetFile, []byte("dereferenced-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	symSrc := filepath.Join(tmp, "sym_tree")
	if err := os.MkdirAll(filepath.Join(symSrc, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, filepath.Join(symSrc, "linked.txt")); err == nil {
		// Also create a cyclic symlink sym_tree/sub/loop -> sym_tree to verify cycle safety.
		_ = os.Symlink(symSrc, filepath.Join(symSrc, "sub", "loop"))

		derefTar := filepath.Join(tmp, "deref.tar.zst")
		resDeref, dErr := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath:          derefTar,
			Inputs:              []string{symSrc},
			DereferenceSymlinks: true,
			TestAfterPack:       true,
		})
		if dErr != nil || !resDeref.Verified {
			t.Fatalf("ExecutePack DereferenceSymlinks failed: res=%+v err=%v", resDeref, dErr)
		}
		s2 := engine.NewSession()
		if err := s2.OpenRootFile(ctx, derefTar, nil); err != nil {
			t.Fatal(err)
		}
		e, ok := s2.FindEntryByPath("sym_tree/linked.txt")
		if !ok || e.IsSymlink() {
			t.Fatalf("expected dereferenced regular file entry, got ok=%v entry=%+v", ok, e)
		}
		data, _, _, rErr := s2.ReadEntryPreviewWithLimit(ctx, e.ID, 4096)
		_ = s2.Close()
		if rErr != nil || string(data) != "dereferenced-body" {
			t.Fatalf("dereferenced file content mismatch: err=%v got=%q", rErr, string(data))
		}
	}

	// 3. Test DeleteSources after verified encrypted archive creation
	ephemeralDir := filepath.Join(tmp, "ephemeral")
	if err := os.MkdirAll(ephemeralDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f1 := filepath.Join(ephemeralDir, "one.txt")
	f2 := filepath.Join(ephemeralDir, "two.txt")
	_ = os.WriteFile(f1, []byte("delete-me-1"), 0o644)
	_ = os.WriteFile(f2, []byte("delete-me-2"), 0o644)

	sealed7z := filepath.Join(tmp, "sealed.7z")
	resDel, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath:    sealed7z,
		Inputs:        []string{f1, f2},
		DeleteSources: true,
		WriteOpts: vfs.WriteOptions{
			CodecID:        "lzma2",
			Level:          5,
			Solid:          true,
			Encryption:     vfs.EncryptAES256,
			EncryptHeaders: true,
			Password:       []byte("pack-clean-pwd"),
		},
	})
	if err != nil || !resDel.Verified || resDel.SourcesDeleted != 2 {
		t.Fatalf("ExecutePack DeleteSources failed: res=%+v err=%v", resDel, err)
	}
	if _, err := os.Stat(f1); !os.IsNotExist(err) {
		t.Fatalf("expected %s deleted after clean verification", f1)
	}
	if _, err := os.Stat(f2); !os.IsNotExist(err) {
		t.Fatalf("expected %s deleted after clean verification", f2)
	}

	// 4. Test ExecutePackEach (separate archive per input)
	sepOutDir := filepath.Join(tmp, "separate_out")
	if err := os.MkdirAll(sepOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	itemFile := filepath.Join(tmp, "solo.txt")
	_ = os.WriteFile(itemFile, []byte("solo-body"), 0o644)
	eachRes, err := engine.ExecutePackEach(ctx, engine.PackEachJob{
		OutputDir:     sepOutDir,
		FormatID:      "zip",
		TestAfterPack: true,
		Inputs:        []string{srcA, itemFile},
		WriteOpts:     vfs.WriteOptions{CodecID: "zstd", Level: 5},
	})
	if err != nil || len(eachRes.OutputFiles) != 2 || eachRes.TotalEntries != 6 || eachRes.TotalRawBytes != 24 {
		t.Fatalf("ExecutePackEach failed: res=%+v err=%v", eachRes, err)
	}
	if _, err := os.Stat(filepath.Join(sepOutDir, "treeA.zip")); err != nil {
		t.Fatalf("expected treeA.zip: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sepOutDir, "solo.zip")); err != nil {
		t.Fatalf("expected solo.zip: %v", err)
	}
}

func TestAllNewlyWritableFormatsEnginePackEditAndConvert(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	srcDir := filepath.Join(tmp, "bundle")
	subDir := filepath.Join(srcDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keepSrc := filepath.Join(srcDir, "keep.txt")
	dropSrc := filepath.Join(subDir, "drop.txt")
	addSrc := filepath.Join(tmp, "extra.txt")
	_ = os.WriteFile(keepSrc, []byte("keep-payload-123456"), 0o644)
	_ = os.WriteFile(dropSrc, []byte("drop-payload-654321"), 0o644)
	_ = os.WriteFile(addSrc, []byte("added-payload-abcdef"), 0o644)

	formats := []struct {
		name      string
		ext       string
		codecID   string
		keepCheck string
		dropCheck string
	}{
		{"xar", ".xar", "zlib", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"deb", ".deb", "zstd", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"lzh", ".lzh", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"arj", ".arj", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"cfb", ".cfb", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"squashfs", ".squashfs", "zstd", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"erofs", ".erofs", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"ext4", ".ext4", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"fat", ".fat", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"exfat", ".exfat", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"udf", ".udf", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"hfsplus", ".hfs", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"tar.Z", ".tar.Z", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
		{"tar.lzma", ".tar.lzma", "", "bundle/keep.txt", "bundle/sub/drop.txt"},
	}

	for _, tc := range formats {
		t.Run(tc.name, func(t *testing.T) {
			outFile := filepath.Join(tmp, "out_"+tc.name+tc.ext)
			res, err := engine.ExecutePack(ctx, engine.PackJob{
				OutputPath:    outFile,
				Inputs:        []string{srcDir},
				TestAfterPack: true,
				WriteOpts: vfs.WriteOptions{
					CodecID: tc.codecID,
					Level:   5,
				},
			})
			if err != nil || !res.Verified || res.EntriesCount < 2 {
				t.Fatalf("%s ExecutePack failed: res=%+v err=%v", tc.name, res, err)
			}

			sess := engine.NewSession()
			defer sess.Close()
			if err := sess.OpenRootFile(ctx, outFile, nil); err != nil {
				t.Fatalf("%s OpenRootFile: %v", tc.name, err)
			}
			writable, fid, why := sess.CanMutateInPlace()
			if !writable {
				t.Fatalf("%s CanMutateInPlace()=false (fid=%s): %s", tc.name, fid, why)
			}
			if _, ok := sess.FindEntryByPath(tc.keepCheck); !ok {
				t.Fatalf("%s missing initial %s", tc.name, tc.keepCheck)
			}

			// Mutate in-place: add extra.txt and delete bundle/sub/drop.txt.
			if _, err := sess.AddPathsToActive(ctx, "bundle", []string{addSrc}, nil, nil); err != nil {
				t.Fatalf("%s AddPathsToActive: %v", tc.name, err)
			}
			if _, err := sess.DeletePathsFromActive(ctx, []string{tc.dropCheck}, nil, nil); err != nil {
				t.Fatalf("%s DeletePathsFromActive: %v", tc.name, err)
			}
			_ = sess.Close()

			// Reopen fresh session to confirm persisted on-disk changes.
			verifySess := engine.NewSession()
			defer verifySess.Close()
			if err := verifySess.OpenRootFile(ctx, outFile, nil); err != nil {
				t.Fatalf("%s reopen: %v", tc.name, err)
			}
			if _, ok := verifySess.FindEntryByPath(tc.dropCheck); ok {
				t.Fatalf("%s expected deleted %s absent after mutate", tc.name, tc.dropCheck)
			}
			addedEnt, ok := verifySess.FindEntryByPath("bundle/extra.txt")
			if !ok {
				t.Fatalf("%s missing bundle/extra.txt after add", tc.name)
			}
			gotAdd, _, _, rErr := verifySess.ReadEntryPreviewWithLimit(ctx, addedEnt.ID, 4096)
			if rErr != nil || string(gotAdd) != "added-payload-abcdef" {
				t.Fatalf("%s added payload mismatch: err=%v got=%q", tc.name, rErr, string(gotAdd))
			}
			rep, tErr := verifySess.TestActiveIntegrity(ctx, nil, nil)
			if tErr != nil || len(rep.FailedEntries) > 0 {
				t.Fatalf("%s TestActiveIntegrity after mutate failed: rep=%+v err=%v", tc.name, rep, tErr)
			}
		})
	}

	// Verify standalone rawstream .Z & .lz plus compound .tar.lz / .cpio.lz round-trips and in-place mutation.
	rawZ := filepath.Join(tmp, "single.txt.Z")
	if res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath:    rawZ,
		Inputs:        []string{keepSrc},
		TestAfterPack: true,
	}); err != nil || !res.Verified {
		t.Fatalf("ExecutePack standalone .Z failed: res=%+v err=%v", res, err)
	}
	rawLZ := filepath.Join(tmp, "single.txt.lz")
	if res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath:    rawLZ,
		Inputs:        []string{keepSrc},
		TestAfterPack: true,
	}); err != nil || !res.Verified {
		t.Fatalf("ExecutePack standalone .lz failed: res=%+v err=%v", res, err)
	}
	tarLZ := filepath.Join(tmp, "bundle.tar.lz")
	if res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath:    tarLZ,
		Inputs:        []string{keepSrc, addSrc},
		TestAfterPack: true,
	}); err != nil || !res.Verified || res.EntriesCount != 2 {
		t.Fatalf("ExecutePack .tar.lz failed: res=%+v err=%v", res, err)
	}
	cpioLZ := filepath.Join(tmp, "bundle.cpio.lz")
	if res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath:    cpioLZ,
		Inputs:        []string{keepSrc},
		TestAfterPack: true,
	}); err != nil || !res.Verified {
		t.Fatalf("ExecutePack .cpio.lz failed: res=%+v err=%v", res, err)
	}
	lzSess := engine.NewSession()
	defer lzSess.Close()
	if err := lzSess.OpenRootFile(ctx, tarLZ, nil); err != nil {
		t.Fatalf("OpenRootFile .tar.lz: %v", err)
	}
	if renamed, err := lzSess.BatchRenamePathsInActive(ctx, engine.BatchRenameRule{
		Paths:  []string{"keep.txt", "extra.txt"},
		Prefix: "lz_",
	}, nil, nil); err != nil || renamed != 2 {
		t.Fatalf("BatchRenamePathsInActive on .tar.lz: renamed=%d err=%v", renamed, err)
	}
	if _, ok := lzSess.FindEntryByPath("lz_keep.txt"); !ok {
		t.Fatal("expected lz_keep.txt inside .tar.lz after in-place batch rename")
	}

	convSess := engine.NewSession()
	defer convSess.Close()
	if err := convSess.OpenRootFile(ctx, filepath.Join(tmp, "out_squashfs.squashfs"), nil); err != nil {
		t.Fatalf("open squashfs for convert: %v", err)
	}
	convOut := filepath.Join(tmp, "converted.udf")
	convRes, err := convSess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: convOut,
	}, nil, nil)
	if err != nil || len(convRes.OutputFiles) != 1 {
		t.Fatalf("ConvertOrEncryptActive squashfs->udf failed: res=%+v err=%v", convRes, err)
	}
	udfSess := engine.NewSession()
	defer udfSess.Close()
	if err := udfSess.OpenRootFile(ctx, convOut, nil); err != nil {
		t.Fatalf("open converted udf: %v", err)
	}
	if _, ok := udfSess.FindEntryByPath("bundle/extra.txt"); !ok {
		t.Fatalf("expected converted udf to retain mutated bundle/extra.txt")
	}

	// Verify wrapper guard: renaming squashfs to .appimage keeps in-place mutation disabled.
	appImg := filepath.Join(tmp, "wrapped.AppImage")
	if rawBytes, err := os.ReadFile(filepath.Join(tmp, "out_squashfs.squashfs")); err == nil {
		if err := os.WriteFile(appImg, rawBytes, 0o644); err == nil {
			wrapSess := engine.NewSession()
			if err := wrapSess.OpenRootFile(ctx, appImg, nil); err == nil {
				if writable, _, _ := wrapSess.CanMutateInPlace(); writable {
					t.Errorf("expected .AppImage wrapper extension to forbid in-place mutation")
				}
			}
			_ = wrapSess.Close()
		}
	}
}
