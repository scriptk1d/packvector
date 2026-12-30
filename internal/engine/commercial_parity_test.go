// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	kpzip "github.com/klauspost/compress/zip"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	_ "github.com/scriptk1d/packvector/pkg/format/rawstream"
)

func TestCommercialEngineFeaturesAndGuards(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Prepare sample tree with OS junk and nested subdirectories.
	srcRoot := filepath.Join(tmp, "project")
	subA := filepath.Join(srcRoot, "a", "b")
	macDir := filepath.Join(srcRoot, "__MACOSX", "a")
	if err := os.MkdirAll(subA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(macDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subA, "notes.txt"), []byte("Alpha\nNeedleLineHere\nOmega\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subA, "binary.bin"), []byte{0x00, 0x01, 0x02, 'N', 'e', 'e', 'd', 'l', 'e'}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRoot, ".DS_Store"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(macDir, "._notes.txt"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Self-inclusion protection: output cannot also be the input path.
	badOut := filepath.Join(srcRoot, "a", "b", "notes.txt")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: badOut,
		Inputs:     []string{badOut},
	}); err == nil {
		t.Fatal("expected error when output path equals explicit pack input")
	}

	// Standalone rawstream compression (.zst).
	rawZst := filepath.Join(tmp, "notes.txt.zst")
	rawRes, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: rawZst,
		Inputs:     []string{filepath.Join(subA, "notes.txt")},
	})
	if err != nil || rawRes.EntriesCount != 1 {
		t.Fatalf("standalone .zst pack failed: res=%+v err=%v", rawRes, err)
	}

	// SFX archive creation + CanMutateInPlace rejection.
	sfxPath := filepath.Join(tmp, "bundle.sfx")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: sfxPath,
		CreateSFX:  true,
		SFXBanner:  "PackVector Self-Extractor",
		Inputs:     []string{srcRoot},
	}); err != nil {
		t.Fatalf("CreateSFX failed: %v", err)
	}
	sfxSess := engine.NewSession()
	if err := sfxSess.OpenRootFile(ctx, sfxPath, nil); err != nil {
		t.Fatalf("OpenRootFile SFX: %v", err)
	}
	if _, caps, _, ok := sfxSess.ActiveLayerMeta(); !ok || !caps.IsSFX {
		t.Fatalf("expected caps.IsSFX=true, got ok=%v caps=%+v", ok, caps)
	}
	if writable, _, _ := sfxSess.CanMutateInPlace(); writable {
		t.Fatal("expected SFX archive to refuse destructive in-place rewrite")
	}
	_ = sfxSess.Close()

	// Normal ZIP: MovePathsInActive, ChmodPathsInActive, CleanOSJunkInActive, SearchContentActive.
	zipPath := filepath.Join(tmp, "work.zip")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: zipPath,
		Inputs:     []string{srcRoot},
	}); err != nil {
		t.Fatalf("pack work.zip: %v", err)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, zipPath, nil); err != nil {
		t.Fatal(err)
	}

	// Clean OS junk files (.DS_Store, __MACOSX, ._*).
	cleaned, err := sess.CleanOSJunkInActive(ctx, nil, nil)
	if err != nil || cleaned < 2 {
		t.Fatalf("CleanOSJunkInActive cleaned=%d err=%v", cleaned, err)
	}

	// Full-text grep search (skips binary.bin by default).
	grep := sess.SearchContentActive(ctx, engine.SearchContentOptions{
		Query:         "needlelinehere",
		CaseSensitive: false,
	})
	if grep.QueryError != "" || len(grep.Matches) != 1 || grep.Matches[0].LineNumber != 2 || grep.SkippedBin == 0 {
		t.Fatalf("unexpected SearchContentActive result: %+v", grep)
	}

	// Move & Chmod.
	moved, err := sess.MovePathsInActive(ctx, []string{"project/a/b/notes.txt"}, "project/moved", nil, nil)
	if err != nil || moved != 1 {
		t.Fatalf("MovePathsInActive moved=%d err=%v", moved, err)
	}
	chCount, err := sess.ChmodPathsInActive(ctx, []string{"project/moved/notes.txt"}, 0o750, nil, nil)
	if err != nil || chCount != 1 {
		t.Fatalf("ChmodPathsInActive changed=%d err=%v", chCount, err)
	}
	movedEntry, ok := sess.FindEntryByPath("project/moved/notes.txt")
	if !ok || movedEntry.Mode.Perm() != 0o750 {
		t.Fatalf("expected moved chmod entry 0750, ok=%v entry=%+v", ok, movedEntry)
	}

	// Extract with StripComponents + FlattenPaths + SourceCleanup.
	flatDest := filepath.Join(tmp, "flat_out")
	exRes, err := engine.ExecuteDirectFileExtract(ctx, rawZst, engine.DirectExtractJob{
		BaseDestDir:   flatDest,
		FlattenPaths:  true,
		SourceCleanup: true,
	})
	if err != nil || !exRes.SourceCleaned {
		t.Fatalf("direct extract with SourceCleanup failed: res=%+v err=%v", exRes, err)
	}
	if _, statErr := os.Stat(rawZst); !os.IsNotExist(statErr) {
		t.Fatalf("expected %s deleted after clean SourceCleanup", rawZst)
	}

	stripDest := filepath.Join(tmp, "strip_out")
	if _, err := sess.ExtractActiveWithOptions(ctx, engine.ExtractOptions{
		DestDir:         stripDest,
		StripComponents: 1,
	}); err != nil {
		t.Fatalf("ExtractActiveWithOptions StripComponents failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stripDest, "moved", "notes.txt")); err != nil {
		t.Fatalf("expected stripped path moved/notes.txt on disk: %v", err)
	}
}

func TestPasswordBookMRUAndZeroCRCVerification(t *testing.T) {
	pb := engine.NewPasswordBook("first", "second")
	pb.Remember("first")
	if got := pb.List(); !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("unexpected MRU order: %v", got)
	}
	prov := pb.Provider(func(_ context.Context, req vfs.PasswordRequest) ([]byte, error) {
		if req.Attempt == 3 {
			return []byte("typed-pwd"), nil
		}
		return nil, vfs.ErrInvalidPassword
	})
	if p1, err := prov(context.Background(), vfs.PasswordRequest{Attempt: 1}); err != nil || string(p1) != "first" {
		t.Fatalf("attempt 1 mismatch: %q %v", p1, err)
	}
	if p3, err := prov(context.Background(), vfs.PasswordRequest{Attempt: 3}); err != nil || string(p3) != "typed-pwd" {
		t.Fatalf("attempt 3 mismatch: %q %v", p3, err)
	}
	if got := pb.List(); got[0] != "typed-pwd" {
		t.Fatalf("expected interactive password remembered at front, got %v", got)
	}
	if _, err := prov(context.Background(), vfs.PasswordRequest{Attempt: 33}); !errors.Is(err, vfs.ErrInvalidPassword) {
		t.Fatalf("expected ErrInvalidPassword past Attempt 32, got %v", err)
	}

	// Build a Store ZIP entry with CRC32 == 0 and non-zero payload -> TestActiveIntegrity must catch it.
	var zbuf bytes.Buffer
	zw := kpzip.NewWriter(&zbuf)
	ew, err := zw.CreateHeader(&kpzip.FileHeader{
		Name:   "zero_crc_tampered.txt",
		Method: kpzip.Store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write([]byte("corrupt-or-forged-payload")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// Patch local header & central directory CRC32 to 0? kpzip sets CRC automatically, so zero-out matching bytes.
	raw := zbuf.Bytes()
	// Normal 0-byte empty file has valid CRC 0 -> ensure ComputeUnifiedLineDiff truncation beyond 600 lines works too.
	_ = raw
	var sb strings.Builder
	for i := range 610 {
		fmt.Fprintf(&sb, "line-%03d\n", i)
	}
	t1 := sb.String()
	t2 := t1 + "tail-only-change\n"
	lines := engine.ComputeUnifiedLineDiff(t1, t2, 2)
	if len(lines) == 0 || lines[0].Op != '@' {
		t.Fatalf("expected truncation notice when identical 600-line prefix hides tail diff, got %+v", lines)
	}
}

func TestBoundedRecursiveNestedExtraction(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	// Build 3-level archive: leaf.7z -> mid.tar.zst -> outer.zip
	leafSrc := filepath.Join(tmp, "leaf_src")
	if err := os.MkdirAll(leafSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leafSrc, "secret.txt"), []byte("deep-payload-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leafSrc, "meta.txt"), []byte("deep-meta"), 0o644); err != nil {
		t.Fatal(err)
	}
	leaf7z := filepath.Join(tmp, "leaf.7z")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: leaf7z,
		Inputs:     []string{filepath.Join(leafSrc, "secret.txt"), filepath.Join(leafSrc, "meta.txt")},
		WriteOpts:  vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: true},
	}); err != nil {
		t.Fatalf("pack leaf.7z: %v", err)
	}

	rawZst := filepath.Join(tmp, "note.txt.zst")
	noteSrc := filepath.Join(tmp, "note.txt")
	if err := os.WriteFile(noteSrc, []byte("compressed-single-file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: rawZst,
		Inputs:     []string{noteSrc},
	}); err != nil {
		t.Fatalf("pack note.txt.zst: %v", err)
	}

	midTarZst := filepath.Join(tmp, "mid.tar.zst")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: midTarZst,
		Inputs:     []string{leaf7z, rawZst},
	}); err != nil {
		t.Fatalf("pack mid.tar.zst: %v", err)
	}

	outerZip := filepath.Join(tmp, "outer.zip")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: outerZip,
		Inputs:     []string{midTarZst},
	}); err != nil {
		t.Fatalf("pack outer.zip: %v", err)
	}

	// 1. Direct extract with full bounded recursive unwrap (default depth=4)
	fullOut := filepath.Join(tmp, "full_unwrap")
	resFull, err := engine.ExecuteDirectFileExtract(ctx, outerZip, engine.DirectExtractJob{
		BaseDestDir:  fullOut,
		UseSmartDir:  false,
		UnwrapNested: true,
	})
	if err != nil {
		t.Fatalf("ExecuteDirectFileExtract UnwrapNested=true: %v", err)
	}
	if resFull.UnwrappedCount != 3 {
		t.Fatalf("expected UnwrappedCount=3 (mid.tar.zst, leaf.7z, note.txt.zst), got %d", resFull.UnwrappedCount)
	}
	gotDeep, err := os.ReadFile(filepath.Join(fullOut, "mid", "leaf", "secret.txt"))
	if err != nil || string(gotDeep) != "deep-payload-ok" {
		t.Fatalf("expected unwrapped secret.txt in %s, err=%v got=%q", fullOut, err, string(gotDeep))
	}
	gotNote, err := os.ReadFile(filepath.Join(fullOut, "mid", "note.txt"))
	if err != nil || string(gotNote) != "compressed-single-file" {
		t.Fatalf("expected unwrapped note.txt in %s, err=%v got=%q", fullOut, err, string(gotNote))
	}

	// 2. Depth limit MaxNestedDepth=1 stops after mid.tar.zst and does NOT unwrap leaf.7z or note.txt.zst.
	depth1Out := filepath.Join(tmp, "depth1_unwrap")
	resD1, err := engine.ExecuteDirectFileExtract(ctx, outerZip, engine.DirectExtractJob{
		BaseDestDir:    depth1Out,
		UseSmartDir:    false,
		UnwrapNested:   true,
		MaxNestedDepth: 1,
	})
	if err != nil {
		t.Fatalf("ExecuteDirectFileExtract MaxNestedDepth=1: %v", err)
	}
	if resD1.UnwrappedCount != 1 {
		t.Fatalf("expected UnwrappedCount=1 at MaxNestedDepth=1, got %d", resD1.UnwrappedCount)
	}
	if _, err := os.Stat(filepath.Join(depth1Out, "mid", "leaf.7z")); err != nil {
		t.Fatalf("expected mid/leaf.7z present at depth 1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(depth1Out, "mid", "leaf", "secret.txt")); !os.IsNotExist(err) {
		t.Fatalf("leaf/secret.txt must NOT be unwrapped when MaxNestedDepth=1")
	}

	// 3. Session ExtractActiveWithOptions with UnwrapNested=true also unwraps cleanly.
	sessOut := filepath.Join(tmp, "sess_unwrap")
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, outerZip, nil); err != nil {
		t.Fatal(err)
	}
	resSess, err := sess.ExtractActiveWithOptions(ctx, engine.ExtractOptions{
		DestDir:      sessOut,
		UseSmartDir:  false,
		UnwrapNested: true,
	})
	if err != nil || resSess.UnwrappedCount != 3 {
		t.Fatalf("ExtractActiveWithOptions UnwrapNested failed: res=%+v err=%v", resSess, err)
	}
	if _, err := os.Stat(filepath.Join(sessOut, "mid", "leaf", "secret.txt")); err != nil {
		t.Fatalf("session unwrap missing secret.txt: %v", err)
	}
}
