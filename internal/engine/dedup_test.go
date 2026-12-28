// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestFindDuplicatesActive(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "tree")
	_ = os.MkdirAll(filepath.Join(src, "a"), 0o755)
	_ = os.MkdirAll(filepath.Join(src, "b"), 0o755)
	dupBody := []byte("identical binary/text payload repeated across multiple folders in release bundle")
	_ = os.WriteFile(filepath.Join(src, "a", "lib.dat"), dupBody, 0o644)
	_ = os.WriteFile(filepath.Join(src, "b", "lib_copy.dat"), dupBody, 0o644)
	_ = os.WriteFile(filepath.Join(src, "unique.txt"), []byte("only one copy"), 0o644)

	arc := filepath.Join(tmp, "dups.zip")
	ctx := context.Background()
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: arc,
		Inputs:     []string{src},
		WriteOpts:  vfs.WriteOptions{Level: 3},
	}); err != nil {
		t.Fatal(err)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, arc, nil); err != nil {
		t.Fatal(err)
	}
	rep, err := sess.FindDuplicatesActive(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DuplicateGroups != 1 || rep.DuplicateFiles != 1 || rep.WastedBytes != int64(len(dupBody)) {
		t.Fatalf("unexpected dedup report: %+v", rep)
	}
	if rep.CandidatesHashed != 2 {
		t.Fatalf("expected O(1) size pre-filter to hash only 2 candidates, got %d", rep.CandidatesHashed)
	}
}
