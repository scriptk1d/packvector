// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type stubArchiveReader struct {
	entries []vfs.Entry
	bodies  map[vfs.EntryID][]byte
	solid   bool
}

func (s *stubArchiveReader) Open(name string) (fs.File, error) { return vfs.OpenFSByPath(s, name) }
func (s *stubArchiveReader) Caps() vfs.ReaderCaps {
	topo := vfs.TopologyRandomAccess
	if s.solid {
		topo = vfs.TopologySolidStream
	}
	return vfs.ReaderCaps{FormatID: "stub", Topology: topo}
}
func (s *stubArchiveReader) Comment() string      { return "" }
func (s *stubArchiveReader) Entries() []vfs.Entry { return s.entries }
func (s *stubArchiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(s.bodies[id])), nil
}
func (s *stubArchiveReader) ExtractBatch(ctx context.Context, ids []vfs.EntryID, sink vfs.EntrySink) error {
	idSet := make(map[vfs.EntryID]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}
	for i := range s.entries {
		e := &s.entries[i]
		if len(ids) > 0 && !idSet[e.ID] {
			continue
		}
		if err := sink.ConsumeEntry(ctx, e, bytes.NewReader(s.bodies[e.ID])); err != nil {
			return err
		}
	}
	return nil
}
func (s *stubArchiveReader) Close() error { return nil }

func TestSecurity_ConflictPoliciesAndSmartRoot(t *testing.T) {
	policies := []struct {
		raw  string
		want ConflictPolicy
	}{
		{"ask", ConflictPolicyAsk},
		{"overwrite", ConflictPolicyOverwriteAll},
		{"skip", ConflictPolicySkipExisting},
		{"older", ConflictPolicyOverwriteOlder},
		{"identical", ConflictPolicySkipIdentical},
		{"rename", ConflictPolicyAutoRenameNew},
		{"rename_existing", ConflictPolicyAutoRenameExisting},
		{"abort", ConflictPolicyAbort},
		{"unknown-xyz", ConflictPolicyDefault},
	}
	for _, tc := range policies {
		got := ParseConflictPolicy(tc.raw)
		if got != tc.want {
			t.Errorf("ParseConflictPolicy(%q) = %v, want %v", tc.raw, got, tc.want)
		}
		if got.String() == "" {
			t.Errorf("ConflictPolicy(%v).String() returned empty", got)
		}
	}

	tmp := t.TempDir()
	// Scattered top-level files should wrap into archive-named subfolder.
	scattered := []vfs.Entry{
		{ID: 1, Path: "a.txt", Mode: 0o644},
		{ID: 2, Path: "b.txt", Mode: 0o644},
	}
	plan, err := PlanSmartRoot(tmp, "bundle.tar.gz", scattered)
	if err != nil {
		t.Fatalf("PlanSmartRoot scattered: %v", err)
	}
	if !plan.WrappedInSub || !strings.HasSuffix(plan.FinalDestDir, "bundle") {
		t.Fatalf("expected wrapped subdir 'bundle', got %+v", plan)
	}

	// Single top-level folder should NOT wrap.
	singleDir := []vfs.Entry{
		{ID: 1, Path: "proj/readme.md", Mode: 0o644},
		{ID: 2, Path: "proj/src/main.go", Mode: 0o644},
	}
	plan2, err := PlanSmartRoot(tmp, "proj.zip", singleDir)
	if err != nil {
		t.Fatalf("PlanSmartRoot singleDir: %v", err)
	}
	if plan2.WrappedInSub {
		t.Fatalf("expected no wrapping for single top-level folder, got %+v", plan2)
	}

	if got := StripArchiveExtensions("release.tar.zst"); got != "release" {
		t.Errorf("StripArchiveExtensions(release.tar.zst) = %q", got)
	}
	if got := FormatAutoRenameCandidate("dir/file.txt", 2); got != "dir/file (2).txt" {
		t.Errorf("FormatAutoRenameCandidate = %q", got)
	}
}

func TestSecurity_RootWriterConflictModesAndBuffered(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	existing := filepath.Join(tmp, "hello.txt")
	if err := os.WriteFile(existing, []byte("OLD-DATA"), 0o644); err != nil {
		t.Fatalf("write existing: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(existing, oldTime, oldTime)

	// 1. ConflictPolicyAutoRenameNew
	rw, err := NewRootWriter(tmp, RootWriterOptions{Policy: ConflictPolicyAutoRenameNew})
	if err != nil {
		t.Fatalf("NewRootWriter: %v", err)
	}
	if !rw.ThreadSafe() {
		t.Errorf("expected ThreadSafe() == true")
	}
	entry := &vfs.Entry{ID: 1, Path: "hello.txt", Mode: 0o644, UncompressedSize: 8, ModTime: time.Now()}
	if err := rw.ConsumeBufferedEntry(ctx, entry, []byte("NEW-DATA")); err != nil {
		t.Fatalf("ConsumeBufferedEntry rename new: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "hello (1).txt")); err != nil {
		t.Fatalf("expected auto-renamed file hello (1).txt: %v", err)
	}

	// 2. ConflictPolicyAutoRenameExisting
	rw2, err := NewRootWriter(tmp, RootWriterOptions{Policy: ConflictPolicyAutoRenameExisting})
	if err != nil {
		t.Fatalf("NewRootWriter rename existing: %v", err)
	}
	if err := rw2.ConsumeEntry(ctx, entry, bytes.NewReader([]byte("REPLACED"))); err != nil {
		t.Fatalf("ConsumeEntry rename existing: %v", err)
	}
	got, _ := os.ReadFile(existing)
	if string(got) != "REPLACED" {
		t.Fatalf("expected REPLACED at existing path, got %q", string(got))
	}

	// 3. ConflictPolicySkipIdentical (same size + CRC)
	rw3, err := NewRootWriter(tmp, RootWriterOptions{Policy: ConflictPolicySkipIdentical})
	if err != nil {
		t.Fatalf("NewRootWriter skip identical: %v", err)
	}
	if err := rw3.ConsumeEntry(ctx, entry, bytes.NewReader([]byte("REPLACED"))); err != nil {
		t.Fatalf("ConsumeEntry skip identical: %v", err)
	}
	if rw3.SkippedConflicts() == 0 {
		t.Errorf("expected SkippedConflicts > 0 for identical file")
	}

	// 4. ConflictPolicyOverwriteOlder with older incoming file -> skip
	rw4, err := NewRootWriter(tmp, RootWriterOptions{Policy: ConflictPolicyOverwriteOlder})
	if err != nil {
		t.Fatalf("NewRootWriter overwrite older: %v", err)
	}
	olderEntry := &vfs.Entry{ID: 2, Path: "hello.txt", Mode: 0o644, UncompressedSize: 8, ModTime: time.Now().Add(-24 * time.Hour)}
	if err := rw4.ConsumeEntry(ctx, olderEntry, bytes.NewReader([]byte("ANCIENT!"))); err != nil {
		t.Fatalf("ConsumeEntry overwrite older: %v", err)
	}
	if rw4.BrokenFiles() != 0 {
		t.Errorf("expected 0 broken files, got %d", rw4.BrokenFiles())
	}

	// 5. ConflictPolicyAbort
	rw5, err := NewRootWriter(tmp, RootWriterOptions{Policy: ConflictPolicyAbort})
	if err != nil {
		t.Fatalf("NewRootWriter abort: %v", err)
	}
	if err := rw5.ConsumeEntry(ctx, entry, bytes.NewReader([]byte("ABORT-ME"))); err == nil {
		t.Errorf("expected error for ConflictPolicyAbort on existing file")
	}

	// 6. Origin stamp & xattr helpers.
	stamp := CaptureOriginStamp(existing)
	ApplyOriginStamp(existing, stamp)
	xattrs := ReadSafeUserXattrs(existing)
	RestoreSafeUserXattrs(existing, xattrs)
}

func TestSecurity_RuleEngineAndStreamAudit(t *testing.T) {
	eng := NewRuleEngine()
	if yamlTxt := BuiltinRulesYAML(); !strings.Contains(yamlTxt, "id:") {
		t.Fatalf("BuiltinRulesYAML looks empty")
	}
	if len(eng.rules) == 0 {
		t.Fatalf("expected built-in rules in NewRuleEngine")
	}
	firstID := eng.rules[0].ID
	eng.SetRuleEnabled(firstID, false)
	eng.SetRuleEnabled(firstID, true)

	elfMagic := append([]byte{0x7F, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte{0}, 64)...)
	entries := []vfs.Entry{
		{ID: 0, Path: "invoice.pdf", Mode: 0o644, UncompressedSize: int64(len(elfMagic)), CompressedSize: 32},
		{ID: 1, Path: "notes.txt", Mode: 0o644, UncompressedSize: 12, CompressedSize: 12},
		{ID: 2, Path: "../escape.sh", Mode: 0o755, UncompressedSize: 10, CompressedSize: 10},
		{ID: 3, Path: "dir/", Mode: fs.ModeDir | 0o755},
	}
	report := ScanEntriesWithEngine(entries, 100.0, eng)
	if report.Level == RiskClean {
		t.Errorf("expected non-clean risk level for traversal entry, got %v", report.Level)
	}

	bodies := map[vfs.EntryID][]byte{
		0: elfMagic,
		1: []byte("hello world!"),
		2: []byte("#!/bin/sh\n"),
	}
	for _, solid := range []bool{false, true} {
		reader := &stubArchiveReader{entries: entries, bodies: bodies, solid: solid}
		res, err := AuditStreamWithRules(context.Background(), reader, eng, nil, 100, func(_, _ int) {})
		if err != nil {
			t.Fatalf("AuditStreamWithRules(solid=%v): %v", solid, err)
		}
		if len(res.Rows) < 2 {
			t.Errorf("AuditStreamWithRules(solid=%v): expected >= 2 rows, got %d", solid, len(res.Rows))
		}
		hashes, err := AuditHashes(context.Background(), reader, nil, 2)
		if err != nil {
			t.Fatalf("AuditHashes(solid=%v): %v", solid, err)
		}
		if len(hashes) < 2 {
			t.Errorf("expected >= 2 hash rows, got %d", len(hashes))
		}
	}

	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("a.txt")
	_, _ = w.Write([]byte("hi"))
	_ = zw.Close()
	_, _ = DetectExtensionSpoofing(&vfs.Entry{Path: "readme.txt", Mode: 0o644}, zb.Bytes())
}
