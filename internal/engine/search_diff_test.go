// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func buildTestZipBytes(t *testing.T, files map[string]string, encPwd string) []byte {
	t.Helper()
	var buf bytes.Buffer
	wOpts := vfs.WriteOptions{CodecID: "deflate", Level: 5}
	if encPwd != "" {
		wOpts.Encryption = vfs.EncryptAES256
		wOpts.Password = []byte(encPwd)
	}
	aw, err := vfs.DefaultRegistry.Create(context.Background(), "zip", &buf, wOpts)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	for p, body := range files {
		ew, err := aw.CreateEntry(context.Background(), vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(body)),
			Mode:             0o644,
		})
		if err != nil {
			t.Fatalf("create entry %s: %v", p, err)
		}
		if _, err := ew.Write([]byte(body)); err != nil {
			t.Fatalf("write entry %s: %v", p, err)
		}
		if err := ew.Close(); err != nil {
			t.Fatalf("close entry %s: %v", p, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func TestSearchActiveSubstringGlobRegexAndFilters(t *testing.T) {
	ctx := context.Background()
	data := buildTestZipBytes(t, map[string]string{
		"README.md":            "# PackVector\n",
		"config/app.toml":      "env = 'prod'\n",
		"config/nested.zip":    "PK\x05\x06" + strings.Repeat("\x00", 18),
		"src/engine/search.go": "package engine\n// search engine\n",
		"src/ui/search_bar.go": "package ui\n",
	}, "secret123")

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootMemory(ctx, "repo.zip", data, vfs.StaticPassword("secret123")); err != nil {
		t.Fatalf("open memory zip: %v", err)
	}

	// 1. Substring + relevance ranking (exact basename beats prefix/contains).
	res := sess.SearchActive(engine.SearchOptions{Query: "search.go", Scope: engine.SearchScopeFiles})
	if res.TotalMatched != 1 || res.Matches[0].Row.FullPath != "src/engine/search.go" || res.Matches[0].ParentDir != "src/engine" {
		t.Fatalf("unexpected exact search result: %+v", res)
	}

	// 2. Glob search across nested folders.
	globRes := sess.SearchActive(engine.SearchOptions{Query: "*.go", Scope: engine.SearchScopeFiles})
	if globRes.TotalMatched != 2 {
		t.Fatalf("expected 2 *.go matches, got %d", globRes.TotalMatched)
	}

	// 3. Regex search + invalid regex reporting.
	reRes := sess.SearchActive(engine.SearchOptions{Query: `^config/.*\.toml$`, UseRegex: true, Scope: engine.SearchScopeFiles})
	if reRes.TotalMatched != 1 || reRes.Matches[0].Row.FullPath != "config/app.toml" {
		t.Fatalf("unexpected regex result: %+v", reRes)
	}
	badRe := sess.SearchActive(engine.SearchOptions{Query: "[unclosed", UseRegex: true})
	if badRe.QueryError == "" {
		t.Fatal("expected QueryError for invalid regex")
	}

	// 4. Encrypted + Nested + Implicit Directory filters.
	encRes := sess.SearchActive(engine.SearchOptions{OnlyEncrypted: true, Scope: engine.SearchScopeFiles})
	if encRes.TotalMatched != 5 {
		t.Fatalf("expected all 5 encrypted files matched, got %d", encRes.TotalMatched)
	}
	nestedRes := sess.SearchActive(engine.SearchOptions{OnlyNested: true})
	if nestedRes.TotalMatched != 1 || nestedRes.Matches[0].Row.FullPath != "config/nested.zip" {
		t.Fatalf("expected 1 nested archive match, got %+v", nestedRes)
	}
	dirRes := sess.SearchActive(engine.SearchOptions{Query: "engine", Scope: engine.SearchScopeDirs})
	if dirRes.TotalMatched != 1 || !dirRes.Matches[0].Row.IsDir || dirRes.Matches[0].Row.Name != "engine" {
		t.Fatalf("expected implicit folder 'src/engine' match, got %+v", dirRes)
	}
}

func TestDiffSessionsAndUnifiedLineDiff(t *testing.T) {
	ctx := context.Background()
	zipA := buildTestZipBytes(t, map[string]string{
		"same.txt":    "unchanged\n",
		"old.txt":     "removed\n",
		"config.toml": "version = 1\nhost = 'localhost'\nport = 8080\n",
	}, "")
	zipB := buildTestZipBytes(t, map[string]string{
		"same.txt":    "unchanged\n",
		"new.txt":     "added payload\n",
		"config.toml": "version = 2\nhost = 'localhost'\nport = 9090\n",
	}, "")

	sessA := engine.NewSession()
	defer sessA.Close()
	if err := sessA.OpenRootMemory(ctx, "v1.zip", zipA, nil); err != nil {
		t.Fatal(err)
	}
	sessB := engine.NewSession()
	defer sessB.Close()
	if err := sessB.OpenRootMemory(ctx, "v2.zip", zipB, nil); err != nil {
		t.Fatal(err)
	}

	rep, err := engine.DiffSessions(sessA, sessB)
	if err != nil {
		t.Fatalf("DiffSessions: %v", err)
	}
	if rep.Added != 1 || rep.Removed != 1 || rep.Modified != 1 || rep.Unchanged != 1 {
		t.Fatalf("unexpected diff counts: %+v", rep)
	}
	if !rep.HasChanges() {
		t.Fatal("expected HasChanges()=true")
	}

	// Verify unified line diff produces hunk header + removed/added lines.
	lines := engine.ComputeUnifiedLineDiff(
		"line1\nversion = 1\nhost = 'localhost'\nport = 8080\n",
		"line1\nversion = 2\nhost = 'localhost'\nport = 9090\n",
		2,
	)
	var sawHunk, sawDel, sawAdd bool
	for _, ln := range lines {
		switch ln.Op {
		case '@':
			sawHunk = true
		case '-':
			if ln.Text == "version = 1" {
				sawDel = true
			}
		case '+':
			if ln.Text == "version = 2" {
				sawAdd = true
			}
		}
	}
	if !sawHunk || !sawDel || !sawAdd {
		t.Fatalf("unexpected unified diff lines: %+v", lines)
	}
	if identical := engine.ComputeUnifiedLineDiff("abc\ndef", "abc\ndef", 2); len(identical) != 0 {
		t.Fatalf("expected empty diff for identical texts, got %d lines", len(identical))
	}
}
