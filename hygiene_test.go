// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package packvector_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

const requiredSPDX = "// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0"

func containsCJK(s string) (rune, bool) {
	for _, r := range s {
		if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) ||
			(r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFFEF) {
			return r, true
		}
	}
	return 0, false
}

func TestZeroCJKInAllCommentsAndSourceFiles(t *testing.T) {
	fset := token.NewFileSet()
	goCount := 0

	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "screenshots" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}

		ext := filepath.Ext(d.Name())
		if ext == ".go" {
			goCount++
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
			content := string(raw)
			if !strings.HasPrefix(content, requiredSPDX) {
				t.Errorf("%s is missing required SPDX license header", p)
			}

			fileAST, err := parser.ParseFile(fset, p, raw, parser.ParseComments)
			if err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			for _, cg := range fileAST.Comments {
				for _, c := range cg.List {
					if r, bad := containsCJK(c.Text); bad {
						pos := fset.Position(c.Pos())
						t.Errorf("%s:%d: forbidden CJK character %q (%U) in comment: %s",
							pos.Filename, pos.Line, r, r, c.Text)
					}
				}
			}
			if r, bad := containsCJK(content); bad {
				t.Errorf("%s: forbidden CJK character %q (%U) in source file", p, r, r)
			}
		} else if ext == ".md" || ext == ".yml" || ext == ".yaml" {
			if strings.HasSuffix(d.Name(), ".zh-CN.md") {
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
			if r, bad := containsCJK(string(raw)); bad {
				t.Errorf("%s: forbidden CJK character %q (%U)", p, r, r)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
	if goCount < 25 {
		t.Fatalf("expected at least 25 Go files scanned, got %d", goCount)
	}
}

func TestZeroSiblingCouplingAndHeadlessEngineIsolation(t *testing.T) {
	fset := token.NewFileSet()

	checkNoPrefix := func(dirRoot, forbiddenPrefix string) {
		entries, err := os.ReadDir(dirRoot)
		if err != nil {
			t.Fatalf("readdir %s: %v", dirRoot, err)
		}
		for _, sub := range entries {
			if !sub.IsDir() {
				continue
			}
			subDir := filepath.Join(dirRoot, sub.Name())
			files, err := os.ReadDir(subDir)
			if err != nil {
				t.Fatalf("readdir %s: %v", subDir, err)
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasSuffix(f.Name(), ".go") {
					continue
				}
				fp := filepath.Join(subDir, f.Name())
				astFile, err := parser.ParseFile(fset, fp, nil, parser.ImportsOnly)
				if err != nil {
					t.Fatalf("parse imports %s: %v", fp, err)
				}
				for _, imp := range astFile.Imports {
					impPath := strings.Trim(imp.Path.Value, `"`)
					if strings.HasPrefix(impPath, forbiddenPrefix) {
						t.Errorf("driver %s must have zero sibling coupling, but imports %q", fp, impPath)
					}
				}
			}
		}
	}

	// 1. Codec subpackages must never import sibling codec subpackages.
	checkNoPrefix("pkg/codec", "github.com/scriptk1d/packvector/pkg/codec/")

	// 2. Format subpackages must never import sibling format subpackages.
	checkNoPrefix("pkg/format", "github.com/scriptk1d/packvector/pkg/format/")

	// 3. Headless core (pkg/*, internal/engine, internal/security, internal/charset, internal/cli)
	// must never depend on GUI packages (nothing, mygo, or internal/ui).
	headlessRoots := []string{"pkg", "internal/charset", "internal/security", "internal/engine", "internal/cli"}
	for _, root := range headlessRoots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return walkErr
			}
			astFile, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			for _, imp := range astFile.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if impPath == "github.com/scriptk1d/nothing/updater" && strings.HasPrefix(filepath.ToSlash(p), "pkg/updater/") {
					continue
				}
				if strings.HasPrefix(impPath, "github.com/scriptk1d/nothing") ||
					strings.HasPrefix(impPath, "github.com/egoist/mygo") ||
					strings.HasPrefix(impPath, "github.com/scriptk1d/packvector/internal/ui") {
					t.Errorf("headless package file %s must not import GUI dependency %q", p, impPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

// TestStrictLayeringAndModularityContract enforces the strict downward internal dependency DAG,
// zero direct concrete format/codec imports from production internal packages, and a 1,000-line
// cohesion ceiling across engine, CLI, and desktop UI production source files.
func TestStrictLayeringAndModularityContract(t *testing.T) {
	const modPrefix = "github.com/scriptk1d/packvector/"
	layerForbidden := []struct {
		dir       string
		forbidden []string
	}{
		{dir: "pkg", forbidden: []string{"internal/", "cmd/"}},
		{dir: filepath.Join("internal", "i18n"), forbidden: []string{"internal/security", "internal/engine", "internal/cli", "internal/ui", "cmd/"}},
		{dir: filepath.Join("internal", "platform"), forbidden: []string{"internal/security", "internal/engine", "internal/cli", "internal/ui", "cmd/"}},
		{dir: filepath.Join("internal", "charset"), forbidden: []string{"internal/security", "internal/engine", "internal/cli", "internal/ui", "cmd/"}},
		{dir: filepath.Join("internal", "security"), forbidden: []string{"internal/engine", "internal/cli", "internal/ui", "cmd/"}},
		{dir: filepath.Join("internal", "engine"), forbidden: []string{"internal/cli", "internal/ui", "cmd/"}},
		{dir: filepath.Join("internal", "cli"), forbidden: []string{"internal/ui", "cmd/"}},
		{dir: filepath.Join("internal", "ui"), forbidden: []string{"internal/cli", "cmd/"}},
	}

	fset := token.NewFileSet()
	for _, rule := range layerForbidden {
		err := filepath.WalkDir(rule.dir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			f, parseErr := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
			if parseErr != nil {
				t.Fatalf("parse imports %s: %v", p, parseErr)
			}
			isTest := strings.HasSuffix(d.Name(), "_test.go")
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, "\"")
				if !strings.HasPrefix(impPath, modPrefix) {
					continue
				}
				relImp := strings.TrimPrefix(impPath, modPrefix)
				for _, ban := range rule.forbidden {
					if relImp == ban || strings.HasPrefix(relImp, strings.TrimSuffix(ban, "/")+"/") {
						t.Errorf("layering violation in %s: imports %q (forbidden under %s)", p, impPath, rule.dir)
					}
				}
				if !isTest && strings.HasPrefix(rule.dir, "internal") {
					if strings.HasPrefix(relImp, "pkg/format/") || strings.HasPrefix(relImp, "pkg/codec/") {
						t.Errorf("driver-agnostic violation in %s: production internal code must not import concrete driver %q directly", p, impPath)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", rule.dir, err)
		}
	}

	const maxLines = 1000
	for _, modDir := range []string{filepath.Join("internal", "security"), filepath.Join("internal", "engine"), filepath.Join("internal", "cli"), filepath.Join("internal", "ui")} {
		entries, err := os.ReadDir(modDir)
		if err != nil {
			t.Fatalf("readdir %s: %v", modDir, err)
		}
		for _, de := range entries {
			if de.IsDir() || !strings.HasSuffix(de.Name(), ".go") || strings.HasSuffix(de.Name(), "_test.go") {
				continue
			}
			fp := filepath.Join(modDir, de.Name())
			raw, readErr := os.ReadFile(fp)
			if readErr != nil {
				t.Fatalf("read %s: %v", fp, readErr)
			}
			lineCount := strings.Count(string(raw), "\n")
			if lineCount > maxLines {
				t.Errorf("modularity ceiling exceeded: %s has %d lines (max %d)", fp, lineCount, maxLines)
			}
		}
	}
}
