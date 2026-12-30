// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	defaultMaxNestedDepth = 4
	hardMaxNestedDepth    = 8
)

type unwrapParams struct {
	RootDir         string
	Password        vfs.PasswordProvider
	CharsetOverride string
	ExcludePatterns []string
	WriterOpts      security.RootWriterOptions
	Salvage         bool
	Concurrency     int
	MaxDepth        int
	Telemetry       *Telemetry
}

// unwrapExtractedArchives performs bounded breadth-first extraction of nested archive files
// already written into params.RootDir. Symlinks are never followed and already-visited canonical
// paths are skipped to prevent recursive extraction loops.
func unwrapExtractedArchives(ctx context.Context, params unwrapParams) (ExtractResult, error) {
	var agg ExtractResult
	maxDepth := params.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxNestedDepth
	}
	if maxDepth > hardMaxNestedDepth {
		maxDepth = hardMaxNestedDepth
	}

	rootAbs, err := filepath.Abs(params.RootDir)
	if err != nil {
		return agg, err
	}
	seenCanon := make(map[string]bool)

	for depth := 1; depth <= maxDepth; depth++ {
		if err := ctx.Err(); err != nil {
			return agg, err
		}
		var candidates []string
		walkErr := filepath.WalkDir(rootAbs, func(curPath string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Never descend into symlinks or unwrap symlink targets.
			if d.Type()&fs.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			if !isUnwrappableArchiveCandidate(curPath) {
				return nil
			}
			if len(params.ExcludePatterns) > 0 {
				rel, rErr := filepath.Rel(rootAbs, curPath)
				if rErr == nil && !MatchesPathFilters(filepath.ToSlash(rel), nil, params.ExcludePatterns) {
					return nil
				}
			}
			canon := canonicalUnwrapPath(curPath)
			if seenCanon[canon] {
				return nil
			}
			seenCanon[canon] = true
			candidates = append(candidates, curPath)
			return nil
		})
		if walkErr != nil {
			return agg, walkErr
		}
		if len(candidates) == 0 {
			break
		}
		sort.Strings(candidates)

		progressed := false
		for _, cand := range candidates {
			childOpts := params.WriterOpts
			childOpts.SourcePath = cand
			childOpts.ArchivePhysicalSize = 0

			childRes, cErr := ExecuteDirectFileExtract(ctx, cand, DirectExtractJob{
				BaseDestDir:     filepath.Dir(cand),
				UseSmartDir:     true,
				CharsetOverride: params.CharsetOverride,
				Password:        params.Password,
				ExcludePatterns: params.ExcludePatterns,
				SourceCleanup:   false,
				Salvage:         params.Salvage,
				Concurrency:     params.Concurrency,
				UnwrapNested:    false,
				WriterOpts:      childOpts,
				Telemetry:       params.Telemetry,
			})
			if cErr != nil {
				if errors.Is(cErr, context.Canceled) || errors.Is(cErr, vfs.ErrPasswordRequired) || errors.Is(cErr, vfs.ErrInvalidPassword) {
					return agg, cErr
				}
				if params.Salvage {
					agg.BrokenFiles++
					continue
				}
				return agg, cErr
			}
			progressed = true
			agg.UnwrappedCount++
			agg.SkippedThreats += childRes.SkippedThreats
			agg.SkippedConflicts += childRes.SkippedConflicts
			agg.BrokenFiles += childRes.BrokenFiles
		}
		if !progressed {
			break
		}
	}
	return agg, nil
}

func isUnwrappableArchiveCandidate(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	if strings.HasPrefix(base, ".packvector-mutate-") || strings.HasSuffix(base, ".pvrec") || strings.HasSuffix(base, ".part") {
		return false
	}
	if vfs.LooksLikeNestedArchive(base) {
		return true
	}
	// Multi-volume leading part such as bundle.7z.001 or split.zip.001.
	if strings.HasSuffix(base, ".001") && len(base) > 4 {
		prefix := strings.TrimSuffix(base, ".001")
		return vfs.LooksLikeNestedArchive(prefix)
	}
	return false
}

func canonicalUnwrapPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
		return resolved
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}
