// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// SearchEntryScope narrows global archive search to files, folders, or both.
type SearchEntryScope string

const (
	SearchScopeAll   SearchEntryScope = "all"
	SearchScopeFiles SearchEntryScope = "files"
	SearchScopeDirs  SearchEntryScope = "dirs"
)

// SearchOptions configures a full-archive recursive search across all entries of the active layer.
type SearchOptions struct {
	Query         string
	UseRegex      bool
	CaseSensitive bool
	Scope         SearchEntryScope
	OnlyEncrypted bool
	OnlyNested    bool
	ExtFilter     string // Optional comma-separated extensions, e.g. ".go,.yaml"
	MinBytes      int64
	MaxBytes      int64
	MaxResults    int // 0 uses default cap (5000)
}

// SearchMatch represents one matched file or folder in the active archive with parent navigation info.
type SearchMatch struct {
	Row       EntryRow
	ParentDir string
	Score     int
}

// SearchResult summarizes a global recursive search across the active archive layer.
type SearchResult struct {
	Matches      []SearchMatch
	TotalMatched int
	TotalBytes   int64
	Truncated    bool
	Elapsed      time.Duration
	QueryError   string
}

// SearchActive searches all indexed entries in the active archive layer (including nested directories)
// without extracting any bytes from disk.
func (s *Session) SearchActive(opts SearchOptions) SearchResult {
	start := time.Now()

	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return SearchResult{Elapsed: time.Since(start)}
	}
	cur := s.layers[len(s.layers)-1]
	entries := cur.Entries
	s.mu.RUnlock()

	maxRes := opts.MaxResults
	if maxRes <= 0 {
		maxRes = 5000
	}

	rawQuery := strings.TrimSpace(opts.Query)
	var (
		re         *regexp.Regexp
		isGlob     bool
		normQuery  string
		extFilters []string
	)
	if rawQuery != "" {
		if opts.UseRegex {
			pattern := rawQuery
			if !opts.CaseSensitive {
				pattern = "(?i)" + pattern
			}
			compiled, err := regexp.Compile(pattern)
			if err != nil {
				return SearchResult{
					Elapsed:    time.Since(start),
					QueryError: fmt.Sprintf("invalid regex: %v", err),
				}
			}
			re = compiled
		} else if strings.ContainsAny(rawQuery, "*?[") {
			isGlob = true
			normQuery = rawQuery
			if !opts.CaseSensitive {
				normQuery = strings.ToLower(rawQuery)
			}
		} else {
			normQuery = rawQuery
			if !opts.CaseSensitive {
				normQuery = strings.ToLower(rawQuery)
			}
		}
	}

	if strings.TrimSpace(opts.ExtFilter) != "" {
		for _, tok := range strings.Split(opts.ExtFilter, ",") {
			ext := strings.ToLower(strings.TrimSpace(tok))
			if ext == "" {
				continue
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			extFilters = append(extFilters, ext)
		}
	}

	// Deduplicate implicit folders alongside explicit archive entries so folder search is complete.
	seenDirs := make(map[string]bool, 64)
	var matches []SearchMatch
	var totalMatched int
	var totalBytes int64

	recordMatch := func(row EntryRow, parentDir string, score int) {
		totalMatched++
		if !row.IsDir && row.RawSize > 0 {
			totalBytes += row.RawSize
		}
		matches = append(matches, SearchMatch{
			Row:       row,
			ParentDir: parentDir,
			Score:     score,
		})
	}

	matchPath := func(fullPath, baseName string) (int, bool) {
		if rawQuery == "" {
			return 1, true
		}
		if re != nil {
			if re.MatchString(baseName) {
				return 90, true
			}
			if re.MatchString(fullPath) {
				return 60, true
			}
			return 0, false
		}
		targetFull := fullPath
		targetBase := baseName
		if !opts.CaseSensitive {
			targetFull = strings.ToLower(fullPath)
			targetBase = strings.ToLower(baseName)
		}
		if isGlob {
			if ok, _ := path.Match(normQuery, targetBase); ok {
				return 95, true
			}
			if ok, _ := path.Match(normQuery, targetFull); ok {
				return 70, true
			}
			return 0, false
		}
		if targetBase == normQuery {
			return 100, true
		}
		if strings.HasPrefix(targetBase, normQuery) {
			return 85, true
		}
		if strings.Contains(targetBase, normQuery) {
			return 75, true
		}
		if strings.Contains(targetFull, normQuery) {
			return 50, true
		}
		return 0, false
	}

	for i := range entries {
		e := &entries[i]
		clean := strings.Trim(e.Path, "/")
		if clean == "" {
			continue
		}
		isDir := e.IsDir()
		if isDir {
			seenDirs[clean] = true
		}

		// Also collect implicit ancestor directories when directories are eligible.
		if !isDir && opts.Scope != SearchScopeFiles && !opts.OnlyEncrypted && !opts.OnlyNested && opts.MinBytes <= 0 && len(extFilters) == 0 {
			curDir := clean
			for {
				slash := strings.LastIndexByte(curDir, '/')
				if slash <= 0 {
					break
				}
				curDir = curDir[:slash]
				if seenDirs[curDir] {
					break
				}
				seenDirs[curDir] = true
				parentDir := ""
				baseDir := curDir
				if ps := strings.LastIndexByte(curDir, '/'); ps >= 0 {
					parentDir = curDir[:ps]
					baseDir = curDir[ps+1:]
				}
				if score, ok := matchPath(curDir, baseDir); ok {
					recordMatch(EntryRow{
						Key:      "dir:" + curDir,
						Name:     baseDir,
						FullPath: curDir + "/",
						IsDir:    true,
						ModeStr:  "drwxr-xr-x",
						Method:   "DIR",
					}, parentDir, score-5)
				}
			}
		}

		if opts.Scope == SearchScopeFiles && isDir {
			continue
		}
		if opts.Scope == SearchScopeDirs && !isDir {
			continue
		}
		if opts.OnlyEncrypted && e.Flags&vfs.EntryFlagEncrypted == 0 {
			continue
		}
		if opts.OnlyNested && (isDir || e.Flags&vfs.EntryFlagNestedHint == 0) {
			continue
		}
		if !isDir {
			if opts.MinBytes > 0 && e.UncompressedSize < opts.MinBytes {
				continue
			}
			if opts.MaxBytes > 0 && e.UncompressedSize > opts.MaxBytes {
				continue
			}
			if len(extFilters) > 0 {
				ext := strings.ToLower(path.Ext(clean))
				if !slices.Contains(extFilters, ext) {
					continue
				}
			}
		} else if len(extFilters) > 0 || opts.MinBytes > 0 {
			continue
		}

		parentDir := ""
		base := clean
		if slash := strings.LastIndexByte(clean, '/'); slash >= 0 {
			parentDir = clean[:slash]
			base = clean[slash+1:]
		}
		score, ok := matchPath(clean, base)
		if !ok {
			continue
		}

		var row EntryRow
		if isDir {
			row = EntryRow{
				Key:        "dir:" + clean,
				ID:         e.ID,
				HasEntryID: true,
				Name:       base,
				FullPath:   clean + "/",
				IsDir:      true,
				ModTimeStr: e.ModTime.Format("2006-01-02 15:04"),
				ModeStr:    e.Mode.String(),
				Method:     "DIR",
				Flags:      e.Flags,
			}
		} else {
			row = entryToRow(e, base)
		}
		recordMatch(row, parentDir, score)
	}

	slices.SortFunc(matches, func(a, b SearchMatch) int {
		if a.Score != b.Score {
			return cmp.Compare(b.Score, a.Score)
		}
		if a.Row.IsDir != b.Row.IsDir {
			if a.Row.IsDir {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.Row.FullPath), strings.ToLower(b.Row.FullPath))
	})

	truncated := false
	if len(matches) > maxRes {
		matches = matches[:maxRes]
		truncated = true
	}

	return SearchResult{
		Matches:      matches,
		TotalMatched: totalMatched,
		TotalBytes:   totalBytes,
		Truncated:    truncated,
		Elapsed:      time.Since(start),
	}
}
