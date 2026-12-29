// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/scriptk1d/packvector/pkg/simd"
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
			if ok, mErr := path.Match(normQuery, targetBase); mErr == nil && ok {
				return 95, true
			} else if mErr == path.ErrBadPattern {
				if strings.Contains(targetBase, normQuery) {
					return 75, true
				}
				if strings.Contains(targetFull, normQuery) {
					return 50, true
				}
				return 0, false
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

	// Pre-populate all explicit directories so synthetic ancestor creation never duplicates an explicit directory entry.
	for i := range entries {
		if entries[i].IsDir() {
			if clean := strings.Trim(entries[i].Path, "/"); clean != "" {
				seenDirs[clean] = true
			}
		}
	}

	for i := range entries {
		e := &entries[i]
		clean := strings.Trim(e.Path, "/")
		if clean == "" {
			continue
		}
		isDir := e.IsDir()

		// Also collect implicit ancestor directories when directories are eligible.
		if !isDir && opts.Scope != SearchScopeFiles && !opts.OnlyEncrypted && !opts.OnlyNested && opts.MinBytes <= 0 && opts.MaxBytes <= 0 && len(extFilters) == 0 {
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

// SearchContentOptions configures in-archive full-text search (grep) across entry contents without extracting to disk.
type SearchContentOptions struct {
	Query         string
	UseRegex      bool
	CaseSensitive bool
	IncludeBinary bool
	PathFilter    string
	ExtFilter     string
	MaxFileBytes  int64 // Default 16 MiB per file when <= 0
	MaxMatches    int   // Default 2000 matches when <= 0
	Concurrency   int
}

// SearchContentLineMatch identifies one matching line inside an archive entry.
type SearchContentLineMatch struct {
	EntryID    vfs.EntryID
	Path       string
	ParentDir  string
	LineNumber int
	LineText   string
}

// SearchContentResult summarizes full-text search hits across the active archive layer.
type SearchContentResult struct {
	Matches      []SearchContentLineMatch
	FilesMatched int
	FilesScanned int
	SkippedLarge int
	SkippedBin   int
	Truncated    bool
	Elapsed      time.Duration
	QueryError   string
}

// SearchContentActive performs multi-core streaming text search inside the active archive layer without writing to disk.
func (s *Session) SearchContentActive(ctx context.Context, opts SearchContentOptions) SearchContentResult {
	start := time.Now()
	query := opts.Query
	if strings.TrimSpace(query) == "" {
		return SearchContentResult{Elapsed: time.Since(start)}
	}

	var re *regexp.Regexp
	if opts.UseRegex {
		pat := query
		if !opts.CaseSensitive {
			pat = "(?i)" + pat
		}
		compiled, err := regexp.Compile(pat)
		if err != nil {
			return SearchContentResult{
				Elapsed:    time.Since(start),
				QueryError: fmt.Sprintf("invalid regex: %v", err),
			}
		}
		re = compiled
	}

	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return SearchContentResult{Elapsed: time.Since(start)}
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	entries := slices.Clone(cur.Entries)
	s.mu.RUnlock()

	maxFileBytes := opts.MaxFileBytes
	if maxFileBytes <= 0 {
		maxFileBytes = 16 << 20
	}
	maxMatches := opts.MaxMatches
	if maxMatches <= 0 {
		maxMatches = 2000
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	var extFilters []string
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
	var incFilter []string
	if strings.TrimSpace(opts.PathFilter) != "" {
		incFilter = []string{strings.TrimSpace(opts.PathFilter)}
	}

	var (
		candidateIDs []vfs.EntryID
		skippedLarge atomic.Int64
	)
	for i := range entries {
		e := &entries[i]
		if !e.Mode.IsRegular() || e.IsSymlink() || e.IsHardlink() {
			continue
		}
		if e.UncompressedSize == 0 {
			continue
		}
		if e.UncompressedSize > maxFileBytes {
			skippedLarge.Add(1)
			continue
		}
		if len(incFilter) > 0 && !MatchesPathFilters(e.Path, incFilter, nil) {
			continue
		}
		if len(extFilters) > 0 {
			ext := strings.ToLower(path.Ext(strings.Trim(e.Path, "/")))
			if !slices.Contains(extFilters, ext) {
				continue
			}
		}
		candidateIDs = append(candidateIDs, e.ID)
	}

	if len(candidateIDs) == 0 {
		return SearchContentResult{
			SkippedLarge: int(skippedLarge.Load()),
			Elapsed:      time.Since(start),
		}
	}

	sink := &contentSearchSink{
		queryBytes:    []byte(query),
		re:            re,
		caseSensitive: opts.CaseSensitive,
		includeBinary: opts.IncludeBinary,
		maxFileBytes:  maxFileBytes,
		maxMatches:    maxMatches,
		entries:       entries,
	}

	searchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sink.cancel = cancel

	if reader.Caps().Topology == vfs.TopologyRandomAccess {
		var (
			nextIdx atomic.Int64
			wg      sync.WaitGroup
		)
		wCount := min(workers, len(candidateIDs))
		wg.Add(wCount)
		for range wCount {
			go func() {
				defer wg.Done()
				for {
					if searchCtx.Err() != nil {
						return
					}
					idx := int(nextIdx.Add(1) - 1)
					if idx >= len(candidateIDs) {
						return
					}
					id := candidateIDs[idx]
					rc, err := reader.OpenEntry(searchCtx, id)
					if err != nil {
						continue
					}
					_ = sink.ConsumeEntry(searchCtx, &entries[id], rc)
					_ = rc.Close()
				}
			}()
		}
		wg.Wait()
	} else {
		_ = reader.ExtractBatch(searchCtx, candidateIDs, sink)
	}

	sink.mu.Lock()
	matches := slices.Clone(sink.matches)
	filesMatched := len(sink.matchedFileMap)
	truncated := sink.truncated
	sink.mu.Unlock()

	slices.SortFunc(matches, func(a, b SearchContentLineMatch) int {
		if a.Path != b.Path {
			return cmp.Compare(a.Path, b.Path)
		}
		return cmp.Compare(a.LineNumber, b.LineNumber)
	})

	return SearchContentResult{
		Matches:      matches,
		FilesMatched: filesMatched,
		FilesScanned: int(sink.filesScanned.Load()),
		SkippedLarge: int(skippedLarge.Load()),
		SkippedBin:   int(sink.skippedBin.Load()),
		Truncated:    truncated,
		Elapsed:      time.Since(start),
	}
}

type contentSearchSink struct {
	queryBytes    []byte
	re            *regexp.Regexp
	caseSensitive bool
	includeBinary bool
	maxFileBytes  int64
	maxMatches    int
	entries       []vfs.Entry
	cancel        context.CancelFunc

	filesScanned   atomic.Int64
	skippedBin     atomic.Int64
	mu             sync.Mutex
	matches        []SearchContentLineMatch
	matchedFileMap map[vfs.EntryID]bool
	truncated      bool
}

func (s *contentSearchSink) ThreadSafe() bool { return true }

func (s *contentSearchSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if r == nil || !entry.Mode.IsRegular() {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.filesScanned.Add(1)

	limited := io.LimitReader(r, s.maxFileBytes+1)
	br := bufio.NewReaderSize(limited, 64<<10)
	head, _ := br.Peek(4096)
	if !s.includeBinary && (simd.HasZeroByte(head) || (len(head) > 0 && !utf8.Valid(head[:min(len(head), 512)]))) {
		// Check whether trimmed last partial UTF-8 sequence caused invalid tail.
		trimmed := trimUTF8Tail(head[:min(len(head), 512)])
		if simd.HasZeroByte(head) || (len(trimmed) > 0 && !utf8.Valid(trimmed)) {
			s.skippedBin.Add(1)
			_, _ = io.Copy(io.Discard, r)
			return nil
		}
	}

	displayPath := entry.Path
	if int(entry.ID) < len(s.entries) && s.entries[entry.ID].Path != "" {
		displayPath = s.entries[entry.ID].Path
	}
	cleanPath := strings.Trim(strings.ReplaceAll(displayPath, "\\", "/"), "/")
	parentDir := ""
	if slash := strings.LastIndexByte(cleanPath, '/'); slash >= 0 {
		parentDir = cleanPath[:slash]
	}

	lineNum := 0
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			lineTrimmed := bytes.TrimRight(line, "\r\n")
			matched := false
			switch {
			case s.re != nil:
				matched = s.re.Match(lineTrimmed)
			case s.caseSensitive:
				matched = bytes.Contains(lineTrimmed, s.queryBytes)
			default:
				matched = simd.ContainsFoldASCII(lineTrimmed, s.queryBytes)
			}
			if matched {
				preview := string(lineTrimmed)
				if len(preview) > 240 {
					preview = preview[:240] + "..."
				}
				s.mu.Lock()
				if len(s.matches) >= s.maxMatches {
					s.truncated = true
					s.mu.Unlock()
					if s.cancel != nil {
						s.cancel()
					}
					return nil
				}
				if s.matchedFileMap == nil {
					s.matchedFileMap = make(map[vfs.EntryID]bool)
				}
				s.matchedFileMap[entry.ID] = true
				s.matches = append(s.matches, SearchContentLineMatch{
					EntryID:    entry.ID,
					Path:       cleanPath,
					ParentDir:  parentDir,
					LineNumber: lineNum,
					LineText:   preview,
				})
				s.mu.Unlock()
			}
		}
		if err != nil {
			break
		}
	}
	return nil
}

func trimUTF8Tail(b []byte) []byte {
	for i := 0; i < 4 && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}
