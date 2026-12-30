// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"cmp"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// LayerMeta provides an O(1), zero-entry-clone, zero-issue-slice-clone metadata snapshot of the active archive layer for UI rendering.
type LayerMeta struct {
	Name         string
	DiskPath     string
	Charset      string
	Comment      string
	TotalEntries int
	RegularFiles int
	TotalDirs    int
	IssueCount   int
	Audit        security.AuditReport
}

// DirTreeNode describes one lazy-expandable directory row in the virtualized directory tree.
type DirTreeNode struct {
	Path       string
	Name       string
	Depth      int
	HasSubdirs bool
	ChildDirs  int
}

// EntryRow is a UI-friendly projection of a directory or archive member within the active directory.
type EntryRow struct {
	Key        string
	ID         vfs.EntryID
	HasEntryID bool
	Name       string
	FullPath   string
	IsDir      bool
	RawSize    int64
	CompSize   int64
	RatioPct   float64
	ModTimeStr string
	ModeStr    string
	CRC32      uint32
	CRC32Str   string
	Method     string
	Flags      vfs.EntryFlags
	LinkTarget string
}

// DirSlice aggregates byte totals per top-level directory or file extension for structure analytics.
type DirSlice struct {
	Label string
	Bytes int64
	Count int
}

// ActiveLayerSnapshot returns a full deep copy of active layer metadata including Entries (used by CLI & tests).
func (s *Session) ActiveLayerSnapshot() (LayerFrame, vfs.ReaderCaps, []string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return LayerFrame{}, vfs.ReaderCaps{}, nil, false
	}
	names := make([]string, len(s.layers))
	for i, lf := range s.layers {
		names[i] = lf.Name
	}
	cur := s.layers[len(s.layers)-1]
	cp := *cur
	cp.Entries = slices.Clone(cur.Entries)
	return cp, cur.Reader.Caps(), names, true
}

// ActiveStats returns O(1) summary counts (totalEntries, regularFiles, totalDirs) without cloning entries.
func (s *Session) ActiveStats() (totalEntries, regularFiles, totalDirs int, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return 0, 0, 0, false
	}
	cur := s.layers[len(s.layers)-1]
	if cur.idx == nil {
		return len(cur.Entries), 0, 1, true
	}
	return len(cur.Entries), cur.idx.regularFiles, cur.idx.totalDirs, true
}

// QueryRows lists immediate children of currentDir in O(1) time via the pre-built layer index,
// or executes a multi-core data-parallel search across all entries when filterQuery is non-empty.
func (s *Session) QueryRows(currentDir, filterQuery string) []EntryRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	curDir := strings.Trim(currentDir, "/")
	q := strings.ToLower(strings.TrimSpace(filterQuery))

	if q == "" && cur.idx != nil {
		return slices.Clone(cur.idx.dirRows[curDir])
	}

	entries := cur.Entries
	n := len(entries)
	if n == 0 {
		return nil
	}

	workers := max(runtime.GOMAXPROCS(0), 1)
	if n < 2048 || workers <= 1 {
		var rows []EntryRow
		for i := range entries {
			e := &entries[i]
			p := strings.TrimSuffix(e.Path, "/")
			if p != "" && matchesFilter(p, q) {
				rows = append(rows, entryToRow(e, p))
			}
		}
		sortEntryRows(rows)
		return rows
	}

	chunkSize := (n + workers - 1) / workers
	partials := make([][]EntryRow, workers)
	var wg sync.WaitGroup
	actual := 0
	for w := 0; w < workers; w++ {
		lo := w * chunkSize
		if lo >= n {
			break
		}
		hi := min(lo+chunkSize, n)
		slot := actual
		actual++
		wg.Add(1)
		go func(idx int, sub []vfs.Entry) {
			defer wg.Done()
			var local []EntryRow
			for i := range sub {
				e := &sub[i]
				p := strings.TrimSuffix(e.Path, "/")
				if p != "" && matchesFilter(p, q) {
					local = append(local, entryToRow(e, p))
				}
			}
			partials[idx] = local
		}(slot, entries[lo:hi])
	}
	wg.Wait()

	total := 0
	for i := 0; i < actual; i++ {
		total += len(partials[i])
	}
	merged := make([]EntryRow, 0, total)
	for i := 0; i < actual; i++ {
		merged = append(merged, partials[i]...)
	}
	sortEntryRows(merged)
	return merged
}

func sortEntryRows(rows []EntryRow) {
	slices.SortFunc(rows, func(a, b EntryRow) int {
		if a.IsDir != b.IsDir {
			if a.IsDir {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
}

func matchesFilter(fullPath, q string) bool {
	lower := strings.ToLower(fullPath)
	if strings.HasPrefix(q, "*.") {
		return strings.HasSuffix(lower, q[1:])
	}
	return strings.Contains(lower, q)
}

func formatModTime(e *vfs.Entry) string {
	if e.ModTime.IsZero() {
		return "-"
	}
	return e.ModTime.Format("2006-01-02 15:04")
}

func formatHex32Upper(v uint32) string {
	const hexDigits = "0123456789ABCDEF"
	var buf [8]byte
	for i := 7; i >= 0; i-- {
		buf[i] = hexDigits[v&0xf]
		v >>= 4
	}
	return string(buf[:])
}

func entryToRow(e *vfs.Entry, displayName string) EntryRow {
	if e.IsDir() && !strings.HasSuffix(displayName, "/") {
		displayName += "/"
	}
	crcStr := "-"
	if !e.IsDir() && (e.Flags&vfs.EntryFlagHasCRC32 != 0 || e.CRC32 != 0) {
		crcStr = formatHex32Upper(e.CRC32)
	}
	return EntryRow{
		Key:        "id:" + strconv.FormatUint(uint64(e.ID), 10),
		ID:         e.ID,
		HasEntryID: true,
		Name:       displayName,
		FullPath:   strings.TrimSuffix(e.Path, "/"),
		IsDir:      e.IsDir(),
		RawSize:    e.UncompressedSize,
		CompSize:   e.CompressedSize,
		RatioPct:   e.CompressionRatio(),
		ModTimeStr: formatModTime(e),
		ModeStr:    e.Mode.String(),
		CRC32:      e.CRC32,
		CRC32Str:   crcStr,
		Method:     e.Method,
		Flags:      e.Flags,
		LinkTarget: e.LinkTarget,
	}
}

// VisibleDirectoryNodes flattens ONLY currently expanded branches of the directory tree in O(visible) time.
func (s *Session) VisibleDirectoryNodes(expanded map[string]bool) []DirTreeNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	if cur.idx == nil {
		return nil
	}

	topKids := cur.idx.treeChildren[""]
	rootNode := DirTreeNode{
		Path:       "",
		Name:       "/ (root)",
		Depth:      0,
		HasSubdirs: len(topKids) > 0,
		ChildDirs:  len(topKids),
	}
	out := make([]DirTreeNode, 0, 1+len(topKids))
	out = append(out, rootNode)
	if !expanded[""] {
		return out
	}

	var walk func(parent string)
	walk = func(parent string) {
		for _, node := range cur.idx.treeChildren[parent] {
			out = append(out, node)
			if node.HasSubdirs && expanded[node.Path] {
				walk(node.Path)
			}
		}
	}
	walk("")
	return out
}

// SpaceBreakdown returns top-N size aggregations by top-level directory and by file extension in O(1) time.
func (s *Session) SpaceBreakdown(limit int) (byTopDir, byExt []DirSlice) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 7
	}
	cur := s.layers[len(s.layers)-1]
	if cur.idx == nil {
		return nil, nil
	}
	return rankDirSlices(cur.idx.dirTotals, limit), rankDirSlices(cur.idx.extTotals, limit)
}

// CodecBreakdown returns uncompressed byte distribution grouped by compression codec/method.
func (s *Session) CodecBreakdown(limit int) []DirSlice {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	if cur.idx == nil {
		return nil
	}
	return rankDirSlices(cur.idx.codecTotals, limit)
}

// LargestFiles returns the top-N largest regular files in the active archive layer in O(1) time.
func (s *Session) LargestFiles(limit int) []EntryRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	if cur.idx == nil || len(cur.idx.largestFiles) == 0 {
		return nil
	}
	if limit <= 0 || limit >= len(cur.idx.largestFiles) {
		return slices.Clone(cur.idx.largestFiles)
	}
	return slices.Clone(cur.idx.largestFiles[:limit])
}

func rankDirSlices(m map[string]DirSlice, limit int) []DirSlice {
	list := make([]DirSlice, 0, len(m))
	for _, v := range m {
		list = append(list, v)
	}
	slices.SortFunc(list, func(a, b DirSlice) int {
		if a.Bytes != b.Bytes {
			return cmp.Compare(b.Bytes, a.Bytes)
		}
		return cmp.Compare(a.Label, b.Label)
	})
	if limit > 0 && len(list) > limit {
		var otherBytes int64
		var otherCount int
		for _, item := range list[limit-1:] {
			otherBytes += item.Bytes
			otherCount += item.Count
		}
		list = append(list[:limit-1], DirSlice{
			Label: "other",
			Bytes: otherBytes,
			Count: otherCount,
		})
	}
	return list
}

type layerIndex struct {
	dirRows      map[string][]EntryRow
	treeChildren map[string][]DirTreeNode
	totalDirs    int
	regularFiles int
	dirTotals    map[string]DirSlice
	extTotals    map[string]DirSlice
	codecTotals  map[string]DirSlice
	largestFiles []EntryRow
}

// LayerFrame represents one mounted archive level in the nested navigation stack.

// (a single O(1) pass over entries followed by one bottom-up pass over unique directories D).
func buildLayerIndex(entries []vfs.Entry) *layerIndex {
	li := &layerIndex{
		dirRows:      make(map[string][]EntryRow, 64),
		treeChildren: make(map[string][]DirTreeNode, 64),
		dirTotals:    make(map[string]DirSlice, 16),
		extTotals:    make(map[string]DirSlice, 24),
		codecTotals:  make(map[string]DirSlice, 8),
	}

	knownDirs := map[string]bool{"": true}
	explicitDirEntry := make(map[string]*vfs.Entry, 64)
	dirDirectBytes := make(map[string]int64, 64)
	allRegular := make([]*vfs.Entry, 0, len(entries))

	// Pass 1: O(1) work per entry (no ancestor chain loops per file!)
	for i := range entries {
		e := &entries[i]
		p := strings.Trim(e.Path, "/")
		if p == "" {
			continue
		}

		if e.IsDir() {
			knownDirs[p] = true
			explicitDirEntry[p] = e
			continue
		}

		parent := ""
		base := p
		if lastSlash := strings.LastIndexByte(p, '/'); lastSlash >= 0 {
			parent = p[:lastSlash]
			base = p[lastSlash+1:]
			knownDirs[parent] = true
		}

		rawSz := max(e.UncompressedSize, 0)
		if parent != "" && rawSz > 0 {
			dirDirectBytes[parent] += rawSz
		}

		li.dirRows[parent] = append(li.dirRows[parent], entryToRow(e, base))
		li.regularFiles++
		allRegular = append(allRegular, e)

		top := "(root)"
		if slash := strings.IndexByte(p, '/'); slash > 0 {
			top = p[:slash] + "/"
		}
		ds := li.dirTotals[top]
		ds.Label = top
		ds.Bytes += rawSz
		ds.Count++
		li.dirTotals[top] = ds

		ext := strings.ToLower(path.Ext(base))
		if ext == "" {
			ext = "(no ext)"
		}
		es := li.extTotals[ext]
		es.Label = ext
		es.Bytes += rawSz
		es.Count++
		li.extTotals[ext] = es

		method := e.Method
		if method == "" {
			method = "Unknown"
		}
		cs := li.codecTotals[method]
		cs.Label = method
		cs.Bytes += rawSz
		cs.Count++
		li.codecTotals[method] = cs
	}

	// Pass 2: Register missing intermediate directories in O(D) time (proportional to unique dirs, NOT files!).
	initialDirs := make([]string, 0, len(knownDirs))
	for d := range knownDirs {
		if d != "" {
			initialDirs = append(initialDirs, d)
		}
	}
	for _, d := range initialDirs {
		cur := d
		for {
			slash := strings.LastIndexByte(cur, '/')
			if slash < 0 {
				break
			}
			parent := cur[:slash]
			if knownDirs[parent] {
				break
			}
			knownDirs[parent] = true
			cur = parent
		}
	}

	// Pass 3: Sort unique directories deepest-first to roll up cumulative directory byte sizes bottom-up in O(D log D).
	allDirs := make([]string, 0, len(knownDirs)-1)
	for d := range knownDirs {
		if d != "" {
			allDirs = append(allDirs, d)
		}
	}
	slices.SortFunc(allDirs, func(a, b string) int {
		da := strings.Count(a, "/")
		db := strings.Count(b, "/")
		if da != db {
			return cmp.Compare(db, da)
		}
		return cmp.Compare(a, b)
	})

	dirTotalBytes := make(map[string]int64, len(allDirs))
	for d, b := range dirDirectBytes {
		dirTotalBytes[d] = b
	}

	childDirLists := make(map[string][]string, len(knownDirs))
	for _, d := range allDirs {
		parent := ""
		base := d
		if slash := strings.LastIndexByte(d, '/'); slash >= 0 {
			parent = d[:slash]
			base = d[slash+1:]
		}
		totalB := dirTotalBytes[d]
		if parent != "" && totalB > 0 {
			dirTotalBytes[parent] += totalB
		}
		childDirLists[parent] = append(childDirLists[parent], d)

		modStr := "-"
		modeStr := "drwxr-xr-x"
		var eid vfs.EntryID
		hasID := false
		if de := explicitDirEntry[d]; de != nil {
			eid = de.ID
			hasID = true
			modStr = formatModTime(de)
			modeStr = de.Mode.String()
		}
		li.dirRows[parent] = append(li.dirRows[parent], EntryRow{
			Key:        "dir:" + d,
			ID:         eid,
			HasEntryID: hasID,
			Name:       base + "/",
			FullPath:   d,
			IsDir:      true,
			RawSize:    max(totalB, 0),
			CompSize:   -1,
			ModTimeStr: modStr,
			ModeStr:    modeStr,
			CRC32Str:   "-",
			Method:     "Directory",
		})
	}

	for dirKey, list := range li.dirRows {
		sortEntryRows(list)
		li.dirRows[dirKey] = list
	}

	li.totalDirs = len(knownDirs)
	for parent, kids := range childDirLists {
		slices.SortFunc(kids, func(a, b string) int {
			return cmp.Compare(strings.ToLower(path.Base(a)), strings.ToLower(path.Base(b)))
		})
		nodes := make([]DirTreeNode, len(kids))
		for i, kd := range kids {
			grandKids := len(childDirLists[kd])
			nodes[i] = DirTreeNode{
				Path:       kd,
				Name:       path.Base(kd),
				Depth:      strings.Count(kd, "/") + 1,
				HasSubdirs: grandKids > 0,
				ChildDirs:  grandKids,
			}
		}
		li.treeChildren[parent] = nodes
	}

	slices.SortFunc(allRegular, func(a, b *vfs.Entry) int {
		if a.UncompressedSize != b.UncompressedSize {
			return cmp.Compare(b.UncompressedSize, a.UncompressedSize)
		}
		return cmp.Compare(a.Path, b.Path)
	})
	topN := min(len(allRegular), maxPreRankedLargest)
	li.largestFiles = make([]EntryRow, topN)
	for i := 0; i < topN; i++ {
		e := allRegular[i]
		li.largestFiles[i] = entryToRow(e, strings.Trim(e.Path, "/"))
	}

	return li
}
