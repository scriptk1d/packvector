// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	maxInMemoryNestedBytes = 64 << 20
	previewCapBytes        = 64 << 10
	maxPreRankedLargest    = 200
)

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

// layerIndex holds pre-computed O(1) directory lookups, lazy tree children, and space analytics
// so UI navigation on 100k+ entry archives executes with zero linear scans.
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
type LayerFrame struct {
	Name        string
	DiskPath    string
	Reader      vfs.ArchiveReader
	BackingFile *os.File
	Entries     []vfs.Entry
	Charset     string
	Audit       security.AuditReport
	CurrentDir  string
	idx         *layerIndex
}

// Session manages an opened archive stack (root archive plus any drilled-down nested archives).
type Session struct {
	mu         sync.RWMutex
	layers     []*LayerFrame
	telemetry  *Telemetry
	ruleEngine *security.RuleEngine
}

// NewSession constructs an empty archive workbench session backed by the default YAML rule engine.
func NewSession() *Session {
	return &Session{
		telemetry:  NewTelemetry(),
		ruleEngine: security.DefaultRuleEngine(),
	}
}

// Telemetry returns the session's lock-free progress collector.
func (s *Session) Telemetry() *Telemetry { return s.telemetry }

// RuleEngine returns the session's YAML threat & malware detection rule engine.
func (s *Session) RuleEngine() *security.RuleEngine { return s.ruleEngine }

// Close releases all mounted archive layers and underlying OS file descriptors.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeFromLocked(0)
}

func (s *Session) closeFromLocked(idx int) error {
	var firstErr error
	for i := len(s.layers) - 1; i >= idx; i-- {
		lf := s.layers[i]
		if lf.Reader != nil {
			if err := lf.Reader.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if lf.BackingFile != nil {
			if err := lf.BackingFile.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if idx < len(s.layers) {
		s.layers = s.layers[:idx]
	}
	return firstErr
}

// OpenRootFile opens a local archive file as depth-0 root of the session stack.
func (s *Session) OpenRootFile(ctx context.Context, filePath string, pwd vfs.PasswordProvider) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}

	ar, err := vfs.DefaultRegistry.Open(ctx, f, vfs.OpenOptions{
		Name:     filepath.Base(filePath),
		Size:     st.Size(),
		Password: pwd,
		Volumes:  vfs.OSVolumeOpener{Dir: filepath.Dir(filePath)},
	})
	if err != nil {
		_ = f.Close()
		return err
	}

	frame := buildLayerFrame(filepath.Base(filePath), filePath, ar, f, s.ruleEngine)
	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.layers = []*LayerFrame{frame}
	s.mu.Unlock()
	return nil
}

// OpenRootMemory mounts an in-memory archive buffer as depth-0 root.
func (s *Session) OpenRootMemory(ctx context.Context, name string, data []byte, pwd vfs.PasswordProvider) error {
	ar, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(data), vfs.OpenOptions{
		Name:     name,
		Size:     int64(len(data)),
		Password: pwd,
	})
	if err != nil {
		return err
	}
	frame := buildLayerFrame(name, "", ar, nil, s.ruleEngine)
	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.layers = []*LayerFrame{frame}
	s.mu.Unlock()
	return nil
}

func buildLayerFrame(name, diskPath string, ar vfs.ArchiveReader, f *os.File, rules *security.RuleEngine) *LayerFrame {
	entries := slices.Clone(ar.Entries())
	resolvedEnc, _ := charset.ApplyEntries(entries, charset.EncodingAuto)

	var (
		audit security.AuditReport
		idx   *layerIndex
		wg    sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		audit = security.ScanEntriesWithEngine(entries, 200.0, rules)
	}()
	go func() {
		defer wg.Done()
		idx = buildLayerIndex(entries)
	}()
	wg.Wait()

	return &LayerFrame{
		Name:        name,
		DiskPath:    diskPath,
		Reader:      ar,
		BackingFile: f,
		Entries:     entries,
		Charset:     resolvedEnc,
		Audit:       audit,
		idx:         idx,
	}
}

func buildLayerIndex(entries []vfs.Entry) *layerIndex {
	li := &layerIndex{
		dirRows:      make(map[string][]EntryRow, 64),
		treeChildren: make(map[string][]DirTreeNode, 64),
		dirTotals:    make(map[string]DirSlice, 16),
		extTotals:    make(map[string]DirSlice, 24),
		codecTotals:  make(map[string]DirSlice, 8),
	}

	// Track synthetic directory entries per parent: parentDir -> (childName -> index in li.dirRows[parentDir])
	synthDirPos := make(map[string]map[string]int, 64)
	knownDirs := map[string]bool{"": true}
	var allRegular []*vfs.Entry

	ensureDirChain := func(dirPath string, leafEntry *vfs.Entry, addBytes int64) {
		cur := dirPath
		isExactLeaf := leafEntry != nil
		for cur != "" && cur != "." {
			parent := path.Dir(cur)
			if parent == "." {
				parent = ""
			}
			base := path.Base(cur)
			knownDirs[cur] = true

			pm := synthDirPos[parent]
			if pm == nil {
				pm = make(map[string]int, 8)
				synthDirPos[parent] = pm
			}
			if pos, exists := pm[base]; exists {
				if addBytes > 0 {
					li.dirRows[parent][pos].RawSize += addBytes
				}
				if isExactLeaf {
					li.dirRows[parent][pos].ID = leafEntry.ID
					li.dirRows[parent][pos].HasEntryID = true
					li.dirRows[parent][pos].ModTimeStr = formatModTime(leafEntry)
					li.dirRows[parent][pos].ModeStr = leafEntry.Mode.String()
				}
			} else {
				modStr := "-"
				modeStr := "drwxr-xr-x"
				var eid vfs.EntryID
				if isExactLeaf {
					eid = leafEntry.ID
					modStr = formatModTime(leafEntry)
					modeStr = leafEntry.Mode.String()
				}
				pm[base] = len(li.dirRows[parent])
				li.dirRows[parent] = append(li.dirRows[parent], EntryRow{
					Key:        "dir:" + cur,
					ID:         eid,
					HasEntryID: isExactLeaf,
					Name:       base + "/",
					FullPath:   cur,
					IsDir:      true,
					RawSize:    max(addBytes, 0),
					CompSize:   -1,
					ModTimeStr: modStr,
					ModeStr:    modeStr,
					Method:     "Directory",
				})
			}

			isExactLeaf = false
			if parent == "" {
				break
			}
			cur = parent
		}
	}

	for i := range entries {
		e := &entries[i]
		p := strings.Trim(e.Path, "/")
		if p == "" {
			continue
		}

		if e.IsDir() {
			ensureDirChain(p, e, 0)
			continue
		}

		parent := path.Dir(p)
		if parent == "." {
			parent = ""
		}
		rawSz := max(e.UncompressedSize, 0)
		if parent != "" {
			ensureDirChain(parent, nil, rawSz)
		}

		base := path.Base(p)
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

	// Sort each directory's direct children once so browsing is O(1).
	for dirKey, list := range li.dirRows {
		slices.SortFunc(list, func(a, b EntryRow) int {
			if a.IsDir != b.IsDir {
				if a.IsDir {
					return -1
				}
				return 1
			}
			return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		})
		li.dirRows[dirKey] = list
	}

	// Build lazy directory tree adjacency map.
	li.totalDirs = len(knownDirs)
	childDirLists := make(map[string][]string, len(knownDirs))
	for d := range knownDirs {
		if d == "" {
			continue
		}
		parent := path.Dir(d)
		if parent == "." {
			parent = ""
		}
		childDirLists[parent] = append(childDirLists[parent], d)
	}
	for parent, kids := range childDirLists {
		slices.SortFunc(kids, func(a, b string) int {
			return cmp.Compare(strings.ToLower(path.Base(a)), strings.ToLower(path.Base(b)))
		})
		nodes := make([]DirTreeNode, len(kids))
		for i, kd := range kids {
			grandKids := len(childDirLists[kd])
			depth := 1
			if kd != "" {
				depth = strings.Count(kd, "/") + 1
			}
			nodes[i] = DirTreeNode{
				Path:       kd,
				Name:       path.Base(kd),
				Depth:      depth,
				HasSubdirs: grandKids > 0,
				ChildDirs:  grandKids,
			}
		}
		li.treeChildren[parent] = nodes
	}

	// Rank top largest regular files for Structure analytics.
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

// DrillIntoNested streams an inner archive entry into memory (<= 64 MiB) and pushes it onto the layer stack.
func (s *Session) DrillIntoNested(ctx context.Context, id vfs.EntryID, pwd vfs.PasswordProvider) error {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	if int(id) >= len(cur.Entries) {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	entry := cur.Entries[id]
	reader := cur.Reader
	s.mu.RUnlock()

	if entry.UncompressedSize > maxInMemoryNestedBytes {
		return fmt.Errorf("engine: nested archive %q exceeds %d MiB in-memory mount limit",
			entry.Path, maxInMemoryNestedBytes>>20)
	}

	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return err
	}
	rawBytes, err := io.ReadAll(io.LimitReader(rc, maxInMemoryNestedBytes+1))
	_ = rc.Close()
	if err != nil {
		return err
	}
	if len(rawBytes) > maxInMemoryNestedBytes {
		return fmt.Errorf("engine: nested archive %q exceeds %d MiB in-memory mount limit",
			entry.Path, maxInMemoryNestedBytes>>20)
	}

	baseName := path.Base(entry.Path)
	subAr, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(rawBytes), vfs.OpenOptions{
		Name:     baseName,
		Size:     int64(len(rawBytes)),
		Password: pwd,
	})
	if err != nil {
		return err
	}

	frame := buildLayerFrame(baseName, "", subAr, nil, s.ruleEngine)
	s.mu.Lock()
	s.layers = append(s.layers, frame)
	s.mu.Unlock()
	return nil
}

// PopToLayer unwinds any nested layers deeper than targetDepth.
func (s *Session) PopToLayer(targetDepth int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if targetDepth < 0 || targetDepth >= len(s.layers)-1 {
		return
	}
	_ = s.closeFromLocked(targetDepth + 1)
}

// HasActive returns true if at least one archive layer is mounted.
func (s *Session) HasActive() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.layers) > 0
}

// ActiveDiskPath returns the root archive's local file path on disk (or "" for in-memory mounts).
func (s *Session) ActiveDiskPath() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return ""
	}
	return s.layers[0].DiskPath
}

// ActiveLayerSnapshot returns a safe copy of active layer metadata.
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

// SetCharset re-decodes active-layer filenames in memory and rebuilds the O(1) directory index without disk I/O.
func (s *Session) SetCharset(encName string) (resolved string, changed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.layers) == 0 {
		return charset.EncodingUTF8, 0
	}
	cur := s.layers[len(s.layers)-1]
	resolved, changed = charset.ApplyEntries(cur.Entries, encName)
	cur.Charset = resolved
	cur.Audit = security.ScanEntriesWithEngine(cur.Entries, 200.0, s.ruleEngine)
	cur.idx = buildLayerIndex(cur.Entries)
	return resolved, changed
}

// RescanMetadataRules re-evaluates static pre-flight and YAML metadata rules on the active layer.
func (s *Session) RescanMetadataRules() security.AuditReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.layers) == 0 {
		return security.AuditReport{Level: security.RiskClean}
	}
	cur := s.layers[len(s.layers)-1]
	cur.Audit = security.ScanEntriesWithEngine(cur.Entries, 200.0, s.ruleEngine)
	return cur.Audit
}

// RunDeepSecurityAudit executes a multi-core streaming payload scan (CRC32 + SHA256 + Shannon entropy + YAML malware rules)
// and merges any discovered payload malware hits into the active layer's AuditReport.
func (s *Session) RunDeepSecurityAudit(
	ctx context.Context,
	maxEntries int,
	onProgress func(done, total int),
) (security.StreamAuditResult, error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return security.StreamAuditResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	eng := s.ruleEngine
	s.mu.RUnlock()

	res, err := security.AuditStreamWithRules(ctx, reader, eng, nil, maxEntries, onProgress)
	if len(res.Issues) > 0 {
		s.mu.Lock()
		if len(s.layers) > 0 && s.layers[len(s.layers)-1].Reader == reader {
			active := s.layers[len(s.layers)-1]
			seen := make(map[string]bool, len(active.Audit.Issues)+len(res.Issues))
			for _, ex := range active.Audit.Issues {
				seen[fmt.Sprintf("%d:%s", ex.EntryID, ex.RuleID)] = true
			}
			for _, iss := range res.Issues {
				key := fmt.Sprintf("%d:%s", iss.EntryID, iss.RuleID)
				if seen[key] {
					continue
				}
				seen[key] = true
				active.Audit.Issues = append(active.Audit.Issues, iss)
				active.Audit.RuleHitCount++
				if iss.Severity == security.RiskBlocked {
					active.Audit.Level = security.RiskBlocked
				} else if iss.Severity == security.RiskWarning && active.Audit.Level == security.RiskClean {
					active.Audit.Level = security.RiskWarning
				}
				if int(iss.EntryID) < len(active.Entries) {
					active.Entries[iss.EntryID].Flags |= vfs.EntryFlagThreatFlagged
				}
			}
		}
		s.mu.Unlock()
	}
	return res, err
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

func entryToRow(e *vfs.Entry, displayName string) EntryRow {
	if e.IsDir() && !strings.HasSuffix(displayName, "/") {
		displayName += "/"
	}
	return EntryRow{
		Key:        fmt.Sprintf("id:%d", e.ID),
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
		Method:     e.Method,
		Flags:      e.Flags,
		LinkTarget: e.LinkTarget,
	}
}

// VisibleDirectoryNodes flattens ONLY currently expanded branches of the directory tree in O(visible) time.
// By default (expanded == {"": true}), only "/ (root)" and its immediate top-level folders are returned,
// preventing large 100k+ entry archives from freezing the UI.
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

// ReadEntryPreview reads up to 64 KiB of an entry into memory without creating temporary files,
// classifying whether the payload is UTF-8 text or binary.
func (s *Session) ReadEntryPreview(ctx context.Context, id vfs.EntryID) (data []byte, entry vfs.Entry, isBinary bool, err error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return nil, vfs.Entry{}, false, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	if int(id) >= len(cur.Entries) {
		s.mu.RUnlock()
		return nil, vfs.Entry{}, false, vfs.ErrEntryNotFound
	}
	entry = cur.Entries[id]
	reader := cur.Reader
	s.mu.RUnlock()

	if entry.IsDir() {
		return nil, entry, false, nil
	}
	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return nil, entry, false, err
	}
	defer rc.Close()

	data, err = io.ReadAll(io.LimitReader(rc, previewCapBytes))
	if err != nil {
		return nil, entry, false, err
	}
	isBin := bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data)
	return data, entry, isBin, nil
}

// ExtractActive runs ExecuteExtract on the currently mounted archive layer.
func (s *Session) ExtractActive(ctx context.Context, destDir string, useSmartDir bool, targets []vfs.EntryID, opts security.RootWriterOptions) (ExtractResult, error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return ExtractResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	name := cur.Name
	s.mu.RUnlock()

	return ExecuteExtract(ctx, reader, ExtractJob{
		ArchiveName: name,
		BaseDestDir: destDir,
		UseSmartDir: useSmartDir,
		Targets:     targets,
		WriterOpts:  opts,
		Telemetry:   s.telemetry,
	})
}
