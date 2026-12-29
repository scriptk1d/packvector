// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	maxInMemoryNestedBytes = 64 << 20
	previewCapBytes        = 64 << 10
	maxPreRankedLargest    = 200
	progressEmitIntervalNs = int64(28 * time.Millisecond)
)

// LoadProgress reports real-time archive mounting, header decompression, and VFS indexing progress.
type LoadProgress struct {
	ArchiveName  string
	Stage        string
	Percent      float32
	BytesRead    int64
	BytesTotal   int64
	EntriesFound int
}

// LoadProgressFunc receives throttled progress snapshots during archive open, nested drill, or charset re-indexing.
type LoadProgressFunc func(p LoadProgress)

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
	Name            string
	DiskPath        string
	ArchiveBytes    int64
	Reader          vfs.ArchiveReader
	BackingCloser   io.Closer
	VolumePaths     []string
	Entries         []vfs.Entry
	Charset         string
	Audit           security.AuditReport
	CurrentDir      string
	ParentEntryID   vfs.EntryID
	ParentEntryPath string
	ParentEntryMode fs.FileMode
	idx             *layerIndex
}

// trackingReaderAt wraps an io.ReaderAt so archive mounting reports smooth byte-level progress
// and respects context cancellation immediately during initial header/stream scanning,
// then switches to a zero-overhead pass-through once mounted.
type trackingReaderAt struct {
	inner        io.ReaderAt
	totalSize    int64
	archName     string
	tracking     atomic.Bool
	cancelCtx    context.Context
	maxEndOffset atomic.Int64
	bytesSum     atomic.Int64
	entriesFound atomic.Int64
	lastEmitNs   atomic.Int64
	onProgress   LoadProgressFunc
}

func newTrackingReaderAt(ctx context.Context, r io.ReaderAt, size int64, name string, onProg LoadProgressFunc) *trackingReaderAt {
	tr := &trackingReaderAt{
		inner:      r,
		totalSize:  size,
		archName:   name,
		cancelCtx:  ctx,
		onProgress: onProg,
	}
	tr.tracking.Store(true)
	return tr
}

func (t *trackingReaderAt) stopTracking() {
	t.tracking.Store(false)
}

func (t *trackingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if !t.tracking.Load() {
		return t.inner.ReadAt(p, off)
	}
	if t.cancelCtx != nil {
		if err := t.cancelCtx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := t.inner.ReadAt(p, off)
	if n > 0 && t.onProgress != nil {
		sum := t.bytesSum.Add(int64(n))
		endOff := off + int64(n)
		for {
			curMax := t.maxEndOffset.Load()
			if endOff <= curMax || t.maxEndOffset.CompareAndSwap(curMax, endOff) {
				break
			}
		}
		t.maybeEmit(sum, false)
	}
	return n, err
}

func (t *trackingReaderAt) noteEntries(count int) {
	t.entriesFound.Store(int64(count))
	if t.onProgress != nil {
		t.maybeEmit(t.bytesSum.Load(), false)
	}
}

func (t *trackingReaderAt) maybeEmit(sumBytes int64, force bool) {
	if t.onProgress == nil {
		return
	}
	now := time.Now().UnixNano()
	if !force {
		prev := t.lastEmitNs.Load()
		if now-prev < progressEmitIntervalNs || !t.lastEmitNs.CompareAndSwap(prev, now) {
			return
		}
	} else {
		t.lastEmitNs.Store(now)
	}

	effectiveBytes := min(max(t.maxEndOffset.Load(), min(sumBytes, t.totalSize)), max(t.totalSize, 0))
	pct := float32(8.0)
	if t.totalSize > 0 {
		ratio := min(max(float32(effectiveBytes)/float32(t.totalSize), 0), 1)
		pct = 4.0 + ratio*72.0
	}
	t.onProgress(LoadProgress{
		ArchiveName:  t.archName,
		Stage:        "Reading & decompressing archive headers...",
		Percent:      pct,
		BytesRead:    effectiveBytes,
		BytesTotal:   t.totalSize,
		EntriesFound: int(t.entriesFound.Load()),
	})
}

// Session manages an opened archive stack (root archive plus any drilled-down nested archives).
type Session struct {
	mu             sync.RWMutex
	layers         []*LayerFrame
	telemetry      *Telemetry
	ruleEngine     *security.RuleEngine
	maxBombRatio   float64
	autoScanRules  bool
	defaultCharset string
	workerThreads  int
}

// NewSession constructs an empty archive workbench session backed by the default YAML rule engine.
func NewSession() *Session {
	return &Session{
		telemetry:      NewTelemetry(),
		ruleEngine:     security.DefaultRuleEngine(),
		maxBombRatio:   200.0,
		autoScanRules:  true,
		defaultCharset: charset.EncodingAuto,
	}
}

// SetEnginePreferences updates runtime security and charset preferences from the Settings panel.
func (s *Session) SetEnginePreferences(maxBombRatio float64, autoScanRules bool, defaultCharset string, workerThreads int) {
	s.mu.Lock()
	if maxBombRatio >= 10 {
		s.maxBombRatio = maxBombRatio
	}
	s.autoScanRules = autoScanRules
	if defaultCharset != "" {
		s.defaultCharset = defaultCharset
	}
	s.workerThreads = max(workerThreads, 0)
	s.mu.Unlock()
}

// EnginePreferences returns the active runtime engine preferences.
func (s *Session) EnginePreferences() (maxBombRatio float64, autoScanRules bool, defaultCharset string, workerThreads int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.maxBombRatio, s.autoScanRules, s.defaultCharset, s.workerThreads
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
		if lf.BackingCloser != nil {
			if err := lf.BackingCloser.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if idx < len(s.layers) {
		s.layers = s.layers[:idx]
	}
	return firstErr
}

// OpenRootFileWithSalvage mounts a damaged local archive directly in Salvage recovery mode.
func (s *Session) OpenRootFileWithSalvage(
	ctx context.Context,
	filePath string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	src, err := vfs.OpenLocalArchiveSource(filePath)
	if err != nil {
		return err
	}
	tracker := newTrackingReaderAt(ctx, src.Reader, src.TotalSize, src.DisplayName, onProg)
	ar, err := vfs.DefaultRegistry.Open(ctx, tracker, vfs.OpenOptions{
		Name:           src.LogicalName,
		Size:           src.TotalSize,
		Password:       pwd,
		Salvage:        true,
		OnEntryIndexed: tracker.noteEntries,
	})
	tracker.stopTracking()
	if err != nil {
		_ = src.Close()
		return err
	}
	s.mu.RLock()
	bombRatio := s.maxBombRatio
	autoScan := s.autoScanRules
	defCharset := s.defaultCharset
	s.mu.RUnlock()
	var activeRules *security.RuleEngine
	if autoScan {
		activeRules = s.ruleEngine
	}
	frame, idxErr := buildLayerFrameWithProgress(ctx, src.DisplayName, filePath, src.TotalSize, ar, src, src.VolumePaths, activeRules, bombRatio, defCharset, onProg)
	if idxErr != nil {
		_ = ar.Close()
		_ = src.Close()
		return idxErr
	}
	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.layers = []*LayerFrame{frame}
	s.mu.Unlock()
	return nil
}

// OpenRootFile opens a local archive file as depth-0 root of the session stack.
func (s *Session) OpenRootFile(ctx context.Context, filePath string, pwd vfs.PasswordProvider) error {
	return s.OpenRootFileWithProgress(ctx, filePath, pwd, nil)
}

// OpenRootFileWithProgress opens a local archive file with real-time byte, entry, and stage progress callbacks.
// Multi-volume split archives (.001/.002/..., .z01/.zip) and self-extracting executables (SFX) are detected automatically.
func (s *Session) OpenRootFileWithProgress(
	ctx context.Context,
	filePath string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	src, err := vfs.OpenLocalArchiveSource(filePath)
	if err != nil {
		return err
	}

	displayName := src.DisplayName
	totalSize := src.TotalSize
	if onProg != nil {
		stage := "Probing archive container format..."
		if src.VolumeCount > 1 {
			stage = fmt.Sprintf("Stitching %d split volumes & probing container...", src.VolumeCount)
		}
		onProg(LoadProgress{
			ArchiveName: displayName,
			Stage:       stage,
			Percent:     3,
			BytesTotal:  totalSize,
		})
	}

	var volOpener vfs.VolumeOpener
	if src.VolumeCount <= 1 {
		volOpener = vfs.OSVolumeOpener{Dir: filepath.Dir(filePath)}
	}
	tracker := newTrackingReaderAt(ctx, src.Reader, totalSize, displayName, onProg)
	openOpts := vfs.OpenOptions{
		Name:           src.LogicalName,
		Size:           totalSize,
		Password:       pwd,
		Volumes:        volOpener,
		OnEntryIndexed: tracker.noteEntries,
	}
	ar, err := vfs.DefaultRegistry.Open(ctx, tracker, openOpts)
	if err != nil && !errors.Is(err, vfs.ErrPasswordRequired) && !errors.Is(err, vfs.ErrInvalidPassword) && !errors.Is(err, context.Canceled) {
		// Automatic best-effort salvage fallback for damaged/truncated ZIP archives missing EOCD.
		salvageOpts := openOpts
		salvageOpts.Salvage = true
		if salvaged, sErr := vfs.DefaultRegistry.Open(ctx, tracker, salvageOpts); sErr == nil {
			ar = salvaged
			err = nil
		}
	}
	tracker.stopTracking()
	if err != nil {
		_ = src.Close()
		return err
	}
	if src.VolumeCount > 1 {
		ar = vfs.WithMultiVolumeCaps(ar, src.VolumeCount)
	}

	s.mu.RLock()
	bombRatio, autoScan, defCharset, _ := s.maxBombRatio, s.autoScanRules, s.defaultCharset, s.workerThreads
	s.mu.RUnlock()
	var activeRules *security.RuleEngine
	if autoScan {
		activeRules = s.ruleEngine
	}
	frame, idxErr := buildLayerFrameWithProgress(ctx, displayName, filePath, totalSize, ar, src, src.VolumePaths, activeRules, bombRatio, defCharset, onProg)
	if idxErr != nil {
		_ = ar.Close()
		_ = src.Close()
		return idxErr
	}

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
	s.mu.RLock()
	bombRatio, autoScan, defCharset := s.maxBombRatio, s.autoScanRules, s.defaultCharset
	s.mu.RUnlock()
	var activeRules *security.RuleEngine
	if autoScan {
		activeRules = s.ruleEngine
	}
	frame, idxErr := buildLayerFrameWithProgress(ctx, name, "", int64(len(data)), ar, nil, nil, activeRules, bombRatio, defCharset, nil)
	if idxErr != nil {
		_ = ar.Close()
		return idxErr
	}
	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.layers = []*LayerFrame{frame}
	s.mu.Unlock()
	return nil
}

func buildLayerFrameWithProgress(
	ctx context.Context,
	name, diskPath string,
	archiveBytes int64,
	ar vfs.ArchiveReader,
	closer io.Closer,
	volumePaths []string,
	rules *security.RuleEngine,
	maxBombRatio float64,
	defaultEnc string,
	onProg LoadProgressFunc,
) (*LayerFrame, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries := slices.Clone(ar.Entries())
	entryCount := len(entries)

	if onProg != nil {
		onProg(LoadProgress{
			ArchiveName:  name,
			Stage:        "Detecting filename charset & scanning YAML security rules...",
			Percent:      80,
			BytesRead:    archiveBytes,
			BytesTotal:   archiveBytes,
			EntriesFound: entryCount,
		})
	}

	if defaultEnc == "" {
		defaultEnc = charset.EncodingAuto
	}
	resolvedEnc, _ := charset.ApplyEntries(entries, defaultEnc)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if maxBombRatio <= 0 {
		maxBombRatio = 200.0
	}
	audit := security.ScanEntriesWithEngine(entries, maxBombRatio, rules)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if onProg != nil {
		onProg(LoadProgress{
			ArchiveName:  name,
			Stage:        "Building O(1) virtual directory tree index...",
			Percent:      90,
			BytesRead:    archiveBytes,
			BytesTotal:   archiveBytes,
			EntriesFound: entryCount,
		})
	}
	idx := buildLayerIndex(entries)

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if onProg != nil {
		onProg(LoadProgress{
			ArchiveName:  name,
			Stage:        "Ready",
			Percent:      100,
			BytesRead:    archiveBytes,
			BytesTotal:   archiveBytes,
			EntriesFound: entryCount,
		})
	}

	return &LayerFrame{
		Name:          name,
		DiskPath:      diskPath,
		ArchiveBytes:  archiveBytes,
		Reader:        ar,
		BackingCloser: closer,
		VolumePaths:   volumePaths,
		Entries:       entries,
		Charset:       resolvedEnc,
		Audit:         audit,
		idx:           idx,
	}, nil
}

// buildLayerIndex builds the O(1) per-directory row tables and lazy tree children in O(N + D) time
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

type tempSpoolCloser struct {
	file *os.File
	path string
}

func (t *tempSpoolCloser) Close() error {
	var err error
	if t.file != nil {
		err = t.file.Close()
		t.file = nil
	}
	if t.path != "" {
		_ = os.Remove(t.path)
		t.path = ""
	}
	return err
}

// DrillIntoNested streams an inner archive entry (in-memory up to 64 MiB, or transparently
// spooled to an auto-cleaned temporary file beyond 64 MiB) and pushes it onto the layer stack.
func (s *Session) DrillIntoNested(ctx context.Context, id vfs.EntryID, pwd vfs.PasswordProvider) error {
	return s.DrillIntoNestedWithProgress(ctx, id, pwd, nil)
}

// DrillIntoNestedWithProgress streams an inner archive entry with live byte & indexing progress.
func (s *Session) DrillIntoNestedWithProgress(
	ctx context.Context,
	id vfs.EntryID,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	const (
		maxNestedLayerDepth  = 8
		maxNestedSpoolBytes  = int64(4 << 30)
		nestedBombGraceBytes = int64(16 << 20)
	)
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	if len(s.layers) >= maxNestedLayerDepth {
		s.mu.RUnlock()
		return fmt.Errorf("nested archive depth limit (%d layers) exceeded", maxNestedLayerDepth)
	}
	baseDepth := len(s.layers)
	parentFrame := s.layers[baseDepth-1]
	if int(id) >= len(parentFrame.Entries) {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	entry := parentFrame.Entries[id]
	reader := parentFrame.Reader
	bombRatio := s.maxBombRatio
	autoScan := s.autoScanRules
	defCharset := s.defaultCharset
	s.mu.RUnlock()

	if bombRatio <= 0 {
		bombRatio = 200.0
	}
	compFloor := entry.CompressedSize
	if compFloor <= 0 && entry.UncompressedSize > 0 {
		compFloor = max(entry.UncompressedSize/16, 1)
	}

	baseName := path.Base(entry.Path)
	expectedBytes := max(entry.UncompressedSize, 0)
	if expectedBytes > maxNestedSpoolBytes {
		return fmt.Errorf("%w: nested archive size %d exceeds %d limit", security.ErrBombQuota, expectedBytes, maxNestedSpoolBytes)
	}
	if compFloor > 0 && expectedBytes > nestedBombGraceBytes && float64(expectedBytes)/float64(compFloor) > bombRatio {
		return fmt.Errorf("%w: nested archive expansion ratio exceeds %.0fx", security.ErrBombRatio, bombRatio)
	}

	if onProg != nil {
		stage := "Streaming nested archive into memory..."
		if expectedBytes > maxInMemoryNestedBytes {
			stage = "Spooling large nested archive to temporary storage..."
		}
		onProg(LoadProgress{
			ArchiveName: baseName,
			Stage:       stage,
			Percent:     5,
			BytesTotal:  expectedBytes,
		})
	}

	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return err
	}

	var (
		rawBuf      bytes.Buffer
		spoolFile   *os.File
		spoolCloser *tempSpoolCloser
		totalRead   int64
	)
	cleanupSpool := func() {
		if spoolCloser != nil {
			_ = spoolCloser.Close()
			spoolCloser = nil
			spoolFile = nil
		}
	}

	if expectedBytes > maxInMemoryNestedBytes {
		f, cErr := os.CreateTemp("", "packvector-nested-*")
		if cErr != nil {
			_ = rc.Close()
			return cErr
		}
		spoolFile = f
		spoolCloser = &tempSpoolCloser{file: f, path: f.Name()}
	} else if expectedBytes > 0 {
		rawBuf.Grow(int(expectedBytes))
	}

	chunk := vfs.GetLargeBuf()
	var lastEmit int64
	for {
		if err := ctx.Err(); err != nil {
			vfs.PutLargeBuf(chunk)
			_ = rc.Close()
			cleanupSpool()
			return err
		}
		n, rErr := rc.Read(chunk)
		if n > 0 {
			nextTotal := totalRead + int64(n)
			if nextTotal > maxNestedSpoolBytes {
				vfs.PutLargeBuf(chunk)
				_ = rc.Close()
				cleanupSpool()
				return security.ErrBombQuota
			}
			if compFloor > 0 && nextTotal > nestedBombGraceBytes && float64(nextTotal)/float64(compFloor) > bombRatio {
				vfs.PutLargeBuf(chunk)
				_ = rc.Close()
				cleanupSpool()
				return security.ErrBombRatio
			}
			if spoolFile == nil && int64(rawBuf.Len()+n) > maxInMemoryNestedBytes {
				f, cErr := os.CreateTemp("", "packvector-nested-*")
				if cErr != nil {
					vfs.PutLargeBuf(chunk)
					_ = rc.Close()
					return cErr
				}
				spoolFile = f
				spoolCloser = &tempSpoolCloser{file: f, path: f.Name()}
				if rawBuf.Len() > 0 {
					if _, wErr := spoolFile.Write(rawBuf.Bytes()); wErr != nil {
						vfs.PutLargeBuf(chunk)
						_ = rc.Close()
						cleanupSpool()
						return wErr
					}
					rawBuf.Reset()
				}
			}
			if spoolFile != nil {
				if _, wErr := spoolFile.Write(chunk[:n]); wErr != nil {
					vfs.PutLargeBuf(chunk)
					_ = rc.Close()
					cleanupSpool()
					return wErr
				}
			} else {
				rawBuf.Write(chunk[:n])
			}
			totalRead = nextTotal
			if onProg != nil {
				now := time.Now().UnixNano()
				if now-lastEmit >= progressEmitIntervalNs {
					lastEmit = now
					pct := float32(25)
					if expectedBytes > 0 {
						pct = 5 + min(float32(totalRead)/float32(expectedBytes), 1)*45
					}
					stage := "Streaming nested archive into memory..."
					if spoolFile != nil {
						stage = "Spooling large nested archive to temporary storage..."
					}
					onProg(LoadProgress{
						ArchiveName: baseName,
						Stage:       stage,
						Percent:     pct,
						BytesRead:   totalRead,
						BytesTotal:  expectedBytes,
					})
				}
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			vfs.PutLargeBuf(chunk)
			_ = rc.Close()
			cleanupSpool()
			return rErr
		}
	}
	vfs.PutLargeBuf(chunk)
	_ = rc.Close()

	var (
		srcReaderAt io.ReaderAt
		backing     io.Closer
	)
	if spoolFile != nil {
		srcReaderAt = spoolFile
		backing = spoolCloser
	} else {
		rawBytes := rawBuf.Bytes()
		srcReaderAt = bytes.NewReader(rawBytes)
	}

	tracker := newTrackingReaderAt(ctx, srcReaderAt, totalRead, baseName, onProg)
	subAr, err := vfs.DefaultRegistry.Open(ctx, tracker, vfs.OpenOptions{
		Name:           baseName,
		Size:           totalRead,
		Password:       pwd,
		OnEntryIndexed: tracker.noteEntries,
	})
	tracker.stopTracking()
	if err != nil {
		cleanupSpool()
		return err
	}

	var activeRules *security.RuleEngine
	if autoScan {
		activeRules = s.ruleEngine
	}
	frame, idxErr := buildLayerFrameWithProgress(ctx, baseName, "", totalRead, subAr, backing, nil, activeRules, bombRatio, defCharset, onProg)
	if idxErr != nil {
		_ = subAr.Close()
		cleanupSpool()
		return idxErr
	}
	frame.ParentEntryID = entry.ID
	frame.ParentEntryPath = strings.Trim(strings.ReplaceAll(entry.Path, "\\", "/"), "/")
	frame.ParentEntryMode = entry.Mode
	s.mu.Lock()
	if len(s.layers) != baseDepth || s.layers[baseDepth-1] != parentFrame {
		s.mu.Unlock()
		_ = subAr.Close()
		cleanupSpool()
		return context.Canceled
	}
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

// ActiveLayerMeta returns an O(1) metadata snapshot of the active layer WITHOUT cloning Entries or Audit.Issues.
// Callers that need individual threat issues should call AuditIssues(scopePrefix, severityFilter, searchQuery).
func (s *Session) ActiveLayerMeta() (LayerMeta, vfs.ReaderCaps, []string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return LayerMeta{}, vfs.ReaderCaps{}, nil, false
	}
	names := make([]string, len(s.layers))
	for i, lf := range s.layers {
		names[i] = lf.Name
	}
	cur := s.layers[len(s.layers)-1]
	regFiles, totalDirs := 0, 1
	if cur.idx != nil {
		regFiles = cur.idx.regularFiles
		totalDirs = cur.idx.totalDirs
	}
	auditSummary := cur.Audit
	issueCount := len(cur.Audit.Issues)
	auditSummary.Issues = nil
	return LayerMeta{
		Name:         cur.Name,
		DiskPath:     cur.DiskPath,
		Charset:      cur.Charset,
		Comment:      cur.Reader.Comment(),
		TotalEntries: len(cur.Entries),
		RegularFiles: regFiles,
		TotalDirs:    totalDirs,
		IssueCount:   issueCount,
		Audit:        auditSummary,
	}, cur.Reader.Caps(), names, true
}

// EntryAt returns a single vfs.Entry by ID in O(1) time without cloning the entire layer.
func (s *Session) EntryAt(id vfs.EntryID) (vfs.Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return vfs.Entry{}, false
	}
	cur := s.layers[len(s.layers)-1]
	if int(id) < 0 || int(id) >= len(cur.Entries) {
		return vfs.Entry{}, false
	}
	return cur.Entries[id], true
}

// FindEntryByPath looks up a single vfs.Entry matching cleanPath without cloning the Entries slice.
func (s *Session) FindEntryByPath(cleanPath string) (vfs.Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return vfs.Entry{}, false
	}
	target := strings.TrimSuffix(cleanPath, "/")
	cur := s.layers[len(s.layers)-1]
	for i := range cur.Entries {
		if strings.TrimSuffix(cur.Entries[i].Path, "/") == target {
			return cur.Entries[i], true
		}
	}
	return vfs.Entry{}, false
}

// PreviewCharsetDiff computes a 20-line filename encoding diff on the active layer without cloning all entries.
func (s *Session) PreviewCharsetDiff(targetEnc string, maxLines int) (beforeTxt, afterTxt, resolved string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return "", "", charset.EncodingUTF8, false
	}
	cur := s.layers[len(s.layers)-1]
	b, a, r := charset.PreviewDiff(cur.Entries, targetEnc, maxLines)
	return b, a, r, true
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
	var rules *security.RuleEngine
	if s.autoScanRules {
		rules = s.ruleEngine
	}
	cur.Audit = security.ScanEntriesWithEngine(cur.Entries, max(s.maxBombRatio, 10), rules)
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
	cur.Audit = security.ScanEntriesWithEngine(cur.Entries, max(s.maxBombRatio, 10), s.ruleEngine)
	return cur.Audit
}

func pathMatchesScope(entryPath, cleanScope string) bool {
	if cleanScope == "" {
		return true
	}
	cp := strings.Trim(strings.ReplaceAll(entryPath, "\\", "/"), "/")
	return cp == cleanScope || strings.HasPrefix(cp, cleanScope+"/")
}

// AuditIssues returns filtered static + payload threat findings for a specific file/folder scope (or "" for entire archive).
func (s *Session) AuditIssues(scopePath, severityFilter, searchQuery string) []security.ThreatIssue {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	issues := cur.Audit.Issues
	if len(issues) == 0 {
		return nil
	}
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")
	sev := strings.ToUpper(strings.TrimSpace(severityFilter))
	if sev == "ALL" {
		sev = ""
	}
	q := strings.ToLower(strings.TrimSpace(searchQuery))

	if cleanScope == "" && sev == "" && q == "" {
		return slices.Clone(issues)
	}

	out := make([]security.ThreatIssue, 0, min(len(issues), 256))
	for i := range issues {
		iss := &issues[i]
		if cleanScope != "" && !pathMatchesScope(iss.Path, cleanScope) {
			continue
		}
		if sev != "" && string(iss.Severity) != sev {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(iss.Path), q) &&
				!strings.Contains(strings.ToLower(iss.RuleID), q) &&
				!strings.Contains(strings.ToLower(iss.Kind), q) &&
				!strings.Contains(strings.ToLower(iss.Category), q) &&
				!strings.Contains(strings.ToLower(iss.Detail), q) {
				continue
			}
		}
		out = append(out, *iss)
	}
	return out
}

// ScopedAuditCounts returns (totalIssues, highRiskIssues, warningIssues, matchingRegularFiles) within scopePath.
func (s *Session) ScopedAuditCounts(scopePath string) (totalIssues, highRisk, warnings, targetFiles int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return 0, 0, 0, 0
	}
	cur := s.layers[len(s.layers)-1]
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")
	for i := range cur.Audit.Issues {
		iss := &cur.Audit.Issues[i]
		if !pathMatchesScope(iss.Path, cleanScope) {
			continue
		}
		totalIssues++
		if iss.Severity == security.RiskBlocked {
			highRisk++
		} else {
			warnings++
		}
	}
	if cleanScope == "" {
		if cur.idx != nil {
			targetFiles = cur.idx.regularFiles
		}
	} else {
		for i := range cur.Entries {
			if cur.Entries[i].Mode.IsRegular() && pathMatchesScope(cur.Entries[i].Path, cleanScope) {
				targetFiles++
			}
		}
	}
	return totalIssues, highRisk, warnings, targetFiles
}

// ResolveSelectionTargets expands UI selection keys ("id:<N>" and "dir:<prefix>") into deduplicated vfs.EntryIDs.
func (s *Session) ResolveSelectionTargets(keys []string) []vfs.EntryID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 || len(keys) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	seen := make(map[vfs.EntryID]bool, len(keys))
	var dirPrefixes []string
	var out []vfs.EntryID

	for _, k := range keys {
		if after, ok := strings.CutPrefix(k, "id:"); ok {
			var id uint32
			if _, err := fmt.Sscanf(after, "%d", &id); err == nil && int(id) < len(cur.Entries) {
				eid := vfs.EntryID(id)
				if cur.Entries[eid].IsDir() {
					dp := strings.Trim(cur.Entries[eid].Path, "/")
					if dp != "" {
						dirPrefixes = append(dirPrefixes, dp)
					}
				}
				if !seen[eid] {
					seen[eid] = true
					out = append(out, eid)
				}
			}
		} else if after, ok := strings.CutPrefix(k, "dir:"); ok {
			clean := strings.Trim(after, "/")
			if clean != "" {
				dirPrefixes = append(dirPrefixes, clean)
			}
		}
	}

	if len(dirPrefixes) > 0 {
		for i := range cur.Entries {
			e := &cur.Entries[i]
			if seen[e.ID] {
				continue
			}
			cleanP := strings.Trim(e.Path, "/")
			for _, pre := range dirPrefixes {
				if cleanP == pre || strings.HasPrefix(cleanP, pre+"/") {
					seen[e.ID] = true
					out = append(out, e.ID)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// ResolveSelectionPaths converts UI selection keys ("id:<N>" and "dir:<prefix>") into clean relative archive paths.
func (s *Session) ResolveSelectionPaths(keys []string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 || len(keys) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	seen := make(map[string]bool, len(keys))
	var out []string
	for _, k := range keys {
		var p string
		if after, ok := strings.CutPrefix(k, "id:"); ok {
			var id uint32
			if _, err := fmt.Sscanf(after, "%d", &id); err == nil && int(id) < len(cur.Entries) {
				p = strings.Trim(cur.Entries[id].Path, "/")
			}
		} else if after, ok := strings.CutPrefix(k, "dir:"); ok {
			p = strings.Trim(after, "/")
		}
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// RunDeepSecurityAudit executes a multi-core streaming payload scan across the entire active archive.
func (s *Session) RunDeepSecurityAudit(
	ctx context.Context,
	maxEntries int,
	onProgress func(done, total int),
) (security.StreamAuditResult, error) {
	return s.RunScopedSecurityAudit(ctx, "", maxEntries, onProgress)
}

// RunScopedSecurityAudit executes a multi-core streaming payload scan (CRC32 + SHA256 + Shannon entropy + YAML malware rules)
// restricted to scopePath (a single file path, a specific folder subtree, or "" for the entire archive),
// merging any discovered payload malware hits into the active layer's AuditReport.
func (s *Session) RunScopedSecurityAudit(
	ctx context.Context,
	scopePath string,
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
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")

	var targets []vfs.EntryID
	if cleanScope != "" {
		for i := range cur.Entries {
			e := &cur.Entries[i]
			if e.Mode.IsRegular() && pathMatchesScope(e.Path, cleanScope) {
				targets = append(targets, e.ID)
				if maxEntries > 0 && len(targets) >= maxEntries {
					break
				}
			}
		}
		if len(targets) == 0 {
			s.mu.RUnlock()
			return security.StreamAuditResult{}, nil
		}
	}
	s.mu.RUnlock()

	res, err := security.AuditStreamWithRules(ctx, reader, eng, targets, maxEntries, onProgress)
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
	crcStr := "-"
	if !e.IsDir() && (e.Flags&vfs.EntryFlagHasCRC32 != 0 || e.CRC32 != 0) {
		crcStr = fmt.Sprintf("%08X", e.CRC32)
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

// ReadEntryPreview reads up to 64 KiB of an entry into memory without creating temporary files,
// classifying whether the payload is UTF-8 text or binary.
func (s *Session) ReadEntryPreview(ctx context.Context, id vfs.EntryID) (data []byte, entry vfs.Entry, isBinary bool, err error) {
	return s.ReadEntryPreviewWithLimit(ctx, id, previewCapBytes)
}

// ReadEntryPreviewWithLimit reads up to maxBytes (clamped to [previewCapBytes, 16 MiB]) of an entry
// directly in memory without creating temporary files.
func (s *Session) ReadEntryPreviewWithLimit(ctx context.Context, id vfs.EntryID, maxBytes int64) (data []byte, entry vfs.Entry, isBinary bool, err error) {
	if maxBytes <= 0 {
		maxBytes = previewCapBytes
	}
	const hardPreviewLimit = 16 << 20
	if maxBytes > hardPreviewLimit {
		maxBytes = hardPreviewLimit
	}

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

	data, err = io.ReadAll(io.LimitReader(rc, maxBytes))
	if err != nil {
		return nil, entry, false, err
	}
	isBin := simd.HasZeroByte(data) || !utf8.Valid(data)
	return data, entry, isBin, nil
}

// ExtractOptions configures commercial extraction options over the active archive layer.
type ExtractOptions struct {
	DestDir         string
	UseSmartDir     bool
	Targets         []vfs.EntryID
	IncludePatterns []string
	ExcludePatterns []string
	FlattenPaths    bool
	StripComponents int
	TrimPrefix      string
	SourceCleanup   bool
	WriterOpts      security.RootWriterOptions
}

// ExtractActive runs ExecuteExtract on the currently mounted archive layer.
func (s *Session) ExtractActive(ctx context.Context, destDir string, useSmartDir bool, targets []vfs.EntryID, opts security.RootWriterOptions) (ExtractResult, error) {
	return s.ExtractActiveWithOptions(ctx, ExtractOptions{
		DestDir:     destDir,
		UseSmartDir: useSmartDir,
		Targets:     targets,
		WriterOpts:  opts,
	})
}

// ExtractActiveWithOptions runs ExecuteExtract on the currently mounted archive layer with full commercial options.
func (s *Session) ExtractActiveWithOptions(ctx context.Context, jobOpts ExtractOptions) (ExtractResult, error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return ExtractResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	rootLayer := s.layers[0]
	layerCount := len(s.layers)
	reader := cur.Reader
	name := cur.Name
	rootDiskPath := rootLayer.DiskPath
	archBytes := cur.ArchiveBytes
	if archBytes <= 0 {
		archBytes = rootLayer.ArchiveBytes
	}
	workers := s.workerThreads
	volPaths := slices.Clone(rootLayer.VolumePaths)

	opts := jobOpts.WriterOpts
	if opts.MaxBombRatio <= 0 {
		opts.MaxBombRatio = s.maxBombRatio
	}
	if opts.SourcePath == "" && rootDiskPath != "" {
		opts.SourcePath = rootDiskPath
	}
	if opts.ArchivePhysicalSize <= 0 && archBytes > 0 {
		opts.ArchivePhysicalSize = archBytes
	}

	var pathOverrides map[vfs.EntryID]string
	for i := range cur.Entries {
		e := &cur.Entries[i]
		if len(e.RawName) > 0 && e.Flags&vfs.EntryFlagRawUTF8 == 0 && e.Path != "" {
			if pathOverrides == nil {
				pathOverrides = make(map[vfs.EntryID]string, 64)
			}
			pathOverrides[e.ID] = e.Path
		}
	}
	s.mu.RUnlock()

	res, err := ExecuteExtract(ctx, reader, ExtractJob{
		ArchiveName:     name,
		BaseDestDir:     jobOpts.DestDir,
		UseSmartDir:     jobOpts.UseSmartDir,
		Targets:         jobOpts.Targets,
		IncludePatterns: jobOpts.IncludePatterns,
		ExcludePatterns: jobOpts.ExcludePatterns,
		PathOverrides:   pathOverrides,
		FlattenPaths:    jobOpts.FlattenPaths,
		StripComponents: jobOpts.StripComponents,
		TrimPrefix:      jobOpts.TrimPrefix,
		SourceCleanup:   jobOpts.SourceCleanup,
		Concurrency:     workers,
		WriterOpts:      opts,
		Telemetry:       s.telemetry,
	})
	if err != nil {
		return res, err
	}

	if jobOpts.SourceCleanup && layerCount == 1 && len(jobOpts.Targets) == 0 && len(jobOpts.IncludePatterns) == 0 &&
		res.SkippedThreats == 0 && res.BrokenFiles == 0 && res.SkippedConflicts == 0 && len(volPaths) > 0 {
		_ = s.Close()
		allRemoved := true
		for _, vp := range volPaths {
			if rmErr := os.Remove(vp); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				allRemoved = false
			}
		}
		res.SourceCleaned = allRemoved
	}
	return res, nil
}

// SnapshotEntries returns a shallow slice clone of the active layer's entries (if mounted).
func (s *Session) SnapshotEntries() ([]vfs.Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil, false
	}
	cur := s.layers[len(s.layers)-1]
	return slices.Clone(cur.Entries), true
}

// StreamEntryToWriter decompresses and copies a single entry directly into w (used for on-demand OS Drag-Out file promises).
func (s *Session) StreamEntryToWriter(ctx context.Context, id vfs.EntryID, w io.Writer) error {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	s.mu.RUnlock()

	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return err
	}
	defer rc.Close()

	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)
	_, err = io.CopyBuffer(w, rc, buf)
	return err
}
