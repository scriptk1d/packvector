// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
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
	resolvedEnc, _ := applyLayerCharset(entries, defaultEnc)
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

func applyLayerCharset(entries []vfs.Entry, requested string) (resolved string, changed int) {
	resolved, changed = charset.ApplyEntries(entries, requested)
	for i := range entries {
		p := entries[i].Path
		if len(p) <= 2 || p[0] != '.' || p[1] != '/' {
			continue
		}
		for strings.HasPrefix(p, "./") {
			rest := p[2:]
			if rest == "" || strings.HasPrefix(rest, "..") {
				break
			}
			p = rest
		}
		if p != entries[i].Path {
			entries[i].Path = p
		}
	}
	return resolved, changed
}
