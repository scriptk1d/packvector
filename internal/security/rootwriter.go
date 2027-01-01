// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// ConflictAction specifies how RootWriter resolves an existing destination path collision.
type ConflictAction uint8

const (
	ConflictOverwrite ConflictAction = iota + 1
	ConflictSkip
	ConflictAutoRename
	ConflictAbort
	ConflictAutoRenameExisting
)

// ConflictPolicy configures declarative overwrite collision handling in RootWriter.
type ConflictPolicy uint8

const (
	ConflictPolicyDefault ConflictPolicy = iota
	ConflictPolicyAsk
	ConflictPolicyOverwriteAll
	ConflictPolicySkipExisting
	ConflictPolicyOverwriteOlder
	ConflictPolicySkipIdentical
	ConflictPolicyAutoRenameNew
	ConflictPolicyAutoRenameExisting
	ConflictPolicyAbort
)

// String returns a human-readable identifier for p.
func (p ConflictPolicy) String() string {
	switch p {
	case ConflictPolicyAsk:
		return "ask"
	case ConflictPolicyOverwriteAll:
		return "overwrite_all"
	case ConflictPolicySkipExisting:
		return "skip_existing"
	case ConflictPolicyOverwriteOlder:
		return "overwrite_older"
	case ConflictPolicySkipIdentical:
		return "skip_identical"
	case ConflictPolicyAutoRenameNew:
		return "auto_rename_new"
	case ConflictPolicyAutoRenameExisting:
		return "auto_rename_existing"
	case ConflictPolicyAbort:
		return "abort"
	default:
		return "default"
	}
}

// ParseConflictPolicy parses a CLI/config conflict policy string into a ConflictPolicy value.
func ParseConflictPolicy(s string) ConflictPolicy {
	norm := strings.ToLower(strings.TrimSpace(s))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.ReplaceAll(norm, " ", "_")
	switch norm {
	case "ask", "prompt", "interactive":
		return ConflictPolicyAsk
	case "overwrite", "overwrite_all", "all", "force", "replace":
		return ConflictPolicyOverwriteAll
	case "skip", "skip_existing", "keep", "no_clobber":
		return ConflictPolicySkipExisting
	case "older", "overwrite_older", "update", "newer":
		return ConflictPolicyOverwriteOlder
	case "identical", "skip_identical", "dedup":
		return ConflictPolicySkipIdentical
	case "rename", "autorename", "auto_rename", "auto_rename_new", "rename_new":
		return ConflictPolicyAutoRenameNew
	case "rename_existing", "auto_rename_existing", "backup", "backup_existing":
		return ConflictPolicyAutoRenameExisting
	case "abort", "fail", "cancel", "error":
		return ConflictPolicyAbort
	default:
		return ConflictPolicyDefault
	}
}

// ConflictInfo provides rich metadata about both the incoming archive entry and the existing destination file.
type ConflictInfo struct {
	RelPath      string
	DestFullPath string
	IncomingSize int64
	IncomingTime time.Time
	IncomingCRC  uint32
	ExistingSize int64
	ExistingTime time.Time
	ExistingDir  bool
}

// ConflictResolver decides how to handle an existing file path inside the extraction root.
type ConflictResolver func(ctx context.Context, relPath string) (ConflictAction, error)

// RootWriterOptions configures confinement quotas, bomb thresholds, and conflict callbacks.
type RootWriterOptions struct {
	MaxTotalBytes       int64
	MaxBombRatio        float64
	StrictThreats       bool
	FastOverwrite       bool
	KeepBroken          bool
	SourcePath          string // Optional source archive path for OS Mark-of-the-Web (MotW) propagation
	OnConflict          ConflictResolver
	OnConflictInfo      func(context.Context, ConflictInfo) (ConflictAction, error)
	Policy              ConflictPolicy
	ArchivePhysicalSize int64
	OnProgress          func(bytesDelta, filesDelta int64)
}

type dirMeta struct {
	relPath string
	perm    fs.FileMode
	modTime time.Time
}

type pendingLink struct {
	relPath    string
	target     string
	modTime    time.Time
	isHardlink bool
	canceled   bool
}

const bombGraceBytes = 16 << 20

type bombGuardReader struct {
	r                   io.Reader
	compFloor           int64
	archivePhysicalSize int64
	maxRatio            float64
	maxTotalBytes       int64
	entryWritten        int64
	totalWritten        *atomic.Int64
	onProgress          func(bytesDelta, filesDelta int64)
}

func (b *bombGuardReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if n > 0 {
		delta := int64(n)
		b.entryWritten += delta
		globalTotal := b.totalWritten.Add(delta)
		if b.onProgress != nil {
			b.onProgress(delta, 0)
		}
		if globalTotal > b.maxTotalBytes {
			return n, ErrBombQuota
		}
		if b.entryWritten > bombGraceBytes && b.compFloor > 0 {
			if float64(b.entryWritten)/float64(b.compFloor) > b.maxRatio {
				return n, ErrBombRatio
			}
		}
		if b.archivePhysicalSize > 0 && globalTotal > bombGraceBytes {
			if float64(globalTotal)/float64(b.archivePhysicalSize) > b.maxRatio {
				return n, ErrBombRatio
			}
		}
	}
	return n, err
}

// RootWriter implements vfs.EntrySink backed by Go's kernel-confined os.Root handle.
type RootWriter struct {
	root             *os.Root
	destBase         string
	opts             RootWriterOptions
	originStamp      OriginStamp
	totalWritten     atomic.Int64
	skippedRisk      atomic.Int64
	skippedConflicts atomic.Int64
	brokenFiles      atomic.Int64

	closeOnce sync.Once
	closeErr  error

	dirCache sync.Map

	dirRootMu sync.RWMutex
	dirRoots  map[string]*os.Root

	dirMu sync.Mutex
	dirs  map[string]dirMeta

	hasLinkState   atomic.Bool
	linkMu         sync.Mutex
	links          []pendingLink
	renamedTargets map[string]string
	skippedTargets map[string]bool
}

// NewRootWriter opens a traversal-resistant os.Root handle rooted at destDir.
func NewRootWriter(destDir string, opts RootWriterOptions) (*RootWriter, error) {
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = 64 << 30
	}
	if opts.MaxBombRatio <= 0 {
		opts.MaxBombRatio = 200.0
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, err
	}
	var stamp OriginStamp
	if opts.SourcePath != "" {
		stamp = CaptureOriginStamp(opts.SourcePath)
	}
	return &RootWriter{
		root:           root,
		destBase:       destDir,
		opts:           opts,
		originStamp:    stamp,
		dirRoots:       make(map[string]*os.Root, 32),
		dirs:           make(map[string]dirMeta, 128),
		renamedTargets: make(map[string]string),
		skippedTargets: make(map[string]bool),
	}, nil
}

func (w *RootWriter) ThreadSafe() bool { return true }

// SkippedThreats returns the count of suspicious entries skipped in non-strict mode.
func (w *RootWriter) SkippedThreats() int64 { return w.skippedRisk.Load() }

// SkippedConflicts returns the count of entries skipped due to destination conflict policies.
func (w *RootWriter) SkippedConflicts() int64 { return w.skippedConflicts.Load() }

// BrokenFiles returns the count of damaged entries preserved when KeepBroken is enabled.
func (w *RootWriter) BrokenFiles() int64 { return w.brokenFiles.Load() }

// Close immediately closes the underlying os.Root handle without materializing deferred links
// or restoring directory permissions. Safe to call on error/cancellation or multiple times.
const maxCachedDirRoots = 128

func (w *RootWriter) openParentRoot(relDir string) *os.Root {
	w.dirRootMu.RLock()
	sub := w.dirRoots[relDir]
	w.dirRootMu.RUnlock()
	if sub != nil {
		return sub
	}
	w.dirRootMu.Lock()
	if existing := w.dirRoots[relDir]; existing != nil {
		w.dirRootMu.Unlock()
		return existing
	}
	if len(w.dirRoots) >= maxCachedDirRoots {
		w.dirRootMu.Unlock()
		return nil
	}
	sub, err := w.root.OpenRoot(filepath.FromSlash(relDir))
	if err != nil {
		w.dirRootMu.Unlock()
		return nil
	}
	w.dirRoots[relDir] = sub
	w.dirRootMu.Unlock()
	return sub
}

func (w *RootWriter) Close() error {
	w.closeOnce.Do(func() {
		w.dirRootMu.Lock()
		for k, sub := range w.dirRoots {
			_ = sub.Close()
			delete(w.dirRoots, k)
		}
		w.dirRootMu.Unlock()
		if w.root != nil {
			w.closeErr = w.root.Close()
		}
	})
	return w.closeErr
}

func (w *RootWriter) usesFastOverwrite() bool {
	if w.opts.Policy == ConflictPolicyOverwriteAll {
		return true
	}
	if w.opts.Policy != ConflictPolicyDefault {
		return false
	}
	return w.opts.FastOverwrite || (w.opts.OnConflict == nil && w.opts.OnConflictInfo == nil)
}

func (w *RootWriter) loosenParentDirs(relPath string) {
	for cur := path.Dir(relPath); cur != "" && cur != "."; cur = path.Dir(cur) {
		_ = w.root.Chmod(filepath.FromSlash(cur), 0o755)
		if !strings.Contains(cur, "/") {
			break
		}
	}
}

func (w *RootWriter) ensureParentDir(relDir string) error {
	if relDir == "" || relDir == "." {
		return nil
	}
	if _, ok := w.dirCache.Load(relDir); ok {
		return nil
	}
	osDir := filepath.FromSlash(relDir)
	if err := w.root.MkdirAll(osDir, 0o755); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			// Temporarily relax read-only ancestor directories (e.g. 0555/0500 from prior extraction).
			parts := strings.Split(relDir, "/")
			var acc string
			for _, seg := range parts {
				if acc == "" {
					acc = seg
				} else {
					acc += "/" + seg
				}
				_ = w.root.Chmod(filepath.FromSlash(acc), 0o755)
			}
			if retryErr := w.root.MkdirAll(osDir, 0o755); retryErr != nil {
				return retryErr
			}
		} else {
			return err
		}
	}
	for cur := relDir; cur != "" && cur != "."; cur = path.Dir(cur) {
		w.dirCache.Store(cur, struct{}{})
		if !strings.Contains(cur, "/") {
			break
		}
	}
	return nil
}

func sanitizePerm(mode fs.FileMode, defaultPerm fs.FileMode) fs.FileMode {
	p := mode.Perm() & 0o777
	if p == 0 {
		return defaultPerm
	}
	// Preserve owner traverse (0o100) on readable directories so re-extraction and traversal remain possible.
	if mode.IsDir() && p&0o400 != 0 {
		p |= 0o100
	}
	return p
}

// validateEntryPath validates both entry.RawName (when present) and entry.Path so
// driver-stripped leading slashes, drive letters, ADS colons, or NUL/BiDi characters cannot slip through.
func validateEntryPath(entry *vfs.Entry) (string, error) {
	if len(entry.RawName) > 0 && string(entry.RawName) != entry.Path {
		rawStr := string(entry.RawName)
		if _, err := SanitizeRelPath(rawStr); err != nil {
			// If RawName failed only because of non-UTF8 legacy bytes decoded into Path,
			// still reject any raw path containing NUL, leading slash/backslash, drive colon, or "..".
			normRaw := strings.ReplaceAll(rawStr, "\\", "/")
			if strings.IndexByte(rawStr, 0) >= 0 ||
				strings.HasPrefix(normRaw, "/") ||
				strings.ContainsRune(normRaw, ':') ||
				strings.Contains(normRaw, "..") {
				return "", err
			}
			// Check if entry.Path itself is valid after legacy charset decoding.
			if cleanDecoded, dErr := SanitizeRelPath(entry.Path); dErr == nil {
				return cleanDecoded, nil
			}
			return "", err
		}
	}
	return SanitizeRelPath(entry.Path)
}

func (w *RootWriter) recordRegularOutcome(origRel, actualRel string, skipped bool) {
	if !skipped && actualRel == origRel && !w.hasLinkState.Load() {
		return
	}
	if skipped || actualRel != origRel {
		w.hasLinkState.Store(true)
	}
	w.linkMu.Lock()
	for i := range w.links {
		if w.links[i].relPath == origRel {
			w.links[i].canceled = true
		}
	}
	if skipped {
		w.skippedTargets[origRel] = true
		delete(w.renamedTargets, origRel)
	} else if actualRel != origRel {
		w.renamedTargets[origRel] = actualRel
		delete(w.skippedTargets, origRel)
	} else {
		delete(w.skippedTargets, origRel)
		delete(w.renamedTargets, origRel)
	}
	w.linkMu.Unlock()
}

// ConsumeEntry validates, confines, and writes a single archive entry into the os.Root sandbox.
func (w *RootWriter) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	relPath, err := validateEntryPath(entry)
	if err != nil {
		w.skippedRisk.Add(1)
		if w.opts.StrictThreats {
			return err
		}
		return nil
	}
	if relPath == "" {
		return nil
	}

	if entry.Mode.IsDir() {
		if err := w.ensureParentDir(relPath); err != nil {
			return err
		}
		w.dirMu.Lock()
		w.dirs[relPath] = dirMeta{
			relPath: relPath,
			perm:    sanitizePerm(entry.Mode, 0o755),
			modTime: entry.ModTime,
		}
		w.dirMu.Unlock()
		return nil
	}

	if err := w.ensureParentDir(path.Dir(relPath)); err != nil {
		return err
	}

	isSymlink := entry.IsSymlink()
	isHardlink := entry.IsHardlink()
	if isSymlink || isHardlink {
		safeTarget, lErr := ValidateLinkTarget(relPath, entry.LinkTarget, isHardlink)
		if lErr != nil {
			w.skippedRisk.Add(1)
			if w.opts.StrictThreats {
				return lErr
			}
			return nil
		}
		w.hasLinkState.Store(true)
		w.linkMu.Lock()
		w.links = append(w.links, pendingLink{
			relPath:    relPath,
			target:     safeTarget,
			modTime:    entry.ModTime,
			isHardlink: isHardlink,
		})
		w.linkMu.Unlock()
		return nil
	}

	if !entry.Mode.IsRegular() {
		return nil
	}

	perm := sanitizePerm(entry.Mode, 0o644)
	targetRel, outFile, skipped, err := w.openTargetFile(ctx, relPath, entry, perm)
	if err != nil {
		return err
	}
	if skipped {
		w.recordRegularOutcome(relPath, "", true)
		return nil
	}

	osRel := filepath.FromSlash(targetRel)
	if r == nil {
		if entry.UncompressedSize > 0 {
			_ = outFile.Close()
			_ = w.root.Remove(osRel)
			return fmt.Errorf("security: nil reader for non-empty entry %q (%d bytes)", relPath, entry.UncompressedSize)
		}
		mtimeSet := !entry.ModTime.IsZero() && setFileModTime(outFile, entry.ModTime)
		closeErr := outFile.Close()
		if closeErr != nil {
			return closeErr
		}
		w.recordRegularOutcome(relPath, targetRel, false)
		if len(entry.Xattrs) > 0 || !w.originStamp.Empty() {
			dstFull := filepath.Join(w.destBase, osRel)
			if len(entry.Xattrs) > 0 {
				RestoreSafeUserXattrs(dstFull, entry.Xattrs)
			}
			if !w.originStamp.Empty() {
				ApplyOriginStamp(dstFull, w.originStamp)
			}
		}
		if !mtimeSet && !entry.ModTime.IsZero() {
			_ = w.root.Chtimes(osRel, entry.ModTime, entry.ModTime)
		}
		if w.opts.OnProgress != nil {
			w.opts.OnProgress(0, 1)
		}
		return nil
	}

	compFloor := entry.CompressedSize
	if compFloor <= 0 && entry.UncompressedSize > 0 {
		compFloor = max(entry.UncompressedSize/16, 1)
	}
	guarded := &bombGuardReader{
		r:                   r,
		compFloor:           compFloor,
		archivePhysicalSize: w.opts.ArchivePhysicalSize,
		maxRatio:            w.opts.MaxBombRatio,
		maxTotalBytes:       w.opts.MaxTotalBytes,
		totalWritten:        &w.totalWritten,
		onProgress:          w.opts.OnProgress,
	}

	if entry.UncompressedSize >= 64<<10 && (entry.CompressedSize <= 0 || entry.UncompressedSize <= entry.CompressedSize*8) {
		_ = vfs.PreallocateFile(outFile, entry.UncompressedSize)
	}
	useLarge := entry.UncompressedSize >= 256<<10 || entry.UncompressedSize < 0
	var (
		written int64
		copyErr error
	)
	if useLarge {
		buf := vfs.GetLargeBuf()
		written, copyErr = copyWithSparseHoles(outFile, guarded, buf)
		vfs.PutLargeBuf(buf)
	} else {
		buf := vfs.GetSmallBuf()
		written, copyErr = copyDirectBuffered(outFile, guarded, buf)
		vfs.PutSmallBuf(buf)
	}
	mtimeSet := false
	if copyErr == nil && !entry.ModTime.IsZero() {
		mtimeSet = setFileModTime(outFile, entry.ModTime)
	}
	closeErr := outFile.Close()
	if copyErr != nil {
		if w.opts.KeepBroken && written > 0 && !errors.Is(copyErr, ErrBombQuota) && !errors.Is(copyErr, ErrBombRatio) {
			w.brokenFiles.Add(1)
			w.recordRegularOutcome(relPath, targetRel, false)
			if !w.originStamp.Empty() {
				ApplyOriginStamp(filepath.Join(w.destBase, osRel), w.originStamp)
			}
			if w.opts.OnProgress != nil {
				w.opts.OnProgress(0, 1)
			}
			return nil
		}
		_ = w.root.Remove(osRel)
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	w.recordRegularOutcome(relPath, targetRel, false)
	if len(entry.Xattrs) > 0 || !w.originStamp.Empty() {
		dstFull := filepath.Join(w.destBase, osRel)
		if len(entry.Xattrs) > 0 {
			RestoreSafeUserXattrs(dstFull, entry.Xattrs)
		}
		if !w.originStamp.Empty() {
			ApplyOriginStamp(dstFull, w.originStamp)
		}
	}
	if !mtimeSet && !entry.ModTime.IsZero() {
		_ = w.root.Chtimes(osRel, entry.ModTime, entry.ModTime)
	}
	if w.opts.OnProgress != nil {
		w.opts.OnProgress(0, 1)
	}
	return nil
}

// ConsumeBufferedEntry writes an in-memory pre-decompressed regular file payload in a single write syscall,
// enabling multi-core parallel disk extraction for sequential .tar.zst / .tar.gz streams.
func (w *RootWriter) ConsumeBufferedEntry(ctx context.Context, entry *vfs.Entry, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if entry.IsHardlink() || entry.IsSymlink() {
		return w.ConsumeEntry(ctx, entry, nil)
	}
	relPath, err := validateEntryPath(entry)
	if err != nil {
		w.skippedRisk.Add(1)
		if w.opts.StrictThreats {
			return err
		}
		return nil
	}
	if relPath == "" || !entry.Mode.IsRegular() {
		return nil
	}

	delta := int64(len(payload))
	if delta > 0 {
		globalTotal := w.totalWritten.Add(delta)
		if globalTotal > w.opts.MaxTotalBytes {
			return ErrBombQuota
		}
		compFloor := entry.CompressedSize
		if compFloor > 0 && delta > bombGraceBytes && float64(delta)/float64(compFloor) > w.opts.MaxBombRatio {
			return ErrBombRatio
		}
		if w.opts.ArchivePhysicalSize > 0 && globalTotal > bombGraceBytes && float64(globalTotal)/float64(w.opts.ArchivePhysicalSize) > w.opts.MaxBombRatio {
			return ErrBombRatio
		}
	}

	if err := w.ensureParentDir(path.Dir(relPath)); err != nil {
		return err
	}
	perm := sanitizePerm(entry.Mode, 0o644)
	targetRel, outFile, skipped, err := w.openTargetFile(ctx, relPath, entry, perm)
	if err != nil {
		return err
	}
	if skipped {
		w.recordRegularOutcome(relPath, "", true)
		return nil
	}

	osRel := filepath.FromSlash(targetRel)
	var writeErr error
	if len(payload) > 0 {
		_, writeErr = outFile.Write(payload)
	}
	mtimeSet := false
	if writeErr == nil && !entry.ModTime.IsZero() {
		mtimeSet = setFileModTime(outFile, entry.ModTime)
	}
	closeErr := outFile.Close()
	if writeErr != nil {
		_ = w.root.Remove(osRel)
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	w.recordRegularOutcome(relPath, targetRel, false)
	if len(entry.Xattrs) > 0 || !w.originStamp.Empty() {
		dstFull := filepath.Join(w.destBase, osRel)
		if len(entry.Xattrs) > 0 {
			RestoreSafeUserXattrs(dstFull, entry.Xattrs)
		}
		if !w.originStamp.Empty() {
			ApplyOriginStamp(dstFull, w.originStamp)
		}
	}
	if !mtimeSet && !entry.ModTime.IsZero() {
		_ = w.root.Chtimes(osRel, entry.ModTime, entry.ModTime)
	}
	if w.opts.OnProgress != nil {
		w.opts.OnProgress(delta, 1)
	}
	return nil
}
