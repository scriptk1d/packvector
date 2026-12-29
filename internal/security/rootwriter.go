// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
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

	"github.com/scriptk1d/packvector/pkg/simd"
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
	onBytes             func(delta int64)
}

func (b *bombGuardReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if n > 0 {
		delta := int64(n)
		b.entryWritten += delta
		globalTotal := b.totalWritten.Add(delta)
		if b.onBytes != nil {
			b.onBytes(delta)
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

	dirMu sync.Mutex
	dirs  map[string]dirMeta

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
func (w *RootWriter) Close() error {
	w.closeOnce.Do(func() {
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
	if len(entry.RawName) > 0 {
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

	if r == nil {
		if entry.UncompressedSize > 0 {
			_ = outFile.Close()
			_ = w.root.Remove(filepath.FromSlash(targetRel))
			return fmt.Errorf("security: nil reader for non-empty entry %q (%d bytes)", relPath, entry.UncompressedSize)
		}
		closeErr := outFile.Close()
		if closeErr != nil {
			return closeErr
		}
		w.recordRegularOutcome(relPath, targetRel, false)
		dstFull := filepath.Join(w.destBase, filepath.FromSlash(targetRel))
		if len(entry.Xattrs) > 0 {
			RestoreSafeUserXattrs(dstFull, entry.Xattrs)
		}
		if !w.originStamp.Empty() {
			ApplyOriginStamp(dstFull, w.originStamp)
		}
		if !entry.ModTime.IsZero() {
			_ = w.root.Chtimes(filepath.FromSlash(targetRel), entry.ModTime, entry.ModTime)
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
		onBytes: func(delta int64) {
			if w.opts.OnProgress != nil {
				w.opts.OnProgress(delta, 0)
			}
		},
	}

	var buf []byte
	useLarge := entry.UncompressedSize >= 256<<10 || entry.UncompressedSize < 0
	if useLarge {
		buf = vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(buf)
	} else {
		buf = vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(buf)
	}

	var (
		written int64
		copyErr error
	)
	if useLarge {
		written, copyErr = copyWithSparseHoles(outFile, guarded, buf)
	} else {
		written, copyErr = io.CopyBuffer(outFile, guarded, buf)
	}
	closeErr := outFile.Close()
	if copyErr != nil {
		if w.opts.KeepBroken && written > 0 && !errors.Is(copyErr, ErrBombQuota) && !errors.Is(copyErr, ErrBombRatio) {
			w.brokenFiles.Add(1)
			w.recordRegularOutcome(relPath, targetRel, false)
			if !w.originStamp.Empty() {
				ApplyOriginStamp(filepath.Join(w.destBase, filepath.FromSlash(targetRel)), w.originStamp)
			}
			if w.opts.OnProgress != nil {
				w.opts.OnProgress(0, 1)
			}
			return nil
		}
		_ = w.root.Remove(filepath.FromSlash(targetRel))
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	w.recordRegularOutcome(relPath, targetRel, false)
	dstFull := filepath.Join(w.destBase, filepath.FromSlash(targetRel))
	if len(entry.Xattrs) > 0 {
		RestoreSafeUserXattrs(dstFull, entry.Xattrs)
	}
	if !w.originStamp.Empty() {
		ApplyOriginStamp(dstFull, w.originStamp)
	}
	if !entry.ModTime.IsZero() {
		_ = w.root.Chtimes(filepath.FromSlash(targetRel), entry.ModTime, entry.ModTime)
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

	var writeErr error
	if len(payload) > 0 {
		_, writeErr = outFile.Write(payload)
	}
	closeErr := outFile.Close()
	if writeErr != nil {
		_ = w.root.Remove(filepath.FromSlash(targetRel))
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	w.recordRegularOutcome(relPath, targetRel, false)
	dstFull := filepath.Join(w.destBase, filepath.FromSlash(targetRel))
	if len(entry.Xattrs) > 0 {
		RestoreSafeUserXattrs(dstFull, entry.Xattrs)
	}
	if !w.originStamp.Empty() {
		ApplyOriginStamp(dstFull, w.originStamp)
	}
	if !entry.ModTime.IsZero() {
		_ = w.root.Chtimes(filepath.FromSlash(targetRel), entry.ModTime, entry.ModTime)
	}
	if w.opts.OnProgress != nil {
		w.opts.OnProgress(delta, 1)
	}
	return nil
}

// splitAutoRenameParts splits relPath into (dirAndStem, ext) preserving dotfiles (e.g. ".env" -> ".env", "")
// and compound archive extensions (e.g. "pkg.tar.gz" -> "pkg", ".tar.gz").
func splitAutoRenameParts(relPath string) (string, string) {
	dir := path.Dir(relPath)
	base := path.Base(relPath)

	var stem, ext string
	if strings.HasPrefix(base, ".") && strings.IndexByte(base[1:], '.') < 0 {
		stem = base
		ext = ""
	} else {
		lower := strings.ToLower(base)
		matchedCompound := false
		for _, compound := range []string{
			".tar.zst", ".tar.zstd", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.lz4", ".tar.br", ".tar.s2",
			".tar.lz", ".tar.lzma",
			".cpio.zst", ".cpio.gz", ".cpio.xz",
			".7z.001", ".zip.001", ".part01.rar", ".part1.rar",
		} {
			if strings.HasSuffix(lower, compound) && len(base) > len(compound) {
				stem = base[:len(base)-len(compound)]
				ext = base[len(base)-len(compound):]
				matchedCompound = true
				break
			}
		}
		if !matchedCompound {
			ext = path.Ext(base)
			stem = strings.TrimSuffix(base, ext)
		}
	}

	if dir != "." && dir != "" {
		return dir + "/" + stem, ext
	}
	return stem, ext
}

// FormatAutoRenameCandidate generates a safe collision-avoidance name preserving dotfiles and compound extensions.
func FormatAutoRenameCandidate(relPath string, seq int) string {
	prefix, ext := splitAutoRenameParts(relPath)
	return fmt.Sprintf("%s (%d)%s", prefix, seq, ext)
}

func formatAutoRenameCandidate(relPath string, seq int) string {
	return FormatAutoRenameCandidate(relPath, seq)
}

func (w *RootWriter) fileMatchesCRC32(osPath string, expected uint32) bool {
	f, err := w.root.Open(osPath)
	if err != nil {
		return false
	}
	defer f.Close()
	h := crc32.NewIEEE()
	buf := vfs.GetSmallBuf()
	defer vfs.PutSmallBuf(buf)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return false
	}
	return h.Sum32() == expected
}

func (w *RootWriter) resolveConflict(ctx context.Context, relPath string, entry *vfs.Entry, existing fs.FileInfo) (ConflictAction, error) {
	osPath := filepath.FromSlash(relPath)
	info := ConflictInfo{
		RelPath:      relPath,
		DestFullPath: filepath.Join(w.destBase, osPath),
	}
	if entry != nil {
		info.IncomingSize = entry.UncompressedSize
		info.IncomingTime = entry.ModTime
		info.IncomingCRC = entry.CRC32
	}
	if existing != nil {
		info.ExistingSize = existing.Size()
		info.ExistingTime = existing.ModTime()
		info.ExistingDir = existing.IsDir()
	}

	switch w.opts.Policy {
	case ConflictPolicyOverwriteAll:
		return ConflictOverwrite, nil
	case ConflictPolicySkipExisting:
		return ConflictSkip, nil
	case ConflictPolicyAbort:
		return ConflictAbort, nil
	case ConflictPolicyAutoRenameNew:
		return ConflictAutoRename, nil
	case ConflictPolicyAutoRenameExisting:
		return ConflictAutoRenameExisting, nil
	case ConflictPolicyOverwriteOlder:
		if existing != nil && !info.IncomingTime.IsZero() && info.IncomingTime.After(info.ExistingTime) {
			return ConflictOverwrite, nil
		}
		return ConflictSkip, nil
	case ConflictPolicySkipIdentical:
		if existing != nil && !existing.IsDir() && entry != nil && existing.Size() == entry.UncompressedSize {
			if entry.Flags&vfs.EntryFlagHasCRC32 != 0 {
				if w.fileMatchesCRC32(osPath, entry.CRC32) {
					return ConflictSkip, nil
				}
				return ConflictOverwrite, nil
			}
			if !info.IncomingTime.IsZero() {
				if existing.ModTime().Truncate(time.Second).Equal(info.IncomingTime.Truncate(time.Second)) {
					return ConflictSkip, nil
				}
				return ConflictOverwrite, nil
			}
			return ConflictSkip, nil
		}
		return ConflictOverwrite, nil
	case ConflictPolicyAsk:
		if w.opts.OnConflictInfo != nil {
			return w.opts.OnConflictInfo(ctx, info)
		}
		if w.opts.OnConflict != nil {
			return w.opts.OnConflict(ctx, relPath)
		}
		return ConflictSkip, nil
	default:
		if w.opts.OnConflictInfo != nil {
			return w.opts.OnConflictInfo(ctx, info)
		}
		if w.opts.OnConflict != nil {
			return w.opts.OnConflict(ctx, relPath)
		}
		return ConflictOverwrite, nil
	}
}

func (w *RootWriter) renameExistingToFreeSlot(relPath string) error {
	osPath := filepath.FromSlash(relPath)
	for seq := 1; seq < 10000; seq++ {
		candRel := formatAutoRenameCandidate(relPath, seq)
		candOS := filepath.FromSlash(candRel)
		if _, err := w.root.Lstat(candOS); errors.Is(err, fs.ErrNotExist) {
			if rErr := w.root.Rename(osPath, candOS); rErr != nil {
				if errors.Is(rErr, fs.ErrPermission) {
					w.loosenParentDirs(relPath)
					rErr = w.root.Rename(osPath, candOS)
				}
				if rErr != nil {
					return rErr
				}
			}
			return nil
		}
	}
	return fmt.Errorf("auto-rename existing exhausted for %q", relPath)
}

func (w *RootWriter) openTargetFile(ctx context.Context, relPath string, entry *vfs.Entry, perm fs.FileMode) (string, *os.File, bool, error) {
	osPath := filepath.FromSlash(relPath)
	// Single-syscall overwrite fast path when fast overwrite is active.
	if w.usesFastOverwrite() {
		f, err := w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
		if err == nil {
			return relPath, f, false, nil
		}
		if errors.Is(err, fs.ErrPermission) {
			w.loosenParentDirs(relPath)
			_ = w.root.Chmod(osPath, 0o644)
		}
		// Fallback to remove + create if an existing read-only file or symlink blocked O_TRUNC.
		_ = w.root.Remove(osPath)
		f, err = w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, fs.ErrPermission) {
			w.loosenParentDirs(relPath)
			_ = w.root.Remove(osPath)
			f, err = w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		}
		return relPath, f, false, err
	}

	f, err := w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err == nil {
		return relPath, f, false, nil
	}
	if errors.Is(err, fs.ErrPermission) {
		w.loosenParentDirs(relPath)
		f, err = w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			return relPath, f, false, nil
		}
	}
	if !errors.Is(err, fs.ErrExist) {
		return "", nil, false, err
	}

	existing, _ := w.root.Lstat(osPath)
	action, err := w.resolveConflict(ctx, relPath, entry, existing)
	if err != nil {
		return "", nil, false, err
	}

	switch action {
	case ConflictSkip:
		w.skippedConflicts.Add(1)
		return "", nil, true, nil
	case ConflictAbort:
		return "", nil, false, context.Canceled
	case ConflictOverwrite:
		if rErr := w.root.Remove(osPath); errors.Is(rErr, fs.ErrPermission) {
			w.loosenParentDirs(relPath)
			_ = w.root.Chmod(osPath, 0o644)
			_ = w.root.Remove(osPath)
		}
		f, err = w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		return relPath, f, false, err
	case ConflictAutoRename:
		for seq := 1; seq < 10000; seq++ {
			candRel := formatAutoRenameCandidate(relPath, seq)
			candOS := filepath.FromSlash(candRel)
			f, err = w.root.OpenFile(candOS, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
			if err == nil {
				return candRel, f, false, nil
			}
			if errors.Is(err, fs.ErrPermission) {
				w.loosenParentDirs(relPath)
				f, err = w.root.OpenFile(candOS, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
				if err == nil {
					return candRel, f, false, nil
				}
			}
			if !errors.Is(err, fs.ErrExist) {
				return "", nil, false, err
			}
		}
		return "", nil, false, fmt.Errorf("auto-rename exhausted for %q", relPath)
	case ConflictAutoRenameExisting:
		if err := w.renameExistingToFreeSlot(relPath); err != nil {
			return "", nil, false, err
		}
		f, err = w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		return relPath, f, false, err
	default:
		return "", nil, false, fmt.Errorf("unknown conflict action %d", action)
	}
}

func (w *RootWriter) resolveLinkDestination(ctx context.Context, lnk pendingLink) (string, bool, error) {
	osRel := filepath.FromSlash(lnk.relPath)
	existing, sErr := w.root.Lstat(osRel)
	if errors.Is(sErr, fs.ErrNotExist) {
		return osRel, false, nil
	}
	if sErr != nil {
		return osRel, false, nil
	}
	if w.usesFastOverwrite() {
		if rErr := w.root.Remove(osRel); errors.Is(rErr, fs.ErrPermission) {
			w.loosenParentDirs(lnk.relPath)
			_ = w.root.Remove(osRel)
		}
		return osRel, false, nil
	}

	synthEntry := &vfs.Entry{
		Path:    lnk.relPath,
		ModTime: lnk.modTime,
	}
	action, err := w.resolveConflict(ctx, lnk.relPath, synthEntry, existing)
	if err != nil {
		return "", false, err
	}
	switch action {
	case ConflictSkip:
		w.skippedConflicts.Add(1)
		return "", true, nil
	case ConflictAbort:
		return "", false, context.Canceled
	case ConflictOverwrite:
		if rErr := w.root.Remove(osRel); errors.Is(rErr, fs.ErrPermission) {
			w.loosenParentDirs(lnk.relPath)
			_ = w.root.Remove(osRel)
		}
		return osRel, false, nil
	case ConflictAutoRename:
		for seq := 1; seq < 10000; seq++ {
			candRel := formatAutoRenameCandidate(lnk.relPath, seq)
			candOS := filepath.FromSlash(candRel)
			if _, err := w.root.Lstat(candOS); errors.Is(err, fs.ErrNotExist) {
				return candOS, false, nil
			}
		}
		return "", false, fmt.Errorf("auto-rename exhausted for link %q", lnk.relPath)
	case ConflictAutoRenameExisting:
		if err := w.renameExistingToFreeSlot(lnk.relPath); err != nil {
			return "", false, err
		}
		return osRel, false, nil
	default:
		return "", false, fmt.Errorf("unknown conflict action %d", action)
	}
}

// Finalize materializes validated deferred links, restores directory timestamps and permissions
// in bottom-up reverse topological order, and closes the os.Root handle.
func (w *RootWriter) Finalize(ctx context.Context) error {
	defer w.Close()
	if err := ctx.Err(); err != nil {
		return err
	}

	// Build full symlink map (for multi-step CVE-2025-4517 / CVE-2025-11001 chain resolution)
	// and case-insensitive set of extracted directories so symlinks cannot clobber directories on macOS/Windows.
	symMap := make(map[string]string, len(w.links))
	for _, lnk := range w.links {
		if !lnk.isHardlink && !lnk.canceled {
			symMap[lnk.relPath] = lnk.target
		}
	}
	lowerDirs := make(map[string]bool, len(w.dirs))
	for d := range w.dirs {
		lowerDirs[strings.ToLower(d)] = true
	}

	// Materialize hardlinks BEFORE symlinks so a hardlink can never target an archive-created symlink,
	// and verify every hardlink target is a real regular file strictly inside os.Root.
	for _, passHard := range []bool{true, false} {
		for _, lnk := range w.links {
			if lnk.isHardlink != passHard || lnk.canceled {
				continue
			}
			var err error
			if lnk.isHardlink {
				targetRel := lnk.target
				// If the hardlink's target was skipped by a conflict policy, do not link to an unrelated pre-existing file.
				if w.skippedTargets[targetRel] {
					w.skippedConflicts.Add(1)
					continue
				}
				if renamed, ok := w.renamedTargets[targetRel]; ok && renamed != "" {
					targetRel = renamed
				}
				// Reject hardlinks whose target path collides with any archive symlink.
				if _, isSym := symMap[targetRel]; isSym {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return fmt.Errorf("%w: hardlink %q targets symlink %q", ErrSymlinkEscape, lnk.relPath, targetRel)
					}
					continue
				}
				targetOS := filepath.FromSlash(targetRel)
				info, lErr := w.root.Lstat(targetOS)
				if lErr != nil || !info.Mode().IsRegular() {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return fmt.Errorf("%w: hardlink target %q is missing or not a regular file", ErrSymlinkEscape, targetRel)
					}
					continue
				}
				dstOS, skipped, cErr := w.resolveLinkDestination(ctx, lnk)
				if cErr != nil {
					return cErr
				}
				if skipped {
					continue
				}
				err = w.root.Link(targetOS, dstOS)
				if errors.Is(err, fs.ErrPermission) {
					w.loosenParentDirs(lnk.relPath)
					err = w.root.Link(targetOS, dstOS)
				}
			} else {
				// Defeat multi-step chained symlink escapes (CVE-2025-4517 / CVE-2025-11001) and symlink cycles!
				if _, cErr := ValidateSymlinkChain(lnk.relPath, lnk.target, symMap); cErr != nil {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return cErr
					}
					continue
				}
				osRel := filepath.FromSlash(lnk.relPath)
				// Prevent a malicious symlink from replacing an already-extracted directory (exact or case-folded).
				if existing, sErr := w.root.Lstat(osRel); (sErr == nil && existing.IsDir()) || lowerDirs[strings.ToLower(lnk.relPath)] {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return fmt.Errorf("%w: symlink %q collides with directory", ErrSymlinkEscape, lnk.relPath)
					}
					continue
				}
				dstOS, skipped, cErr := w.resolveLinkDestination(ctx, lnk)
				if cErr != nil {
					return cErr
				}
				if skipped {
					continue
				}
				err = w.root.Symlink(filepath.FromSlash(lnk.target), dstOS)
				if errors.Is(err, fs.ErrPermission) {
					w.loosenParentDirs(lnk.relPath)
					err = w.root.Symlink(filepath.FromSlash(lnk.target), dstOS)
				}
			}
			if err != nil {
				if w.opts.StrictThreats {
					return err
				}
				w.skippedRisk.Add(1)
				continue
			}
			if w.opts.OnProgress != nil {
				w.opts.OnProgress(0, 1)
			}
		}
	}

	dirList := make([]dirMeta, 0, len(w.dirs))
	for _, dm := range w.dirs {
		dirList = append(dirList, dm)
	}
	slices.SortFunc(dirList, func(a, b dirMeta) int {
		da := strings.Count(a.relPath, "/")
		db := strings.Count(b.relPath, "/")
		if da != db {
			return cmp.Compare(db, da)
		}
		return cmp.Compare(b.relPath, a.relPath)
	})

	for _, dm := range dirList {
		osDir := filepath.FromSlash(dm.relPath)
		if !dm.modTime.IsZero() {
			_ = w.root.Chtimes(osDir, dm.modTime, dm.modTime)
		}
		_ = w.root.Chmod(osDir, dm.perm)
	}
	return nil
}

var sparseZeroBlock [32 << 10]byte

// copyWithSparseHoles copies src to dst while using SIMD IsAllZero to scan 32 KiB aligned
// sub-blocks and accumulate zero runs across short <32 KiB Read() calls, skipping runs >= 32 KiB
// via Seek to create true OS sparse files without allocating physical blocks for zero holes.
func copyWithSparseHoles(dst *os.File, src io.Reader, buf []byte) (int64, error) {
	const sparseBlockSize = 32 << 10
	var (
		total        int64
		pendingZeros int64
	)

	flushZeros := func() error {
		if pendingZeros <= 0 {
			return nil
		}
		if pendingZeros >= sparseBlockSize {
			if _, sErr := dst.Seek(pendingZeros, io.SeekCurrent); sErr != nil {
				return sErr
			}
		} else {
			if _, wErr := dst.Write(sparseZeroBlock[:pendingZeros]); wErr != nil {
				return wErr
			}
		}
		pendingZeros = 0
		return nil
	}

	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if simd.IsAllZero(chunk) {
				pendingZeros += int64(n)
				total += int64(n)
			} else {
				for off := 0; off < n; off += sparseBlockSize {
					end := min(off+sparseBlockSize, n)
					sub := chunk[off:end]
					if simd.IsAllZero(sub) {
						pendingZeros += int64(len(sub))
						total += int64(len(sub))
					} else {
						if err := flushZeros(); err != nil {
							return total, err
						}
						if _, wErr := dst.Write(sub); wErr != nil {
							return total, wErr
						}
						total += int64(len(sub))
					}
				}
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return total, rErr
		}
	}
	if pendingZeros > 0 {
		if err := dst.Truncate(total); err != nil {
			return total, err
		}
	}
	return total, nil
}
