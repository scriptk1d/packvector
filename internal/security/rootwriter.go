// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"cmp"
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
)

// ConflictResolver decides how to handle an existing file path inside the extraction root.
type ConflictResolver func(ctx context.Context, relPath string) (ConflictAction, error)

// RootWriterOptions configures confinement quotas, bomb thresholds, and conflict callbacks.
type RootWriterOptions struct {
	MaxTotalBytes int64
	MaxBombRatio  float64
	StrictThreats bool
	FastOverwrite bool
	KeepBroken    bool
	SourcePath    string // Optional source archive path for OS Mark-of-the-Web (MotW) propagation
	OnConflict    ConflictResolver
	OnProgress    func(bytesDelta, filesDelta int64)
}

type dirMeta struct {
	relPath string
	perm    fs.FileMode
	modTime time.Time
}

type pendingLink struct {
	relPath    string
	target     string
	isHardlink bool
}

const bombGraceBytes = 16 << 20

type bombGuardReader struct {
	r             io.Reader
	compFloor     int64
	maxRatio      float64
	maxTotalBytes int64
	entryWritten  int64
	totalWritten  *atomic.Int64
	onBytes       func(delta int64)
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
	}
	return n, err
}

// RootWriter implements vfs.EntrySink backed by Go's kernel-confined os.Root handle.
type RootWriter struct {
	root         *os.Root
	destBase     string
	opts         RootWriterOptions
	originStamp  OriginStamp
	totalWritten atomic.Int64
	skippedRisk  atomic.Int64
	brokenFiles  atomic.Int64

	dirCache sync.Map

	dirMu sync.Mutex
	dirs  map[string]dirMeta

	linkMu sync.Mutex
	links  []pendingLink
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
		root:        root,
		destBase:    destDir,
		opts:        opts,
		originStamp: stamp,
		dirs:        make(map[string]dirMeta, 128),
	}, nil
}

func (w *RootWriter) ThreadSafe() bool { return true }

// SkippedThreats returns the count of suspicious entries skipped in non-strict mode.
func (w *RootWriter) SkippedThreats() int64 { return w.skippedRisk.Load() }

// BrokenFiles returns the count of damaged entries preserved when KeepBroken is enabled.
func (w *RootWriter) BrokenFiles() int64 { return w.brokenFiles.Load() }

func (w *RootWriter) ensureParentDir(relDir string) error {
	if relDir == "" || relDir == "." {
		return nil
	}
	if _, ok := w.dirCache.Load(relDir); ok {
		return nil
	}
	if err := w.root.MkdirAll(filepath.FromSlash(relDir), 0o755); err != nil {
		return err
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
			isHardlink: isHardlink,
		})
		w.linkMu.Unlock()
		return nil
	}

	if !entry.Mode.IsRegular() {
		return nil
	}

	perm := sanitizePerm(entry.Mode, 0o644)
	targetRel, outFile, skipped, err := w.openTargetFile(ctx, relPath, perm)
	if err != nil || skipped {
		return err
	}

	if entry.UncompressedSize == 0 && r == nil {
		closeErr := outFile.Close()
		if closeErr != nil {
			return closeErr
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
		r:             r,
		compFloor:     compFloor,
		maxRatio:      w.opts.MaxBombRatio,
		maxTotalBytes: w.opts.MaxTotalBytes,
		totalWritten:  &w.totalWritten,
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
	}

	if err := w.ensureParentDir(path.Dir(relPath)); err != nil {
		return err
	}
	perm := sanitizePerm(entry.Mode, 0o644)
	targetRel, outFile, skipped, err := w.openTargetFile(ctx, relPath, perm)
	if err != nil || skipped {
		return err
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

func (w *RootWriter) openTargetFile(ctx context.Context, relPath string, perm fs.FileMode) (string, *os.File, bool, error) {
	osPath := filepath.FromSlash(relPath)
	// Single-syscall overwrite fast path when no custom conflict callback is registered or FastOverwrite is active.
	if w.opts.OnConflict == nil || w.opts.FastOverwrite {
		f, err := w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
		if err == nil {
			return relPath, f, false, nil
		}
		// Fallback to remove + create if an existing read-only file or symlink blocked O_TRUNC.
		_ = w.root.Remove(osPath)
		f, err = w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		return relPath, f, false, err
	}

	f, err := w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err == nil {
		return relPath, f, false, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return "", nil, false, err
	}

	action := ConflictOverwrite
	if w.opts.OnConflict != nil {
		action, err = w.opts.OnConflict(ctx, relPath)
		if err != nil {
			return "", nil, false, err
		}
	}

	switch action {
	case ConflictSkip:
		return "", nil, true, nil
	case ConflictAbort:
		return "", nil, false, context.Canceled
	case ConflictOverwrite:
		_ = w.root.Remove(osPath)
		f, err = w.root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		return relPath, f, false, err
	case ConflictAutoRename:
		ext := path.Ext(relPath)
		base := strings.TrimSuffix(relPath, ext)
		for seq := 1; seq < 10000; seq++ {
			candRel := fmt.Sprintf("%s (%d)%s", base, seq, ext)
			candOS := filepath.FromSlash(candRel)
			f, err = w.root.OpenFile(candOS, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
			if err == nil {
				return candRel, f, false, nil
			}
			if !errors.Is(err, fs.ErrExist) {
				return "", nil, false, err
			}
		}
		return "", nil, false, fmt.Errorf("auto-rename exhausted for %q", relPath)
	default:
		return "", nil, false, fmt.Errorf("unknown conflict action %d", action)
	}
}

// Finalize materializes validated deferred links, restores directory timestamps and permissions
// in bottom-up reverse topological order, and closes the os.Root handle.
func (w *RootWriter) Finalize(ctx context.Context) error {
	defer w.root.Close()
	if err := ctx.Err(); err != nil {
		return err
	}

	// Build full symlink map (for multi-step CVE-2025-4517 / CVE-2025-11001 chain resolution)
	// and case-insensitive set of extracted directories so symlinks cannot clobber directories on macOS/Windows.
	symMap := make(map[string]string, len(w.links))
	for _, lnk := range w.links {
		if !lnk.isHardlink {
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
			if lnk.isHardlink != passHard {
				continue
			}
			osRel := filepath.FromSlash(lnk.relPath)
			var err error
			if lnk.isHardlink {
				// Reject hardlinks whose target path collides with any archive symlink.
				if _, isSym := symMap[lnk.target]; isSym {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return fmt.Errorf("%w: hardlink %q targets symlink %q", ErrSymlinkEscape, lnk.relPath, lnk.target)
					}
					continue
				}
				targetOS := filepath.FromSlash(lnk.target)
				info, lErr := w.root.Lstat(targetOS)
				if lErr != nil || !info.Mode().IsRegular() {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return fmt.Errorf("%w: hardlink target %q is missing or not a regular file", ErrSymlinkEscape, lnk.target)
					}
					continue
				}
				_ = w.root.Remove(osRel)
				err = w.root.Link(targetOS, osRel)
			} else {
				// Defeat multi-step chained symlink escapes (CVE-2025-4517 / CVE-2025-11001) and symlink cycles!
				if _, cErr := ValidateSymlinkChain(lnk.relPath, lnk.target, symMap); cErr != nil {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return cErr
					}
					continue
				}
				// Prevent a malicious symlink from replacing an already-extracted directory (exact or case-folded).
				if existing, sErr := w.root.Lstat(osRel); (sErr == nil && existing.IsDir()) || lowerDirs[strings.ToLower(lnk.relPath)] {
					w.skippedRisk.Add(1)
					if w.opts.StrictThreats {
						return fmt.Errorf("%w: symlink %q collides with directory", ErrSymlinkEscape, lnk.relPath)
					}
					continue
				}
				_ = w.root.Remove(osRel)
				err = w.root.Symlink(filepath.FromSlash(lnk.target), osRel)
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

// copyWithSparseHoles copies src to dst while using SIMD IsAllZero to detect large
// all-zero regions (>= 32 KiB) and skip them via Seek, creating true OS sparse files
// without allocating physical blocks for zero holes.
func copyWithSparseHoles(dst *os.File, src io.Reader, buf []byte) (int64, error) {
	const sparseChunkMin = 32 << 10
	var (
		total        int64
		pendingZeros int64
	)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if n >= sparseChunkMin && simd.IsAllZero(chunk) {
				pendingZeros += int64(n)
				total += int64(n)
			} else {
				if pendingZeros > 0 {
					if _, sErr := dst.Seek(pendingZeros, io.SeekCurrent); sErr != nil {
						return total, sErr
					}
					pendingZeros = 0
				}
				if _, wErr := dst.Write(chunk); wErr != nil {
					return total, wErr
				}
				total += int64(n)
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
