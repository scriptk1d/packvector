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
	"time"

	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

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
		if slash := strings.LastIndexByte(relPath, '/'); slash > 0 {
			if sub := w.openParentRoot(relPath[:slash]); sub != nil {
				if f, err := sub.OpenFile(relPath[slash+1:], os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm); err == nil {
					return relPath, f, false, nil
				}
			}
		}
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

// copyDirectBuffered copies src to dst strictly through the caller-supplied buf,
// bypassing io.CopyBuffer's os.(*File).ReadFrom fast path that allocates a separate 32 KiB buffer.
func copyDirectBuffered(dst *os.File, src io.Reader, buf []byte) (int64, error) {
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			for written := 0; written < n; {
				nw, wErr := dst.Write(buf[written:n])
				if nw > 0 {
					written += nw
					total += int64(nw)
				}
				if wErr != nil {
					return total, wErr
				}
				if nw == 0 {
					return total, io.ErrShortWrite
				}
			}
		}
		if rErr == io.EOF {
			return total, nil
		}
		if rErr != nil {
			return total, rErr
		}
	}
}

// copyWithSparseHoles copies src to dst while using SIMD IsAllZero to scan 32 KiB aligned
// sub-blocks, coalescing short reads into large write syscalls and skipping zero runs >= 32 KiB
// via Seek to create true OS sparse files without allocating physical blocks for zero holes.
func copyWithSparseHoles(dst *os.File, src io.Reader, buf []byte) (int64, error) {
	const sparseBlockSize = 32 << 10
	minFill := min(512<<10, len(buf))
	// Align batch fill target down to sparseBlockSize when buf allows so sub-block boundaries stay aligned.
	if aligned := (minFill / sparseBlockSize) * sparseBlockSize; aligned > 0 {
		minFill = aligned
	}

	var (
		total        int64
		pendingZeros int64
		filled       int
	)

	flushZeros := func() error {
		for pendingZeros > 0 {
			if pendingZeros >= sparseBlockSize {
				if _, sErr := dst.Seek(pendingZeros, io.SeekCurrent); sErr != nil {
					return sErr
				}
				pendingZeros = 0
				return nil
			}
			nw, wErr := dst.Write(sparseZeroBlock[:pendingZeros])
			pendingZeros -= int64(nw)
			if wErr != nil {
				return wErr
			}
		}
		return nil
	}

	writeSlice := func(p []byte) error {
		for len(p) > 0 {
			nw, wErr := dst.Write(p)
			if nw > 0 {
				total += int64(nw)
				p = p[nw:]
			}
			if wErr != nil {
				return wErr
			}
			if nw == 0 {
				return io.ErrShortWrite
			}
		}
		return nil
	}

	flushChunk := func(chunk []byte) error {
		if len(chunk) == 0 {
			return nil
		}
		nzStart := -1
		for off := 0; off < len(chunk); off += sparseBlockSize {
			end := min(off+sparseBlockSize, len(chunk))
			sub := chunk[off:end]
			if simd.IsAllZero(sub) {
				if nzStart >= 0 {
					if err := flushZeros(); err != nil {
						return err
					}
					if err := writeSlice(chunk[nzStart:off]); err != nil {
						return err
					}
					nzStart = -1
				}
				pendingZeros += int64(len(sub))
				total += int64(len(sub))
			} else if nzStart < 0 {
				nzStart = off
			}
		}
		if nzStart >= 0 {
			if err := flushZeros(); err != nil {
				return err
			}
			if err := writeSlice(chunk[nzStart:]); err != nil {
				return err
			}
		}
		return nil
	}

	for {
		n, rErr := src.Read(buf[filled:])
		filled += n
		if filled >= minFill || (rErr != nil && filled > 0) {
			if fErr := flushChunk(buf[:filled]); fErr != nil {
				return total, fErr
			}
			filled = 0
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
