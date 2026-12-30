// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// Sequential compressed archives (.tar.zst, .tar.gz, .tar.xz, .cpio.*) extract in a single decompression pass
// without pre-scanning the entire stream twice, while fast-index containers (.zip, .tar, .7z) skip GUI tree building.
type DirectExtractJob struct {
	BaseDestDir     string
	UseSmartDir     bool
	CharsetOverride string
	Password        vfs.PasswordProvider
	IncludePatterns []string
	ExcludePatterns []string
	FlattenPaths    bool
	StripComponents int
	TrimPrefix      string
	SourceCleanup   bool
	Salvage         bool
	Concurrency     int
	UnwrapNested    bool
	MaxNestedDepth  int
	WriterOpts      security.RootWriterOptions
	Telemetry       *Telemetry
}

// ExecuteDirectFileExtract extracts filePath directly to disk with full os.OpenRoot sandboxing and SmartRoot support.
// Split multi-volume sets (.001/.002/..., .z01/.zip) and SFX executables are resolved transparently.
func ExecuteDirectFileExtract(ctx context.Context, filePath string, job DirectExtractJob) (ExtractResult, error) {
	src, err := vfs.OpenLocalArchiveSource(filePath)
	if err != nil {
		return ExtractResult{}, err
	}
	srcClosed := false
	closeSource := func() {
		if !srcClosed {
			srcClosed = true
			_ = src.Close()
		}
	}
	defer closeSource()

	if job.WriterOpts.SourcePath == "" {
		job.WriterOpts.SourcePath = filePath
	}
	if job.WriterOpts.ArchivePhysicalSize <= 0 && src.TotalSize > 0 {
		job.WriterOpts.ArchivePhysicalSize = src.TotalSize
	}

	baseName := src.LogicalName
	totalSize := src.TotalSize
	workers := job.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	var volOpener vfs.VolumeOpener
	if src.VolumeCount <= 1 {
		volOpener = vfs.OSVolumeOpener{Dir: filepath.Dir(filePath)}
	}
	openOpts := vfs.OpenOptions{
		Name:        baseName,
		Size:        totalSize,
		Password:    job.Password,
		Volumes:     volOpener,
		Concurrency: workers,
		Salvage:     job.Salvage,
	}

	var res ExtractResult
	var exErr error
	if dd, ok := vfs.DefaultRegistry.ResolveDirectExtract(ctx, src.Reader, openOpts); ok {
		res, exErr = executeSinglePassDirect(ctx, src.Reader, totalSize, baseName, dd, openOpts, job, workers)
	} else {
		// Fast-index or non-direct container (.zip, uncompressed .tar, .7z, .rar, .deb, .rpm, .iso, .squashfs):
		// open directly without allocating unused GUI directory-tree structures.
		ar, oErr := vfs.DefaultRegistry.Open(ctx, src.Reader, openOpts)
		if oErr != nil {
			return ExtractResult{}, oErr
		}

		reqCharset := job.CharsetOverride
		if reqCharset == "" {
			reqCharset = charset.EncodingAuto
		}
		if entries := ar.Entries(); len(entries) > 0 {
			charset.ApplyEntries(entries, reqCharset)
		}

		res, exErr = ExecuteExtract(ctx, ar, ExtractJob{
			ArchiveName:     baseName,
			BaseDestDir:     job.BaseDestDir,
			UseSmartDir:     job.UseSmartDir,
			IncludePatterns: job.IncludePatterns,
			ExcludePatterns: job.ExcludePatterns,
			FlattenPaths:    job.FlattenPaths,
			StripComponents: job.StripComponents,
			TrimPrefix:      job.TrimPrefix,
			SourceCleanup:   job.SourceCleanup,
			Concurrency:     workers,
			WriterOpts:      job.WriterOpts,
			Telemetry:       job.Telemetry,
		})
		_ = ar.Close()
	}
	closeSource()

	if exErr != nil {
		return res, exErr
	}
	if job.UnwrapNested && res.FinalDestDir != "" {
		unRes, unErr := unwrapExtractedArchives(ctx, unwrapParams{
			RootDir:         res.FinalDestDir,
			Password:        job.Password,
			CharsetOverride: job.CharsetOverride,
			ExcludePatterns: job.ExcludePatterns,
			WriterOpts:      job.WriterOpts,
			Salvage:         job.Salvage,
			Concurrency:     workers,
			MaxDepth:        job.MaxNestedDepth,
			Telemetry:       job.Telemetry,
		})
		res.UnwrappedCount += unRes.UnwrappedCount
		res.SkippedThreats += unRes.SkippedThreats
		res.SkippedConflicts += unRes.SkippedConflicts
		res.BrokenFiles += unRes.BrokenFiles
		if unErr != nil {
			return res, unErr
		}
	}
	if job.SourceCleanup && res.SkippedThreats == 0 && res.BrokenFiles == 0 && res.SkippedConflicts == 0 && len(src.VolumePaths) > 0 {
		allRemoved := true
		for _, vp := range src.VolumePaths {
			if rmErr := os.Remove(vp); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				allRemoved = false
			}
		}
		res.SourceCleaned = allRemoved
	}
	return res, nil
}

type progressHintReaderAt struct {
	inner     io.ReaderAt
	totalSize int64
	bytesRead atomic.Int64
	tel       *Telemetry
}

func (p *progressHintReaderAt) ReadAt(dst []byte, off int64) (int, error) {
	n, err := p.inner.ReadAt(dst, off)
	if n > 0 && p.tel != nil && p.totalSize > 0 {
		sum := p.bytesRead.Add(int64(n))
		p.tel.SetProgressHint(float64(min(sum, p.totalSize)) / float64(p.totalSize))
	}
	return n, err
}

type smartRootStreamTracker struct {
	firstTop    string
	multipleTop bool
	topIsDir    bool
	validCount  int
}

func (st *smartRootStreamTracker) observe(entry *vfs.Entry) {
	raw := strings.TrimLeft(strings.ReplaceAll(entry.Path, "\\", "/"), "/")
	clean, err := security.SanitizeRelPath(raw)
	if err != nil || clean == "" {
		return
	}
	st.validCount++
	slashIdx := strings.IndexByte(clean, '/')
	top := clean
	hasChildren := slashIdx >= 0
	if hasChildren {
		top = clean[:slashIdx]
	}
	if st.firstTop == "" {
		st.firstTop = top
		st.topIsDir = hasChildren || entry.Mode.IsDir()
	} else if top != st.firstTop {
		st.multipleTop = true
	} else if hasChildren || entry.Mode.IsDir() {
		st.topIsDir = true
	}
}

func (st *smartRootStreamTracker) shouldWrapInSubdir() bool {
	return st.multipleTop || (!st.topIsDir && st.validCount > 1)
}

type directExtractAdapterSink struct {
	inner          vfs.EntrySink
	charsetReq     string
	applyCharset   bool
	autoCharset    bool
	detectedEnc    string
	pOpts          pathTransformOpts
	includes       []string
	excludes       []string
	trackSmartRoot bool
	tracker        smartRootStreamTracker
}

func (d *directExtractAdapterSink) ThreadSafe() bool { return false }

func (d *directExtractAdapterSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if len(entry.RawName) > 0 && entry.Flags&vfs.EntryFlagRawUTF8 == 0 {
		if d.applyCharset {
			eCopy := *entry
			eCopy.Path = charset.DecodeRawPath(entry.RawName, d.charsetReq)
			entry = &eCopy
		} else if d.autoCharset && !utf8.Valid(entry.RawName) {
			if d.detectedEnc == "" {
				det := charset.DetectBest([]vfs.Entry{*entry})
				if det != "" && det != charset.EncodingUTF8 {
					d.detectedEnc = det
				} else {
					d.detectedEnc = charset.EncodingUTF8
				}
			}
			if d.detectedEnc != "" && d.detectedEnc != charset.EncodingUTF8 {
				eCopy := *entry
				eCopy.Path = charset.DecodeRawPath(entry.RawName, d.detectedEnc)
				entry = &eCopy
			}
		}
	}
	if d.pOpts.active() {
		np, keep := transformExtractPath(entry.ID, entry.Path, entry.IsDir(), d.pOpts)
		if !keep {
			if r != nil {
				_, _ = io.Copy(io.Discard, r)
			}
			return nil
		}
		if np != entry.Path {
			eCopy := *entry
			eCopy.Path = np
			entry = &eCopy
		}
	}
	if d.trackSmartRoot {
		d.tracker.observe(entry)
	}
	if (len(d.includes) > 0 || len(d.excludes) > 0) && !MatchesPathFilters(entry.Path, d.includes, d.excludes) {
		if r != nil {
			_, _ = io.Copy(io.Discard, r)
		}
		return nil
	}
	return d.inner.ConsumeEntry(ctx, entry, r)
}

func executeSinglePassDirect(
	ctx context.Context,
	src io.ReaderAt,
	totalSize int64,
	archiveName string,
	dd vfs.DirectExtractDriver,
	openOpts vfs.OpenOptions,
	job DirectExtractJob,
	workers int,
) (ExtractResult, error) {
	if job.Telemetry != nil {
		job.Telemetry.BeginTask(0, 0)
		defer job.Telemetry.EndTask()
	}

	writeDir := job.BaseDestDir
	var stageDir string
	if job.UseSmartDir {
		if err := os.MkdirAll(job.BaseDestDir, 0o755); err != nil {
			return ExtractResult{}, err
		}
		sd, err := os.MkdirTemp(job.BaseDestDir, ".packvector-stage-*")
		if err != nil {
			return ExtractResult{}, err
		}
		stageDir = sd
		writeDir = sd
		defer func() {
			if stageDir != "" {
				removeStageDirForce(stageDir)
			}
		}()
	}

	wOpts := job.WriterOpts
	if wOpts.ArchivePhysicalSize <= 0 && totalSize > 0 {
		wOpts.ArchivePhysicalSize = totalSize
	}
	origProgress := wOpts.OnProgress
	if job.Telemetry != nil || origProgress != nil {
		wOpts.OnProgress = func(bytesDelta, filesDelta int64) {
			if job.Telemetry != nil {
				job.Telemetry.Add(bytesDelta, filesDelta)
			}
			if origProgress != nil {
				origProgress(bytesDelta, filesDelta)
			}
		}
	}

	writer, err := security.NewRootWriter(writeDir, wOpts)
	if err != nil {
		return ExtractResult{}, err
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	var innerSink vfs.EntrySink = writer
	var pipe *pipelinedDiskSink
	if workers > 1 {
		pipe = newPipelinedDiskSink(runCtx, cancel, writer, pathTransformOpts{}, workers)
		pipe.keepBroken = wOpts.KeepBroken
		defer pipe.closeWaiters()
		pipe.startWorkers(workers)
		innerSink = pipe
	}

	reqCharset := strings.TrimSpace(job.CharsetOverride)
	autoCharset := reqCharset == "" || strings.EqualFold(reqCharset, charset.EncodingAuto)
	applyCharset := !autoCharset && !strings.EqualFold(reqCharset, charset.EncodingUTF8)

	adapter := &directExtractAdapterSink{
		inner:        innerSink,
		charsetReq:   reqCharset,
		applyCharset: applyCharset,
		autoCharset:  autoCharset,
		pOpts: pathTransformOpts{
			flatten:         job.FlattenPaths,
			stripComponents: job.StripComponents,
			trimPrefix:      job.TrimPrefix,
		},
		includes:       job.IncludePatterns,
		excludes:       job.ExcludePatterns,
		trackSmartRoot: job.UseSmartDir,
	}

	readSrc := src
	if job.Telemetry != nil && totalSize > 0 {
		readSrc = &progressHintReaderAt{
			inner:     src,
			totalSize: totalSize,
			tel:       job.Telemetry,
		}
	}

	extractErr := dd.ExtractDirect(runCtx, readSrc, openOpts, adapter)
	if pipe != nil {
		close(pipe.ch)
		pipe.wg.Wait()
		if extractErr == nil && pipe.firstErr != nil {
			extractErr = pipe.firstErr
		}
	}

	if extractErr != nil {
		if wOpts.KeepBroken && !errors.Is(extractErr, context.Canceled) && !errors.Is(extractErr, security.ErrBombRatio) && !errors.Is(extractErr, security.ErrBombQuota) {
			_ = writer.Finalize(context.Background())
		} else {
			_ = writer.Close()
		}
		return ExtractResult{}, extractErr
	}
	if err := writer.Finalize(runCtx); err != nil {
		return ExtractResult{}, err
	}
	if job.Telemetry != nil {
		job.Telemetry.SetProgressHint(1.0)
	}

	skipped := writer.SkippedThreats()
	skippedConflicts := writer.SkippedConflicts()
	broken := writer.BrokenFiles()
	if !job.UseSmartDir {
		return ExtractResult{
			FinalDestDir:     job.BaseDestDir,
			WrappedInSub:     false,
			SkippedThreats:   skipped,
			SkippedConflicts: skippedConflicts,
			BrokenFiles:      broken,
		}, nil
	}

	finalDir, wrapped, mvErr := promoteStagedSmartRoot(runCtx, stageDir, job.BaseDestDir, archiveName, &adapter.tracker, job.WriterOpts)
	if mvErr != nil {
		return ExtractResult{}, mvErr
	}
	stageDir = "" // Consumed cleanly; disable deferred RemoveAll.
	return ExtractResult{
		FinalDestDir:     finalDir,
		WrappedInSub:     wrapped,
		SkippedThreats:   skipped,
		SkippedConflicts: skippedConflicts,
		BrokenFiles:      broken,
	}, nil
}

func removeStageDirForce(stageDir string) {
	if err := os.RemoveAll(stageDir); err == nil {
		return
	}
	_ = filepath.WalkDir(stageDir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o755)
		} else if d.Type()&fs.ModeSymlink == 0 {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
	_ = os.RemoveAll(stageDir)
}

func promoteStagedSmartRoot(
	ctx context.Context,
	stageDir, baseDestDir, archiveName string,
	tracker *smartRootStreamTracker,
	opts security.RootWriterOptions,
) (finalDir string, wrapped bool, err error) {
	if tracker.validCount == 0 || tracker.firstTop == "" {
		removeStageDirForce(stageDir)
		return baseDestDir, false, nil
	}

	if tracker.shouldWrapInSubdir() {
		targetSub := security.ChooseSmartRootSubdir(baseDestDir, archiveName)
		_ = os.Chmod(stageDir, 0o755)
		if _, statErr := os.Lstat(targetSub); errors.Is(statErr, fs.ErrNotExist) {
			if err := os.Rename(stageDir, targetSub); err != nil {
				return "", false, err
			}
			return targetSub, true, nil
		}
		if err := mergeMoveDirectoryContents(ctx, stageDir, targetSub, "", opts); err != nil {
			return "", false, err
		}
		removeStageDirForce(stageDir)
		return targetSub, true, nil
	}

	// Single root entry (folder or single file): move directly into baseDestDir without extra nesting.
	srcItem := filepath.Join(stageDir, tracker.firstTop)
	if _, statErr := os.Lstat(srcItem); errors.Is(statErr, fs.ErrNotExist) {
		removeStageDirForce(stageDir)
		return baseDestDir, false, nil
	}
	dstItem := filepath.Join(baseDestDir, tracker.firstTop)
	if _, statErr := os.Lstat(dstItem); errors.Is(statErr, fs.ErrNotExist) {
		if err := os.Rename(srcItem, dstItem); err != nil {
			return "", false, err
		}
		removeStageDirForce(stageDir)
		return baseDestDir, false, nil
	}
	if err := mergeMoveNode(ctx, srcItem, dstItem, tracker.firstTop, opts); err != nil {
		return "", false, err
	}
	removeStageDirForce(stageDir)
	return baseDestDir, false, nil
}

func mergeMoveDirectoryContents(
	ctx context.Context,
	srcDir, dstDir, relPrefix string,
	opts security.RootWriterOptions,
) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := de.Name()
		childRel := name
		if relPrefix != "" {
			childRel = relPrefix + "/" + name
		}
		if err := mergeMoveNode(ctx, filepath.Join(srcDir, name), filepath.Join(dstDir, name), childRel, opts); err != nil {
			return err
		}
	}
	return nil
}

func mergeMoveNode(
	ctx context.Context,
	srcPath, dstPath, relPath string,
	opts security.RootWriterOptions,
) error {
	if _, statErr := os.Lstat(dstPath); errors.Is(statErr, fs.ErrNotExist) {
		return os.Rename(srcPath, dstPath)
	}

	srcInfo, err := os.Lstat(srcPath)
	if err != nil {
		return err
	}
	dstInfo, err := os.Lstat(dstPath)
	if err != nil {
		return err
	}
	if srcInfo.IsDir() && dstInfo.IsDir() {
		if err := mergeMoveDirectoryContents(ctx, srcPath, dstPath, relPath, opts); err != nil {
			return err
		}
		_ = os.Chtimes(dstPath, srcInfo.ModTime(), srcInfo.ModTime())
		return os.Remove(srcPath)
	}

	action := security.ConflictOverwrite
	switch opts.Policy {
	case security.ConflictPolicyOverwriteAll:
		action = security.ConflictOverwrite
	case security.ConflictPolicySkipExisting:
		action = security.ConflictSkip
	case security.ConflictPolicyOverwriteOlder:
		if !dstInfo.IsDir() && !srcInfo.ModTime().IsZero() && !dstInfo.ModTime().IsZero() && !srcInfo.ModTime().After(dstInfo.ModTime()) {
			action = security.ConflictSkip
		} else {
			action = security.ConflictOverwrite
		}
	case security.ConflictPolicySkipIdentical:
		if !dstInfo.IsDir() && srcInfo.Size() == dstInfo.Size() {
			action = security.ConflictSkip
		} else {
			action = security.ConflictOverwrite
		}
	case security.ConflictPolicyAutoRenameNew:
		action = security.ConflictAutoRename
	case security.ConflictPolicyAutoRenameExisting:
		action = security.ConflictAutoRenameExisting
	case security.ConflictPolicyAbort:
		action = security.ConflictAbort
	default:
		if !opts.FastOverwrite {
			if opts.OnConflictInfo != nil {
				action, err = opts.OnConflictInfo(ctx, security.ConflictInfo{
					RelPath:      relPath,
					DestFullPath: dstPath,
					IncomingSize: srcInfo.Size(),
					IncomingTime: srcInfo.ModTime(),
					ExistingSize: dstInfo.Size(),
					ExistingTime: dstInfo.ModTime(),
					ExistingDir:  dstInfo.IsDir(),
				})
				if err != nil {
					return err
				}
			} else if opts.OnConflict != nil {
				action, err = opts.OnConflict(ctx, relPath)
				if err != nil {
					return err
				}
			}
		}
	}

	switch action {
	case security.ConflictSkip:
		return os.RemoveAll(srcPath)
	case security.ConflictAbort:
		return context.Canceled
	case security.ConflictAutoRename:
		dir := filepath.Dir(dstPath)
		baseName := filepath.Base(dstPath)
		for seq := 1; seq < 10000; seq++ {
			candName := security.FormatAutoRenameCandidate(baseName, seq)
			cand := filepath.Join(dir, candName)
			if _, err := os.Lstat(cand); errors.Is(err, fs.ErrNotExist) {
				return os.Rename(srcPath, cand)
			}
		}
		return fmt.Errorf("auto-rename exhausted for %q", relPath)
	case security.ConflictAutoRenameExisting:
		dir := filepath.Dir(dstPath)
		baseName := filepath.Base(dstPath)
		for seq := 1; seq < 10000; seq++ {
			candName := security.FormatAutoRenameCandidate(baseName, seq)
			cand := filepath.Join(dir, candName)
			if _, err := os.Lstat(cand); errors.Is(err, fs.ErrNotExist) {
				if rErr := os.Rename(dstPath, cand); rErr != nil {
					return rErr
				}
				return os.Rename(srcPath, dstPath)
			}
		}
		return fmt.Errorf("auto-rename existing exhausted for %q", relPath)
	default:
		if err := os.RemoveAll(dstPath); err != nil {
			return err
		}
		return os.Rename(srcPath, dstPath)
	}
}
