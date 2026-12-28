// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	largeEntryThreshold     = 4 << 20
	smallBatchSize          = 64
	sequentialAsyncMaxBytes = 1 << 20
)

var asyncPayloadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 64<<10)
		return &b
	},
}

// ExtractJob configures an extraction operation submitted to ExecuteExtract.
type ExtractJob struct {
	ArchiveName     string
	BaseDestDir     string
	UseSmartDir     bool
	Targets         []vfs.EntryID
	IncludePatterns []string
	ExcludePatterns []string
	Concurrency     int
	WriterOpts      security.RootWriterOptions
	Telemetry       *Telemetry
}

// ExtractResult summarizes the completed extraction output location.
type ExtractResult struct {
	FinalDestDir   string
	WrappedInSub   bool
	SkippedThreats int64
	BrokenFiles    int64
}

// MatchesPathFilters evaluates optional glob include/exclude filters against an archive entry path.
func MatchesPathFilters(entryPath string, includes, excludes []string) bool {
	norm := strings.Trim(strings.ReplaceAll(entryPath, "\\", "/"), "/")
	base := path.Base(norm)

	if len(includes) > 0 {
		matched := false
		for _, pat := range includes {
			pat = strings.TrimSpace(pat)
			if pat == "" {
				continue
			}
			if ok, _ := path.Match(pat, norm); ok {
				matched = true
				break
			}
			if ok, _ := path.Match(pat, base); ok {
				matched = true
				break
			}
			if strings.Contains(strings.ToLower(norm), strings.ToLower(pat)) && !strings.ContainsAny(pat, "*?[") {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	for _, pat := range excludes {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if ok, _ := path.Match(pat, norm); ok {
			return false
		}
		if ok, _ := path.Match(pat, base); ok {
			return false
		}
		if strings.Contains(strings.ToLower(norm), strings.ToLower(pat)) && !strings.ContainsAny(pat, "*?[") {
			return false
		}
	}
	return true
}

// ExecuteExtract dispatches extraction across workers tailored to the archive's physical topology.
func ExecuteExtract(ctx context.Context, r vfs.ArchiveReader, job ExtractJob) (ExtractResult, error) {
	allEntries := r.Entries()
	selected := resolveTargetEntries(allEntries, job.Targets)
	if len(job.IncludePatterns) > 0 || len(job.ExcludePatterns) > 0 {
		filtered := make([]*vfs.Entry, 0, len(selected))
		for _, e := range selected {
			if MatchesPathFilters(e.Path, job.IncludePatterns, job.ExcludePatterns) {
				filtered = append(filtered, e)
			}
		}
		selected = filtered
	}

	destDir := job.BaseDestDir
	var wrapped bool
	if job.UseSmartDir && len(job.Targets) == 0 {
		plan, err := security.PlanSmartRoot(job.BaseDestDir, job.ArchiveName, allEntries)
		if err != nil {
			return ExtractResult{}, err
		}
		destDir = plan.FinalDestDir
		wrapped = plan.WrappedInSub
	}

	var totalBytes int64
	for _, e := range selected {
		if e.UncompressedSize > 0 {
			totalBytes += e.UncompressedSize
		}
	}
	if job.Telemetry != nil {
		job.Telemetry.BeginTask(totalBytes, int64(len(selected)))
		defer job.Telemetry.EndTask()
	}

	wOpts := job.WriterOpts
	origProgress := wOpts.OnProgress
	wOpts.OnProgress = func(bytesDelta, filesDelta int64) {
		if job.Telemetry != nil {
			job.Telemetry.Add(bytesDelta, filesDelta)
		}
		if origProgress != nil {
			origProgress(bytesDelta, filesDelta)
		}
	}

	writer, err := security.NewRootWriter(destDir, wOpts)
	if err != nil {
		return ExtractResult{}, err
	}

	workers := job.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	var execErr error
	switch r.Caps().Topology {
	case vfs.TopologyRandomAccess:
		execErr = dispatchRandomAccess(runCtx, cancel, r, selected, writer, workers)
	case vfs.TopologySolidStream:
		execErr = dispatchSolidStreams(runCtx, cancel, r, selected, writer, workers)
	default:
		execErr = dispatchSequentialPipelined(runCtx, cancel, r, selected, writer, workers)
	}

	if execErr != nil {
		_ = writer.Finalize(context.Background())
		return ExtractResult{}, execErr
	}
	if err := writer.Finalize(runCtx); err != nil {
		return ExtractResult{}, err
	}
	return ExtractResult{
		FinalDestDir:   destDir,
		WrappedInSub:   wrapped,
		SkippedThreats: writer.SkippedThreats(),
		BrokenFiles:    writer.BrokenFiles(),
	}, nil
}

func dispatchRandomAccess(
	ctx context.Context,
	cancel context.CancelCauseFunc,
	r vfs.ArchiveReader,
	entries []*vfs.Entry,
	sink vfs.EntrySink,
	workers int,
) error {
	var regular []*vfs.Entry
	for _, e := range entries {
		if e.IsDir() || e.IsHardlink() || (e.IsSymlink() && e.LinkTarget != "") {
			if err := sink.ConsumeEntry(ctx, e, nil); err != nil {
				return err
			}
			continue
		}
		regular = append(regular, e)
	}

	slices.SortFunc(regular, func(a, b *vfs.Entry) int {
		if a.PhysicalOffset != b.PhysicalOffset {
			return cmp.Compare(a.PhysicalOffset, b.PhysicalOffset)
		}
		return cmp.Compare(a.ID, b.ID)
	})

	// Scale batch size dynamically so archives with dozens or hundreds of files saturate all CPU cores,
	// and always dispatch encrypted entries individually since each entry performs PBKDF2/AES decryption.
	dynamicBatch := min(smallBatchSize, max(1, len(regular)/(workers*4)))
	var workUnits [][]*vfs.Entry
	var smallBuf []*vfs.Entry
	for _, e := range regular {
		if e.UncompressedSize >= largeEntryThreshold || e.UncompressedSize < 0 || e.Flags&vfs.EntryFlagEncrypted != 0 {
			workUnits = append(workUnits, []*vfs.Entry{e})
		} else {
			smallBuf = append(smallBuf, e)
			if len(smallBuf) == dynamicBatch {
				workUnits = append(workUnits, smallBuf)
				smallBuf = nil
			}
		}
	}
	if len(smallBuf) > 0 {
		workUnits = append(workUnits, smallBuf)
	}
	if len(workUnits) == 0 {
		return nil
	}

	var (
		nextUnit atomic.Int64
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	recordErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel(err)
		})
	}

	workerCount := min(workers, len(workUnits))
	wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				idx := int(nextUnit.Add(1) - 1)
				if idx >= len(workUnits) {
					return
				}
				for _, entry := range workUnits[idx] {
					if ctx.Err() != nil {
						return
					}
					rc, err := r.OpenEntry(ctx, entry.ID)
					if err != nil {
						recordErr(err)
						return
					}
					// Re-check IsSymlink in case OpenEntry lazily resolved a ZIP symlink target.
					if entry.IsSymlink() {
						_ = rc.Close()
						if err := sink.ConsumeEntry(ctx, entry, nil); err != nil {
							recordErr(err)
							return
						}
						continue
					}
					err = sink.ConsumeEntry(ctx, entry, rc)
					_ = rc.Close()
					if err != nil {
						recordErr(err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func dispatchSolidStreams(
	ctx context.Context,
	cancel context.CancelCauseFunc,
	r vfs.ArchiveReader,
	entries []*vfs.Entry,
	sink vfs.EntrySink,
	workers int,
) error {
	groupsMap := make(map[int32][]*vfs.Entry)
	for _, e := range entries {
		groupsMap[e.StreamID] = append(groupsMap[e.StreamID], e)
	}

	streamGroups := make([][]vfs.EntryID, 0, len(groupsMap))
	for _, grp := range groupsMap {
		slices.SortFunc(grp, func(a, b *vfs.Entry) int {
			if a.PhysicalOffset != b.PhysicalOffset {
				return cmp.Compare(a.PhysicalOffset, b.PhysicalOffset)
			}
			return cmp.Compare(a.ID, b.ID)
		})
		ids := make([]vfs.EntryID, len(grp))
		for i, e := range grp {
			ids[i] = e.ID
		}
		streamGroups = append(streamGroups, ids)
	}

	if len(streamGroups) <= 1 {
		if len(streamGroups) == 0 {
			return nil
		}
		return r.ExtractBatch(ctx, streamGroups[0], sink)
	}

	var (
		nextGroup atomic.Int64
		wg        sync.WaitGroup
		errOnce   sync.Once
		firstErr  error
	)
	workerCount := min(workers, len(streamGroups))
	wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				idx := int(nextGroup.Add(1) - 1)
				if idx >= len(streamGroups) {
					return
				}
				if err := r.ExtractBatch(ctx, streamGroups[idx], sink); err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel(err)
					})
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

type asyncDiskItem struct {
	entry  vfs.Entry
	bufPtr *[]byte
	data   []byte
}

// dispatchSequentialPipelined overlaps sequential stream decompression (.tar.zst, .tar.gz, .tar.xz, .rar)
// with a multi-core disk-writer worker pool so filesystem open/write/close/utimensat syscalls run in parallel!
func dispatchSequentialPipelined(
	ctx context.Context,
	cancel context.CancelCauseFunc,
	r vfs.ArchiveReader,
	entries []*vfs.Entry,
	writer *security.RootWriter,
	workers int,
) error {
	if len(entries) == 0 {
		return nil
	}
	ids := make([]vfs.EntryID, len(entries))
	for i, e := range entries {
		ids[i] = e.ID
	}
	slices.Sort(ids)

	if workers <= 1 {
		return r.ExtractBatch(ctx, ids, writer)
	}

	pipe := &pipelinedDiskSink{
		ctx:    ctx,
		cancel: cancel,
		writer: writer,
		ch:     make(chan asyncDiskItem, workers*8),
	}
	pipe.startWorkers(workers)

	batchErr := r.ExtractBatch(ctx, ids, pipe)
	close(pipe.ch)
	pipe.wg.Wait()

	if pipe.firstErr != nil {
		return pipe.firstErr
	}
	return batchErr
}

type pipelinedDiskSink struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	writer   *security.RootWriter
	ch       chan asyncDiskItem
	wg       sync.WaitGroup
	errOnce  sync.Once
	firstErr error
}

func (p *pipelinedDiskSink) ThreadSafe() bool { return false }

func (p *pipelinedDiskSink) recordErr(err error) {
	p.errOnce.Do(func() {
		p.firstErr = err
		p.cancel(err)
	})
}

func (p *pipelinedDiskSink) startWorkers(workers int) {
	p.wg.Add(workers)
	for range workers {
		go func() {
			defer p.wg.Done()
			for item := range p.ch {
				if p.ctx.Err() == nil {
					if err := p.writer.ConsumeBufferedEntry(p.ctx, &item.entry, item.data); err != nil {
						p.recordErr(err)
					}
				}
				if item.bufPtr != nil {
					if cap(*item.bufPtr) <= sequentialAsyncMaxBytes {
						*item.bufPtr = (*item.bufPtr)[:0]
						asyncPayloadBufPool.Put(item.bufPtr)
					}
				}
			}
		}()
	}
}

func (p *pipelinedDiskSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Directories, symlinks, hardlinks, and large files (> 1 MiB) bypass the small-file memory queue.
	if !entry.Mode.IsRegular() || entry.IsHardlink() || entry.IsSymlink() || r == nil || entry.UncompressedSize < 0 || entry.UncompressedSize > sequentialAsyncMaxBytes {
		return p.writer.ConsumeEntry(ctx, entry, r)
	}

	sz := int(entry.UncompressedSize)
	if sz == 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case p.ch <- asyncDiskItem{entry: *entry}:
			return nil
		}
	}

	bufPtr := asyncPayloadBufPool.Get().(*[]byte)
	buf := *bufPtr
	if cap(buf) < sz {
		buf = make([]byte, sz)
	} else {
		buf = buf[:sz]
	}
	n, err := io.ReadFull(r, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		*bufPtr = buf[:0]
		asyncPayloadBufPool.Put(bufPtr)
		return err
	}
	*bufPtr = buf[:n]

	select {
	case <-ctx.Done():
		*bufPtr = buf[:0]
		asyncPayloadBufPool.Put(bufPtr)
		return ctx.Err()
	case p.ch <- asyncDiskItem{
		entry:  *entry,
		bufPtr: bufPtr,
		data:   buf[:n],
	}:
		return nil
	}
}

func resolveTargetEntries(all []vfs.Entry, targets []vfs.EntryID) []*vfs.Entry {
	if len(targets) == 0 {
		out := make([]*vfs.Entry, len(all))
		for i := range all {
			out[i] = &all[i]
		}
		return out
	}
	out := make([]*vfs.Entry, 0, len(targets))
	for _, id := range targets {
		if int(id) < len(all) {
			out = append(out, &all[id])
		}
	}
	return out
}

// DirectExtractJob configures fast direct file extraction for CLI and Quick-Extract HUD workflows.
// Sequential compressed archives (.tar.zst, .tar.gz, .tar.xz, .cpio.*) extract in a single decompression pass
// without pre-scanning the entire stream twice, while fast-index containers (.zip, .tar, .7z) skip GUI tree building.
type DirectExtractJob struct {
	BaseDestDir     string
	UseSmartDir     bool
	CharsetOverride string
	Password        vfs.PasswordProvider
	IncludePatterns []string
	ExcludePatterns []string
	Salvage         bool
	Concurrency     int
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
	defer src.Close()

	if job.WriterOpts.SourcePath == "" {
		job.WriterOpts.SourcePath = filePath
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

	if dd, ok := vfs.DefaultRegistry.ResolveDirectExtract(ctx, src.Reader, openOpts); ok {
		return executeSinglePassDirect(ctx, src.Reader, totalSize, baseName, dd, openOpts, job, workers)
	}

	// Fast-index or non-direct container (.zip, uncompressed .tar, .7z, .rar, .deb, .rpm, .iso, .squashfs):
	// open directly without allocating unused GUI directory-tree structures.
	ar, err := vfs.DefaultRegistry.Open(ctx, src.Reader, openOpts)
	if err != nil {
		return ExtractResult{}, err
	}
	defer ar.Close()

	reqCharset := job.CharsetOverride
	if reqCharset == "" {
		reqCharset = charset.EncodingAuto
	}
	if entries := ar.Entries(); len(entries) > 0 {
		charset.ApplyEntries(entries, reqCharset)
	}

	return ExecuteExtract(ctx, ar, ExtractJob{
		ArchiveName:     baseName,
		BaseDestDir:     job.BaseDestDir,
		UseSmartDir:     job.UseSmartDir,
		IncludePatterns: job.IncludePatterns,
		ExcludePatterns: job.ExcludePatterns,
		Concurrency:     workers,
		WriterOpts:      job.WriterOpts,
		Telemetry:       job.Telemetry,
	})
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
	includes       []string
	excludes       []string
	trackSmartRoot bool
	tracker        smartRootStreamTracker
}

func (d *directExtractAdapterSink) ThreadSafe() bool { return false }

func (d *directExtractAdapterSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if d.applyCharset && len(entry.RawName) > 0 {
		eCopy := *entry
		eCopy.Path = charset.DecodeRawPath(entry.RawName, d.charsetReq)
		entry = &eCopy
	}
	if (len(d.includes) > 0 || len(d.excludes) > 0) && !MatchesPathFilters(entry.Path, d.includes, d.excludes) {
		if r != nil {
			_, _ = io.Copy(io.Discard, r)
		}
		return nil
	}
	if d.trackSmartRoot {
		d.tracker.observe(entry)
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
				_ = os.RemoveAll(stageDir)
			}
		}()
	}

	wOpts := job.WriterOpts
	origProgress := wOpts.OnProgress
	wOpts.OnProgress = func(bytesDelta, filesDelta int64) {
		if job.Telemetry != nil {
			job.Telemetry.Add(bytesDelta, filesDelta)
		}
		if origProgress != nil {
			origProgress(bytesDelta, filesDelta)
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
		pipe = &pipelinedDiskSink{
			ctx:    runCtx,
			cancel: cancel,
			writer: writer,
			ch:     make(chan asyncDiskItem, workers*8),
		}
		pipe.startWorkers(workers)
		innerSink = pipe
	}

	reqCharset := strings.TrimSpace(job.CharsetOverride)
	applyCharset := reqCharset != "" && !strings.EqualFold(reqCharset, charset.EncodingAuto) && !strings.EqualFold(reqCharset, charset.EncodingUTF8)

	adapter := &directExtractAdapterSink{
		inner:          innerSink,
		charsetReq:     reqCharset,
		applyCharset:   applyCharset,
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
		_ = writer.Finalize(context.Background())
		return ExtractResult{}, extractErr
	}
	if err := writer.Finalize(runCtx); err != nil {
		return ExtractResult{}, err
	}
	if job.Telemetry != nil {
		job.Telemetry.SetProgressHint(1.0)
	}

	skipped := writer.SkippedThreats()
	broken := writer.BrokenFiles()
	if !job.UseSmartDir {
		return ExtractResult{
			FinalDestDir:   job.BaseDestDir,
			WrappedInSub:   false,
			SkippedThreats: skipped,
			BrokenFiles:    broken,
		}, nil
	}

	finalDir, wrapped, mvErr := promoteStagedSmartRoot(runCtx, stageDir, job.BaseDestDir, archiveName, &adapter.tracker, job.WriterOpts)
	if mvErr != nil {
		return ExtractResult{}, mvErr
	}
	stageDir = "" // Consumed cleanly; disable deferred RemoveAll.
	return ExtractResult{
		FinalDestDir:   finalDir,
		WrappedInSub:   wrapped,
		SkippedThreats: skipped,
		BrokenFiles:    broken,
	}, nil
}

func promoteStagedSmartRoot(
	ctx context.Context,
	stageDir, baseDestDir, archiveName string,
	tracker *smartRootStreamTracker,
	opts security.RootWriterOptions,
) (finalDir string, wrapped bool, err error) {
	if tracker.validCount == 0 || tracker.firstTop == "" {
		_ = os.RemoveAll(stageDir)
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
		_ = os.RemoveAll(stageDir)
		return targetSub, true, nil
	}

	// Single root entry (folder or single file): move directly into baseDestDir without extra nesting.
	srcItem := filepath.Join(stageDir, tracker.firstTop)
	dstItem := filepath.Join(baseDestDir, tracker.firstTop)
	if _, statErr := os.Lstat(dstItem); errors.Is(statErr, fs.ErrNotExist) {
		if err := os.Rename(srcItem, dstItem); err != nil {
			return "", false, err
		}
		_ = os.RemoveAll(stageDir)
		return baseDestDir, false, nil
	}
	if err := mergeMoveNode(ctx, srcItem, dstItem, tracker.firstTop, opts); err != nil {
		return "", false, err
	}
	_ = os.RemoveAll(stageDir)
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
	if opts.OnConflict != nil && !opts.FastOverwrite {
		action, err = opts.OnConflict(ctx, relPath)
		if err != nil {
			return err
		}
	}
	switch action {
	case security.ConflictSkip:
		return os.RemoveAll(srcPath)
	case security.ConflictAbort:
		return context.Canceled
	case security.ConflictAutoRename:
		ext := path.Ext(dstPath)
		base := strings.TrimSuffix(dstPath, ext)
		for seq := 1; seq < 10000; seq++ {
			cand := fmt.Sprintf("%s (%d)%s", base, seq, ext)
			if _, err := os.Lstat(cand); errors.Is(err, fs.ErrNotExist) {
				return os.Rename(srcPath, cand)
			}
		}
		return fmt.Errorf("auto-rename exhausted for %q", relPath)
	default:
		if err := os.RemoveAll(dstPath); err != nil {
			return err
		}
		return os.Rename(srcPath, dstPath)
	}
}
