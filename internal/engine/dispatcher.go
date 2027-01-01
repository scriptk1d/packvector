// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	largeEntryThreshold     = 4 << 20
	smallBatchSize          = 64
	sequentialAsyncMaxBytes = 1 << 20
	asyncQueueMaxBytes      = 32 << 20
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
	PathOverrides   map[vfs.EntryID]string
	FlattenPaths    bool
	StripComponents int
	TrimPrefix      string
	SourceCleanup   bool
	Concurrency     int
	WriterOpts      security.RootWriterOptions
	Telemetry       *Telemetry
}

// ExtractResult summarizes the completed extraction output location.
type ExtractResult struct {
	FinalDestDir     string
	WrappedInSub     bool
	SkippedThreats   int64
	SkippedConflicts int64
	BrokenFiles      int64
	UnwrappedCount   int
	SourceCleaned    bool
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

type pathTransformOpts struct {
	overrides       map[vfs.EntryID]string
	flatten         bool
	stripComponents int
	trimPrefix      string
}

func (o pathTransformOpts) active() bool {
	return len(o.overrides) > 0 || o.flatten || o.stripComponents > 0 || o.trimPrefix != ""
}

func transformExtractPath(id vfs.EntryID, origPath string, isDir bool, o pathTransformOpts) (string, bool) {
	raw := origPath
	if o.overrides != nil {
		if ov, ok := o.overrides[id]; ok && ov != "" {
			raw = ov
		}
	}
	hadTrailingSlash := strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, "\\")
	norm := strings.Trim(strings.ReplaceAll(raw, "\\", "/"), "/")
	if norm == "" {
		return "", false
	}

	if o.trimPrefix != "" {
		pre := strings.Trim(strings.ReplaceAll(o.trimPrefix, "\\", "/"), "/")
		if pre != "" {
			if norm == pre {
				return "", false
			}
			if strings.HasPrefix(norm, pre+"/") {
				norm = strings.TrimPrefix(norm, pre+"/")
			} else {
				return "", false
			}
		}
	}

	if o.stripComponents > 0 {
		segs := strings.Split(norm, "/")
		if len(segs) <= o.stripComponents {
			return "", false
		}
		norm = strings.Join(segs[o.stripComponents:], "/")
	}

	if o.flatten {
		if isDir {
			return "", false
		}
		base := path.Base(norm)
		if base == "" || base == "." || base == "/" {
			return "", false
		}
		return base, true
	}

	if isDir && (hadTrailingSlash || !strings.HasSuffix(norm, "/")) {
		return norm + "/", true
	}
	return norm, true
}

type pathRewriteSink struct {
	inner vfs.EntrySink
	opts  pathTransformOpts
}

func (p *pathRewriteSink) ThreadSafe() bool { return p.inner.ThreadSafe() }

func (p *pathRewriteSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	newPath, keep := transformExtractPath(entry.ID, entry.Path, entry.IsDir(), p.opts)
	if !keep {
		if r != nil {
			_, _ = io.Copy(io.Discard, r)
		}
		return nil
	}
	if newPath == entry.Path {
		return p.inner.ConsumeEntry(ctx, entry, r)
	}
	eCopy := *entry
	eCopy.Path = newPath
	return p.inner.ConsumeEntry(ctx, &eCopy, r)
}

// ExecuteExtract dispatches extraction across workers tailored to the archive's physical topology.
func ExecuteExtract(ctx context.Context, r vfs.ArchiveReader, job ExtractJob) (ExtractResult, error) {
	allEntries := r.Entries()
	pOpts := pathTransformOpts{
		overrides:       job.PathOverrides,
		flatten:         job.FlattenPaths,
		stripComponents: job.StripComponents,
		trimPrefix:      job.TrimPrefix,
	}

	selected := resolveTargetEntries(allEntries, job.Targets)
	if len(job.IncludePatterns) > 0 || len(job.ExcludePatterns) > 0 || pOpts.active() {
		filtered := make([]*vfs.Entry, 0, len(selected))
		for _, e := range selected {
			p := e.Path
			if pOpts.active() {
				np, keep := transformExtractPath(e.ID, e.Path, e.IsDir(), pOpts)
				if !keep {
					continue
				}
				p = np
			}
			if (len(job.IncludePatterns) > 0 || len(job.ExcludePatterns) > 0) && !MatchesPathFilters(p, job.IncludePatterns, job.ExcludePatterns) {
				continue
			}
			filtered = append(filtered, e)
		}
		selected = filtered
	}

	destDir := job.BaseDestDir
	var wrapped bool
	if job.UseSmartDir && len(job.Targets) == 0 {
		smartInput := allEntries
		if pOpts.active() {
			smartInput = make([]vfs.Entry, 0, len(allEntries))
			for i := range allEntries {
				e := allEntries[i]
				if np, keep := transformExtractPath(e.ID, e.Path, e.IsDir(), pOpts); keep {
					e.Path = np
					smartInput = append(smartInput, e)
				}
			}
		}
		plan, err := security.PlanSmartRoot(job.BaseDestDir, job.ArchiveName, smartInput)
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

	writer, err := security.NewRootWriter(destDir, wOpts)
	if err != nil {
		return ExtractResult{}, err
	}

	var writeSink vfs.EntrySink = writer
	if pOpts.active() {
		writeSink = &pathRewriteSink{inner: writer, opts: pOpts}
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
		execErr = dispatchRandomAccess(runCtx, cancel, r, selected, writeSink, workers)
	case vfs.TopologySolidStream:
		execErr = dispatchSolidStreams(runCtx, cancel, r, selected, writeSink, workers)
	default:
		execErr = dispatchSequentialPipelined(runCtx, cancel, r, selected, writeSink, writer, pOpts, workers)
	}

	if execErr != nil {
		_ = writer.Close()
		return ExtractResult{}, execErr
	}
	if err := writer.Finalize(runCtx); err != nil {
		return ExtractResult{}, err
	}
	return ExtractResult{
		FinalDestDir:     destDir,
		WrappedInSub:     wrapped,
		SkippedThreats:   writer.SkippedThreats(),
		SkippedConflicts: writer.SkippedConflicts(),
		BrokenFiles:      writer.BrokenFiles(),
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
	writeSink vfs.EntrySink,
	rw *security.RootWriter,
	pOpts pathTransformOpts,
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

	if workers <= 1 || rw == nil {
		return r.ExtractBatch(ctx, ids, writeSink)
	}

	pipe := newPipelinedDiskSink(ctx, cancel, rw, pOpts, workers)
	defer pipe.closeWaiters()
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
	ctx        context.Context
	cancel     context.CancelCauseFunc
	writer     *security.RootWriter
	pOpts      pathTransformOpts
	keepBroken bool
	ch         chan asyncDiskItem
	wg         sync.WaitGroup
	errOnce    sync.Once
	firstErr   error

	qMu         sync.Mutex
	qCond       *sync.Cond
	queuedBytes atomic.Int64
	qWaiters    atomic.Int32
	stopWake    func() bool
}

func newPipelinedDiskSink(
	ctx context.Context,
	cancel context.CancelCauseFunc,
	writer *security.RootWriter,
	pOpts pathTransformOpts,
	workers int,
) *pipelinedDiskSink {
	p := &pipelinedDiskSink{
		ctx:    ctx,
		cancel: cancel,
		writer: writer,
		pOpts:  pOpts,
		ch:     make(chan asyncDiskItem, workers*8),
	}
	p.qCond = sync.NewCond(&p.qMu)
	p.stopWake = context.AfterFunc(ctx, func() {
		p.qMu.Lock()
		p.qCond.Broadcast()
		p.qMu.Unlock()
	})
	return p
}

func (p *pipelinedDiskSink) closeWaiters() {
	if p.stopWake != nil {
		p.stopWake()
	}
}

func (p *pipelinedDiskSink) acquireBytes(n int64) error {
	if n <= 0 {
		return nil
	}
	if p.queuedBytes.Add(n) <= asyncQueueMaxBytes {
		if err := p.ctx.Err(); err != nil {
			p.releaseBytes(n)
			return err
		}
		return nil
	}
	p.qMu.Lock()
	p.qWaiters.Add(1)
	for cur := p.queuedBytes.Load(); cur > asyncQueueMaxBytes && cur > n; cur = p.queuedBytes.Load() {
		if err := p.ctx.Err(); err != nil {
			p.qWaiters.Add(-1)
			p.qMu.Unlock()
			p.releaseBytes(n)
			return err
		}
		p.qCond.Wait()
	}
	p.qWaiters.Add(-1)
	p.qMu.Unlock()
	if err := p.ctx.Err(); err != nil {
		p.releaseBytes(n)
		return err
	}
	return nil
}

func (p *pipelinedDiskSink) releaseBytes(n int64) {
	if n <= 0 {
		return
	}
	if p.queuedBytes.Add(-n) < 0 {
		p.queuedBytes.Store(0)
	}
	if p.qWaiters.Load() > 0 {
		p.qMu.Lock()
		p.qCond.Broadcast()
		p.qMu.Unlock()
	}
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
				itemBytes := int64(len(item.data))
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
				p.releaseBytes(itemBytes)
			}
		}()
	}
}

type errReader struct {
	err error
}

func (e errReader) Read(_ []byte) (int, error) {
	return 0, e.err
}

func (p *pipelinedDiskSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.pOpts.active() {
		newPath, keep := transformExtractPath(entry.ID, entry.Path, entry.IsDir(), p.pOpts)
		if !keep {
			if r != nil {
				_, _ = io.Copy(io.Discard, r)
			}
			return nil
		}
		if newPath != entry.Path {
			eCopy := *entry
			eCopy.Path = newPath
			entry = &eCopy
		}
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
	if err != nil {
		if (err == io.EOF || err == io.ErrUnexpectedEOF) && p.keepBroken && n > 0 {
			partial := append([]byte(nil), buf[:n]...)
			*bufPtr = buf[:0]
			asyncPayloadBufPool.Put(bufPtr)
			return p.writer.ConsumeEntry(ctx, entry, io.MultiReader(bytes.NewReader(partial), errReader{err: io.ErrUnexpectedEOF}))
		}
		*bufPtr = buf[:0]
		asyncPayloadBufPool.Put(bufPtr)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	*bufPtr = buf[:n]

	if aErr := p.acquireBytes(int64(n)); aErr != nil {
		*bufPtr = buf[:0]
		asyncPayloadBufPool.Put(bufPtr)
		return aErr
	}

	select {
	case <-ctx.Done():
		p.releaseBytes(int64(n))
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
