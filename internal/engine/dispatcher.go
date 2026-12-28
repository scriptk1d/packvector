// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"cmp"
	"context"
	"io"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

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
	ArchiveName string
	BaseDestDir string
	UseSmartDir bool
	Targets     []vfs.EntryID
	Concurrency int
	WriterOpts  security.RootWriterOptions
	Telemetry   *Telemetry
}

// ExtractResult summarizes the completed extraction output location.
type ExtractResult struct {
	FinalDestDir   string
	WrappedInSub   bool
	SkippedThreats int64
}

// ExecuteExtract dispatches extraction across workers tailored to the archive's physical topology.
func ExecuteExtract(ctx context.Context, r vfs.ArchiveReader, job ExtractJob) (ExtractResult, error) {
	allEntries := r.Entries()
	selected := resolveTargetEntries(allEntries, job.Targets)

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

	var workUnits [][]*vfs.Entry
	var smallBuf []*vfs.Entry
	for _, e := range regular {
		if e.UncompressedSize >= largeEntryThreshold || e.UncompressedSize < 0 {
			workUnits = append(workUnits, []*vfs.Entry{e})
		} else {
			smallBuf = append(smallBuf, e)
			if len(smallBuf) == smallBatchSize {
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
	if !entry.Mode.IsRegular() || r == nil || entry.UncompressedSize < 0 || entry.UncompressedSize > sequentialAsyncMaxBytes {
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
