// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const prefetchSmallFileMaxBytes = 1 << 20

var packPrefetchBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 64<<10)
		return &b
	},
}

// PackJob describes an archive creation task over one or more local files or directories.
type PackJob struct {
	OutputPath      string
	OutputWriter    io.Writer // Optional destination writer (e.g. os.Stdout when CLI passes "-o -")
	FormatID        string    // Optional override ("zip", "tar", "ar", "cpio", "rawstream")
	ArchivePrefix   string    // Optional path prefix inside archive
	CreateSFX       bool      // Prepend pure-Go POSIX self-extracting ZIP stub (.sfx/.sh/.run/.exe)
	SFXBanner       string    // Optional header banner printed when SFX executes
	Inputs          []string
	IncludePatterns []string
	ExcludePatterns []string
	WriteOpts       vfs.WriteOptions
	Comment         string
	Telemetry       *Telemetry
}

// PackResult summarizes the created archive artifact(s).
type PackResult struct {
	OutputFiles  []string
	EntriesCount int
	RawBytes     int64
}

type sourceFileItem struct {
	diskPath string
	hasMem   bool
	memData  []byte
	hdr      vfs.EntryHeader
}

// ExecutePack walks input paths, resolves the container/codec pipeline, and streams entries into the output archive.
// When the target writer implements vfs.BatchArchiveWriter (such as multi-core parallel ZIP compression),
// regular files are compressed concurrently across CPU cores.
func ExecutePack(ctx context.Context, job PackJob) (PackResult, error) {
	if len(job.Inputs) == 0 {
		return PackResult{}, fmt.Errorf("engine/pack: at least one input path is required")
	}

	excludeOut := ""
	if job.OutputWriter == nil && strings.TrimSpace(job.OutputPath) != "" {
		excludeOut = job.OutputPath
	}

	items, totalBytes, err := collectPackItemsFiltered(job.Inputs, excludeOut, job.ArchivePrefix)
	if err != nil {
		return PackResult{}, err
	}
	if len(job.IncludePatterns) > 0 || len(job.ExcludePatterns) > 0 {
		filtered := make([]sourceFileItem, 0, len(items))
		var keptBytes int64
		for _, it := range items {
			if MatchesPathFilters(it.hdr.Path, job.IncludePatterns, job.ExcludePatterns) {
				filtered = append(filtered, it)
				if it.hdr.UncompressedSize > 0 {
					keptBytes += it.hdr.UncompressedSize
				}
			}
		}
		items = filtered
		totalBytes = keptBytes
	}
	if job.Telemetry != nil {
		job.Telemetry.BeginTask(totalBytes, int64(len(items)))
		defer job.Telemetry.EndTask()
	}

	formatTarget, wOpts := normalizePackFormatAndCodec(job.OutputPath, job.FormatID, job.WriteOpts)
	defer clear(wOpts.Password)
	if wOpts.SizeHint <= 0 && totalBytes > 0 {
		wOpts.SizeHint = totalBytes
	}
	if job.CreateSFX {
		if wOpts.SplitBytes > 0 {
			return PackResult{}, fmt.Errorf("engine/pack: self-extracting (SFX) archives cannot be split across volumes")
		}
		if formatTarget != "zip" {
			formatTarget = "zip"
		}
	}

	var (
		rawOut     io.WriteCloser
		outputList []string
		splitW     *vfs.SplitVolumeWriter
	)
	removePartial := func() {
		if job.OutputWriter != nil {
			return
		}
		if splitW != nil {
			for _, vp := range splitW.CreatedVolumes() {
				_ = os.Remove(vp)
			}
			return
		}
		if strings.TrimSpace(job.OutputPath) != "" {
			_ = os.Remove(job.OutputPath)
		}
	}

	if job.OutputWriter != nil {
		rawOut = nopWriteCloser{Writer: job.OutputWriter}
		outputList = []string{"stdout"}
	} else {
		if err := os.MkdirAll(filepath.Dir(job.OutputPath), 0o755); err != nil {
			return PackResult{}, err
		}
		if wOpts.SplitBytes > 0 {
			sw, sErr := vfs.NewSplitVolumeWriter(job.OutputPath, wOpts.SplitBytes)
			if sErr != nil {
				return PackResult{}, sErr
			}
			splitW = sw
			rawOut = sw
		} else {
			f, fErr := os.OpenFile(job.OutputPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if fErr != nil {
				return PackResult{}, fErr
			}
			rawOut = newBufferedFileWriteCloser(f, 1<<20)
			outputList = []string{job.OutputPath}
		}
	}

	if job.CreateSFX {
		if _, sErr := io.WriteString(rawOut, buildPOSIXSFXStub(job.SFXBanner)); sErr != nil {
			_ = rawOut.Close()
			removePartial()
			return PackResult{}, sErr
		}
	}

	aw, err := vfs.DefaultRegistry.Create(ctx, formatTarget, rawOut, wOpts)
	if err != nil {
		_ = rawOut.Close()
		removePartial()
		return PackResult{}, err
	}
	if job.Comment != "" {
		_ = aw.SetComment(job.Comment)
	}

	var writtenRaw int64

	if bw, ok := aw.(vfs.BatchArchiveWriter); ok && len(items) >= 1 {
		batchCh := make(chan vfs.BatchItem, min(len(items), 128))
		go func() {
			defer close(batchCh)
			for _, it := range items {
				itemCopy := it
				var openFn func(context.Context) (io.ReadCloser, error)
				if itemCopy.hdr.Mode.IsRegular() {
					openFn = func(_ context.Context) (io.ReadCloser, error) {
						f, oErr := os.Open(itemCopy.diskPath)
						if oErr != nil {
							return nil, oErr
						}
						if st, sErr := f.Stat(); sErr == nil && !st.Mode().IsRegular() {
							_ = f.Close()
							return nil, fmt.Errorf("input %q changed file type before packing", itemCopy.diskPath)
						}
						return f, nil
					}
				}
				select {
				case <-ctx.Done():
					return
				case batchCh <- vfs.BatchItem{
					Header: itemCopy.hdr,
					Open:   openFn,
				}:
				}
			}
		}()

		bErr := bw.WriteBatch(ctx, batchCh, func(rawDelta, _ int64) {
			writtenRaw += rawDelta
			if job.Telemetry != nil {
				job.Telemetry.Add(rawDelta, 1)
			}
		})
		if bErr != nil {
			_ = aw.Close()
			_ = rawOut.Close()
			removePartial()
			return PackResult{}, bErr
		}
	} else {
		nWritten, sErr := writeSequentialPrefetched(ctx, aw, items, job.Telemetry, wOpts.Concurrency)
		writtenRaw += nWritten
		if sErr != nil {
			_ = aw.Close()
			_ = rawOut.Close()
			removePartial()
			return PackResult{}, sErr
		}
	}

	if err := aw.Close(); err != nil {
		_ = rawOut.Close()
		removePartial()
		return PackResult{}, err
	}
	if err := rawOut.Close(); err != nil {
		removePartial()
		return PackResult{}, err
	}
	if job.CreateSFX && job.OutputWriter == nil && strings.TrimSpace(job.OutputPath) != "" {
		_ = os.Chmod(job.OutputPath, 0o755)
	}
	if splitW != nil {
		outputList = splitW.CreatedVolumes()
	}

	return PackResult{
		OutputFiles:  outputList,
		EntriesCount: len(items),
		RawBytes:     writtenRaw,
	}, nil
}

func buildPOSIXSFXStub(banner string) string {
	cleanBanner := strings.ReplaceAll(strings.ReplaceAll(banner, "\r", " "), "\n", " ")
	var echoLine string
	if cleanBanner != "" {
		cleanBanner = strings.ReplaceAll(cleanBanner, "'", "")
		echoLine = fmt.Sprintf("printf '%%s\\n' '%s'\n", cleanBanner)
	}
	return "#!/bin/sh\nset -eu\n" + echoLine +
		"DEST=\"${1:-.}\"\nmkdir -p \"$DEST\"\n" +
		"if command -v packvector >/dev/null 2>&1; then\n  exec packvector x -o \"$DEST\" \"$0\"\n" +
		"elif command -v unzip >/dev/null 2>&1; then\n  exec unzip -q \"$0\" -d \"$DEST\"\n" +
		"elif command -v python3 >/dev/null 2>&1; then\n  exec python3 -c \"import sys,zipfile;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])\" \"$0\" \"$DEST\"\n" +
		"fi\necho \"packvector, unzip, or python3 required to extract $0\" >&2\nexit 1\n"
}

type bufferedFileWriteCloser struct {
	bw *bufio.Writer
	f  io.Closer
}

func newBufferedFileWriteCloser(w io.WriteCloser, size int) io.WriteCloser {
	return &bufferedFileWriteCloser{
		bw: bufio.NewWriterSize(w, size),
		f:  w,
	}
}

func (b *bufferedFileWriteCloser) Write(p []byte) (int, error) {
	return b.bw.Write(p)
}

func (b *bufferedFileWriteCloser) Close() error {
	err1 := b.bw.Flush()
	err2 := b.f.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

type prefetchedSourceSlot struct {
	item     sourceFileItem
	inMemory bool
	bufPtr   *[]byte
	data     []byte
	err      error
}

// writeSequentialPrefetched overlaps multi-core disk file open/read across GOMAXPROCS workers
// while feeding ArchiveWriter (e.g. .tar.zst, .tar.gz, .tar) in deterministic entry order!
func writeSequentialPrefetched(
	ctx context.Context,
	aw vfs.ArchiveWriter,
	items []sourceFileItem,
	tel *Telemetry,
	concurrency int,
) (int64, error) {
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	window := max(workers*4, 8)
	type readTask struct {
		item  sourceFileItem
		resCh chan prefetchedSourceSlot
	}
	taskCh := make(chan readTask, window)
	ordered := make(chan (<-chan prefetchedSourceSlot), window)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		defer close(taskCh)
		defer close(ordered)
		for _, it := range items {
			resCh := make(chan prefetchedSourceSlot, 1)
			select {
			case <-runCtx.Done():
				return
			case ordered <- resCh:
			}
			select {
			case <-runCtx.Done():
				return
			case taskCh <- readTask{item: it, resCh: resCh}:
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for task := range taskCh {
				if runCtx.Err() != nil {
					return
				}
				it := task.item
				if !it.hdr.Mode.IsRegular() || it.hdr.UncompressedSize < 0 || it.hdr.UncompressedSize > prefetchSmallFileMaxBytes {
					task.resCh <- prefetchedSourceSlot{item: it}
					continue
				}
				sz := int(it.hdr.UncompressedSize)
				if sz == 0 {
					task.resCh <- prefetchedSourceSlot{item: it, inMemory: true}
					continue
				}
				f, err := os.Open(it.diskPath)
				if err != nil {
					task.resCh <- prefetchedSourceSlot{item: it, err: err}
					continue
				}
				if st, sErr := f.Stat(); sErr == nil {
					if !st.Mode().IsRegular() {
						_ = f.Close()
						task.resCh <- prefetchedSourceSlot{item: it, err: fmt.Errorf("input %q is no longer a regular file", it.diskPath)}
						continue
					}
					it.hdr.ModTime = st.ModTime()
					if st.Size() > prefetchSmallFileMaxBytes {
						it.hdr.UncompressedSize = st.Size()
						_ = f.Close()
						task.resCh <- prefetchedSourceSlot{item: it}
						continue
					}
					sz = int(st.Size())
				}
				if sz == 0 {
					_ = f.Close()
					it.hdr.UncompressedSize = 0
					task.resCh <- prefetchedSourceSlot{item: it, inMemory: true}
					continue
				}
				bufPtr := packPrefetchBufPool.Get().(*[]byte)
				buf := *bufPtr
				if cap(buf) < sz {
					buf = make([]byte, sz)
				} else {
					buf = buf[:sz]
				}
				n, rErr := io.ReadFull(f, buf)
				_ = f.Close()
				if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
					*bufPtr = buf[:0]
					packPrefetchBufPool.Put(bufPtr)
					task.resCh <- prefetchedSourceSlot{item: it, err: rErr}
					continue
				}
				*bufPtr = buf[:n]
				it.hdr.UncompressedSize = int64(n)
				task.resCh <- prefetchedSourceSlot{
					item:     it,
					inMemory: true,
					bufPtr:   bufPtr,
					data:     buf[:n],
				}
			}
		}()
	}

	largeBuf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(largeBuf)

	var writtenRaw int64
	var commitErr error

	for resCh := range ordered {
		var slot prefetchedSourceSlot
		select {
		case <-runCtx.Done():
			commitErr = runCtx.Err()
		case slot = <-resCh:
		}
		recycle := func() {
			if slot.bufPtr != nil && cap(*slot.bufPtr) <= prefetchSmallFileMaxBytes {
				*slot.bufPtr = (*slot.bufPtr)[:0]
				packPrefetchBufPool.Put(slot.bufPtr)
			}
		}
		if commitErr != nil {
			recycle()
			break
		}
		if slot.err != nil {
			recycle()
			commitErr = slot.err
			cancel()
			break
		}

		ew, cErr := aw.CreateEntry(runCtx, slot.item.hdr)
		if cErr != nil {
			recycle()
			commitErr = cErr
			cancel()
			break
		}

		if slot.inMemory {
			if len(slot.data) > 0 {
				n, wErr := ew.Write(slot.data)
				writtenRaw += int64(n)
				if tel != nil {
					tel.Add(int64(n), 0)
				}
				if wErr != nil {
					_ = ew.Close()
					recycle()
					commitErr = wErr
					cancel()
					break
				}
			}
			recycle()
		} else if slot.item.hdr.Mode.IsRegular() {
			sf, oErr := os.Open(slot.item.diskPath)
			if oErr != nil {
				_ = ew.Close()
				commitErr = oErr
				cancel()
				break
			}
			n, cpErr := io.CopyBuffer(&telemetryWriter{dst: ew, tel: tel}, sf, largeBuf)
			_ = sf.Close()
			writtenRaw += n
			if cpErr != nil {
				_ = ew.Close()
				commitErr = cpErr
				cancel()
				break
			}
		}

		if err := ew.Close(); err != nil {
			commitErr = err
			cancel()
			break
		}
		if tel != nil {
			tel.Add(0, 1)
		}
	}

	cancel()
	wg.Wait()
	return writtenRaw, commitErr
}

type telemetryWriter struct {
	dst io.Writer
	tel *Telemetry
}

func (tw *telemetryWriter) Write(p []byte) (int, error) {
	n, err := tw.dst.Write(p)
	if n > 0 && tw.tel != nil {
		tw.tel.Add(int64(n), 0)
	}
	return n, err
}

func normalizePackFormatAndCodec(outputPath, explicitFormat string, opts vfs.WriteOptions) (string, vfs.WriteOptions) {
	out := opts
	out.Password = append([]byte(nil), opts.Password...)
	lower := strings.ToLower(outputPath)

	inferTable := []struct {
		suffix   string
		formatID string
		codecID  string
	}{
		{".tar.zst", "tar", "zstd"},
		{".tzst", "tar", "zstd"},
		{".tar.gz", "tar", "gzip"},
		{".tgz", "tar", "gzip"},
		{".tar.xz", "tar", "xz"},
		{".txz", "tar", "xz"},
		{".tar.bz2", "tar", "bzip2"},
		{".tbz2", "tar", "bzip2"},
		{".tar.lz4", "tar", "lz4"},
		{".tar.br", "tar", "brotli"},
		{".tar.s2", "tar", "s2"},
		{".tar", "tar", ""},
		{".cpio.zst", "cpio", "zstd"},
		{".cpio.gz", "cpio", "gzip"},
		{".cpio.xz", "cpio", "xz"},
		{".cpio", "cpio", ""},
		{".zip", "zip", out.CodecID},
		{".sfx", "zip", out.CodecID},
		{".ar", "ar", ""},
	}
	if explicitFormat != "" {
		return explicitFormat, out
	}
	for _, row := range inferTable {
		if strings.HasSuffix(lower, row.suffix) {
			if out.CodecID == "" {
				out.CodecID = row.codecID
			}
			return row.formatID, out
		}
	}
	if sc, ok := codec.DefaultRegistry.Detect(nil, outputPath, true); ok {
		if out.CodecID == "" {
			out.CodecID = sc.ID()
		}
		return "rawstream", out
	}
	return outputPath, out
}

func collectPackItems(inputs []string) ([]sourceFileItem, int64, error) {
	return collectPackItemsFiltered(inputs, "", "")
}

func collectPackItemsWithPrefix(inputs []string, archivePrefix string) ([]sourceFileItem, int64, error) {
	return collectPackItemsFiltered(inputs, "", archivePrefix)
}

func canonicalExcludePath(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if realP, rErr := filepath.EvalSymlinks(abs); rErr == nil {
		return realP
	}
	if parentReal, pErr := filepath.EvalSymlinks(filepath.Dir(abs)); pErr == nil {
		return filepath.Join(parentReal, filepath.Base(abs))
	}
	return abs
}

func collectPackItemsFiltered(inputs []string, excludeOutPath, archivePrefix string) ([]sourceFileItem, int64, error) {
	cleanPrefix := strings.Trim(strings.ReplaceAll(archivePrefix, "\\", "/"), "/")
	if cleanPrefix == ".." || strings.Contains(cleanPrefix, "/..") || strings.HasPrefix(cleanPrefix, "../") {
		return nil, 0, fmt.Errorf("engine/pack: invalid archive prefix %q", archivePrefix)
	}
	absExclude := canonicalExcludePath(excludeOutPath)

	var (
		items      []sourceFileItem
		totalBytes int64
		seenRel    = make(map[string]bool)
	)
	for _, rawInput := range inputs {
		cleanIn := filepath.Clean(rawInput)
		if absExclude != "" && canonicalExcludePath(cleanIn) == absExclude {
			return nil, 0, fmt.Errorf("engine/pack: output path %q cannot be included as an input", excludeOutPath)
		}
		baseParent := filepath.Dir(cleanIn)
		if cleanIn == "." {
			baseParent = "."
		}
		err := filepath.WalkDir(cleanIn, func(curPath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if absExclude != "" && canonicalExcludePath(curPath) == absExclude {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(baseParent, curPath)
			if err != nil {
				return err
			}
			slashRel := filepath.ToSlash(rel)
			if slashRel == "." || slashRel == "" {
				return nil
			}
			slashRel = strings.TrimLeft(slashRel, "/")
			if slashRel == "" || slashRel == ".." || strings.HasPrefix(slashRel, "../") || strings.Contains(slashRel, "/../") {
				return fmt.Errorf("engine/pack: unsafe relative input path %q", rel)
			}
			if cleanPrefix != "" {
				slashRel = cleanPrefix + "/" + slashRel
			}
			if seenRel[slashRel] {
				return nil
			}
			seenRel[slashRel] = true
			hdr := vfs.EntryHeader{
				Path:    slashRel,
				ModTime: info.ModTime(),
				Mode:    info.Mode(),
				UID:     0,
				GID:     0,
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				target, lErr := os.Readlink(curPath)
				if lErr != nil {
					return lErr
				}
				hdr.LinkTarget = filepath.ToSlash(target)
			} else if info.Mode().IsRegular() {
				hdr.UncompressedSize = info.Size()
				hdr.Xattrs = security.ReadSafeUserXattrs(curPath)
				totalBytes += info.Size()
			} else if !info.IsDir() {
				return nil
			}
			items = append(items, sourceFileItem{
				diskPath: curPath,
				hdr:      hdr,
			})
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	return items, totalBytes, nil
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }
