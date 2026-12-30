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
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const prefetchSmallFileMaxBytes = 1 << 20

var packPrefetchBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 512<<10)
		return &b
	},
}

var bufioWriter1MPool = sync.Pool{
	New: func() any {
		return bufio.NewWriterSize(io.Discard, 1<<20)
	},
}

// PackJob describes an archive creation task over one or more local files or directories.
type PackJob struct {
	OutputPath          string
	OutputWriter        io.Writer // Optional destination writer (e.g. os.Stdout when CLI passes "-o -")
	FormatID            string    // Optional override ("zip", "tar", "ar", "cpio", "rawstream")
	ArchivePrefix       string    // Optional path prefix inside archive
	CreateSFX           bool      // Prepend self-extracting ZIP or 7z stub (.sfx/.sh/.run/.exe)
	SFXTarget           string    // "auto", "posix", or "windows" (PE32+ .exe)
	SFXBanner           string    // Optional header banner printed when SFX executes
	FlattenPaths        bool      // Store entries without source directory hierarchy
	DereferenceSymlinks bool      // Follow symlinks and archive target bytes instead of storing symlink entries
	TestAfterPack       bool      // Re-open and verify archive stream/CRC integrity after writing
	DeleteSources       bool      // Delete packed inputs on disk ONLY after clean verification succeeds
	Inputs              []string
	IncludePatterns     []string
	ExcludePatterns     []string
	WriteOpts           vfs.WriteOptions
	Comment             string
	Telemetry           *Telemetry
}

// PackResult summarizes the created archive artifact(s).
type PackResult struct {
	OutputFiles    []string
	EntriesCount   int
	RawBytes       int64
	Verified       bool
	SourcesDeleted int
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
	if job.DeleteSources && (job.OutputWriter != nil || strings.TrimSpace(job.OutputPath) == "") {
		return PackResult{}, fmt.Errorf("engine/pack: cannot delete source files when writing to a non-file stream")
	}

	excludeOut := ""
	if job.OutputWriter == nil && strings.TrimSpace(job.OutputPath) != "" {
		excludeOut = job.OutputPath
	}

	items, totalBytes, err := collectPackItemsWithOpts(job.Inputs, collectPackOpts{
		excludeOutPath:      excludeOut,
		archivePrefix:       job.ArchivePrefix,
		flattenPaths:        job.FlattenPaths,
		dereferenceSymlinks: job.DereferenceSymlinks,
	})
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
		if formatTarget != "zip" && formatTarget != "7z" {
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
			if formatTarget == "zip" && !job.CreateSFX {
				rawOut = f
			} else {
				rawOut = newBufferedFileWriteCloser(f, 1<<20)
			}
			outputList = []string{job.OutputPath}
		}
	}

	if job.CreateSFX {
		stub := BuildSFXStubForFormat(formatTarget, job.SFXTarget, job.OutputPath, job.SFXBanner)
		if _, sErr := rawOut.Write(stub); sErr != nil {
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

	var writtenRaw atomic.Int64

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
			writtenRaw.Add(rawDelta)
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
		writtenRaw.Add(nWritten)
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

	verified := false
	sourcesDeleted := 0
	if (job.TestAfterPack || job.DeleteSources) && job.OutputWriter == nil && len(outputList) > 0 {
		if vErr := verifyPackedArchiveFile(ctx, outputList[0], wOpts.Password); vErr != nil {
			removePartial()
			return PackResult{}, vErr
		}
		verified = true
		if job.DeleteSources {
			sourcesDeleted = safeDeletePackedInputs(job.Inputs, outputList)
		}
	}

	return PackResult{
		OutputFiles:    outputList,
		EntriesCount:   len(items),
		RawBytes:       writtenRaw.Load(),
		Verified:       verified,
		SourcesDeleted: sourcesDeleted,
	}, nil
}

type bufferedFileWriteCloser struct {
	bw     *bufio.Writer
	f      io.WriteCloser
	pooled bool
}

func newBufferedFileWriteCloser(w io.WriteCloser, size int) io.WriteCloser {
	if size == 1<<20 {
		bw := bufioWriter1MPool.Get().(*bufio.Writer)
		bw.Reset(w)
		return &bufferedFileWriteCloser{
			bw:     bw,
			f:      w,
			pooled: true,
		}
	}
	return &bufferedFileWriteCloser{
		bw: bufio.NewWriterSize(w, size),
		f:  w,
	}
}

func newPooledBufferedWriter(w io.WriteCloser) *bufferedFileWriteCloser {
	bw := bufioWriter1MPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return &bufferedFileWriteCloser{
		bw:     bw,
		f:      w,
		pooled: true,
	}
}

func (b *bufferedFileWriteCloser) Write(p []byte) (int, error) {
	return b.bw.Write(p)
}

func (b *bufferedFileWriteCloser) Seek(offset int64, whence int) (int64, error) {
	sk, ok := b.f.(io.Seeker)
	if !ok {
		return 0, fmt.Errorf("underlying writer is not seekable")
	}
	if err := b.bw.Flush(); err != nil {
		return 0, err
	}
	return sk.Seek(offset, whence)
}

func (b *bufferedFileWriteCloser) recycle() {
	if b.bw != nil {
		b.bw.Reset(io.Discard)
		if b.pooled {
			bufioWriter1MPool.Put(b.bw)
		}
		b.bw = nil
	}
}

func (b *bufferedFileWriteCloser) flushOnly() error {
	if b.bw == nil {
		return nil
	}
	err := b.bw.Flush()
	b.recycle()
	return err
}

func (b *bufferedFileWriteCloser) discard() {
	b.recycle()
}

func (b *bufferedFileWriteCloser) Close() error {
	err1 := b.bw.Flush()
	b.recycle()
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
					buf = make([]byte, sz, prefetchSmallFileMaxBytes)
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
			n, cpErr := copyDirectWithTelemetry(ew, sf, largeBuf, tel)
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

func copyDirectWithTelemetry(dst io.Writer, src io.Reader, buf []byte, tel *Telemetry) (int64, error) {
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			for off := 0; off < n; {
				nw, wErr := dst.Write(buf[off:n])
				if nw > 0 {
					off += nw
					total += int64(nw)
					if tel != nil {
						tel.Add(int64(nw), 0)
					}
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
		{".tar.lzma", "tar", "lzma"},
		{".tar.lz", "tar", "lzip"},
		{".tlz", "tar", "lzma"},
		{".tar.z", "tar", "compress"},
		{".taz", "tar", "compress"},
		{".tar", "tar", ""},
		{".cpio.zst", "cpio", "zstd"},
		{".cpio.gz", "cpio", "gzip"},
		{".cpio.xz", "cpio", "xz"},
		{".cpio.bz2", "cpio", "bzip2"},
		{".cpio.lz4", "cpio", "lz4"},
		{".cpio.br", "cpio", "brotli"},
		{".cpio.lzma", "cpio", "lzma"},
		{".cpio.lz", "cpio", "lzip"},
		{".cpio.s2", "cpio", "s2"},
		{".cpio.z", "cpio", "compress"},
		{".cpio", "cpio", ""},
		{".7z.sh", "7z", out.CodecID},
		{".7z.exe", "7z", out.CodecID},
		{".7z.sfx", "7z", out.CodecID},
		{".7z.run", "7z", out.CodecID},
		{".zip.sh", "zip", out.CodecID},
		{".zip.exe", "zip", out.CodecID},
		{".zip.sfx", "zip", out.CodecID},
		{".zip", "zip", out.CodecID},
		{".7z", "7z", out.CodecID},
		{".wim", "wim", out.CodecID},
		{".iso", "iso", ""},
		{".udf", "udf", ""},
		{".cab", "cab", out.CodecID},
		{".sfx", "zip", out.CodecID},
		{".ar", "ar", ""},
		{".xar", "xar", out.CodecID},
		{".deb", "deb", out.CodecID},
		{".ipk", "deb", out.CodecID},
		{".lzh", "lzh", out.CodecID},
		{".lha", "lzh", out.CodecID},
		{".pma", "lzh", out.CodecID},
		{".arj", "arj", out.CodecID},
		{".cfb", "cfb", ""},
		{".ole", "cfb", ""},
		{".msi", "cfb", ""},
		{".squashfs", "squashfs", out.CodecID},
		{".sqfs", "squashfs", out.CodecID},
		{".sfs", "squashfs", out.CodecID},
		{".snap", "squashfs", out.CodecID},
		{".erofs", "erofs", ""},
		{".ext4", "ext4", ""},
		{".ext3", "ext4", ""},
		{".ext2", "ext4", ""},
		{".fat", "fat", ""},
		{".vfat", "fat", ""},
		{".ima", "fat", ""},
		{".exfat", "exfat", ""},
		{".hfsplus", "hfsplus", ""},
		{".hfsx", "hfsplus", ""},
		{".hfs", "hfsplus", ""},
		{".rpm", "rpm", out.CodecID},
		{".ntfs", "ntfs", ""},
	}
	if explicitFormat != "" {
		norm := strings.ToLower(strings.TrimSpace(explicitFormat))
		switch norm {
		case "sevenz", "7zip":
			return "7z", out
		case "sqfs", "sfs":
			return "squashfs", out
		case "vfat", "ima":
			return "fat", out
		case "hfs", "hfsx":
			return "hfsplus", out
		case "lha", "pma":
			return "lzh", out
		case "ole":
			return "cfb", out
		case "ipk":
			return "deb", out
		case "compress", "lzw", "z":
			if out.CodecID == "" {
				out.CodecID = "compress"
			}
			return "rawstream", out
		default:
			return norm, out
		}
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

type collectPackOpts struct {
	excludeOutPath      string
	archivePrefix       string
	flattenPaths        bool
	dereferenceSymlinks bool
}

func collectPackItemsFiltered(inputs []string, excludeOutPath, archivePrefix string) ([]sourceFileItem, int64, error) {
	return collectPackItemsWithOpts(inputs, collectPackOpts{
		excludeOutPath: excludeOutPath,
		archivePrefix:  archivePrefix,
	})
}

func collectPackItemsWithOpts(inputs []string, opts collectPackOpts) ([]sourceFileItem, int64, error) {
	cleanPrefix := strings.Trim(strings.ReplaceAll(opts.archivePrefix, "\\", "/"), "/")
	if cleanPrefix == ".." || strings.Contains(cleanPrefix, "/..") || strings.HasPrefix(cleanPrefix, "../") {
		return nil, 0, fmt.Errorf("engine/pack: invalid archive prefix %q", opts.archivePrefix)
	}
	absExclude := canonicalExcludePath(opts.excludeOutPath)

	var (
		items      []sourceFileItem
		totalBytes int64
		seenRel    = make(map[string]bool)
		seenFlat   = make(map[string]string)
	)
	for _, rawInput := range inputs {
		cleanIn := filepath.Clean(rawInput)
		if absExclude != "" && canonicalExcludePath(cleanIn) == absExclude {
			return nil, 0, fmt.Errorf("engine/pack: output path %q cannot be included as an input", opts.excludeOutPath)
		}
		rootRel := filepath.Base(cleanIn)
		if cleanIn == "." {
			rootRel = "."
		}
		ancestors := make(map[string]bool)
		if err := walkPackInputTree(cleanIn, rootRel, cleanPrefix, absExclude, opts, ancestors, seenRel, seenFlat, &items, &totalBytes); err != nil {
			return nil, 0, err
		}
	}
	return items, totalBytes, nil
}

func walkPackInputTree(
	curPath string,
	relPath string,
	cleanPrefix string,
	absExclude string,
	opts collectPackOpts,
	ancestors map[string]bool,
	seenRel map[string]bool,
	seenFlat map[string]string,
	items *[]sourceFileItem,
	totalBytes *int64,
) error {
	if absExclude != "" && canonicalExcludePath(curPath) == absExclude {
		return nil
	}

	info, err := os.Lstat(curPath)
	if err != nil {
		return err
	}
	isSymlink := info.Mode()&fs.ModeSymlink != 0
	if isSymlink && opts.dereferenceSymlinks {
		resolvedInfo, sErr := os.Stat(curPath)
		if sErr != nil {
			return sErr
		}
		info = resolvedInfo
		isSymlink = false
	}

	if info.IsDir() {
		canonDir := canonicalExcludePath(curPath)
		if ancestors[canonDir] {
			return nil
		}
		ancestors[canonDir] = true
		defer delete(ancestors, canonDir)
	}

	slashRel := filepath.ToSlash(relPath)
	if slashRel != "." && slashRel != "" {
		slashRel = strings.TrimLeft(slashRel, "/")
		if slashRel == ".." || strings.HasPrefix(slashRel, "../") || strings.Contains(slashRel, "/../") {
			return fmt.Errorf("engine/pack: unsafe relative input path %q", relPath)
		}
		if opts.flattenPaths {
			if info.IsDir() {
				goto descendOnly
			}
			slashRel = path.Base(slashRel)
		}
		if cleanPrefix != "" {
			slashRel = cleanPrefix + "/" + slashRel
		}
		if opts.flattenPaths {
			if prevSrc, dup := seenFlat[slashRel]; dup && prevSrc != curPath {
				return fmt.Errorf("engine/pack: flattened filename collision for %q (%s vs %s)", slashRel, prevSrc, curPath)
			}
			seenFlat[slashRel] = curPath
		}
		if !seenRel[slashRel] {
			seenRel[slashRel] = true
			hdr := vfs.EntryHeader{
				Path:    slashRel,
				ModTime: info.ModTime(),
				Mode:    info.Mode(),
				UID:     0,
				GID:     0,
			}
			if isSymlink {
				target, lErr := os.Readlink(curPath)
				if lErr != nil {
					return lErr
				}
				hdr.LinkTarget = filepath.ToSlash(target)
				*items = append(*items, sourceFileItem{diskPath: curPath, hdr: hdr})
			} else if info.Mode().IsRegular() {
				hdr.UncompressedSize = info.Size()
				hdr.Xattrs = security.ReadSafeUserXattrs(curPath)
				*totalBytes += info.Size()
				*items = append(*items, sourceFileItem{diskPath: curPath, hdr: hdr})
			} else if info.IsDir() {
				*items = append(*items, sourceFileItem{diskPath: curPath, hdr: hdr})
			}
		}
	}

descendOnly:
	if !info.IsDir() {
		return nil
	}
	dirEntries, rErr := os.ReadDir(curPath)
	if rErr != nil {
		return rErr
	}
	for _, de := range dirEntries {
		childPath := filepath.Join(curPath, de.Name())
		childRel := de.Name()
		if relPath != "." && relPath != "" {
			childRel = relPath + "/" + de.Name()
		}
		if wErr := walkPackInputTree(childPath, childRel, cleanPrefix, absExclude, opts, ancestors, seenRel, seenFlat, items, totalBytes); wErr != nil {
			return wErr
		}
	}
	return nil
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }
