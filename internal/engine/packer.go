// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// PackJob describes an archive creation task over one or more local files or directories.
type PackJob struct {
	OutputPath string
	FormatID   string // Optional override ("zip", "tar", "ar", "cpio", "rawstream")
	Inputs     []string
	WriteOpts  vfs.WriteOptions
	Comment    string
	Telemetry  *Telemetry
}

// PackResult summarizes the created archive artifact(s).
type PackResult struct {
	OutputFiles  []string
	EntriesCount int
	RawBytes     int64
}

type sourceFileItem struct {
	diskPath string
	hdr      vfs.EntryHeader
}

// ExecutePack walks input paths, resolves the container/codec pipeline, and streams entries into the output archive.
// When the target writer implements vfs.BatchArchiveWriter (such as multi-core parallel ZIP compression),
// regular files are compressed concurrently across CPU cores.
func ExecutePack(ctx context.Context, job PackJob) (PackResult, error) {
	if len(job.Inputs) == 0 {
		return PackResult{}, fmt.Errorf("engine/pack: at least one input path is required")
	}

	items, totalBytes, err := collectPackItems(job.Inputs)
	if err != nil {
		return PackResult{}, err
	}
	if job.Telemetry != nil {
		job.Telemetry.BeginTask(totalBytes, int64(len(items)))
		defer job.Telemetry.EndTask()
	}

	formatTarget, wOpts := normalizePackFormatAndCodec(job.OutputPath, job.FormatID, job.WriteOpts)
	defer clear(wOpts.Password)

	if err := os.MkdirAll(filepath.Dir(job.OutputPath), 0o755); err != nil {
		return PackResult{}, err
	}

	var (
		rawOut     io.WriteCloser
		outputList []string
		splitW     *vfs.SplitVolumeWriter
	)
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
		rawOut = f
		outputList = []string{job.OutputPath}
	}

	aw, err := vfs.DefaultRegistry.Create(ctx, formatTarget, rawOut, wOpts)
	if err != nil {
		_ = rawOut.Close()
		return PackResult{}, err
	}
	if job.Comment != "" {
		_ = aw.SetComment(job.Comment)
	}

	var writtenRaw int64

	if bw, ok := aw.(vfs.BatchArchiveWriter); ok && wOpts.Encryption == vfs.EncryptNone && len(items) > 1 {
		batchCh := make(chan vfs.BatchItem, min(len(items), 128))
		go func() {
			defer close(batchCh)
			for _, it := range items {
				itemCopy := it
				var openFn func(context.Context) (io.ReadCloser, error)
				if itemCopy.hdr.Mode.IsRegular() {
					openFn = func(_ context.Context) (io.ReadCloser, error) {
						return os.Open(itemCopy.diskPath)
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
			return PackResult{}, bErr
		}
	} else {
		buf := vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(buf)

		for _, item := range items {
			if err := ctx.Err(); err != nil {
				_ = aw.Close()
				_ = rawOut.Close()
				return PackResult{}, err
			}
			ew, cErr := aw.CreateEntry(ctx, item.hdr)
			if cErr != nil {
				_ = aw.Close()
				_ = rawOut.Close()
				return PackResult{}, cErr
			}
			if item.hdr.Mode.IsRegular() {
				sf, oErr := os.Open(item.diskPath)
				if oErr != nil {
					_ = ew.Close()
					_ = aw.Close()
					_ = rawOut.Close()
					return PackResult{}, oErr
				}
				n, cpErr := io.CopyBuffer(&telemetryWriter{
					dst: ew,
					tel: job.Telemetry,
				}, sf, buf)
				_ = sf.Close()
				writtenRaw += n
				if cpErr != nil {
					_ = ew.Close()
					_ = aw.Close()
					_ = rawOut.Close()
					return PackResult{}, cpErr
				}
			}
			if err := ew.Close(); err != nil {
				_ = aw.Close()
				_ = rawOut.Close()
				return PackResult{}, err
			}
			if job.Telemetry != nil {
				job.Telemetry.Add(0, 1)
			}
		}
	}

	if err := aw.Close(); err != nil {
		_ = rawOut.Close()
		return PackResult{}, err
	}
	if err := rawOut.Close(); err != nil {
		return PackResult{}, err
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
	return outputPath, out
}

func collectPackItems(inputs []string) ([]sourceFileItem, int64, error) {
	return collectPackItemsWithPrefix(inputs, "")
}

func collectPackItemsWithPrefix(inputs []string, archivePrefix string) ([]sourceFileItem, int64, error) {
	cleanPrefix := strings.Trim(strings.ReplaceAll(archivePrefix, "\\", "/"), "/")
	var (
		items      []sourceFileItem
		totalBytes int64
		seenRel    = make(map[string]bool)
	)
	for _, rawInput := range inputs {
		cleanIn := filepath.Clean(rawInput)
		baseParent := filepath.Dir(cleanIn)
		err := filepath.WalkDir(cleanIn, func(curPath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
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
