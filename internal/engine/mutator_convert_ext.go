// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func validateAndPrepareConvertSFX(job ConvertArchiveJob, formatTarget string, wOpts vfs.WriteOptions) ([]byte, error) {
	if !job.CreateSFX {
		return nil, nil
	}
	if wOpts.SplitBytes > 0 {
		return nil, fmt.Errorf("engine/convert: self-extracting (SFX) archives cannot be split across volumes")
	}
	if formatTarget != "zip" && formatTarget != "7z" {
		return nil, fmt.Errorf("engine/convert: self-extracting (SFX) archives only support zip or 7z formats (got %q)", formatTarget)
	}
	return BuildSFXStubForFormat(formatTarget, job.SFXTarget, job.OutputPath, job.SFXBanner), nil
}

func finishConvertOutput(
	ctx context.Context,
	job ConvertArchiveJob,
	outputList []string,
	entriesCount int,
	rawBytes int64,
	removePartial func(),
) (PackResult, error) {
	if job.CreateSFX && strings.TrimSpace(job.OutputPath) != "" {
		_ = os.Chmod(job.OutputPath, 0o755)
	}
	if job.CreateRecovery && !job.InPlace && len(outputList) > 0 {
		if len(outputList) == 1 {
			recPath := outputList[0] + ".pvrec"
			if _, rErr := recovery.Create(ctx, outputList[0], recPath, recovery.CreateOptions{
				RedundancyPercent: 10,
			}); rErr != nil {
				removePartial()
				_ = os.Remove(recPath)
				return PackResult{}, fmt.Errorf("engine/convert: recovery record: %w", rErr)
			}
		} else {
			if _, rErr := recovery.CreateVolumeSet(ctx, outputList, filepath.Dir(outputList[0]), recovery.VolumeOptions{
				RedundancyPercent: 10,
			}); rErr != nil {
				removePartial()
				return PackResult{}, fmt.Errorf("engine/convert: volume recovery: %w", rErr)
			}
		}
	}
	return PackResult{
		OutputFiles:  outputList,
		EntriesCount: entriesCount,
		RawBytes:     rawBytes,
	}, nil
}

func (s *Session) convertActiveToFile(
	ctx context.Context,
	job ConvertArchiveJob,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (PackResult, error) {
	if strings.TrimSpace(job.OutputPath) == "" {
		return PackResult{}, fmt.Errorf("output archive path is required")
	}

	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return PackResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	diskPath := cur.DiskPath
	layerDepth := len(s.layers)
	entries := slices.Clone(cur.Entries)
	origComment := reader.Comment()
	totalBytes := cur.Audit.TotalUncompressed
	s.mu.RUnlock()

	if pwd != nil && layerDepth == 1 && diskPath != "" {
		hasEncrypted := false
		for i := range entries {
			if entries[i].Flags&vfs.EntryFlagEncrypted != 0 {
				hasEncrypted = true
				break
			}
		}
		if hasEncrypted {
			if src, sErr := vfs.OpenLocalArchiveSource(diskPath); sErr == nil {
				var volOpener vfs.VolumeOpener
				if src.VolumeCount <= 1 {
					volOpener = vfs.OSVolumeOpener{Dir: filepath.Dir(diskPath)}
				}
				reAr, oErr := vfs.DefaultRegistry.Open(ctx, src.Reader, vfs.OpenOptions{
					Name:     src.LogicalName,
					Size:     src.TotalSize,
					Password: pwd,
					Volumes:  volOpener,
				})
				if oErr == nil {
					defer reAr.Close()
					defer src.Close()
					reader = reAr
					entries = slices.Clone(reAr.Entries())
				} else {
					_ = src.Close()
				}
			}
		}
	}

	comment := job.Comment
	if comment == "" {
		comment = origComment
	}

	formatTarget, wOpts := normalizePackFormatAndCodec(job.OutputPath, job.FormatID, job.WriteOpts)
	defer clear(wOpts.Password)
	if wOpts.SizeHint <= 0 && totalBytes > 0 {
		wOpts.SizeHint = totalBytes
	}

	sfxStub, sErr := validateAndPrepareConvertSFX(job, formatTarget, wOpts)
	if sErr != nil {
		return PackResult{}, sErr
	}

	if err := os.MkdirAll(filepath.Dir(job.OutputPath), 0o755); err != nil {
		return PackResult{}, err
	}

	s.telemetry.BeginTask(max(totalBytes, 1), int64(len(entries)))
	defer s.telemetry.EndTask()

	var (
		rawOut     io.WriteCloser
		outputList []string
		splitW     *vfs.SplitVolumeWriter
	)
	removePartial := func() {
		if splitW != nil {
			for _, vp := range splitW.CreatedVolumes() {
				_ = os.Remove(vp)
			}
			return
		}
		_ = os.Remove(job.OutputPath)
	}
	if wOpts.SplitBytes > 0 {
		sw, err := vfs.NewSplitVolumeWriter(job.OutputPath, wOpts.SplitBytes)
		if err != nil {
			return PackResult{}, err
		}
		splitW = sw
		rawOut = sw
	} else {
		f, err := os.OpenFile(job.OutputPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return PackResult{}, err
		}
		if formatTarget == "zip" && !job.CreateSFX {
			rawOut = f
		} else {
			rawOut = newBufferedFileWriteCloser(f, 1<<20)
		}
		outputList = []string{job.OutputPath}
	}

	if len(sfxStub) > 0 {
		if _, wErr := rawOut.Write(sfxStub); wErr != nil {
			_ = rawOut.Close()
			removePartial()
			return PackResult{}, wErr
		}
	}

	aw, err := vfs.DefaultRegistry.Create(ctx, formatTarget, rawOut, wOpts)
	if err != nil {
		_ = rawOut.Close()
		removePartial()
		return PackResult{}, err
	}
	if comment != "" {
		_ = aw.SetComment(comment)
	}

	allIDs := make([]vfs.EntryID, len(entries))
	hdrByID := make(map[vfs.EntryID]vfs.EntryHeader, len(entries))
	for i := range entries {
		allIDs[i] = entries[i].ID
		hdrByID[entries[i].ID] = entryToHeader(&entries[i])
	}

	sink := &streamRewriteSink{
		aw:         aw,
		hdrByID:    hdrByID,
		archName:   filepath.Base(job.OutputPath),
		totalBytes: max(totalBytes, 1),
		totalItems: len(entries),
		tel:        s.telemetry,
		onProg:     onProg,
	}
	defer sink.close()

	if bw, ok := aw.(vfs.BatchArchiveWriter); ok && reader.Caps().Topology == vfs.TopologyRandomAccess {
		batchCh := make(chan vfs.BatchItem, min(len(entries), 128))
		go func() {
			defer close(batchCh)
			for i := range entries {
				eCopy := entries[i]
				hdr := hdrByID[eCopy.ID]
				var openFn func(context.Context) (io.ReadCloser, error)
				if eCopy.Mode.IsRegular() {
					openFn = func(c context.Context) (io.ReadCloser, error) {
						return reader.OpenEntry(c, eCopy.ID)
					}
				}
				select {
				case <-ctx.Done():
					return
				case batchCh <- vfs.BatchItem{Header: hdr, Open: openFn}:
				}
			}
		}()
		var writtenRaw atomic.Int64
		if err := bw.WriteBatch(ctx, batchCh, func(rawDelta, _ int64) {
			writtenRaw.Add(rawDelta)
			sink.addProgress(rawDelta, 1, "Compressing across CPU cores...")
		}); err != nil {
			_ = aw.Close()
			_ = rawOut.Close()
			removePartial()
			return PackResult{}, err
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
		if splitW != nil {
			outputList = splitW.CreatedVolumes()
		}
		return finishConvertOutput(ctx, job, outputList, len(entries), writtenRaw.Load(), removePartial)
	}

	if err := reader.ExtractBatch(ctx, allIDs, sink); err != nil {
		_ = aw.Close()
		_ = rawOut.Close()
		removePartial()
		return PackResult{}, err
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
	if splitW != nil {
		outputList = splitW.CreatedVolumes()
	}

	return finishConvertOutput(ctx, job, outputList, len(entries), sink.writtenBytes.Load(), removePartial)
}
