// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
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
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type layerSnapshot struct {
	name            string
	diskPath        string
	reader          vfs.ArchiveReader
	entries         []vfs.Entry
	comment         string
	parentEntryID   vfs.EntryID
	parentEntryPath string
	parentEntryMode fs.FileMode
}

func (s *Session) snapshotLayersLocked() []layerSnapshot {
	out := make([]layerSnapshot, len(s.layers))
	for i, lf := range s.layers {
		out[i] = layerSnapshot{
			name:            lf.Name,
			diskPath:        lf.DiskPath,
			reader:          lf.Reader,
			entries:         slices.Clone(lf.Entries),
			comment:         lf.Reader.Comment(),
			parentEntryID:   lf.ParentEntryID,
			parentEntryPath: lf.ParentEntryPath,
			parentEntryMode: lf.ParentEntryMode,
		}
	}
	return out
}

func checkLayerWritable(hintPath string, caps vfs.ReaderCaps, entries []vfs.Entry) (bool, string, string) {
	if caps.IsMultiVolume || caps.VolumeCount > 1 {
		return false, caps.FormatID, "multi-volume split archives cannot be modified in-place"
	}
	if caps.IsSFX {
		return false, caps.FormatID, "self-extracting (SFX) archives cannot be modified in-place (use Convert / Encrypt)"
	}
	lowerHint := strings.ToLower(hintPath)
	for _, wrappedExt := range []string{".vhd", ".vhdx", ".qcow2", ".vmdk", ".vdi", ".dmg", ".simg", ".appimage"} {
		if strings.HasSuffix(lowerHint, wrappedExt) {
			return false, caps.FormatID, fmt.Sprintf("wrapped %s disk/app container cannot be modified in-place (use Convert / Encrypt to export as a standalone archive or image)", strings.ToUpper(strings.TrimPrefix(wrappedExt, ".")))
		}
	}
	baseFmt, _ := inferRewriteFormat(hintPath, caps, entries)
	if baseFmt != "" && baseFmt != "rawstream" {
		if drv, ok := vfs.DefaultRegistry.Driver(baseFmt); ok {
			if wc, writable := drv.WriterCaps(); writable && wc.FormatID != "" {
				return true, caps.FormatID, ""
			}
		}
	}
	return false, caps.FormatID, fmt.Sprintf("%s container is read-only (use Convert / Encrypt to repack as .zip, .7z, or .tar.zst)", strings.ToUpper(caps.FormatID))
}

func isPartitionedDiskImg(diskPath string) bool {
	if !strings.HasSuffix(strings.ToLower(diskPath), ".img") {
		return false
	}
	f, err := os.Open(diskPath)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 {
		return false
	}
	for _, sp := range vfs.DiscoverDiskPartitions(f, st.Size()) {
		if sp.Offset > 0 {
			return true
		}
	}
	return false
}

func verifyLayerEntryPassword(
	ctx context.Context,
	layers []layerSnapshot,
	layerIdx int,
	archName string,
	entries []vfs.Entry,
	headerEncrypted bool,
	pwdFn vfs.PasswordProvider,
) ([]byte, error) {
	sampleID := vfs.EntryID(0)
	samplePath := ""
	hasSample := false
	for i := range entries {
		if entries[i].Mode.IsRegular() && (entries[i].Flags&vfs.EntryFlagEncrypted != 0 || headerEncrypted) {
			sampleID = entries[i].ID
			samplePath = entries[i].Path
			hasSample = true
			break
		}
	}

	var cachedRaw []byte
	if layerIdx > 0 {
		parent := layers[layerIdx-1]
		rc, err := parent.reader.OpenEntry(ctx, layers[layerIdx].parentEntryID)
		if err != nil {
			return nil, err
		}
		cachedRaw, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
	}

	tryPassword := func(candidate []byte) (bool, error) {
		var (
			r    io.ReaderAt
			size int64
			name string
		)
		if layerIdx == 0 {
			src, err := vfs.OpenLocalArchiveSource(layers[0].diskPath)
			if err != nil {
				return false, err
			}
			defer src.Close()
			r = src.Reader
			size = src.TotalSize
			name = src.LogicalName
		} else {
			r = bytes.NewReader(cachedRaw)
			size = int64(len(cachedRaw))
			name = archName
		}

		ar, err := vfs.DefaultRegistry.Open(ctx, r, vfs.OpenOptions{
			Name: name,
			Size: size,
			Password: func(_ context.Context, req vfs.PasswordRequest) ([]byte, error) {
				if req.Attempt > 1 {
					return nil, vfs.ErrInvalidPassword
				}
				return bytes.Clone(candidate), nil
			},
		})
		if err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, vfs.ErrInvalidPassword
		}
		defer ar.Close()

		if !hasSample {
			return true, nil
		}
		rc, err := ar.OpenEntry(ctx, sampleID)
		if err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, vfs.ErrInvalidPassword
		}
		defer rc.Close()
		if _, err := io.Copy(io.Discard, rc); err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, vfs.ErrInvalidPassword
		}
		return true, nil
	}

	const maxPwdVerifyAttempts = 32
	scope := vfs.PasswordForEntry
	if headerEncrypted {
		scope = vfs.PasswordForHeader
	}
	for attempt := 1; attempt <= maxPwdVerifyAttempts; attempt++ {
		p, pErr := pwdFn(ctx, vfs.PasswordRequest{
			ArchiveName: archName,
			EntryPath:   samplePath,
			Attempt:     attempt,
			Scope:       scope,
		})
		if pErr != nil {
			return nil, pErr
		}
		if !hasSample && !headerEncrypted {
			return p, nil
		}
		ok, vErr := tryPassword(p)
		if vErr != nil && !errors.Is(vErr, vfs.ErrInvalidPassword) && !errors.Is(vErr, vfs.ErrPasswordRequired) {
			clear(p)
			return nil, vErr
		}
		if ok {
			return p, nil
		}
		clear(p)
		if attempt == maxPwdVerifyAttempts {
			return nil, vfs.ErrInvalidPassword
		}
	}
	return nil, vfs.ErrInvalidPassword
}

func rewriteLayerToFile(
	ctx context.Context,
	reader vfs.ArchiveReader,
	formatID string,
	wOpts vfs.WriteOptions,
	comment string,
	keepIDs []vfs.EntryID,
	keepHdrs []vfs.EntryHeader,
	appendItems []sourceFileItem,
	allowRawCopy bool,
	totalRaw int64,
	archName string,
	tel *Telemetry,
	onProg LoadProgressFunc,
	dstFile *os.File,
) error {
	totalItems := len(keepIDs) + len(appendItems)
	tel.BeginTask(max(totalRaw, 1), int64(max(totalItems, 1)))
	defer tel.EndTask()

	if formatID == "tar" && wOpts.CodecID == "zstd" && wOpts.Concurrency == 0 && totalRaw <= 32<<20 {
		wOpts.Concurrency = 1
	}
	var outWriter io.Writer = dstFile
	var bwCloser *bufferedFileWriteCloser
	if formatID != "tar" && formatID != "zip" {
		bw := newPooledBufferedWriter(dstFile)
		bwCloser = bw
		defer bw.discard()
		outWriter = bw
	}

	aw, err := vfs.DefaultRegistry.Create(ctx, formatID, outWriter, wOpts)
	if err != nil {
		return err
	}
	if comment != "" {
		_ = aw.SetComment(comment)
	}

	sink := &streamRewriteSink{
		aw:         aw,
		archName:   archName,
		totalBytes: max(totalRaw, 1),
		totalItems: max(totalItems, 1),
		tel:        tel,
		onProg:     onProg,
	}
	defer sink.close()

	ensureHdrMap := func() {
		if sink.hdrByID != nil {
			return
		}
		m := make(map[vfs.EntryID]vfs.EntryHeader, len(keepIDs))
		for i, id := range keepIDs {
			m[id] = keepHdrs[i]
		}
		sink.hdrByID = m
	}

	if len(keepIDs) > 0 {
		rawCopier, canRawCopy := aw.(vfs.RawEntryCopier)
		solidCopier, canSolidCopy := aw.(vfs.SolidFolderCopier)
		if allowRawCopy && (canRawCopy || canSolidCopy) {
			handled := make([]bool, len(keepIDs))
			if canSolidCopy && wOpts.Solid {
				srcEntries := reader.Entries()
				entryByID := make(map[vfs.EntryID]vfs.Entry, len(srcEntries))
				for i := range srcEntries {
					entryByID[srcEntries[i].ID] = srcEntries[i]
				}
				var emptyIdxs []int
				groupsByStream := make(map[int32][]int)
				for i, id := range keepIDs {
					ent, ok := entryByID[id]
					if !ok {
						continue
					}
					if ent.IsDir() || ent.UncompressedSize == 0 {
						emptyIdxs = append(emptyIdxs, i)
					} else if ent.StreamID >= 0 {
						groupsByStream[ent.StreamID] = append(groupsByStream[ent.StreamID], i)
					}
				}
				copyGroup := func(idxs []int, label string) error {
					if len(idxs) == 0 {
						return nil
					}
					grpIDs := make([]vfs.EntryID, len(idxs))
					grpHdrs := make([]vfs.EntryHeader, len(idxs))
					for k, idx := range idxs {
						grpIDs[k] = keepIDs[idx]
						grpHdrs[k] = keepHdrs[idx]
					}
					copied, rawB, sErr := solidCopier.CopySolidGroupRaw(ctx, reader, grpIDs, grpHdrs)
					if sErr != nil {
						return sErr
					}
					if copied {
						for _, idx := range idxs {
							handled[idx] = true
						}
						if onProg != nil {
							sink.addProgress(rawB, int64(len(idxs)), label)
						} else {
							sink.addProgress(rawB, int64(len(idxs)), "")
						}
					}
					return nil
				}
				if err := copyGroup(emptyIdxs, "Copying directories & empty entries..."); err != nil {
					_ = aw.Close()
					return err
				}
				streamIDs := make([]int32, 0, len(groupsByStream))
				for sid := range groupsByStream {
					streamIDs = append(streamIDs, sid)
				}
				slices.Sort(streamIDs)
				for _, sid := range streamIDs {
					if err := ctx.Err(); err != nil {
						_ = aw.Close()
						return err
					}
					idxs := groupsByStream[sid]
					slices.SortFunc(idxs, func(a, b int) int {
						return cmp.Compare(keepIDs[a], keepIDs[b])
					})
					if err := copyGroup(idxs, fmt.Sprintf("Raw-copying solid block (%d files)...", len(idxs))); err != nil {
						_ = aw.Close()
						return err
					}
				}
			}

			var fallbackIDs []vfs.EntryID
			for i, id := range keepIDs {
				if handled[i] {
					continue
				}
				if err := ctx.Err(); err != nil {
					_ = aw.Close()
					return err
				}
				if canRawCopy {
					hdr := keepHdrs[i]
					copied, rawB, rErr := rawCopier.CopyEntryRaw(ctx, reader, id, hdr)
					if rErr != nil {
						_ = aw.Close()
						return rErr
					}
					if copied {
						if onProg != nil {
							sink.addProgress(rawB, 1, "Raw-copying "+path.Base(strings.TrimSuffix(hdr.Path, "/"))+"...")
						} else {
							sink.addProgress(rawB, 1, "")
						}
						continue
					}
				}
				fallbackIDs = append(fallbackIDs, id)
			}
			if len(fallbackIDs) > 0 {
				ensureHdrMap()
				if err := reader.ExtractBatch(ctx, fallbackIDs, sink); err != nil {
					_ = aw.Close()
					return err
				}
			}
		} else if bw, ok := aw.(vfs.BatchArchiveWriter); ok && reader.Caps().Topology == vfs.TopologyRandomAccess {
			batchCh := make(chan vfs.BatchItem, min(len(keepIDs), 128))
			go func() {
				defer close(batchCh)
				for i, id := range keepIDs {
					entryID := id
					hdr := keepHdrs[i]
					var openFn func(context.Context) (io.ReadCloser, error)
					if hdr.Mode.IsRegular() {
						openFn = func(c context.Context) (io.ReadCloser, error) {
							return reader.OpenEntry(c, entryID)
						}
					}
					select {
					case <-ctx.Done():
						return
					case batchCh <- vfs.BatchItem{Header: hdr, Open: openFn}:
					}
				}
			}()
			if err := bw.WriteBatch(ctx, batchCh, func(rawDelta, _ int64) {
				if onProg != nil {
					sink.addProgress(rawDelta, 1, "Processing across CPU cores...")
				} else {
					sink.addProgress(rawDelta, 1, "")
				}
			}); err != nil {
				_ = aw.Close()
				return err
			}
		} else {
			ensureHdrMap()
			if err := reader.ExtractBatch(ctx, keepIDs, sink); err != nil {
				_ = aw.Close()
				return err
			}
		}
	}

	if len(appendItems) > 0 {
		if bw, ok := aw.(vfs.BatchArchiveWriter); ok && len(appendItems) > 1 {
			batchCh := make(chan vfs.BatchItem, min(len(appendItems), 128))
			go func() {
				defer close(batchCh)
				for _, it := range appendItems {
					itemCopy := it
					var openFn func(context.Context) (io.ReadCloser, error)
					if itemCopy.hasMem && itemCopy.hdr.Mode.IsRegular() {
						data := itemCopy.memData
						openFn = func(_ context.Context) (io.ReadCloser, error) {
							return io.NopCloser(bytes.NewReader(data)), nil
						}
					} else if itemCopy.diskPath != "" && itemCopy.hdr.Mode.IsRegular() {
						openFn = func(_ context.Context) (io.ReadCloser, error) {
							return os.Open(itemCopy.diskPath)
						}
					}
					select {
					case <-ctx.Done():
						return
					case batchCh <- vfs.BatchItem{Header: itemCopy.hdr, Open: openFn}:
					}
				}
			}()
			if err := bw.WriteBatch(ctx, batchCh, func(rawDelta, _ int64) {
				if onProg != nil {
					sink.addProgress(rawDelta, 1, "Appending across CPU cores...")
				} else {
					sink.addProgress(rawDelta, 1, "")
				}
			}); err != nil {
				_ = aw.Close()
				return err
			}
		} else {
			var buf []byte
			defer func() {
				if buf != nil {
					vfs.PutLargeBuf(buf)
				}
			}()
			for _, item := range appendItems {
				if err := ctx.Err(); err != nil {
					_ = aw.Close()
					return err
				}
				ew, cErr := aw.CreateEntry(ctx, item.hdr)
				if cErr != nil {
					_ = aw.Close()
					return cErr
				}
				if item.hasMem && item.hdr.Mode.IsRegular() {
					n, wErr := ew.Write(item.memData)
					if wErr != nil {
						_ = ew.Close()
						_ = aw.Close()
						return wErr
					}
					if onProg != nil {
						sink.addProgress(int64(n), 1, "Updating "+path.Base(item.hdr.Path)+"...")
					} else {
						sink.addProgress(int64(n), 1, "")
					}
				} else if item.diskPath != "" && item.hdr.Mode.IsRegular() {
					if buf == nil {
						buf = vfs.GetLargeBuf()
					}
					sf, oErr := os.Open(item.diskPath)
					if oErr != nil {
						_ = ew.Close()
						_ = aw.Close()
						return oErr
					}
					n, cpErr := copyBufferDirect(ew, sf, buf)
					_ = sf.Close()
					if cpErr != nil {
						_ = ew.Close()
						_ = aw.Close()
						return cpErr
					}
					if onProg != nil {
						sink.addProgress(n, 1, "Appending "+path.Base(item.hdr.Path)+"...")
					} else {
						sink.addProgress(n, 1, "")
					}
				} else {
					if onProg != nil {
						sink.addProgress(0, 1, "Updating directory structure...")
					} else {
						sink.addProgress(0, 1, "")
					}
				}
				if err := ew.Close(); err != nil {
					_ = aw.Close()
					return err
				}
			}
		}
	}

	if err := aw.Close(); err != nil {
		return err
	}
	if bwCloser != nil {
		if err := bwCloser.flushOnly(); err != nil {
			return err
		}
	}
	return dstFile.Sync()
}

func (s *Session) rewriteLayeredInPlace(
	ctx context.Context,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
	extraBytes int64,
	overrideComment *string,
	transform func(e *vfs.Entry) (keep bool, newHdr vfs.EntryHeader),
	appendItems []sourceFileItem,
	overrideWriteOpts *vfs.WriteOptions,
) error {
	s.mu.RLock()
	if len(s.layers) == 0 || s.layers[0].DiskPath == "" {
		s.mu.RUnlock()
		return fmt.Errorf("no writable root archive mounted")
	}
	layers := s.snapshotLayersLocked()
	s.mu.RUnlock()

	topIdx := len(layers) - 1
	top := layers[topIdx]
	diskPath := layers[0].diskPath
	topCaps := top.reader.Caps()
	comment := top.comment
	if overrideComment != nil {
		comment = *overrideComment
	}

	topHint := top.diskPath
	if topHint == "" {
		topHint = top.name
	}
	formatID, wOpts := inferRewriteFormat(topHint, topCaps, top.entries)
	if overrideWriteOpts != nil {
		wOpts = *overrideWriteOpts
		wOpts.Password = bytes.Clone(overrideWriteOpts.Password)
	}
	defer clear(wOpts.Password)

	var (
		capturedPwd []byte
		pwdMu       sync.Mutex
	)
	wrappingPwd := func(pCtx context.Context, req vfs.PasswordRequest) ([]byte, error) {
		if pwd == nil {
			return nil, vfs.ErrPasswordRequired
		}
		p, err := pwd(pCtx, req)
		if err == nil && len(p) > 0 {
			pwdMu.Lock()
			capturedPwd = append([]byte(nil), p...)
			pwdMu.Unlock()
		}
		return p, err
	}

	keepIDs := make([]vfs.EntryID, 0, len(top.entries))
	keepHdrs := make([]vfs.EntryHeader, 0, len(top.entries))
	totalRaw := extraBytes
	var hadCrypt bool
	for i := range top.entries {
		e := &top.entries[i]
		if e.Flags&vfs.EntryFlagEncrypted != 0 {
			hadCrypt = true
		}
		keep, newHdr := transform(e)
		if !keep {
			continue
		}
		keepIDs = append(keepIDs, e.ID)
		keepHdrs = append(keepHdrs, newHdr)
		if e.UncompressedSize > 0 {
			totalRaw += e.UncompressedSize
		}
	}

	allowRawCopy := overrideWriteOpts == nil
	hasRegularAppend := false
	for i := range appendItems {
		if appendItems[i].hdr.Mode.IsRegular() {
			hasRegularAppend = true
			break
		}
	}

	needUpfrontPwd := overrideWriteOpts == nil && len(wOpts.Password) == 0 &&
		((formatID == "zip" && hadCrypt && hasRegularAppend) ||
			(formatID == "7z" && (hadCrypt || topCaps.HeaderEncrypted)))
	if needUpfrontPwd {
		verifiedPwd, vErr := verifyLayerEntryPassword(ctx, layers, topIdx, top.name, top.entries, topCaps.HeaderEncrypted, wrappingPwd)
		if vErr != nil {
			return vErr
		}
		wOpts.Encryption = vfs.EncryptAES256
		wOpts.Password = verifiedPwd
		wOpts.EncryptHeaders = topCaps.HeaderEncrypted
	}

	targetDiskPath := diskPath
	if resolved, rErr := filepath.EvalSymlinks(diskPath); rErr == nil && resolved != "" {
		targetDiskPath = resolved
	}
	dir := filepath.Dir(targetDiskPath)

	curTmpFile, err := os.CreateTemp(dir, ".packvector-mutate-*")
	if err != nil {
		return err
	}
	curTmpPath := curTmpFile.Name()
	var tempPaths []string
	tempPaths = append(tempPaths, curTmpPath)
	cleanupAll := true
	defer func() {
		if cleanupAll {
			for _, tp := range tempPaths {
				_ = os.Remove(tp)
			}
		}
	}()

	err = rewriteLayerToFile(
		ctx, top.reader, formatID, wOpts, comment,
		keepIDs, keepHdrs, appendItems, allowRawCopy, totalRaw,
		top.name, s.telemetry, onProg, curTmpFile,
	)
	_ = curTmpFile.Close()
	if err != nil {
		return err
	}

	// Cascade updated inner archives cleanly back through every parent layer to root.
	drillStack := make([]string, 0, topIdx)
	for i := 1; i <= topIdx; i++ {
		drillStack = append(drillStack, layers[i].parentEntryPath)
	}

	for pIdx := topIdx - 1; pIdx >= 0; pIdx-- {
		parent := layers[pIdx]
		pCaps := parent.reader.Caps()
		pHint := parent.diskPath
		if pHint == "" {
			pHint = parent.name
		}
		pFmt, pOpts := inferRewriteFormat(pHint, pCaps, parent.entries)

		st, stErr := os.Stat(curTmpPath)
		if stErr != nil {
			return stErr
		}
		childTarget := layers[pIdx+1].parentEntryPath
		childMode := layers[pIdx+1].parentEntryMode &^ fs.ModeType
		if childMode == 0 {
			childMode = 0o644
		}

		pKeep := make([]vfs.EntryID, 0, len(parent.entries))
		pHdrs := make([]vfs.EntryHeader, 0, len(parent.entries))
		var pRawTotal int64 = st.Size()
		var pHadCrypt bool
		for i := range parent.entries {
			pe := &parent.entries[i]
			if pe.Flags&vfs.EntryFlagEncrypted != 0 {
				pHadCrypt = true
			}
			cleanP := strings.Trim(strings.ReplaceAll(pe.Path, "\\", "/"), "/")
			if cleanP == childTarget {
				continue
			}
			pKeep = append(pKeep, pe.ID)
			pHdrs = append(pHdrs, entryToHeader(pe))
			if pe.UncompressedSize > 0 {
				pRawTotal += pe.UncompressedSize
			}
		}
		if (pFmt == "zip" && pHadCrypt) || (pFmt == "7z" && (pHadCrypt || pCaps.HeaderEncrypted)) {
			vp, vErr := verifyLayerEntryPassword(ctx, layers, pIdx, parent.name, parent.entries, pCaps.HeaderEncrypted, wrappingPwd)
			if vErr != nil {
				return vErr
			}
			pOpts.Encryption = vfs.EncryptAES256
			pOpts.Password = vp
			pOpts.EncryptHeaders = pCaps.HeaderEncrypted
		}

		childAppend := []sourceFileItem{{
			diskPath: curTmpPath,
			hdr: vfs.EntryHeader{
				Path:             childTarget,
				UncompressedSize: st.Size(),
				ModTime:          time.Now(),
				Mode:             childMode,
			},
		}}

		nextTmpFile, cErr := os.CreateTemp(dir, ".packvector-mutate-*")
		if cErr != nil {
			clear(pOpts.Password)
			return cErr
		}
		nextTmpPath := nextTmpFile.Name()
		tempPaths = append(tempPaths, nextTmpPath)

		rErr := rewriteLayerToFile(
			ctx, parent.reader, pFmt, pOpts, parent.comment,
			pKeep, pHdrs, childAppend, true, pRawTotal,
			parent.name, s.telemetry, nil, nextTmpFile,
		)
		clear(pOpts.Password)
		_ = nextTmpFile.Close()
		_ = os.Remove(curTmpPath)
		if rErr != nil {
			return rErr
		}
		curTmpPath = nextTmpPath
	}

	if origInfo, stErr := os.Stat(targetDiskPath); stErr == nil {
		_ = os.Chmod(curTmpPath, origInfo.Mode().Perm())
	}

	remountPwd := wrappingPwd
	if len(wOpts.Password) > 0 {
		known := append([]byte(nil), wOpts.Password...)
		remountPwd = func(pCtx context.Context, req vfs.PasswordRequest) ([]byte, error) {
			if req.Attempt == 1 {
				return known, nil
			}
			return wrappingPwd(pCtx, req)
		}
	} else {
		pwdMu.Lock()
		known := append([]byte(nil), capturedPwd...)
		pwdMu.Unlock()
		if len(known) > 0 {
			remountPwd = func(pCtx context.Context, req vfs.PasswordRequest) ([]byte, error) {
				if req.Attempt == 1 {
					return known, nil
				}
				return wrappingPwd(pCtx, req)
			}
		}
	}

	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.mu.Unlock()

	if err := os.Rename(curTmpPath, targetDiskPath); err != nil {
		_ = s.OpenRootFileWithProgress(context.WithoutCancel(ctx), diskPath, remountPwd, nil)
		return err
	}
	cleanupAll = false

	var rootProg LoadProgressFunc
	if len(drillStack) == 0 {
		rootProg = onProg
	}
	if err := s.OpenRootFileWithProgress(context.WithoutCancel(ctx), diskPath, remountPwd, rootProg); err != nil {
		return err
	}

	// Automatically re-drill back down into nested archive stack if mutated inside nested layer.
	for i, targetPath := range drillStack {
		e, ok := s.FindEntryByPath(targetPath)
		if !ok {
			return fmt.Errorf("re-mount nested layer: entry %q disappeared after commit", targetPath)
		}
		var dp LoadProgressFunc
		if i == len(drillStack)-1 {
			dp = onProg
		}
		if err := s.DrillIntoNestedWithProgress(context.WithoutCancel(ctx), e.ID, remountPwd, dp); err != nil {
			return err
		}
	}
	return nil
}
