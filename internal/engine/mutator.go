// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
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
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// ConvertArchiveJob configures converting or encrypting an open archive (in-place or to a new output file).
type ConvertArchiveJob struct {
	OutputPath string
	InPlace    bool
	FormatID   string
	WriteOpts  vfs.WriteOptions
	Comment    string
}

// TestIntegrityResult summarizes a multi-core CRC-32 and stream decompression integrity test.
type TestIntegrityResult struct {
	TestedFiles   int
	VerifiedBytes int64
	CRCChecked    int
	FailedEntries []string
	Elapsed       time.Duration
}

// ArchivePhysicalInfo describes physical container properties for the WinRAR-style Archive Info dialog.
type ArchivePhysicalInfo struct {
	Name              string
	DiskPath          string
	FormatID          string
	Topology          string
	Charset           string
	Comment           string
	FileSize          int64
	TotalUncompressed int64
	TotalCompressed   int64
	SavedPercent      float64
	TotalEntries      int
	RegularFiles      int
	TotalDirs         int
	EncryptedEntries  int
	HeaderEncrypted   bool
	IsMultiVolume     bool
	IsSFX             bool
	VolumeCount       int
	WritableInPlace   bool
	ContainerSHA256   string
}

// CanMutateInPlace reports whether the active root archive supports atomic in-place modifications
// (adding files, creating folders, deleting entries, renaming entries, or updating archive comments).
func (s *Session) CanMutateInPlace() (writable bool, formatID string, reason string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return false, "", "no archive is currently open"
	}
	if len(s.layers) > 1 {
		return false, s.layers[len(s.layers)-1].Reader.Caps().FormatID, "nested inner archives are mounted read-only in memory (use Convert / Encrypt to save as a new archive)"
	}
	cur := s.layers[0]
	caps := cur.Reader.Caps()
	if cur.DiskPath == "" {
		return false, caps.FormatID, "in-memory archive has no backing file on disk (use Convert / Encrypt to save to disk)"
	}
	if caps.IsMultiVolume {
		return false, caps.FormatID, "multi-volume split archives cannot be modified in-place"
	}
	if caps.IsSFX {
		return false, caps.FormatID, "self-extracting (SFX) archives cannot be modified in-place (use Convert / Encrypt)"
	}
	baseFmt, wOpts := inferRewriteFormat(cur.DiskPath, caps, cur.Entries)
	switch strings.ToLower(wOpts.CodecID) {
	case "lzw", "compress", "lzma", "lz", "lzip":
		return false, caps.FormatID, fmt.Sprintf("%s uses read-only %s compression (use Convert / Encrypt to save as .zip or .tar.zst)", strings.ToUpper(caps.FormatID), strings.ToUpper(wOpts.CodecID))
	}
	switch baseFmt {
	case "zip", "tar", "cpio", "ar":
		return true, caps.FormatID, ""
	default:
		return false, caps.FormatID, fmt.Sprintf("%s container is read-only (use Convert / Encrypt to repack as .zip or .tar.zst)", strings.ToUpper(caps.FormatID))
	}
}

func inferRewriteFormat(diskPath string, caps vfs.ReaderCaps, entries []vfs.Entry) (formatID string, opts vfs.WriteOptions) {
	fid := strings.ToLower(caps.FormatID)
	lowerDisk := strings.ToLower(diskPath)
	switch {
	case strings.HasSuffix(lowerDisk, ".tar.z") || strings.HasSuffix(lowerDisk, ".taz"):
		return "tar", vfs.WriteOptions{CodecID: "lzw"}
	case fid == "zip":
		codec := "deflate"
		for i := range min(len(entries), 64) {
			if strings.Contains(strings.ToLower(entries[i].Method), "zstd") {
				codec = "zstd"
				break
			}
		}
		return "zip", vfs.WriteOptions{CodecID: codec, Level: 6}
	case fid == "tar":
		return "tar", vfs.WriteOptions{}
	case strings.HasPrefix(fid, "tar."):
		return "tar", vfs.WriteOptions{CodecID: strings.TrimPrefix(fid, "tar."), Level: 5}
	case fid == "cpio":
		return "cpio", vfs.WriteOptions{}
	case strings.HasPrefix(fid, "cpio."):
		return "cpio", vfs.WriteOptions{CodecID: strings.TrimPrefix(fid, "cpio."), Level: 5}
	case fid == "ar":
		return "ar", vfs.WriteOptions{}
	}
	inferredFmt, wOpts := normalizePackFormatAndCodec(diskPath, "", vfs.WriteOptions{Level: 5})
	return inferredFmt, wOpts
}

// InspectPhysicalInfo computes physical archive properties and optional container SHA-256 off the UI thread.
func (s *Session) InspectPhysicalInfo(computeFileSHA bool) (ArchivePhysicalInfo, bool) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return ArchivePhysicalInfo{}, false
	}
	cur := s.layers[len(s.layers)-1]
	caps := cur.Reader.Caps()
	comment := cur.Reader.Comment()
	diskPath := cur.DiskPath
	volPaths := slices.Clone(cur.VolumePaths)
	name := cur.Name
	cset := cur.Charset
	totalEntries := len(cur.Entries)
	regFiles, totalDirs := 0, 1
	if cur.idx != nil {
		regFiles = cur.idx.regularFiles
		totalDirs = cur.idx.totalDirs
	}
	uncomp := cur.Audit.TotalUncompressed
	comp := cur.Audit.TotalCompressed
	encCount := 0
	for i := range cur.Entries {
		if cur.Entries[i].Flags&vfs.EntryFlagEncrypted != 0 {
			encCount++
		}
	}
	s.mu.RUnlock()

	writable, _, _ := s.CanMutateInPlace()
	var fileSize int64
	var fileSHA string
	if len(volPaths) > 1 {
		for _, vp := range volPaths {
			if st, err := os.Stat(vp); err == nil {
				fileSize += st.Size()
			}
		}
		if comp <= 0 {
			comp = fileSize
		}
	}
	if diskPath != "" {
		if st, err := os.Stat(diskPath); err == nil {
			if fileSize == 0 {
				fileSize = st.Size()
			}
			if comp <= 0 {
				comp = fileSize
			}
			if computeFileSHA && fileSize <= 512<<20 {
				if f, err := os.Open(diskPath); err == nil {
					h := sha256.New()
					buf := vfs.GetLargeBuf()
					_, _ = io.CopyBuffer(h, f, buf)
					vfs.PutLargeBuf(buf)
					_ = f.Close()
					fileSHA = hex.EncodeToString(h.Sum(nil))
				}
			}
		}
	}
	var saved float64
	if uncomp > 0 && comp > 0 && comp < uncomp {
		saved = (1.0 - float64(comp)/float64(uncomp)) * 100.0
	}

	volCount := caps.VolumeCount
	if volCount <= 0 {
		volCount = 1
	}

	return ArchivePhysicalInfo{
		Name:              name,
		DiskPath:          diskPath,
		FormatID:          strings.ToUpper(caps.FormatID),
		Topology:          caps.Topology.String(),
		Charset:           cset,
		Comment:           comment,
		FileSize:          fileSize,
		TotalUncompressed: uncomp,
		TotalCompressed:   comp,
		SavedPercent:      saved,
		TotalEntries:      totalEntries,
		RegularFiles:      regFiles,
		TotalDirs:         totalDirs,
		EncryptedEntries:  encCount,
		HeaderEncrypted:   caps.HeaderEncrypted,
		IsMultiVolume:     caps.IsMultiVolume,
		IsSFX:             caps.IsSFX,
		VolumeCount:       volCount,
		WritableInPlace:   writable,
		ContainerSHA256:   fileSHA,
	}, true
}

// AddPathsToActive appends or replaces local files/directories inside archiveDir of the open writable archive.
func (s *Session) AddPathsToActive(
	ctx context.Context,
	archiveDir string,
	diskPaths []string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	if len(diskPaths) == 0 {
		return 0, fmt.Errorf("no source files selected")
	}
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	items, addBytes, err := collectPackItemsWithPrefix(diskPaths, archiveDir)
	if err != nil {
		return 0, err
	}
	if len(items) == 0 {
		return 0, fmt.Errorf("no regular files or folders found in selection")
	}

	replaceSet := make(map[string]bool, len(items))
	for _, it := range items {
		replaceSet[strings.Trim(it.hdr.Path, "/")] = true
	}

	err = s.rewriteActiveInPlace(ctx, pwd, onProg, addBytes, nil, func(e *vfs.Entry) (keep bool, newHdr vfs.EntryHeader) {
		cleanP := strings.Trim(e.Path, "/")
		if replaceSet[cleanP] {
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, items, nil)
	if err != nil {
		return 0, err
	}
	return len(items), nil
}

// CreateFolderInActive creates a new directory entry inside the active writable archive.
func (s *Session) CreateFolderInActive(
	ctx context.Context,
	folderPath string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	cleanFolder := strings.Trim(strings.ReplaceAll(strings.TrimSpace(folderPath), "\\", "/"), "/")
	if cleanFolder == "" || strings.Contains(cleanFolder, "..") || strings.ContainsRune(cleanFolder, 0) {
		return fmt.Errorf("invalid folder name")
	}
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	s.mu.RLock()
	if len(s.layers) > 0 {
		for i := range s.layers[0].Entries {
			e := &s.layers[0].Entries[i]
			cp := strings.Trim(e.Path, "/")
			if cp == cleanFolder {
				if e.IsDir() {
					s.mu.RUnlock()
					return nil
				}
				s.mu.RUnlock()
				return fmt.Errorf("a non-directory entry %q already exists at that path", cleanFolder)
			}
			if !e.IsDir() && strings.HasPrefix(cleanFolder, cp+"/") {
				s.mu.RUnlock()
				return fmt.Errorf("ancestor %q is an existing file", cp)
			}
		}
	}
	s.mu.RUnlock()

	extra := []sourceFileItem{{
		hdr: vfs.EntryHeader{
			Path:    cleanFolder + "/",
			ModTime: time.Now(),
			Mode:    fs.ModeDir | 0o755,
		},
	}}
	return s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		if strings.Trim(e.Path, "/") == cleanFolder {
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, extra, nil)
}

// DeletePathsFromActive removes matching file paths and/or directory subtrees from the active writable archive.
func (s *Session) DeletePathsFromActive(
	ctx context.Context,
	targetPaths []string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	var prefixes []string
	for _, raw := range targetPaths {
		clean := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if clean != "" {
			prefixes = append(prefixes, clean)
		}
	}
	if len(prefixes) == 0 {
		return 0, fmt.Errorf("no entries selected for deletion")
	}

	removed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		cleanP := strings.Trim(e.Path, "/")
		for _, pre := range prefixes {
			if cleanP == pre || strings.HasPrefix(cleanP, pre+"/") {
				removed++
				return false, vfs.EntryHeader{}
			}
		}
		return true, entryToHeader(e)
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// RenamePathInActive renames a file or directory (including all nested descendants) inside the active writable archive.
func (s *Session) RenamePathInActive(
	ctx context.Context,
	oldPath string,
	newBaseName string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	cleanOld := strings.Trim(strings.ReplaceAll(strings.TrimSpace(oldPath), "\\", "/"), "/")
	cleanNewBase := strings.Trim(strings.ReplaceAll(strings.TrimSpace(newBaseName), "\\", "/"), "/")
	if cleanOld == "" || cleanNewBase == "" || strings.Contains(cleanNewBase, "/") || cleanNewBase == "." || cleanNewBase == ".." || strings.ContainsRune(cleanNewBase, 0) {
		return 0, fmt.Errorf("new name must be a valid single filename or folder name without '/'")
	}

	parent := path.Dir(cleanOld)
	newFull := cleanNewBase
	if parent != "." && parent != "" {
		newFull = parent + "/" + cleanNewBase
	}
	if newFull == cleanOld {
		return 0, nil
	}

	s.mu.RLock()
	if len(s.layers) > 0 {
		for i := range s.layers[0].Entries {
			e := &s.layers[0].Entries[i]
			cp := strings.Trim(e.Path, "/")
			if cp == "" || cp == cleanOld || strings.HasPrefix(cp, cleanOld+"/") {
				continue
			}
			if cp == newFull || strings.HasPrefix(cp, newFull+"/") || (!e.IsDir() && strings.HasPrefix(newFull, cp+"/")) {
				s.mu.RUnlock()
				return 0, fmt.Errorf("target path %q collides with existing entry %q", newFull, cp)
			}
		}
	}
	s.mu.RUnlock()

	renamed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		hdr := entryToHeader(e)
		cleanP := strings.Trim(e.Path, "/")
		switch {
		case cleanP == cleanOld:
			renamed++
			if e.IsDir() {
				hdr.Path = newFull + "/"
			} else {
				hdr.Path = newFull
			}
		case strings.HasPrefix(cleanP, cleanOld+"/"):
			renamed++
			suffix := strings.TrimPrefix(cleanP, cleanOld)
			if e.IsDir() {
				hdr.Path = newFull + suffix + "/"
			} else {
				hdr.Path = newFull + suffix
			}
		}
		return true, hdr
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return renamed, nil
}

// SetActiveComment updates the archive-level comment on a writable archive (e.g. .zip) atomically.
func (s *Session) SetActiveComment(
	ctx context.Context,
	comment string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return fmt.Errorf("archive comment cannot be modified in-place: %s", reason)
	}
	return s.rewriteActiveInPlace(ctx, pwd, onProg, 0, &comment, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		return true, entryToHeader(e)
	}, nil, nil)
}

// UpdateEntryBytesInActive atomically replaces the payload bytes of an existing regular file entry
// in the active writable archive while preserving its POSIX mode/metadata and raw-copying all other entries.
func (s *Session) UpdateEntryBytesInActive(
	ctx context.Context,
	entryPath string,
	newBytes []byte,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) error {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return fmt.Errorf("archive cannot be edited in-place: %s", reason)
	}
	cleanTarget := strings.Trim(strings.ReplaceAll(strings.TrimSpace(entryPath), "\\", "/"), "/")
	if cleanTarget == "" {
		return fmt.Errorf("invalid target entry path")
	}

	s.mu.RLock()
	var origEntry vfs.Entry
	found := false
	if len(s.layers) > 0 {
		cur := s.layers[len(s.layers)-1]
		for i := range cur.Entries {
			if strings.Trim(cur.Entries[i].Path, "/") == cleanTarget {
				origEntry = cur.Entries[i]
				found = true
				break
			}
		}
	}
	s.mu.RUnlock()
	if !found {
		return fmt.Errorf("entry %q not found in active archive", cleanTarget)
	}
	if origEntry.IsDir() || origEntry.IsSymlink() {
		return fmt.Errorf("cannot edit non-regular entry %q", cleanTarget)
	}

	payloadCopy := bytes.Clone(newBytes)
	mode := origEntry.Mode
	if mode == 0 || !mode.IsRegular() {
		mode = 0o644
	}
	newHdr := vfs.EntryHeader{
		Path:             cleanTarget,
		UncompressedSize: int64(len(payloadCopy)),
		ModTime:          time.Now(),
		Mode:             mode,
		UID:              origEntry.UID,
		GID:              origEntry.GID,
		Xattrs:           origEntry.Xattrs,
	}

	extra := []sourceFileItem{{
		hasMem:  true,
		memData: payloadCopy,
		hdr:     newHdr,
	}}
	return s.rewriteActiveInPlace(ctx, pwd, onProg, int64(len(payloadCopy)), nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		if strings.Trim(e.Path, "/") == cleanTarget {
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, extra, nil)
}

// ConvertOrEncryptActive converts ANY mounted archive (including read-only 7z/RAR/TAR or nested archives)
// into a target format (such as WinZip AE-2 AES-256 encrypted .zip, split volumes, or .tar.zst),
// or re-encrypts an open .zip archive in-place when job.InPlace is true.
func (s *Session) ConvertOrEncryptActive(
	ctx context.Context,
	job ConvertArchiveJob,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (PackResult, error) {
	if job.InPlace {
		writable, _, reason := s.CanMutateInPlace()
		if !writable {
			return PackResult{}, fmt.Errorf("cannot encrypt in-place: %s", reason)
		}
		var commentPtr *string
		if job.Comment != "" {
			c := job.Comment
			commentPtr = &c
		}
		wOpts := job.WriteOpts
		var entryCount int
		var rawSum int64
		err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, commentPtr, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
			entryCount++
			if e.UncompressedSize > 0 {
				rawSum += e.UncompressedSize
			}
			return true, entryToHeader(e)
		}, nil, &wOpts)
		if err != nil {
			return PackResult{}, err
		}
		return PackResult{
			OutputFiles:  []string{s.ActiveDiskPath()},
			EntriesCount: entryCount,
			RawBytes:     rawSum,
		}, nil
	}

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
		rawOut = newBufferedFileWriteCloser(f, 1<<20)
		outputList = []string{job.OutputPath}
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
		return PackResult{
			OutputFiles:  outputList,
			EntriesCount: len(entries),
			RawBytes:     writtenRaw.Load(),
		}, nil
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

	return PackResult{
		OutputFiles:  outputList,
		EntriesCount: len(entries),
		RawBytes:     sink.writtenBytes.Load(),
	}, nil
}

func (s *Session) rewriteActiveInPlace(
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
	if len(s.layers) != 1 || s.layers[0].DiskPath == "" {
		s.mu.RUnlock()
		return fmt.Errorf("no writable root archive mounted")
	}
	cur := s.layers[0]
	diskPath := cur.DiskPath
	archName := cur.Name
	reader := cur.Reader
	caps := reader.Caps()
	entries := slices.Clone(cur.Entries)
	comment := reader.Comment()
	s.mu.RUnlock()

	if overrideComment != nil {
		comment = *overrideComment
	}

	formatID, wOpts := inferRewriteFormat(diskPath, caps, entries)
	if overrideWriteOpts != nil {
		wOpts = *overrideWriteOpts
		wOpts.Password = bytes.Clone(overrideWriteOpts.Password)
	}
	defer clear(wOpts.Password)

	// Capture any password supplied during decryption so encrypted ZIP archives stay encrypted
	// automatically during Add/Delete/Rename unless overrideWriteOpts explicitly changes encryption.
	var capturedPwd []byte
	var pwdMu sync.Mutex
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

	var (
		keepIDs  []vfs.EntryID
		hdrByID  = make(map[vfs.EntryID]vfs.EntryHeader, len(entries))
		totalRaw = extraBytes
		hadCrypt bool
	)
	for i := range entries {
		e := &entries[i]
		if e.Flags&vfs.EntryFlagEncrypted != 0 {
			hadCrypt = true
		}
		keep, newHdr := transform(e)
		if !keep {
			continue
		}
		keepIDs = append(keepIDs, e.ID)
		hdrByID[e.ID] = newHdr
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

	// If existing ZIP entries were encrypted and we must either re-encrypt (overrideWriteOpts != nil)
	// or encrypt newly appended regular files, request and verify the password up-front (up to 32 attempts)
	// so newly appended files never mix a mismatched password with raw-copied existing entries.
	if overrideWriteOpts == nil && formatID == "zip" && hadCrypt && len(wOpts.Password) == 0 && hasRegularAppend {
		sampleID := vfs.EntryID(0)
		samplePath := ""
		hasSample := false
		for i := range entries {
			if entries[i].Flags&vfs.EntryFlagEncrypted != 0 && entries[i].Mode.IsRegular() {
				sampleID = entries[i].ID
				samplePath = entries[i].Path
				hasSample = true
				break
			}
		}
		var verifiedPwd []byte
		const maxPwdVerifyAttempts = 32
		for attempt := 1; attempt <= maxPwdVerifyAttempts; attempt++ {
			p, pErr := wrappingPwd(ctx, vfs.PasswordRequest{
				ArchiveName: archName,
				EntryPath:   samplePath,
				Attempt:     attempt,
				Scope:       vfs.PasswordForEntry,
			})
			if pErr != nil {
				return pErr
			}
			if !hasSample {
				verifiedPwd = p
				break
			}
			ok, vErr := verifyLocalZipPassword(ctx, diskPath, sampleID, p)
			if vErr != nil && !errors.Is(vErr, vfs.ErrInvalidPassword) && !errors.Is(vErr, vfs.ErrPasswordRequired) {
				clear(p)
				return vErr
			}
			if ok {
				verifiedPwd = p
				break
			}
			clear(p)
			if attempt == maxPwdVerifyAttempts {
				return vfs.ErrInvalidPassword
			}
		}
		wOpts.Encryption = vfs.EncryptAES256
		wOpts.Password = verifiedPwd
	}

	targetDiskPath := diskPath
	if resolved, rErr := filepath.EvalSymlinks(diskPath); rErr == nil && resolved != "" {
		targetDiskPath = resolved
	}
	dir := filepath.Dir(targetDiskPath)
	tmpFile, err := os.CreateTemp(dir, ".packvector-mutate-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	totalItems := len(keepIDs) + len(appendItems)
	s.telemetry.BeginTask(max(totalRaw, 1), int64(max(totalItems, 1)))
	defer s.telemetry.EndTask()

	aw, err := vfs.DefaultRegistry.Create(ctx, formatID, tmpFile, wOpts)
	if err != nil {
		return err
	}
	if comment != "" {
		_ = aw.SetComment(comment)
	}

	sink := &streamRewriteSink{
		aw:         aw,
		hdrByID:    hdrByID,
		archName:   archName,
		totalBytes: max(totalRaw, 1),
		totalItems: max(totalItems, 1),
		tel:        s.telemetry,
		onProg:     onProg,
	}
	if len(keepIDs) > 0 {
		rawCopier, canRawCopy := aw.(vfs.RawEntryCopier)
		if allowRawCopy && canRawCopy {
			var fallbackIDs []vfs.EntryID
			for _, id := range keepIDs {
				if err := ctx.Err(); err != nil {
					_ = aw.Close()
					return err
				}
				hdr := hdrByID[id]
				copied, rawB, rErr := rawCopier.CopyEntryRaw(ctx, reader, id, hdr)
				if rErr != nil {
					_ = aw.Close()
					return rErr
				}
				if copied {
					sink.addProgress(rawB, 1, "Raw-copying "+path.Base(strings.TrimSuffix(hdr.Path, "/"))+"...")
				} else {
					fallbackIDs = append(fallbackIDs, id)
				}
			}
			if len(fallbackIDs) > 0 {
				if err := reader.ExtractBatch(ctx, fallbackIDs, sink); err != nil {
					_ = aw.Close()
					return err
				}
			}
		} else if bw, ok := aw.(vfs.BatchArchiveWriter); ok && reader.Caps().Topology == vfs.TopologyRandomAccess {
			batchCh := make(chan vfs.BatchItem, min(len(keepIDs), 128))
			go func() {
				defer close(batchCh)
				for _, id := range keepIDs {
					entryID := id
					hdr := hdrByID[entryID]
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
				sink.addProgress(rawDelta, 1, "Processing across CPU cores...")
			}); err != nil {
				_ = aw.Close()
				return err
			}
		} else {
			if err := reader.ExtractBatch(ctx, keepIDs, sink); err != nil {
				_ = aw.Close()
				return err
			}
		}
	}

	if len(appendItems) > 0 {
		if bw, ok := aw.(vfs.BatchArchiveWriter); ok {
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
				sink.addProgress(rawDelta, 1, "Appending across CPU cores...")
			}); err != nil {
				_ = aw.Close()
				return err
			}
		} else {
			buf := vfs.GetLargeBuf()
			for _, item := range appendItems {
				if err := ctx.Err(); err != nil {
					vfs.PutLargeBuf(buf)
					_ = aw.Close()
					return err
				}
				ew, cErr := aw.CreateEntry(ctx, item.hdr)
				if cErr != nil {
					vfs.PutLargeBuf(buf)
					_ = aw.Close()
					return cErr
				}
				if item.hasMem && item.hdr.Mode.IsRegular() {
					n, wErr := ew.Write(item.memData)
					if wErr != nil {
						_ = ew.Close()
						vfs.PutLargeBuf(buf)
						_ = aw.Close()
						return wErr
					}
					sink.addProgress(int64(n), 1, "Updating "+path.Base(item.hdr.Path)+"...")
				} else if item.diskPath != "" && item.hdr.Mode.IsRegular() {
					sf, oErr := os.Open(item.diskPath)
					if oErr != nil {
						_ = ew.Close()
						vfs.PutLargeBuf(buf)
						_ = aw.Close()
						return oErr
					}
					n, cpErr := io.CopyBuffer(ew, sf, buf)
					_ = sf.Close()
					if cpErr != nil {
						_ = ew.Close()
						vfs.PutLargeBuf(buf)
						_ = aw.Close()
						return cpErr
					}
					sink.addProgress(n, 1, "Appending "+path.Base(item.hdr.Path)+"...")
				} else {
					sink.addProgress(0, 1, "Updating directory structure...")
				}
				if err := ew.Close(); err != nil {
					vfs.PutLargeBuf(buf)
					_ = aw.Close()
					return err
				}
			}
			vfs.PutLargeBuf(buf)
		}
	}

	if err := aw.Close(); err != nil {
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	// Preserve original file permissions when possible.
	if origInfo, stErr := os.Stat(targetDiskPath); stErr == nil {
		_ = os.Chmod(tmpPath, origInfo.Mode().Perm())
	}

	// Remount the updated archive cleanly with any known password (and recover original on rename failure).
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

	// Release active OS file handle before atomic rename (required on Windows, clean on Unix).
	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.mu.Unlock()

	if err := os.Rename(tmpPath, targetDiskPath); err != nil {
		_ = s.OpenRootFileWithProgress(context.WithoutCancel(ctx), diskPath, remountPwd, nil)
		return err
	}
	cleanupTmp = false

	return s.OpenRootFileWithProgress(context.WithoutCancel(ctx), diskPath, remountPwd, onProg)
}

func verifyLocalZipPassword(ctx context.Context, diskPath string, entryID vfs.EntryID, pwd []byte) (bool, error) {
	src, err := vfs.OpenLocalArchiveSource(diskPath)
	if err != nil {
		return false, err
	}
	defer src.Close()
	ar, err := vfs.DefaultRegistry.Open(ctx, src.Reader, vfs.OpenOptions{
		Name: src.LogicalName,
		Size: src.TotalSize,
		Password: func(_ context.Context, req vfs.PasswordRequest) ([]byte, error) {
			if req.Attempt > 1 {
				return nil, vfs.ErrInvalidPassword
			}
			return bytes.Clone(pwd), nil
		},
	})
	if err != nil {
		return false, err
	}
	defer ar.Close()
	rc, err := ar.OpenEntry(ctx, entryID)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, vfs.ErrInvalidPassword
	}
	defer rc.Close()
	_, err = io.Copy(io.Discard, rc)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, vfs.ErrInvalidPassword
	}
	return true, nil
}

func entryToHeader(e *vfs.Entry) vfs.EntryHeader {
	p := e.Path
	if e.IsDir() && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	var xattrs map[string][]byte
	if len(e.Xattrs) > 0 {
		xattrs = make(map[string][]byte, len(e.Xattrs))
		for k, v := range e.Xattrs {
			xattrs[k] = append([]byte(nil), v...)
		}
	}
	return vfs.EntryHeader{
		Path:             p,
		LinkTarget:       e.LinkTarget,
		UncompressedSize: max(e.UncompressedSize, 0),
		ModTime:          e.ModTime,
		Mode:             e.Mode,
		UID:              e.UID,
		GID:              e.GID,
		Xattrs:           xattrs,
	}
}

type streamRewriteSink struct {
	aw           vfs.ArchiveWriter
	hdrByID      map[vfs.EntryID]vfs.EntryHeader
	archName     string
	totalBytes   int64
	totalItems   int
	writtenBytes atomic.Int64
	writtenItems atomic.Int64
	lastEmitNs   atomic.Int64
	tel          *Telemetry
	onProg       LoadProgressFunc
	mu           sync.Mutex
}

func (s *streamRewriteSink) ThreadSafe() bool { return false }

func (s *streamRewriteSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	hdr, ok := s.hdrByID[entry.ID]
	if !ok {
		hdr = entryToHeader(entry)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ew, err := s.aw.CreateEntry(ctx, hdr)
	if err != nil {
		return err
	}
	var copied int64
	if r != nil && !entry.IsDir() && !entry.IsSymlink() && !entry.IsHardlink() {
		buf := vfs.GetLargeBuf()
		n, cpErr := io.CopyBuffer(ew, r, buf)
		vfs.PutLargeBuf(buf)
		copied = n
		if cpErr != nil {
			_ = ew.Close()
			return cpErr
		}
	}
	if err := ew.Close(); err != nil {
		return err
	}
	s.addProgress(copied, 1, "Repacking "+path.Base(strings.TrimSuffix(hdr.Path, "/"))+"...")
	return nil
}

func (s *streamRewriteSink) addProgress(bytesDelta, itemsDelta int64, stage string) {
	curB := s.writtenBytes.Add(bytesDelta)
	curI := int(s.writtenItems.Add(itemsDelta))
	if s.tel != nil {
		s.tel.Add(bytesDelta, itemsDelta)
	}
	if s.onProg == nil {
		return
	}
	now := time.Now().UnixNano()
	prev := s.lastEmitNs.Load()
	if curI < s.totalItems && now-prev < progressEmitIntervalNs {
		return
	}
	s.lastEmitNs.Store(now)
	pct := float32(curI) / float32(max(s.totalItems, 1)) * 88.0
	if s.totalBytes > 0 && curB > 0 {
		pct = float32(curB) / float32(s.totalBytes) * 88.0
	}
	s.onProg(LoadProgress{
		ArchiveName:  s.archName,
		Stage:        stage,
		Percent:      min(max(pct, 4), 92),
		BytesRead:    curB,
		BytesTotal:   s.totalBytes,
		EntriesFound: curI,
	})
}

// TestActiveIntegrity performs WinRAR-style multi-core decompression & CRC-32 integrity verification in memory.
func (s *Session) TestActiveIntegrity(
	ctx context.Context,
	targets []vfs.EntryID,
	onProg func(done, total int, bytesVerified int64),
) (TestIntegrityResult, error) {
	start := time.Now()
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return TestIntegrityResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	allEntries := slices.Clone(cur.Entries)
	s.mu.RUnlock()

	var testIDs []vfs.EntryID
	if len(targets) > 0 {
		for _, id := range targets {
			if int(id) < len(allEntries) && allEntries[id].Mode.IsRegular() {
				testIDs = append(testIDs, id)
			}
		}
	} else {
		for i := range allEntries {
			if allEntries[i].Mode.IsRegular() {
				testIDs = append(testIDs, allEntries[i].ID)
			}
		}
	}
	if len(testIDs) == 0 {
		return TestIntegrityResult{Elapsed: time.Since(start)}, nil
	}

	sink := &integrityVerifySink{
		total:  len(testIDs),
		onProg: onProg,
	}

	workers := max(runtime.GOMAXPROCS(0), 1)
	var runErr error

	switch reader.Caps().Topology {
	case vfs.TopologyRandomAccess:
		ordered := make([]*vfs.Entry, 0, len(testIDs))
		for _, id := range testIDs {
			ordered = append(ordered, &allEntries[id])
		}
		slices.SortFunc(ordered, func(a, b *vfs.Entry) int {
			if a.PhysicalOffset != b.PhysicalOffset {
				return cmp.Compare(a.PhysicalOffset, b.PhysicalOffset)
			}
			return cmp.Compare(a.ID, b.ID)
		})
		var (
			nextIdx atomic.Int64
			wg      sync.WaitGroup
		)
		wCount := min(workers, len(ordered))
		wg.Add(wCount)
		for range wCount {
			go func() {
				defer wg.Done()
				for {
					if ctx.Err() != nil {
						return
					}
					idx := int(nextIdx.Add(1) - 1)
					if idx >= len(ordered) {
						return
					}
					e := ordered[idx]
					rc, err := reader.OpenEntry(ctx, e.ID)
					if err != nil {
						sink.recordFailure(fmt.Sprintf("%s (open error: %v)", e.Path, err))
						continue
					}
					_ = sink.ConsumeEntry(ctx, e, rc)
					_ = rc.Close()
				}
			}()
		}
		wg.Wait()
		runErr = ctx.Err()
	default:
		runErr = reader.ExtractBatch(ctx, testIDs, sink)
	}

	sink.mu.Lock()
	failed := slices.Clone(sink.failed)
	sink.mu.Unlock()
	slices.Sort(failed)

	return TestIntegrityResult{
		TestedFiles:   int(sink.doneFiles.Load()),
		VerifiedBytes: sink.verifiedBytes.Load(),
		CRCChecked:    int(sink.crcChecked.Load()),
		FailedEntries: failed,
		Elapsed:       time.Since(start),
	}, runErr
}

type integrityVerifySink struct {
	total         int
	doneFiles     atomic.Int64
	verifiedBytes atomic.Int64
	crcChecked    atomic.Int64
	onProg        func(done, total int, bytesVerified int64)

	mu     sync.Mutex
	failed []string
}

func (s *integrityVerifySink) ThreadSafe() bool { return true }

func (s *integrityVerifySink) recordFailure(msg string) {
	s.mu.Lock()
	s.failed = append(s.failed, msg)
	s.mu.Unlock()
	done := int(s.doneFiles.Add(1))
	if s.onProg != nil && (done == s.total || done%16 == 0) {
		s.onProg(done, s.total, s.verifiedBytes.Load())
	}
}

func (s *integrityVerifySink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if r == nil || !entry.Mode.IsRegular() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	crcH := crc32.NewIEEE()
	buf := vfs.GetLargeBuf()
	n, err := io.CopyBuffer(crcH, r, buf)
	vfs.PutLargeBuf(buf)

	if err != nil {
		s.recordFailure(fmt.Sprintf("%s (corrupt stream: %v)", entry.Path, err))
		return nil
	}

	totalB := s.verifiedBytes.Add(n)
	if entry.Flags&vfs.EntryFlagHasCRC32 != 0 {
		s.crcChecked.Add(1)
		actual := crcH.Sum32()
		if actual != entry.CRC32 {
			s.recordFailure(fmt.Sprintf("%s (CRC-32 mismatch: expected %08X, got %08X)", entry.Path, entry.CRC32, actual))
			return nil
		}
	}

	done := int(s.doneFiles.Add(1))
	if s.onProg != nil && (done == s.total || done%16 == 0) {
		s.onProg(done, s.total, totalB)
	}
	return nil
}

// MovePathsInActive moves one or more files/folders into targetDir inside the active writable archive.
func (s *Session) MovePathsInActive(
	ctx context.Context,
	sourcePaths []string,
	targetDir string,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	cleanTarget := strings.Trim(strings.ReplaceAll(strings.TrimSpace(targetDir), "\\", "/"), "/")
	if strings.Contains(cleanTarget, "..") || strings.ContainsRune(cleanTarget, 0) {
		return 0, fmt.Errorf("invalid destination folder path %q", targetDir)
	}

	type moveMapping struct {
		oldPrefix string
		newPrefix string
	}
	var mappings []moveMapping
	seenOld := make(map[string]bool)
	for _, raw := range sourcePaths {
		cp := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if cp == "" || seenOld[cp] {
			continue
		}
		seenOld[cp] = true
		base := path.Base(cp)
		dst := base
		if cleanTarget != "" {
			dst = cleanTarget + "/" + base
		}
		if dst == cp {
			continue
		}
		if strings.HasPrefix(dst, cp+"/") {
			return 0, fmt.Errorf("cannot move folder %q into itself (%q)", cp, dst)
		}
		mappings = append(mappings, moveMapping{oldPrefix: cp, newPrefix: dst})
	}
	if len(mappings) == 0 {
		return 0, nil
	}

	// Verify target paths do not collide with unmoved entries.
	s.mu.RLock()
	if len(s.layers) > 0 {
		for i := range s.layers[0].Entries {
			cp := strings.Trim(s.layers[0].Entries[i].Path, "/")
			if cp == "" {
				continue
			}
			isMovedSource := false
			for _, m := range mappings {
				if cp == m.oldPrefix || strings.HasPrefix(cp, m.oldPrefix+"/") {
					isMovedSource = true
					break
				}
			}
			if isMovedSource {
				continue
			}
			for _, m := range mappings {
				if cp == m.newPrefix || strings.HasPrefix(cp, m.newPrefix+"/") {
					s.mu.RUnlock()
					return 0, fmt.Errorf("destination %q collides with existing entry %q", m.newPrefix, cp)
				}
			}
		}
	}
	s.mu.RUnlock()

	moved := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		hdr := entryToHeader(e)
		cp := strings.Trim(e.Path, "/")
		for _, m := range mappings {
			switch {
			case cp == m.oldPrefix:
				moved++
				if e.IsDir() {
					hdr.Path = m.newPrefix + "/"
				} else {
					hdr.Path = m.newPrefix
				}
				return true, hdr
			case strings.HasPrefix(cp, m.oldPrefix+"/"):
				moved++
				suffix := strings.TrimPrefix(cp, m.oldPrefix)
				if e.IsDir() {
					hdr.Path = m.newPrefix + suffix + "/"
				} else {
					hdr.Path = m.newPrefix + suffix
				}
				return true, hdr
			}
		}
		return true, hdr
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return moved, nil
}

// ChmodPathsInActive updates POSIX permission bits on matching entries inside the active writable archive.
func (s *Session) ChmodPathsInActive(
	ctx context.Context,
	targetPaths []string,
	perm fs.FileMode,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	targetSet := make(map[string]bool, len(targetPaths))
	for _, raw := range targetPaths {
		cp := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if cp != "" {
			targetSet[cp] = true
		}
	}
	if len(targetSet) == 0 {
		return 0, fmt.Errorf("no entries specified for chmod")
	}
	cleanPerm := perm.Perm()
	changed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		hdr := entryToHeader(e)
		cp := strings.Trim(e.Path, "/")
		if targetSet[cp] {
			hdr.Mode = (hdr.Mode &^ fs.ModePerm) | cleanPerm
			changed++
		}
		return true, hdr
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// CleanOSJunkInActive removes OS metadata junk files (.DS_Store, __MACOSX/**, ._*, Thumbs.db, desktop.ini,
// .Spotlight-V100/**, .Trashes/**, .fseventsd/**) from the active writable archive.
func (s *Session) CleanOSJunkInActive(
	ctx context.Context,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}
	removed := 0
	err := s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		if isOSMetadataJunkPath(e.Path) {
			removed++
			return false, vfs.EntryHeader{}
		}
		return true, entryToHeader(e)
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return removed, nil
}

func isOSMetadataJunkPath(entryPath string) bool {
	norm := strings.Trim(strings.ReplaceAll(entryPath, "\\", "/"), "/")
	if norm == "" {
		return false
	}
	segs := strings.Split(norm, "/")
	base := segs[len(segs)-1]
	lowerBase := strings.ToLower(base)
	for _, seg := range segs {
		switch seg {
		case "__MACOSX", ".Spotlight-V100", ".Trashes", ".fseventsd", ".TemporaryItems":
			return true
		}
	}
	if strings.HasPrefix(base, "._") && len(base) > 2 {
		return true
	}
	switch lowerBase {
	case ".ds_store", "thumbs.db", "ehthumbs.db", "desktop.ini":
		return true
	}
	return false
}

// PasswordBook maintains a bounded MRU list of passwords tried automatically before interactive prompting.
type PasswordBook struct {
	mu    sync.Mutex
	items []string
}

// NewPasswordBook constructs a PasswordBook preloaded with optional saved entries.
func NewPasswordBook(initial ...string) *PasswordBook {
	pb := &PasswordBook{}
	for _, p := range initial {
		pb.Remember(p)
	}
	return pb
}

// Remember inserts or promotes pwd to the front of the MRU password list (capped at 64 entries).
func (pb *PasswordBook) Remember(pwd string) {
	if pb == nil || pwd == "" {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	out := make([]string, 0, min(len(pb.items)+1, 64))
	out = append(out, pwd)
	for _, existing := range pb.items {
		if existing != pwd && len(out) < 64 {
			out = append(out, existing)
		}
	}
	pb.items = out
}

// Remove deletes pwd from the saved MRU list.
func (pb *PasswordBook) Remove(pwd string) {
	if pb == nil {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	pb.items = slices.DeleteFunc(pb.items, func(s string) bool { return s == pwd })
}

// Clear removes all saved passwords.
func (pb *PasswordBook) Clear() {
	if pb == nil {
		return
	}
	pb.mu.Lock()
	pb.items = nil
	pb.mu.Unlock()
}

// Replace overwrites the password book contents with entries (MRU order preserved, capped at 64).
func (pb *PasswordBook) Replace(entries []string) {
	if pb == nil {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, min(len(entries), 64))
	for _, e := range entries {
		if e != "" && !seen[e] && len(out) < 64 {
			seen[e] = true
			out = append(out, e)
		}
	}
	pb.items = out
}

// List returns a snapshot of saved passwords in MRU order.
func (pb *PasswordBook) List() []string {
	if pb == nil {
		return nil
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	return slices.Clone(pb.items)
}

// Provider builds a vfs.PasswordProvider that tries book entries on early attempts (capped cleanly at Attempt <= 32)
// and promotes interactively entered passwords into the book when promptFn succeeds.
func (pb *PasswordBook) Provider(promptFn vfs.PasswordProvider) vfs.PasswordProvider {
	return func(ctx context.Context, req vfs.PasswordRequest) ([]byte, error) {
		if req.Attempt > 32 {
			return nil, vfs.ErrInvalidPassword
		}
		if pb != nil {
			pb.mu.Lock()
			saved := slices.Clone(pb.items)
			pb.mu.Unlock()
			idx := req.Attempt - 1
			if req.Attempt >= 1 && idx < len(saved) && idx < 28 {
				return []byte(saved[idx]), nil
			}
		}
		if promptFn == nil {
			return nil, vfs.ErrPasswordRequired
		}
		sec, err := promptFn(ctx, req)
		if err != nil {
			return nil, err
		}
		if pb != nil && len(sec) > 0 {
			pb.Remember(string(sec))
		}
		return sec, nil
	}
}
