// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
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

func sniffRewriteCodec(entries []vfs.Entry, maxSamples int, defaultCodec string, match func(lowerMethod string, e *vfs.Entry) string) string {
	sampled := 0
	for i := range len(entries) {
		e := &entries[i]
		if e.IsDir() || e.UncompressedSize == 0 {
			continue
		}
		if e.Method == "RPM/Header" {
			continue
		}
		if c := match(strings.ToLower(e.Method), e); c != "" && c != defaultCodec {
			return c
		}
		sampled++
		if sampled >= maxSamples {
			break
		}
	}
	return defaultCodec
}

func inferRewriteFormat(diskPath string, caps vfs.ReaderCaps, entries []vfs.Entry) (formatID string, opts vfs.WriteOptions) {
	fid := strings.ToLower(caps.FormatID)
	lowerDisk := strings.ToLower(diskPath)
	switch {
	case strings.HasSuffix(lowerDisk, ".tar.z") || strings.HasSuffix(lowerDisk, ".taz"):
		return "tar", vfs.WriteOptions{CodecID: "compress"}
	case strings.HasSuffix(lowerDisk, ".tar.lzma") || strings.HasSuffix(lowerDisk, ".tlz"):
		return "tar", vfs.WriteOptions{CodecID: "lzma", Level: 5}
	case fid == "zip":
		codec := sniffRewriteCodec(entries, 64, "deflate", func(m string, _ *vfs.Entry) string {
			switch {
			case strings.Contains(m, "zstd"):
				return "zstd"
			case strings.Contains(m, "bzip2"):
				return "bzip2"
			case strings.Contains(m, "lzma"):
				return "lzma"
			case strings.Contains(m, "xz"):
				return "xz"
			}
			return ""
		})
		return "zip", vfs.WriteOptions{CodecID: codec, Level: 6}
	case fid == "7z":
		codec := sniffRewriteCodec(entries, 64, "lzma2", func(m string, _ *vfs.Entry) string {
			switch {
			case strings.Contains(m, "lzma2"):
				return "lzma2"
			case strings.Contains(m, "lzma"):
				return "lzma"
			case strings.Contains(m, "zstd"):
				return "zstd"
			case strings.Contains(m, "brotli"):
				return "brotli"
			case strings.Contains(m, "bzip2"):
				return "bzip2"
			case strings.Contains(m, "deflate"):
				return "deflate"
			case strings.Contains(m, "lz4"):
				return "lz4"
			case strings.Contains(m, "copy") || strings.Contains(m, "store"):
				return "store"
			}
			return ""
		})
		wOpts := vfs.WriteOptions{
			CodecID:        codec,
			Level:          5,
			Solid:          caps.Topology == vfs.TopologySolidStream,
			EncryptHeaders: caps.HeaderEncrypted,
		}
		if caps.HeaderEncrypted {
			wOpts.Encryption = vfs.EncryptAES256
		}
		return "7z", wOpts
	case fid == "wim":
		codec := sniffRewriteCodec(entries, 32, "xpress", func(m string, _ *vfs.Entry) string {
			if strings.Contains(m, "store") || strings.Contains(m, "none") {
				return "store"
			}
			return ""
		})
		lvl := 5
		if codec == "store" {
			lvl = 0
		}
		return "wim", vfs.WriteOptions{CodecID: codec, Level: lvl}
	case fid == "cab":
		codec := sniffRewriteCodec(entries, 32, "mszip", func(m string, _ *vfs.Entry) string {
			if strings.Contains(m, "none") || strings.Contains(m, "store") {
				return "store"
			}
			return ""
		})
		lvl := 6
		if codec == "store" {
			lvl = 0
		}
		return "cab", vfs.WriteOptions{CodecID: codec, Level: lvl}
	case fid == "iso", fid == "udf":
		return fid, vfs.WriteOptions{}
	case fid == "xar":
		codec := sniffRewriteCodec(entries, 32, "zlib", func(m string, _ *vfs.Entry) string {
			switch {
			case strings.Contains(m, "xz"):
				return "xz"
			case strings.Contains(m, "bzip2"):
				return "bzip2"
			case strings.Contains(m, "store") || strings.Contains(m, "none"):
				return "store"
			}
			return ""
		})
		lvl := 6
		if codec == "store" {
			lvl = 0
		} else if codec != "zlib" {
			lvl = 5
		}
		return "xar", vfs.WriteOptions{CodecID: codec, Level: lvl}
	case fid == "deb":
		codec := sniffRewriteCodec(entries, 32, "zstd", func(m string, _ *vfs.Entry) string {
			switch {
			case strings.Contains(m, "gzip"):
				return "gzip"
			case strings.Contains(m, "xz"):
				return "xz"
			case strings.Contains(m, "store") || strings.Contains(m, "none"):
				return "store"
			}
			return ""
		})
		lvl := 3
		if codec == "store" {
			lvl = 0
		} else if codec != "zstd" {
			lvl = 5
		}
		return "deb", vfs.WriteOptions{CodecID: codec, Level: lvl}
	case fid == "rpm":
		codec := sniffRewriteCodec(entries, 32, "zstd", func(m string, _ *vfs.Entry) string {
			switch {
			case strings.Contains(m, "gzip"):
				return "gzip"
			case strings.Contains(m, "xz"):
				return "xz"
			case strings.Contains(m, "bzip2"):
				return "bzip2"
			case strings.Contains(m, "lzma"):
				return "lzma"
			case strings.Contains(m, "store") || strings.Contains(m, "none"):
				return "store"
			}
			return ""
		})
		lvl := 5
		if codec == "store" {
			lvl = 0
		}
		return "rpm", vfs.WriteOptions{CodecID: codec, Level: lvl}
	case fid == "lzh", fid == "arj":
		codec := sniffRewriteCodec(entries, 32, "", func(m string, _ *vfs.Entry) string {
			if strings.Contains(m, "lh0") || strings.Contains(m, "m0") || strings.Contains(m, "store") {
				return "store"
			}
			return ""
		})
		lvl := 5
		if codec == "store" {
			lvl = 0
		}
		return fid, vfs.WriteOptions{CodecID: codec, Level: lvl}
	case fid == "squashfs":
		codec := sniffRewriteCodec(entries, 32, "gzip", func(m string, _ *vfs.Entry) string {
			switch {
			case strings.Contains(m, "zstd"):
				return "zstd"
			case strings.Contains(m, "xz"):
				return "xz"
			case strings.Contains(m, "lz4"):
				return "lz4"
			case strings.Contains(m, "store") || strings.Contains(m, "none"):
				return "store"
			}
			return ""
		})
		lvl := 5
		if codec == "store" {
			lvl = 0
		}
		return "squashfs", vfs.WriteOptions{CodecID: codec, Level: lvl}
	case fid == "cfb", fid == "erofs", fid == "ext4", fid == "fat", fid == "exfat", fid == "hfsplus", fid == "ntfs", fid == "ar":
		return fid, vfs.WriteOptions{}
	case fid == "tar", fid == "cpio":
		return fid, vfs.WriteOptions{}
	case strings.HasPrefix(fid, "tar."):
		return "tar", vfs.WriteOptions{CodecID: strings.TrimPrefix(fid, "tar."), Level: 5}
	case strings.HasPrefix(fid, "cpio."):
		return "cpio", vfs.WriteOptions{CodecID: strings.TrimPrefix(fid, "cpio."), Level: 5}
	}
	if fid != "" && fid != "rawstream" {
		if drv, ok := vfs.DefaultRegistry.Driver(fid); ok {
			if wc, writable := drv.WriterCaps(); writable && wc.FormatID != "" {
				return fid, vfs.WriteOptions{Level: wc.DefaultLevel}
			}
		}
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
		if formatTarget == "zip" {
			rawOut = f
		} else {
			rawOut = newBufferedFileWriteCloser(f, 1<<20)
		}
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
	return s.rewriteLayeredInPlace(ctx, pwd, onProg, extraBytes, overrideComment, transform, appendItems, overrideWriteOpts)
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
	copyBuf      []byte
	mu           sync.Mutex
}

func (s *streamRewriteSink) ThreadSafe() bool { return false }

func (s *streamRewriteSink) close() {
	if s.copyBuf != nil {
		vfs.PutLargeBuf(s.copyBuf)
		s.copyBuf = nil
	}
}

func copyBufferDirect(dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			for off := 0; off < n; {
				nw, wErr := dst.Write(buf[off:n])
				if nw > 0 {
					off += nw
					total += int64(nw)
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
		if s.copyBuf == nil {
			s.copyBuf = vfs.GetLargeBuf()
		}
		n, cpErr := copyBufferDirect(ew, r, s.copyBuf)
		copied = n
		if cpErr != nil {
			_ = ew.Close()
			return cpErr
		}
	}
	if err := ew.Close(); err != nil {
		return err
	}
	if s.onProg != nil {
		s.addProgress(copied, 1, "Repacking "+path.Base(strings.TrimSuffix(hdr.Path, "/"))+"...")
	} else {
		s.addProgress(copied, 1, "")
	}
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
