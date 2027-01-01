// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package bsa

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/pierrec/lz4/v4"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	bsaMagic            uint32 = 0x00415342 // "BSA\x00" little-endian
	bsaVersion104       uint32 = 104
	bsaVersion105       uint32 = 105
	bsaHeaderSize       int64  = 36
	bsaMaxEntries              = 500_000
	bsaMaxFolders              = 200_000
	bsaMaxNameBlockSize        = 64 << 20

	bsaFlagIncludeDirNames  uint32 = 0x0001
	bsaFlagIncludeFileNames uint32 = 0x0002
	bsaFlagCompressed       uint32 = 0x0004
	bsaFlagEmbedFileNames   uint32 = 0x0100

	bsaSizeCompressToggle uint32 = 1 << 30
	bsaSizeMask           uint32 = 0x3FFFFFFF
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Bethesda Softworks Archive (.bsa) v104/v105 files.
type Driver struct{}

func (Driver) ID() string           { return "bsa" }
func (Driver) Extensions() []string { return []string{".bsa"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 12 {
		if binary.LittleEndian.Uint32(p.Header[0:4]) == bsaMagic {
			ver := binary.LittleEndian.Uint32(p.Header[4:8])
			off := binary.LittleEndian.Uint32(p.Header[8:12])
			if (ver == bsaVersion104 || ver == bsaVersion105) && off == uint32(bsaHeaderSize) {
				if strings.HasSuffix(strings.ToLower(p.Name), ".bsa") {
					return 100
				}
				return 98
			}
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "bsa",
		MinLevel:     0,
		MaxLevel:     9,
		DefaultLevel: 6,
	}, true
}

type bsaEntryMeta struct {
	dataOffset int64
	packedSize int64
	compressed bool
	embedName  bool
}

type archiveReader struct {
	src     io.ReaderAt
	size    int64
	version uint32
	entries []vfs.Entry
	metas   []bsaEntryMeta
	workers int
}

func sanitizeBSAPath(raw string) (string, bool) {
	raw = strings.ReplaceAll(raw, "\\", "/")
	raw = strings.TrimLeft(raw, "/")
	clean := path.Clean("/" + raw)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." {
		return "", false
	}
	return clean, true
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("bsa: nil reader")
	}
	if opts.Size < bsaHeaderSize {
		return nil, vfs.ErrUnsupportedFormat
	}

	var hdr [36]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(hdr[0:4]) != bsaMagic {
		return nil, vfs.ErrUnsupportedFormat
	}
	version := binary.LittleEndian.Uint32(hdr[4:8])
	if version != bsaVersion104 && version != bsaVersion105 {
		return nil, fmt.Errorf("bsa: unsupported version %d", version)
	}
	hdrOff := binary.LittleEndian.Uint32(hdr[8:12])
	if int64(hdrOff) != bsaHeaderSize {
		return nil, vfs.ErrCorruptArchive
	}

	archFlags := binary.LittleEndian.Uint32(hdr[12:16])
	folderCount := binary.LittleEndian.Uint32(hdr[16:20])
	fileCount := binary.LittleEndian.Uint32(hdr[20:24])
	totalFolderNameLen := binary.LittleEndian.Uint32(hdr[24:28])
	totalFileNameLen := binary.LittleEndian.Uint32(hdr[28:32])

	if folderCount > bsaMaxFolders || fileCount > bsaMaxEntries {
		return nil, vfs.ErrCorruptArchive
	}
	if uint64(totalFolderNameLen) > bsaMaxNameBlockSize || uint64(totalFileNameLen) > bsaMaxNameBlockSize {
		return nil, vfs.ErrCorruptArchive
	}

	folderRecSize := int64(16)
	if version == bsaVersion105 {
		folderRecSize = 24
	}
	folderTableBytes := int64(folderCount) * folderRecSize
	if bsaHeaderSize+folderTableBytes > opts.Size {
		return nil, vfs.ErrCorruptArchive
	}

	type folderRec struct {
		count  uint32
		offset uint64
	}
	folders := make([]folderRec, folderCount)
	if folderTableBytes > 0 {
		ftBuf, err := vfs.ReadBytesZeroCopy(r, bsaHeaderSize, folderTableBytes)
		if err != nil {
			return nil, err
		}
		for i := range folderCount {
			base := int64(i) * folderRecSize
			if version == bsaVersion105 {
				folders[i] = folderRec{
					count:  binary.LittleEndian.Uint32(ftBuf[base+8 : base+12]),
					offset: binary.LittleEndian.Uint64(ftBuf[base+16 : base+24]),
				}
			} else {
				folders[i] = folderRec{
					count:  binary.LittleEndian.Uint32(ftBuf[base+8 : base+12]),
					offset: uint64(binary.LittleEndian.Uint32(ftBuf[base+12 : base+16])),
				}
			}
		}
	}

	hasDirNames := archFlags&bsaFlagIncludeDirNames != 0
	hasFileNames := archFlags&bsaFlagIncludeFileNames != 0
	defaultComp := archFlags&bsaFlagCompressed != 0
	embedNames := archFlags&bsaFlagEmbedFileNames != 0

	// Compute the file record block size: sum of folder name prefixes (if present) + fileCount*16.
	fileBlockStart := bsaHeaderSize + folderTableBytes
	fileBlockLen := int64(fileCount) * 16
	if hasDirNames {
		// Each folder has a 1-byte length prefix + (totalFolderNameLen includes null terminators).
		fileBlockLen += int64(folderCount) + int64(totalFolderNameLen)
	}
	if fileBlockStart+fileBlockLen+int64(totalFileNameLen) > opts.Size {
		return nil, vfs.ErrCorruptArchive
	}

	var fileBlock []byte
	if fileBlockLen > 0 {
		var err error
		fileBlock, err = vfs.ReadBytesZeroCopy(r, fileBlockStart, fileBlockLen)
		if err != nil {
			return nil, err
		}
	}

	var fileNames []string
	if hasFileNames && totalFileNameLen > 0 {
		nameBuf, err := vfs.ReadBytesZeroCopy(r, fileBlockStart+fileBlockLen, int64(totalFileNameLen))
		if err != nil {
			return nil, err
		}
		fileNames = make([]string, 0, fileCount)
		start := 0
		for i := 0; i < len(nameBuf); i++ {
			if nameBuf[i] == 0 {
				fileNames = append(fileNames, string(nameBuf[start:i]))
				start = i + 1
			}
		}
	}

	entries := make([]vfs.Entry, 0, fileCount)
	metas := make([]bsaEntryMeta, 0, fileCount)
	cursor := 0
	fileIdx := 0

	for fi, f := range folders {
		dirName := ""
		if hasDirNames {
			if cursor >= len(fileBlock) {
				return nil, vfs.ErrCorruptArchive
			}
			nLen := int(fileBlock[cursor])
			cursor++
			if cursor+nLen > len(fileBlock) {
				return nil, vfs.ErrCorruptArchive
			}
			rawDir := fileBlock[cursor : cursor+nLen]
			cursor += nLen
			dirName = strings.TrimRight(string(rawDir), "\x00")
		} else {
			dirName = fmt.Sprintf("folder_%04d", fi)
		}

		for range f.count {
			if cursor+16 > len(fileBlock) {
				return nil, vfs.ErrCorruptArchive
			}
			rawSize := binary.LittleEndian.Uint32(fileBlock[cursor+8 : cursor+12])
			dataOff := int64(binary.LittleEndian.Uint32(fileBlock[cursor+12 : cursor+16]))
			cursor += 16

			packedSize := int64(rawSize & bsaSizeMask)
			compressed := defaultComp
			if rawSize&bsaSizeCompressToggle != 0 {
				compressed = !compressed
			}

			fileName := fmt.Sprintf("file_%06d.bin", fileIdx)
			if fileIdx < len(fileNames) && fileNames[fileIdx] != "" {
				fileName = fileNames[fileIdx]
			}
			fileIdx++

			if dataOff < bsaHeaderSize || dataOff+packedSize > opts.Size {
				return nil, vfs.ErrCorruptArchive
			}

			fullPath := fileName
			if dirName != "" && dirName != "." {
				fullPath = dirName + "/" + fileName
			}
			cleanPath, ok := sanitizeBSAPath(fullPath)
			if !ok {
				continue
			}

			uncompSize := packedSize
			method := "Store"
			if compressed {
				method = "Zlib"
				if version == bsaVersion105 {
					method = "LZ4/Zlib"
				}
				// Peek uncompressed size header if available.
				peekOff := dataOff
				if embedNames && packedSize > 1 {
					var b [1]byte
					if _, err := r.ReadAt(b[:], peekOff); err == nil {
						peekOff += 1 + int64(b[0])
					}
				}
				if peekOff+4 <= dataOff+packedSize {
					var szBuf [4]byte
					if _, err := r.ReadAt(szBuf[:], peekOff); err == nil {
						uncompSize = int64(binary.LittleEndian.Uint32(szBuf[:]))
					}
				}
			} else if embedNames && packedSize > 1 {
				var b [1]byte
				if _, err := r.ReadAt(b[:], dataOff); err == nil {
					skip := 1 + int64(b[0])
					if skip <= packedSize {
						uncompSize = packedSize - skip
					}
				}
			}

			var flags vfs.EntryFlags = vfs.EntryFlagRawUTF8
			if vfs.LooksLikeNestedArchive(cleanPath) {
				flags |= vfs.EntryFlagNestedHint
			}
			id := vfs.EntryID(len(entries))
			entries = append(entries, vfs.Entry{
				ID:               id,
				RawName:          []byte(cleanPath),
				Path:             cleanPath,
				UncompressedSize: uncompSize,
				CompressedSize:   packedSize,
				PhysicalOffset:   dataOff,
				Mode:             0o644,
				UID:              -1,
				GID:              -1,
				Method:           method,
				Flags:            flags,
			})
			metas = append(metas, bsaEntryMeta{
				dataOffset: dataOff,
				packedSize: packedSize,
				compressed: compressed,
				embedName:  embedNames,
			})
			if opts.OnEntryIndexed != nil && len(entries)%4096 == 0 {
				opts.OnEntryIndexed(len(entries))
			}
		}
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = min(max(runtime.GOMAXPROCS(0), 1), 8)
	}
	return &archiveReader{
		src:     r,
		size:    opts.Size,
		version: version,
		entries: entries,
		metas:   metas,
		workers: workers,
	}, nil
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "bsa",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return fmt.Sprintf("BSA v%d", r.version) }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) openMetaReader(m bsaEntryMeta) (io.ReadCloser, error) {
	off := m.dataOffset
	rem := m.packedSize
	if m.embedName {
		if rem < 1 {
			return nil, vfs.ErrCorruptArchive
		}
		var b [1]byte
		if _, err := r.src.ReadAt(b[:], off); err != nil {
			return nil, err
		}
		skip := 1 + int64(b[0])
		if skip > rem {
			return nil, vfs.ErrCorruptArchive
		}
		off += skip
		rem -= skip
	}
	if !m.compressed {
		return io.NopCloser(io.NewSectionReader(r.src, off, rem)), nil
	}
	if rem < 4 {
		return nil, vfs.ErrCorruptArchive
	}
	var szBuf [4]byte
	if _, err := r.src.ReadAt(szBuf[:], off); err != nil {
		return nil, err
	}
	origSize := int64(binary.LittleEndian.Uint32(szBuf[:]))
	off += 4
	rem -= 4

	// Detect LZ4 frame magic (0x184D2204) for BSA v105, otherwise zlib.
	if rem >= 4 {
		var magic [4]byte
		if _, err := r.src.ReadAt(magic[:], off); err == nil && binary.LittleEndian.Uint32(magic[:]) == 0x184D2204 {
			lzr := lz4.NewReader(io.NewSectionReader(r.src, off, rem))
			return io.NopCloser(io.LimitReader(lzr, origSize)), nil
		}
	}
	zr, err := zlib.NewReader(io.NewSectionReader(r.src, off, rem))
	if err != nil {
		return nil, err
	}
	return &limitedReadCloser{Reader: io.LimitReader(zr, origSize), Closer: zr}, nil
}

type limitedReadCloser struct {
	io.Reader
	io.Closer
}

func (r *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.metas) {
		return nil, vfs.ErrEntryNotFound
	}
	return r.openMetaReader(r.metas[id])
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	var ids []vfs.EntryID
	if len(targets) == 0 {
		ids = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			ids[i] = vfs.EntryID(i)
		}
	} else {
		ids = slices.Clone(targets)
	}
	slices.SortFunc(ids, func(a, b vfs.EntryID) int {
		if int(a) >= len(r.metas) || int(b) >= len(r.metas) {
			return int(a) - int(b)
		}
		if r.metas[a].dataOffset < r.metas[b].dataOffset {
			return -1
		}
		if r.metas[a].dataOffset > r.metas[b].dataOffset {
			return 1
		}
		return 0
	})

	if !sink.ThreadSafe() || r.workers <= 1 || len(ids) <= 4 {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			if int(id) >= len(r.entries) {
				continue
			}
			entry := r.entries[id]
			rc, err := r.openMetaReader(r.metas[id])
			if err != nil {
				return err
			}
			err = sink.ConsumeEntry(ctx, &entry, rc)
			_ = rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}

	ctxRun, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan vfs.EntryID, min(len(ids), r.workers*4))
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	setErr := func(err error) {
		if err != nil {
			errOnce.Do(func() {
				firstErr = err
				cancel()
			})
		}
	}
	for range r.workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctxRun.Err() != nil {
					return
				}
				if int(id) >= len(r.entries) {
					continue
				}
				entry := r.entries[id]
				rc, err := r.openMetaReader(r.metas[id])
				if err != nil {
					setErr(err)
					return
				}
				err = sink.ConsumeEntry(ctxRun, &entry, rc)
				_ = rc.Close()
				if err != nil {
					setErr(err)
					return
				}
			}
		}()
	}
	for _, id := range ids {
		if ctxRun.Err() != nil {
			break
		}
		jobs <- id
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// bsaHash computes the canonical Bethesda BSA v104/v105 64-bit hash for a folder or file name.
func bsaHash(name, ext string) uint64 {
	name = strings.ToLower(strings.ReplaceAll(name, "/", "\\"))
	ext = strings.ToLower(ext)
	var hash1 uint64
	if len(name) > 0 {
		last := byte(name[len(name)-1])
		var prev2 byte
		if len(name) >= 3 {
			prev2 = name[len(name)-2]
		}
		hash1 = uint64(last) | (uint64(prev2) << 8) | (uint64(len(name)) << 16) | (uint64(name[0]) << 24)
		switch ext {
		case ".kf":
			hash1 |= 0x80
		case ".nif":
			hash1 |= 0x8000
		case ".dds":
			hash1 |= 0x8080
		case ".wav":
			hash1 |= 0x80000000
		}
	}
	var hash2 uint32
	if len(name) > 3 {
		for i := 1; i < len(name)-2; i++ {
			hash2 = hash2*0x1003F + uint32(name[i])
		}
	}
	var hash3 uint32
	for i := 0; i < len(ext); i++ {
		hash3 = hash3*0x1003F + uint32(ext[i])
	}
	return (uint64(hash2+hash3) << 32) | hash1
}

// Keep bytes import used by writer/tests.
var _ = bytes.NewReader
