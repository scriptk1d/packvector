// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// VolumePart represents one opened random-access volume segment.
type VolumePart struct {
	Name   string
	Reader io.ReaderAt
	Closer io.Closer
	Size   int64
}

// VolumeOpener abstracts opening sibling parts of a multi-volume archive.
type VolumeOpener interface {
	OpenVolume(name string) (VolumePart, error)
}

// OSVolumeOpener resolves sibling volume files from a local directory.
type OSVolumeOpener struct {
	Dir string
}

func (o OSVolumeOpener) OpenVolume(name string) (VolumePart, error) {
	full := filepath.Join(o.Dir, filepath.Base(name))
	f, err := os.Open(full)
	if err != nil {
		return VolumePart{}, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return VolumePart{}, err
	}
	return VolumePart{
		Name:   filepath.Base(name),
		Reader: f,
		Closer: f,
		Size:   st.Size(),
	}, nil
}

// MultiVolumeReaderAt concatenates multiple ordered VolumePart segments into a unified io.ReaderAt.
type MultiVolumeReaderAt struct {
	parts   []VolumePart
	offsets []int64 // Cumulative starting offset of each part
	total   int64
	once    sync.Once
}

// NewMultiVolumeReaderAt builds a virtual contiguous random-access reader over ordered parts.
func NewMultiVolumeReaderAt(parts []VolumePart) *MultiVolumeReaderAt {
	offsets := make([]int64, len(parts))
	var acc int64
	for i, p := range parts {
		offsets[i] = acc
		acc += p.Size
	}
	return &MultiVolumeReaderAt{
		parts:   parts,
		offsets: offsets,
		total:   acc,
	}
}

// TotalSize returns the combined byte size across all volumes.
func (m *MultiVolumeReaderAt) TotalSize() int64 { return m.total }

// VolumeCount returns the number of concatenated volume parts.
func (m *MultiVolumeReaderAt) VolumeCount() int { return len(m.parts) }

// PartOffsets returns a copy of the cumulative starting global byte offsets of each volume part.
func (m *MultiVolumeReaderAt) PartOffsets() []int64 {
	return append([]int64(nil), m.offsets...)
}

// PartSizes returns the byte lengths of each volume part in order.
func (m *MultiVolumeReaderAt) PartSizes() []int64 {
	out := make([]int64, len(m.parts))
	for i, p := range m.parts {
		out[i] = p.Size
	}
	return out
}

// ReadAt reads across volume boundaries transparently.
func (m *MultiVolumeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("vfs: negative ReadAt offset %d", off)
	}
	if off >= m.total {
		return 0, io.EOF
	}

	idx := sort.Search(len(m.offsets), func(i int) bool {
		return m.offsets[i]+m.parts[i].Size > off
	})

	var totalRead int
	curOff := off
	for len(p) > 0 && idx < len(m.parts) {
		part := m.parts[idx]
		partOff := curOff - m.offsets[idx]
		avail := part.Size - partOff
		chunk := p
		if int64(len(chunk)) > avail {
			chunk = p[:avail]
		}
		n, err := part.Reader.ReadAt(chunk, partOff)
		totalRead += n
		curOff += int64(n)
		p = p[n:]
		if err != nil && err != io.EOF {
			return totalRead, err
		}
		if int64(n) < avail {
			break
		}
		idx++
	}
	if len(p) > 0 && curOff >= m.total {
		return totalRead, io.EOF
	}
	return totalRead, nil
}

// Close closes all underlying volume handles once.
func (m *MultiVolumeReaderAt) Close() error {
	var firstErr error
	m.once.Do(func() {
		for _, p := range m.parts {
			if p.Closer != nil {
				if err := p.Closer.Close(); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
	})
	return firstErr
}

// SplitVolumeWriter splits sequential archive output across fixed-size volume files (.001, .002, ...).
type SplitVolumeWriter struct {
	basePath   string
	limitBytes int64
	volIndex   int
	curBytes   int64
	curFile    *os.File
	paths      []string
}

// NewSplitVolumeWriter creates an io.WriteCloser that rotates volume files every limitBytes.
func NewSplitVolumeWriter(basePath string, limitBytes int64) (*SplitVolumeWriter, error) {
	if limitBytes <= 0 {
		return nil, fmt.Errorf("vfs: split volume size must be positive")
	}
	w := &SplitVolumeWriter{
		basePath:   basePath,
		limitBytes: limitBytes,
	}
	if err := w.rotate(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *SplitVolumeWriter) rotate() error {
	if w.curFile != nil {
		if err := w.curFile.Close(); err != nil {
			return err
		}
	}
	w.volIndex++
	partPath := fmt.Sprintf("%s.%03d", w.basePath, w.volIndex)
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	w.curFile = f
	w.curBytes = 0
	w.paths = append(w.paths, partPath)
	return nil
}

func (w *SplitVolumeWriter) Write(p []byte) (int, error) {
	var written int
	for len(p) > 0 {
		rem := w.limitBytes - w.curBytes
		if rem <= 0 {
			if err := w.rotate(); err != nil {
				return written, err
			}
			rem = w.limitBytes
		}
		chunk := p
		if int64(len(chunk)) > rem {
			chunk = p[:rem]
		}
		n, err := w.curFile.Write(chunk)
		written += n
		w.curBytes += int64(n)
		p = p[n:]
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func (w *SplitVolumeWriter) Close() error {
	if w.curFile == nil {
		return nil
	}
	err := w.curFile.Close()
	w.curFile = nil
	return err
}

// CreatedVolumes returns all volume paths generated so far.
func (w *SplitVolumeWriter) CreatedVolumes() []string {
	return append([]string(nil), w.paths...)
}

// DefaultSFXScanLimit bounds leading stub scanning for self-extracting executables (1 MiB).
const DefaultSFXScanLimit int64 = 1 << 20

// LocalArchiveSource holds an opened single-file or automatically stitched split-volume source.
type LocalArchiveSource struct {
	Reader      io.ReaderAt
	Closer      io.Closer
	LogicalName string   // Filename with split suffix removed (e.g. "backup.tar.zst") for driver probing
	DisplayName string   // Human-facing archive name (e.g. "backup.tar.zst.001")
	TotalSize   int64    // Total byte length across all stitched volumes
	VolumeCount int      // Number of stitched parts (1 for normal single-file archives)
	VolumePaths []string // Ordered physical volume file paths on disk
}

// Close releases all open OS file descriptors associated with this source.
func (s *LocalArchiveSource) Close() error {
	if s == nil || s.Closer == nil {
		return nil
	}
	return s.Closer.Close()
}

// OpenLocalArchiveSource opens filePath and automatically discovers and stitches multi-volume split sets:
//   - Numeric split parts (.001, .002, ..., even when opening a non-first part like .002)
//   - WinZip split parts (.z01, .z02, ..., .zip)
//
// If a split set has a missing volume (e.g. .001 and .003 exist without .002), ErrMissingVolume is returned.
func OpenLocalArchiveSource(filePath string) (*LocalArchiveSource, error) {
	dir := filepath.Dir(filePath)
	baseName := filepath.Base(filePath)

	// 1. Detect numeric split suffix (.<digits>, length >= 3, e.g. .001, .002, .0001).
	if stem, digits, ok := splitNumericSuffix(baseName); ok {
		return openNumericSplitVolumes(dir, stem, len(digits))
	}

	// 2. Detect WinZip split suffix (.z01, .z02, ...) or .zip with sibling .z01 (case-insensitive).
	if stem, _, ok := parseWinZipPartName(baseName); ok {
		return openWinZipSplitVolumes(dir, stem, baseName)
	}
	if len(baseName) > 4 && strings.EqualFold(baseName[len(baseName)-4:], ".zip") {
		stem := baseName[:len(baseName)-4]
		if hasWinZipSplitSibling(dir, stem) {
			return openWinZipSplitVolumes(dir, stem, baseName)
		}
	}

	// 3. Standard single-file archive.
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	fastR, mErr := OpenFastReaderAt(f, st.Size())
	if mErr != nil {
		_ = f.Close()
		return nil, mErr
	}
	return &LocalArchiveSource{
		Reader:      fastR,
		Closer:      fastR,
		LogicalName: baseName,
		DisplayName: baseName,
		TotalSize:   st.Size(),
		VolumeCount: 1,
		VolumePaths: []string{filePath},
	}, nil
}

func splitNumericSuffix(name string) (stem string, digits string, ok bool) {
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || dot >= len(name)-1 {
		return "", "", false
	}
	ext := name[dot+1:]
	if len(ext) < 3 || len(ext) > 5 {
		return "", "", false
	}
	for i := 0; i < len(ext); i++ {
		if ext[i] < '0' || ext[i] > '9' {
			return "", "", false
		}
	}
	seq, err := strconv.Atoi(ext)
	if err != nil || seq <= 0 {
		return "", "", false
	}
	return name[:dot], ext, true
}

func openNumericSplitVolumes(dir, stem string, width int) (*LocalArchiveSource, error) {
	fmtSpec := fmt.Sprintf("%%s.%%0%dd", width)
	firstName := fmt.Sprintf(fmtSpec, stem, 1)
	firstPath := filepath.Join(dir, firstName)
	if _, err := os.Stat(firstPath); err != nil {
		return nil, fmt.Errorf("%w: missing first volume %s", ErrMissingVolume, firstName)
	}

	// Scan directory to detect any missing gap (e.g. .001 + .003 without .002).
	highestSeq := 1
	if entries, err := os.ReadDir(dir); err == nil {
		prefix := stem + "."
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			en := de.Name()
			if !strings.HasPrefix(en, prefix) {
				continue
			}
			tail := en[len(prefix):]
			if len(tail) != width {
				continue
			}
			if seq, convErr := strconv.Atoi(tail); convErr == nil && seq > highestSeq {
				highestSeq = seq
			}
		}
	}

	var (
		parts     []VolumePart
		paths     []string
		openFiles []*os.File
	)
	closeOpened := func() {
		for _, f := range openFiles {
			_ = f.Close()
		}
	}

	for seq := 1; seq <= highestSeq; seq++ {
		partName := fmt.Sprintf(fmtSpec, stem, seq)
		partPath := filepath.Join(dir, partName)
		f, err := os.Open(partPath)
		if err != nil {
			closeOpened()
			return nil, fmt.Errorf("%w: missing volume %s", ErrMissingVolume, partName)
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			closeOpened()
			return nil, err
		}
		openFiles = append(openFiles, f)
		paths = append(paths, partPath)
		parts = append(parts, VolumePart{
			Name:   partName,
			Reader: f,
			Closer: f,
			Size:   st.Size(),
		})
	}

	if len(parts) == 1 {
		return &LocalArchiveSource{
			Reader:      openFiles[0],
			Closer:      openFiles[0],
			LogicalName: stem,
			DisplayName: firstName,
			TotalSize:   parts[0].Size,
			VolumeCount: 1,
			VolumePaths: paths,
		}, nil
	}

	mv := NewMultiVolumeReaderAt(parts)
	return &LocalArchiveSource{
		Reader:      mv,
		Closer:      mv,
		LogicalName: stem,
		DisplayName: firstName,
		TotalSize:   mv.TotalSize(),
		VolumeCount: mv.VolumeCount(),
		VolumePaths: paths,
	}, nil
}

func parseWinZipPartName(name string) (stem string, seq int, ok bool) {
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || dot >= len(name)-3 {
		return "", 0, false
	}
	ext := name[dot+1:]
	if len(ext) < 3 || len(ext) > 6 || (ext[0] != 'z' && ext[0] != 'Z') {
		return "", 0, false
	}
	for i := 1; i < len(ext); i++ {
		if ext[i] < '0' || ext[i] > '9' {
			return "", 0, false
		}
	}
	n, err := strconv.Atoi(ext[1:])
	if err != nil || n <= 0 {
		return "", 0, false
	}
	return name[:dot], n, true
}

func hasWinZipSplitSibling(dir, stem string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		_, statErr := os.Stat(filepath.Join(dir, stem+".z01"))
		return statErr == nil
	}
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		if pStem, _, ok := parseWinZipPartName(de.Name()); ok && strings.EqualFold(pStem, stem) {
			return true
		}
	}
	return false
}

func openWinZipSplitVolumes(dir, stem, origName string) (*LocalArchiveSource, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	partBySeq := make(map[int]string)
	highestSeq := 0
	var zipName string
	wantZip := stem + ".zip"

	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		en := de.Name()
		if strings.EqualFold(en, wantZip) {
			if zipName == "" || en == origName || en == wantZip {
				zipName = en
			}
			continue
		}
		pStem, seq, ok := parseWinZipPartName(en)
		if !ok || !strings.EqualFold(pStem, stem) {
			continue
		}
		if prev, exists := partBySeq[seq]; !exists || strings.HasPrefix(en, stem+".") || prev == "" {
			partBySeq[seq] = en
		}
		if seq > highestSeq {
			highestSeq = seq
		}
	}

	if highestSeq == 0 || partBySeq[1] == "" {
		return nil, fmt.Errorf("%w: missing first split volume %s.z01", ErrMissingVolume, stem)
	}

	var (
		parts     []VolumePart
		paths     []string
		openFiles []*os.File
	)
	closeOpened := func() {
		for _, f := range openFiles {
			_ = f.Close()
		}
	}

	for seq := 1; seq <= highestSeq; seq++ {
		partName, exists := partBySeq[seq]
		if !exists {
			closeOpened()
			return nil, fmt.Errorf("%w: missing split volume %s.z%02d", ErrMissingVolume, stem, seq)
		}
		partPath := filepath.Join(dir, partName)
		f, err := os.Open(partPath)
		if err != nil {
			closeOpened()
			return nil, fmt.Errorf("%w: missing split volume %s", ErrMissingVolume, partName)
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			closeOpened()
			return nil, err
		}
		openFiles = append(openFiles, f)
		paths = append(paths, partPath)
		parts = append(parts, VolumePart{
			Name:   partName,
			Reader: f,
			Closer: f,
			Size:   st.Size(),
		})
	}

	if zipName == "" {
		closeOpened()
		return nil, fmt.Errorf("%w: missing final volume %s.zip", ErrMissingVolume, stem)
	}
	zipPath := filepath.Join(dir, zipName)
	zf, err := os.Open(zipPath)
	if err != nil {
		closeOpened()
		return nil, fmt.Errorf("%w: missing final volume %s", ErrMissingVolume, zipName)
	}
	zst, err := zf.Stat()
	if err != nil {
		_ = zf.Close()
		closeOpened()
		return nil, err
	}
	openFiles = append(openFiles, zf)
	paths = append(paths, zipPath)
	parts = append(parts, VolumePart{
		Name:   zipName,
		Reader: zf,
		Closer: zf,
		Size:   zst.Size(),
	})

	mv := NewMultiVolumeReaderAt(parts)
	return &LocalArchiveSource{
		Reader:      mv,
		Closer:      mv,
		LogicalName: zipName,
		DisplayName: origName,
		TotalSize:   mv.TotalSize(),
		VolumeCount: mv.VolumeCount(),
		VolumePaths: paths,
	}, nil
}

// LooksLikeExecutableStub reports whether the probe context begins with a PE, ELF, Mach-O,
// or shell-script self-extractor stub or uses an executable/SFX extension.
func LooksLikeExecutableStub(p ProbeContext) bool {
	h := p.Header
	if len(h) >= 2 && h[0] == 'M' && h[1] == 'Z' {
		return true
	}
	if len(h) >= 4 {
		if h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F' {
			return true
		}
		// Mach-O 32/64/Fat magic
		if (h[0] == 0xfe && h[1] == 0xed && h[2] == 0xfa && (h[3] == 0xce || h[3] == 0xcf)) ||
			((h[0] == 0xce || h[0] == 0xcf) && h[1] == 0xfa && h[2] == 0xed && h[3] == 0xfe) ||
			(h[0] == 0xca && h[1] == 0xfe && h[2] == 0xba && h[3] == 0xbe) {
			return true
		}
	}
	if len(h) >= 2 && h[0] == '#' && h[1] == '!' {
		return true
	}
	lower := strings.ToLower(p.Name)
	return strings.HasSuffix(lower, ".exe") ||
		strings.HasSuffix(lower, ".sfx") ||
		strings.HasSuffix(lower, ".run") ||
		strings.HasSuffix(lower, ".bin")
}

// FindSignatureInPrefix scans up to maxScan leading bytes of r for the first occurrence of sig.
// Returns the exact byte offset or -1 if not found.
func FindSignatureInPrefix(r io.ReaderAt, size int64, sig []byte, maxScan int64) int64 {
	if r == nil || len(sig) == 0 || size < int64(len(sig)) {
		return -1
	}
	limit := size
	if maxScan > 0 && limit > maxScan {
		limit = maxScan
	}
	const chunkSize = 64 << 10
	overlap := len(sig) - 1
	buf := make([]byte, chunkSize+overlap)
	var off int64
	for off < limit {
		toRead := int(min(int64(len(buf)), limit-off))
		n, err := r.ReadAt(buf[:toRead], off)
		if n > 0 {
			if idx := bytes.Index(buf[:n], sig); idx >= 0 {
				return off + int64(idx)
			}
		}
		if err != nil && err != io.EOF {
			break
		}
		if n <= overlap {
			break
		}
		off += int64(n - overlap)
	}
	return -1
}

// DefaultSuffixScanLimit caps trailing signature scans when maxScan <= 0 (64 MiB).
const DefaultSuffixScanLimit int64 = 64 << 20

// FindSignatureInSuffix scans up to maxScan trailing bytes of r for the last occurrence of sig
// in bounded memory chunks. Returns the exact byte offset or -1 if not found.
func FindSignatureInSuffix(r io.ReaderAt, size int64, sig []byte, maxScan int64) int64 {
	if r == nil || len(sig) == 0 || size < int64(len(sig)) {
		return -1
	}
	scanLimit := maxScan
	if scanLimit <= 0 {
		scanLimit = max(DefaultSuffixScanLimit, int64(len(sig)))
	}
	start := int64(0)
	if size > scanLimit {
		start = size - scanLimit
	}
	step := max(int64(64<<10), int64(len(sig)))
	overlap := int64(len(sig) - 1)
	buf := make([]byte, min(size-start, step+overlap))

	winEnd := size
	for winEnd-start >= int64(len(sig)) {
		winStart := max(start, winEnd-(step+overlap))
		toRead := int(winEnd - winStart)
		n, err := r.ReadAt(buf[:toRead], winStart)
		if n >= len(sig) {
			if idx := bytes.LastIndex(buf[:n], sig); idx >= 0 {
				return winStart + int64(idx)
			}
		}
		if winStart == start || (err != nil && err != io.EOF) {
			break
		}
		if n < toRead {
			break
		}
		winEnd -= step
	}
	return -1
}
