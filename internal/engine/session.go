// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/scriptk1d/void/internal/charset"
	"github.com/scriptk1d/void/internal/security"
	"github.com/scriptk1d/void/pkg/vfs"
)

const (
	maxInMemoryNestedBytes = 64 << 20
	previewCapBytes        = 64 << 10
)

// LayerFrame represents one mounted archive level in the nested navigation stack.
type LayerFrame struct {
	Name        string
	DiskPath    string
	Reader      vfs.ArchiveReader
	BackingFile *os.File
	Entries     []vfs.Entry
	Charset     string
	Audit       security.AuditReport
	CurrentDir  string
}

// EntryRow is a UI-friendly projection of a directory or archive member within the active directory.
type EntryRow struct {
	Key        string
	ID         vfs.EntryID
	HasEntryID bool
	Name       string
	FullPath   string
	IsDir      bool
	RawSize    int64
	CompSize   int64
	RatioPct   float64
	ModTimeStr string
	ModeStr    string
	Method     string
	Flags      vfs.EntryFlags
	LinkTarget string
}

// DirSlice aggregates byte totals per top-level directory or file extension for structure charts.
type DirSlice struct {
	Label string
	Bytes int64
}

// Session manages an opened archive stack (root archive plus any drilled-down nested archives).
type Session struct {
	mu        sync.RWMutex
	layers    []*LayerFrame
	telemetry *Telemetry
}

// NewSession constructs an empty archive workbench session.
func NewSession() *Session {
	return &Session{
		telemetry: NewTelemetry(),
	}
}

// Telemetry returns the session's lock-free progress collector.
func (s *Session) Telemetry() *Telemetry { return s.telemetry }

// Close releases all mounted archive layers and underlying OS file descriptors.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeFromLocked(0)
}

func (s *Session) closeFromLocked(idx int) error {
	var firstErr error
	for i := len(s.layers) - 1; i >= idx; i-- {
		lf := s.layers[i]
		if lf.Reader != nil {
			if err := lf.Reader.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if lf.BackingFile != nil {
			if err := lf.BackingFile.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if idx < len(s.layers) {
		s.layers = s.layers[:idx]
	}
	return firstErr
}

// OpenRootFile opens a local archive file as depth-0 root of the session stack.
func (s *Session) OpenRootFile(ctx context.Context, filePath string, pwd vfs.PasswordProvider) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}

	ar, err := vfs.DefaultRegistry.Open(ctx, f, vfs.OpenOptions{
		Name:     filepath.Base(filePath),
		Size:     st.Size(),
		Password: pwd,
		Volumes:  vfs.OSVolumeOpener{Dir: filepath.Dir(filePath)},
	})
	if err != nil {
		_ = f.Close()
		return err
	}

	frame := buildLayerFrame(filepath.Base(filePath), filePath, ar, f)
	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.layers = []*LayerFrame{frame}
	s.mu.Unlock()
	return nil
}

// OpenRootMemory mounts an in-memory archive buffer as depth-0 root (used for instant demo/testing).
func (s *Session) OpenRootMemory(ctx context.Context, name string, data []byte, pwd vfs.PasswordProvider) error {
	ar, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(data), vfs.OpenOptions{
		Name:     name,
		Size:     int64(len(data)),
		Password: pwd,
	})
	if err != nil {
		return err
	}
	frame := buildLayerFrame(name, "", ar, nil)
	s.mu.Lock()
	_ = s.closeFromLocked(0)
	s.layers = []*LayerFrame{frame}
	s.mu.Unlock()
	return nil
}

func buildLayerFrame(name, diskPath string, ar vfs.ArchiveReader, f *os.File) *LayerFrame {
	entries := slices.Clone(ar.Entries())
	resolvedEnc, _ := charset.ApplyEntries(entries, charset.EncodingAuto)
	audit := security.ScanEntries(entries, 200.0)
	return &LayerFrame{
		Name:        name,
		DiskPath:    diskPath,
		Reader:      ar,
		BackingFile: f,
		Entries:     entries,
		Charset:     resolvedEnc,
		Audit:       audit,
	}
}

// DrillIntoNested streams an inner archive entry into memory (<= 64 MiB) and pushes it onto the layer stack.
func (s *Session) DrillIntoNested(ctx context.Context, id vfs.EntryID, pwd vfs.PasswordProvider) error {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	if int(id) >= len(cur.Entries) {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	entry := cur.Entries[id]
	reader := cur.Reader
	s.mu.RUnlock()

	if entry.UncompressedSize > maxInMemoryNestedBytes {
		return fmt.Errorf("engine: nested archive %q exceeds %d MiB in-memory mount limit",
			entry.Path, maxInMemoryNestedBytes>>20)
	}

	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return err
	}
	rawBytes, err := io.ReadAll(io.LimitReader(rc, maxInMemoryNestedBytes+1))
	_ = rc.Close()
	if err != nil {
		return err
	}
	if len(rawBytes) > maxInMemoryNestedBytes {
		return fmt.Errorf("engine: nested archive %q exceeds %d MiB in-memory mount limit",
			entry.Path, maxInMemoryNestedBytes>>20)
	}

	baseName := path.Base(entry.Path)
	subAr, err := vfs.DefaultRegistry.Open(ctx, bytes.NewReader(rawBytes), vfs.OpenOptions{
		Name:     baseName,
		Size:     int64(len(rawBytes)),
		Password: pwd,
	})
	if err != nil {
		return err
	}

	frame := buildLayerFrame(baseName, "", subAr, nil)
	s.mu.Lock()
	s.layers = append(s.layers, frame)
	s.mu.Unlock()
	return nil
}

// PopToLayer unwinds any nested layers deeper than targetDepth.
func (s *Session) PopToLayer(targetDepth int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if targetDepth < 0 || targetDepth >= len(s.layers)-1 {
		return
	}
	_ = s.closeFromLocked(targetDepth + 1)
}

// HasActive returns true if at least one archive layer is mounted.
func (s *Session) HasActive() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.layers) > 0
}

// ActiveLayerSnapshot returns a safe copy of active layer metadata.
func (s *Session) ActiveLayerSnapshot() (LayerFrame, vfs.ReaderCaps, []string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return LayerFrame{}, vfs.ReaderCaps{}, nil, false
	}
	names := make([]string, len(s.layers))
	for i, lf := range s.layers {
		names[i] = lf.Name
	}
	cur := s.layers[len(s.layers)-1]
	cp := *cur
	cp.Entries = slices.Clone(cur.Entries)
	return cp, cur.Reader.Caps(), names, true
}

// SetCharset re-decodes active-layer filenames in memory without re-reading disk.
func (s *Session) SetCharset(encName string) (resolved string, changed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.layers) == 0 {
		return charset.EncodingUTF8, 0
	}
	cur := s.layers[len(s.layers)-1]
	resolved, changed = charset.ApplyEntries(cur.Entries, encName)
	cur.Charset = resolved
	cur.Audit = security.ScanEntries(cur.Entries, 200.0)
	return resolved, changed
}

// QueryRows lists immediate children of currentDir (or flat filtered matches when query is non-empty).
func (s *Session) QueryRows(currentDir, filterQuery string) []EntryRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	entries := s.layers[len(s.layers)-1].Entries
	curDir := strings.Trim(currentDir, "/")
	q := strings.ToLower(strings.TrimSpace(filterQuery))

	var rows []EntryRow
	synthDirs := make(map[string]int) // dirName -> index in rows

	for i := range entries {
		e := &entries[i]
		p := strings.TrimSuffix(e.Path, "/")
		if p == "" {
			continue
		}

		if q != "" {
			if !matchesFilter(p, q) {
				continue
			}
			rows = append(rows, entryToRow(e, p))
			continue
		}

		var rel string
		if curDir == "" {
			rel = p
		} else {
			prefix := curDir + "/"
			if !strings.HasPrefix(p, prefix) {
				continue
			}
			rel = p[len(prefix):]
		}
		if rel == "" {
			continue
		}

		slash := strings.IndexByte(rel, '/')
		if slash < 0 && !e.IsDir() {
			rows = append(rows, entryToRow(e, rel))
			continue
		}

		dirName := rel
		if slash >= 0 {
			dirName = rel[:slash]
		}
		fullDir := dirName
		if curDir != "" {
			fullDir = curDir + "/" + dirName
		}

		if idx, exists := synthDirs[dirName]; exists {
			if slash >= 0 && e.UncompressedSize > 0 {
				rows[idx].RawSize += e.UncompressedSize
			}
			if slash < 0 && e.IsDir() {
				rows[idx].ID = e.ID
				rows[idx].HasEntryID = true
				rows[idx].ModTimeStr = formatModTime(e)
				rows[idx].ModeStr = e.Mode.String()
			}
			continue
		}

		row := EntryRow{
			Key:        "dir:" + fullDir,
			ID:         e.ID,
			HasEntryID: slash < 0 && e.IsDir(),
			Name:       dirName + "/",
			FullPath:   fullDir,
			IsDir:      true,
			RawSize:    max(e.UncompressedSize, 0),
			CompSize:   -1,
			ModTimeStr: formatModTime(e),
			ModeStr:    "drwxr-xr-x",
			Method:     "Directory",
		}
		if slash < 0 && e.IsDir() {
			row.ModeStr = e.Mode.String()
		}
		synthDirs[dirName] = len(rows)
		rows = append(rows, row)
	}

	slices.SortFunc(rows, func(a, b EntryRow) int {
		if a.IsDir != b.IsDir {
			if a.IsDir {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return rows
}

func matchesFilter(fullPath, q string) bool {
	lower := strings.ToLower(fullPath)
	if strings.HasPrefix(q, "*.") {
		return strings.HasSuffix(lower, q[1:])
	}
	return strings.Contains(lower, q)
}

func formatModTime(e *vfs.Entry) string {
	if e.ModTime.IsZero() {
		return "-"
	}
	return e.ModTime.Format("2006-01-02 15:04")
}

func entryToRow(e *vfs.Entry, displayName string) EntryRow {
	if e.IsDir() && !strings.HasSuffix(displayName, "/") {
		displayName += "/"
	}
	return EntryRow{
		Key:        fmt.Sprintf("id:%d", e.ID),
		ID:         e.ID,
		HasEntryID: true,
		Name:       displayName,
		FullPath:   strings.TrimSuffix(e.Path, "/"),
		IsDir:      e.IsDir(),
		RawSize:    e.UncompressedSize,
		CompSize:   e.CompressedSize,
		RatioPct:   e.CompressionRatio(),
		ModTimeStr: formatModTime(e),
		ModeStr:    e.Mode.String(),
		Method:     e.Method,
		Flags:      e.Flags,
		LinkTarget: e.LinkTarget,
	}
}

// DirectoryTree returns sorted unique directory paths in the active archive layer.
func (s *Session) DirectoryTree() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	seen := map[string]bool{"": true}
	for _, e := range s.layers[len(s.layers)-1].Entries {
		p := strings.Trim(e.Path, "/")
		if p == "" {
			continue
		}
		dir := p
		if !e.IsDir() {
			dir = path.Dir(p)
			if dir == "." {
				continue
			}
		}
		for cur := dir; cur != "" && cur != "."; cur = path.Dir(cur) {
			seen[cur] = true
			if !strings.Contains(cur, "/") {
				break
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

// SpaceBreakdown returns top-N size aggregations by top-level directory and by file extension.
func (s *Session) SpaceBreakdown(limit int) (byTopDir, byExt []DirSlice) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 7
	}
	dirTotals := make(map[string]int64)
	extTotals := make(map[string]int64)
	for _, e := range s.layers[len(s.layers)-1].Entries {
		if e.IsDir() || e.UncompressedSize <= 0 {
			continue
		}
		p := strings.Trim(e.Path, "/")
		top := "(root)"
		if idx := strings.IndexByte(p, '/'); idx > 0 {
			top = p[:idx] + "/"
		}
		dirTotals[top] += e.UncompressedSize

		ext := strings.ToLower(path.Ext(p))
		if ext == "" {
			ext = "(no ext)"
		}
		extTotals[ext] += e.UncompressedSize
	}
	return rankSlices(dirTotals, limit), rankSlices(extTotals, limit)
}

func rankSlices(m map[string]int64, limit int) []DirSlice {
	list := make([]DirSlice, 0, len(m))
	for k, v := range m {
		list = append(list, DirSlice{Label: k, Bytes: v})
	}
	slices.SortFunc(list, func(a, b DirSlice) int {
		if a.Bytes != b.Bytes {
			return cmp.Compare(b.Bytes, a.Bytes)
		}
		return cmp.Compare(a.Label, b.Label)
	})
	if len(list) > limit {
		var other int64
		for _, item := range list[limit-1:] {
			other += item.Bytes
		}
		list = append(list[:limit-1], DirSlice{Label: "other", Bytes: other})
	}
	return list
}

// ReadEntryPreview reads up to 64 KiB of an entry into memory without creating temporary files,
// classifying whether the payload is UTF-8 text or binary.
func (s *Session) ReadEntryPreview(ctx context.Context, id vfs.EntryID) (data []byte, entry vfs.Entry, isBinary bool, err error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return nil, vfs.Entry{}, false, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	if int(id) >= len(cur.Entries) {
		s.mu.RUnlock()
		return nil, vfs.Entry{}, false, vfs.ErrEntryNotFound
	}
	entry = cur.Entries[id]
	reader := cur.Reader
	s.mu.RUnlock()

	if entry.IsDir() {
		return nil, entry, false, nil
	}
	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return nil, entry, false, err
	}
	defer rc.Close()

	data, err = io.ReadAll(io.LimitReader(rc, previewCapBytes))
	if err != nil {
		return nil, entry, false, err
	}
	isBin := bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data)
	return data, entry, isBin, nil
}

// ExtractActive runs ExecuteExtract on the currently mounted archive layer.
func (s *Session) ExtractActive(ctx context.Context, destDir string, useSmartDir bool, targets []vfs.EntryID, opts security.RootWriterOptions) (ExtractResult, error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return ExtractResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	name := cur.Name
	s.mu.RUnlock()

	return ExecuteExtract(ctx, reader, ExtractJob{
		ArchiveName: name,
		BaseDestDir: destDir,
		UseSmartDir: useSmartDir,
		Targets:     targets,
		WriterOpts:  opts,
		Telemetry:   s.telemetry,
	})
}
