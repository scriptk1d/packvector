// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package asar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	asarMinFileSize    int64 = 18       // 16-byte pickle header + "{}"
	asarMaxHeaderBytes int64 = 64 << 20 // 64 MiB JSON header cap
	asarMaxDepth       int   = 128
	asarMaxEntries     int   = 500_000
	asarIntegrityBlock int   = 4 << 20 // 4 MiB standard integrity block size
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for Electron ASAR (.asar) archives.
type Driver struct{}

func (Driver) ID() string           { return "asar" }
func (Driver) Extensions() []string { return []string{".asar"} }

func parseASARHeaderMeta(buf []byte, totalSize int64) (jsonLen uint32, dataOffset int64, ok bool) {
	if len(buf) < 16 {
		return 0, 0, false
	}
	// Pickle 1: payload_size == 4, payload == headerSize (bytes of Pickle 2).
	p1Size := binary.LittleEndian.Uint32(buf[0:4])
	headerSize := binary.LittleEndian.Uint32(buf[4:8])
	// Pickle 2: payload_size == headerSize - 4, string_len == jsonLen.
	p2Payload := binary.LittleEndian.Uint32(buf[8:12])
	jLen := binary.LittleEndian.Uint32(buf[12:16])

	if p1Size != 4 || headerSize < 8 || p2Payload < 4 {
		return 0, 0, false
	}
	if int64(headerSize) > asarMaxHeaderBytes || int64(jLen) > asarMaxHeaderBytes {
		return 0, 0, false
	}
	if p2Payload > headerSize-4 || jLen > p2Payload-4 {
		return 0, 0, false
	}
	dOff := int64(8) + int64(headerSize)
	if totalSize > 0 && dOff > totalSize {
		return 0, 0, false
	}
	if len(buf) >= 17 && buf[16] != '{' {
		return 0, 0, false
	}
	return jLen, dOff, true
}

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if _, _, ok := parseASARHeaderMeta(p.Header, p.Size); ok {
		if strings.HasSuffix(strings.ToLower(p.Name), ".asar") {
			return 98
		}
		return 88
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "asar",
		MinLevel:       0,
		MaxLevel:       0,
		DefaultLevel:   0,
		PreservesPOSIX: true,
	}, true
}

type asarIntegrity struct {
	Algorithm string   `json:"algorithm,omitempty"`
	Hash      string   `json:"hash,omitempty"`
	BlockSize int      `json:"blockSize,omitempty"`
	Blocks    []string `json:"blocks,omitempty"`
}

type asarNode struct {
	Files      map[string]*asarNode `json:"files,omitempty"`
	Size       int64                `json:"size,omitempty"`
	Offset     string               `json:"offset,omitempty"`
	Executable bool                 `json:"executable,omitempty"`
	Unpacked   bool                 `json:"unpacked,omitempty"`
	Link       string               `json:"link,omitempty"`
	Integrity  *asarIntegrity       `json:"integrity,omitempty"`
}

type asarEntryMeta struct {
	dataOffset int64
	size       int64
	unpacked   bool
}

type archiveReader struct {
	src        io.ReaderAt
	fileSize   int64
	dataOffset int64
	entries    []vfs.Entry
	metas      []asarEntryMeta
	workers    int
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("asar: nil reader")
	}
	if opts.Size > 0 && opts.Size < asarMinFileSize {
		return nil, errors.New("asar: archive too small")
	}

	var lead [17]byte
	n, err := r.ReadAt(lead[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	jsonLen, dataOffset, ok := parseASARHeaderMeta(lead[:n], opts.Size)
	if !ok {
		return nil, errors.New("asar: invalid pickle header")
	}

	jsonBytes := make([]byte, jsonLen)
	if _, err := r.ReadAt(jsonBytes, 16); err != nil {
		return nil, fmt.Errorf("asar: read header json: %w", err)
	}

	var root asarNode
	if err := json.Unmarshal(jsonBytes, &root); err != nil {
		return nil, fmt.Errorf("asar: parse header json: %w", err)
	}
	if root.Files == nil {
		return nil, errors.New("asar: root object missing files map")
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	ar := &archiveReader{
		src:        r,
		fileSize:   opts.Size,
		dataOffset: dataOffset,
		workers:    workers,
	}
	if err := ar.flattenNode("", &root, 0, opts.OnEntryIndexed); err != nil {
		return nil, err
	}
	return ar, nil
}

func (r *archiveReader) flattenNode(prefix string, node *asarNode, depth int, onIndexed func(int)) error {
	if depth > asarMaxDepth {
		return errors.New("asar: directory nesting exceeds maximum depth")
	}
	if len(node.Files) == 0 {
		return nil
	}

	names := make([]string, 0, len(node.Files))
	for k := range node.Files {
		names = append(names, k)
	}
	slices.SortFunc(names, cmp.Compare)

	for _, name := range names {
		if len(r.entries) >= asarMaxEntries {
			return errors.New("asar: entry count exceeds maximum limit")
		}
		child := node.Files[name]
		if child == nil {
			continue
		}
		cleanName := strings.Trim(strings.ReplaceAll(name, "\\", "/"), "/")
		if cleanName == "" || cleanName == "." || cleanName == ".." {
			continue
		}
		fullPath := cleanName
		if prefix != "" {
			fullPath = prefix + "/" + cleanName
		}

		id := vfs.EntryID(len(r.entries))
		switch {
		case child.Files != nil:
			r.entries = append(r.entries, vfs.Entry{
				ID:     id,
				Path:   fullPath + "/",
				Mode:   fs.ModeDir | 0o755,
				Method: "Store",
			})
			r.metas = append(r.metas, asarEntryMeta{})
			if onIndexed != nil && len(r.entries)%512 == 0 {
				onIndexed(len(r.entries))
			}
			if err := r.flattenNode(fullPath, child, depth+1, onIndexed); err != nil {
				return err
			}

		case child.Link != "":
			r.entries = append(r.entries, vfs.Entry{
				ID:         id,
				Path:       fullPath,
				Mode:       fs.ModeSymlink | 0o777,
				LinkTarget: child.Link,
				Method:     "Store",
			})
			r.metas = append(r.metas, asarEntryMeta{})

		default:
			mode := fs.FileMode(0o644)
			if child.Executable {
				mode = 0o755
			}
			var relOff int64
			if !child.Unpacked && child.Offset != "" {
				parsed, err := strconv.ParseInt(child.Offset, 10, 64)
				if err != nil || parsed < 0 {
					return fmt.Errorf("asar: invalid offset %q for %s", child.Offset, fullPath)
				}
				relOff = parsed
			}
			if child.Size < 0 {
				return fmt.Errorf("asar: negative size for %s", fullPath)
			}
			absOff := r.dataOffset + relOff
			if !child.Unpacked && r.fileSize > 0 && (absOff < r.dataOffset || absOff+child.Size > r.fileSize) {
				return fmt.Errorf("asar: entry %s payload out of archive bounds", fullPath)
			}
			method := "Store"
			compSize := child.Size
			if child.Unpacked {
				method = "Unpacked"
				compSize = 0
			}
			r.entries = append(r.entries, vfs.Entry{
				ID:               id,
				Path:             fullPath,
				Mode:             mode,
				UncompressedSize: child.Size,
				CompressedSize:   compSize,
				Method:           method,
			})
			r.metas = append(r.metas, asarEntryMeta{
				dataOffset: absOff,
				size:       child.Size,
				unpacked:   child.Unpacked,
			})
		}

		if onIndexed != nil && len(r.entries)%512 == 0 {
			onIndexed(len(r.entries))
		}
	}
	return nil
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "asar",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return nil }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	idx := int(id)
	if idx < 0 || idx >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	e := &r.entries[idx]
	m := r.metas[idx]
	if e.IsDir() || e.IsSymlink() || m.unpacked || m.size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(io.NewSectionReader(r.src, m.dataOffset, m.size)), nil
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("asar: nil sink")
	}

	var ids []vfs.EntryID
	if len(targets) == 0 {
		ids = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			ids[i] = vfs.EntryID(i)
		}
	} else {
		ids = targets
	}

	if !sink.ThreadSafe() || r.workers <= 1 || len(ids) < 4 {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			idx := int(id)
			if idx < 0 || idx >= len(r.entries) {
				return vfs.ErrEntryNotFound
			}
			rc, err := r.OpenEntry(ctx, id)
			if err != nil {
				return err
			}
			err = sink.ConsumeEntry(ctx, &r.entries[idx], rc)
			_ = rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}

	// Emit directories first sequentially so parent directories exist before parallel file extraction.
	var fileIDs []vfs.EntryID
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		idx := int(id)
		if idx < 0 || idx >= len(r.entries) {
			return vfs.ErrEntryNotFound
		}
		if r.entries[idx].IsDir() {
			if err := sink.ConsumeEntry(ctx, &r.entries[idx], bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		fileIDs = append(fileIDs, id)
	}

	if len(fileIDs) == 0 {
		return nil
	}

	workers := min(r.workers, len(fileIDs))
	workCh := make(chan vfs.EntryID, min(len(fileIDs), workers*4))
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	setErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		errMu.Unlock()
	}

	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for id := range workCh {
				if runCtx.Err() != nil {
					return
				}
				idx := int(id)
				rc, err := r.OpenEntry(runCtx, id)
				if err != nil {
					setErr(err)
					return
				}
				err = sink.ConsumeEntry(runCtx, &r.entries[idx], rc)
				_ = rc.Close()
				if err != nil {
					setErr(err)
					return
				}
			}
		}()
	}

	for _, id := range fileIDs {
		select {
		case <-runCtx.Done():
		case workCh <- id:
			continue
		}
		break
	}
	close(workCh)
	wg.Wait()
	return firstErr
}
