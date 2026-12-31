// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package warc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	warcMaxEntries = 500_000
	warcMaxHdrLine = 16 * 1024
)

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go reading and writing for ISO 28500 Web ARChive (.warc) containers.
type Driver struct{}

func (Driver) ID() string           { return "warc" }
func (Driver) Extensions() []string { return []string{".warc"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 10 && bytes.HasPrefix(p.Header, []byte("WARC/1.")) {
		if p.Header[7] == '0' || p.Header[7] == '1' {
			if strings.HasSuffix(strings.ToLower(p.Name), ".warc") {
				return 100
			}
			return 96
		}
	}
	return 0
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:     "warc",
		MinLevel:     0,
		MaxLevel:     0,
		DefaultLevel: 0,
	}, true
}

type warcEntryMeta struct {
	dataOffset int64
	size       int64
}

type archiveReader struct {
	src     io.ReaderAt
	size    int64
	version string
	entries []vfs.Entry
	metas   []warcEntryMeta
	workers int
}

func warcTargetToPath(targetURI, recType string, seq int) string {
	targetURI = strings.TrimSpace(targetURI)
	if strings.HasPrefix(targetURI, "<") && strings.HasSuffix(targetURI, ">") {
		targetURI = targetURI[1 : len(targetURI)-1]
	}
	if strings.HasPrefix(targetURI, "file:///") {
		raw := strings.TrimPrefix(targetURI, "file:///")
		if unesc, err := url.PathUnescape(raw); err == nil {
			raw = unesc
		}
		clean := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(raw, "\\", "/")), "/")
		if clean != "" && clean != "." {
			return clean
		}
	}
	if u, err := url.Parse(targetURI); err == nil && u.Host != "" {
		p := strings.TrimPrefix(path.Clean("/"+u.Path), "/")
		if p == "" || p == "." {
			p = "index"
		}
		clean := u.Host + "/" + p
		if recType != "" && recType != "response" && recType != "resource" {
			clean = recType + "/" + clean
		}
		return clean
	}
	if recType == "" {
		recType = "record"
	}
	return fmt.Sprintf("%s/%06d.dat", recType, seq)
}

func (Driver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	if r == nil {
		return nil, errors.New("warc: nil reader")
	}
	if opts.Size < 10 {
		return nil, errors.New("warc: archive too small")
	}

	var rawEntries []vfs.Entry
	var rawMetas []warcEntryMeta
	dirSet := make(map[string]struct{})
	seenPaths := make(map[string]int)
	version := "WARC/1.0"

	sr := io.NewSectionReader(r, 0, opts.Size)
	br := bufio.NewReaderSize(sr, 64*1024)
	var offset int64
	seq := 0

	readLine := func() (string, error) {
		line, err := br.ReadString('\n')
		offset += int64(len(line))
		if len(line) > warcMaxHdrLine {
			return "", errors.New("warc: header line too long")
		}
		return strings.TrimRight(line, "\r\n"), err
	}

	for offset < opts.Size {
		line, err := readLine()
		if err != nil && line == "" {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("warc: read record header: %w", err)
		}
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "WARC/1.") {
			if len(rawEntries) == 0 {
				return nil, fmt.Errorf("warc: invalid record version line %q", line)
			}
			break
		}
		version = line

		var recType, targetURI, dateStr string
		contentLen := int64(-1)

		for {
			hline, herr := readLine()
			if herr != nil && !errors.Is(herr, io.EOF) {
				return nil, fmt.Errorf("warc: read header field: %w", herr)
			}
			if hline == "" {
				break
			}
			if k, v, ok := strings.Cut(hline, ":"); ok {
				val := strings.TrimSpace(v)
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "warc-type":
					recType = strings.ToLower(val)
				case "warc-target-uri":
					targetURI = val
				case "warc-date":
					dateStr = val
				case "content-length":
					if n, perr := strconv.ParseInt(val, 10, 64); perr == nil && n >= 0 {
						contentLen = n
					}
				}
			}
			if errors.Is(herr, io.EOF) {
				break
			}
		}

		if contentLen < 0 || offset+contentLen > opts.Size {
			return nil, fmt.Errorf("warc: invalid Content-Length %d at offset %d", contentLen, offset)
		}

		payloadOff := offset
		seq++

		nextOff := payloadOff + contentLen
		if _, err := sr.Seek(nextOff, io.SeekStart); err != nil {
			return nil, err
		}
		br.Reset(sr)
		offset = nextOff

		if recType == "warcinfo" && !strings.HasPrefix(targetURI, "file:///") {
			continue
		}
		if len(rawEntries) >= warcMaxEntries {
			return nil, errors.New("warc: entry limit exceeded")
		}

		cleanPath := warcTargetToPath(targetURI, recType, seq)
		if cnt := seenPaths[cleanPath]; cnt > 0 {
			ext := path.Ext(cleanPath)
			stem := strings.TrimSuffix(cleanPath, ext)
			cleanPath = fmt.Sprintf("%s_%d%s", stem, cnt+1, ext)
		}
		seenPaths[cleanPath]++

		for pdir := path.Dir(cleanPath); pdir != "." && pdir != "/" && pdir != ""; pdir = path.Dir(pdir) {
			dirSet[pdir] = struct{}{}
		}

		var modTime time.Time
		if dateStr != "" {
			if t, terr := time.Parse(time.RFC3339, dateStr); terr == nil {
				modTime = t
			}
		}

		flags := vfs.EntryFlagRawUTF8
		if vfs.LooksLikeNestedArchive(cleanPath) {
			flags |= vfs.EntryFlagNestedHint
		}
		rawEntries = append(rawEntries, vfs.Entry{
			StreamID:         -1,
			RawName:          []byte(cleanPath),
			Path:             cleanPath,
			UncompressedSize: contentLen,
			CompressedSize:   contentLen,
			PhysicalOffset:   payloadOff,
			ModTime:          modTime,
			Mode:             0o644,
			UID:              -1,
			GID:              -1,
			Method:           "Store",
			Flags:            flags,
		})
		rawMetas = append(rawMetas, warcEntryMeta{
			dataOffset: payloadOff,
			size:       contentLen,
		})
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)

	entries := make([]vfs.Entry, 0, len(dirs)+len(rawEntries))
	metas := make([]warcEntryMeta, 0, len(dirs)+len(rawMetas))
	for _, d := range dirs {
		entries = append(entries, vfs.Entry{
			ID:       vfs.EntryID(len(entries)),
			StreamID: -1,
			RawName:  []byte(d),
			Path:     d,
			Mode:     fs.ModeDir | 0o755,
			UID:      -1,
			GID:      -1,
			Method:   "Store",
			Flags:    vfs.EntryFlagRawUTF8,
		})
		metas = append(metas, warcEntryMeta{})
	}
	for i := range rawEntries {
		rawEntries[i].ID = vfs.EntryID(len(entries))
		entries = append(entries, rawEntries[i])
		metas = append(metas, rawMetas[i])
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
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

func (a *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:        "warc",
		Topology:        vfs.TopologyRandomAccess,
		SupportsFastIdx: true,
	}
}

func (a *archiveReader) Comment() string      { return a.version }
func (a *archiveReader) Entries() []vfs.Entry { return a.entries }
func (a *archiveReader) Close() error         { return nil }

func (a *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(a, name)
}

func (a *archiveReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	idx := int(id)
	if idx < 0 || idx >= len(a.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	if a.entries[idx].IsDir() {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	m := a.metas[idx]
	if m.size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(io.NewSectionReader(a.src, m.dataOffset, m.size)), nil
}

func (a *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if sink == nil {
		return errors.New("warc: nil sink")
	}
	var ids []vfs.EntryID
	if len(targets) == 0 {
		ids = make([]vfs.EntryID, len(a.entries))
		for i := range a.entries {
			ids[i] = vfs.EntryID(i)
		}
	} else {
		ids = targets
	}
	if !sink.ThreadSafe() || a.workers <= 1 || len(ids) < 4 {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			idx := int(id)
			if idx < 0 || idx >= len(a.entries) {
				return vfs.ErrEntryNotFound
			}
			rc, err := a.OpenEntry(ctx, id)
			if err != nil {
				return err
			}
			err = sink.ConsumeEntry(ctx, &a.entries[idx], rc)
			_ = rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}

	var fileIDs []vfs.EntryID
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		idx := int(id)
		if idx < 0 || idx >= len(a.entries) {
			return vfs.ErrEntryNotFound
		}
		if a.entries[idx].IsDir() {
			if err := sink.ConsumeEntry(ctx, &a.entries[idx], bytes.NewReader(nil)); err != nil {
				return err
			}
		} else {
			fileIDs = append(fileIDs, id)
		}
	}
	if len(fileIDs) == 0 {
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := min(a.workers, len(fileIDs))
	jobs := make(chan vfs.EntryID, workers*2)
	var firstErr error
	var errOnce sync.Once
	setErr := func(err error) {
		if err != nil {
			errOnce.Do(func() {
				firstErr = err
				cancel()
			})
		}
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				rc, err := a.OpenEntry(ctx, id)
				if err != nil {
					setErr(err)
					return
				}
				cErr := sink.ConsumeEntry(ctx, &a.entries[id], rc)
				_ = rc.Close()
				if cErr != nil {
					setErr(cErr)
					return
				}
			}
		}()
	}
	for _, id := range fileIDs {
		select {
		case <-ctx.Done():
		case jobs <- id:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	return firstErr
}
