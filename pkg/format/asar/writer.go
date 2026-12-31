// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package asar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const asarMemSpoolLimit = 32 << 20 // 32 MiB in-memory payload spool before spilling to temp file

type asarSpool struct {
	mem     bytes.Buffer
	chunks  [][]byte
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *asarSpool) spillToTemp() error {
	f, err := os.CreateTemp("", "packvector-asar-*.spool")
	if err != nil {
		return err
	}
	for _, ch := range s.chunks {
		if _, err := f.Write(ch); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return err
		}
	}
	s.chunks = nil
	if s.mem.Len() > 0 {
		if _, err := io.Copy(f, &s.mem); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return err
		}
		s.mem.Reset()
	}
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *asarSpool) WriteOwned(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if !s.spilled && s.size+int64(len(p)) > asarMemSpoolLimit {
		if err := s.spillToTemp(); err != nil {
			return err
		}
	}
	if s.spilled {
		n, err := s.tmp.Write(p)
		s.size += int64(n)
		return err
	}
	if s.mem.Len() > 0 {
		s.chunks = append(s.chunks, bytes.Clone(s.mem.Bytes()))
		s.mem.Reset()
	}
	s.chunks = append(s.chunks, p)
	s.size += int64(len(p))
	return nil
}

func (s *asarSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > asarMemSpoolLimit {
		if err := s.spillToTemp(); err != nil {
			return 0, err
		}
	}
	if s.spilled {
		n, err := s.tmp.Write(p)
		s.size += int64(n)
		return n, err
	}
	n, err := s.mem.Write(p)
	s.size += int64(n)
	return n, err
}

func (s *asarSpool) copyTo(dst io.Writer) error {
	if !s.spilled {
		for _, ch := range s.chunks {
			if _, err := dst.Write(ch); err != nil {
				return err
			}
		}
		if s.mem.Len() > 0 {
			if _, err := dst.Write(s.mem.Bytes()); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(dst, s.tmp)
	return err
}

func (s *asarSpool) cleanup() {
	s.mem.Reset()
	s.chunks = nil
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type archiveWriter struct {
	dst    io.Writer
	root   asarNode
	spool  asarSpool
	closed bool
}

func (Driver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if w == nil {
		return nil, errors.New("asar: nil writer")
	}
	return &archiveWriter{
		dst:  w,
		root: asarNode{Files: make(map[string]*asarNode)},
	}, nil
}

func (w *archiveWriter) SetComment(_ string) error { return nil }

func (w *archiveWriter) ensureParentDir(cleanPath string) (*asarNode, string) {
	parts := strings.Split(cleanPath, "/")
	cur := &w.root
	for _, seg := range parts[:len(parts)-1] {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		next, ok := cur.Files[seg]
		if !ok || next.Files == nil {
			next = &asarNode{Files: make(map[string]*asarNode)}
			cur.Files[seg] = next
		}
		cur = next
	}
	return cur, parts[len(parts)-1]
}

func normalizeASARPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.Trim(p, "/")
	return p
}

func computeASARIntegrity(data []byte) *asarIntegrity {
	if len(data) <= asarIntegrityBlock {
		sum := sha256.Sum256(data)
		h := hex.EncodeToString(sum[:])
		return &asarIntegrity{
			Algorithm: "SHA256",
			Hash:      h,
			BlockSize: asarIntegrityBlock,
			Blocks:    []string{h},
		}
	}
	whole := sha256.New()
	_, _ = whole.Write(data)
	numBlocks := (len(data) + asarIntegrityBlock - 1) / asarIntegrityBlock
	blocks := make([]string, 0, numBlocks)
	for off := 0; off < len(data); off += asarIntegrityBlock {
		end := min(off+asarIntegrityBlock, len(data))
		bsum := sha256.Sum256(data[off:end])
		blocks = append(blocks, hex.EncodeToString(bsum[:]))
	}
	return &asarIntegrity{
		Algorithm: "SHA256",
		Hash:      hex.EncodeToString(whole.Sum(nil)),
		BlockSize: asarIntegrityBlock,
		Blocks:    blocks,
	}
}

func (w *archiveWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.closed {
		return nil, errors.New("asar: writer closed")
	}
	clean := normalizeASARPath(hdr.Path)
	if clean == "" || clean == "." {
		return nopWriteCloser{}, nil
	}

	if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
		parent, leaf := w.ensureParentDir(clean)
		if leaf != "" && leaf != "." && leaf != ".." {
			if existing, ok := parent.Files[leaf]; !ok || existing.Files == nil {
				parent.Files[leaf] = &asarNode{Files: make(map[string]*asarNode)}
			}
		}
		return nopWriteCloser{}, nil
	}

	if hdr.Mode&fs.ModeSymlink != 0 && hdr.LinkTarget != "" {
		parent, leaf := w.ensureParentDir(clean)
		if leaf != "" && leaf != "." && leaf != ".." {
			parent.Files[leaf] = &asarNode{Link: hdr.LinkTarget}
		}
		return nopWriteCloser{}, nil
	}

	parent, leaf := w.ensureParentDir(clean)
	if leaf == "" || leaf == "." || leaf == ".." {
		return nopWriteCloser{}, nil
	}

	node := &asarNode{
		Offset:     strconv.FormatInt(w.spool.size, 10),
		Executable: hdr.Mode&0o111 != 0,
	}
	parent.Files[leaf] = node
	return &asarEntryWriter{
		w:         w,
		node:      node,
		wholeHash: sha256.New(),
	}, nil
}

type asarBatchJob struct {
	seq  int
	item vfs.BatchItem
}

type asarBatchResult struct {
	seq       int
	item      vfs.BatchItem
	data      []byte
	integrity *asarIntegrity
	err       error
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	workers := min(max(runtime.GOMAXPROCS(0), 1), 8)
	jobs := make(chan asarBatchJob, workers*2)
	results := make(chan asarBatchResult, workers*2)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				it := job.item
				if !it.Header.Mode.IsRegular() || it.Header.Mode.IsDir() || strings.HasSuffix(it.Header.Path, "/") || it.Open == nil {
					results <- asarBatchResult{seq: job.seq, item: it}
					continue
				}
				rc, err := it.Open(ctx)
				if err != nil {
					results <- asarBatchResult{seq: job.seq, item: it, err: err}
					continue
				}
				var data []byte
				if it.Header.UncompressedSize > 0 && it.Header.UncompressedSize <= asarMemSpoolLimit {
					buf := make([]byte, it.Header.UncompressedSize)
					n, rErr := io.ReadFull(rc, buf)
					_ = rc.Close()
					if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
						results <- asarBatchResult{seq: job.seq, item: it, err: rErr}
						continue
					}
					data = buf[:n]
				} else {
					var rErr error
					data, rErr = io.ReadAll(rc)
					_ = rc.Close()
					if rErr != nil {
						results <- asarBatchResult{seq: job.seq, item: it, err: rErr}
						continue
					}
				}
				results <- asarBatchResult{
					seq:       job.seq,
					item:      it,
					data:      data,
					integrity: computeASARIntegrity(data),
				}
			}
		}()
	}

	go func() {
		seq := 0
		for it := range items {
			if ctx.Err() != nil {
				break
			}
			jobs <- asarBatchJob{seq: seq, item: it}
			seq++
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	pending := make(map[int]asarBatchResult)
	nextSeq := 0
	var firstErr error

	consume := func(res asarBatchResult) {
		if firstErr != nil {
			return
		}
		if res.err != nil {
			firstErr = res.err
			return
		}
		hdr := res.item.Header
		clean := normalizeASARPath(hdr.Path)
		if clean == "" || clean == "." {
			return
		}
		if hdr.Mode.IsDir() || strings.HasSuffix(hdr.Path, "/") {
			parent, leaf := w.ensureParentDir(clean)
			if leaf != "" && leaf != "." && leaf != ".." {
				if existing, ok := parent.Files[leaf]; !ok || existing.Files == nil {
					parent.Files[leaf] = &asarNode{Files: make(map[string]*asarNode)}
				}
			}
			return
		}
		if hdr.Mode&fs.ModeSymlink != 0 && hdr.LinkTarget != "" {
			parent, leaf := w.ensureParentDir(clean)
			if leaf != "" && leaf != "." && leaf != ".." {
				parent.Files[leaf] = &asarNode{Link: hdr.LinkTarget}
			}
			return
		}
		parent, leaf := w.ensureParentDir(clean)
		if leaf == "" || leaf == "." || leaf == ".." {
			return
		}
		off := w.spool.size
		if len(res.data) > 0 {
			if err := w.spool.WriteOwned(res.data); err != nil {
				firstErr = err
				return
			}
		}
		integ := res.integrity
		if integ == nil {
			integ = computeASARIntegrity(nil)
		}
		parent.Files[leaf] = &asarNode{
			Size:       int64(len(res.data)),
			Offset:     strconv.FormatInt(off, 10),
			Executable: hdr.Mode&0o111 != 0,
			Integrity:  integ,
		}
		if onBytes != nil && len(res.data) > 0 {
			onBytes(int64(len(res.data)), int64(len(res.data)))
		}
	}

	for res := range results {
		pending[res.seq] = res
		for {
			cur, ok := pending[nextSeq]
			if !ok {
				break
			}
			delete(pending, nextSeq)
			consume(cur)
			nextSeq++
		}
	}
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func (w *archiveWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	defer w.spool.cleanup()

	jsonBytes, err := json.Marshal(&w.root)
	if err != nil {
		return err
	}
	jsonLen := len(jsonBytes)
	pad := (4 - (jsonLen % 4)) % 4
	paddedLen := jsonLen + pad
	p2Payload := uint32(4 + paddedLen)
	headerSize := uint32(4 + p2Payload)

	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 4)
	binary.LittleEndian.PutUint32(hdr[4:8], headerSize)
	binary.LittleEndian.PutUint32(hdr[8:12], p2Payload)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(jsonLen))

	bw := bufio.NewWriterSize(w.dst, 256<<10)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := bw.Write(jsonBytes); err != nil {
		return err
	}
	if pad > 0 {
		var zeros [3]byte
		if _, err := bw.Write(zeros[:pad]); err != nil {
			return err
		}
	}
	if err := w.spool.copyTo(bw); err != nil {
		return err
	}
	return bw.Flush()
}

type asarEntryWriter struct {
	w         *archiveWriter
	node      *asarNode
	wholeHash hash.Hash
	blockHash hash.Hash
	blockPos  int
	blocks    []string
	size      int64
	closed    bool
}

func (e *asarEntryWriter) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("asar: entry writer closed")
	}
	n, err := e.w.spool.Write(p)
	if n > 0 {
		written := p[:n]
		prevSize := e.size
		e.size += int64(n)
		_, _ = e.wholeHash.Write(written)

		// Fast path: while total size stays strictly within one 4 MiB block,
		// wholeHash equals the single block hash and no second SHA-256 pass is needed.
		if e.blockHash == nil {
			if e.size < int64(asarIntegrityBlock) {
				return n, err
			}
			// Crossed or reached 4 MiB boundary: initialize blockHash from spool if needed,
			// or when exactly at boundary, capture wholeHash as block 0.
			if prevSize == 0 && e.size == int64(asarIntegrityBlock) {
				e.blocks = append(e.blocks, hex.EncodeToString(e.wholeHash.Sum(nil)))
				e.blockHash = sha256.New()
				e.blockPos = 0
				return n, err
			}
			e.blockHash = sha256.New()
			// Re-hash the current first block prefix from spool when crossing mid-Write.
			// For small writes crossing 4 MiB, split across boundary cleanly:
			needForFirst := int(int64(asarIntegrityBlock) - prevSize)
			if needForFirst > 0 && needForFirst <= len(written) {
				// wholeHash already absorbed written[:len(written)]; compute block 0 directly from spool.
				e.blocks = append(e.blocks, e.hashBlockFromSpool(e.w.spool.size-e.size, int64(asarIntegrityBlock)))
				written = written[needForFirst:]
				e.blockPos = 0
			}
		}
		for len(written) > 0 {
			rem := asarIntegrityBlock - e.blockPos
			step := min(len(written), rem)
			_, _ = e.blockHash.Write(written[:step])
			e.blockPos += step
			written = written[step:]
			if e.blockPos == asarIntegrityBlock {
				e.blocks = append(e.blocks, hex.EncodeToString(e.blockHash.Sum(nil)))
				e.blockHash.Reset()
				e.blockPos = 0
			}
		}
	}
	return n, err
}

func (e *asarEntryWriter) hashBlockFromSpool(off int64, length int64) string {
	h := sha256.New()
	if !e.w.spool.spilled {
		end := off + length
		var pos int64
		writeSlice := func(b []byte) {
			segEnd := pos + int64(len(b))
			if segEnd > off && pos < end {
				start := max(off-pos, 0)
				stop := min(end-pos, int64(len(b)))
				_, _ = h.Write(b[start:stop])
			}
			pos = segEnd
		}
		for _, ch := range e.w.spool.chunks {
			writeSlice(ch)
			if pos >= end {
				return hex.EncodeToString(h.Sum(nil))
			}
		}
		writeSlice(e.w.spool.mem.Bytes())
		return hex.EncodeToString(h.Sum(nil))
	}
	if e.w.spool.tmp != nil {
		sr := io.NewSectionReader(e.w.spool.tmp, off, length)
		_, _ = io.Copy(h, sr)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (e *asarEntryWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	e.node.Size = e.size
	wholeHex := hex.EncodeToString(e.wholeHash.Sum(nil))
	if e.blockHash == nil {
		e.blocks = []string{wholeHex}
	} else if e.blockPos > 0 || len(e.blocks) == 0 {
		e.blocks = append(e.blocks, hex.EncodeToString(e.blockHash.Sum(nil)))
	}
	e.node.Integrity = &asarIntegrity{
		Algorithm: "SHA256",
		Hash:      wholeHex,
		BlockSize: asarIntegrityBlock,
		Blocks:    e.blocks,
	}
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
