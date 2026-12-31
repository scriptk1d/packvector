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
	"strconv"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const asarMemSpoolLimit = 32 << 20 // 32 MiB in-memory payload spool before spilling to temp file

type asarSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	size    int64
}

func (s *asarSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && int64(s.mem.Len())+int64(len(p)) > asarMemSpoolLimit {
		f, err := os.CreateTemp("", "packvector-asar-*.spool")
		if err != nil {
			return 0, err
		}
		if s.mem.Len() > 0 {
			if _, err := io.Copy(f, &s.mem); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			s.mem.Reset()
		}
		s.tmp = f
		s.spilled = true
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
		if s.mem.Len() == 0 {
			return nil
		}
		_, err := dst.Write(s.mem.Bytes())
		return err
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(dst, s.tmp)
	return err
}

func (s *asarSpool) cleanup() {
	s.mem.Reset()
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
		blockHash: sha256.New(),
	}, nil
}

func (w *archiveWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	for it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		ew, err := w.CreateEntry(ctx, it.Header)
		if err != nil {
			return err
		}
		if it.Open != nil && it.Header.Mode.IsRegular() {
			rc, err := it.Open(ctx)
			if err != nil {
				_ = ew.Close()
				return err
			}
			n, copyErr := io.Copy(ew, rc)
			_ = rc.Close()
			cErr := ew.Close()
			if copyErr != nil {
				return copyErr
			}
			if cErr != nil {
				return cErr
			}
			if onBytes != nil && n > 0 {
				onBytes(n, n)
			}
		} else {
			if err := ew.Close(); err != nil {
				return err
			}
		}
	}
	return nil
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
		e.size += int64(n)
		_, _ = e.wholeHash.Write(written)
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

func (e *asarEntryWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	e.node.Size = e.size
	if e.blockPos > 0 || len(e.blocks) == 0 {
		e.blocks = append(e.blocks, hex.EncodeToString(e.blockHash.Sum(nil)))
	}
	e.node.Integrity = &asarIntegrity{
		Algorithm: "SHA256",
		Hash:      hex.EncodeToString(e.wholeHash.Sum(nil)),
		BlockSize: asarIntegrityBlock,
		Blocks:    e.blocks,
	}
	return nil
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }
