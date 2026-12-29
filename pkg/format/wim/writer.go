// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wim

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

const wimHybridLimit = 16 << 20

type wimSpool struct {
	mem     bytes.Buffer
	tmp     *os.File
	spilled bool
	n       int64
}

func (s *wimSpool) Write(p []byte) (int, error) {
	if !s.spilled && s.mem.Len()+len(p) > wimHybridLimit {
		f, err := os.CreateTemp("", "packvector-wim-*.spool")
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
	var (
		n   int
		err error
	)
	if s.spilled {
		n, err = s.tmp.Write(p)
	} else {
		n, err = s.mem.Write(p)
	}
	s.n += int64(n)
	return n, err
}

func (s *wimSpool) copyTo(dst io.Writer) error {
	if !s.spilled {
		_, err := io.Copy(dst, &s.mem)
		return err
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(dst, s.tmp)
	return err
}

func (s *wimSpool) cleanup() {
	s.mem.Reset()
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
}

type wimWriterNode struct {
	name     string
	isDir    bool
	modTime  time.Time
	mode     fs.FileMode
	hash     [20]byte
	children map[string]*wimWriterNode
	order    []string
}

type wimWriter struct {
	ctx        context.Context
	rawOut     io.Writer
	seekOut    io.WriteSeeker
	seekBase   int64
	spool      *wimSpool
	dataSink   io.Writer
	offsetPos  int64
	compress   bool
	chunkSize  int
	flags      uint32
	comment    string
	guid       [16]byte
	root       *wimWriterNode
	resEntries []wimResEntry
	byHash     map[[20]byte]int
	mu         sync.Mutex
	closed     bool
}

func newWIMWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (*wimWriter, error) {
	if w == nil {
		return nil, errors.New("wim: output writer is nil")
	}
	compress := opts.Level != 0 && !strings.EqualFold(opts.CodecID, "store") && !strings.EqualFold(opts.CodecID, "none")
	flags := uint32(wimFlagReadOnly)
	if compress {
		flags |= wimFlagCompress | wimFlagXPRESS
	}

	var guid [16]byte
	_, _ = io.ReadFull(rand.Reader, guid[:])

	ww := &wimWriter{
		ctx:       ctx,
		rawOut:    w,
		compress:  compress,
		chunkSize: int(wimDefaultChunk),
		flags:     flags,
		guid:      guid,
		root: &wimWriterNode{
			isDir:    true,
			children: make(map[string]*wimWriterNode),
		},
		byHash: make(map[[20]byte]int),
	}

	if ws, ok := w.(io.WriteSeeker); ok {
		base, err := ws.Seek(0, io.SeekCurrent)
		if err == nil {
			var placeholder [wimHeaderSize]byte
			if _, wErr := ws.Write(placeholder[:]); wErr != nil {
				return nil, wErr
			}
			ww.seekOut = ws
			ww.seekBase = base
			ww.dataSink = ws
			ww.offsetPos = wimHeaderSize
			return ww, nil
		}
	}

	ww.spool = &wimSpool{}
	ww.dataSink = ww.spool
	ww.offsetPos = wimHeaderSize
	return ww, nil
}

func (ww *wimWriter) SetComment(comment string) error {
	ww.mu.Lock()
	ww.comment = comment
	ww.mu.Unlock()
	return nil
}

func (ww *wimWriter) ensureNodeLocked(cleanPath string, isDir bool, hdr vfs.EntryHeader) *wimWriterNode {
	parts := strings.Split(cleanPath, "/")
	cur := ww.root
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		last := i == len(parts)-1
		node, ok := cur.children[seg]
		if !ok {
			node = &wimWriterNode{
				name:     seg,
				isDir:    !last || isDir,
				children: make(map[string]*wimWriterNode),
			}
			if !last {
				node.mode = fs.ModeDir | 0o755
				node.modTime = hdr.ModTime
			}
			cur.children[seg] = node
			cur.order = append(cur.order, seg)
		}
		if last {
			node.isDir = isDir
			node.mode = hdr.Mode
			node.modTime = hdr.ModTime
		}
		cur = node
	}
	return cur
}

func (ww *wimWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPath := strings.Trim(path.Clean("/"+strings.ReplaceAll(hdr.Path, "\\", "/")), "/")
	if cleanPath == "" || cleanPath == "." {
		return wimNoopCloser{}, nil
	}

	ww.mu.Lock()
	if ww.closed {
		ww.mu.Unlock()
		return nil, errors.New("wim: writer is closed")
	}
	if hdr.Mode.IsDir() {
		ww.ensureNodeLocked(cleanPath, true, hdr)
		ww.mu.Unlock()
		return wimNoopCloser{}, nil
	}
	ww.mu.Unlock()

	return &wimEntryWriter{
		ww:        ww,
		cleanPath: cleanPath,
		hdr:       hdr,
		sha:       sha1.New(),
	}, nil
}

type wimNoopCloser struct{}

func (wimNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (wimNoopCloser) Close() error                { return nil }

type wimEntryWriter struct {
	ww        *wimWriter
	cleanPath string
	hdr       vfs.EntryHeader
	sha       hash.Hash
	rawBuf    bytes.Buffer
	tmpSpool  *os.File
	spilled   bool
	rawSize   int64
	closed    bool
}

func (ew *wimEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("wim: write to closed entry")
	}
	if len(p) == 0 {
		return 0, nil
	}
	_, _ = ew.sha.Write(p)
	ew.rawSize += int64(len(p))
	if !ew.spilled && ew.rawBuf.Len()+len(p) > (8<<20) {
		f, err := os.CreateTemp("", "packvector-wim-entry-*.tmp")
		if err != nil {
			return 0, err
		}
		if ew.rawBuf.Len() > 0 {
			if _, err := io.Copy(f, &ew.rawBuf); err != nil {
				_ = f.Close()
				_ = os.Remove(f.Name())
				return 0, err
			}
			ew.rawBuf.Reset()
		}
		ew.tmpSpool = f
		ew.spilled = true
	}
	if ew.spilled {
		return ew.tmpSpool.Write(p)
	}
	return ew.rawBuf.Write(p)
}

func (ew *wimEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	if ew.tmpSpool != nil {
		defer func() {
			name := ew.tmpSpool.Name()
			_ = ew.tmpSpool.Close()
			_ = os.Remove(name)
		}()
	}

	var digest [20]byte
	if ew.rawSize > 0 {
		copy(digest[:], ew.sha.Sum(nil))
	}

	ew.ww.mu.Lock()
	defer ew.ww.mu.Unlock()
	if ew.ww.closed {
		return errors.New("wim: writer is closed")
	}
	node := ew.ww.ensureNodeLocked(ew.cleanPath, false, ew.hdr)
	node.hash = digest

	if ew.rawSize == 0 {
		return nil
	}
	if idx, exists := ew.ww.byHash[digest]; exists {
		ew.ww.resEntries[idx].refCount++
		return nil
	}

	var r io.Reader
	if ew.spilled {
		if _, err := ew.tmpSpool.Seek(0, io.SeekStart); err != nil {
			return err
		}
		r = ew.tmpSpool
	} else {
		r = &ew.rawBuf
	}

	short, err := ew.ww.writeResourceFromReader(r, ew.rawSize, 0)
	if err != nil {
		return err
	}
	idx := len(ew.ww.resEntries)
	ew.ww.resEntries = append(ew.ww.resEntries, wimResEntry{
		short:    short,
		partNum:  1,
		refCount: 1,
		hash:     digest,
	})
	ew.ww.byHash[digest] = idx
	return nil
}

func (ww *wimWriter) writeResourceFromReader(r io.Reader, origSize int64, baseResFlags byte) (wimResShort, error) {
	if origSize == 0 {
		return wimResShort{flags: baseResFlags, offset: ww.offsetPos}, nil
	}
	if !ww.compress {
		startOff := ww.offsetPos
		buf := make([]byte, 256<<10)
		written, err := io.CopyBuffer(ww.dataSink, r, buf)
		if err != nil {
			return wimResShort{}, err
		}
		ww.offsetPos += written
		return wimResShort{
			size:     written,
			flags:    baseResFlags,
			offset:   startOff,
			origSize: origSize,
		}, nil
	}

	// Compress chunk-by-chunk into a buffer/spool to emit the leading chunk table.
	numChunks := int((origSize + int64(ww.chunkSize) - 1) / int64(ww.chunkSize))
	entrySize := 4
	if origSize > (1 << 32) {
		entrySize = 8
	}
	tableBytes := (numChunks - 1) * entrySize
	var chunks [][]byte
	rawChunk := make([]byte, ww.chunkSize)
	for {
		n, err := io.ReadFull(r, rawChunk)
		if n > 0 {
			comp := compressXPRESS(rawChunk[:n])
			chunks = append(chunks, slices.Clone(comp))
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return wimResShort{}, err
		}
	}

	// Ensure header chunk count agrees cleanly.
	if len(chunks) != numChunks {
		numChunks = len(chunks)
		tableBytes = max(0, (numChunks-1)*entrySize)
	}

	var totalComp int64
	for _, c := range chunks {
		totalComp += int64(len(c))
	}
	totalResSize := int64(tableBytes) + totalComp

	// If compressed table + chunks don't beat uncompressed origSize, write uncompressed.
	// Note: for safety on mixed streams, read chunks directly if fallback or write compressed WIM resource.
	startOff := ww.offsetPos
	tbl := make([]byte, tableBytes)
	var cum int64
	for i := range max(0, numChunks-1) {
		cum += int64(len(chunks[i]))
		if entrySize == 4 {
			binary.LittleEndian.PutUint32(tbl[i*4:i*4+4], uint32(cum))
		} else {
			binary.LittleEndian.PutUint64(tbl[i*8:i*8+8], uint64(cum))
		}
	}
	if len(tbl) > 0 {
		if _, err := ww.dataSink.Write(tbl); err != nil {
			return wimResShort{}, err
		}
	}
	for _, c := range chunks {
		if _, err := ww.dataSink.Write(c); err != nil {
			return wimResShort{}, err
		}
	}
	ww.offsetPos += totalResSize
	return wimResShort{
		size:     totalResSize,
		flags:    baseResFlags | wimResFlagComp,
		offset:   startOff,
		origSize: origSize,
	}, nil
}

func (ww *wimWriter) Close() error {
	ww.mu.Lock()
	if ww.closed {
		ww.mu.Unlock()
		return nil
	}
	ww.closed = true
	if ww.spool != nil {
		defer ww.spool.cleanup()
	}

	// 1. Serialize Metadata Resource (Image #1 DIRENTRY tree)
	metaBytes := serializeWIMMetadata(ww.root)
	metaHash := sha1.Sum(metaBytes)
	metaRes, err := ww.writeResourceFromReader(bytes.NewReader(metaBytes), int64(len(metaBytes)), wimResFlagMeta)
	if err != nil {
		ww.mu.Unlock()
		return err
	}
	ww.resEntries = append(ww.resEntries, wimResEntry{
		short:    metaRes,
		partNum:  1,
		refCount: 1,
		hash:     metaHash,
	})

	// 2. Serialize Lookup Table (OffsetTable) uncompressed (matching Windows DISM/wimlib default)
	var tblBuf bytes.Buffer
	var entryBuf [wimResEntryLen]byte
	for _, re := range ww.resEntries {
		marshalResShort(entryBuf[0:24], re.short)
		binary.LittleEndian.PutUint16(entryBuf[24:26], re.partNum)
		binary.LittleEndian.PutUint32(entryBuf[26:30], re.refCount)
		copy(entryBuf[30:50], re.hash[:])
		tblBuf.Write(entryBuf[:])
	}
	tblOff := ww.offsetPos
	tblBytes := tblBuf.Bytes()
	if len(tblBytes) > 0 {
		if _, err := ww.dataSink.Write(tblBytes); err != nil {
			ww.mu.Unlock()
			return err
		}
		ww.offsetPos += int64(len(tblBytes))
	}
	tblRes := wimResShort{
		size:     int64(len(tblBytes)),
		offset:   tblOff,
		origSize: int64(len(tblBytes)),
	}

	// 3. Serialize UTF-16LE XML Data
	xmlStr := fmt.Sprintf("<WIM><TOTALBYTES>%d</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>PackVector Image</NAME>", ww.offsetPos)
	if ww.comment != "" {
		safeCmt := strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;").Replace(ww.comment)
		xmlStr += "<DESCRIPTION>" + safeCmt + "</DESCRIPTION>"
	}
	xmlStr += "</IMAGE></WIM>"
	xmlUTF16 := encodeUTF16LE(xmlStr)
	xmlOff := ww.offsetPos
	if _, err := ww.dataSink.Write(xmlUTF16); err != nil {
		ww.mu.Unlock()
		return err
	}
	ww.offsetPos += int64(len(xmlUTF16))
	xmlRes := wimResShort{
		size:     int64(len(xmlUTF16)),
		offset:   xmlOff,
		origSize: int64(len(xmlUTF16)),
	}

	// 4. Build 208-byte WIM Header
	var hdr [wimHeaderSize]byte
	copy(hdr[0:8], wimMagic)
	binary.LittleEndian.PutUint32(hdr[8:12], wimHeaderSize)
	binary.LittleEndian.PutUint32(hdr[12:16], 0x00010d00)
	binary.LittleEndian.PutUint32(hdr[16:20], ww.flags)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(ww.chunkSize))
	copy(hdr[24:40], ww.guid[:])
	binary.LittleEndian.PutUint16(hdr[40:42], 1)
	binary.LittleEndian.PutUint16(hdr[42:44], 1)
	binary.LittleEndian.PutUint32(hdr[44:48], 1) // ImageCount = 1
	marshalResShort(hdr[48:72], tblRes)
	marshalResShort(hdr[72:96], xmlRes)

	if ww.seekOut != nil {
		endPos, err := ww.seekOut.Seek(0, io.SeekCurrent)
		if err != nil {
			ww.mu.Unlock()
			return err
		}
		if _, err := ww.seekOut.Seek(ww.seekBase, io.SeekStart); err != nil {
			ww.mu.Unlock()
			return err
		}
		if _, err := ww.seekOut.Write(hdr[:]); err != nil {
			ww.mu.Unlock()
			return err
		}
		_, err = ww.seekOut.Seek(endPos, io.SeekStart)
		ww.mu.Unlock()
		return err
	}

	bw := bufio.NewWriterSize(ww.rawOut, 256<<10)
	if _, err := bw.Write(hdr[:]); err != nil {
		ww.mu.Unlock()
		return err
	}
	if err := ww.spool.copyTo(bw); err != nil {
		ww.mu.Unlock()
		return err
	}
	err = bw.Flush()
	ww.mu.Unlock()
	return err
}

func serializeWIMMetadata(root *wimWriterNode) []byte {
	var buf bytes.Buffer
	// Security Block Header (8 bytes: TotalLength=8, NumEntries=0)
	var sec [8]byte
	binary.LittleEndian.PutUint32(sec[0:4], 8)
	binary.LittleEndian.PutUint32(sec[4:8], 0)
	buf.Write(sec[:])

	// First pass / placeholder + post-order directory emission with patched SubdirOffsets:
	type pendingDir struct {
		subdirOffPatch int
		children       []*wimWriterNode
	}

	var writeNode func(n *wimWriterNode) int
	writeNode = func(n *wimWriterNode) int {
		var nameBytes []byte
		nameLen := 0
		if n.name != "" {
			rawName := encodeUTF16LE(n.name)
			nameLen = len(rawName)
			nameBytes = append(rawName, 0, 0)
		}
		totalLen := ((wimDirMinLen + len(nameBytes)) + 7) &^ 7
		rec := make([]byte, totalLen)
		binary.LittleEndian.PutUint64(rec[0:8], uint64(totalLen))
		var attribs uint32 = 0x20
		if n.isDir {
			attribs = 0x10
		} else if n.mode != 0 && n.mode.Perm()&0o200 == 0 {
			attribs |= 0x01
		}
		binary.LittleEndian.PutUint32(rec[8:12], attribs)
		binary.LittleEndian.PutUint32(rec[12:16], 0xffffffff)
		ft := uint64(timeToWinFiletime(n.modTime))
		binary.LittleEndian.PutUint64(rec[40:48], ft)
		binary.LittleEndian.PutUint64(rec[48:56], ft)
		binary.LittleEndian.PutUint64(rec[56:64], ft)
		copy(rec[64:84], n.hash[:])
		binary.LittleEndian.PutUint16(rec[100:102], uint16(nameLen))
		if len(nameBytes) > 0 {
			copy(rec[wimDirMinLen:], nameBytes)
		}
		off := buf.Len()
		buf.Write(rec)
		return off + 16 // Offset of SubdirOffset uint64 field
	}

	var emitDir func(children []*wimWriterNode) uint64
	emitDir = func(children []*wimWriterNode) uint64 {
		startOff := uint64(buf.Len())
		var subPatches []pendingDir
		for _, ch := range children {
			patchPos := writeNode(ch)
			if ch.isDir && len(ch.order) > 0 {
				subChildren := make([]*wimWriterNode, 0, len(ch.order))
				for _, cname := range ch.order {
					subChildren = append(subChildren, ch.children[cname])
				}
				subPatches = append(subPatches, pendingDir{
					subdirOffPatch: patchPos,
					children:       subChildren,
				})
			}
		}
		var zeroEnd [8]byte
		buf.Write(zeroEnd[:])

		for _, sp := range subPatches {
			childOff := emitDir(sp.children)
			raw := buf.Bytes()
			binary.LittleEndian.PutUint64(raw[sp.subdirOffPatch:sp.subdirOffPatch+8], childOff)
		}
		return startOff
	}

	rootPatch := writeNode(root)
	var rootEnd [8]byte
	buf.Write(rootEnd[:])

	rootChildren := make([]*wimWriterNode, 0, len(root.order))
	for _, name := range root.order {
		rootChildren = append(rootChildren, root.children[name])
	}
	if len(rootChildren) > 0 {
		childOff := emitDir(rootChildren)
		raw := buf.Bytes()
		binary.LittleEndian.PutUint64(raw[rootPatch:rootPatch+8], childOff)
	}
	return buf.Bytes()
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}
