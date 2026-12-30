// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rpm

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	rpmHybridSpoolLimit = 16 << 20
	rpmSpoolSlabSize    = 512 << 10
	rpmBatchPrefetchMax = 8 << 20
	rpmMaxMetaJSONBytes = 1 << 20

	rpmNewcMagic     = "070701"
	rpmNewcHeaderLen = 110
	rpmTrailerName   = "TRAILER!!!"
	rpmCPIOMaxSize   = 0xFFFFFFFF

	rpmRegionSignatures = 62
	rpmRegionImmutable  = 63

	rpmTypeChar        = 1
	rpmTypeInt8        = 2
	rpmTypeInt16       = 3
	rpmTypeInt32       = 4
	rpmTypeInt64       = 5
	rpmTypeString      = 6
	rpmTypeBin         = 7
	rpmTypeStringArray = 8
	rpmTypeI18NString  = 9

	rpmSigLongSize        = 270
	rpmSigLongArchiveSize = 271
	rpmSigSHA1            = 269
	rpmSigSHA256          = 273
	rpmSigSize            = 1000
	rpmSigMD5             = 1004
	rpmSigPayloadSize     = 1007

	rpmTagHeaderI18NTable   = 100
	rpmTagName              = 1000
	rpmTagVersion           = 1001
	rpmTagRelease           = 1002
	rpmTagSummary           = 1004
	rpmTagDescription       = 1005
	rpmTagBuildTime         = 1006
	rpmTagBuildHost         = 1007
	rpmTagSize              = 1009
	rpmTagVendor            = 1011
	rpmTagLicense           = 1014
	rpmTagPackager          = 1015
	rpmTagGroup             = 1016
	rpmTagURL               = 1020
	rpmTagOS                = 1021
	rpmTagArch              = 1022
	rpmTagFileSizes         = 1028
	rpmTagFileModes         = 1030
	rpmTagFileRDevs         = 1033
	rpmTagFileMTimes        = 1034
	rpmTagFileDigests       = 1035
	rpmTagFileLinkTos       = 1036
	rpmTagFileFlags         = 1037
	rpmTagFileUserName      = 1039
	rpmTagFileGroupName     = 1040
	rpmTagSourceRPM         = 1044
	rpmTagFileVerifyFlags   = 1045
	rpmTagRequireFlags      = 1048
	rpmTagRequireName       = 1049
	rpmTagRequireVersion    = 1050
	rpmTagRPMVersion        = 1064
	rpmTagFileDevices       = 1095
	rpmTagFileINodes        = 1096
	rpmTagFileLangs         = 1097
	rpmTagDirIndexes        = 1116
	rpmTagBasenames         = 1117
	rpmTagDirNames          = 1118
	rpmTagPayloadFormat     = 1124
	rpmTagPayloadCompressor = 1125
	rpmTagPayloadFlags      = 1126
	rpmTagLongFileSizes     = 5008
	rpmTagLongSize          = 5009
	rpmTagFileDigestAlgo    = 5011
	rpmTagPayloadDigest     = 5092
	rpmTagPayloadDigestAlgo = 5093

	rpmHashAlgoSHA256 = 8

	rpmSenseLessEqual = 0x0A
	rpmSenseRPMLIB    = 1 << 24
)

var (
	rpmHeaderMagic = [8]byte{0x8E, 0xAD, 0xE8, 0x01, 0x00, 0x00, 0x00, 0x00}
	rpmZeroPad     [8]byte

	rpmSlabPool = sync.Pool{
		New: func() any {
			b := make([]byte, rpmSpoolSlabSize)
			return &b
		},
	}
	rpmBufioPool = sync.Pool{
		New: func() any {
			return bufio.NewWriterSize(io.Discard, 256<<10)
		},
	}
	rpmSHA256Pool = sync.Pool{
		New: func() any {
			return sha256.New()
		},
	}
	rpmMD5Pool = sync.Pool{
		New: func() any {
			return md5.New()
		},
	}
)

func acquireMD5() hash.Hash {
	h := rpmMD5Pool.Get().(hash.Hash)
	h.Reset()
	return h
}

func releaseMD5(h hash.Hash) {
	if h == nil {
		return
	}
	h.Reset()
	rpmMD5Pool.Put(h)
}

type rpmPayloadTee struct {
	spool *rpmHybridSpool
	h     hash.Hash
}

func (t rpmPayloadTee) Write(p []byte) (int, error) {
	n, err := t.spool.Write(p)
	if n > 0 {
		_, _ = t.h.Write(p[:n])
	}
	return n, err
}

func acquireSHA256() hash.Hash {
	h := rpmSHA256Pool.Get().(hash.Hash)
	h.Reset()
	return h
}

func releaseSHA256(h hash.Hash) {
	if h == nil {
		return
	}
	h.Reset()
	rpmSHA256Pool.Put(h)
}

func acquireBufioWriter(dst io.Writer) *bufio.Writer {
	bw := rpmBufioPool.Get().(*bufio.Writer)
	bw.Reset(dst)
	return bw
}

func releaseBufioWriter(bw *bufio.Writer) {
	if bw == nil {
		return
	}
	bw.Reset(io.Discard)
	rpmBufioPool.Put(bw)
}

type rpmHybridSpool struct {
	slabs    [rpmHybridSpoolLimit / rpmSpoolSlabSize]*[]byte
	numSlabs int
	tmp      *os.File
	limit    int64
	spilled  bool
	size     int64
}

func (s *rpmHybridSpool) maxMemBytes() int64 {
	if s.limit > 0 && s.limit < rpmHybridSpoolLimit {
		return s.limit
	}
	return rpmHybridSpoolLimit
}

func (s *rpmHybridSpool) spillToFile() error {
	f, err := os.CreateTemp("", "packvector-rpm-*.spool")
	if err != nil {
		return err
	}
	rem := s.size
	for i := 0; i < s.numSlabs && rem > 0; i++ {
		n := int(min(int64(rpmSpoolSlabSize), rem))
		if _, wErr := f.Write((*s.slabs[i])[:n]); wErr != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return wErr
		}
		rem -= int64(n)
	}
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			rpmSlabPool.Put(s.slabs[i])
			s.slabs[i] = nil
		}
	}
	s.numSlabs = 0
	s.tmp = f
	s.spilled = true
	return nil
}

func (s *rpmHybridSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !s.spilled && s.size+int64(len(p)) > s.maxMemBytes() {
		if err := s.spillToFile(); err != nil {
			return 0, err
		}
	}
	if s.spilled {
		n, err := s.tmp.Write(p)
		s.size += int64(n)
		return n, err
	}
	written := 0
	for written < len(p) {
		slabIdx := int(s.size / rpmSpoolSlabSize)
		slabOff := int(s.size % rpmSpoolSlabSize)
		if slabIdx >= len(s.slabs) {
			if err := s.spillToFile(); err != nil {
				return written, err
			}
			n, err := s.tmp.Write(p[written:])
			s.size += int64(n)
			return written + n, err
		}
		ptr := s.slabs[slabIdx]
		if ptr == nil {
			ptr = rpmSlabPool.Get().(*[]byte)
			s.slabs[slabIdx] = ptr
			s.numSlabs = slabIdx + 1
		}
		copied := copy((*ptr)[slabOff:], p[written:])
		written += copied
		s.size += int64(copied)
	}
	return written, nil
}

var errRPMFileTooLarge = errors.New("rpm: file exceeds 4 GiB newc CPIO limit")

// readFromAndHash streams r directly into pooled 512 KiB slabs (spilling to a temp file
// only when maxMemBytes is exceeded) while updating h in place, avoiding an extra copy buffer.
func (s *rpmHybridSpool) readFromAndHash(ctx context.Context, r io.Reader, h hash.Hash, maxBytes int64) (int64, error) {
	limit := s.maxMemBytes()
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		if !s.spilled {
			slabIdx := int(s.size / rpmSpoolSlabSize)
			slabOff := int(s.size % rpmSpoolSlabSize)
			if s.size >= limit || slabIdx >= len(s.slabs) {
				if err := s.spillToFile(); err != nil {
					return total, err
				}
			} else {
				ptr := s.slabs[slabIdx]
				if ptr == nil {
					ptr = rpmSlabPool.Get().(*[]byte)
					s.slabs[slabIdx] = ptr
					s.numSlabs = slabIdx + 1
				}
				avail := int64(rpmSpoolSlabSize - slabOff)
				if rem := limit - s.size; rem < avail {
					avail = rem
				}
				n, rErr := r.Read((*ptr)[slabOff : slabOff+int(avail)])
				if n > 0 {
					if total+int64(n) > maxBytes {
						return total, errRPMFileTooLarge
					}
					chunk := (*ptr)[slabOff : slabOff+n]
					_, _ = h.Write(chunk)
					s.size += int64(n)
					total += int64(n)
				}
				if rErr != nil {
					if rErr == io.EOF {
						return total, nil
					}
					return total, rErr
				}
				continue
			}
		}
		// Spilled to temp file: stream with a pooled 64 KiB buffer.
		buf := vfs.GetSmallBuf()
		for {
			if err := ctx.Err(); err != nil {
				vfs.PutSmallBuf(buf)
				return total, err
			}
			n, rErr := r.Read(buf)
			if n > 0 {
				if total+int64(n) > maxBytes {
					vfs.PutSmallBuf(buf)
					return total, errRPMFileTooLarge
				}
				if _, wErr := s.tmp.Write(buf[:n]); wErr != nil {
					vfs.PutSmallBuf(buf)
					return total, wErr
				}
				_, _ = h.Write(buf[:n])
				s.size += int64(n)
				total += int64(n)
			}
			if rErr != nil {
				vfs.PutSmallBuf(buf)
				if rErr == io.EOF {
					return total, nil
				}
				return total, rErr
			}
		}
	}
}

func (s *rpmHybridSpool) copyTo(dst io.Writer) error {
	if s.size == 0 {
		return nil
	}
	if !s.spilled {
		rem := s.size
		for i := 0; i < s.numSlabs && rem > 0; i++ {
			n := int(min(int64(rpmSpoolSlabSize), rem))
			if _, err := dst.Write((*s.slabs[i])[:n]); err != nil {
				return err
			}
			rem -= int64(n)
		}
		return nil
	}
	if _, err := s.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	buf := vfs.GetLargeBuf()
	_, err := io.CopyBuffer(dst, s.tmp, buf)
	vfs.PutLargeBuf(buf)
	return err
}

func (s *rpmHybridSpool) cleanup() {
	for i := 0; i < s.numSlabs; i++ {
		if s.slabs[i] != nil {
			rpmSlabPool.Put(s.slabs[i])
			s.slabs[i] = nil
		}
	}
	s.numSlabs = 0
	if s.tmp != nil {
		name := s.tmp.Name()
		_ = s.tmp.Close()
		_ = os.Remove(name)
		s.tmp = nil
	}
	s.spilled = false
	s.size = 0
}

type rpmMetadata struct {
	Name        string
	Version     string
	Release     string
	Arch        string
	Summary     string
	Description string
	License     string
	Vendor      string
	URL         string
	Group       string
	OS          string
	Packager    string
	BuildHost   string
	BuildTime   time.Time
}

type rpmMetadataJSONDoc struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Release      string `json:"release"`
	Architecture string `json:"architecture"`
	Summary      string `json:"summary"`
	Description  string `json:"description"`
	License      string `json:"license"`
	Vendor       string `json:"vendor"`
	URL          string `json:"url"`
	Group        string `json:"group"`
	OS           string `json:"os"`
	Packager     string `json:"packager"`
	BuildHost    string `json:"build_host"`
	BuildTime    string `json:"build_time"`
}

func defaultRPMMetadata(now time.Time) rpmMetadata {
	return rpmMetadata{
		Name:        "packvector-package",
		Version:     "0.1.0",
		Release:     "1",
		Arch:        "noarch",
		Summary:     "RPM binary package created by PackVector",
		Description: "RPM binary package created by PackVector.",
		License:     "Unspecified",
		Group:       "Applications/Archiving",
		OS:          "linux",
		BuildHost:   "packvector",
		BuildTime:   now,
	}
}

func (m *rpmMetadata) applyJSON(raw []byte) {
	var doc rpmMetadataJSONDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	if s := strings.TrimSpace(doc.Name); s != "" {
		m.Name = s
	}
	if s := strings.TrimSpace(doc.Version); s != "" {
		m.Version = s
	}
	if s := strings.TrimSpace(doc.Release); s != "" {
		m.Release = s
	}
	if s := strings.TrimSpace(doc.Architecture); s != "" {
		m.Arch = s
	}
	if s := strings.TrimSpace(doc.Summary); s != "" {
		m.Summary = s
	}
	if s := strings.TrimSpace(doc.Description); s != "" {
		m.Description = s
	}
	if s := strings.TrimSpace(doc.License); s != "" {
		m.License = s
	}
	if s := strings.TrimSpace(doc.Vendor); s != "" {
		m.Vendor = s
	}
	if s := strings.TrimSpace(doc.URL); s != "" {
		m.URL = s
	}
	if s := strings.TrimSpace(doc.Group); s != "" {
		m.Group = s
	}
	if s := strings.TrimSpace(doc.OS); s != "" {
		m.OS = s
	}
	if s := strings.TrimSpace(doc.Packager); s != "" {
		m.Packager = s
	}
	if s := strings.TrimSpace(doc.BuildHost); s != "" {
		m.BuildHost = s
	}
	if s := strings.TrimSpace(doc.BuildTime); s != "" {
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil && tm.Unix() > 0 {
			m.BuildTime = tm.UTC()
		} else if tm, err := time.Parse(time.RFC3339, s); err == nil && tm.Unix() > 0 {
			m.BuildTime = tm.UTC()
		}
	}
}

type rpmRecordedFile struct {
	rpmPath    string
	size       uint64
	mode       uint16
	mtime      uint32
	digestHex  string
	linkTarget string
	inode      uint32
}

func newRPMWriter(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	} else {
		ctx = context.Background()
	}
	if w == nil {
		return nil, errors.New("rpm: output writer is nil")
	}

	codecName, err := resolveRPMCodecName(opts.CodecID)
	if err != nil {
		return nil, err
	}

	level := opts.Level
	if codecName == "none" {
		level = 0
	} else {
		if level <= 0 {
			level = 3
		}
		if level > 9 {
			level = 9
		}
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	now := time.Now().UTC()
	rw := &rpmWriter{
		ctx:         ctx,
		out:         w,
		now:         now,
		codecName:   codecName,
		level:       level,
		workers:     workers,
		meta:        defaultRPMMetadata(now),
		payloadHash: acquireSHA256(),
		seenPaths:   make(map[string]int),
	}

	dest := rpmPayloadTee{spool: &rw.payloadSpool, h: rw.payloadHash}
	var cpioDst io.Writer = dest
	if codecName != "none" {
		if sc, ok := codec.DefaultRegistry.Get(codecName); ok {
			cw, cErr := sc.NewWriter(dest, codec.Options{
				Level:       level,
				Concurrency: workers,
				SizeHint:    opts.SizeHint,
			})
			if cErr != nil {
				rw.cleanupResources()
				return nil, cErr
			}
			rw.compW = cw
			cpioDst = cw
		} else if codecName == "gzip" {
			gw, gErr := gzip.NewWriterLevel(dest, level)
			if gErr != nil {
				rw.cleanupResources()
				return nil, gErr
			}
			rw.compW = gw
			cpioDst = gw
		} else {
			// Fall back gracefully to uncompressed CPIO when codec is not linked into registry.
			rw.codecName = "none"
			rw.level = 0
		}
	}
	rw.cpioBuf = acquireBufioWriter(cpioDst)
	return rw, nil
}

func resolveRPMCodecName(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "zstd", "zst":
		return "zstd", nil
	case "gzip", "gz":
		return "gzip", nil
	case "xz":
		return "xz", nil
	case "bzip2", "bz2":
		return "bzip2", nil
	case "store", "none", "copy":
		return "none", nil
	default:
		return "", fmt.Errorf("rpm: unsupported codec %q: %w", raw, vfs.ErrUnsupportedFormat)
	}
}

type rpmWriter struct {
	ctx          context.Context
	out          io.Writer
	now          time.Time
	codecName    string
	level        int
	workers      int
	meta         rpmMetadata
	payloadSpool rpmHybridSpool
	payloadHash  hash.Hash
	compW        io.WriteCloser
	cpioBuf      *bufio.Writer
	cpioBytes    int64
	nextIno      uint32
	files        []rpmRecordedFile
	seenPaths    map[string]int
	mu           sync.Mutex
	active       io.Closer
	batchActive  bool
	failed       bool
	closed       bool
}

func (rw *rpmWriter) SetComment(_ string) error { return nil }

func (rw *rpmWriter) cleanupResources() {
	if rw.cpioBuf != nil {
		releaseBufioWriter(rw.cpioBuf)
		rw.cpioBuf = nil
	}
	if rw.payloadHash != nil {
		releaseSHA256(rw.payloadHash)
		rw.payloadHash = nil
	}
	rw.payloadSpool.cleanup()
}

func normalizeRPMEntryPath(rawPath string, modeDir bool) (cleanPath string, isDir bool, isMetaFile bool, skip bool) {
	slashPath := strings.ReplaceAll(rawPath, "\\", "/")
	isDir = modeDir || strings.HasSuffix(slashPath, "/")
	clean := strings.Trim(path.Clean("/"+slashPath), "/")
	if clean == "" || clean == "." || clean == "RPM-META" {
		return "", false, false, true
	}
	if clean == "RPM-META/package.json" {
		return clean, false, true, false
	}
	return clean, isDir, false, false
}

func fsModeToRPMMode(mode fs.FileMode, isDir, isSymlink bool) uint16 {
	perm := uint16(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		perm |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		perm |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		perm |= 0o1000
	}
	switch {
	case isSymlink:
		if perm&0o777 == 0 {
			perm |= 0o777
		}
		return 0o120000 | perm
	case isDir:
		if perm&0o777 == 0 {
			perm |= 0o755
		}
		return 0o040000 | perm
	default:
		if mode.Perm() == 0 && perm == 0 {
			perm = 0o644
		}
		return 0o100000 | perm
	}
}

func normalizeRPMModTime(tm, fallback time.Time) uint32 {
	if tm.IsZero() {
		tm = fallback
	}
	sec := tm.Unix()
	if sec < 0 {
		return 0
	}
	if sec > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(sec)
}

const hexUpperDigits = "0123456789ABCDEF"

func putHex8(dst []byte, v uint32) {
	for i := 7; i >= 0; i-- {
		dst[i] = hexUpperDigits[v&0xF]
		v >>= 4
	}
}

func (rw *rpmWriter) writeCPIOHeaderLocked(ino, mode, uid, gid, nlink, mtime, filesize uint32, name string) error {
	nameLen := len(name) + 1
	var hdr [rpmNewcHeaderLen]byte
	copy(hdr[0:6], rpmNewcMagic)
	putHex8(hdr[6:14], ino)
	putHex8(hdr[14:22], mode)
	putHex8(hdr[22:30], uid)
	putHex8(hdr[30:38], gid)
	putHex8(hdr[38:46], nlink)
	putHex8(hdr[46:54], mtime)
	putHex8(hdr[54:62], filesize)
	putHex8(hdr[62:70], 0)
	putHex8(hdr[70:78], 0)
	putHex8(hdr[78:86], 0)
	putHex8(hdr[86:94], 0)
	putHex8(hdr[94:102], uint32(nameLen))
	putHex8(hdr[102:110], 0)

	if _, err := rw.cpioBuf.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := rw.cpioBuf.WriteString(name); err != nil {
		return err
	}
	if err := rw.cpioBuf.WriteByte(0); err != nil {
		return err
	}
	totalHdr := rpmNewcHeaderLen + nameLen
	pad := (4 - (totalHdr % 4)) % 4
	if pad > 0 {
		if _, err := rw.cpioBuf.Write(rpmZeroPad[:pad]); err != nil {
			return err
		}
	}
	rw.cpioBytes += int64(totalHdr + pad)
	return nil
}

func (rw *rpmWriter) writeCPIODataPadLocked(dataSize int64) error {
	pad := int((4 - (dataSize % 4)) % 4)
	if pad > 0 {
		if _, err := rw.cpioBuf.Write(rpmZeroPad[:pad]); err != nil {
			return err
		}
		rw.cpioBytes += int64(pad)
	}
	return nil
}

func (rw *rpmWriter) recordFileLocked(rec rpmRecordedFile) {
	if idx, exists := rw.seenPaths[rec.rpmPath]; exists {
		rw.files[idx] = rec
		return
	}
	rw.seenPaths[rec.rpmPath] = len(rw.files)
	rw.files = append(rw.files, rec)
}

func (rw *rpmWriter) emitNonRegularLocked(cleanPath string, isDir, isSymlink bool, hdr vfs.EntryHeader) error {
	rw.nextIno++
	ino := rw.nextIno
	rpmMode := fsModeToRPMMode(hdr.Mode, isDir, isSymlink)
	mtime := normalizeRPMModTime(hdr.ModTime, rw.now)
	uid := uint32(max(hdr.UID, 0))
	gid := uint32(max(hdr.GID, 0))
	nlink := uint32(1)
	if isDir {
		nlink = 2
	}

	var payload []byte
	var linkTarget string
	var hdrFileSize uint64
	if isSymlink {
		linkTarget = hdr.LinkTarget
		payload = []byte(linkTarget)
		if int64(len(payload)) > rpmCPIOMaxSize {
			return fmt.Errorf("rpm: symlink target too long for %q", cleanPath)
		}
		hdrFileSize = uint64(len(payload))
	}

	cpioName := "./" + cleanPath
	if err := rw.writeCPIOHeaderLocked(ino, uint32(rpmMode), uid, gid, nlink, mtime, uint32(len(payload)), cpioName); err != nil {
		rw.failed = true
		return err
	}
	if len(payload) > 0 {
		if _, err := rw.cpioBuf.Write(payload); err != nil {
			rw.failed = true
			return err
		}
		rw.cpioBytes += int64(len(payload))
		if err := rw.writeCPIODataPadLocked(int64(len(payload))); err != nil {
			rw.failed = true
			return err
		}
	}

	rw.recordFileLocked(rpmRecordedFile{
		rpmPath:    "/" + cleanPath,
		size:       hdrFileSize,
		mode:       rpmMode,
		mtime:      mtime,
		linkTarget: linkTarget,
		inode:      ino,
	})
	return nil
}

func (rw *rpmWriter) CreateEntry(ctx context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	return rw.createEntry(ctx, hdr, false)
}

func (rw *rpmWriter) createEntry(ctx context.Context, hdr vfs.EntryHeader, fromBatch bool) (io.WriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cleanPath, isDir, isMetaFile, skip := normalizeRPMEntryPath(hdr.Path, hdr.Mode.IsDir())
	if skip {
		return rpmNoopCloser{}, nil
	}
	isSymlink := hdr.Mode&fs.ModeSymlink != 0 || (!isDir && hdr.LinkTarget != "")

	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.closed {
		return nil, errors.New("rpm: writer is closed")
	}
	if rw.active != nil || (!fromBatch && rw.batchActive) {
		return nil, errors.New("rpm: concurrent CreateEntry streams are not supported")
	}
	if rw.failed {
		return nil, errors.New("rpm: writer is in failed state")
	}

	if isMetaFile {
		mw := &rpmMetaEntryWriter{rw: rw}
		rw.active = mw
		return mw, nil
	}

	if isSymlink {
		if err := rw.emitNonRegularLocked(cleanPath, false, true, hdr); err != nil {
			return nil, err
		}
		return rpmNoopCloser{}, nil
	}
	if isDir {
		if err := rw.emitNonRegularLocked(cleanPath, true, false, hdr); err != nil {
			return nil, err
		}
		return rpmNoopCloser{}, nil
	}

	if hdr.UncompressedSize > rpmCPIOMaxSize {
		return nil, fmt.Errorf("rpm: file %q exceeds 4 GiB newc CPIO limit", cleanPath)
	}

	if hdr.UncompressedSize > 0 {
		rw.nextIno++
		ino := rw.nextIno
		rpmMode := fsModeToRPMMode(hdr.Mode, false, false)
		mtime := normalizeRPMModTime(hdr.ModTime, rw.now)
		uid := uint32(max(hdr.UID, 0))
		gid := uint32(max(hdr.GID, 0))
		cpioName := "./" + cleanPath

		if err := rw.writeCPIOHeaderLocked(ino, uint32(rpmMode), uid, gid, 1, mtime, uint32(hdr.UncompressedSize), cpioName); err != nil {
			rw.failed = true
			return nil, err
		}

		dew := &rpmDirectEntryWriter{
			rw:           rw,
			rpmPath:      "/" + cleanPath,
			ino:          ino,
			rpmMode:      rpmMode,
			mtime:        mtime,
			expectedSize: hdr.UncompressedSize,
			sha:          acquireSHA256(),
		}
		rw.active = dew
		return dew, nil
	}

	bew := &rpmBufferedEntryWriter{
		rw:        rw,
		cleanPath: cleanPath,
		hdr:       hdr,
		sha:       acquireSHA256(),
	}
	rw.active = bew
	return bew, nil
}

type rpmNoopCloser struct{}

func (rpmNoopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (rpmNoopCloser) Close() error                { return nil }

type rpmMetaEntryWriter struct {
	rw     *rpmWriter
	buf    bytes.Buffer
	closed bool
}

func (mw *rpmMetaEntryWriter) Write(p []byte) (int, error) {
	if mw.closed {
		return 0, errors.New("rpm: write to closed entry")
	}
	if mw.buf.Len() < rpmMaxMetaJSONBytes {
		rem := rpmMaxMetaJSONBytes - mw.buf.Len()
		mw.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

func (mw *rpmMetaEntryWriter) Close() error {
	if mw.closed {
		return nil
	}
	mw.closed = true
	mw.rw.mu.Lock()
	if mw.rw.active == mw {
		mw.rw.active = nil
	}
	if mw.buf.Len() > 0 {
		mw.rw.meta.applyJSON(mw.buf.Bytes())
	}
	mw.rw.mu.Unlock()
	return nil
}

type rpmDirectEntryWriter struct {
	rw           *rpmWriter
	rpmPath      string
	ino          uint32
	rpmMode      uint16
	mtime        uint32
	expectedSize int64
	written      int64
	sha          hash.Hash
	failed       bool
	closed       bool
}

func (ew *rpmDirectEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("rpm: write to closed entry")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ew.written+int64(len(p)) > ew.expectedSize {
		ew.failed = true
		ew.rw.mu.Lock()
		ew.rw.failed = true
		ew.rw.mu.Unlock()
		return 0, fmt.Errorf("rpm: entry %q exceeded declared size %d", ew.rpmPath, ew.expectedSize)
	}
	n, err := ew.rw.cpioBuf.Write(p)
	if n > 0 {
		_, _ = ew.sha.Write(p[:n])
		ew.written += int64(n)
		ew.rw.mu.Lock()
		ew.rw.cpioBytes += int64(n)
		ew.rw.mu.Unlock()
	}
	if err != nil {
		ew.failed = true
		ew.rw.mu.Lock()
		ew.rw.failed = true
		ew.rw.mu.Unlock()
	}
	return n, err
}

func (ew *rpmDirectEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	var sumBuf [sha256.Size]byte
	ew.sha.Sum(sumBuf[:0])
	releaseSHA256(ew.sha)
	ew.sha = nil

	ew.rw.mu.Lock()
	defer ew.rw.mu.Unlock()
	if ew.rw.active == ew {
		ew.rw.active = nil
	}
	if ew.failed {
		ew.rw.failed = true
		return fmt.Errorf("rpm: write failed for %q", ew.rpmPath)
	}
	if ew.written != ew.expectedSize {
		ew.rw.failed = true
		return fmt.Errorf("rpm: short write for %q: wrote %d bytes, expected %d", ew.rpmPath, ew.written, ew.expectedSize)
	}
	if err := ew.rw.writeCPIODataPadLocked(ew.written); err != nil {
		ew.rw.failed = true
		return err
	}
	ew.rw.recordFileLocked(rpmRecordedFile{
		rpmPath:   ew.rpmPath,
		size:      uint64(ew.written),
		mode:      ew.rpmMode,
		mtime:     ew.mtime,
		digestHex: hex.EncodeToString(sumBuf[:]),
		inode:     ew.ino,
	})
	return nil
}

type rpmBufferedEntryWriter struct {
	rw        *rpmWriter
	cleanPath string
	hdr       vfs.EntryHeader
	spool     rpmHybridSpool
	sha       hash.Hash
	failed    bool
	closed    bool
}

func (ew *rpmBufferedEntryWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("rpm: write to closed entry")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ew.spool.size+int64(len(p)) > rpmCPIOMaxSize {
		ew.failed = true
		return 0, fmt.Errorf("rpm: file %q exceeds 4 GiB newc CPIO limit", ew.cleanPath)
	}
	n, err := ew.spool.Write(p)
	if n > 0 {
		_, _ = ew.sha.Write(p[:n])
	}
	if err != nil {
		ew.failed = true
	}
	return n, err
}

func (ew *rpmBufferedEntryWriter) Close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	defer ew.spool.cleanup()

	var sumBuf [sha256.Size]byte
	ew.sha.Sum(sumBuf[:0])
	releaseSHA256(ew.sha)
	ew.sha = nil

	ew.rw.mu.Lock()
	defer ew.rw.mu.Unlock()
	if ew.rw.active == ew {
		ew.rw.active = nil
	}
	if ew.failed {
		ew.rw.failed = true
		return fmt.Errorf("rpm: buffered write failed for %q", ew.cleanPath)
	}
	if ew.rw.closed {
		return errors.New("rpm: writer is closed")
	}

	ew.rw.nextIno++
	ino := ew.rw.nextIno
	rpmMode := fsModeToRPMMode(ew.hdr.Mode, false, false)
	mtime := normalizeRPMModTime(ew.hdr.ModTime, ew.rw.now)
	uid := uint32(max(ew.hdr.UID, 0))
	gid := uint32(max(ew.hdr.GID, 0))
	sz := ew.spool.size

	if err := ew.rw.writeCPIOHeaderLocked(ino, uint32(rpmMode), uid, gid, 1, mtime, uint32(sz), "./"+ew.cleanPath); err != nil {
		ew.rw.failed = true
		return err
	}
	if sz > 0 {
		if err := ew.spool.copyTo(ew.rw.cpioBuf); err != nil {
			ew.rw.failed = true
			return err
		}
		ew.rw.cpioBytes += sz
		if err := ew.rw.writeCPIODataPadLocked(sz); err != nil {
			ew.rw.failed = true
			return err
		}
	}
	ew.rw.recordFileLocked(rpmRecordedFile{
		rpmPath:   "/" + ew.cleanPath,
		size:      uint64(sz),
		mode:      rpmMode,
		mtime:     mtime,
		digestHex: hex.EncodeToString(sumBuf[:]),
		inode:     ino,
	})
	return nil
}

type rpmBatchKind uint8

const (
	rpmBatchSkip rpmBatchKind = iota
	rpmBatchMeta
	rpmBatchDir
	rpmBatchSymlink
	rpmBatchFileBuffered
	rpmBatchFileStream
)

type rpmBatchResult struct {
	item      vfs.BatchItem
	cleanPath string
	kind      rpmBatchKind
	rawSize   int64
	digestHex string
	spool     rpmHybridSpool
	metaBytes []byte
	err       error
}

func (r *rpmBatchResult) cleanup() {
	r.spool.cleanup()
	r.metaBytes = nil
}

func (rw *rpmWriter) WriteBatch(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	if ctx == nil {
		ctx = rw.ctx
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	rw.mu.Lock()
	if rw.closed {
		rw.mu.Unlock()
		return errors.New("rpm: writer is closed")
	}
	if rw.active != nil || rw.batchActive {
		rw.mu.Unlock()
		return errors.New("rpm: concurrent WriteBatch or CreateEntry is not supported")
	}
	if rw.failed {
		rw.mu.Unlock()
		return errors.New("rpm: writer is in failed state")
	}
	rw.batchActive = true
	rw.mu.Unlock()

	defer func() {
		rw.mu.Lock()
		rw.batchActive = false
		rw.mu.Unlock()
	}()

	var batchErr error
	if rw.workers <= 1 {
		batchErr = rw.writeBatchSequential(ctx, items, onBytes)
	} else {
		batchErr = rw.writeBatchParallel(ctx, items, onBytes)
	}
	if batchErr != nil {
		rw.mu.Lock()
		rw.failed = true
		rw.mu.Unlock()
	}
	return batchErr
}

func (rw *rpmWriter) writeBatchSequential(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	copyBuf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(copyBuf)

	for {
		var (
			it vfs.BatchItem
			ok bool
		)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case it, ok = <-items:
			if !ok {
				return nil
			}
		}

		cleanPath, isDir, isMetaFile, skip := normalizeRPMEntryPath(it.Header.Path, it.Header.Mode.IsDir())
		if skip {
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}
		isSymlink := it.Header.Mode&fs.ModeSymlink != 0 || (!isDir && it.Header.LinkTarget != "")
		if isMetaFile {
			if it.Open != nil {
				rc, err := it.Open(ctx)
				if err != nil {
					return err
				}
				metaRaw, rErr := io.ReadAll(io.LimitReader(rc, rpmMaxMetaJSONBytes))
				clErr := rc.Close()
				if rErr != nil {
					return rErr
				}
				if clErr != nil {
					return clErr
				}
				rw.mu.Lock()
				rw.meta.applyJSON(metaRaw)
				rw.mu.Unlock()
			}
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}
		if isSymlink || isDir {
			rw.mu.Lock()
			err := rw.emitNonRegularLocked(cleanPath, isDir && !isSymlink, isSymlink, it.Header)
			rw.mu.Unlock()
			if err != nil {
				return err
			}
			if onBytes != nil {
				onBytes(0, 0)
			}
			continue
		}

		ew, err := rw.createEntry(ctx, it.Header, true)
		if err != nil {
			return err
		}
		var rawWritten int64
		if it.Open != nil {
			rc, oErr := it.Open(ctx)
			if oErr != nil {
				_ = ew.Close()
				return oErr
			}
			n, cpErr := io.CopyBuffer(ew, rc, copyBuf)
			clErr := rc.Close()
			rawWritten = n
			if cpErr != nil {
				_ = ew.Close()
				return cpErr
			}
			if clErr != nil {
				_ = ew.Close()
				return clErr
			}
		} else if it.Header.UncompressedSize > 0 {
			_ = ew.Close()
			return fmt.Errorf("rpm: regular file %q missing Open callback", cleanPath)
		}
		if err := ew.Close(); err != nil {
			return err
		}
		if onBytes != nil {
			onBytes(rawWritten, 0)
		}
	}
}

func (rw *rpmWriter) processBatchTask(ctx context.Context, it vfs.BatchItem, cleanPath string, kind rpmBatchKind, spoolLimit int64) rpmBatchResult {
	res := rpmBatchResult{
		item:      it,
		cleanPath: cleanPath,
		kind:      kind,
	}
	if kind == rpmBatchMeta {
		if it.Open == nil {
			return res
		}
		rc, err := it.Open(ctx)
		if err != nil {
			res.err = err
			return res
		}
		raw, rErr := io.ReadAll(io.LimitReader(rc, rpmMaxMetaJSONBytes))
		clErr := rc.Close()
		if rErr != nil {
			res.err = rErr
			return res
		}
		if clErr != nil {
			res.err = clErr
			return res
		}
		res.metaBytes = raw
		return res
	}

	if it.Open == nil {
		if it.Header.UncompressedSize > 0 {
			res.err = fmt.Errorf("rpm: regular file %q missing Open callback", cleanPath)
			return res
		}
		emptySum := sha256.Sum256(nil)
		res.digestHex = hex.EncodeToString(emptySum[:])
		return res
	}

	rc, err := it.Open(ctx)
	if err != nil {
		res.err = err
		return res
	}
	defer rc.Close()

	res.spool.limit = spoolLimit
	sha := acquireSHA256()
	defer releaseSHA256(sha)

	n, rErr := res.spool.readFromAndHash(ctx, rc, sha, rpmCPIOMaxSize)
	res.rawSize = n
	if rErr != nil {
		res.cleanup()
		if errors.Is(rErr, errRPMFileTooLarge) {
			res.err = fmt.Errorf("rpm: file %q exceeds 4 GiB newc CPIO limit", cleanPath)
		} else {
			res.err = rErr
		}
		return res
	}

	var sumBuf [sha256.Size]byte
	sha.Sum(sumBuf[:0])
	res.digestHex = hex.EncodeToString(sumBuf[:])
	return res
}

func (rw *rpmWriter) writeBatchParallel(ctx context.Context, items <-chan vfs.BatchItem, onBytes func(rawDelta, compDelta int64)) error {
	workers := min(rw.workers, 16)
	window := max(workers*2, 4)
	perWorkerSpool := int64(max(min((128<<20)/max(window, 1), rpmHybridSpoolLimit), 1<<20))

	type batchTask struct {
		item      vfs.BatchItem
		cleanPath string
		kind      rpmBatchKind
		resCh     chan rpmBatchResult
	}

	taskCh := make(chan batchTask, window)
	orderedResults := make(chan (<-chan rpmBatchResult), window)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var feederWg sync.WaitGroup
	var workersWg sync.WaitGroup

	feederWg.Add(1)
	go func() {
		defer feederWg.Done()
		defer close(taskCh)
		defer close(orderedResults)

		for {
			var (
				it vfs.BatchItem
				ok bool
			)
			select {
			case <-runCtx.Done():
				return
			case it, ok = <-items:
				if !ok {
					return
				}
			}

			cleanPath, isDir, isMetaFile, skip := normalizeRPMEntryPath(it.Header.Path, it.Header.Mode.IsDir())
			resCh := make(chan rpmBatchResult, 1)

			if skip {
				resCh <- rpmBatchResult{item: it, kind: rpmBatchSkip}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}
			isSymlink := it.Header.Mode&fs.ModeSymlink != 0 || (!isDir && it.Header.LinkTarget != "")
			if isSymlink {
				resCh <- rpmBatchResult{item: it, cleanPath: cleanPath, kind: rpmBatchSymlink}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}
			if isDir {
				resCh <- rpmBatchResult{item: it, cleanPath: cleanPath, kind: rpmBatchDir}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}
			if !isMetaFile && it.Header.UncompressedSize > rpmBatchPrefetchMax {
				if it.Header.UncompressedSize > rpmCPIOMaxSize {
					resCh <- rpmBatchResult{err: fmt.Errorf("rpm: file %q exceeds 4 GiB newc CPIO limit", cleanPath)}
				} else if it.Open == nil {
					resCh <- rpmBatchResult{err: fmt.Errorf("rpm: regular file %q missing Open callback", cleanPath)}
				} else {
					resCh <- rpmBatchResult{item: it, cleanPath: cleanPath, kind: rpmBatchFileStream}
				}
				select {
				case <-runCtx.Done():
					return
				case orderedResults <- resCh:
				}
				continue
			}

			kind := rpmBatchFileBuffered
			if isMetaFile {
				kind = rpmBatchMeta
			}
			task := batchTask{
				item:      it,
				cleanPath: cleanPath,
				kind:      kind,
				resCh:     resCh,
			}
			select {
			case <-runCtx.Done():
				return
			case taskCh <- task:
			}
			select {
			case <-runCtx.Done():
				return
			case orderedResults <- resCh:
			}
		}
	}()

	workersWg.Add(workers)
	for range workers {
		go func() {
			defer workersWg.Done()
			for task := range taskCh {
				if runCtx.Err() != nil {
					task.resCh <- rpmBatchResult{err: runCtx.Err()}
					continue
				}
				res := rw.processBatchTask(runCtx, task.item, task.cleanPath, task.kind, perWorkerSpool)
				if res.err != nil {
					cancel()
				}
				task.resCh <- res
			}
		}()
	}

	var (
		commitErr      error
		abandonedResCh <-chan rpmBatchResult
		streamBuf      []byte
	)
	defer func() {
		if streamBuf != nil {
			vfs.PutLargeBuf(streamBuf)
		}
	}()

	for resCh := range orderedResults {
		var (
			res rpmBatchResult
			got bool
		)
		select {
		case <-runCtx.Done():
			select {
			case res, got = <-resCh:
			default:
				abandonedResCh = resCh
				if commitErr == nil {
					commitErr = runCtx.Err()
				}
			}
		case res, got = <-resCh:
		}
		if !got {
			if abandonedResCh == nil {
				abandonedResCh = resCh
			}
			if commitErr == nil {
				commitErr = runCtx.Err()
			}
			break
		}
		if commitErr != nil {
			res.cleanup()
			break
		}
		if res.err != nil {
			res.cleanup()
			commitErr = res.err
			cancel()
			break
		}

		switch res.kind {
		case rpmBatchSkip:
			if onBytes != nil {
				onBytes(0, 0)
			}
		case rpmBatchMeta:
			if len(res.metaBytes) > 0 {
				rw.mu.Lock()
				rw.meta.applyJSON(res.metaBytes)
				rw.mu.Unlock()
			}
			res.cleanup()
			if onBytes != nil {
				onBytes(0, 0)
			}
		case rpmBatchDir:
			rw.mu.Lock()
			err := rw.emitNonRegularLocked(res.cleanPath, true, false, res.item.Header)
			rw.mu.Unlock()
			if err != nil {
				commitErr = err
				cancel()
			} else if onBytes != nil {
				onBytes(0, 0)
			}
		case rpmBatchSymlink:
			rw.mu.Lock()
			err := rw.emitNonRegularLocked(res.cleanPath, false, true, res.item.Header)
			rw.mu.Unlock()
			if err != nil {
				commitErr = err
				cancel()
			} else if onBytes != nil {
				onBytes(0, 0)
			}
		case rpmBatchFileBuffered:
			rw.mu.Lock()
			rw.nextIno++
			ino := rw.nextIno
			rpmMode := fsModeToRPMMode(res.item.Header.Mode, false, false)
			mtime := normalizeRPMModTime(res.item.Header.ModTime, rw.now)
			uid := uint32(max(res.item.Header.UID, 0))
			gid := uint32(max(res.item.Header.GID, 0))

			err := rw.writeCPIOHeaderLocked(ino, uint32(rpmMode), uid, gid, 1, mtime, uint32(res.rawSize), "./"+res.cleanPath)
			if err == nil && res.rawSize > 0 {
				err = res.spool.copyTo(rw.cpioBuf)
				if err == nil {
					rw.cpioBytes += res.rawSize
					err = rw.writeCPIODataPadLocked(res.rawSize)
				}
			}
			if err == nil {
				rw.recordFileLocked(rpmRecordedFile{
					rpmPath:   "/" + res.cleanPath,
					size:      uint64(res.rawSize),
					mode:      rpmMode,
					mtime:     mtime,
					digestHex: res.digestHex,
					inode:     ino,
				})
			} else {
				rw.failed = true
			}
			rw.mu.Unlock()
			res.cleanup()
			if err != nil {
				commitErr = err
				cancel()
			} else if onBytes != nil {
				onBytes(res.rawSize, 0)
			}
		case rpmBatchFileStream:
			if streamBuf == nil {
				streamBuf = vfs.GetLargeBuf()
			}
			rc, oErr := res.item.Open(runCtx)
			if oErr != nil {
				commitErr = oErr
				cancel()
				break
			}
			ew, cErr := rw.createEntry(runCtx, res.item.Header, true)
			if cErr != nil {
				_ = rc.Close()
				commitErr = cErr
				cancel()
				break
			}
			n, cpErr := io.CopyBuffer(ew, rc, streamBuf)
			clErr := rc.Close()
			ewErr := ew.Close()
			if cpErr != nil {
				commitErr = cpErr
				cancel()
			} else if clErr != nil {
				commitErr = clErr
				cancel()
			} else if ewErr != nil {
				commitErr = ewErr
				cancel()
			} else if onBytes != nil {
				onBytes(n, 0)
			}
		}

		if commitErr != nil {
			break
		}
	}

	cancel()
	feederWg.Wait()
	workersWg.Wait()

	if abandonedResCh != nil {
		if res, ok := <-abandonedResCh; ok {
			res.cleanup()
		}
	}
	for resCh := range orderedResults {
		if res, ok := <-resCh; ok {
			res.cleanup()
		}
	}

	return commitErr
}

func (rw *rpmWriter) Close() error {
	rw.mu.Lock()
	if rw.closed {
		rw.mu.Unlock()
		return nil
	}
	active := rw.active
	rw.mu.Unlock()

	var activeErr error
	if active != nil {
		activeErr = active.Close()
	}

	rw.mu.Lock()
	if rw.closed {
		rw.mu.Unlock()
		return nil
	}
	rw.closed = true
	failed := rw.failed
	rw.mu.Unlock()

	defer rw.cleanupResources()

	if activeErr != nil {
		if rw.compW != nil {
			_ = rw.compW.Close()
		}
		return activeErr
	}
	if failed {
		if rw.compW != nil {
			_ = rw.compW.Close()
		}
		return errors.New("rpm: cannot finalize archive after write failure")
	}
	if err := rw.ctx.Err(); err != nil {
		if rw.compW != nil {
			_ = rw.compW.Close()
		}
		return err
	}

	if err := rw.writeCPIOHeaderLocked(0, 0, 0, 0, 1, 0, 0, rpmTrailerName); err != nil {
		if rw.compW != nil {
			_ = rw.compW.Close()
		}
		return err
	}
	if err := rw.cpioBuf.Flush(); err != nil {
		if rw.compW != nil {
			_ = rw.compW.Close()
		}
		return err
	}
	if rw.compW != nil {
		if err := rw.compW.Close(); err != nil {
			return err
		}
	}

	var payloadDigest [sha256.Size]byte
	rw.payloadHash.Sum(payloadDigest[:0])
	payloadDigestHex := hex.EncodeToString(payloadDigest[:])

	mainHdrBytes := rw.buildMainHeader(payloadDigestHex)

	md := acquireMD5()
	_, _ = md.Write(mainHdrBytes)
	if err := rw.payloadSpool.copyTo(md); err != nil {
		releaseMD5(md)
		return err
	}
	var md5Arr [md5.Size]byte
	md5Sum := md.Sum(md5Arr[:0])
	releaseMD5(md)

	sigHdrBytes := rw.buildSignatureHeader(mainHdrBytes, md5Sum)
	lead := buildRPMLead(rw.meta)

	headerBlob := make([]byte, 0, len(lead)+len(sigHdrBytes)+len(mainHdrBytes))
	headerBlob = append(headerBlob, lead[:]...)
	headerBlob = append(headerBlob, sigHdrBytes...)
	headerBlob = append(headerBlob, mainHdrBytes...)
	if _, err := rw.out.Write(headerBlob); err != nil {
		return err
	}
	return rw.payloadSpool.copyTo(rw.out)
}

func buildRPMLead(meta rpmMetadata) [96]byte {
	var lead [96]byte
	lead[0], lead[1], lead[2], lead[3] = 0xED, 0xAB, 0xEE, 0xDB
	lead[4] = 3
	lead[5] = 0
	// lead[6:8] = 0 (binary RPM)
	archNum := uint16(1)
	if strings.EqualFold(meta.Arch, "noarch") {
		archNum = 255
	}
	binary.BigEndian.PutUint16(lead[8:10], archNum)

	nvr := fmt.Sprintf("%s-%s-%s", meta.Name, meta.Version, meta.Release)
	if len(nvr) > 65 {
		nvr = nvr[:65]
	}
	copy(lead[10:76], nvr)

	binary.BigEndian.PutUint16(lead[76:78], 1) // Linux OS
	binary.BigEndian.PutUint16(lead[78:80], 5) // RPMSIGTYPE_HEADERSIG
	return lead
}

type rpmHeaderTag struct {
	id      uint32
	tagType uint32
	count   uint32
	raw     []byte
}

func rpmTagString(id uint32, val string) rpmHeaderTag {
	raw := make([]byte, len(val)+1)
	copy(raw, val)
	return rpmHeaderTag{id: id, tagType: rpmTypeString, count: 1, raw: raw}
}

func rpmTagI18NString(id uint32, val string) rpmHeaderTag {
	raw := make([]byte, len(val)+1)
	copy(raw, val)
	return rpmHeaderTag{id: id, tagType: rpmTypeI18NString, count: 1, raw: raw}
}

func rpmTagStringArray(id uint32, vals []string) rpmHeaderTag {
	total := 0
	for _, s := range vals {
		total += len(s) + 1
	}
	raw := make([]byte, 0, total)
	for _, s := range vals {
		raw = append(raw, s...)
		raw = append(raw, 0)
	}
	return rpmHeaderTag{id: id, tagType: rpmTypeStringArray, count: uint32(len(vals)), raw: raw}
}

func rpmTagBin(id uint32, data []byte) rpmHeaderTag {
	return rpmHeaderTag{id: id, tagType: rpmTypeBin, count: uint32(len(data)), raw: data}
}

func rpmTagUint16Slice(id uint32, vals []uint16) rpmHeaderTag {
	raw := make([]byte, len(vals)*2)
	for i, v := range vals {
		binary.BigEndian.PutUint16(raw[i*2:], v)
	}
	return rpmHeaderTag{id: id, tagType: rpmTypeInt16, count: uint32(len(vals)), raw: raw}
}

func rpmTagUint32Slice(id uint32, vals []uint32) rpmHeaderTag {
	raw := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.BigEndian.PutUint32(raw[i*4:], v)
	}
	return rpmHeaderTag{id: id, tagType: rpmTypeInt32, count: uint32(len(vals)), raw: raw}
}

func rpmTagUint64Slice(id uint32, vals []uint64) rpmHeaderTag {
	raw := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.BigEndian.PutUint64(raw[i*8:], v)
	}
	return rpmHeaderTag{id: id, tagType: rpmTypeInt64, count: uint32(len(vals)), raw: raw}
}

func encodeRPMHeaderSection(regionTag uint32, tags []rpmHeaderTag, pad8 bool) []byte {
	slices.SortFunc(tags, func(a, b rpmHeaderTag) int {
		if a.id < b.id {
			return -1
		}
		if a.id > b.id {
			return 1
		}
		return 0
	})

	var store bytes.Buffer
	offsets := make([]uint32, len(tags))
	for i, tg := range tags {
		var align int
		switch tg.tagType {
		case rpmTypeInt16:
			align = 2
		case rpmTypeInt32:
			align = 4
		case rpmTypeInt64:
			align = 8
		}
		if align > 1 {
			if rem := store.Len() % align; rem != 0 {
				store.Write(rpmZeroPad[:align-rem])
			}
		}
		offsets[i] = uint32(store.Len())
		store.Write(tg.raw)
	}

	totalEntries := uint32(len(tags) + 1)
	regionOffset := uint32(store.Len())
	var trailer [16]byte
	binary.BigEndian.PutUint32(trailer[0:4], regionTag)
	binary.BigEndian.PutUint32(trailer[4:8], rpmTypeBin)
	binary.BigEndian.PutUint32(trailer[8:12], uint32(-int32(16*totalEntries)))
	binary.BigEndian.PutUint32(trailer[12:16], 16)
	store.Write(trailer[:])

	storeLen := store.Len()
	padding := 0
	if pad8 {
		padding = (8 - (storeLen % 8)) % 8
	}

	out := make([]byte, 0, 16+int(totalEntries)*16+storeLen+padding)
	out = append(out, rpmHeaderMagic[:]...)

	var counts [8]byte
	binary.BigEndian.PutUint32(counts[0:4], totalEntries)
	binary.BigEndian.PutUint32(counts[4:8], uint32(storeLen))
	out = append(out, counts[:]...)

	var idx [16]byte
	binary.BigEndian.PutUint32(idx[0:4], regionTag)
	binary.BigEndian.PutUint32(idx[4:8], rpmTypeBin)
	binary.BigEndian.PutUint32(idx[8:12], regionOffset)
	binary.BigEndian.PutUint32(idx[12:16], 16)
	out = append(out, idx[:]...)

	for i, tg := range tags {
		binary.BigEndian.PutUint32(idx[0:4], tg.id)
		binary.BigEndian.PutUint32(idx[4:8], tg.tagType)
		binary.BigEndian.PutUint32(idx[8:12], offsets[i])
		binary.BigEndian.PutUint32(idx[12:16], tg.count)
		out = append(out, idx[:]...)
	}

	out = append(out, store.Bytes()...)
	if padding > 0 {
		out = append(out, rpmZeroPad[:padding]...)
	}
	return out
}

func (rw *rpmWriter) buildSignatureHeader(mainHdrBytes []byte, md5Sum []byte) []byte {
	hdrPlusPayload := uint64(len(mainHdrBytes)) + uint64(rw.payloadSpool.size)
	archiveSize := uint64(rw.cpioBytes)

	sha1Sum := sha1.Sum(mainHdrBytes)
	sha256Sum := sha256.Sum256(mainHdrBytes)

	tags := make([]rpmHeaderTag, 0, 5)
	tags = append(tags,
		rpmTagString(rpmSigSHA1, hex.EncodeToString(sha1Sum[:])),
		rpmTagString(rpmSigSHA256, hex.EncodeToString(sha256Sum[:])),
		rpmTagBin(rpmSigMD5, md5Sum),
	)

	if hdrPlusPayload > math.MaxUint32 {
		tags = append(tags, rpmTagUint64Slice(rpmSigLongSize, []uint64{hdrPlusPayload}))
	} else {
		tags = append(tags, rpmTagUint32Slice(rpmSigSize, []uint32{uint32(hdrPlusPayload)}))
	}

	if archiveSize > math.MaxUint32 {
		tags = append(tags, rpmTagUint64Slice(rpmSigLongArchiveSize, []uint64{archiveSize}))
	} else {
		tags = append(tags, rpmTagUint32Slice(rpmSigPayloadSize, []uint32{uint32(archiveSize)}))
	}

	return encodeRPMHeaderSection(rpmRegionSignatures, tags, true)
}

func (rw *rpmWriter) buildMainHeader(payloadDigestHex string) []byte {
	files := slices.Clone(rw.files)
	slices.SortFunc(files, func(a, b rpmRecordedFile) int {
		if a.rpmPath < b.rpmPath {
			return -1
		}
		if a.rpmPath > b.rpmPath {
			return 1
		}
		return 0
	})

	var installedSize uint64
	for i := range files {
		installedSize += files[i].size
	}

	tags := make([]rpmHeaderTag, 0, 40)
	tags = append(tags,
		rpmTagStringArray(rpmTagHeaderI18NTable, []string{"C"}),
		rpmTagString(rpmTagName, rw.meta.Name),
		rpmTagString(rpmTagVersion, rw.meta.Version),
		rpmTagString(rpmTagRelease, rw.meta.Release),
		rpmTagI18NString(rpmTagSummary, rw.meta.Summary),
		rpmTagI18NString(rpmTagDescription, rw.meta.Description),
		rpmTagUint32Slice(rpmTagBuildTime, []uint32{normalizeRPMModTime(rw.meta.BuildTime, rw.now)}),
		rpmTagString(rpmTagLicense, rw.meta.License),
		rpmTagI18NString(rpmTagGroup, rw.meta.Group),
		rpmTagString(rpmTagOS, rw.meta.OS),
		rpmTagString(rpmTagArch, rw.meta.Arch),
		rpmTagString(rpmTagSourceRPM, fmt.Sprintf("%s-%s-%s.src.rpm", rw.meta.Name, rw.meta.Version, rw.meta.Release)),
		rpmTagString(rpmTagRPMVersion, "4.18.0"),
		rpmTagString(rpmTagPayloadFormat, "cpio"),
		rpmTagString(rpmTagPayloadCompressor, rw.codecName),
		rpmTagString(rpmTagPayloadFlags, strconv.Itoa(rw.level)),
		rpmTagStringArray(rpmTagPayloadDigest, []string{payloadDigestHex}),
		rpmTagUint32Slice(rpmTagPayloadDigestAlgo, []uint32{rpmHashAlgoSHA256}),
	)

	if rw.meta.BuildHost != "" {
		tags = append(tags, rpmTagString(rpmTagBuildHost, rw.meta.BuildHost))
	}
	if rw.meta.Vendor != "" {
		tags = append(tags, rpmTagString(rpmTagVendor, rw.meta.Vendor))
	}
	if rw.meta.Packager != "" {
		tags = append(tags, rpmTagString(rpmTagPackager, rw.meta.Packager))
	}
	if rw.meta.URL != "" {
		tags = append(tags, rpmTagString(rpmTagURL, rw.meta.URL))
	}

	if installedSize > math.MaxUint32 {
		tags = append(tags, rpmTagUint64Slice(rpmTagLongSize, []uint64{installedSize}))
	} else {
		tags = append(tags, rpmTagUint32Slice(rpmTagSize, []uint32{uint32(installedSize)}))
	}

	var reqNames, reqVers []string
	var reqFlags []uint32
	addRPMLib := func(name, ver string) {
		reqNames = append(reqNames, name)
		reqVers = append(reqVers, ver)
		reqFlags = append(reqFlags, rpmSenseRPMLIB|rpmSenseLessEqual)
	}

	if len(files) > 0 {
		dirLookup := make(map[string]uint32)
		var dirNames []string
		dirIndexes := make([]uint32, len(files))
		baseNames := make([]string, len(files))
		fileSizes64 := make([]uint64, len(files))
		var maxFileSize uint64
		fileModes := make([]uint16, len(files))
		fileRDevs := make([]uint16, len(files))
		fileMTimes := make([]uint32, len(files))
		fileDigests := make([]string, len(files))
		fileLinkTos := make([]string, len(files))
		fileFlags := make([]uint32, len(files))
		fileUsers := make([]string, len(files))
		fileGroups := make([]string, len(files))
		fileVerify := make([]uint32, len(files))
		fileDevices := make([]uint32, len(files))
		fileINodes := make([]uint32, len(files))
		fileLangs := make([]string, len(files))

		for i, f := range files {
			dir, base := path.Split(f.rpmPath)
			dIdx, ok := dirLookup[dir]
			if !ok {
				dIdx = uint32(len(dirNames))
				dirLookup[dir] = dIdx
				dirNames = append(dirNames, dir)
			}
			dirIndexes[i] = dIdx
			baseNames[i] = base
			fileSizes64[i] = f.size
			if f.size > maxFileSize {
				maxFileSize = f.size
			}
			fileModes[i] = f.mode
			fileRDevs[i] = 0
			fileMTimes[i] = f.mtime
			fileDigests[i] = f.digestHex
			fileLinkTos[i] = f.linkTarget
			fileFlags[i] = 0
			fileUsers[i] = "root"
			fileGroups[i] = "root"
			fileVerify[i] = 0xFFFFFFFF
			fileDevices[i] = 1
			fileINodes[i] = f.inode
			fileLangs[i] = ""
		}

		if maxFileSize > math.MaxUint32 {
			tags = append(tags, rpmTagUint64Slice(rpmTagLongFileSizes, fileSizes64))
		} else {
			sizes32 := make([]uint32, len(files))
			for i, s := range fileSizes64 {
				sizes32[i] = uint32(s)
			}
			tags = append(tags, rpmTagUint32Slice(rpmTagFileSizes, sizes32))
		}

		tags = append(tags,
			rpmTagUint16Slice(rpmTagFileModes, fileModes),
			rpmTagUint16Slice(rpmTagFileRDevs, fileRDevs),
			rpmTagUint32Slice(rpmTagFileMTimes, fileMTimes),
			rpmTagStringArray(rpmTagFileDigests, fileDigests),
			rpmTagStringArray(rpmTagFileLinkTos, fileLinkTos),
			rpmTagUint32Slice(rpmTagFileFlags, fileFlags),
			rpmTagStringArray(rpmTagFileUserName, fileUsers),
			rpmTagStringArray(rpmTagFileGroupName, fileGroups),
			rpmTagUint32Slice(rpmTagFileVerifyFlags, fileVerify),
			rpmTagUint32Slice(rpmTagFileDevices, fileDevices),
			rpmTagUint32Slice(rpmTagFileINodes, fileINodes),
			rpmTagStringArray(rpmTagFileLangs, fileLangs),
			rpmTagUint32Slice(rpmTagDirIndexes, dirIndexes),
			rpmTagStringArray(rpmTagBasenames, baseNames),
			rpmTagStringArray(rpmTagDirNames, dirNames),
			rpmTagUint32Slice(rpmTagFileDigestAlgo, []uint32{rpmHashAlgoSHA256}),
		)

		addRPMLib("rpmlib(CompressedFileNames)", "3.0.4-1")
		addRPMLib("rpmlib(FileDigests)", "4.6.0-1")
		addRPMLib("rpmlib(PayloadFilesHavePrefix)", "4.0-1")
	}

	switch rw.codecName {
	case "zstd":
		addRPMLib("rpmlib(PayloadIsZstd)", "5.4.18-1")
	case "xz":
		addRPMLib("rpmlib(PayloadIsXz)", "5.2-1")
	}

	if len(reqNames) > 0 {
		tags = append(tags,
			rpmTagUint32Slice(rpmTagRequireFlags, reqFlags),
			rpmTagStringArray(rpmTagRequireName, reqNames),
			rpmTagStringArray(rpmTagRequireVersion, reqVers),
		)
	}

	return encodeRPMHeaderSection(rpmRegionImmutable, tags, false)
}
