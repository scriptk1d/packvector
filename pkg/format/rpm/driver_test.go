// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rpm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type stubCPIODriver struct{}

var registerStubOnce sync.Once

func ensureStubCPIORegistered() {
	registerStubOnce.Do(func() {
		if _, ok := vfs.DefaultRegistry.Driver("cpio"); !ok {
			vfs.DefaultRegistry.Register(stubCPIODriver{})
		}
	})
}

func (stubCPIODriver) ID() string { return "cpio" }
func (stubCPIODriver) Extensions() []string {
	return []string{".cpio", ".cpio.zst", ".cpio.gz", ".cpio.bz2", ".cpio.xz", ".cpio.lzma"}
}

func (d stubCPIODriver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 6 && string(p.Header[:6]) == "070701" {
		return 100
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range d.Extensions() {
		if strings.HasSuffix(lower, ext) {
			return 95
		}
	}
	return 0
}

func (stubCPIODriver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	var raw []byte
	if sc, ok := codec.DefaultRegistry.Detect(probe.Header, opts.Name, true); ok {
		rc, err := sc.NewReader(io.NewSectionReader(r, 0, opts.Size), 1)
		if err != nil {
			return nil, err
		}
		raw, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
	} else {
		raw = make([]byte, opts.Size)
		if _, err := io.NewSectionReader(r, 0, opts.Size).Read(raw); err != nil && err != io.EOF {
			return nil, err
		}
	}
	if bytes.HasPrefix(raw, []byte("070701")) {
		return parseTestNewcCPIOReader(raw)
	}
	return &stubCPIOReader{data: raw}, nil
}

func (stubCPIODriver) WriterCaps() (vfs.WriterCaps, bool) { return vfs.WriterCaps{}, false }
func (stubCPIODriver) Create(_ context.Context, _ io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return nil, vfs.ErrReadOnlyFormat
}

type stubCPIOReader struct {
	data []byte
}

func (s *stubCPIOReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{FormatID: "cpio", Topology: vfs.TopologySequential, VolumeCount: 1}
}
func (s *stubCPIOReader) Comment() string { return "" }
func (s *stubCPIOReader) Close() error    { return nil }
func (s *stubCPIOReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(s, name)
}
func (s *stubCPIOReader) Entries() []vfs.Entry {
	return []vfs.Entry{{
		ID:               0,
		RawName:          []byte("usr/bin/hello"),
		Path:             "usr/bin/hello",
		UncompressedSize: int64(len(s.data)),
		Mode:             0o755,
		Method:           "CPIO/ZSTD",
		Flags:            vfs.EntryFlagRawUTF8,
	}}
}
func (s *stubCPIOReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if id != 0 {
		return nil, vfs.ErrEntryNotFound
	}
	return io.NopCloser(bytes.NewReader(s.data)), nil
}
func (s *stubCPIOReader) ExtractBatch(ctx context.Context, _ []vfs.EntryID, sink vfs.EntrySink) error {
	e := s.Entries()[0]
	return sink.ConsumeEntry(ctx, &e, bytes.NewReader(s.data))
}

func parseTestNewcCPIOReader(raw []byte) (vfs.ArchiveReader, error) {
	var entries []vfs.Entry
	var payloads [][]byte
	pos := 0
	for pos+110 <= len(raw) {
		if string(raw[pos:pos+6]) != "070701" {
			return nil, vfs.ErrCorruptArchive
		}
		hexField := func(off int) uint64 {
			v, _ := strconv.ParseUint(string(raw[pos+off:pos+off+8]), 16, 64)
			return v
		}
		modeRaw := uint32(hexField(14))
		uid := int(hexField(22))
		gid := int(hexField(30))
		mtime := int64(hexField(46))
		fileSize := int(hexField(54))
		nameSize := int(hexField(94))
		if nameSize == 0 || pos+110+nameSize > len(raw) {
			return nil, vfs.ErrCorruptArchive
		}
		name := strings.TrimRight(string(raw[pos+110:pos+110+nameSize]), "\x00")
		hdrTotal := 110 + nameSize
		hdrPad := (4 - (hdrTotal % 4)) % 4
		dataStart := pos + hdrTotal + hdrPad
		if dataStart+fileSize > len(raw) {
			return nil, vfs.ErrCorruptArchive
		}
		dataPad := (4 - (fileSize % 4)) % 4
		pos = dataStart + fileSize + dataPad
		if name == "TRAILER!!!" {
			break
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(name, "./"), "/")
		if clean == "" || clean == "." {
			continue
		}
		fm := testCPIOModeToFSMode(modeRaw)
		var body []byte
		var linkTarget string
		uncomp := int64(fileSize)
		if fm&fs.ModeSymlink != 0 {
			linkTarget = string(raw[dataStart : dataStart+fileSize])
			uncomp = 0
		} else if fm.IsRegular() && fileSize > 0 {
			body = raw[dataStart : dataStart+fileSize]
		}
		entries = append(entries, vfs.Entry{
			ID:               vfs.EntryID(len(entries)),
			RawName:          []byte(name),
			Path:             clean,
			LinkTarget:       linkTarget,
			UncompressedSize: uncomp,
			CompressedSize:   -1,
			ModTime:          time.Unix(mtime, 0).UTC(),
			Mode:             fm,
			UID:              uid,
			GID:              gid,
			Method:           "CPIO/newc",
			Flags:            vfs.EntryFlagRawUTF8,
		})
		payloads = append(payloads, body)
	}
	return &testNewcCPIOReader{entries: entries, payloads: payloads}, nil
}

func testCPIOModeToFSMode(raw uint32) fs.FileMode {
	perm := fs.FileMode(raw & 0o777)
	if raw&0o4000 != 0 {
		perm |= fs.ModeSetuid
	}
	if raw&0o2000 != 0 {
		perm |= fs.ModeSetgid
	}
	if raw&0o1000 != 0 {
		perm |= fs.ModeSticky
	}
	switch raw & 0o170000 {
	case 0o040000:
		return perm | fs.ModeDir
	case 0o120000:
		return perm | fs.ModeSymlink
	default:
		return perm
	}
}

type testNewcCPIOReader struct {
	entries  []vfs.Entry
	payloads [][]byte
}

func (r *testNewcCPIOReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{FormatID: "cpio", Topology: vfs.TopologySequential, VolumeCount: 1}
}
func (r *testNewcCPIOReader) Comment() string      { return "" }
func (r *testNewcCPIOReader) Entries() []vfs.Entry { return r.entries }
func (r *testNewcCPIOReader) Close() error         { return nil }
func (r *testNewcCPIOReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}
func (r *testNewcCPIOReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	return io.NopCloser(bytes.NewReader(r.payloads[id])), nil
}
func (r *testNewcCPIOReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	for _, id := range targets {
		if int(id) >= len(r.entries) {
			continue
		}
		e := r.entries[id]
		var rd io.Reader
		if e.Mode.IsRegular() {
			rd = bytes.NewReader(r.payloads[id])
		}
		if err := sink.ConsumeEntry(ctx, &e, rd); err != nil {
			return err
		}
	}
	return nil
}

func buildRPMHeaderSection(tags []struct {
	id  uint32
	val string
}, pad8 bool) []byte {
	var store bytes.Buffer
	var idxBuf bytes.Buffer
	for _, tg := range tags {
		off := uint32(store.Len())
		store.WriteString(tg.val)
		store.WriteByte(0)

		var idx [16]byte
		binary.BigEndian.PutUint32(idx[0:4], tg.id)
		binary.BigEndian.PutUint32(idx[4:8], 6) // TagTypeString
		binary.BigEndian.PutUint32(idx[8:12], off)
		binary.BigEndian.PutUint32(idx[12:16], 1)
		idxBuf.Write(idx[:])
	}

	var hdr [16]byte
	hdr[0], hdr[1], hdr[2] = 0x8E, 0xAD, 0xE8
	hdr[3] = 1
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(tags)))
	binary.BigEndian.PutUint32(hdr[12:16], uint32(store.Len()))

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(idxBuf.Bytes())
	out.Write(store.Bytes())
	if pad8 {
		if pad := (8 - (store.Len() % 8)) % 8; pad > 0 {
			out.Write(make([]byte, pad))
		}
	}
	return out.Bytes()
}

func buildSyntheticRPM(t *testing.T, compName string, rawPayload []byte) []byte {
	t.Helper()
	var lead [96]byte
	copy(lead[0:4], rpmMagic)
	lead[4] = 3
	lead[5] = 0
	copy(lead[10:], "packvector-test-1.0-1")
	binary.BigEndian.PutUint16(lead[78:80], 5)

	sig := buildRPMHeaderSection([]struct {
		id  uint32
		val string
	}{{1000, "sig"}}, true)

	mainHdr := buildRPMHeaderSection([]struct {
		id  uint32
		val string
	}{
		{1000, "packvector-demo"},
		{1001, "2.4.0"},
		{1002, "1.fc41"},
		{1022, "x86_64"},
		{1124, "cpio"},
		{1125, compName},
	}, false)

	var compPayload bytes.Buffer
	norm := normalizeRPMPayloadExt(compName)
	var cid string
	switch norm {
	case "zst":
		cid = "zstd"
	case "gz":
		cid = "gzip"
	}
	if cid != "" {
		sc, ok := codec.Get(cid)
		if !ok {
			t.Fatalf("missing codec %s", cid)
		}
		cw, err := sc.NewWriter(&compPayload, codec.Options{Level: 3})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = cw.Write(rawPayload)
		_ = cw.Close()
	} else {
		compPayload.Write(rawPayload)
	}

	var rpmBuf bytes.Buffer
	rpmBuf.Write(lead[:])
	rpmBuf.Write(sig)
	rpmBuf.Write(mainHdr)
	rpmBuf.Write(compPayload.Bytes())
	return rpmBuf.Bytes()
}

func TestNormalizeRPMPayloadExt(t *testing.T) {
	cases := map[string]string{
		"zstd":  "zst",
		"ZSTD":  "zst",
		"gzip":  "gz",
		"bzip2": "bz2",
		"lzma":  "lzma",
		"xz":    "xz",
		"none":  "",
		"":      "",
	}
	for in, want := range cases {
		if got := normalizeRPMPayloadExt(in); got != want {
			t.Fatalf("normalizeRPMPayloadExt(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRPMOpenZstdAndGzipPayloads(t *testing.T) {
	ensureStubCPIORegistered()
	ctx := context.Background()

	for _, comp := range []string{"zstd", "gzip"} {
		wantBody := "ELF-BINARY-PAYLOAD-" + comp
		rawRPM := buildSyntheticRPM(t, comp, []byte(wantBody))
		r := bytes.NewReader(rawRPM)

		probe := vfs.BuildProbeContext("demo.rpm", int64(len(rawRPM)), r)
		if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
			t.Fatalf("expected RPM probe score 100, got %d", sc)
		}

		ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{
			Name: "demo.rpm",
			Size: int64(len(rawRPM)),
		})
		if err != nil {
			t.Fatalf("Open RPM (%s): %v", comp, err)
		}

		entries := ar.Entries()
		if len(entries) != 2 || entries[0].Path != "RPM-META/package.json" || entries[1].Path != "usr/bin/hello" {
			_ = ar.Close()
			t.Fatalf("unexpected entries (%s): %+v", comp, entries)
		}

		metaRC, err := ar.OpenEntry(ctx, 0)
		if err != nil {
			_ = ar.Close()
			t.Fatal(err)
		}
		metaBytes, _ := io.ReadAll(metaRC)
		_ = metaRC.Close()
		var doc map[string]any
		if err := json.Unmarshal(metaBytes, &doc); err != nil || doc["name"] != "packvector-demo" {
			_ = ar.Close()
			t.Fatalf("unexpected RPM metadata JSON: %s", string(metaBytes))
		}

		fileRC, err := ar.OpenEntry(ctx, 1)
		if err != nil {
			_ = ar.Close()
			t.Fatal(err)
		}
		gotBody, _ := io.ReadAll(fileRC)
		_ = fileRC.Close()
		_ = ar.Close()
		if string(gotBody) != wantBody {
			t.Fatalf("RPM payload (%s) mismatch: got %q want %q", comp, string(gotBody), wantBody)
		}
	}
}
