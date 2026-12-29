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
	"strings"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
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
		_, _ = r.ReadAt(raw, 0)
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
