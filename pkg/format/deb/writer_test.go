// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deb

import (
	stdtar "archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/pkg/codec"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// Test-only ar and tar drivers registered lazily when running pkg/format/deb in isolation,
// preserving zero sibling coupling between pkg/format/* packages.
var registerDebTestDriversOnce sync.Once

func ensureDebTestDriversRegistered() {
	registerDebTestDriversOnce.Do(func() {
		if _, ok := vfs.DefaultRegistry.Driver("ar"); !ok {
			vfs.DefaultRegistry.Register(testArDriver{})
		}
		if _, ok := vfs.DefaultRegistry.Driver("tar"); !ok {
			vfs.DefaultRegistry.Register(testTarDriver{})
		}
	})
}

type testArDriver struct{}

func (testArDriver) ID() string           { return "ar" }
func (testArDriver) Extensions() []string { return []string{".ar"} }
func (testArDriver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= len(debArMagic) && bytes.Equal(p.Header[:len(debArMagic)], debArMagic) {
		return 90
	}
	return 0
}
func (testArDriver) Open(_ context.Context, _ io.ReaderAt, _ vfs.OpenOptions) (vfs.ArchiveReader, error) {
	return nil, vfs.ErrUnsupportedFormat
}
func (testArDriver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{FormatID: "ar", PreservesPOSIX: true}, true
}
func (testArDriver) Create(_ context.Context, w io.Writer, _ vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	if _, err := w.Write(debArMagic); err != nil {
		return nil, err
	}
	return &testArWriter{w: w}, nil
}

type testArWriter struct {
	w   io.Writer
	cur *testArEntryWriter
}

func (w *testArWriter) SetComment(string) error { return nil }
func (w *testArWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	if w.cur != nil {
		if err := w.cur.Close(); err != nil {
			return nil, err
		}
		w.cur = nil
	}
	w.cur = &testArEntryWriter{w: w.w, hdr: hdr}
	return w.cur, nil
}
func (w *testArWriter) Close() error {
	if w.cur != nil {
		err := w.cur.Close()
		w.cur = nil
		return err
	}
	return nil
}

type testArEntryWriter struct {
	w      io.Writer
	hdr    vfs.EntryHeader
	buf    bytes.Buffer
	closed bool
}

func (e *testArEntryWriter) Write(p []byte) (int, error) { return e.buf.Write(p) }
func (e *testArEntryWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	name := strings.TrimPrefix(strings.ReplaceAll(e.hdr.Path, "\\", "/"), "/")
	payload := e.buf.Bytes()
	var nameField string
	var prefix []byte
	if len(name) <= 15 && !strings.Contains(name, " ") {
		nameField = name + "/"
	} else {
		prefix = []byte(name)
		if len(prefix)%2 != 0 {
			prefix = append(prefix, 0)
		}
		nameField = fmt.Sprintf("#1/%d", len(prefix))
	}
	mtime := e.hdr.ModTime.Unix()
	if e.hdr.ModTime.IsZero() {
		mtime = 0
	}
	mode := uint32(e.hdr.Mode.Perm())
	if mode == 0 {
		mode = 0o644
	}
	totalLen := len(prefix) + len(payload)
	hdrLine := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n",
		nameField, mtime, 0, 0, fmt.Sprintf("100%04o", mode), totalLen)
	if _, err := io.WriteString(e.w, hdrLine); err != nil {
		return err
	}
	if len(prefix) > 0 {
		if _, err := e.w.Write(prefix); err != nil {
			return err
		}
	}
	if _, err := e.w.Write(payload); err != nil {
		return err
	}
	if totalLen%2 != 0 {
		if _, err := e.w.Write([]byte{'\n'}); err != nil {
			return err
		}
	}
	return nil
}

type testTarDriver struct{}

func (testTarDriver) ID() string { return "tar" }
func (testTarDriver) Extensions() []string {
	return []string{".tar", ".tar.zst", ".tar.gz", ".tar.xz"}
}
func (testTarDriver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 263 && string(p.Header[257:262]) == "ustar" {
		return 100
	}
	lower := strings.ToLower(p.Name)
	for _, ext := range []string{".tar.zst", ".tar.gz", ".tar.xz", ".tar"} {
		if strings.HasSuffix(lower, ext) {
			return 95
		}
	}
	return 0
}
func (testTarDriver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{FormatID: "tar", MinLevel: 0, MaxLevel: 9, DefaultLevel: 3, PreservesPOSIX: true}, true
}
func (testTarDriver) Create(_ context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	dst := w
	var cw io.WriteCloser
	if opts.CodecID != "" && opts.CodecID != "store" && opts.CodecID != "none" {
		sc, ok := codec.Get(strings.ToLower(opts.CodecID))
		if !ok {
			return nil, vfs.ErrUnsupportedFormat
		}
		var err error
		cw, err = sc.NewWriter(w, codec.Options{Level: opts.Level, Concurrency: opts.Concurrency})
		if err != nil {
			return nil, err
		}
		dst = cw
	}
	return &testTarWriter{tw: stdtar.NewWriter(dst), cw: cw}, nil
}

type testTarWriter struct {
	tw *stdtar.Writer
	cw io.WriteCloser
}

func (w *testTarWriter) SetComment(string) error { return nil }
func (w *testTarWriter) CreateEntry(_ context.Context, hdr vfs.EntryHeader) (io.WriteCloser, error) {
	th := &stdtar.Header{
		Name:    hdr.Path,
		ModTime: hdr.ModTime,
		Mode:    int64(hdr.Mode.Perm()),
		Uid:     max(hdr.UID, 0),
		Gid:     max(hdr.GID, 0),
		Format:  stdtar.FormatPAX,
	}
	switch {
	case hdr.Mode.IsDir():
		th.Typeflag = stdtar.TypeDir
		if !strings.HasSuffix(th.Name, "/") {
			th.Name += "/"
		}
	case hdr.Mode&fs.ModeSymlink != 0:
		th.Typeflag = stdtar.TypeSymlink
		th.Linkname = hdr.LinkTarget
	default:
		th.Typeflag = stdtar.TypeReg
		th.Size = hdr.UncompressedSize
	}
	if err := w.tw.WriteHeader(th); err != nil {
		return nil, err
	}
	if th.Typeflag != stdtar.TypeReg {
		return debNoopCloser{}, nil
	}
	return testNopWriteCloser{w.tw}, nil
}
func (w *testTarWriter) Close() error {
	err1 := w.tw.Close()
	var err2 error
	if w.cw != nil {
		err2 = w.cw.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

type testNopWriteCloser struct{ io.Writer }

func (testNopWriteCloser) Close() error { return nil }

func (testTarDriver) Open(_ context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	probe := vfs.BuildProbeContext(opts.Name, opts.Size, r)
	var stream io.Reader = io.NewSectionReader(r, 0, opts.Size)
	var closer io.Closer
	if len(probe.Header) < 263 || string(probe.Header[257:262]) != "ustar" {
		if sc, ok := codec.DefaultRegistry.Detect(probe.Header, opts.Name, true); ok {
			rc, err := sc.NewReader(stream, opts.Concurrency)
			if err != nil {
				return nil, err
			}
			stream = rc
			closer = rc
		}
	}
	if closer != nil {
		defer closer.Close()
	}
	tr := stdtar.NewReader(stream)
	var entries []vfs.Entry
	var payloads [][]byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		var data []byte
		if hdr.Typeflag == stdtar.TypeReg || hdr.Typeflag == stdtar.TypeRegA {
			data, err = io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
		}
		entries = append(entries, vfs.Entry{
			ID:               vfs.EntryID(len(entries)),
			RawName:          []byte(hdr.Name),
			Path:             strings.TrimPrefix(hdr.Name, "/"),
			LinkTarget:       hdr.Linkname,
			UncompressedSize: hdr.Size,
			CompressedSize:   -1,
			ModTime:          hdr.ModTime,
			Mode:             hdr.FileInfo().Mode(),
			UID:              hdr.Uid,
			GID:              hdr.Gid,
			Method:           "Tar/Test",
			Flags:            vfs.EntryFlagRawUTF8,
		})
		payloads = append(payloads, data)
	}
	return &testTarReader{entries: entries, payloads: payloads}, nil
}

type testTarReader struct {
	entries  []vfs.Entry
	payloads [][]byte
}

func (r *testTarReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{FormatID: "tar", Topology: vfs.TopologySequential, VolumeCount: 1}
}
func (r *testTarReader) Comment() string      { return "" }
func (r *testTarReader) Entries() []vfs.Entry { return r.entries }
func (r *testTarReader) Close() error         { return nil }
func (r *testTarReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}
func (r *testTarReader) OpenEntry(_ context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	return io.NopCloser(bytes.NewReader(r.payloads[id])), nil
}
func (r *testTarReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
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

type debCaptureSink struct {
	seen  map[string]vfs.Entry
	files map[string][]byte
}

func (s *debCaptureSink) ThreadSafe() bool { return false }
func (s *debCaptureSink) ConsumeEntry(_ context.Context, e *vfs.Entry, r io.Reader) error {
	s.seen[e.Path] = *e
	if r == nil {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.files[e.Path] = b
	return nil
}

func TestDebWriterCapsAndValidation(t *testing.T) {
	ensureDebTestDriversRegistered()
	ctx := context.Background()
	drv := Driver{}

	caps, ok := drv.WriterCaps()
	if !ok {
		t.Fatal("expected deb WriterCaps writable=true")
	}
	if caps.FormatID != "deb" || caps.MinLevel != 0 || caps.MaxLevel != 9 || caps.DefaultLevel != 3 || !caps.PreservesPOSIX {
		t.Fatalf("unexpected WriterCaps: %+v", caps)
	}

	if _, err := drv.Create(ctx, nil, vfs.WriteOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if _, err := drv.Create(ctx, io.Discard, vfs.WriteOptions{CodecID: "bogus"}); !errors.Is(err, vfs.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for bogus codec, got %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := drv.Create(canceledCtx, io.Discard, vfs.WriteOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	var buf bytes.Buffer
	aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "usr/share/a.txt", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "usr/share/b.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected concurrent CreateEntry error")
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write([]byte("late")); err == nil {
		t.Fatal("expected write after close error")
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("expected idempotent Close, got %v", err)
	}
	if _, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "usr/share/c.txt", Mode: 0o644}); err == nil {
		t.Fatal("expected CreateEntry on closed writer error")
	}
}

func TestDebWriteAndRoundTripAllCodecs(t *testing.T) {
	ensureDebTestDriversRegistered()
	ctx := context.Background()
	drv := Driver{}
	modTime := time.Date(2026, 8, 20, 11, 22, 33, 0, time.UTC)

	ctrlText := "Package: packvector-cli\n" +
		"Version: 1.2.3\n" +
		"Architecture: amd64\n" +
		"Maintainer: PackVector <dev@example.invalid>\n" +
		"Description: PackVector CLI binary package\n"
	postinstText := "#!/bin/sh\nset -e\necho configured\n"
	binPayload := bytes.Repeat([]byte("#!/bin/sh\necho packvector-deb-payload-line\n"), 250)
	confPayload := []byte("log_level = \"info\"\n")
	uniName := "usr/share/doc/caf\u00e9-\u4e2d\u6587.txt"
	uniPayload := []byte("utf8-doc-payload")

	codecs := []struct {
		codecID string
		wantExt string
	}{
		{codecID: "", wantExt: ".zst"},
		{codecID: "zstd", wantExt: ".zst"},
		{codecID: "gzip", wantExt: ".gz"},
		{codecID: "xz", wantExt: ".xz"},
		{codecID: "store", wantExt: ""},
	}

	for _, tc := range codecs {
		name := tc.codecID
		if name == "" {
			name = "default_zstd"
		}
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			aw, err := drv.Create(ctx, &buf, vfs.WriteOptions{CodecID: tc.codecID, Level: 3})
			if err != nil {
				t.Fatalf("Create(%q): %v", tc.codecID, err)
			}
			_ = aw.SetComment("ignored")

			// DEBIAN root dir should be skipped cleanly.
			dwDeb, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "DEBIAN/", Mode: fs.ModeDir | 0o755, ModTime: modTime})
			if err != nil {
				t.Fatal(err)
			}
			_ = dwDeb.Close()

			// DEBIAN/control with explicit UncompressedSize.
			wCtrl, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "DEBIAN/control",
				UncompressedSize: int64(len(ctrlText)),
				Mode:             0o644,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(wCtrl, ctrlText); err != nil {
				t.Fatal(err)
			}
			if err := wCtrl.Close(); err != nil {
				t.Fatal(err)
			}

			// DEBIAN/postinst with omitted UncompressedSize (0) to verify buffered sizing.
			wPost, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "DEBIAN/postinst",
				Mode:    0o755,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(wPost, postinstText); err != nil {
				t.Fatal(err)
			}
			if err := wPost.Close(); err != nil {
				t.Fatal(err)
			}

			// Data directories, executable, config, symlink, empty file, and escaped UTF-8 path.
			dwBin, err := aw.CreateEntry(ctx, vfs.EntryHeader{Path: "usr/bin/", Mode: fs.ModeDir | 0o755, ModTime: modTime})
			if err != nil {
				t.Fatal(err)
			}
			_ = dwBin.Close()

			wBin, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "usr/bin/packvector-cli",
				UncompressedSize: int64(len(binPayload)),
				Mode:             0o755,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wBin.Write(binPayload); err != nil {
				t.Fatal(err)
			}
			if err := wBin.Close(); err != nil {
				t.Fatal(err)
			}

			wSym, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:       "usr/bin/pv",
				Mode:       fs.ModeSymlink | 0o777,
				LinkTarget: "packvector-cli",
				ModTime:    modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = wSym.Close()

			wConf, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "etc/packvector/config.toml",
				Mode:    0o600,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wConf.Write(confPayload); err != nil {
				t.Fatal(err)
			}
			if err := wConf.Close(); err != nil {
				t.Fatal(err)
			}

			wEmpty, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:    "usr/share/doc/empty.txt",
				Mode:    0o644,
				ModTime: modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := wEmpty.Close(); err != nil {
				t.Fatal(err)
			}

			wUni, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             uniName,
				UncompressedSize: int64(len(uniPayload)),
				Mode:             0o644,
				ModTime:          modTime,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wUni.Write(uniPayload); err != nil {
				t.Fatal(err)
			}
			if err := wUni.Close(); err != nil {
				t.Fatal(err)
			}

			if err := aw.Close(); err != nil {
				t.Fatalf("Close deb: %v", err)
			}

			raw := buf.Bytes()
			r := bytes.NewReader(raw)
			if sc := drv.Probe(ctx, vfs.BuildProbeContext("packvector.deb", int64(len(raw)), r)); sc != 100 {
				t.Fatalf("expected Probe score 100, got %d", sc)
			}

			slices, err := scanDebMembers(r, int64(len(raw)))
			if err != nil || len(slices) != 3 {
				t.Fatalf("scanDebMembers failed: len=%d err=%v", len(slices), err)
			}
			wantCtrl := "control.tar" + tc.wantExt
			wantData := "data.tar" + tc.wantExt
			if slices[0].name != "debian-binary" || slices[1].name != wantCtrl || slices[2].name != wantData {
				t.Fatalf("unexpected ar members: %+v", slices)
			}
			var debVer [4]byte
			_, _ = r.ReadAt(debVer[:], slices[0].offset)
			if string(debVer[:]) != "2.0\n" || slices[0].size != 4 {
				t.Fatalf("unexpected debian-binary: %q size=%d", string(debVer[:]), slices[0].size)
			}

			ar, err := vfs.DefaultRegistry.Open(ctx, r, vfs.OpenOptions{Name: "packvector.deb", Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Open deb: %v", err)
			}
			defer ar.Close()

			sink := &debCaptureSink{
				seen:  make(map[string]vfs.Entry),
				files: make(map[string][]byte),
			}
			if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
				t.Fatalf("ExtractBatch: %v", err)
			}

			if sym, ok := sink.seen["usr/bin/pv"]; !ok || !sym.IsSymlink() || sym.LinkTarget != "packvector-cli" {
				t.Fatalf("unexpected symlink: ok=%v entry=%+v", ok, sym)
			}
			if d, ok := sink.seen["usr/bin/"]; !ok || !d.IsDir() {
				t.Fatalf("missing usr/bin/ dir: ok=%v entry=%+v", ok, d)
			}

			wantFiles := map[string]struct {
				body []byte
				perm fs.FileMode
			}{
				"DEBIAN/control":             {body: []byte(ctrlText), perm: 0o644},
				"DEBIAN/postinst":            {body: []byte(postinstText), perm: 0o755},
				"usr/bin/packvector-cli":     {body: binPayload, perm: 0o755},
				"etc/packvector/config.toml": {body: confPayload, perm: 0o600},
				"usr/share/doc/empty.txt":    {body: nil, perm: 0o644},
				uniName:                      {body: uniPayload, perm: 0o644},
			}
			for p, want := range wantFiles {
				e, ok := sink.seen[p]
				if !ok {
					t.Fatalf("missing entry %q", p)
				}
				if e.Mode.Perm() != want.perm {
					t.Fatalf("%s perm = %04o, want %04o", p, e.Mode.Perm(), want.perm)
				}
				if !bytes.Equal(sink.files[p], want.body) {
					t.Fatalf("%s payload mismatch: got %dB want %dB", p, len(sink.files[p]), len(want.body))
				}
			}
		})
	}
}

func TestDebAutoSynthesizeControl(t *testing.T) {
	ensureDebTestDriversRegistered()
	ctx := context.Background()

	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("hello without explicit control\n")
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "usr/share/hello.txt",
		UncompressedSize: int64(len(payload)),
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "auto.deb", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open auto-control deb: %v", err)
	}
	defer ar.Close()

	var ctrlIdx vfs.EntryID
	foundCtrl := false
	for _, e := range ar.Entries() {
		if e.Path == "DEBIAN/control" {
			ctrlIdx = e.ID
			foundCtrl = true
			break
		}
	}
	if !foundCtrl {
		t.Fatalf("expected auto-synthesized DEBIAN/control entry, got %+v", ar.Entries())
	}
	rc, err := ar.OpenEntry(ctx, ctrlIdx)
	if err != nil {
		t.Fatal(err)
	}
	ctrlBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	ctrlStr := string(ctrlBytes)
	for _, field := range []string{"Package:", "Version:", "Architecture:", "Maintainer:", "Description:"} {
		if !strings.Contains(ctrlStr, field) {
			t.Fatalf("synthesized control missing %q:\n%s", field, ctrlStr)
		}
	}
}

func TestDebDpkgDebInterop(t *testing.T) {
	ensureDebTestDriversRegistered()
	const dpkgDebBin = "/usr/bin/dpkg-deb"
	if _, err := os.Stat(dpkgDebBin); err != nil {
		t.Skipf("%s not present: %v", dpkgDebBin, err)
	}

	ctx := context.Background()
	tmp := t.TempDir()

	for _, tc := range []struct {
		name      string
		codecID   string
		synthCtrl bool
	}{
		{name: "zstd_explicit_ctrl", codecID: "zstd", synthCtrl: false},
		{name: "gzip_explicit_ctrl", codecID: "gzip", synthCtrl: false},
		{name: "xz_explicit_ctrl", codecID: "xz", synthCtrl: false},
		{name: "default_synth_ctrl", codecID: "", synthCtrl: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			debPath := filepath.Join(tmp, tc.name+".deb")
			f, err := os.Create(debPath)
			if err != nil {
				t.Fatal(err)
			}

			aw, err := (Driver{}).Create(ctx, f, vfs.WriteOptions{CodecID: tc.codecID, Level: 3})
			if err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			if !tc.synthCtrl {
				ctrl := "Package: packvector-interop\n" +
					"Version: 2.0.1\n" +
					"Architecture: all\n" +
					"Maintainer: PackVector <qa@example.invalid>\n" +
					"Description: PackVector dpkg-deb interoperability test\n"
				cw, cErr := aw.CreateEntry(ctx, vfs.EntryHeader{
					Path:             "DEBIAN/control",
					UncompressedSize: int64(len(ctrl)),
					Mode:             0o644,
				})
				if cErr != nil {
					t.Fatal(cErr)
				}
				_, _ = io.WriteString(cw, ctrl)
				if err := cw.Close(); err != nil {
					t.Fatal(err)
				}
			}

			binBody := []byte("#!/bin/sh\necho interop-ok\n")
			bw, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             "usr/bin/pv-interop",
				UncompressedSize: int64(len(binBody)),
				Mode:             0o755,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = bw.Write(binBody)
			if err := bw.Close(); err != nil {
				t.Fatal(err)
			}

			sw, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:       "usr/bin/pv-link",
				Mode:       fs.ModeSymlink | 0o777,
				LinkTarget: "pv-interop",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sw.Close(); err != nil {
				t.Fatal(err)
			}

			if err := aw.Close(); err != nil {
				_ = f.Close()
				t.Fatalf("Close deb: %v", err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}

			// Verify dpkg-deb -I
			cmdI := exec.Command(dpkgDebBin, "-I", debPath)
			outI, errI := cmdI.CombinedOutput()
			if errI != nil {
				t.Fatalf("%s -I failed: %v\n%s", dpkgDebBin, errI, string(outI))
			}
			wantPkg := "Package: packvector-interop"
			if tc.synthCtrl {
				wantPkg = "Package: packvector-package"
			}
			if !strings.Contains(string(outI), wantPkg) {
				t.Fatalf("unexpected dpkg-deb -I output:\n%s", string(outI))
			}

			// Verify dpkg-deb -c
			cmdC := exec.Command(dpkgDebBin, "-c", debPath)
			outC, errC := cmdC.CombinedOutput()
			if errC != nil {
				t.Fatalf("%s -c failed: %v\n%s", dpkgDebBin, errC, string(outC))
			}
			listOut := string(outC)
			if !strings.Contains(listOut, "usr/bin/pv-interop") || !strings.Contains(listOut, "usr/bin/pv-link -> pv-interop") {
				t.Fatalf("unexpected dpkg-deb -c output:\n%s", listOut)
			}
		})
	}
}

func TestDebSpillOver16MiBCleanup(t *testing.T) {
	ensureDebTestDriversRegistered()
	ctx := context.Background()
	spoolDir := t.TempDir()
	t.Setenv("TMPDIR", spoolDir)
	t.Setenv("TMP", spoolDir)
	t.Setenv("TEMP", spoolDir)

	const payloadLen = (17 << 20) + (128 << 10)
	payload := make([]byte, payloadLen)
	for i := range payload {
		payload[i] = byte(i * 37)
	}

	var out bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{CodecID: "store"})
	if err != nil {
		t.Fatal(err)
	}
	ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
		Path:             "usr/lib/big.bin",
		UncompressedSize: payloadLen,
		Mode:             0o644,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}

	during, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	foundSpool := false
	for _, de := range during {
		if strings.HasPrefix(de.Name(), "packvector-deb-") {
			foundSpool = true
		}
	}
	if !foundSpool {
		t.Fatal("expected >16 MiB data.tar payload to spill to temporary spool file")
	}

	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("expected spool cleanup after Close, found leftover files: %+v", after)
	}
}

type debTestBufferedSink struct {
	mu      sync.Mutex
	payload map[string][]byte
	bytes   int64
}

func (s *debTestBufferedSink) ThreadSafe() bool { return true }

func (s *debTestBufferedSink) ConsumeEntry(_ context.Context, entry *vfs.Entry, r io.Reader) error {
	var data []byte
	if r != nil {
		var err error
		data, err = io.ReadAll(r)
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	if s.payload != nil {
		s.payload[entry.Path] = data
	}
	s.bytes += int64(len(data))
	s.mu.Unlock()
	return nil
}

func (s *debTestBufferedSink) ConsumeBufferedEntry(_ context.Context, entry *vfs.Entry, payload []byte) error {
	s.mu.Lock()
	if s.payload != nil {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		s.payload[entry.Path] = cp
	}
	s.bytes += int64(len(payload))
	s.mu.Unlock()
	return nil
}

func TestDebWriteBatchAndExtractDirect(t *testing.T) {
	ensureDebTestDriversRegistered()
	ctx := context.Background()

	var out bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	bw := aw.(vfs.BatchArchiveWriter)

	want := map[string][]byte{
		"DEBIAN/control": []byte("Package: pv-batch\nVersion: 1.0.0\nArchitecture: all\nMaintainer: QA <qa@example.invalid>\nDescription: batch\n"),
	}
	items := make(chan vfs.BatchItem, 8)
	go func() {
		defer close(items)
		ctrl := want["DEBIAN/control"]
		items <- vfs.BatchItem{
			Header: vfs.EntryHeader{Path: "DEBIAN/control", Mode: 0o644, UncompressedSize: int64(len(ctrl))},
			Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(ctrl)), nil },
		}
		for i := range 16 {
			p := fmt.Sprintf("usr/share/pkg/f_%02d.bin", i)
			d := bytes.Repeat([]byte{byte(i + 3)}, 4096)
			want[p] = d
			body := d
			items <- vfs.BatchItem{
				Header: vfs.EntryHeader{Path: p, Mode: 0o644, UncompressedSize: int64(len(body))},
				Open:   func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
			}
		}
	}()

	var rawSeen int64
	if err := bw.WriteBatch(ctx, items, func(rawDelta, _ int64) { rawSeen += rawDelta }); err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if rawSeen == 0 {
		t.Fatal("expected positive rawSeen bytes from WriteBatch")
	}

	raw := out.Bytes()
	sink := &debTestBufferedSink{payload: make(map[string][]byte)}
	if err := (Driver{}).ExtractDirect(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "batch.deb", Size: int64(len(raw)), Concurrency: 4,
	}, sink); err != nil {
		t.Fatalf("ExtractDirect: %v", err)
	}
	for k, w := range want {
		if !bytes.Equal(sink.payload[k], w) {
			t.Fatalf("ExtractDirect mismatch for %s: got %d want %d", k, len(sink.payload[k]), len(w))
		}
	}

	// Also verify Open + ExtractBatch path with ConsumeBufferedEntry sink.
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
		Name: "batch.deb", Size: int64(len(raw)), Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()
	sink2 := &debTestBufferedSink{payload: make(map[string][]byte)}
	if err := ar.ExtractBatch(ctx, nil, sink2); err != nil {
		t.Fatalf("ExtractBatch: %v", err)
	}
	for k, w := range want {
		if !bytes.Equal(sink2.payload[k], w) {
			t.Fatalf("ExtractBatch mismatch for %s: got %d want %d", k, len(sink2.payload[k]), len(w))
		}
	}
}

func makeDEBBenchPayloads() [][]byte {
	const files = 64
	const each = 128 << 10
	out := make([][]byte, files)
	for i := range out {
		b := make([]byte, each)
		for j := range b {
			b[j] = byte((i*13 + j*29 + (j >> 4)) & 0xff)
		}
		out[i] = b
	}
	return out
}

func BenchmarkDEBWriteBatch8MiB(b *testing.B) {
	ensureDebTestDriversRegistered()
	ctx := context.Background()
	payloads := makeDEBBenchPayloads()
	var out bytes.Buffer
	out.Grow(8 << 20)
	b.SetBytes(8 << 20)
	b.ReportAllocs()
	for b.Loop() {
		out.Reset()
		aw, err := (Driver{}).Create(ctx, &out, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
		if err != nil {
			b.Fatal(err)
		}
		bw := aw.(vfs.BatchArchiveWriter)
		items := make(chan vfs.BatchItem, 16)
		go func() {
			defer close(items)
			for i, p := range payloads {
				d := p
				items <- vfs.BatchItem{
					Header: vfs.EntryHeader{
						Path:             fmt.Sprintf("usr/lib/f_%02d.bin", i),
						Mode:             0o644,
						UncompressedSize: int64(len(d)),
					},
					Open: func(context.Context) (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(d)), nil
					},
				}
			}
		}()
		if err := bw.WriteBatch(ctx, items, nil); err != nil {
			b.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDEBExtractDirect8MiB(b *testing.B) {
	ensureDebTestDriversRegistered()
	ctx := context.Background()
	payloads := makeDEBBenchPayloads()
	var buf bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{CodecID: "zstd", Level: 3, Concurrency: 4})
	if err != nil {
		b.Fatal(err)
	}
	for i, p := range payloads {
		ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path: fmt.Sprintf("usr/lib/f_%02d.bin", i), Mode: 0o644, UncompressedSize: int64(len(p)),
		})
		if err != nil {
			b.Fatal(err)
		}
		_, _ = ew.Write(p)
		_ = ew.Close()
	}
	_ = aw.Close()
	raw := buf.Bytes()
	sink := &debTestBufferedSink{}
	b.SetBytes(8 << 20)
	b.ReportAllocs()
	for b.Loop() {
		if err := (Driver{}).ExtractDirect(ctx, bytes.NewReader(raw), vfs.OpenOptions{
			Name: "bench.deb", Size: int64(len(raw)), Concurrency: 4,
		}, sink); err != nil {
			b.Fatal(err)
		}
	}
}
