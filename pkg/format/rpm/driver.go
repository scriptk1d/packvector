// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package rpm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"strings"
	"time"

	crpm "github.com/cavaliergopher/rpm"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

var rpmMagic = []byte{0xED, 0xAB, 0xEE, 0xDB}

func init() {
	vfs.Register(Driver{})
}

// Driver implements pure-Go RPM package metadata inspection and payload extraction.
type Driver struct{}

func (Driver) ID() string           { return "rpm" }
func (Driver) Extensions() []string { return []string{".rpm"} }

func (Driver) Probe(_ context.Context, p vfs.ProbeContext) int {
	if len(p.Header) >= 4 && bytes.Equal(p.Header[:4], rpmMagic) {
		return 100
	}
	if strings.HasSuffix(strings.ToLower(p.Name), ".rpm") {
		return 45
	}
	return 0
}

func (Driver) Open(ctx context.Context, r io.ReaderAt, opts vfs.OpenOptions) (vfs.ArchiveReader, error) {
	sec := io.NewSectionReader(r, 0, opts.Size)
	pkg, err := crpm.Read(sec)
	if err != nil {
		return nil, err
	}
	payloadOff, err := sec.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}
	payloadSize := opts.Size - payloadOff
	if payloadSize <= 0 {
		return nil, vfs.ErrCorruptArchive
	}

	comp := normalizeRPMPayloadExt(pkg.PayloadCompression())
	payloadFmt := strings.ToLower(strings.TrimSpace(pkg.PayloadFormat()))
	if payloadFmt == "" {
		payloadFmt = "cpio"
	}
	syntheticName := "payload." + payloadFmt
	if comp != "" {
		syntheticName += "." + comp
	}

	payloadReaderAt := io.NewSectionReader(r, payloadOff, payloadSize)
	subAr, err := vfs.DefaultRegistry.Open(ctx, payloadReaderAt, vfs.OpenOptions{
		Name:           syntheticName,
		Size:           payloadSize,
		Concurrency:    opts.Concurrency,
		OnEntryIndexed: opts.OnEntryIndexed,
	})
	if err != nil {
		return nil, err
	}

	metaJSON := buildRPMMetadataJSON(pkg)
	entries := make([]vfs.Entry, 0, len(subAr.Entries())+1)
	entries = append(entries, vfs.Entry{
		ID:               0,
		StreamID:         -1,
		RawName:          []byte("RPM-META/package.json"),
		Path:             "RPM-META/package.json",
		UncompressedSize: int64(len(metaJSON)),
		CompressedSize:   int64(len(metaJSON)),
		ModTime:          pkg.BuildTime(),
		Mode:             0o444,
		UID:              0,
		GID:              0,
		Method:           "RPM/Header",
		Flags:            vfs.EntryFlagRawUTF8,
	})

	for _, se := range subAr.Entries() {
		cp := se
		cp.ID = vfs.EntryID(len(entries))
		cp.Method = "RPM/" + se.Method
		entries = append(entries, cp)
	}

	return &archiveReader{
		metaJSON: metaJSON,
		payload:  subAr,
		entries:  entries,
	}, nil
}

func buildRPMMetadataJSON(pkg *crpm.Package) []byte {
	doc := map[string]any{
		"name":                pkg.Name(),
		"version":             pkg.Version(),
		"release":             pkg.Release(),
		"architecture":        pkg.Architecture(),
		"summary":             pkg.Summary(),
		"description":         pkg.Description(),
		"license":             pkg.License(),
		"vendor":              pkg.Vendor(),
		"url":                 pkg.URL(),
		"group":               strings.Join(pkg.Groups(), "\n"),
		"os":                  pkg.OperatingSystem(),
		"packager":            pkg.Packager(),
		"payload_format":      pkg.PayloadFormat(),
		"payload_compression": pkg.PayloadCompression(),
		"build_time":          pkg.BuildTime().UTC().Format(time.RFC3339),
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return b
}

func normalizeRPMPayloadExt(comp string) string {
	switch strings.ToLower(strings.TrimSpace(comp)) {
	case "", "none", "store":
		return ""
	case "zstd", "zst":
		return "zst"
	case "gzip", "gz":
		return "gz"
	case "bzip2", "bz2":
		return "bz2"
	case "lzma":
		return "lzma"
	case "xz":
		return "xz"
	case "lz4":
		return "lz4"
	case "brotli", "br":
		return "br"
	default:
		return strings.ToLower(strings.TrimSpace(comp))
	}
}

type archiveReader struct {
	metaJSON []byte
	payload  vfs.ArchiveReader
	entries  []vfs.Entry
}

func (r *archiveReader) Caps() vfs.ReaderCaps {
	return vfs.ReaderCaps{
		FormatID:    "rpm",
		Topology:    vfs.TopologySequential,
		VolumeCount: 1,
	}
}

func (r *archiveReader) Comment() string      { return "" }
func (r *archiveReader) Entries() []vfs.Entry { return r.entries }
func (r *archiveReader) Close() error         { return r.payload.Close() }

func (r *archiveReader) Open(name string) (fs.File, error) {
	return vfs.OpenFSByPath(r, name)
}

func (r *archiveReader) OpenEntry(ctx context.Context, id vfs.EntryID) (io.ReadCloser, error) {
	if id == 0 {
		return io.NopCloser(bytes.NewReader(r.metaJSON)), nil
	}
	if int(id) >= len(r.entries) {
		return nil, vfs.ErrEntryNotFound
	}
	return r.payload.OpenEntry(ctx, id-1)
}

func (r *archiveReader) ExtractBatch(ctx context.Context, targets []vfs.EntryID, sink vfs.EntrySink) error {
	if len(targets) == 0 {
		targets = make([]vfs.EntryID, len(r.entries))
		for i := range r.entries {
			targets[i] = vfs.EntryID(i)
		}
	}
	var subTargets []vfs.EntryID
	for _, id := range targets {
		if id == 0 {
			e := r.entries[0]
			if err := sink.ConsumeEntry(ctx, &e, bytes.NewReader(r.metaJSON)); err != nil {
				return err
			}
			continue
		}
		if int(id) < len(r.entries) {
			subTargets = append(subTargets, id-1)
		}
	}
	if len(subTargets) == 0 {
		return nil
	}
	return r.payload.ExtractBatch(ctx, subTargets, &rpmOffsetSink{
		entries: r.entries,
		inner:   sink,
	})
}

type rpmOffsetSink struct {
	entries []vfs.Entry
	inner   vfs.EntrySink
}

func (s *rpmOffsetSink) ThreadSafe() bool { return s.inner.ThreadSafe() }

func (s *rpmOffsetSink) ConsumeEntry(ctx context.Context, subEntry *vfs.Entry, r io.Reader) error {
	pid := int(subEntry.ID) + 1
	if pid >= len(s.entries) {
		return nil
	}
	pe := s.entries[pid]
	return s.inner.ConsumeEntry(ctx, &pe, r)
}

func (Driver) WriterCaps() (vfs.WriterCaps, bool) {
	return vfs.WriterCaps{
		FormatID:       "rpm",
		MinLevel:       0,
		MaxLevel:       9,
		DefaultLevel:   3,
		PreservesPOSIX: true,
	}, true
}

func (Driver) Create(ctx context.Context, w io.Writer, opts vfs.WriteOptions) (vfs.ArchiveWriter, error) {
	return newRPMWriter(ctx, w, opts)
}
