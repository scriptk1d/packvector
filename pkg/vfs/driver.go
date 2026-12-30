// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"cmp"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
)

// PasswordScope distinguishes archive-header decryption from individual entry decryption.
type PasswordScope uint8

const (
	PasswordForHeader PasswordScope = iota + 1
	PasswordForEntry
)

// PasswordRequest carries contextual details when prompting or looking up an archive secret.
type PasswordRequest struct {
	ArchiveName string
	EntryPath   string
	Scope       PasswordScope
	Attempt     int
}

// PasswordProvider supplies an archive password lazily upon demand.
type PasswordProvider func(ctx context.Context, req PasswordRequest) ([]byte, error)

// StaticPassword returns a PasswordProvider backed by a fixed byte slice.
func StaticPassword(secret string) PasswordProvider {
	if secret == "" {
		return nil
	}
	return func(_ context.Context, req PasswordRequest) ([]byte, error) {
		if req.Attempt > 1 {
			return nil, ErrInvalidPassword
		}
		return []byte(secret), nil
	}
}

// OpenOptions configures runtime behavior when opening an archive via Registry.
type OpenOptions struct {
	Name            string
	Size            int64
	Password        PasswordProvider
	Volumes         VolumeOpener
	CharsetOverride string
	Concurrency     int
	MaxBombRatio    float64
	MaxTotalExtract int64
	// Salvage enables best-effort local-header scanning when an archive's central directory is truncated or corrupted.
	Salvage bool
	// OnEntryIndexed is optionally invoked periodically while drivers scan archive headers.
	OnEntryIndexed func(entriesCount int)
}

// WriteOptions configures compression, concurrency, encryption, solid blocks, and volume splitting.
type WriteOptions struct {
	CodecID        string
	Level          int
	Concurrency    int
	SizeHint       int64
	Encryption     EncryptionMode
	EncryptHeaders bool
	Solid          bool
	Password       []byte
	SplitBytes     int64
	Filter         string // Preprocessing filter ("", "auto", "none", "bcj", "arm64", "delta")
}

// ProbeContext pre-fetches leading and trailing bytes once so all FormatDrivers
// inspect magic signatures without redundant syscalls.
type ProbeContext struct {
	Name    string
	Size    int64
	Header  []byte
	Trailer []byte
	Source  io.ReaderAt
}

// FormatDriver registers support for probing, reading, and optionally creating an archive format.
type FormatDriver interface {
	ID() string
	Extensions() []string
	Probe(ctx context.Context, p ProbeContext) int
	Open(ctx context.Context, r io.ReaderAt, opts OpenOptions) (ArchiveReader, error)
	WriterCaps() (WriterCaps, bool)
	Create(ctx context.Context, w io.Writer, opts WriteOptions) (ArchiveWriter, error)
}

// DirectExtractDriver is an optional extension implemented by sequential compressed containers
// (such as .tar.zst, .tar.gz, .tar.xz, .cpio.*) that can stream all entries straight into an EntrySink
// in one decompression pass without pre-scanning the archive to build a metadata index.
type DirectExtractDriver interface {
	FormatDriver
	CanDirectExtract(ctx context.Context, p ProbeContext) bool
	ExtractDirect(ctx context.Context, r io.ReaderAt, opts OpenOptions, sink EntrySink) error
}

// Registry stores FormatDrivers in thread-safe form and dispatches magic/extension probing.
type Registry struct {
	mu      sync.RWMutex
	drivers map[string]FormatDriver
}

// NewRegistry creates an empty FormatDriver registry.
func NewRegistry() *Registry {
	return &Registry{
		drivers: make(map[string]FormatDriver),
	}
}

// DefaultRegistry holds the process-wide archive format drivers.
var DefaultRegistry = NewRegistry()

// Register installs a FormatDriver into the registry.
func (reg *Registry) Register(d FormatDriver) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.drivers[d.ID()] = d
}

// Register installs a FormatDriver into DefaultRegistry.
func Register(d FormatDriver) {
	DefaultRegistry.Register(d)
}

// Driver looks up a registered FormatDriver by exact ID.
func (reg *Registry) Driver(id string) (FormatDriver, bool) {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	d, ok := reg.drivers[id]
	return d, ok
}

// Drivers returns all registered drivers sorted by ID.
func (reg *Registry) Drivers() []FormatDriver {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	out := make([]FormatDriver, 0, len(reg.drivers))
	for _, d := range reg.drivers {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b FormatDriver) int {
		return cmp.Compare(a.ID(), b.ID())
	})
	return out
}

// BuildProbeContext reads up to 4 KiB from offset 0 and up to 1 KiB from the end of r.
func BuildProbeContext(name string, size int64, r io.ReaderAt) ProbeContext {
	p := ProbeContext{
		Name:   name,
		Size:   size,
		Source: r,
	}
	if size > 0 {
		headLen := int(min(size, 4096))
		head := make([]byte, headLen)
		n, _ := r.ReadAt(head, 0)
		p.Header = head[:n]

		tailLen := int(min(size, 1024))
		tail := make([]byte, tailLen)
		tn, _ := r.ReadAt(tail, size-int64(tailLen))
		p.Trailer = tail[:tn]
	}
	return p
}

// ResolveDirectExtract checks whether the highest-scoring FormatDriver for r supports
// single-pass streaming extraction without an upfront full-stream index scan.
func (reg *Registry) ResolveDirectExtract(ctx context.Context, r io.ReaderAt, opts OpenOptions) (DirectExtractDriver, bool) {
	probe := BuildProbeContext(opts.Name, opts.Size, r)

	var (
		bestDrv   FormatDriver
		bestScore int
	)
	for _, drv := range reg.Drivers() {
		sc := drv.Probe(ctx, probe)
		if sc > bestScore || (sc > 0 && sc == bestScore && (bestDrv == nil || drv.ID() < bestDrv.ID())) {
			bestDrv = drv
			bestScore = sc
		}
	}
	if bestDrv == nil {
		return nil, false
	}
	dd, ok := bestDrv.(DirectExtractDriver)
	if !ok || !dd.CanDirectExtract(ctx, probe) {
		return nil, false
	}
	return dd, true
}

// Open probes all registered drivers in score order and opens the best-matching archive or multi-partition disk image.
func (reg *Registry) Open(ctx context.Context, r io.ReaderAt, opts OpenOptions) (ArchiveReader, error) {
	if !opts.Salvage {
		if mpr, matched, pErr := tryOpenPartitionedDisk(ctx, reg, r, opts); matched {
			return mpr, pErr
		}
	}
	return reg.openDirectMinScore(ctx, r, opts, 1)
}

func (reg *Registry) openDirectMinScore(ctx context.Context, r io.ReaderAt, opts OpenOptions, minScore int) (ArchiveReader, error) {
	probe := BuildProbeContext(opts.Name, opts.Size, r)

	type scored struct {
		drv   FormatDriver
		score int
	}
	var candidates []scored
	for _, drv := range reg.Drivers() {
		sc := drv.Probe(ctx, probe)
		if sc >= minScore {
			candidates = append(candidates, scored{drv: drv, score: sc})
		}
	}
	if len(candidates) == 0 {
		return nil, ErrUnsupportedFormat
	}
	slices.SortFunc(candidates, func(a, b scored) int {
		if a.score != b.score {
			return cmp.Compare(b.score, a.score)
		}
		return cmp.Compare(a.drv.ID(), b.drv.ID())
	})

	var firstErr error
	for _, c := range candidates {
		ar, err := c.drv.Open(ctx, r, opts)
		if err == nil {
			return ar, nil
		}
		if isFatalOpenErr(err) {
			return nil, err
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, ErrUnsupportedFormat
}

// Create resolves a writable FormatDriver by explicit formatID or output filename extension.
func (reg *Registry) Create(ctx context.Context, formatOrFilename string, w io.Writer, opts WriteOptions) (ArchiveWriter, error) {
	if drv, ok := reg.Driver(formatOrFilename); ok {
		if _, writable := drv.WriterCaps(); !writable {
			return nil, ErrReadOnlyFormat
		}
		return drv.Create(ctx, w, opts)
	}

	lower := strings.ToLower(formatOrFilename)
	var best FormatDriver
	var bestExtLen int
	for _, drv := range reg.Drivers() {
		if _, writable := drv.WriterCaps(); !writable {
			continue
		}
		for _, ext := range drv.Extensions() {
			if strings.HasSuffix(lower, ext) && len(ext) > bestExtLen {
				best = drv
				bestExtLen = len(ext)
			}
		}
	}
	if best == nil {
		return nil, ErrUnsupportedFormat
	}
	return best.Create(ctx, w, opts)
}

func isFatalOpenErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrPasswordRequired) ||
		errors.Is(err, ErrInvalidPassword) ||
		errors.Is(err, ErrMissingVolume)
}
