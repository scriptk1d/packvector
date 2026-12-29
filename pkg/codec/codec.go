// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package codec

import (
	"cmp"
	"io"
	"slices"
	"strings"
	"sync"
)

// Options configures a StreamCodec encoder instance.
type Options struct {
	Level       int
	Concurrency int
	SizeHint    int64
}

// StreamCodec transforms raw byte streams independently of archive container headers.
type StreamCodec interface {
	ID() string
	Extensions() []string
	MatchMagic(header []byte) bool
	NewReader(r io.Reader, concurrency int) (io.ReadCloser, error)
	NewWriter(w io.Writer, opts Options) (io.WriteCloser, error)
}

// RandomAccessStreamCodec is an optional extension implemented by codecs (such as XZ)
// that can parse block or stream indexes from an io.ReaderAt to decompress concurrently across CPU cores.
type RandomAccessStreamCodec interface {
	StreamCodec
	NewReaderAt(r io.ReaderAt, size int64, concurrency int) (io.ReadCloser, error)
}

// Registry maintains registered StreamCodecs without sibling package coupling.
type Registry struct {
	mu     sync.RWMutex
	codecs map[string]StreamCodec
	sorted []StreamCodec
}

// NewRegistry allocates an empty StreamCodec registry.
func NewRegistry() *Registry {
	return &Registry{codecs: make(map[string]StreamCodec)}
}

// DefaultRegistry stores process-wide StreamCodecs.
var DefaultRegistry = NewRegistry()

// Register adds a StreamCodec to reg.
func (reg *Registry) Register(c StreamCodec) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.codecs[c.ID()] = c
	sorted := make([]StreamCodec, 0, len(reg.codecs))
	for _, sc := range reg.codecs {
		sorted = append(sorted, sc)
	}
	slices.SortFunc(sorted, func(a, b StreamCodec) int {
		return cmp.Compare(a.ID(), b.ID())
	})
	reg.sorted = sorted
}

// Register adds a StreamCodec to DefaultRegistry.
func Register(c StreamCodec) {
	DefaultRegistry.Register(c)
}

// Get retrieves a StreamCodec by exact ID.
func (reg *Registry) Get(id string) (StreamCodec, bool) {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	c, ok := reg.codecs[id]
	return c, ok
}

// Get retrieves a StreamCodec from DefaultRegistry by exact ID.
func Get(id string) (StreamCodec, bool) {
	return DefaultRegistry.Get(id)
}

func (reg *Registry) allCached() []StreamCodec {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	return reg.sorted
}

// All returns all registered codecs sorted deterministically by ID.
func (reg *Registry) All() []StreamCodec {
	return slices.Clone(reg.allCached())
}

// Detect identifies a StreamCodec first by magic bytes, then by file suffix when allowExt is true.
func (reg *Registry) Detect(header []byte, filename string, allowExt bool) (StreamCodec, bool) {
	all := reg.allCached()
	for _, c := range all {
		if len(header) > 0 && c.MatchMagic(header) {
			return c, true
		}
	}
	if !allowExt || filename == "" {
		return nil, false
	}
	lower := strings.ToLower(filename)
	var best StreamCodec
	var bestLen int
	for _, c := range all {
		for _, ext := range c.Extensions() {
			if strings.HasSuffix(lower, ext) && len(ext) > bestLen {
				best = c
				bestLen = len(ext)
			}
		}
	}
	return best, best != nil
}
