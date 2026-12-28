// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// DuplicateGroup describes a set of 2 or more regular archive entries with identical SHA-256 content.
type DuplicateGroup struct {
	SHA256      string   `json:"sha256"`
	FileSize    int64    `json:"file_size"`
	Count       int      `json:"count"`
	WastedBytes int64    `json:"wasted_bytes"`
	Paths       []string `json:"paths"`
}

// DedupReport summarizes duplicate file waste inside an archive.
type DedupReport struct {
	TotalFiles       int              `json:"total_files"`
	CandidatesHashed int              `json:"candidates_hashed"`
	DuplicateGroups  int              `json:"duplicate_groups"`
	DuplicateFiles   int              `json:"duplicate_files"`
	WastedBytes      int64            `json:"wasted_bytes"`
	Groups           []DuplicateGroup `json:"groups"`
	ElapsedMs        float64          `json:"elapsed_ms"`
}

// FindDuplicatesActive identifies exact duplicate regular files inside the active archive layer
// without extracting to disk. Entries with unique sizes are skipped in O(1) with zero I/O;
// only size-colliding entries are streamed and SHA-256 hashed in parallel across CPU cores.
func (s *Session) FindDuplicatesActive(ctx context.Context, minSizeBytes int64) (DedupReport, error) {
	start := time.Now()
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return DedupReport{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	entries := cur.Entries
	s.mu.RUnlock()

	if minSizeBytes <= 0 {
		minSizeBytes = 1
	}

	bySize := make(map[int64][]vfs.EntryID, 256)
	totalReg := 0
	for i := range entries {
		e := &entries[i]
		if !e.Mode.IsRegular() {
			continue
		}
		totalReg++
		if e.UncompressedSize < minSizeBytes {
			continue
		}
		bySize[e.UncompressedSize] = append(bySize[e.UncompressedSize], e.ID)
	}

	var candidates []vfs.EntryID
	for _, ids := range bySize {
		if len(ids) >= 2 {
			candidates = append(candidates, ids...)
		}
	}
	if len(candidates) == 0 {
		return DedupReport{
			TotalFiles: totalReg,
			ElapsedMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		}, nil
	}

	rows, err := security.AuditHashes(ctx, reader, candidates, 0)
	if err != nil {
		return DedupReport{}, err
	}

	type hashBucket struct {
		size  int64
		paths []string
	}
	byHash := make(map[string]*hashBucket, len(rows)/2)
	for _, r := range rows {
		if r.SHA256 == "" || r.Bytes < minSizeBytes {
			continue
		}
		b, ok := byHash[r.SHA256]
		if !ok {
			b = &hashBucket{size: r.Bytes}
			byHash[r.SHA256] = b
		}
		b.paths = append(b.paths, r.Path)
	}

	var (
		groups     []DuplicateGroup
		dupFiles   int
		totalWaste int64
	)
	for sha, b := range byHash {
		if len(b.paths) < 2 {
			continue
		}
		slices.Sort(b.paths)
		wasted := b.size * int64(len(b.paths)-1)
		dupFiles += len(b.paths) - 1
		totalWaste += wasted
		groups = append(groups, DuplicateGroup{
			SHA256:      sha,
			FileSize:    b.size,
			Count:       len(b.paths),
			WastedBytes: wasted,
			Paths:       b.paths,
		})
	}
	slices.SortFunc(groups, func(a, b DuplicateGroup) int {
		if a.WastedBytes != b.WastedBytes {
			return cmp.Compare(b.WastedBytes, a.WastedBytes)
		}
		return cmp.Compare(a.SHA256, b.SHA256)
	})

	return DedupReport{
		TotalFiles:       totalReg,
		CandidatesHashed: len(candidates),
		DuplicateGroups:  len(groups),
		DuplicateFiles:   dupFiles,
		WastedBytes:      totalWaste,
		Groups:           groups,
		ElapsedMs:        float64(time.Since(start).Microseconds()) / 1000.0,
	}, nil
}
