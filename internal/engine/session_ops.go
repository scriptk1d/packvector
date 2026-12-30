// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// PreviewCharsetDiff computes a 20-line filename encoding diff on the active layer without cloning all entries.
func (s *Session) PreviewCharsetDiff(targetEnc string, maxLines int) (beforeTxt, afterTxt, resolved string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return "", "", charset.EncodingUTF8, false
	}
	cur := s.layers[len(s.layers)-1]
	b, a, r := charset.PreviewDiff(cur.Entries, targetEnc, maxLines)
	return b, a, r, true
}

func (s *Session) SetCharset(encName string) (resolved string, changed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.layers) == 0 {
		return charset.EncodingUTF8, 0
	}
	cur := s.layers[len(s.layers)-1]
	resolved, changed = charset.ApplyEntries(cur.Entries, encName)
	cur.Charset = resolved
	var rules *security.RuleEngine
	if s.autoScanRules {
		rules = s.ruleEngine
	}
	cur.Audit = security.ScanEntriesWithEngine(cur.Entries, max(s.maxBombRatio, 10), rules)
	cur.idx = buildLayerIndex(cur.Entries)
	return resolved, changed
}

// RescanMetadataRules re-evaluates static pre-flight and YAML metadata rules on the active layer.
func (s *Session) RescanMetadataRules() security.AuditReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.layers) == 0 {
		return security.AuditReport{Level: security.RiskClean}
	}
	cur := s.layers[len(s.layers)-1]
	cur.Audit = security.ScanEntriesWithEngine(cur.Entries, max(s.maxBombRatio, 10), s.ruleEngine)
	return cur.Audit
}

func pathMatchesScope(entryPath, cleanScope string) bool {
	if cleanScope == "" {
		return true
	}
	cp := strings.Trim(strings.ReplaceAll(entryPath, "\\", "/"), "/")
	return cp == cleanScope || strings.HasPrefix(cp, cleanScope+"/")
}

// AuditIssues returns filtered static + payload threat findings for a specific file/folder scope (or "" for entire archive).
func (s *Session) AuditIssues(scopePath, severityFilter, searchQuery string) []security.ThreatIssue {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	issues := cur.Audit.Issues
	if len(issues) == 0 {
		return nil
	}
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")
	sev := strings.ToUpper(strings.TrimSpace(severityFilter))
	if sev == "ALL" {
		sev = ""
	}
	q := strings.ToLower(strings.TrimSpace(searchQuery))

	if cleanScope == "" && sev == "" && q == "" {
		return slices.Clone(issues)
	}

	out := make([]security.ThreatIssue, 0, min(len(issues), 256))
	for i := range issues {
		iss := &issues[i]
		if cleanScope != "" && !pathMatchesScope(iss.Path, cleanScope) {
			continue
		}
		if sev != "" && string(iss.Severity) != sev {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(iss.Path), q) &&
				!strings.Contains(strings.ToLower(iss.RuleID), q) &&
				!strings.Contains(strings.ToLower(iss.Kind), q) &&
				!strings.Contains(strings.ToLower(iss.Category), q) &&
				!strings.Contains(strings.ToLower(iss.Detail), q) {
				continue
			}
		}
		out = append(out, *iss)
	}
	return out
}

// ScopedAuditCounts returns (totalIssues, highRiskIssues, warningIssues, matchingRegularFiles) within scopePath.
func (s *Session) ScopedAuditCounts(scopePath string) (totalIssues, highRisk, warnings, targetFiles int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return 0, 0, 0, 0
	}
	cur := s.layers[len(s.layers)-1]
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")
	for i := range cur.Audit.Issues {
		iss := &cur.Audit.Issues[i]
		if !pathMatchesScope(iss.Path, cleanScope) {
			continue
		}
		totalIssues++
		if iss.Severity == security.RiskBlocked {
			highRisk++
		} else {
			warnings++
		}
	}
	if cleanScope == "" {
		if cur.idx != nil {
			targetFiles = cur.idx.regularFiles
		}
	} else {
		for i := range cur.Entries {
			if cur.Entries[i].Mode.IsRegular() && pathMatchesScope(cur.Entries[i].Path, cleanScope) {
				targetFiles++
			}
		}
	}
	return totalIssues, highRisk, warnings, targetFiles
}

// ResolveSelectionTargets expands UI selection keys ("id:<N>" and "dir:<prefix>") into deduplicated vfs.EntryIDs.
func (s *Session) ResolveSelectionTargets(keys []string) []vfs.EntryID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 || len(keys) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	seen := make(map[vfs.EntryID]bool, len(keys))
	var dirPrefixes []string
	var out []vfs.EntryID

	for _, k := range keys {
		if after, ok := strings.CutPrefix(k, "id:"); ok {
			var id uint32
			if _, err := fmt.Sscanf(after, "%d", &id); err == nil && int(id) < len(cur.Entries) {
				eid := vfs.EntryID(id)
				if cur.Entries[eid].IsDir() {
					dp := strings.Trim(cur.Entries[eid].Path, "/")
					if dp != "" {
						dirPrefixes = append(dirPrefixes, dp)
					}
				}
				if !seen[eid] {
					seen[eid] = true
					out = append(out, eid)
				}
			}
		} else if after, ok := strings.CutPrefix(k, "dir:"); ok {
			clean := strings.Trim(after, "/")
			if clean != "" {
				dirPrefixes = append(dirPrefixes, clean)
			}
		}
	}

	if len(dirPrefixes) > 0 {
		for i := range cur.Entries {
			e := &cur.Entries[i]
			if seen[e.ID] {
				continue
			}
			cleanP := strings.Trim(e.Path, "/")
			for _, pre := range dirPrefixes {
				if cleanP == pre || strings.HasPrefix(cleanP, pre+"/") {
					seen[e.ID] = true
					out = append(out, e.ID)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// ResolveSelectionPaths converts UI selection keys ("id:<N>" and "dir:<prefix>") into clean relative archive paths.
func (s *Session) ResolveSelectionPaths(keys []string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 || len(keys) == 0 {
		return nil
	}
	cur := s.layers[len(s.layers)-1]
	seen := make(map[string]bool, len(keys))
	var out []string
	for _, k := range keys {
		var p string
		if after, ok := strings.CutPrefix(k, "id:"); ok {
			var id uint32
			if _, err := fmt.Sscanf(after, "%d", &id); err == nil && int(id) < len(cur.Entries) {
				p = strings.Trim(cur.Entries[id].Path, "/")
			}
		} else if after, ok := strings.CutPrefix(k, "dir:"); ok {
			p = strings.Trim(after, "/")
		}
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// RunDeepSecurityAudit executes a multi-core streaming payload scan across the entire active archive.
func (s *Session) RunDeepSecurityAudit(
	ctx context.Context,
	maxEntries int,
	onProgress func(done, total int),
) (security.StreamAuditResult, error) {
	return s.RunScopedSecurityAudit(ctx, "", maxEntries, onProgress)
}

// RunScopedSecurityAudit executes a multi-core streaming payload scan (CRC32 + SHA256 + Shannon entropy + YAML malware rules)
// restricted to scopePath (a single file path, a specific folder subtree, or "" for the entire archive),
// merging any discovered payload malware hits into the active layer's AuditReport.
func (s *Session) RunScopedSecurityAudit(
	ctx context.Context,
	scopePath string,
	maxEntries int,
	onProgress func(done, total int),
) (security.StreamAuditResult, error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return security.StreamAuditResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	eng := s.ruleEngine
	cleanScope := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")

	var targets []vfs.EntryID
	if cleanScope != "" {
		for i := range cur.Entries {
			e := &cur.Entries[i]
			if e.Mode.IsRegular() && pathMatchesScope(e.Path, cleanScope) {
				targets = append(targets, e.ID)
				if maxEntries > 0 && len(targets) >= maxEntries {
					break
				}
			}
		}
		if len(targets) == 0 {
			s.mu.RUnlock()
			return security.StreamAuditResult{}, nil
		}
	}
	s.mu.RUnlock()

	res, err := security.AuditStreamWithRules(ctx, reader, eng, targets, maxEntries, onProgress)
	if len(res.Issues) > 0 {
		s.mu.Lock()
		if len(s.layers) > 0 && s.layers[len(s.layers)-1].Reader == reader {
			active := s.layers[len(s.layers)-1]
			seen := make(map[string]bool, len(active.Audit.Issues)+len(res.Issues))
			for _, ex := range active.Audit.Issues {
				seen[fmt.Sprintf("%d:%s", ex.EntryID, ex.RuleID)] = true
			}
			for _, iss := range res.Issues {
				key := fmt.Sprintf("%d:%s", iss.EntryID, iss.RuleID)
				if seen[key] {
					continue
				}
				seen[key] = true
				active.Audit.Issues = append(active.Audit.Issues, iss)
				active.Audit.RuleHitCount++
				if iss.Severity == security.RiskBlocked {
					active.Audit.Level = security.RiskBlocked
				} else if iss.Severity == security.RiskWarning && active.Audit.Level == security.RiskClean {
					active.Audit.Level = security.RiskWarning
				}
				if int(iss.EntryID) < len(active.Entries) {
					active.Entries[iss.EntryID].Flags |= vfs.EntryFlagThreatFlagged
				}
			}
		}
		s.mu.Unlock()
	}
	return res, err
}

// ReadEntryPreview reads up to 64 KiB of an entry into memory without creating temporary files,
// classifying whether the payload is UTF-8 text or binary.
func (s *Session) ReadEntryPreview(ctx context.Context, id vfs.EntryID) (data []byte, entry vfs.Entry, isBinary bool, err error) {
	return s.ReadEntryPreviewWithLimit(ctx, id, previewCapBytes)
}

// ReadEntryPreviewWithLimit reads up to maxBytes (clamped to [previewCapBytes, 16 MiB]) of an entry
// directly in memory without creating temporary files.
func (s *Session) ReadEntryPreviewWithLimit(ctx context.Context, id vfs.EntryID, maxBytes int64) (data []byte, entry vfs.Entry, isBinary bool, err error) {
	if maxBytes <= 0 {
		maxBytes = previewCapBytes
	}
	const hardPreviewLimit = 16 << 20
	if maxBytes > hardPreviewLimit {
		maxBytes = hardPreviewLimit
	}

	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return nil, vfs.Entry{}, false, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	if int(id) >= len(cur.Entries) {
		s.mu.RUnlock()
		return nil, vfs.Entry{}, false, vfs.ErrEntryNotFound
	}
	entry = cur.Entries[id]
	reader := cur.Reader
	s.mu.RUnlock()

	if entry.IsDir() {
		return nil, entry, false, nil
	}
	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return nil, entry, false, err
	}
	defer rc.Close()

	data, err = io.ReadAll(io.LimitReader(rc, maxBytes))
	if err != nil {
		return nil, entry, false, err
	}
	isBin := simd.HasZeroByte(data) || !utf8.Valid(data)
	return data, entry, isBin, nil
}

// ExtractOptions configures commercial extraction options over the active archive layer.
type ExtractOptions struct {
	DestDir         string
	UseSmartDir     bool
	Targets         []vfs.EntryID
	IncludePatterns []string
	ExcludePatterns []string
	FlattenPaths    bool
	StripComponents int
	TrimPrefix      string
	SourceCleanup   bool
	UnwrapNested    bool
	MaxNestedDepth  int
	NestedPassword  vfs.PasswordProvider
	WriterOpts      security.RootWriterOptions
}

// ExtractActive runs ExecuteExtract on the currently mounted archive layer.
func (s *Session) ExtractActive(ctx context.Context, destDir string, useSmartDir bool, targets []vfs.EntryID, opts security.RootWriterOptions) (ExtractResult, error) {
	return s.ExtractActiveWithOptions(ctx, ExtractOptions{
		DestDir:     destDir,
		UseSmartDir: useSmartDir,
		Targets:     targets,
		WriterOpts:  opts,
	})
}

// ExtractActiveWithOptions runs ExecuteExtract on the currently mounted archive layer with full commercial options.
func (s *Session) ExtractActiveWithOptions(ctx context.Context, jobOpts ExtractOptions) (ExtractResult, error) {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return ExtractResult{}, vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	rootLayer := s.layers[0]
	layerCount := len(s.layers)
	reader := cur.Reader
	name := cur.Name
	rootDiskPath := rootLayer.DiskPath
	archBytes := cur.ArchiveBytes
	if archBytes <= 0 {
		archBytes = rootLayer.ArchiveBytes
	}
	workers := s.workerThreads
	volPaths := slices.Clone(rootLayer.VolumePaths)

	opts := jobOpts.WriterOpts
	if opts.MaxBombRatio <= 0 {
		opts.MaxBombRatio = s.maxBombRatio
	}
	if opts.SourcePath == "" && rootDiskPath != "" {
		opts.SourcePath = rootDiskPath
	}
	if opts.ArchivePhysicalSize <= 0 && archBytes > 0 {
		opts.ArchivePhysicalSize = archBytes
	}

	var pathOverrides map[vfs.EntryID]string
	for i := range cur.Entries {
		e := &cur.Entries[i]
		if len(e.RawName) > 0 && e.Flags&vfs.EntryFlagRawUTF8 == 0 && e.Path != "" {
			if pathOverrides == nil {
				pathOverrides = make(map[vfs.EntryID]string, 64)
			}
			pathOverrides[e.ID] = e.Path
		}
	}
	s.mu.RUnlock()

	res, err := ExecuteExtract(ctx, reader, ExtractJob{
		ArchiveName:     name,
		BaseDestDir:     jobOpts.DestDir,
		UseSmartDir:     jobOpts.UseSmartDir,
		Targets:         jobOpts.Targets,
		IncludePatterns: jobOpts.IncludePatterns,
		ExcludePatterns: jobOpts.ExcludePatterns,
		PathOverrides:   pathOverrides,
		FlattenPaths:    jobOpts.FlattenPaths,
		StripComponents: jobOpts.StripComponents,
		TrimPrefix:      jobOpts.TrimPrefix,
		SourceCleanup:   jobOpts.SourceCleanup,
		Concurrency:     workers,
		WriterOpts:      opts,
		Telemetry:       s.telemetry,
	})
	if err != nil {
		return res, err
	}
	if jobOpts.UnwrapNested && res.FinalDestDir != "" {
		unRes, unErr := unwrapExtractedArchives(ctx, unwrapParams{
			RootDir:         res.FinalDestDir,
			Password:        jobOpts.NestedPassword,
			ExcludePatterns: jobOpts.ExcludePatterns,
			WriterOpts:      opts,
			Salvage:         opts.KeepBroken,
			Concurrency:     workers,
			MaxDepth:        jobOpts.MaxNestedDepth,
			Telemetry:       s.telemetry,
		})
		res.UnwrappedCount += unRes.UnwrappedCount
		res.SkippedThreats += unRes.SkippedThreats
		res.SkippedConflicts += unRes.SkippedConflicts
		res.BrokenFiles += unRes.BrokenFiles
		if unErr != nil {
			return res, unErr
		}
	}

	if jobOpts.SourceCleanup && layerCount == 1 && len(jobOpts.Targets) == 0 && len(jobOpts.IncludePatterns) == 0 &&
		res.SkippedThreats == 0 && res.BrokenFiles == 0 && res.SkippedConflicts == 0 && len(volPaths) > 0 {
		_ = s.Close()
		allRemoved := true
		for _, vp := range volPaths {
			if rmErr := os.Remove(vp); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				allRemoved = false
			}
		}
		res.SourceCleaned = allRemoved
	}
	return res, nil
}

// SnapshotEntries returns a shallow slice clone of the active layer's entries (if mounted).
func (s *Session) SnapshotEntries() ([]vfs.Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.layers) == 0 {
		return nil, false
	}
	cur := s.layers[len(s.layers)-1]
	return slices.Clone(cur.Entries), true
}

// StreamEntryToWriter decompresses and copies a single entry directly into w (used for on-demand OS Drag-Out file promises).
func (s *Session) StreamEntryToWriter(ctx context.Context, id vfs.EntryID, w io.Writer) error {
	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return vfs.ErrEntryNotFound
	}
	cur := s.layers[len(s.layers)-1]
	reader := cur.Reader
	s.mu.RUnlock()

	rc, err := reader.OpenEntry(ctx, id)
	if err != nil {
		return err
	}
	defer rc.Close()

	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)
	_, err = io.CopyBuffer(w, rc, buf)
	return err
}
