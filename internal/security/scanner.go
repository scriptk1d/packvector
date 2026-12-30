// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"cmp"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// RiskLevel summarizes the pre-flight security posture of an archive.
type RiskLevel string

const (
	RiskClean   RiskLevel = "CLEAN"
	RiskWarning RiskLevel = "WARNING"
	RiskBlocked RiskLevel = "HIGH_RISK"
)

func maxRisk(a, b RiskLevel) RiskLevel {
	if a == RiskBlocked || b == RiskBlocked {
		return RiskBlocked
	}
	if a == RiskWarning || b == RiskWarning {
		return RiskWarning
	}
	return RiskClean
}

// ThreatIssue describes one static metadata or streaming YAML malware finding on an archive entry.
type ThreatIssue struct {
	EntryID  vfs.EntryID
	Path     string
	RuleID   string
	Category string
	Kind     string
	Severity RiskLevel
	Detail   string
}

// AuditReport aggregates pre-flight security and YAML malware findings across all entries in an archive.
type AuditReport struct {
	Level             RiskLevel
	TotalEntries      int
	TotalUncompressed int64
	TotalCompressed   int64
	MaxRatio          float64
	TraversalCount    int
	LinkEscapeCount   int
	BombSuspectCount  int
	SetuidModeCount   int
	RuleHitCount      int
	Issues            []ThreatIssue
}

// ScanEntries performs zero-I/O static threat and YAML metadata rule inspection across indexed archive metadata.
func ScanEntries(entries []vfs.Entry, maxRatio float64) AuditReport {
	return ScanEntriesWithEngine(entries, maxRatio, DefaultRuleEngine())
}

// ScanEntriesWithEngine performs multi-core parallel static threat and YAML metadata inspection.
func ScanEntriesWithEngine(entries []vfs.Entry, maxRatio float64, eng *RuleEngine) AuditReport {
	if maxRatio <= 0 {
		maxRatio = 200.0
	}
	var rules []CompiledRule
	if eng != nil {
		rules = eng.RulesSnapshot()
	}

	n := len(entries)
	workers := max(runtime.GOMAXPROCS(0), 1)
	var merged AuditReport
	if n < 1024 || workers <= 1 {
		merged = scanEntryChunk(entries, maxRatio, rules)
	} else {
		chunkSize := (n + workers - 1) / workers
		partials := make([]AuditReport, workers)
		var wg sync.WaitGroup
		actualWorkers := 0
		for w := 0; w < workers; w++ {
			lo := w * chunkSize
			if lo >= n {
				break
			}
			hi := min(lo+chunkSize, n)
			idx := actualWorkers
			actualWorkers++
			wg.Add(1)
			go func(slot int, sub []vfs.Entry) {
				defer wg.Done()
				partials[slot] = scanEntryChunk(sub, maxRatio, rules)
			}(idx, entries[lo:hi])
		}
		wg.Wait()

		merged = AuditReport{
			Level:        RiskClean,
			TotalEntries: n,
		}
		for i := 0; i < actualWorkers; i++ {
			p := &partials[i]
			merged.Level = maxRisk(merged.Level, p.Level)
			merged.TotalUncompressed += p.TotalUncompressed
			merged.TotalCompressed += p.TotalCompressed
			if p.MaxRatio > merged.MaxRatio {
				merged.MaxRatio = p.MaxRatio
			}
			merged.TraversalCount += p.TraversalCount
			merged.LinkEscapeCount += p.LinkEscapeCount
			merged.BombSuspectCount += p.BombSuspectCount
			merged.SetuidModeCount += p.SetuidModeCount
			merged.RuleHitCount += p.RuleHitCount
			merged.Issues = append(merged.Issues, p.Issues...)
		}
	}

	// Cross-entry static checks for chained symlink escapes (CVE-2025-4517 / CVE-2025-11001)
	// and overlapping-extent archive bombs (zbsm / CVE-2019-13232).
	scanChainedSymlinks(entries, &merged)
	scanOverlappingExtents(entries, &merged, maxRatio)
	return merged
}

func scanOverlappingExtents(entries []vfs.Entry, rep *AuditReport, maxRatio float64) {
	type extentSpan struct {
		idx   int
		start int64
		end   int64
	}
	var spans []extentSpan
	for i := range entries {
		e := &entries[i]
		if e.IsDir() || e.IsSymlink() || e.IsHardlink() || e.Flags&vfs.EntryFlagSolid != 0 {
			continue
		}
		if e.PhysicalOffset <= 0 || e.CompressedSize <= 0 {
			continue
		}
		end := e.PhysicalOffset + e.CompressedSize
		if end <= e.PhysicalOffset {
			continue
		}
		spans = append(spans, extentSpan{
			idx:   i,
			start: e.PhysicalOffset,
			end:   end,
		})
	}
	if len(spans) < 2 {
		return
	}
	slices.SortFunc(spans, func(a, b extentSpan) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		if a.end != b.end {
			return cmp.Compare(a.end, b.end)
		}
		return cmp.Compare(a.idx, b.idx)
	})

	var totalUnionBytes int64
	i := 0
	for i < len(spans) {
		grpStart := spans[i].start
		grpEnd := spans[i].end
		j := i + 1
		for j < len(spans) && spans[j].start < grpEnd {
			if spans[j].end > grpEnd {
				grpEnd = spans[j].end
			}
			j++
		}
		unionLen := grpEnd - grpStart
		totalUnionBytes += unionLen

		if j-i > 1 {
			var grpUncomp int64
			anyCompressedDiff := false
			for k := i; k < j; k++ {
				e := &entries[spans[k].idx]
				if e.UncompressedSize > 0 {
					grpUncomp += e.UncompressedSize
				}
				if e.CompressedSize != e.UncompressedSize {
					anyCompressedDiff = true
				}
			}
			if anyCompressedDiff || (unionLen > 0 && float64(grpUncomp)/float64(unionLen) > 2.0) {
				rep.BombSuspectCount++
				rep.Level = RiskBlocked
				rep.Issues = append(rep.Issues, ThreatIssue{
					EntryID:  entries[spans[i].idx].ID,
					Path:     entries[spans[i].idx].Path,
					RuleID:   "PV-CORE-OVERLAP-BOMB",
					Category: "archive-safety",
					Kind:     "Overlapping Extent Archive Bomb",
					Severity: RiskBlocked,
					Detail: fmt.Sprintf(
						"%d entries share overlapping physical extent [0x%x..0x%x) expanding to %d bytes",
						j-i, grpStart, grpEnd, grpUncomp,
					),
				})
				for k := i; k < j; k++ {
					entries[spans[k].idx].Flags |= vfs.EntryFlagThreatFlagged
				}
			}
		}
		i = j
	}

	if totalUnionBytes > 0 && rep.TotalUncompressed > bombGraceBytes {
		aggRatio := float64(rep.TotalUncompressed) / float64(totalUnionBytes)
		if aggRatio > rep.MaxRatio {
			rep.MaxRatio = aggRatio
		}
		if aggRatio > maxRatio {
			rep.BombSuspectCount++
			rep.Level = RiskBlocked
			rep.Issues = append(rep.Issues, ThreatIssue{
				EntryID:  entries[spans[0].idx].ID,
				Path:     entries[spans[0].idx].Path,
				RuleID:   "PV-CORE-BOMB",
				Category: "archive-safety",
				Kind:     "Aggregate Expansion Bomb",
				Severity: RiskBlocked,
				Detail:   fmt.Sprintf("aggregate ratio %.1fx over physical extents exceeds %.0fx threshold", aggRatio, maxRatio),
			})
		}
	}
}

func scanChainedSymlinks(entries []vfs.Entry, rep *AuditReport) {
	var symMap map[string]string
	for i := range entries {
		e := &entries[i]
		if !e.IsSymlink() {
			continue
		}
		rawStr := string(e.RawName)
		if rawStr == "" {
			rawStr = e.Path
		}
		clean, err := SanitizeRelPath(rawStr)
		if err != nil || clean == "" {
			continue
		}
		if symMap == nil {
			symMap = make(map[string]string, 16)
		}
		symMap[clean] = e.LinkTarget
	}
	if len(symMap) == 0 {
		return
	}
	for i := range entries {
		e := &entries[i]
		if !e.IsSymlink() || e.Flags&vfs.EntryFlagThreatFlagged != 0 {
			continue
		}
		rawStr := string(e.RawName)
		if rawStr == "" {
			rawStr = e.Path
		}
		clean, err := SanitizeRelPath(rawStr)
		if err != nil || clean == "" {
			continue
		}
		if _, cErr := ValidateSymlinkChain(clean, e.LinkTarget, symMap); cErr != nil {
			e.Flags |= vfs.EntryFlagThreatFlagged
			rep.LinkEscapeCount++
			rep.Level = RiskBlocked
			rep.Issues = append(rep.Issues, ThreatIssue{
				EntryID:  e.ID,
				Path:     e.Path,
				RuleID:   "PV-CORE-LINKCHAIN",
				Category: "archive-safety",
				Kind:     "Chained Symlink Escape / Cycle",
				Severity: RiskBlocked,
				Detail:   cErr.Error(),
			})
		}
	}
}

func scanEntryChunk(entries []vfs.Entry, maxRatio float64, rules []CompiledRule) AuditReport {
	rep := AuditReport{
		Level:        RiskClean,
		TotalEntries: len(entries),
	}

	for i := range entries {
		e := &entries[i]
		if e.UncompressedSize > 0 {
			rep.TotalUncompressed += e.UncompressedSize
		}
		if e.CompressedSize > 0 {
			rep.TotalCompressed += e.CompressedSize
		}

		rawStr := string(e.RawName)
		if rawStr == "" {
			rawStr = e.Path
		}
		cleanPath, err := SanitizeRelPath(rawStr)
		badPath := rawStr
		if err != nil {
			normRaw := strings.ReplaceAll(rawStr, "\\", "/")
			rawDangerous := strings.IndexByte(rawStr, 0) >= 0 ||
				strings.HasPrefix(normRaw, "/") ||
				strings.ContainsRune(normRaw, ':') ||
				strings.Contains(normRaw, "..")
			if !rawDangerous && e.Path != "" {
				if cleanDecoded, dErr := SanitizeRelPath(e.Path); dErr == nil {
					cleanPath = cleanDecoded
					err = nil
				} else {
					badPath = e.Path
					err = dErr
				}
			}
		} else if e.Path != "" && e.Path != rawStr {
			if cleanDecoded, dErr := SanitizeRelPath(e.Path); dErr != nil {
				badPath = e.Path
				err = dErr
			} else {
				cleanPath = cleanDecoded
			}
		}
		if err != nil {
			e.Flags |= vfs.EntryFlagThreatFlagged
			rep.TraversalCount++
			rep.Level = RiskBlocked
			rep.Issues = append(rep.Issues, ThreatIssue{
				EntryID:  e.ID,
				Path:     badPath,
				RuleID:   "PV-CORE-ZIPSLIP",
				Category: "archive-safety",
				Kind:     "ZipSlip / Path Traversal",
				Severity: RiskBlocked,
				Detail:   err.Error(),
			})
		}

		if e.IsSymlink() || e.IsHardlink() {
			baseRel := cleanPath
			if baseRel == "" {
				baseRel = e.Path
			}
			if _, lErr := ValidateLinkTarget(baseRel, e.LinkTarget, e.IsHardlink()); lErr != nil {
				e.Flags |= vfs.EntryFlagThreatFlagged
				rep.LinkEscapeCount++
				rep.Level = RiskBlocked
				rep.Issues = append(rep.Issues, ThreatIssue{
					EntryID:  e.ID,
					Path:     e.Path,
					RuleID:   "PV-CORE-LINKESC",
					Category: "archive-safety",
					Kind:     "Link Escape",
					Severity: RiskBlocked,
					Detail:   fmt.Sprintf("target %q escapes root", e.LinkTarget),
				})
			}
		}

		if e.Mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
			rep.SetuidModeCount++
			rep.Level = maxRisk(rep.Level, RiskWarning)
			rep.Issues = append(rep.Issues, ThreatIssue{
				EntryID:  e.ID,
				Path:     e.Path,
				RuleID:   "PV-CORE-SETUID",
				Category: "archive-safety",
				Kind:     "Privileged Mode Bits",
				Severity: RiskWarning,
				Detail:   "setuid/setgid bits will be stripped on extraction",
			})
		}

		if e.CompressedSize > 0 && e.UncompressedSize > bombGraceBytes {
			ratio := float64(e.UncompressedSize) / float64(e.CompressedSize)
			if ratio > rep.MaxRatio {
				rep.MaxRatio = ratio
			}
			if ratio > maxRatio {
				e.Flags |= vfs.EntryFlagThreatFlagged
				rep.BombSuspectCount++
				rep.Level = maxRisk(rep.Level, RiskWarning)
				rep.Issues = append(rep.Issues, ThreatIssue{
					EntryID:  e.ID,
					Path:     e.Path,
					RuleID:   "PV-CORE-BOMB",
					Category: "archive-safety",
					Kind:     "High Expansion Ratio",
					Severity: RiskWarning,
					Detail:   fmt.Sprintf("declared ratio %.1fx exceeds %.0fx threshold", ratio, maxRatio),
				})
			}
		}

		if len(rules) > 0 {
			ruleHits := matchMetadataRulesSlice(rules, e)
			for _, iss := range ruleHits {
				e.Flags |= vfs.EntryFlagThreatFlagged
				rep.RuleHitCount++
				rep.Level = maxRisk(rep.Level, iss.Severity)
				rep.Issues = append(rep.Issues, iss)
			}
		}
	}
	return rep
}
