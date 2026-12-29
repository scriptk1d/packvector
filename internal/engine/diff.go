// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// DiffKind classifies how an entry changed between Archive A (base) and Archive B (target).
type DiffKind string

const (
	DiffAdded     DiffKind = "added"
	DiffRemoved   DiffKind = "removed"
	DiffModified  DiffKind = "modified"
	DiffUnchanged DiffKind = "unchanged"
)

// ArchiveDiffEntry describes one entry comparison between Archive A and Archive B.
type ArchiveDiffEntry struct {
	Kind       DiffKind
	Path       string
	IsDir      bool
	Detail     string
	HasA       bool
	HasB       bool
	EntryIDA   vfs.EntryID
	EntryIDB   vfs.EntryID
	SizeA      int64
	SizeB      int64
	SizeDelta  int64
	CRC32A     uint32
	CRC32B     uint32
	ModTimeA   int64
	ModTimeB   int64
	MethodA    string
	MethodB    string
	ModeA      string
	ModeB      string
	LinkA      string
	LinkB      string
	EncryptedA bool
	EncryptedB bool
}

// ArchiveDiffReport summarizes all differences between two mounted archive layers.
type ArchiveDiffReport struct {
	NameA        string
	NameB        string
	Added        int
	Removed      int
	Modified     int
	Unchanged    int
	TotalBytesA  int64
	TotalBytesB  int64
	NetSizeDelta int64
	Entries      []ArchiveDiffEntry
}

// HasChanges reports whether any entry was added, removed, or modified.
func (r ArchiveDiffReport) HasChanges() bool {
	return r.Added > 0 || r.Removed > 0 || r.Modified > 0
}

// DiffSessions compares the active layers of sessA (base) and sessB (target) in memory.
func DiffSessions(sessA, sessB *Session) (ArchiveDiffReport, error) {
	if sessA == nil || sessB == nil {
		return ArchiveDiffReport{}, fmt.Errorf("engine diff: both sessions must be non-nil")
	}
	frameA, _, _, okA := sessA.ActiveLayerSnapshot()
	if !okA {
		return ArchiveDiffReport{}, fmt.Errorf("engine diff: base archive session has no active layer")
	}
	frameB, _, _, okB := sessB.ActiveLayerSnapshot()
	if !okB {
		return ArchiveDiffReport{}, fmt.Errorf("engine diff: comparison archive session has no active layer")
	}
	return DiffEntrySlices(frameA.Name, frameA.Entries, frameB.Name, frameB.Entries), nil
}

// DiffEntrySlices compares two flat VFS entry slices and produces a sorted ArchiveDiffReport.
func DiffEntrySlices(nameA string, entriesA []vfs.Entry, nameB string, entriesB []vfs.Entry) ArchiveDiffReport {
	mapA := make(map[string]vfs.Entry, len(entriesA))
	for _, e := range entriesA {
		k := strings.Trim(strings.ReplaceAll(e.Path, "\\", "/"), "/")
		if k != "" {
			mapA[k] = e
		}
	}
	mapB := make(map[string]vfs.Entry, len(entriesB))
	for _, e := range entriesB {
		k := strings.Trim(strings.ReplaceAll(e.Path, "\\", "/"), "/")
		if k != "" {
			mapB[k] = e
		}
	}

	allKeys := make([]string, 0, len(mapA)+len(mapB))
	seen := make(map[string]struct{}, len(mapA)+len(mapB))
	for k := range mapA {
		seen[k] = struct{}{}
		allKeys = append(allKeys, k)
	}
	for k := range mapB {
		if _, exists := seen[k]; !exists {
			allKeys = append(allKeys, k)
		}
	}
	slices.SortFunc(allKeys, cmp.Compare)

	report := ArchiveDiffReport{
		NameA:   nameA,
		NameB:   nameB,
		Entries: make([]ArchiveDiffEntry, 0, len(allKeys)),
	}

	for _, k := range allKeys {
		ea, okA := mapA[k]
		eb, okB := mapB[k]

		switch {
		case !okA && okB:
			szB := max(eb.UncompressedSize, 0)
			if !eb.IsDir() {
				report.TotalBytesB += szB
				report.NetSizeDelta += szB
			}
			report.Added++
			report.Entries = append(report.Entries, ArchiveDiffEntry{
				Kind:       DiffAdded,
				Path:       eb.Path,
				IsDir:      eb.IsDir(),
				Detail:     fmt.Sprintf("+%d B (%s)", szB, eb.Method),
				HasB:       true,
				EntryIDB:   eb.ID,
				SizeB:      szB,
				SizeDelta:  szB,
				CRC32B:     eb.CRC32,
				ModTimeB:   eb.ModTime.Unix(),
				MethodB:    eb.Method,
				ModeB:      eb.Mode.String(),
				LinkB:      eb.LinkTarget,
				EncryptedB: eb.Flags&vfs.EntryFlagEncrypted != 0,
			})

		case okA && !okB:
			szA := max(ea.UncompressedSize, 0)
			if !ea.IsDir() {
				report.TotalBytesA += szA
				report.NetSizeDelta -= szA
			}
			report.Removed++
			report.Entries = append(report.Entries, ArchiveDiffEntry{
				Kind:       DiffRemoved,
				Path:       ea.Path,
				IsDir:      ea.IsDir(),
				Detail:     fmt.Sprintf("-%d B (%s)", szA, ea.Method),
				HasA:       true,
				EntryIDA:   ea.ID,
				SizeA:      szA,
				SizeDelta:  -szA,
				CRC32A:     ea.CRC32,
				ModTimeA:   ea.ModTime.Unix(),
				MethodA:    ea.Method,
				ModeA:      ea.Mode.String(),
				LinkA:      ea.LinkTarget,
				EncryptedA: ea.Flags&vfs.EntryFlagEncrypted != 0,
			})

		default:
			szA := max(ea.UncompressedSize, 0)
			szB := max(eb.UncompressedSize, 0)
			delta := szB - szA
			if !ea.IsDir() {
				report.TotalBytesA += szA
			}
			if !eb.IsDir() {
				report.TotalBytesB += szB
			}
			if !ea.IsDir() || !eb.IsDir() {
				report.NetSizeDelta += delta
			}

			var reasons []string
			if ea.UncompressedSize != eb.UncompressedSize {
				reasons = append(reasons, fmt.Sprintf("size %d->%d", ea.UncompressedSize, eb.UncompressedSize))
			}
			hasMatchingCRC := ea.Flags&vfs.EntryFlagHasCRC32 != 0 && eb.Flags&vfs.EntryFlagHasCRC32 != 0 && ea.CRC32 == eb.CRC32
			if ea.Flags&vfs.EntryFlagHasCRC32 != 0 && eb.Flags&vfs.EntryFlagHasCRC32 != 0 && ea.CRC32 != eb.CRC32 {
				reasons = append(reasons, fmt.Sprintf("crc %08X->%08X", ea.CRC32, eb.CRC32))
			}
			if !ea.IsDir() && !eb.IsDir() && !hasMatchingCRC && !ea.ModTime.IsZero() && !eb.ModTime.IsZero() && ea.ModTime.Unix() != eb.ModTime.Unix() {
				reasons = append(reasons, fmt.Sprintf("mtime %s->%s", ea.ModTime.Format("2006-01-02 15:04:05"), eb.ModTime.Format("2006-01-02 15:04:05")))
			}
			if ea.LinkTarget != eb.LinkTarget {
				reasons = append(reasons, fmt.Sprintf("link %q->%q", ea.LinkTarget, eb.LinkTarget))
			}
			if ea.Mode.Perm() != eb.Mode.Perm() || ea.Mode.Type() != eb.Mode.Type() {
				reasons = append(reasons, fmt.Sprintf("mode %s->%s", ea.Mode.String(), eb.Mode.String()))
			}

			kind := DiffUnchanged
			detail := "unchanged"
			if len(reasons) > 0 {
				kind = DiffModified
				detail = strings.Join(reasons, ", ")
				report.Modified++
			} else {
				report.Unchanged++
			}

			report.Entries = append(report.Entries, ArchiveDiffEntry{
				Kind:       kind,
				Path:       eb.Path,
				IsDir:      eb.IsDir(),
				Detail:     detail,
				HasA:       true,
				HasB:       true,
				EntryIDA:   ea.ID,
				EntryIDB:   eb.ID,
				SizeA:      szA,
				SizeB:      szB,
				SizeDelta:  delta,
				CRC32A:     ea.CRC32,
				CRC32B:     eb.CRC32,
				ModTimeA:   ea.ModTime.Unix(),
				ModTimeB:   eb.ModTime.Unix(),
				MethodA:    ea.Method,
				MethodB:    eb.Method,
				ModeA:      ea.Mode.String(),
				ModeB:      eb.Mode.String(),
				LinkA:      ea.LinkTarget,
				LinkB:      eb.LinkTarget,
				EncryptedA: ea.Flags&vfs.EntryFlagEncrypted != 0,
				EncryptedB: eb.Flags&vfs.EntryFlagEncrypted != 0,
			})
		}
	}

	return report
}

// DiffArchiveFiles opens two archive files on disk and compares them in memory.
func DiffArchiveFiles(ctx context.Context, pathA string, pwdA vfs.PasswordProvider, pathB string, pwdB vfs.PasswordProvider) (ArchiveDiffReport, error) {
	sessA := NewSession()
	defer sessA.Close()
	if err := sessA.OpenRootFile(ctx, pathA, pwdA); err != nil {
		return ArchiveDiffReport{}, fmt.Errorf("open %s: %w", pathA, err)
	}
	sessB := NewSession()
	defer sessB.Close()
	if err := sessB.OpenRootFile(ctx, pathB, pwdB); err != nil {
		return ArchiveDiffReport{}, fmt.Errorf("open %s: %w", pathB, err)
	}
	return DiffSessions(sessA, sessB)
}

// UnifiedDiffLine represents one line in an in-memory unified line diff view.
type UnifiedDiffLine struct {
	Op   byte // ' ', '-', '+', '@'
	OldN int  // 1-based line number in base file (0 when N/A)
	NewN int  // 1-based line number in target file (0 when N/A)
	Text string
}

// ComputeUnifiedLineDiff builds a concise unified line diff with context lines for preview-sized text files.
// Inputs are bounded to maxDiffLines lines per side so GUI inspection remains instantaneous.
func ComputeUnifiedLineDiff(oldText, newText string, contextLines int) []UnifiedDiffLine {
	if contextLines < 0 {
		contextLines = 3
	}
	const maxDiffLines = 600
	oldLines := splitNormalizedLines(oldText)
	newLines := splitNormalizedLines(newText)
	truncated := false
	if len(oldLines) > maxDiffLines {
		oldLines = oldLines[:maxDiffLines]
		truncated = true
	}
	if len(newLines) > maxDiffLines {
		newLines = newLines[:maxDiffLines]
		truncated = true
	}

	m, n := len(oldLines), len(newLines)
	// Strip common prefix and suffix to keep DP matrix tiny even on 600-line files.
	prefix := 0
	for prefix < m && prefix < n && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < (m-prefix) && suffix < (n-prefix) && oldLines[m-1-suffix] == newLines[n-1-suffix] {
		suffix++
	}

	midA := oldLines[prefix : m-suffix]
	midB := newLines[prefix : n-suffix]
	am, bn := len(midA), len(midB)

	var raw []UnifiedDiffLine
	for i := 0; i < prefix; i++ {
		raw = append(raw, UnifiedDiffLine{Op: ' ', OldN: i + 1, NewN: i + 1, Text: oldLines[i]})
	}

	if am > 0 || bn > 0 {
		// LCS table over middle slices.
		dp := make([][]int, am+1)
		for i := range dp {
			dp[i] = make([]int, bn+1)
		}
		for i := am - 1; i >= 0; i-- {
			for j := bn - 1; j >= 0; j-- {
				if midA[i] == midB[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}

		i, j := 0, 0
		for i < am && j < bn {
			if midA[i] == midB[j] {
				raw = append(raw, UnifiedDiffLine{
					Op:   ' ',
					OldN: prefix + i + 1,
					NewN: prefix + j + 1,
					Text: midA[i],
				})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				raw = append(raw, UnifiedDiffLine{
					Op:   '-',
					OldN: prefix + i + 1,
					Text: midA[i],
				})
				i++
			} else {
				raw = append(raw, UnifiedDiffLine{
					Op:   '+',
					NewN: prefix + j + 1,
					Text: midB[j],
				})
				j++
			}
		}
		for i < am {
			raw = append(raw, UnifiedDiffLine{Op: '-', OldN: prefix + i + 1, Text: midA[i]})
			i++
		}
		for j < bn {
			raw = append(raw, UnifiedDiffLine{Op: '+', NewN: prefix + j + 1, Text: midB[j]})
			j++
		}
	}

	for s := 0; s < suffix; s++ {
		raw = append(raw, UnifiedDiffLine{
			Op:   ' ',
			OldN: m - suffix + s + 1,
			NewN: n - suffix + s + 1,
			Text: oldLines[m-suffix+s],
		})
	}

	// Keep only changed hunks with +/- contextLines.
	keep := make([]bool, len(raw))
	anyChange := false
	for idx, ln := range raw {
		if ln.Op == '+' || ln.Op == '-' {
			anyChange = true
			lo := max(idx-contextLines, 0)
			hi := min(idx+contextLines, len(raw)-1)
			for k := lo; k <= hi; k++ {
				keep[k] = true
			}
		}
	}
	if !anyChange {
		if truncated {
			return []UnifiedDiffLine{{
				Op:   '@',
				Text: fmt.Sprintf("... first %d lines match; files exceed diff preview cap (%d lines) ...", maxDiffLines, maxDiffLines),
			}}
		}
		return nil
	}

	var out []UnifiedDiffLine
	inHunk := false
	for idx, ln := range raw {
		if !keep[idx] {
			inHunk = false
			continue
		}
		if !inHunk {
			out = append(out, UnifiedDiffLine{
				Op:   '@',
				Text: fmt.Sprintf("@@ -%d +%d @@", max(ln.OldN, 1), max(ln.NewN, 1)),
			})
			inHunk = true
		}
		out = append(out, ln)
	}
	if truncated {
		out = append(out, UnifiedDiffLine{
			Op:   '@',
			Text: fmt.Sprintf("... diff preview capped at first %d lines per file ...", maxDiffLines),
		})
	}
	return out
}

func splitNormalizedLines(text string) []string {
	if text == "" {
		return nil
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	return strings.Split(norm, "\n")
}
