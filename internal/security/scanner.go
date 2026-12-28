// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"

	"github.com/scriptk1d/void/pkg/vfs"
)

// RiskLevel summarizes the pre-flight security posture of an archive.
type RiskLevel string

const (
	RiskClean   RiskLevel = "CLEAN"
	RiskWarning RiskLevel = "WARNING"
	RiskBlocked RiskLevel = "HIGH_RISK"
)

// ThreatIssue describes one static pre-flight finding on an archive entry.
type ThreatIssue struct {
	EntryID  vfs.EntryID
	Path     string
	Kind     string
	Severity RiskLevel
	Detail   string
}

// AuditReport aggregates pre-flight security findings across all entries in an archive.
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
	Issues            []ThreatIssue
}

// ScanEntries performs zero-I/O static threat inspection across indexed archive metadata.
func ScanEntries(entries []vfs.Entry, maxRatio float64) AuditReport {
	if maxRatio <= 0 {
		maxRatio = 200.0
	}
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
		if err != nil {
			e.Flags |= vfs.EntryFlagThreatFlagged
			rep.TraversalCount++
			rep.Level = RiskBlocked
			rep.Issues = append(rep.Issues, ThreatIssue{
				EntryID:  e.ID,
				Path:     rawStr,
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
					Kind:     "Link Escape",
					Severity: RiskBlocked,
					Detail:   fmt.Sprintf("target %q escapes root", e.LinkTarget),
				})
			}
		}

		if e.Mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
			rep.SetuidModeCount++
			if rep.Level == RiskClean {
				rep.Level = RiskWarning
			}
			rep.Issues = append(rep.Issues, ThreatIssue{
				EntryID:  e.ID,
				Path:     e.Path,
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
				if rep.Level != RiskBlocked {
					rep.Level = RiskWarning
				}
				rep.Issues = append(rep.Issues, ThreatIssue{
					EntryID:  e.ID,
					Path:     e.Path,
					Kind:     "High Expansion Ratio",
					Severity: RiskWarning,
					Detail:   fmt.Sprintf("declared ratio %.1fx exceeds %.0fx threshold", ratio, maxRatio),
				})
			}
		}
	}
	return rep
}

// HashAuditRow holds computed stream checksums for an audited archive member.
type HashAuditRow struct {
	EntryID   vfs.EntryID
	Path      string
	Bytes     int64
	HeaderCRC string
	ActualCRC string
	SHA256    string
	Status    string
}

// AuditHashes streams target entries in memory (zero disk writes) to verify CRC-32 and compute SHA-256 digests.
func AuditHashes(ctx context.Context, r vfs.ArchiveReader, targets []vfs.EntryID, maxEntries int) ([]HashAuditRow, error) {
	entries := r.Entries()
	if len(targets) == 0 {
		for i := range entries {
			if entries[i].Mode.IsRegular() {
				targets = append(targets, entries[i].ID)
				if maxEntries > 0 && len(targets) >= maxEntries {
					break
				}
			}
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}

	sink := &hashAuditSink{}
	if err := r.ExtractBatch(ctx, targets, sink); err != nil {
		return sink.rows, err
	}
	return sink.rows, nil
}

type hashAuditSink struct {
	rows []HashAuditRow
}

func (s *hashAuditSink) ThreadSafe() bool { return false }

func (s *hashAuditSink) ConsumeEntry(_ context.Context, entry *vfs.Entry, r io.Reader) error {
	if r == nil || !entry.Mode.IsRegular() {
		return nil
	}
	crcH := crc32.NewIEEE()
	shaH := sha256.New()
	buf := vfs.GetSmallBuf()
	defer vfs.PutSmallBuf(buf)

	n, err := io.CopyBuffer(io.MultiWriter(crcH, shaH), r, buf)
	if err != nil {
		return err
	}
	actualCRC := crcH.Sum32()
	status := "OK"
	hdrCRC := "-"
	if entry.Flags&vfs.EntryFlagHasCRC32 != 0 && entry.CRC32 != 0 {
		hdrCRC = fmt.Sprintf("%08X", entry.CRC32)
		if actualCRC != entry.CRC32 {
			status = "CRC_MISMATCH"
		}
	}
	s.rows = append(s.rows, HashAuditRow{
		EntryID:   entry.ID,
		Path:      entry.Path,
		Bytes:     n,
		HeaderCRC: hdrCRC,
		ActualCRC: fmt.Sprintf("%08X", actualCRC),
		SHA256:    hex.EncodeToString(shaH.Sum(nil)),
		Status:    status,
	})
	return nil
}
