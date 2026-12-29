// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/scriptk1d/packvector/pkg/simd"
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

// HashAuditRow holds computed stream checksums, entropy, and matched YAML rule IDs for an audited entry.
type HashAuditRow struct {
	EntryID     vfs.EntryID
	Path        string
	Bytes       int64
	HeaderCRC   string
	ActualCRC   string
	SHA256      string
	Entropy     float64
	MatchedRule string
	Status      string
}

// StreamAuditResult bundles single-pass CRC32/SHA256 digests and deep YAML payload malware hits.
type StreamAuditResult struct {
	Rows   []HashAuditRow
	Issues []ThreatIssue
}

// AuditHashes streams target entries in memory (zero disk writes) across multi-core workers
// to verify CRC-32 and compute SHA-256 digests.
func AuditHashes(ctx context.Context, r vfs.ArchiveReader, targets []vfs.EntryID, maxEntries int) ([]HashAuditRow, error) {
	res, err := AuditStreamWithRules(ctx, r, DefaultRuleEngine(), targets, maxEntries, nil)
	return res.Rows, err
}

// AuditStreamWithRules performs a single-pass multi-core in-memory audit computing CRC-32, SHA-256,
// Shannon entropy, and matching all enabled YAML payload malware rules without writing to disk.
func AuditStreamWithRules(
	ctx context.Context,
	r vfs.ArchiveReader,
	eng *RuleEngine,
	targets []vfs.EntryID,
	maxEntries int,
	onProgress func(done, total int),
) (StreamAuditResult, error) {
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
		return StreamAuditResult{}, nil
	}

	var rules []CompiledRule
	var maxRuleBytes int64
	if eng != nil {
		rules = eng.RulesSnapshot()
		for i := range rules {
			if rules[i].Enabled && rules[i].NeedsPayload() {
				capB := rules[i].MaxScanBytes
				if capB <= 0 {
					capB = defaultMaxContentScanBytes
				}
				if capB > maxRuleBytes {
					maxRuleBytes = capB
				}
			}
		}
	}

	sink := &parallelAuditSink{
		rules:         rules,
		maxSampleCap:  maxRuleBytes,
		maxTotalBytes: 64 << 30,
		maxBombRatio:  200.0,
		totalTargets:  len(targets),
		onProgress:    onProgress,
	}

	workers := max(runtime.GOMAXPROCS(0), 1)
	var runErr error

	switch r.Caps().Topology {
	case vfs.TopologyRandomAccess:
		runErr = auditRandomAccessParallel(ctx, r, entries, targets, sink, workers)
	case vfs.TopologySolidStream:
		runErr = auditSolidParallel(ctx, r, entries, targets, sink, workers)
	default:
		runErr = r.ExtractBatch(ctx, targets, sink)
	}

	slices.SortFunc(sink.rows, func(a, b HashAuditRow) int {
		return cmp.Compare(a.EntryID, b.EntryID)
	})
	slices.SortFunc(sink.issues, func(a, b ThreatIssue) int {
		return cmp.Compare(a.EntryID, b.EntryID)
	})

	return StreamAuditResult{
		Rows:   sink.rows,
		Issues: sink.issues,
	}, runErr
}

func auditRandomAccessParallel(
	ctx context.Context,
	r vfs.ArchiveReader,
	all []vfs.Entry,
	targets []vfs.EntryID,
	sink *parallelAuditSink,
	workers int,
) error {
	ordered := make([]*vfs.Entry, 0, len(targets))
	for _, id := range targets {
		if int(id) < len(all) && all[id].Mode.IsRegular() {
			ordered = append(ordered, &all[id])
		}
	}
	if len(ordered) == 0 {
		return nil
	}
	slices.SortFunc(ordered, func(a, b *vfs.Entry) int {
		if a.PhysicalOffset != b.PhysicalOffset {
			return cmp.Compare(a.PhysicalOffset, b.PhysicalOffset)
		}
		return cmp.Compare(a.ID, b.ID)
	})

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	var nextIdx atomic.Int64
	workerCount := min(workers, len(ordered))
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer wg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(ordered) {
					return
				}
				e := ordered[idx]
				rc, err := r.OpenEntry(runCtx, e.ID)
				if err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel(err)
					})
					return
				}
				cErr := sink.ConsumeEntry(runCtx, e, rc)
				_ = rc.Close()
				if cErr != nil {
					errOnce.Do(func() {
						firstErr = cErr
						cancel(cErr)
					})
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func auditSolidParallel(
	ctx context.Context,
	r vfs.ArchiveReader,
	all []vfs.Entry,
	targets []vfs.EntryID,
	sink *parallelAuditSink,
	workers int,
) error {
	groups := make(map[int32][]vfs.EntryID)
	for _, id := range targets {
		if int(id) < len(all) {
			sid := all[id].StreamID
			groups[sid] = append(groups[sid], id)
		}
	}
	if len(groups) <= 1 {
		return r.ExtractBatch(ctx, targets, sink)
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	ch := make(chan []vfs.EntryID, len(groups))
	for _, g := range groups {
		slices.Sort(g)
		ch <- g
	}
	close(ch)

	workerCount := min(workers, len(groups))
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer wg.Done()
			for ids := range ch {
				if runCtx.Err() != nil {
					return
				}
				if err := r.ExtractBatch(runCtx, ids, sink); err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel(err)
					})
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

type parallelAuditSink struct {
	rules         []CompiledRule
	maxSampleCap  int64
	maxTotalBytes int64
	maxBombRatio  float64
	totalTargets  int
	doneCount     atomic.Int64
	totalReadAll  atomic.Int64
	onProgress    func(done, total int)

	mu     sync.Mutex
	rows   []HashAuditRow
	issues []ThreatIssue
}

func (s *parallelAuditSink) ThreadSafe() bool { return true }

const auditOverlapWindow = 2048

func (s *parallelAuditSink) ConsumeEntry(ctx context.Context, entry *vfs.Entry, r io.Reader) error {
	if r == nil || !entry.Mode.IsRegular() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	crcH := crc32.NewIEEE()
	shaH := sha256.New()
	var hist [256]uint64

	useLarge := entry.UncompressedSize >= 256<<10 || entry.UncompressedSize < 0
	var buf []byte
	if useLarge {
		buf = vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(buf)
	} else {
		buf = vfs.GetSmallBuf()
		defer vfs.PutSmallBuf(buf)
	}

	const headCap = 64 << 10
	headLen := int(headCap)
	if entry.UncompressedSize > 0 && entry.UncompressedSize < headCap {
		headLen = int(entry.UncompressedSize)
	}
	headSample := make([]byte, 0, headLen)

	streamScanner := newStreamPayloadScanner(s.rules, entry)
	var (
		tailBuf     []byte
		scanScratch []byte
		wideScratch []byte
		chunkIdx    int
	)
	if streamScanner != nil {
		tailBuf = make([]byte, 0, auditOverlapWindow)
		scanScratch = make([]byte, 0, len(buf)+auditOverlapWindow)
	}

	compFloor := entry.CompressedSize
	if compFloor <= 0 && entry.UncompressedSize > 0 {
		compFloor = max(entry.UncompressedSize, 1)
	}

	var (
		totalRead   int64
		peakEnt     float64
		bombAborted bool
		bombDetail  string
	)
	for {
		n, rErr := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = crcH.Write(chunk)
			_, _ = shaH.Write(chunk)
			simd.ByteHistogram256(chunk, &hist)
			totalRead += int64(n)
			globalTotal := s.totalReadAll.Add(int64(n))

			if int64(len(headSample)) < headCap {
				rem := int(min(headCap-int64(len(headSample)), int64(n)))
				headSample = append(headSample, chunk[:rem]...)
			}

			if s.maxTotalBytes > 0 && globalTotal > s.maxTotalBytes {
				bombAborted = true
				bombDetail = fmt.Sprintf("audit stream exceeded total %d byte quota", s.maxTotalBytes)
				break
			}
			if totalRead > bombGraceBytes && compFloor > 0 && s.maxBombRatio > 0 {
				if ratio := float64(totalRead) / float64(compFloor); ratio > s.maxBombRatio {
					bombAborted = true
					bombDetail = fmt.Sprintf("audit stream expansion %.1fx exceeds %.0fx threshold", ratio, s.maxBombRatio)
					break
				}
			}

			if len(chunk) >= 4096 {
				if winEnt := simd.PeakWindowEntropy(chunk, 4096); winEnt > peakEnt {
					peakEnt = winEnt
				}
			}

			if streamScanner != nil {
				var scanView []byte
				if len(tailBuf) > 0 {
					scanScratch = append(scanScratch[:0], tailBuf...)
					scanScratch = append(scanScratch, chunk...)
					scanView = scanScratch
				} else {
					scanView = chunk
				}
				wideScratch = extractUTF16LEASCII(scanView, wideScratch)
				streamScanner.Feed(scanView, wideScratch, chunkIdx == 0)
				tailKeep := min(len(scanView), auditOverlapWindow)
				tailBuf = append(tailBuf[:0], scanView[len(scanView)-tailKeep:]...)
			}
			chunkIdx++
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return rErr
		}
	}

	actualCRC := crcH.Sum32()
	status := "OK"
	hdrCRC := "-"
	if entry.Flags&vfs.EntryFlagHasCRC32 != 0 {
		hdrCRC = fmt.Sprintf("%08X", entry.CRC32)
		if actualCRC != entry.CRC32 {
			status = "CRC_MISMATCH"
		}
	}

	fullEnt := shannonEntropyFromHist(&hist, totalRead)
	if peakEnt == 0 {
		peakEnt = fullEnt
	}
	effectiveEnt := max(fullEnt, peakEnt)

	var hits []ThreatIssue
	if bombAborted {
		status = "BOMB_BLOCKED"
		hits = append(hits, ThreatIssue{
			EntryID:  entry.ID,
			Path:     entry.Path,
			RuleID:   "PV-CORE-AUDIT-BOMB",
			Category: "archive-safety",
			Kind:     "Stream Expansion Bomb",
			Severity: RiskBlocked,
			Detail:   bombDetail,
		})
	} else if streamScanner != nil {
		hits = append(hits, streamScanner.Finalize(entry, effectiveEnt)...)
	}
	if spoof, ok := DetectExtensionSpoofing(entry, headSample); ok {
		hits = append(hits, spoof)
	}

	matchedLabel := "-"
	if len(hits) > 0 {
		matchedLabel = hits[0].RuleID
		if len(hits) > 1 {
			matchedLabel = fmt.Sprintf("%s (+%d)", hits[0].RuleID, len(hits)-1)
		}
		if status == "OK" {
			status = "RULE_HIT"
		}
	}

	row := HashAuditRow{
		EntryID:     entry.ID,
		Path:        entry.Path,
		Bytes:       totalRead,
		HeaderCRC:   hdrCRC,
		ActualCRC:   fmt.Sprintf("%08X", actualCRC),
		SHA256:      hex.EncodeToString(shaH.Sum(nil)),
		Entropy:     fullEnt,
		MatchedRule: matchedLabel,
		Status:      status,
	}

	s.mu.Lock()
	s.rows = append(s.rows, row)
	if len(hits) > 0 {
		s.issues = append(s.issues, hits...)
	}
	s.mu.Unlock()

	done := int(s.doneCount.Add(1))
	if s.onProgress != nil {
		s.onProgress(done, s.totalTargets)
	}
	return nil
}

var benignNonExecExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
	".txt": true, ".rtf": true, ".csv": true, ".md": true, ".json": true, ".xml": true, ".html": true, ".htm": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".bmp": true, ".ico": true, ".svg": true,
	".mp3": true, ".mp4": true, ".wav": true, ".avi": true, ".mkv": true, ".mov": true, ".flac": true, ".ogg": true,
}

var strictNonScriptExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".bmp": true, ".ico": true,
	".mp3": true, ".mp4": true, ".wav": true, ".avi": true, ".mkv": true, ".mov": true, ".flac": true, ".ogg": true,
}

// DetectExtensionSpoofing inspects leading payload magic bytes against the entry's declared
// filename extension to catch disguised PE/ELF/Mach-O executables and shebang scripts masquerading
// as benign documents or media files.
func DetectExtensionSpoofing(entry *vfs.Entry, sample []byte) (ThreatIssue, bool) {
	if entry == nil || len(sample) < 4 {
		return ThreatIssue{}, false
	}
	ext := strings.ToLower(path.Ext(entry.Path))
	if !benignNonExecExts[ext] {
		return ThreatIssue{}, false
	}

	// 1. Windows PE executable ("MZ" + PE signature at e_lfanew, or classic DOS stub)
	if len(sample) >= 64 && sample[0] == 'M' && sample[1] == 'Z' {
		peOff := int(binary.LittleEndian.Uint32(sample[60:64]))
		hasPESig := peOff >= 64 && peOff+4 <= len(sample) && bytes.Equal(sample[peOff:peOff+4], []byte("PE\x00\x00"))
		hasDOSStub := bytes.Contains(sample[:min(len(sample), 512)], []byte("This program cannot be run"))
		if hasPESig || hasDOSStub {
			return ThreatIssue{
				EntryID:  entry.ID,
				Path:     entry.Path,
				RuleID:   "PV-CORE-SPOOF-PE",
				Category: "extension-spoofing",
				Kind:     "Disguised Windows PE Executable",
				Severity: RiskBlocked,
				Detail:   fmt.Sprintf("file claims %s extension but payload begins with Windows PE executable header", ext),
			}, true
		}
	}

	// 2. Linux/Unix ELF binary ("\x7fELF")
	if bytes.HasPrefix(sample, []byte{0x7f, 'E', 'L', 'F'}) {
		return ThreatIssue{
			EntryID:  entry.ID,
			Path:     entry.Path,
			RuleID:   "PV-CORE-SPOOF-ELF",
			Category: "extension-spoofing",
			Kind:     "Disguised ELF Executable",
			Severity: RiskBlocked,
			Detail:   fmt.Sprintf("file claims %s extension but payload begins with ELF binary header", ext),
		}, true
	}

	// 3. macOS Mach-O / Universal Mach-O binary
	magicBE := binary.BigEndian.Uint32(sample[0:4])
	isMachO := magicBE == 0xfeedface || magicBE == 0xcefaedfe || magicBE == 0xfeedfacf || magicBE == 0xcffaedfe
	if !isMachO && magicBE == 0xcafebabe && len(sample) >= 8 {
		nfat := binary.BigEndian.Uint32(sample[4:8])
		// Universal Mach-O has small nfat_arch (1..16), distinguishing it from Java classfiles (minor/major >= 45).
		if nfat >= 1 && nfat <= 16 {
			isMachO = true
		}
	}
	if isMachO {
		return ThreatIssue{
			EntryID:  entry.ID,
			Path:     entry.Path,
			RuleID:   "PV-CORE-SPOOF-MACHO",
			Category: "extension-spoofing",
			Kind:     "Disguised Mach-O Executable",
			Severity: RiskBlocked,
			Detail:   fmt.Sprintf("file claims %s extension but payload begins with macOS Mach-O executable header", ext),
		}, true
	}

	// 4. Executable shell/interpreter script ("#!/") masquerading as document/media
	if strictNonScriptExts[ext] && bytes.HasPrefix(sample, []byte("#!/")) {
		return ThreatIssue{
			EntryID:  entry.ID,
			Path:     entry.Path,
			RuleID:   "PV-CORE-SPOOF-SCRIPT",
			Category: "extension-spoofing",
			Kind:     "Disguised Executable Script",
			Severity: RiskWarning,
			Detail:   fmt.Sprintf("file claims %s extension but payload begins with Unix shebang (#!/)", ext),
		}, true
	}

	return ThreatIssue{}, false
}
