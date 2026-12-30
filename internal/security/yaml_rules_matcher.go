// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"path"
	"regexp"
	"strings"

	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// MatchMetadata evaluates all enabled metadata-only YAML rules against an archive entry without I/O.
func (e *RuleEngine) MatchMetadata(entry *vfs.Entry) []ThreatIssue {
	if e == nil || entry == nil || entry.IsDir() {
		return nil
	}
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()
	return matchMetadataRulesSlice(rules, entry)
}

func matchMetadataRulesSlice(rules []CompiledRule, entry *vfs.Entry) []ThreatIssue {
	if entry == nil || entry.IsDir() {
		return nil
	}
	cleanP := strings.ReplaceAll(entry.Path, "\\", "/")
	lowerP := strings.ToLower(cleanP)
	ext := strings.ToLower(path.Ext(cleanP))

	var issues []ThreatIssue
	for i := range rules {
		r := &rules[i]
		if !r.Enabled || !r.HasMetadataOnly() {
			continue
		}
		if isExcludedByMeta(r, lowerP, ext) {
			continue
		}
		matched, reason := evalMetadataMatchers(r, cleanP, lowerP, ext)
		if matched {
			issues = append(issues, ThreatIssue{
				EntryID:  entry.ID,
				Path:     entry.Path,
				RuleID:   r.ID,
				Kind:     r.Name,
				Category: r.Category,
				Severity: r.Severity,
				Detail:   reason,
			})
		}
	}
	return issues
}

// MatchPayload evaluates all enabled payload-inspecting YAML rules against an in-memory entry sample.
func (e *RuleEngine) MatchPayload(entry *vfs.Entry, sample []byte, entropy float64) []ThreatIssue {
	if e == nil || entry == nil || entry.IsDir() || len(sample) == 0 {
		return nil
	}
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()
	return matchPayloadRulesSlice(rules, entry, sample, entropy)
}

func isWideASCII(b byte) bool {
	return (b >= 0x20 && b <= 0x7e) || b == '\t' || b == '\r' || b == '\n'
}

// extractUTF16LEASCII scans src for NUL-interleaved UTF-16LE printable ASCII runs (length >= 4)
// at any byte alignment and appends them separated by newlines into dst[:0].
func extractUTF16LEASCII(src, dst []byte) []byte {
	dst = dst[:0]
	n := len(src)
	if n < 8 || !simd.HasZeroByte(src) {
		return dst
	}
	i := 0
	for i+1 < n {
		if isWideASCII(src[i]) && src[i+1] == 0 {
			j := i
			for j+1 < n && isWideASCII(src[j]) && src[j+1] == 0 {
				j += 2
			}
			runChars := (j - i) >> 1
			if runChars >= 4 {
				if len(dst) > 0 {
					dst = append(dst, '\n')
				}
				for k := i; k < j; k += 2 {
					dst = append(dst, src[k])
				}
				i = j
				continue
			}
			i = j
		} else {
			i++
		}
	}
	return dst
}

func shannonEntropyFromHist(counts *[256]uint64, n int64) float64 {
	if n <= 0 {
		return 0
	}
	invN := 1.0 / float64(n)
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * invN
		ent -= p * math.Log2(p)
	}
	return ent
}

func matchWordInBufs(buf, wideBuf, needle []byte, caseInsensitive bool) bool {
	if caseInsensitive {
		if simd.ContainsFoldASCII(buf, needle) {
			return true
		}
		return len(wideBuf) > 0 && simd.ContainsFoldASCII(wideBuf, needle)
	}
	if bytes.Contains(buf, needle) {
		return true
	}
	return len(wideBuf) > 0 && bytes.Contains(wideBuf, needle)
}

func matchRegexInBufs(buf, wideBuf []byte, re *regexp.Regexp) (string, bool) {
	if loc := re.FindIndex(buf); loc != nil {
		return string(buf[loc[0]:min(loc[1], loc[0]+44)]), true
	}
	if len(wideBuf) > 0 {
		if loc := re.FindIndex(wideBuf); loc != nil {
			return string(wideBuf[loc[0]:min(loc[1], loc[0]+44)]), true
		}
	}
	return "", false
}

func matchPayloadRulesSlice(rules []CompiledRule, entry *vfs.Entry, sample []byte, entropy float64) []ThreatIssue {
	if entry == nil || entry.IsDir() || len(sample) == 0 {
		return nil
	}
	cleanP := strings.ReplaceAll(entry.Path, "\\", "/")
	lowerP := strings.ToLower(cleanP)
	ext := strings.ToLower(path.Ext(cleanP))

	var (
		issues      []ThreatIssue
		wideChecked bool
		wideSample  []byte
	)
	for i := range rules {
		r := &rules[i]
		if !r.Enabled || !r.NeedsPayload() {
			continue
		}
		if isExcludedByMeta(r, lowerP, ext) {
			continue
		}
		if len(r.TargetExtensions) > 0 && !matchesAnyExtSuffix(lowerP, ext, r.TargetExtensions) {
			continue
		}
		if len(r.Extensions) > 0 && !matchesAnyExtSuffix(lowerP, ext, r.Extensions) {
			continue
		}
		// If rule also specifies path filters, require them as pre-conditions.
		if len(r.PathContains) > 0 || len(r.PathPrefix) > 0 || len(r.PathSuffix) > 0 || len(r.PathRegex) > 0 {
			if ok, _ := evalMetadataMatchers(r, cleanP, lowerP, ext); !ok {
				continue
			}
		}

		buf := sample
		if r.MaxScanBytes > 0 && int64(len(buf)) > r.MaxScanBytes {
			buf = buf[:r.MaxScanBytes]
		}
		var wideBuf []byte
		if len(r.Words) > 0 || len(r.ContentRegex) > 0 {
			if len(buf) == len(sample) {
				if !wideChecked {
					wideSample = extractUTF16LEASCII(sample, nil)
					wideChecked = true
				}
				wideBuf = wideSample
			} else {
				wideBuf = extractUTF16LEASCII(buf, nil)
			}
		}

		var reasons []string
		checks := 0
		hits := 0

		if len(r.HexMagics) > 0 {
			checks++
			magicHit := false
			var hitHex string
			for _, hm := range r.HexMagics {
				if len(hm) > 0 && bytes.HasPrefix(buf, hm) {
					magicHit = true
					hitHex = strings.ToUpper(hex.EncodeToString(hm))
					break
				}
			}
			if magicHit {
				hits++
				reasons = append(reasons, fmt.Sprintf("header magic 0x%s inside %s", hitHex, ext))
			}
		}

		if len(r.Words) > 0 {
			checks++
			wordMatches := 0
			var firstWord string
			for _, w := range r.Words {
				if len(w) == 0 {
					continue
				}
				if matchWordInBufs(buf, wideBuf, w, r.CaseInsensitive) {
					wordMatches++
					if firstWord == "" {
						firstWord = string(w)
					}
					if !r.WordsAll {
						break
					}
				}
			}
			ok := (!r.WordsAll && wordMatches > 0) || (r.WordsAll && wordMatches == len(r.Words))
			if ok {
				hits++
				reasons = append(reasons, fmt.Sprintf("matched signature %q", truncateReason(firstWord, 44)))
			}
		}

		if len(r.ContentRegex) > 0 {
			checks++
			reHit := false
			for _, re := range r.ContentRegex {
				if snippet, ok := matchRegexInBufs(buf, wideBuf, re); ok {
					reHit = true
					reasons = append(reasons, fmt.Sprintf("matched pattern %q", snippet))
					break
				}
			}
			if reHit {
				hits++
			}
		}

		if r.MinEntropy > 0 {
			checks++
			if entropy >= r.MinEntropy {
				hits++
				reasons = append(reasons, fmt.Sprintf("high payload entropy %.2f >= %.2f", entropy, r.MinEntropy))
			}
		}

		if checks == 0 {
			continue
		}
		triggered := (!r.RequireAll && hits > 0) || (r.RequireAll && hits == checks)
		if triggered {
			issues = append(issues, ThreatIssue{
				EntryID:  entry.ID,
				Path:     entry.Path,
				RuleID:   r.ID,
				Kind:     r.Name,
				Category: r.Category,
				Severity: r.Severity,
				Detail:   fmt.Sprintf("[%s] %s", r.ID, strings.Join(reasons, "; ")),
			})
		}
	}
	return issues
}

type streamRuleState struct {
	rule        *CompiledRule
	magicHit    bool
	magicReason string
	wordHits    []bool
	wordCount   int
	firstWord   string
	wordsDone   bool
	regexHit    bool
	regexReason string
}

// streamPayloadScanner evaluates payload-inspecting YAML rules incrementally across
// arbitrarily large entry streams using overlapping chunk windows and UTF-16LE wide extraction.
type streamPayloadScanner struct {
	ext    string
	states []streamRuleState
}

func newStreamPayloadScanner(rules []CompiledRule, entry *vfs.Entry) *streamPayloadScanner {
	if entry == nil || entry.IsDir() || len(rules) == 0 {
		return nil
	}
	cleanP := strings.ReplaceAll(entry.Path, "\\", "/")
	lowerP := strings.ToLower(cleanP)
	ext := strings.ToLower(path.Ext(cleanP))

	var states []streamRuleState
	for i := range rules {
		r := &rules[i]
		if !r.Enabled || !r.NeedsPayload() {
			continue
		}
		if isExcludedByMeta(r, lowerP, ext) {
			continue
		}
		if len(r.TargetExtensions) > 0 && !matchesAnyExtSuffix(lowerP, ext, r.TargetExtensions) {
			continue
		}
		if len(r.Extensions) > 0 && !matchesAnyExtSuffix(lowerP, ext, r.Extensions) {
			continue
		}
		if len(r.PathContains) > 0 || len(r.PathPrefix) > 0 || len(r.PathSuffix) > 0 || len(r.PathRegex) > 0 {
			if ok, _ := evalMetadataMatchers(r, cleanP, lowerP, ext); !ok {
				continue
			}
		}
		st := streamRuleState{rule: r}
		if len(r.Words) > 0 && r.WordsAll {
			st.wordHits = make([]bool, len(r.Words))
		}
		states = append(states, st)
	}
	if len(states) == 0 {
		return nil
	}
	return &streamPayloadScanner{ext: ext, states: states}
}

func (s *streamPayloadScanner) Feed(scanBuf, wideBuf []byte, isFirstChunk bool) {
	if s == nil || len(scanBuf) == 0 {
		return
	}
	for i := range s.states {
		st := &s.states[i]
		r := st.rule

		if isFirstChunk && len(r.HexMagics) > 0 {
			for _, hm := range r.HexMagics {
				if len(hm) > 0 && bytes.HasPrefix(scanBuf, hm) {
					st.magicHit = true
					st.magicReason = fmt.Sprintf("header magic 0x%s inside %s", strings.ToUpper(hex.EncodeToString(hm)), s.ext)
					break
				}
			}
		}

		if len(r.Words) > 0 && !st.wordsDone {
			for wi, w := range r.Words {
				if len(w) == 0 {
					continue
				}
				if r.WordsAll && st.wordHits[wi] {
					continue
				}
				if matchWordInBufs(scanBuf, wideBuf, w, r.CaseInsensitive) {
					if st.firstWord == "" {
						st.firstWord = string(w)
					}
					if r.WordsAll {
						st.wordHits[wi] = true
						st.wordCount++
						if st.wordCount == len(r.Words) {
							st.wordsDone = true
							break
						}
					} else {
						st.wordCount = 1
						st.wordsDone = true
						break
					}
				}
			}
		}

		if len(r.ContentRegex) > 0 && !st.regexHit {
			for _, re := range r.ContentRegex {
				if snippet, ok := matchRegexInBufs(scanBuf, wideBuf, re); ok {
					st.regexHit = true
					st.regexReason = fmt.Sprintf("matched pattern %q", snippet)
					break
				}
			}
		}
	}
}

func (s *streamPayloadScanner) Finalize(entry *vfs.Entry, effectiveEntropy float64) []ThreatIssue {
	if s == nil || entry == nil {
		return nil
	}
	var issues []ThreatIssue
	for i := range s.states {
		st := &s.states[i]
		r := st.rule

		var reasons []string
		checks := 0
		hits := 0

		if len(r.HexMagics) > 0 {
			checks++
			if st.magicHit {
				hits++
				reasons = append(reasons, st.magicReason)
			}
		}
		if len(r.Words) > 0 {
			checks++
			ok := (!r.WordsAll && st.wordCount > 0) || (r.WordsAll && st.wordCount == len(r.Words))
			if ok {
				hits++
				reasons = append(reasons, fmt.Sprintf("matched signature %q", truncateReason(st.firstWord, 44)))
			}
		}
		if len(r.ContentRegex) > 0 {
			checks++
			if st.regexHit {
				hits++
				reasons = append(reasons, st.regexReason)
			}
		}
		if r.MinEntropy > 0 {
			checks++
			if effectiveEntropy >= r.MinEntropy {
				hits++
				reasons = append(reasons, fmt.Sprintf("high payload entropy %.2f >= %.2f", effectiveEntropy, r.MinEntropy))
			}
		}
		if checks == 0 {
			continue
		}
		triggered := (!r.RequireAll && hits > 0) || (r.RequireAll && hits == checks)
		if triggered {
			issues = append(issues, ThreatIssue{
				EntryID:  entry.ID,
				Path:     entry.Path,
				RuleID:   r.ID,
				Kind:     r.Name,
				Category: r.Category,
				Severity: r.Severity,
				Detail:   fmt.Sprintf("[%s] %s", r.ID, strings.Join(reasons, "; ")),
			})
		}
	}
	return issues
}

func matchesAnyExtSuffix(lowerP, ext string, list []string) bool {
	for _, item := range list {
		if item == ext || strings.HasSuffix(lowerP, item) {
			return true
		}
	}
	return false
}

func isExcludedByMeta(r *CompiledRule, lowerP, ext string) bool {
	if len(r.ExcludeExtensions) > 0 && matchesAnyExtSuffix(lowerP, ext, r.ExcludeExtensions) {
		return true
	}
	for _, sub := range r.ExcludePathSubstr {
		if sub != "" && strings.Contains(lowerP, sub) {
			return true
		}
	}
	return false
}

func evalMetadataMatchers(r *CompiledRule, cleanP, lowerP, ext string) (bool, string) {
	var (
		checks  int
		hits    int
		reasons []string
	)
	record := func(ok bool, reason string) (bool, bool) {
		checks++
		if ok {
			hits++
			reasons = append(reasons, reason)
			if !r.RequireAll {
				return true, true
			}
		} else if r.RequireAll {
			return false, true
		}
		return false, false
	}

	if len(r.Extensions) > 0 {
		ok := matchesAnyExtSuffix(lowerP, ext, r.Extensions)
		if matched, done := record(ok, fmt.Sprintf("[%s] matched high-risk extension %s", r.ID, path.Base(cleanP))); done {
			if matched {
				return true, reasons[0]
			}
			return false, ""
		}
	}
	if len(r.PathSuffix) > 0 {
		var matchedSuf string
		for _, suf := range r.PathSuffix {
			if suf != "" && strings.HasSuffix(lowerP, suf) {
				matchedSuf = suf
				break
			}
		}
		if matched, done := record(matchedSuf != "", fmt.Sprintf("[%s] path ends with %q", r.ID, matchedSuf)); done {
			if matched {
				return true, reasons[0]
			}
			return false, ""
		}
	}
	if len(r.PathPrefix) > 0 {
		var matchedPre string
		for _, pre := range r.PathPrefix {
			if pre != "" && strings.HasPrefix(lowerP, pre) {
				matchedPre = pre
				break
			}
		}
		if matched, done := record(matchedPre != "", fmt.Sprintf("[%s] path starts with %q", r.ID, matchedPre)); done {
			if matched {
				return true, reasons[0]
			}
			return false, ""
		}
	}
	if len(r.PathContains) > 0 {
		var matchedSub string
		for _, sub := range r.PathContains {
			if sub != "" && strings.Contains(lowerP, sub) {
				matchedSub = sub
				break
			}
		}
		if matched, done := record(matchedSub != "", fmt.Sprintf("[%s] sensitive target path %q", r.ID, matchedSub)); done {
			if matched {
				return true, reasons[0]
			}
			return false, ""
		}
	}
	if len(r.PathRegex) > 0 {
		reHit := false
		for _, re := range r.PathRegex {
			if re.MatchString(cleanP) {
				reHit = true
				break
			}
		}
		if matched, done := record(reHit, fmt.Sprintf("[%s] suspicious filename pattern %q", r.ID, path.Base(cleanP))); done {
			if matched {
				return true, reasons[0]
			}
			return false, ""
		}
	}

	if checks > 0 && hits == checks {
		return true, strings.Join(reasons, "; ")
	}
	return false, ""
}

func truncateReason(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// ShannonEntropy computes the byte-level Shannon entropy in [0.0, 8.0] bits/byte
// using PackVector's 4-bank unrolled histogram kernel.
func ShannonEntropy(data []byte) float64 {
	return simd.ShannonEntropy(data)
}

// --- Multi-Dialect YAML Parser (PackVector Native + Sigma + Nuclei File) ---
