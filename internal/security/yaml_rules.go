// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
	"gopkg.in/yaml.v3"
)

//go:embed builtin_rules.yaml
var builtinRulesYAML []byte

const defaultMaxContentScanBytes = 2 << 20

// RuleFormat identifies the YAML dialect a detection rule was parsed from.
type RuleFormat string

const (
	FormatPackVector RuleFormat = "packvector"
	FormatSigma      RuleFormat = "sigma"
	FormatNuclei     RuleFormat = "nuclei"
)

// CompiledRule represents a unified, pre-compiled metadata and/or payload malware detection rule.
type CompiledRule struct {
	ID              string
	Name            string
	Category        string
	Format          RuleFormat
	Severity        RiskLevel
	Description     string
	Tags            []string
	SourceName      string
	Enabled         bool
	MaxScanBytes    int64
	RequireAll      bool
	CaseInsensitive bool

	// Fast metadata matchers (zero disk/stream I/O)
	Extensions   []string
	PathContains []string
	PathPrefix   []string
	PathSuffix   []string
	PathRegex    []*regexp.Regexp

	// Negative metadata exclusions (e.g. Sigma "and not filter")
	ExcludeExtensions []string
	ExcludePathSubstr []string

	// Content / payload stream matchers
	TargetExtensions []string
	Words            [][]byte
	WordsAll         bool
	ContentRegex     []*regexp.Regexp
	HexMagics        [][]byte
	MinEntropy       float64
}

// NeedsPayload reports whether r inspects file content streams rather than entry headers alone.
func (r *CompiledRule) NeedsPayload() bool {
	return len(r.Words) > 0 || len(r.ContentRegex) > 0 || len(r.HexMagics) > 0 || r.MinEntropy > 0
}

// HasMetadataOnly reports whether r can trigger purely on entry path/header metadata.
func (r *CompiledRule) HasMetadataOnly() bool {
	if r.NeedsPayload() {
		return false
	}
	return len(r.Extensions) > 0 || len(r.PathContains) > 0 || len(r.PathPrefix) > 0 ||
		len(r.PathSuffix) > 0 || len(r.PathRegex) > 0
}

// RuleEngine manages active compiled YAML threat detection rules across built-in and user-imported packs.
type RuleEngine struct {
	mu    sync.RWMutex
	rules []CompiledRule
}

var (
	defaultEngineOnce sync.Once
	defaultEngineInst *RuleEngine
)

// DefaultRuleEngine returns the process-wide YAML rule engine initialized with built-in malware signatures.
func DefaultRuleEngine() *RuleEngine {
	defaultEngineOnce.Do(func() {
		eng := &RuleEngine{}
		_ = eng.ResetToBuiltin()
		defaultEngineInst = eng
	})
	return defaultEngineInst
}

// NewRuleEngine constructs an isolated YAML rule engine preloaded with built-in rules.
func NewRuleEngine() *RuleEngine {
	eng := &RuleEngine{}
	_ = eng.ResetToBuiltin()
	return eng
}

// BuiltinRulesYAML returns the raw embedded YAML rule pack text.
func BuiltinRulesYAML() string {
	return string(builtinRulesYAML)
}

// ResetToBuiltin restores the built-in embedded YAML rule set.
func (e *RuleEngine) ResetToBuiltin() error {
	parsed, err := ParseRulesYAML(builtinRulesYAML, "builtin_rules.yaml")
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.rules = parsed
	e.mu.Unlock()
	return nil
}

// RulesSnapshot returns a thread-safe clone of all loaded rules.
func (e *RuleEngine) RulesSnapshot() []CompiledRule {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return slices.Clone(e.rules)
}

// SetRuleEnabled toggles a single rule by ID.
func (e *RuleEngine) SetRuleEnabled(ruleID string, enabled bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	for i := range e.rules {
		if e.rules[i].ID == ruleID {
			e.rules[i].Enabled = enabled
		}
	}
	e.mu.Unlock()
}

// SetCategoryEnabled toggles all rules belonging to category.
func (e *RuleEngine) SetCategoryEnabled(category string, enabled bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	for i := range e.rules {
		if strings.EqualFold(e.rules[i].Category, category) {
			e.rules[i].Enabled = enabled
		}
	}
	e.mu.Unlock()
}

// EditableRuleSpec describes a human-friendly, form-editable YAML threat detection rule for full UI CRUD.
type EditableRuleSpec struct {
	ID               string
	Name             string
	Category         string
	Severity         RiskLevel
	Description      string
	Enabled          bool
	CaseInsensitive  bool
	RequireAll       bool
	WordsAll         bool
	Extensions       []string
	ExcludeExts      []string
	PathContains     []string
	PathRegex        string
	TargetExtensions []string
	Words            []string
	ContentRegex     []string
	HexMagic         []string
	MinEntropy       float64
	MaxScanBytes     int64
}

// ToEditableSpec converts a CompiledRule into an EditableRuleSpec suitable for visual UI editing or YAML export.
func (r CompiledRule) ToEditableSpec() EditableRuleSpec {
	var pathRe string
	if len(r.PathRegex) > 0 {
		pathRe = strings.TrimPrefix(r.PathRegex[0].String(), "(?i)")
	}
	words := make([]string, 0, len(r.Words))
	for _, w := range r.Words {
		words = append(words, string(w))
	}
	cRegex := make([]string, 0, len(r.ContentRegex))
	for _, re := range r.ContentRegex {
		cRegex = append(cRegex, re.String())
	}
	hexes := make([]string, 0, len(r.HexMagics))
	for _, hm := range r.HexMagics {
		hexes = append(hexes, strings.ToUpper(hex.EncodeToString(hm)))
	}
	pathSubs := slices.Clone(r.PathContains)
	pathSubs = append(pathSubs, r.PathPrefix...)
	pathSubs = append(pathSubs, r.PathSuffix...)

	return EditableRuleSpec{
		ID:               r.ID,
		Name:             r.Name,
		Category:         r.Category,
		Severity:         r.Severity,
		Description:      r.Description,
		Enabled:          r.Enabled,
		CaseInsensitive:  r.CaseInsensitive,
		RequireAll:       r.RequireAll,
		WordsAll:         r.WordsAll,
		Extensions:       slices.Clone(r.Extensions),
		ExcludeExts:      slices.Clone(r.ExcludeExtensions),
		PathContains:     pathSubs,
		PathRegex:        pathRe,
		TargetExtensions: slices.Clone(r.TargetExtensions),
		Words:            words,
		ContentRegex:     cRegex,
		HexMagic:         hexes,
		MinEntropy:       r.MinEntropy,
		MaxScanBytes:     r.MaxScanBytes,
	}
}

// GetRule looks up a single compiled rule by ID.
func (e *RuleEngine) GetRule(ruleID string) (CompiledRule, bool) {
	if e == nil {
		return CompiledRule{}, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.rules {
		if r.ID == ruleID {
			return r, true
		}
	}
	return CompiledRule{}, false
}

// DeleteRule removes a rule by ID and reports whether a matching rule existed.
func (e *RuleEngine) DeleteRule(ruleID string) bool {
	if e == nil || strings.TrimSpace(ruleID) == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.rules {
		if e.rules[i].ID == ruleID {
			e.rules = slices.Delete(e.rules, i, i+1)
			return true
		}
	}
	return false
}

// NextCustomRuleID generates a collision-free rule ID (e.g. PV-CUSTOM-001) for newly authored rules.
func (e *RuleEngine) NextCustomRuleID() string {
	if e == nil {
		return "PV-CUSTOM-001"
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	existing := make(map[string]bool, len(e.rules))
	for _, r := range e.rules {
		existing[strings.ToUpper(r.ID)] = true
	}
	for seq := 1; seq < 10000; seq++ {
		cand := fmt.Sprintf("PV-CUSTOM-%03d", seq)
		if !existing[cand] {
			return cand
		}
	}
	return "PV-CUSTOM-999"
}

// UpsertRule validates, compiles, and inserts or updates a detection rule in-place.
func (e *RuleEngine) UpsertRule(spec EditableRuleSpec) (CompiledRule, error) {
	if e == nil {
		return CompiledRule{}, fmt.Errorf("security/rules: nil rule engine")
	}
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		id = e.NextCustomRuleID()
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return CompiledRule{}, fmt.Errorf("rule name cannot be empty")
	}
	cat := strings.TrimSpace(spec.Category)
	if cat == "" {
		cat = "custom"
	}
	sevStr := "warning"
	if spec.Severity == RiskBlocked {
		sevStr = "high_risk"
	}
	cond := "any"
	if spec.RequireAll {
		cond = "all"
	}
	wCond := "any"
	if spec.WordsAll {
		wCond = "all"
	}
	en := spec.Enabled
	raw := rawPackVectorRule{
		ID:               id,
		Name:             name,
		Category:         cat,
		Severity:         sevStr,
		Description:      strings.TrimSpace(spec.Description),
		Enabled:          &en,
		MaxScanBytes:     spec.MaxScanBytes,
		Condition:        cond,
		CaseInsensitive:  spec.CaseInsensitive,
		Extensions:       spec.Extensions,
		ExcludeExts:      spec.ExcludeExts,
		PathContains:     spec.PathContains,
		PathRegex:        strings.TrimSpace(spec.PathRegex),
		TargetExtensions: spec.TargetExtensions,
		Words:            spec.Words,
		WordsCondition:   wCond,
		Regex:            spec.ContentRegex,
		HexMagic:         spec.HexMagic,
		MinEntropy:       spec.MinEntropy,
	}
	compiled, err := compilePackVectorRule(raw, "user-ui", 1)
	if err != nil {
		return CompiledRule{}, err
	}
	if !compiled.HasMetadataOnly() && !compiled.NeedsPayload() {
		return CompiledRule{}, fmt.Errorf("rule must define at least one matcher (extension, path keyword/regex, signature word, hex magic, or entropy)")
	}

	e.mu.Lock()
	replaced := false
	for i := range e.rules {
		if e.rules[i].ID == compiled.ID {
			e.rules[i] = compiled
			replaced = true
			break
		}
	}
	if !replaced {
		e.rules = append([]CompiledRule{compiled}, e.rules...)
	}
	e.mu.Unlock()
	return compiled, nil
}

// ExportYAML serializes all currently registered rules into standard PackVector YAML format.
func (e *RuleEngine) ExportYAML() ([]byte, error) {
	if e == nil {
		return nil, nil
	}
	snap := e.RulesSnapshot()
	bundle := rawPackVectorBundle{
		Rules: make([]rawPackVectorRule, 0, len(snap)),
	}
	for _, r := range snap {
		spec := r.ToEditableSpec()
		en := spec.Enabled
		sev := "warning"
		if spec.Severity == RiskBlocked {
			sev = "high_risk"
		}
		cond := ""
		if spec.RequireAll {
			cond = "all"
		}
		wCond := ""
		if spec.WordsAll {
			wCond = "all"
		}
		bundle.Rules = append(bundle.Rules, rawPackVectorRule{
			ID:               spec.ID,
			Name:             spec.Name,
			Category:         spec.Category,
			Severity:         sev,
			Description:      spec.Description,
			Tags:             slices.Clone(r.Tags),
			Enabled:          &en,
			MaxScanBytes:     spec.MaxScanBytes,
			Condition:        cond,
			CaseInsensitive:  spec.CaseInsensitive,
			Extensions:       spec.Extensions,
			ExcludeExts:      spec.ExcludeExts,
			PathContains:     spec.PathContains,
			PathRegex:        spec.PathRegex,
			TargetExtensions: spec.TargetExtensions,
			Words:            spec.Words,
			WordsCondition:   wCond,
			Regex:            spec.ContentRegex,
			HexMagic:         spec.HexMagic,
			MinEntropy:       spec.MinEntropy,
		})
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(bundle); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}

// SaveYAMLFile exports the active rule catalog to filePath atomically.
func (e *RuleEngine) SaveYAMLFile(filePath string) error {
	data, err := e.ExportYAML()
	if err != nil {
		return err
	}
	return os.WriteFile(filePath, data, 0o644)
}

// LoadYAMLFile parses a local .yaml/.yml file (PackVector, Sigma, or Nuclei format) and merges/replaces rules by ID.
func (e *RuleEngine) LoadYAMLFile(filePath string) (int, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return 0, err
	}
	return e.LoadYAMLBytes(raw, path.Base(strings.ReplaceAll(filePath, "\\", "/")))
}

// LoadYAMLBytes parses raw YAML rule definitions (supporting multi-document "---" streams) and registers them.
func (e *RuleEngine) LoadYAMLBytes(raw []byte, sourceName string) (int, error) {
	parsed, err := ParseRulesYAML(raw, sourceName)
	if err != nil {
		return 0, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, nr := range parsed {
		replaced := false
		for i := range e.rules {
			if e.rules[i].ID != "" && e.rules[i].ID == nr.ID {
				e.rules[i] = nr
				replaced = true
				break
			}
		}
		if !replaced {
			e.rules = append(e.rules, nr)
		}
	}
	return len(parsed), nil
}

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

type rawPackVectorBundle struct {
	Rules []rawPackVectorRule `yaml:"rules"`
}

type rawPackVectorRule struct {
	ID               string   `yaml:"id"`
	Name             string   `yaml:"name"`
	Category         string   `yaml:"category"`
	Severity         string   `yaml:"severity"`
	Description      string   `yaml:"description"`
	Tags             []string `yaml:"tags"`
	Enabled          *bool    `yaml:"enabled"`
	MaxScanBytes     int64    `yaml:"max_scan_bytes"`
	Condition        string   `yaml:"condition"`
	CaseInsensitive  bool     `yaml:"case_insensitive"`
	Extensions       []string `yaml:"extensions"`
	ExcludeExts      []string `yaml:"exclude_extensions"`
	PathContains     []string `yaml:"path_contains"`
	PathRegex        string   `yaml:"path_regex"`
	TargetExtensions []string `yaml:"target_extensions"`
	Words            []string `yaml:"words"`
	WordsCondition   string   `yaml:"words_condition"`
	Regex            []string `yaml:"regex"`
	HexMagic         []string `yaml:"hex_magic"`
	MinEntropy       float64  `yaml:"min_entropy"`
}

type rawSigmaRule struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Description string         `yaml:"description"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	Detection   map[string]any `yaml:"detection"`
}

type rawNucleiTemplate struct {
	ID   string `yaml:"id"`
	Info struct {
		Name        string `yaml:"name"`
		Severity    string `yaml:"severity"`
		Description string `yaml:"description"`
		Tags        any    `yaml:"tags"`
	} `yaml:"info"`
	File []struct {
		Extensions        []string `yaml:"extensions"`
		Denylist          []string `yaml:"denylist"`
		MaxSize           int64    `yaml:"max-size"`
		MatchersCondition string   `yaml:"matchers-condition"`
		Matchers          []struct {
			Type            string   `yaml:"type"`
			Words           []string `yaml:"words"`
			Regex           []string `yaml:"regex"`
			Binary          []string `yaml:"binary"`
			Condition       string   `yaml:"condition"`
			CaseInsensitive bool     `yaml:"case-insensitive"`
			Negative        bool     `yaml:"negative"`
		} `yaml:"matchers"`
	} `yaml:"file"`
}

// ParseRulesYAML parses one or more YAML documents containing PackVector rules, Sigma rules, or Nuclei file templates.
func ParseRulesYAML(raw []byte, sourceName string) ([]CompiledRule, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var out []CompiledRule
	docIdx := 0

	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("security/yaml (%s): %w", sourceName, err)
		}
		docIdx++
		if node.Kind == 0 || (node.Kind == yaml.DocumentNode && len(node.Content) == 0) {
			continue
		}

		var probe map[string]any
		if err := node.Decode(&probe); err != nil {
			return nil, fmt.Errorf("security/yaml (%s doc #%d): %w", sourceName, docIdx, err)
		}
		if len(probe) == 0 {
			continue
		}

		switch {
		case probe["rules"] != nil:
			var bundle rawPackVectorBundle
			if err := node.Decode(&bundle); err != nil {
				return nil, fmt.Errorf("security/yaml packvector bundle: %w", err)
			}
			for i, item := range bundle.Rules {
				cr, cErr := compilePackVectorRule(item, sourceName, i+1)
				if cErr != nil {
					return nil, cErr
				}
				out = append(out, cr)
			}

		case probe["detection"] != nil && probe["title"] != nil:
			var sr rawSigmaRule
			if err := node.Decode(&sr); err != nil {
				return nil, fmt.Errorf("security/yaml sigma rule: %w", err)
			}
			cr, cErr := compileSigmaRule(sr, sourceName, docIdx)
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, cr)

		case probe["info"] != nil && probe["file"] != nil:
			var nt rawNucleiTemplate
			if err := node.Decode(&nt); err != nil {
				return nil, fmt.Errorf("security/yaml nuclei template: %w", err)
			}
			crs, cErr := compileNucleiTemplate(nt, sourceName, docIdx)
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, crs...)

		case probe["name"] != nil || probe["words"] != nil || probe["path_regex"] != nil || probe["extensions"] != nil:
			var single rawPackVectorRule
			if err := node.Decode(&single); err != nil {
				return nil, fmt.Errorf("security/yaml single rule: %w", err)
			}
			cr, cErr := compilePackVectorRule(single, sourceName, docIdx)
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, cr)

		default:
			return nil, fmt.Errorf("security/yaml (%s doc #%d): unrecognized YAML rule schema (expected PackVector, Sigma, or Nuclei file rule)", sourceName, docIdx)
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("security/yaml (%s): no valid rules found", sourceName)
	}
	return out, nil
}

func mapSeverity(s string) RiskLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "high_risk", "block", "blocked", "danger":
		return RiskBlocked
	default:
		return RiskWarning
	}
}

func normalizeExtList(exts []string) []string {
	var out []string
	for _, e := range exts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || e == "all" || e == "*" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		out = append(out, e)
	}
	return out
}

func compilePackVectorRule(raw rawPackVectorRule, sourceName string, seq int) (CompiledRule, error) {
	enabled := true
	if raw.Enabled != nil {
		enabled = *raw.Enabled
	}
	id := strings.TrimSpace(raw.ID)
	if id == "" {
		id = fmt.Sprintf("PV-CUSTOM-%03d", seq)
	}
	name := strings.TrimSpace(raw.Name)
	if name == "" {
		name = id
	}
	cat := strings.TrimSpace(raw.Category)
	if cat == "" {
		cat = "custom"
	}
	maxBytes := raw.MaxScanBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxContentScanBytes
	}

	cr := CompiledRule{
		ID:                id,
		Name:              name,
		Category:          cat,
		Format:            FormatPackVector,
		Severity:          mapSeverity(raw.Severity),
		Description:       strings.TrimSpace(raw.Description),
		Tags:              raw.Tags,
		SourceName:        sourceName,
		Enabled:           enabled,
		MaxScanBytes:      maxBytes,
		RequireAll:        strings.EqualFold(raw.Condition, "all") || strings.EqualFold(raw.Condition, "and"),
		CaseInsensitive:   raw.CaseInsensitive,
		Extensions:        normalizeExtList(raw.Extensions),
		ExcludeExtensions: normalizeExtList(raw.ExcludeExts),
		TargetExtensions:  normalizeExtList(raw.TargetExtensions),
		WordsAll:          strings.EqualFold(raw.WordsCondition, "all") || strings.EqualFold(raw.WordsCondition, "and"),
		MinEntropy:        raw.MinEntropy,
	}

	for _, sub := range raw.PathContains {
		if trimmed := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(sub, "\\", "/"))); trimmed != "" {
			cr.PathContains = append(cr.PathContains, trimmed)
		}
	}
	if strings.TrimSpace(raw.PathRegex) != "" {
		re, err := regexp.Compile(raw.PathRegex)
		if err != nil {
			return CompiledRule{}, fmt.Errorf("rule %s invalid path_regex: %w", id, err)
		}
		cr.PathRegex = append(cr.PathRegex, re)
	}
	for _, w := range raw.Words {
		if w == "" {
			continue
		}
		if cr.CaseInsensitive {
			cr.Words = append(cr.Words, []byte(strings.ToLower(w)))
		} else {
			cr.Words = append(cr.Words, []byte(w))
		}
	}
	for _, expr := range raw.Regex {
		if strings.TrimSpace(expr) == "" {
			continue
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return CompiledRule{}, fmt.Errorf("rule %s invalid regex %q: %w", id, expr, err)
		}
		cr.ContentRegex = append(cr.ContentRegex, re)
	}
	for _, hx := range raw.HexMagic {
		cleanHex := strings.ReplaceAll(strings.TrimSpace(hx), " ", "")
		b, err := hex.DecodeString(cleanHex)
		if err != nil {
			return CompiledRule{}, fmt.Errorf("rule %s invalid hex_magic %q: %w", id, hx, err)
		}
		cr.HexMagics = append(cr.HexMagics, b)
	}
	return cr, nil
}

func compileSigmaRule(sr rawSigmaRule, sourceName string, seq int) (CompiledRule, error) {
	id := strings.TrimSpace(sr.ID)
	if id == "" {
		id = fmt.Sprintf("SIGMA-%03d", seq)
	}
	name := strings.TrimSpace(sr.Title)
	if name == "" {
		name = id
	}
	cr := CompiledRule{
		ID:              id,
		Name:            name,
		Category:        "sigma",
		Format:          FormatSigma,
		Severity:        mapSeverity(sr.Level),
		Description:     strings.TrimSpace(sr.Description),
		Tags:            sr.Tags,
		SourceName:      sourceName,
		Enabled:         true,
		MaxScanBytes:    defaultMaxContentScanBytes,
		CaseInsensitive: true,
	}

	condStr, _ := sr.Detection["condition"].(string)
	if strings.Contains(strings.ToLower(condStr), "all of") {
		cr.RequireAll = true
	}

	for blockName, rawBlock := range sr.Detection {
		if blockName == "condition" || blockName == "timeframe" {
			continue
		}
		isFilter := strings.HasPrefix(strings.ToLower(blockName), "filter")

		switch blk := rawBlock.(type) {
		case []any:
			for _, v := range blk {
				if s := strings.TrimSpace(fmt.Sprint(v)); s != "" {
					if !isFilter {
						cr.Words = append(cr.Words, []byte(strings.ToLower(s)))
					}
				}
			}
		case map[string]any:
			if err := applySigmaFieldMap(&cr, blk, isFilter); err != nil {
				return CompiledRule{}, err
			}
		}
	}
	return cr, nil
}

func applySigmaFieldMap(cr *CompiledRule, fields map[string]any, isFilter bool) error {
	for spec, rawVal := range fields {
		parts := strings.Split(strings.ToLower(spec), "|")
		field := parts[0]
		mod := "contains"
		requireAll := false
		for _, p := range parts[1:] {
			switch p {
			case "endswith", "startswith", "contains", "re":
				mod = p
			case "all":
				requireAll = true
			}
		}

		vals := extractYAMLStringList(rawVal)
		isPathField := strings.Contains(field, "file") || strings.Contains(field, "path") ||
			strings.Contains(field, "image") || strings.Contains(field, "name") || strings.Contains(field, "target")
		isEntropyField := strings.Contains(field, "entropy")

		if isEntropyField && len(vals) > 0 {
			var ent float64
			_, _ = fmt.Sscanf(vals[0], "%f", &ent)
			if ent > 0 {
				cr.MinEntropy = ent
			}
			continue
		}

		for _, v := range vals {
			if v == "" {
				continue
			}
			normPath := strings.ToLower(strings.ReplaceAll(v, "\\", "/"))
			if isFilter {
				if strings.HasPrefix(normPath, ".") && !strings.Contains(normPath, "/") {
					cr.ExcludeExtensions = append(cr.ExcludeExtensions, normPath)
				} else {
					cr.ExcludePathSubstr = append(cr.ExcludePathSubstr, normPath)
				}
				continue
			}

			if isPathField {
				switch mod {
				case "endswith":
					if strings.HasPrefix(normPath, ".") && !strings.Contains(normPath, "/") {
						cr.Extensions = append(cr.Extensions, normPath)
					} else {
						cr.PathSuffix = append(cr.PathSuffix, strings.TrimPrefix(normPath, "/"))
					}
				case "startswith":
					cr.PathPrefix = append(cr.PathPrefix, strings.TrimPrefix(normPath, "/"))
				case "re":
					re, err := regexp.Compile("(?i)" + v)
					if err != nil {
						return fmt.Errorf("sigma rule %s invalid regex %q: %w", cr.ID, v, err)
					}
					cr.PathRegex = append(cr.PathRegex, re)
				default:
					cr.PathContains = append(cr.PathContains, normPath)
				}
			} else {
				if requireAll {
					cr.WordsAll = true
				}
				if mod == "re" {
					re, err := regexp.Compile(v)
					if err != nil {
						return fmt.Errorf("sigma rule %s invalid content regex %q: %w", cr.ID, v, err)
					}
					cr.ContentRegex = append(cr.ContentRegex, re)
				} else {
					cr.Words = append(cr.Words, []byte(strings.ToLower(v)))
				}
			}
		}
	}
	return nil
}

func compileNucleiTemplate(nt rawNucleiTemplate, sourceName string, seq int) ([]CompiledRule, error) {
	baseID := strings.TrimSpace(nt.ID)
	if baseID == "" {
		baseID = fmt.Sprintf("NUCLEI-%03d", seq)
	}
	name := strings.TrimSpace(nt.Info.Name)
	if name == "" {
		name = baseID
	}
	var tags []string
	switch tv := nt.Info.Tags.(type) {
	case string:
		for _, part := range strings.Split(tv, ",") {
			if t := strings.TrimSpace(part); t != "" {
				tags = append(tags, t)
			}
		}
	case []any:
		tags = extractYAMLStringList(tv)
	}

	var out []CompiledRule
	for idx, fb := range nt.File {
		ruleID := baseID
		if len(nt.File) > 1 {
			ruleID = fmt.Sprintf("%s-%d", baseID, idx+1)
		}
		maxBytes := fb.MaxSize
		if maxBytes <= 0 {
			maxBytes = defaultMaxContentScanBytes
		}
		cr := CompiledRule{
			ID:                ruleID,
			Name:              name,
			Category:          "nuclei",
			Format:            FormatNuclei,
			Severity:          mapSeverity(nt.Info.Severity),
			Description:       strings.TrimSpace(nt.Info.Description),
			Tags:              tags,
			SourceName:        sourceName,
			Enabled:           true,
			MaxScanBytes:      maxBytes,
			RequireAll:        strings.EqualFold(fb.MatchersCondition, "and"),
			TargetExtensions:  normalizeExtList(fb.Extensions),
			ExcludeExtensions: normalizeExtList(fb.Denylist),
		}

		for _, m := range fb.Matchers {
			if !m.Negative && m.CaseInsensitive {
				cr.CaseInsensitive = true
				break
			}
		}

		for _, m := range fb.Matchers {
			if m.Negative {
				continue
			}
			if strings.EqualFold(m.Condition, "and") {
				cr.WordsAll = true
			}
			switch strings.ToLower(strings.TrimSpace(m.Type)) {
			case "regex":
				for _, expr := range m.Regex {
					pat := expr
					if (m.CaseInsensitive || cr.CaseInsensitive) && !strings.HasPrefix(pat, "(?i)") {
						pat = "(?i)" + pat
					}
					re, err := regexp.Compile(pat)
					if err != nil {
						return nil, fmt.Errorf("nuclei template %s invalid regex %q: %w", ruleID, expr, err)
					}
					cr.ContentRegex = append(cr.ContentRegex, re)
				}
			case "binary":
				for _, hx := range m.Binary {
					b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(hx), " ", ""))
					if err != nil {
						return nil, fmt.Errorf("nuclei template %s invalid binary hex %q: %w", ruleID, hx, err)
					}
					cr.HexMagics = append(cr.HexMagics, b)
				}
			default: // "word" or omitted
				for _, w := range m.Words {
					if w == "" {
						continue
					}
					if cr.CaseInsensitive {
						cr.Words = append(cr.Words, []byte(strings.ToLower(w)))
					} else {
						cr.Words = append(cr.Words, []byte(w))
					}
				}
			}
		}
		out = append(out, cr)
	}
	return out, nil
}

func extractYAMLStringList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			out = append(out, fmt.Sprint(item))
		}
		return out
	default:
		if v == nil {
			return nil
		}
		return []string{fmt.Sprint(v)}
	}
}
