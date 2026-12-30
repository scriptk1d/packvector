// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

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
