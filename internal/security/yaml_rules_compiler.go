// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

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
