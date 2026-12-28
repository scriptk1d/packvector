// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"regexp"
	"strings"
)

// ChangelogItem represents one concise, UI-renderable change highlight in a release.
type ChangelogItem struct {
	Section string
	Title   string
	Summary string
}

// ParsedChangelog holds structured, concise release notes ready for a scrollable UI container.
type ParsedChangelog struct {
	Items           []ChangelogItem
	CompareURL      string
	FallbackSummary string
}

var (
	reMDLink       = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)
	rePRTail       = regexp.MustCompile(`\s+by\s+@[A-Za-z0-9_-]+\s+in\s+https?://\S+$`)
	reCommitURL    = regexp.MustCompile(`https?://github\.com/[^\s)]+/(?:pull|commit|compare)/[^\s)]+`)
	reHeading      = regexp.MustCompile(`^(#{1,4})\s+(.*)$`)
	reBulletPrefix = regexp.MustCompile(`^(?:[-*+]|\d+\.)\s+(.*)$`)
)

// ParseConciseChangelog transforms raw GitHub Release Markdown into concise, scannable items.
func ParseConciseChangelog(rawBody string, latestVersion string) ParsedChangelog {
	var out ParsedChangelog
	text := strings.ReplaceAll(strings.TrimSpace(rawBody), "\r\n", "\n")
	if text == "" {
		return out
	}

	lines := strings.Split(text, "\n")
	curSection := ""
	skipSection := false
	var plainParagraphs []string

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		low := strings.ToLower(line)
		if strings.Contains(low, "full changelog") && strings.Contains(low, "http") {
			if idx := strings.Index(line, "http"); idx >= 0 {
				u := strings.TrimRight(strings.TrimSpace(line[idx:]), ")*_` ")
				out.CompareURL = u
			}
			continue
		}

		if strings.HasPrefix(low, "repository:") && strings.Contains(low, "github.com/") {
			continue
		}
		if strings.HasPrefix(low, "new contributors") || (strings.HasPrefix(low, "* @") && strings.Contains(low, "made their first contribution")) {
			continue
		}

		if m := reHeading.FindStringSubmatch(line); len(m) == 3 {
			hdr := cleanInlineMarkdown(m[2])
			hdrLow := strings.ToLower(hdr)
			if strings.HasPrefix(hdrLow, "packvector ") || hdrLow == "packvector" || hdrLow == "v"+NormalizeVersion(latestVersion) || hdrLow == "highlights" {
				skipSection = false
				continue
			}
			if strings.Contains(hdrLow, "build & verification") || strings.Contains(hdrLow, "supported platforms") || strings.Contains(hdrLow, "new contributors") {
				skipSection = true
				continue
			}
			skipSection = false
			if hdrLow == "what's changed" || hdrLow == "whats changed" || hdrLow == "changelog" || hdrLow == "changes" {
				curSection = ""
			} else {
				curSection = truncateRunes(hdr, 56)
			}
			continue
		}

		if skipSection {
			continue
		}

		if bm := reBulletPrefix.FindStringSubmatch(line); len(bm) == 2 {
			item := parseSingleBullet(bm[1], curSection)
			if item.Title != "" || item.Summary != "" {
				out.Items = append(out.Items, item)
			}
			continue
		}

		cleanedPara := cleanInlineMarkdown(line)
		if cleanedPara != "" && cleanedPara != "---" {
			plainParagraphs = append(plainParagraphs, truncateRunes(cleanedPara, 160))
		}
	}

	if len(out.Items) == 0 && len(plainParagraphs) > 0 {
		for _, p := range plainParagraphs {
			out.Items = append(out.Items, ChangelogItem{Summary: p})
		}
	}
	if len(out.Items) == 0 && out.CompareURL != "" {
		out.FallbackSummary = out.CompareURL
	}
	return out
}

func parseSingleBullet(raw string, section string) ChangelogItem {
	s := strings.TrimSpace(raw)
	s = rePRTail.ReplaceAllString(s, "")

	var title, summary string
	if strings.HasPrefix(s, "**") {
		if endBold := strings.Index(s[2:], "**"); endBold >= 0 {
			lead := strings.TrimSpace(s[2 : 2+endBold])
			rest := strings.TrimSpace(s[2+endBold+2:])
			rest = strings.TrimLeft(rest, ":- ")
			if rest != "" {
				title = cleanInlineMarkdown(lead)
				summary = cleanInlineMarkdown(rest)
			} else {
				summary = cleanInlineMarkdown(lead)
			}
		}
	}

	if title == "" && summary == "" {
		cleaned := cleanInlineMarkdown(s)
		if colonIdx := strings.Index(cleaned, ": "); colonIdx > 0 && colonIdx <= 40 {
			title = strings.TrimSpace(cleaned[:colonIdx])
			summary = strings.TrimSpace(cleaned[colonIdx+2:])
		} else {
			summary = cleaned
		}
	}

	return ChangelogItem{
		Section: section,
		Title:   truncateRunes(title, 64),
		Summary: truncateRunes(summary, 180),
	}
}

func cleanInlineMarkdown(raw string) string {
	s := reMDLink.ReplaceAllString(raw, "$1")
	s = reCommitURL.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "**", "")
	s = strings.ReplaceAll(s, "__", "")
	s = strings.ReplaceAll(s, "`", "")
	return strings.TrimSpace(strings.Join(strings.Fields(s), " "))
}

func truncateRunes(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes-3]) + "..."
}
