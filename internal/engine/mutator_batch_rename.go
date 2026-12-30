// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// BatchRenameRule configures an atomic multi-entry rename operation inside a writable archive.
type BatchRenameRule struct {
	Paths         []string // selected/target archive relative paths (empty => all top-level entries)
	Find          string
	Replace       string // supports {name} (stem), {ext} (incl dot), {num} (counter), plus $1/${1} when UseRegex
	UseRegex      bool
	CaseSensitive bool
	CaseMode      string // "", "lower", "upper", "title"
	Prefix        string
	Suffix        string
	IncludeExt    bool // apply Find/Replace and CaseMode to extension too; if false, operates on basename stem for files (full name for dirs)
	CounterStart  int  // default 1
	CounterStep   int  // default 1
	CounterPad    int  // digits width (e.g. 3 -> 001), default 1
}

// BatchRenamePreviewItem describes the dry-run result for one targeted archive entry or folder.
type BatchRenamePreviewItem struct {
	OldPath  string
	NewPath  string
	OldName  string
	NewName  string
	IsDir    bool
	Changed  bool
	Conflict string // non-empty if collision, missing entry, or invalid name (/, .., NUL, empty)
}

type batchRenameTarget struct {
	path   string
	isDir  bool
	exists bool
}

type batchRenameDraft struct {
	target    batchRenameTarget
	oldBase   string
	newBase   string
	invalid   string
	isChanged bool
}

// PreviewBatchRename computes deterministic old -> new path mappings and collision checks without modifying the archive.
func (s *Session) PreviewBatchRename(rule BatchRenameRule) ([]BatchRenamePreviewItem, error) {
	caseMode := strings.ToLower(strings.TrimSpace(rule.CaseMode))
	switch caseMode {
	case "", "lower", "upper", "title":
	default:
		return nil, fmt.Errorf("engine/batch-rename: unsupported case mode %q (expected lower, upper, or title)", rule.CaseMode)
	}

	var re *regexp.Regexp
	if rule.UseRegex && rule.Find != "" {
		pat := rule.Find
		if !rule.CaseSensitive {
			pat = "(?i:" + rule.Find + ")"
		}
		var err error
		re, err = regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("engine/batch-rename: invalid regular expression %q: %w", rule.Find, err)
		}
	}

	s.mu.RLock()
	if len(s.layers) == 0 {
		s.mu.RUnlock()
		return nil, vfs.ErrEntryNotFound
	}
	entries := slices.Clone(s.layers[len(s.layers)-1].Entries)
	s.mu.RUnlock()

	explicitDir := make(map[string]bool)
	explicitFile := make(map[string]bool)
	implicitDir := make(map[string]bool)

	for i := range entries {
		e := &entries[i]
		cp := normalizeArchiveRelPath(e.Path)
		if cp == "" {
			continue
		}
		if e.IsDir() {
			explicitDir[cp] = true
		} else {
			explicitFile[cp] = true
		}
		cur := cp
		for {
			slash := strings.LastIndexByte(cur, '/')
			if slash < 0 {
				break
			}
			cur = cur[:slash]
			implicitDir[cur] = true
		}
	}

	targets := resolveBatchRenameTargets(rule.Paths, explicitDir, explicitFile, implicitDir)
	if len(targets) == 0 {
		return nil, nil
	}

	start := rule.CounterStart
	if start <= 0 {
		start = 1
	}
	step := rule.CounterStep
	if step <= 0 {
		step = 1
	}
	pad := rule.CounterPad
	if pad <= 0 {
		pad = 1
	}
	if pad > 12 {
		pad = 12
	}

	drafts := make([]batchRenameDraft, len(targets))
	dirRenameBase := make(map[string]string)
	fileRenameBase := make(map[string]string)

	for i, tgt := range targets {
		oldBase := path.Base(tgt.path)
		newBase := applyBatchRenameBaseTransform(oldBase, tgt.isDir, rule, caseMode, re, start+i*step, pad)

		var invalid string
		switch {
		case !tgt.exists:
			invalid = fmt.Sprintf("entry %q not found in archive", tgt.path)
		case newBase == "":
			invalid = "resulting name cannot be empty"
		case newBase == "." || newBase == "..":
			invalid = fmt.Sprintf("invalid name %q", newBase)
		case strings.ContainsAny(newBase, `/\`) || strings.ContainsRune(newBase, 0):
			invalid = "name cannot contain '/', '\\\\', or NUL"
		}

		if invalid == "" && newBase != oldBase {
			if tgt.isDir {
				dirRenameBase[tgt.path] = newBase
			} else {
				fileRenameBase[tgt.path] = newBase
			}
		}
		drafts[i] = batchRenameDraft{
			target:    tgt,
			oldBase:   oldBase,
			newBase:   newBase,
			invalid:   invalid,
			isChanged: newBase != oldBase,
		}
	}

	mapPath := func(cleanP string, isDir bool) string {
		return remapArchiveSegments(cleanP, isDir, dirRenameBase, fileRenameBase)
	}

	finalDirOwners := make(map[string]map[string]bool)
	finalFileOwners := make(map[string]map[string]bool)
	addDirOwner := func(oldD, newD string) {
		if finalDirOwners[newD] == nil {
			finalDirOwners[newD] = make(map[string]bool, 1)
		}
		finalDirOwners[newD][oldD] = true
	}
	addFileOwner := func(oldF, newF string) {
		if finalFileOwners[newF] == nil {
			finalFileOwners[newF] = make(map[string]bool, 1)
		}
		finalFileOwners[newF][oldF] = true
	}

	for d := range explicitDir {
		addDirOwner(d, mapPath(d, true))
	}
	for d := range implicitDir {
		if !explicitFile[d] {
			addDirOwner(d, mapPath(d, true))
		}
	}
	for f := range explicitFile {
		addFileOwner(f, mapPath(f, false))
	}

	out := make([]BatchRenamePreviewItem, len(drafts))
	for i, dr := range drafts {
		var newPath string
		if dr.invalid != "" {
			parent := path.Dir(dr.target.path)
			if parent != "." && parent != "" {
				mappedParent := mapPath(parent, true)
				newPath = mappedParent + "/" + dr.newBase
			} else {
				newPath = dr.newBase
			}
			out[i] = BatchRenamePreviewItem{
				OldPath:  dr.target.path,
				NewPath:  newPath,
				OldName:  dr.oldBase,
				NewName:  dr.newBase,
				IsDir:    dr.target.isDir,
				Changed:  dr.target.exists && dr.isChanged,
				Conflict: dr.invalid,
			}
			continue
		}

		newPath = mapPath(dr.target.path, dr.target.isDir)
		changed := newPath != dr.target.path
		conflict := ""

		dirCnt := len(finalDirOwners[newPath])
		fileCnt := len(finalFileOwners[newPath])
		if dr.target.isDir {
			if dirCnt > 1 {
				conflict = fmt.Sprintf("collides with existing or target folder %q", newPath)
			} else if fileCnt > 0 {
				conflict = fmt.Sprintf("collides with existing or target file %q", newPath)
			}
		} else {
			if fileCnt > 1 {
				conflict = fmt.Sprintf("collides with existing or target file %q", newPath)
			} else if dirCnt > 0 {
				conflict = fmt.Sprintf("collides with existing or target folder %q", newPath)
			}
		}

		out[i] = BatchRenamePreviewItem{
			OldPath:  dr.target.path,
			NewPath:  newPath,
			OldName:  dr.oldBase,
			NewName:  dr.newBase,
			IsDir:    dr.target.isDir,
			Changed:  changed,
			Conflict: conflict,
		}
	}
	return out, nil
}

// BatchRenamePathsInActive atomically renames matching files and folders (including descendants)
// inside the active writable archive in a single rewrite pass after verifying zero collisions.
func (s *Session) BatchRenamePathsInActive(
	ctx context.Context,
	rule BatchRenameRule,
	pwd vfs.PasswordProvider,
	onProg LoadProgressFunc,
) (int, error) {
	writable, _, reason := s.CanMutateInPlace()
	if !writable {
		return 0, fmt.Errorf("archive cannot be modified in-place: %s", reason)
	}

	items, err := s.PreviewBatchRename(rule)
	if err != nil {
		return 0, err
	}
	changedItems := 0
	dirRenameBase := make(map[string]string)
	fileRenameBase := make(map[string]string)
	for _, it := range items {
		if it.Conflict != "" {
			return 0, fmt.Errorf("batch rename conflict for %q -> %q: %s", it.OldPath, it.NewPath, it.Conflict)
		}
		if it.Changed {
			changedItems++
		}
		if it.NewName != it.OldName {
			if it.IsDir {
				dirRenameBase[it.OldPath] = it.NewName
			} else {
				fileRenameBase[it.OldPath] = it.NewName
			}
		}
	}
	if changedItems == 0 || (len(dirRenameBase) == 0 && len(fileRenameBase) == 0) {
		return 0, nil
	}

	renamed := 0
	err = s.rewriteActiveInPlace(ctx, pwd, onProg, 0, nil, func(e *vfs.Entry) (bool, vfs.EntryHeader) {
		hdr := entryToHeader(e)
		cleanP := normalizeArchiveRelPath(e.Path)
		if cleanP == "" {
			return true, hdr
		}
		mapped := remapArchiveSegments(cleanP, e.IsDir(), dirRenameBase, fileRenameBase)
		if mapped != "" && mapped != cleanP {
			renamed++
			if e.IsDir() {
				hdr.Path = mapped + "/"
			} else {
				hdr.Path = mapped
			}
		}
		return true, hdr
	}, nil, nil)
	if err != nil {
		return 0, err
	}
	return renamed, nil
}

func normalizeArchiveRelPath(raw string) string {
	return strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
}

func resolveBatchRenameTargets(
	rawPaths []string,
	explicitDir map[string]bool,
	explicitFile map[string]bool,
	implicitDir map[string]bool,
) []batchRenameTarget {
	if len(rawPaths) > 0 {
		seen := make(map[string]bool, len(rawPaths))
		targets := make([]batchRenameTarget, 0, len(rawPaths))
		for _, raw := range rawPaths {
			cp := normalizeArchiveRelPath(raw)
			if cp == "" || seen[cp] {
				continue
			}
			seen[cp] = true
			isDir := explicitDir[cp] || (implicitDir[cp] && !explicitFile[cp])
			exists := explicitFile[cp] || explicitDir[cp] || implicitDir[cp]
			targets = append(targets, batchRenameTarget{path: cp, isDir: isDir, exists: exists})
		}
		return targets
	}

	topSeen := make(map[string]bool)
	var targets []batchRenameTarget
	addTop := func(p string) {
		seg0 := p
		if slash := strings.IndexByte(p, '/'); slash >= 0 {
			seg0 = p[:slash]
		}
		if seg0 == "" || topSeen[seg0] {
			return
		}
		topSeen[seg0] = true
		isDir := explicitDir[seg0] || (implicitDir[seg0] && !explicitFile[seg0])
		targets = append(targets, batchRenameTarget{path: seg0, isDir: isDir, exists: true})
	}
	for d := range explicitDir {
		addTop(d)
	}
	for d := range implicitDir {
		addTop(d)
	}
	for f := range explicitFile {
		addTop(f)
	}
	slices.SortFunc(targets, func(a, b batchRenameTarget) int {
		if a.isDir != b.isDir {
			if a.isDir {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.path), strings.ToLower(b.path))
	})
	return targets
}

func remapArchiveSegments(cleanP string, isDir bool, dirRenameBase, fileRenameBase map[string]string) string {
	segs := strings.Split(cleanP, "/")
	var oldPref, newPref string
	for idx, seg := range segs {
		if oldPref == "" {
			oldPref = seg
		} else {
			oldPref += "/" + seg
		}
		outSeg := seg
		if idx < len(segs)-1 || isDir {
			if nb, ok := dirRenameBase[oldPref]; ok {
				outSeg = nb
			}
		} else {
			if nb, ok := fileRenameBase[oldPref]; ok {
				outSeg = nb
			}
		}
		if newPref == "" {
			newPref = outSeg
		} else {
			newPref += "/" + outSeg
		}
	}
	return newPref
}

func splitNameStemExt(base string) (stem, ext string) {
	if idx := strings.LastIndexByte(base, '.'); idx > 0 {
		return base[:idx], base[idx:]
	}
	return base, ""
}

func applyBatchRenameBaseTransform(
	oldBase string,
	isDir bool,
	rule BatchRenameRule,
	caseMode string,
	re *regexp.Regexp,
	counterVal int,
	pad int,
) string {
	stem, ext := oldBase, ""
	if !isDir {
		stem, ext = splitNameStemExt(oldBase)
	}
	numStr := fmt.Sprintf("%0*d", pad, counterVal)
	expand := func(tmpl string, escapeDollar bool) string {
		sVal, eVal := stem, ext
		if escapeDollar {
			sVal = strings.ReplaceAll(sVal, "$", "$$")
			eVal = strings.ReplaceAll(eVal, "$", "$$")
		}
		return strings.NewReplacer("{name}", sVal, "{ext}", eVal, "{num}", numStr).Replace(tmpl)
	}

	work := stem
	if rule.IncludeExt && !isDir {
		work = oldBase
	}

	if rule.Find != "" {
		if rule.UseRegex && re != nil {
			work = expandRegexReplace(re, work, rule.Replace, stem, ext, numStr)
		} else {
			work = replaceLiteralString(work, rule.Find, expand(rule.Replace, false), rule.CaseSensitive)
		}
	} else if rule.Replace != "" {
		work = expand(rule.Replace, false)
	}

	switch caseMode {
	case "lower":
		work = strings.ToLower(work)
	case "upper":
		work = strings.ToUpper(work)
	case "title":
		work = toTitleCase(work)
	}

	pref := expand(rule.Prefix, false)
	suff := expand(rule.Suffix, false)
	if rule.IncludeExt && !isDir {
		return pref + work + suff
	}
	return pref + work + suff + ext
}

func expandRegexReplace(re *regexp.Regexp, src, tmpl, nameVal, extVal, numVal string) string {
	matches := re.FindAllStringSubmatchIndex(src, -1)
	if len(matches) == 0 {
		return src
	}
	var out []byte
	last := 0
	for _, m := range matches {
		out = append(out, src[last:m[0]]...)
		out = appendExpandedTemplate(out, re, src, m, tmpl, nameVal, extVal, numVal)
		last = m[1]
	}
	out = append(out, src[last:]...)
	return string(out)
}

func appendExpandedTemplate(dst []byte, re *regexp.Regexp, src string, match []int, tmpl, nameVal, extVal, numVal string) []byte {
	for i := 0; i < len(tmpl); {
		nextIdx := len(tmpl)
		tok := ""
		val := ""
		for _, cand := range []struct {
			k string
			v string
		}{
			{"{name}", nameVal},
			{"{ext}", extVal},
			{"{num}", numVal},
		} {
			if idx := strings.Index(tmpl[i:], cand.k); idx >= 0 && i+idx < nextIdx {
				nextIdx = i + idx
				tok = cand.k
				val = cand.v
			}
		}
		if nextIdx > i {
			dst = re.ExpandString(dst, tmpl[i:nextIdx], src, match)
		}
		if tok == "" {
			break
		}
		dst = append(dst, val...)
		i = nextIdx + len(tok)
	}
	return dst
}

func replaceLiteralString(src, find, repl string, caseSensitive bool) string {
	if find == "" {
		return src
	}
	if caseSensitive {
		return strings.ReplaceAll(src, find, repl)
	}
	lowerSrc := strings.ToLower(src)
	lowerFind := strings.ToLower(find)
	if lowerFind == "" || len(lowerSrc) != len(src) {
		// Fallback for rare runes where ToLower changes UTF-8 byte length.
		q := "(?i:" + regexp.QuoteMeta(find) + ")"
		return regexp.MustCompile(q).ReplaceAllLiteralString(src, repl)
	}
	var b strings.Builder
	off := 0
	for {
		idx := strings.Index(lowerSrc[off:], lowerFind)
		if idx < 0 {
			if off == 0 {
				return src
			}
			b.WriteString(src[off:])
			return b.String()
		}
		b.WriteString(src[off : off+idx])
		b.WriteString(repl)
		off += idx + len(lowerFind)
	}
}

func toTitleCase(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	startWord := true
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if startWord {
				b.WriteRune(unicode.ToTitle(r))
				startWord = false
			} else {
				b.WriteRune(unicode.ToLower(r))
			}
		} else {
			b.WriteRune(r)
			startWord = true
		}
	}
	return b.String()
}
