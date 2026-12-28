// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package charset

import (
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/scriptk1d/packvector/pkg/vfs"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

const (
	EncodingAuto     = "AUTO"
	EncodingUTF8     = "UTF-8"
	EncodingGB18030  = "GB18030"
	EncodingShiftJIS = "Shift-JIS"
	EncodingBig5     = "Big5"
	EncodingEUCKR    = "EUC-KR"
	EncodingCP437    = "CP437"
	EncodingWin1252  = "Windows-1252"
)

// SupportedEncodings lists selectable character sets in UI and CLI order.
func SupportedEncodings() []string {
	return []string{
		EncodingAuto,
		EncodingUTF8,
		EncodingGB18030,
		EncodingShiftJIS,
		EncodingBig5,
		EncodingEUCKR,
		EncodingCP437,
		EncodingWin1252,
	}
}

func decoderFor(name string) *encoding.Decoder {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "GB18030", "GBK", "GB2312":
		return simplifiedchinese.GB18030.NewDecoder()
	case "SHIFT-JIS", "SHIFT_JIS", "SJIS", "CP932":
		return japanese.ShiftJIS.NewDecoder()
	case "BIG5":
		return traditionalchinese.Big5.NewDecoder()
	case "EUC-KR", "CP949":
		return korean.EUCKR.NewDecoder()
	case "CP437", "IBM437":
		return charmap.CodePage437.NewDecoder()
	case "WINDOWS-1252", "CP1252", "LATIN1":
		return charmap.Windows1252.NewDecoder()
	default:
		return nil
	}
}

// DetectBest inspects raw non-ASCII filename slices across an archive and selects
// the highest-scoring character encoding.
func DetectBest(entries []vfs.Entry) string {
	var samples [][]byte
	for i := range entries {
		if entries[i].Flags&vfs.EntryFlagRawUTF8 != 0 && utf8.Valid(entries[i].RawName) {
			continue
		}
		if hasHighBytes(entries[i].RawName) {
			samples = append(samples, entries[i].RawName)
			if len(samples) >= 256 {
				break
			}
		}
	}
	if len(samples) == 0 {
		return EncodingUTF8
	}

	allValidUTF8 := true
	for _, s := range samples {
		if !utf8.Valid(s) {
			allValidUTF8 = false
			break
		}
	}
	if allValidUTF8 {
		return EncodingUTF8
	}

	candidates := []string{
		EncodingGB18030,
		EncodingShiftJIS,
		EncodingBig5,
		EncodingEUCKR,
		EncodingCP437,
	}
	bestName := EncodingCP437
	bestScore := -1_000_000
	for _, cand := range candidates {
		sc := scoreCandidate(cand, samples)
		if sc > bestScore {
			bestScore = sc
			bestName = cand
		}
	}
	return bestName
}

func hasHighBytes(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return true
		}
	}
	return false
}

func scoreCandidate(encName string, samples [][]byte) int {
	dec := decoderFor(encName)
	if dec == nil {
		return -1_000_000
	}
	var score int
	for _, raw := range samples {
		out, err := dec.Bytes(raw)
		if err != nil || !utf8.Valid(out) {
			score -= 500
			continue
		}
		for _, r := range string(out) {
			switch {
			case r == utf8.RuneError:
				score -= 120
			case r < 0x20:
				score -= 80
			case r >= 0xFF61 && r <= 0xFF9F:
				// Half-width Katakana single-byte mappings are almost always GB18030/Big5 mojibake.
				score -= 18
			case unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul):
				score += 40
			case unicode.IsLetter(r) || unicode.IsDigit(r):
				score += 8
			case unicode.IsPunct(r) || r == ' ' || r == '/' || r == '.' || r == '_' || r == '-':
				score += 4
			default:
				score -= 3
			}
		}
	}
	return score
}

// DecodeRawPath converts raw archive filename bytes into a normalized UTF-8 slash path.
func DecodeRawPath(raw []byte, encName string) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	upper := strings.ToUpper(strings.TrimSpace(encName))
	if upper == "" || upper == EncodingUTF8 || upper == EncodingAuto {
		s = string(raw)
	} else if dec := decoderFor(encName); dec != nil {
		if out, err := dec.Bytes(raw); err == nil {
			s = string(out)
		} else {
			s = string(raw)
		}
	} else {
		s = string(raw)
	}
	return strings.TrimPrefix(strings.ReplaceAll(s, "\\", "/"), "/")
}

// ApplyEntries re-decodes Entry.Path across entries in-place without disk access,
// utilizing multi-core workers on large archives and returning the resolved encoding and modified count.
func ApplyEntries(entries []vfs.Entry, requested string) (resolved string, changed int) {
	resolved = requested
	if resolved == "" || strings.EqualFold(resolved, EncodingAuto) {
		resolved = DetectBest(entries)
	}
	isUTF8 := strings.EqualFold(resolved, EncodingUTF8)

	processRange := func(sub []vfs.Entry) int {
		localChanged := 0
		for i := range sub {
			e := &sub[i]
			if isUTF8 && e.Path != "" && !strings.ContainsRune(e.Path, '\\') && e.Path[0] != '/' &&
				(e.Flags&vfs.EntryFlagRawUTF8 != 0 || utf8.Valid(e.RawName)) {
				continue
			}
			next := DecodeRawPath(e.RawName, resolved)
			if next != e.Path {
				e.Path = next
				localChanged++
			}
		}
		return localChanged
	}

	n := len(entries)
	workers := max(runtime.GOMAXPROCS(0), 1)
	if n < 2048 || workers <= 1 {
		return resolved, processRange(entries)
	}

	var totalChanged atomic.Int64
	chunkSize := (n + workers - 1) / workers
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		lo := w * chunkSize
		if lo >= n {
			break
		}
		hi := min(lo+chunkSize, n)
		wg.Add(1)
		go func(sub []vfs.Entry) {
			defer wg.Done()
			if c := processRange(sub); c > 0 {
				totalChanged.Add(int64(c))
			}
		}(entries[lo:hi])
	}
	wg.Wait()
	return resolved, int(totalChanged.Load())
}

// PreviewDiff builds newline-separated before/after path lists for non-ASCII filenames
// so the UI DiffViewer can preview encoding changes before applying or extracting.
func PreviewDiff(entries []vfs.Entry, targetEncoding string, maxLines int) (beforeText, afterText, resolved string) {
	resolved = targetEncoding
	if resolved == "" || strings.EqualFold(resolved, EncodingAuto) {
		resolved = DetectBest(entries)
	}
	if maxLines <= 0 {
		maxLines = 80
	}
	var left, right []string
	for i := range entries {
		if !hasHighBytes(entries[i].RawName) && len(entries) > maxLines {
			continue
		}
		cur := entries[i].Path
		next := DecodeRawPath(entries[i].RawName, resolved)
		left = append(left, cur)
		right = append(right, next)
		if len(left) >= maxLines {
			break
		}
	}
	if len(left) == 0 {
		for i := 0; i < len(entries) && i < maxLines; i++ {
			left = append(left, entries[i].Path)
			right = append(right, DecodeRawPath(entries[i].RawName, resolved))
		}
	}
	return strings.Join(left, "\n"), strings.Join(right, "\n"), resolved
}
