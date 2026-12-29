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

	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

const (
	EncodingAuto      = "AUTO"
	EncodingUTF8      = "UTF-8"
	EncodingGB18030   = "GB18030"
	EncodingShiftJIS  = "Shift-JIS"
	EncodingEUCJP     = "EUC-JP"
	EncodingISO2022JP = "ISO-2022-JP"
	EncodingBig5      = "Big5"
	EncodingEUCKR     = "EUC-KR"
	EncodingCP437     = "CP437"
	EncodingCP850     = "CP850"
	EncodingWin1252   = "Windows-1252"
	EncodingWin1250   = "Windows-1250"
	EncodingWin1251   = "Windows-1251"
	EncodingCP866     = "CP866"
	EncodingKOI8R     = "KOI8-R"
	EncodingMacintosh = "Macintosh"
)

// SupportedEncodings lists selectable character sets in UI and CLI order.
func SupportedEncodings() []string {
	return []string{
		EncodingAuto,
		EncodingUTF8,
		EncodingGB18030,
		EncodingShiftJIS,
		EncodingEUCJP,
		EncodingISO2022JP,
		EncodingBig5,
		EncodingEUCKR,
		EncodingWin1252,
		EncodingCP850,
		EncodingCP437,
		EncodingWin1251,
		EncodingCP866,
		EncodingKOI8R,
		EncodingWin1250,
		EncodingMacintosh,
	}
}

func decoderFor(name string) *encoding.Decoder {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "GB18030", "GBK", "GB2312", "CP936":
		return simplifiedchinese.GB18030.NewDecoder()
	case "SHIFT-JIS", "SHIFT_JIS", "SJIS", "CP932":
		return japanese.ShiftJIS.NewDecoder()
	case "EUC-JP", "EUCJP":
		return japanese.EUCJP.NewDecoder()
	case "ISO-2022-JP", "ISO2022JP", "JIS":
		return japanese.ISO2022JP.NewDecoder()
	case "BIG5", "CP950":
		return traditionalchinese.Big5.NewDecoder()
	case "EUC-KR", "EUCKR", "CP949":
		return korean.EUCKR.NewDecoder()
	case "CP866", "IBM866":
		return charmap.CodePage866.NewDecoder()
	case "WINDOWS-1251", "CP1251":
		return charmap.Windows1251.NewDecoder()
	case "KOI8-R", "KOI8R":
		return charmap.KOI8R.NewDecoder()
	case "CP850", "IBM850":
		return charmap.CodePage850.NewDecoder()
	case "WINDOWS-1250", "CP1250":
		return charmap.Windows1250.NewDecoder()
	case "MACINTOSH", "MACROMAN":
		return charmap.Macintosh.NewDecoder()
	case "CP437", "IBM437":
		return charmap.CodePage437.NewDecoder()
	case "WINDOWS-1252", "CP1252", "LATIN1", "ISO-8859-1":
		return charmap.Windows1252.NewDecoder()
	default:
		return nil
	}
}

func hasISO2022JPEscape(b []byte) bool {
	if simd.IndexByte(b, 0x1b) < 0 {
		return false
	}
	for i := 0; i+2 < len(b); i++ {
		if b[i] != 0x1b {
			continue
		}
		switch b[i+1] {
		case '$':
			if b[i+2] == 'B' || b[i+2] == '@' {
				return true
			}
			if b[i+2] == '(' && i+3 < len(b) && b[i+3] == 'D' {
				return true
			}
		case '(':
			if b[i+2] == 'J' || b[i+2] == 'I' {
				return true
			}
		}
	}
	return false
}

// DetectBest inspects raw non-ASCII or 7-bit ISO-2022-JP filename slices across an archive
// and selects the highest-scoring character encoding.
func DetectBest(entries []vfs.Entry) string {
	var (
		samples     [][]byte
		iso2022Hits int
	)
	for i := range entries {
		raw := entries[i].RawName
		if len(raw) == 0 {
			continue
		}
		if hasISO2022JPEscape(raw) {
			iso2022Hits++
			samples = append(samples, raw)
			if len(samples) >= 256 {
				break
			}
			continue
		}
		if entries[i].Flags&vfs.EntryFlagRawUTF8 != 0 && utf8.Valid(raw) {
			continue
		}
		if hasHighBytes(raw) {
			samples = append(samples, raw)
			if len(samples) >= 256 {
				break
			}
		}
	}
	if len(samples) == 0 {
		return EncodingUTF8
	}

	scratch := make([]byte, 1024)
	if iso2022Hits > 0 && validISO2022JPSamples(samples, &scratch) {
		return EncodingISO2022JP
	}

	allValidUTF8 := true
	for _, s := range samples {
		if !utf8.Valid(s) {
			allValidUTF8 = false
			break
		}
	}

	utf8Baseline := -1_000_000
	if allValidUTF8 {
		if !looksSuspiciousUTF8(samples) {
			return EncodingUTF8
		}
		utf8Baseline = scoreUTF8Samples(samples)
	}

	candidates := []string{
		EncodingGB18030,
		EncodingShiftJIS,
		EncodingEUCJP,
		EncodingBig5,
		EncodingEUCKR,
		EncodingWin1251,
		EncodingCP866,
		EncodingWin1252,
		EncodingCP437,
		EncodingCP850,
	}
	bestName := EncodingCP437
	bestScore := -1_000_000
	if allValidUTF8 {
		bestName = EncodingUTF8
		bestScore = utf8Baseline
	}
	for _, cand := range candidates {
		sc := scoreCandidateWithBuf(cand, samples, &scratch)
		if sc > bestScore {
			bestScore = sc
			bestName = cand
		}
	}
	return bestName
}

func validISO2022JPSamples(samples [][]byte, scratch *[]byte) bool {
	dec := japanese.ISO2022JP.NewDecoder()
	checked := 0
	for _, raw := range samples {
		if !hasISO2022JPEscape(raw) {
			continue
		}
		checked++
		out, ok := decodeIntoScratch(dec, raw, scratch)
		if !ok {
			return false
		}
		for pos := 0; pos < len(out); {
			r, w := utf8.DecodeRune(out[pos:])
			if r == utf8.RuneError {
				return false
			}
			pos += w
		}
	}
	return checked > 0
}

// looksSuspiciousUTF8 guards the allValidUTF8 fast-path when EntryFlagRawUTF8 is unset against
// accidental 2-byte GBK/EUC-KR/EUC-JP/Shift-JIS byte collisions that decode to C1 controls,
// Latin-Extended-B/IPA/Modifier mojibake, archaic Cyrillic, or isolated accented runs lacking ASCII words.
func looksSuspiciousUTF8(samples [][]byte) bool {
	for _, raw := range samples {
		hasASCIIWordLetter := false
		hasAccentedLatin := false
		scriptMask := 0
		stemEnd := len(raw)
		for idx := len(raw) - 1; idx >= 0; idx-- {
			if raw[idx] == '/' || raw[idx] == '\\' {
				break
			}
			if raw[idx] == '.' {
				stemEnd = idx
				break
			}
		}

		for pos := 0; pos < len(raw); {
			r, w := utf8.DecodeRune(raw[pos:])
			inStem := pos < stemEnd
			pos += w
			if r == utf8.RuneError {
				return true
			}
			if r < 0x80 {
				if inStem && isASCIILatin(r) {
					hasASCIIWordLetter = true
				}
				continue
			}
			// C1 control characters (U+0080..U+009F) never appear in genuine UTF-8 filenames.
			if r >= 0x0080 && r <= 0x009F {
				return true
			}
			// Latin-1 symbols/fractions (U+00A1..U+00BF), Latin-Extended-B / IPA / Spacing Modifiers / Combining Marks,
			// and archaic Cyrillic (U+0460..U+04FF) are classic 2-byte [0xC2..0xD3][0x80..0xBF] collisions.
			if (r >= 0x00A1 && r <= 0x00BF) || (r >= 0x0180 && r <= 0x036F) || (r >= 0x0460 && r <= 0x04FF) {
				return true
			}
			if isAccentedLatin(r) {
				hasAccentedLatin = true
				scriptMask |= 1
			} else if isCyrillic(r) {
				scriptMask |= 2
			} else if r >= 0x0370 && r <= 0x03FF {
				scriptMask |= 4 // Greek
			} else if r >= 0x0530 && r <= 0x07FF {
				scriptMask |= 8 // Armenian / Hebrew / Arabic / Syriac / Thaana (2-byte UTF-8 tail blocks)
			}
		}
		if hasAccentedLatin && !hasASCIIWordLetter {
			return true
		}
		// Multiple unrelated 2-byte alphabetic scripts in the same filename strongly indicate mojibake.
		if popCount4(scriptMask) >= 2 {
			return true
		}
	}
	return false
}

func popCount4(m int) int {
	c := 0
	for m != 0 {
		c += m & 1
		m >>= 1
	}
	return c
}

func hasHighBytes(b []byte) bool {
	return !simd.IsValidASCII(b)
}

func decodeIntoScratch(dec *encoding.Decoder, raw []byte, scratch *[]byte) ([]byte, bool) {
	dec.Reset()
	dst := *scratch
	if need := len(raw)*4 + 32; need > len(dst) {
		dst = make([]byte, need)
		*scratch = dst
	}
	nDst, nSrc, err := dec.Transform(dst, raw, true)
	if err != nil || nSrc != len(raw) {
		return nil, false
	}
	out := dst[:nDst]
	if !utf8.Valid(out) {
		return nil, false
	}
	return out, true
}

func scoreUTF8Samples(samples [][]byte) int {
	totalPts := 0
	totalBytes := 0
	var runeStack [256]rune
	for _, raw := range samples {
		high := countHighBytes(raw)
		if high == 0 {
			continue
		}
		totalBytes += high
		runes := decodeRunesNoAlloc(raw, runeStack[:0])
		pts := scoreDecodedRunes(EncodingUTF8, runes)
		for _, r := range runes {
			// Penalize IPA / Latin-Ext-B / Spacing Modifiers / isolated rare 2-byte blocks in UTF-8 collision checks.
			if (r >= 0x0180 && r <= 0x036F) || (r >= 0x0460 && r <= 0x04FF) {
				pts -= 35
			}
		}
		totalPts += pts
	}
	if totalBytes == 0 {
		return 0
	}
	return (totalPts * 100) / totalBytes
}

func scoreCandidate(encName string, samples [][]byte) int {
	scratch := make([]byte, 1024)
	return scoreCandidateWithBuf(encName, samples, &scratch)
}

func scoreCandidateWithBuf(encName string, samples [][]byte, scratch *[]byte) int {
	dec := decoderFor(encName)
	if dec == nil {
		return -1_000_000
	}
	var (
		totalPts   int
		totalBytes int
		runeStack  [256]rune
	)
	for _, raw := range samples {
		high := countHighBytes(raw)
		if high == 0 {
			continue
		}
		out, ok := decodeIntoScratch(dec, raw, scratch)
		if !ok {
			totalPts -= 500 * high
			totalBytes += high
			continue
		}

		runes := decodeRunesNoAlloc(out, runeStack[:0])
		effBytes, frameAdj := framingAdjustment(encName, raw, runes, high)
		pts := scoreDecodedRunes(encName, runes) + frameAdj

		totalPts += pts
		totalBytes += max(effBytes, 1)
	}
	if totalBytes == 0 {
		return -1_000_000
	}
	return (totalPts * 100) / totalBytes
}

func countHighBytes(b []byte) int {
	n := 0
	for _, c := range b {
		if c >= 0x80 {
			n++
		}
	}
	return n
}

func decodeRunesNoAlloc(utf8Bytes []byte, buf []rune) []rune {
	for pos := 0; pos < len(utf8Bytes); {
		r, w := utf8.DecodeRune(utf8Bytes[pos:])
		buf = append(buf, r)
		pos += w
	}
	return buf
}

// framingAdjustment computes the effective non-ASCII byte count consumed by multibyte sequences
// and applies byte-level table-tier adjustments (penalizing GB18030 ASCII trail stealing and rare Level-2 blocks).
func framingAdjustment(encName string, raw []byte, runes []rune, highBytes int) (effBytes int, adj int) {
	effBytes = highBytes
	switch encName {
	case EncodingGB18030:
		for i := 0; i < len(raw); {
			b0 := raw[i]
			if b0 < 0x80 {
				i++
				continue
			}
			if b0 < 0x81 || b0 > 0xFE || i+1 >= len(raw) {
				adj -= 200
				i++
				continue
			}
			b1 := raw[i+1]
			switch {
			case b1 >= 0x30 && b1 <= 0x39:
				effBytes += 2
				adj -= 45
				i += 4
			case b1 >= 0x40 && b1 <= 0x7E:
				effBytes++
				adj -= 38
				prevASCII := i > 0 && isASCIILatin(rune(raw[i-1]))
				nextASCII := i+2 < len(raw) && (isASCIILatin(rune(raw[i+2])) || raw[i+2] == '.')
				if isASCIILatin(rune(b1)) || b1 == '\\' || prevASCII || nextASCII {
					adj -= 55
				}
				i += 2
			case b1 >= 0x80 && b1 <= 0xFE && b1 != 0x7F:
				switch {
				case b0 >= 0xB0 && b0 <= 0xD7 && b1 >= 0xA1:
					adj += 6 // GB2312 Level-1 primary Simplified Chinese block
				case b0 >= 0xD8 && b0 <= 0xF7 && b1 >= 0xA1:
					adj -= 36 // GB2312 Level-2 uncommon radical-ordered block
				default:
					adj -= 42 // GBK/3 & GBK/4 non-GB2312 rare extension / symbol rows
				}
				i += 2
			default:
				adj -= 200
				i++
			}
		}

	case EncodingEUCJP:
		for i := 0; i+1 < len(raw); {
			b0 := raw[i]
			if b0 < 0x80 {
				i++
				continue
			}
			if b0 == 0x8E {
				// JIS X 0201 half-width Katakana SS2 prefix
				adj -= 30
				i += 2
				continue
			}
			if b0 == 0x8F {
				// JIS X 0212 3-byte supplemental Kanji SS3 prefix
				adj -= 30
				i += 3
				continue
			}
			// JIS X 0208 Level-2 uncommon Kanji rows (0xD0..0xF4) vs Level-1 / Kana (0xA4..0xCF)
			if b0 >= 0xD0 && b0 <= 0xF4 {
				adj -= 28
			}
			i += 2
		}

	case EncodingBig5:
		nonASCIIRunes := 0
		for _, r := range runes {
			if r >= 0x80 {
				nonASCIIRunes++
			}
		}
		if nonASCIIRunes*2 > effBytes {
			effBytes = nonASCIIRunes * 2
		}
		for i := 0; i+1 < len(raw); {
			b0 := raw[i]
			if b0 < 0x80 {
				i++
				continue
			}
			b1 := raw[i+1]
			// Penalize swallowing an ASCII Latin trail byte immediately after an ASCII Latin word prefix (e.g. "Pr\xfcfung").
			if b1 >= 0x40 && b1 <= 0x7E && i > 0 && isASCIILatin(rune(raw[i-1])) && isASCIILatin(rune(b1)) {
				adj -= 45
			}
			// Big5 Level-2 rare characters (0xC9..0xF9) vs Level-1 everyday Traditional Chinese (0xA4..0xC6).
			if b0 >= 0xC9 && b0 <= 0xF9 {
				adj -= 28
			}
			i += 2
		}

	case EncodingShiftJIS:
		wideRunes := 0
		for _, r := range runes {
			if r >= 0x80 && !(r >= 0xFF61 && r <= 0xFF9F) {
				wideRunes++
			}
		}
		if wideRunes*2 > effBytes {
			effBytes = wideRunes * 2
		}
		for i := 0; i < len(raw); {
			b0 := raw[i]
			if b0 < 0x80 || (b0 >= 0xA1 && b0 <= 0xDF) {
				i++
				continue
			}
			if i+1 < len(raw) {
				b1 := raw[i+1]
				if b1 >= 0x40 && b1 <= 0x7E && i > 0 && isASCIILatin(rune(raw[i-1])) && isASCIILatin(rune(b1)) {
					adj -= 45
				}
				// JIS X 0208 Level-2 / IBM extension lead bytes (0xE0..0xFC) vs Level-1 / Kana (0x81..0x9F).
				if b0 >= 0xE5 {
					adj -= 24
				}
				i += 2
			} else {
				i++
			}
		}

	case EncodingEUCKR:
		nonASCIIRunes := 0
		for _, r := range runes {
			if r >= 0x80 {
				nonASCIIRunes++
			}
		}
		if nonASCIIRunes*2 > effBytes {
			effBytes = nonASCIIRunes * 2
		}
		for i := 0; i+1 < len(raw); {
			b0 := raw[i]
			if b0 < 0x80 {
				i++
				continue
			}
			b1 := raw[i+1]
			if b1 >= 0x41 && b1 <= 0x7A && i > 0 && isASCIILatin(rune(raw[i-1])) && isASCIILatin(rune(b1)) {
				adj -= 45
			}
			i += 2
		}
	}
	return effBytes, adj
}

func scoreDecodedRunes(encName string, runes []rune) int {
	pts := 0
	isJapanese := encName == EncodingShiftJIS || encName == EncodingEUCJP || encName == EncodingISO2022JP
	n := len(runes)

	for k, r := range runes {
		if r < 0x80 {
			if r < 0x20 || r == 0x7F {
				pts -= 160
			}
			continue
		}
		var prevR, nextR rune
		if k > 0 {
			prevR = runes[k-1]
		}
		if k+1 < n {
			nextR = runes[k+1]
		}

		switch {
		case r == utf8.RuneError:
			pts -= 200
		case r >= 0x0080 && r <= 0x009F:
			pts -= 160
		case r >= 0xE000 && r <= 0xF8FF:
			pts -= 140
		case r >= 0x2500 && r <= 0x259F:
			// Box-drawing & block elements in CP437 / CP866 are almost always mojibake in filenames.
			pts -= 50
		case r >= 0x2200 && r <= 0x23FF:
			// Mathematical operators & technical symbols in CP437 / CP866.
			pts -= 35
		case r >= 0xFF61 && r <= 0xFF9F:
			// Half-width Katakana single-byte mappings are almost always multibyte mojibake.
			pts -= 40
		case (r >= 0x3040 && r <= 0x309F) || (r >= 0x30A0 && r <= 0x30FF):
			// Hiragana & full-width Katakana.
			if isJapanese || encName == EncodingUTF8 {
				pts += 102
			} else {
				pts += 52
			}
		case r >= 0xAC00 && r <= 0xD7A3:
			// Hangul Syllables (U+AC00..U+D7A3) with Korean phonotactic frequency check.
			if isNaturalKoreanSyllable(r) {
				pts += 98
			} else {
				pts += 48
			}
		case r >= 0x4E00 && r <= 0x9FFF:
			// Core CJK Unified Ideographs.
			if encName == EncodingEUCKR {
				pts += 22
			} else {
				pts += 90
			}
		case (r >= 0x3400 && r <= 0x4DBF) || (r >= 0xF900 && r <= 0xFAFF) || r >= 0x20000:
			// Rare CJK Extension-A / Compatibility / Supplemental planes.
			pts += 18
		case (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF01 && r <= 0xFF5E):
			pts += 56
		case isCyrillic(r):
			if isASCIILatin(prevR) || isASCIILatin(nextR) {
				pts -= 30
			} else if isCyrillicLower(prevR) && isCyrillicUpper(r) {
				pts += 6
			} else if isCyrillicLower(r) || isCyrillicLower(nextR) {
				pts += 40
			} else {
				pts += 24
			}
		case isAccentedLatin(r):
			lo := k
			for lo > 0 && (isASCIILatin(runes[lo-1]) || isAccentedLatin(runes[lo-1])) {
				lo--
			}
			hi := k + 1
			for hi < n && (isASCIILatin(runes[hi]) || isAccentedLatin(runes[hi])) {
				hi++
			}
			hasASCII := false
			for m := lo; m < hi; m++ {
				if isASCIILatin(runes[m]) {
					hasASCII = true
					break
				}
			}
			accRun := 1
			for m := k - 1; m >= lo && isAccentedLatin(runes[m]); m-- {
				accRun++
			}
			for m := k + 1; m < hi && isAccentedLatin(runes[m]); m++ {
				accRun++
			}
			if hasASCII && accRun <= 2 {
				pts += 42
			} else if accRun <= 2 {
				pts += 16
			} else {
				pts -= 15
			}
		case unicode.IsLetter(r):
			pts += 8
		default:
			pts -= 14
		}
	}
	return pts
}

func isASCIILatin(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z')
}

func isAccentedLatin(r rune) bool {
	return r >= 0x00C0 && r <= 0x017F && r != 0x00D7 && r != 0x00F7
}

func isCyrillicUpper(r rune) bool {
	return (r >= 0x0410 && r <= 0x042F) || r == 0x0401
}

func isCyrillicLower(r rune) bool {
	return (r >= 0x0430 && r <= 0x044F) || r == 0x0451
}

func isCyrillic(r rune) bool {
	return isCyrillicUpper(r) || isCyrillicLower(r)
}

func isNaturalKoreanSyllable(r rune) bool {
	idx := r - 0xAC00
	jong := idx % 28
	jung := (idx / 28) % 21
	cho := idx / (28 * 21)

	switch jong {
	case 0, 1, 4, 8, 16, 17, 19, 20, 21:
	default:
		return false
	}
	switch jung {
	case 0, 1, 2, 4, 5, 6, 8, 9, 11, 12, 13, 14, 17, 18, 19, 20:
	default:
		return false
	}
	// Double-tense initial consonants (kk, tt, pp, jj) are infrequent compared to plain/aspirated initials.
	if cho == 1 || cho == 4 || cho == 8 || cho == 13 {
		return false
	}
	return true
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
			if len(e.RawName) == 0 {
				continue
			}
			// Zero-allocation fast skip ONLY when target is UTF-8, RawName needs no slash normalization,
			// and e.Path already equals RawName (preserving clean restoration when switching GB18030 -> UTF-8).
			if isUTF8 && e.RawName[0] != '/' && simd.IndexByte(e.RawName, '\\') < 0 && string(e.RawName) == e.Path {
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
		raw := entries[i].RawName
		if !hasHighBytes(raw) && !hasISO2022JPEscape(raw) && len(entries) > maxLines {
			continue
		}
		cur := entries[i].Path
		next := cur
		if len(raw) > 0 {
			next = DecodeRawPath(raw, resolved)
		}
		left = append(left, cur)
		right = append(right, next)
		if len(left) >= maxLines {
			break
		}
	}
	if len(left) == 0 {
		for i := 0; i < len(entries) && i < maxLines; i++ {
			cur := entries[i].Path
			next := cur
			if len(entries[i].RawName) > 0 {
				next = DecodeRawPath(entries[i].RawName, resolved)
			}
			left = append(left, cur)
			right = append(right, next)
		}
	}
	return strings.Join(left, "\n"), strings.Join(right, "\n"), resolved
}
