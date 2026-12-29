// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func isRichDocumentExt(ext string) bool {
	switch ext {
	case ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".pdf":
		return true
	default:
		return false
	}
}

// entryBadgeIconAndColor resolves a crisp vector icon and semantic tint for archive rows and grid cards.
func entryBadgeIconAndColor(r engine.EntryRow) (*ui.SVG, s.Color) {
	if r.IsDir {
		if r.Key == ParentNavRowKey {
			return icons.FolderOpen, s.Palette.Accent
		}
		return icons.Folder, s.Palette.Accent
	}
	if r.Flags&vfs.EntryFlagEncrypted != 0 {
		return icons.Lock, s.Hex("#f59e0b")
	}
	if r.Flags&vfs.EntryFlagNestedHint != 0 {
		return icons.ArchiveZip, s.Hex("#10b981")
	}
	ext := strings.ToLower(path.Ext(r.FullPath))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico":
		return icons.Display, s.Hex("#38bdf8")
	case ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".txz", ".zst", ".lz4", ".iso", ".wim", ".cab", ".lzh", ".arj":
		return icons.ArchiveZip, s.Hex("#10b981")
	case ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".md", ".markdown", ".txt", ".rtf", ".csv":
		return icons.Note, s.Hex("#a78bfa")
	case ".exe", ".dll", ".so", ".dylib", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".msi":
		return icons.Terminal, s.Hex("#34d399")
	case ".pem", ".crt", ".cer", ".key", ".pub", ".asc", ".sig", ".p12", ".pfx":
		return icons.Key, s.Hex("#fb7185")
	case ".go", ".rs", ".py", ".js", ".ts", ".jsx", ".tsx", ".c", ".cpp", ".h", ".java", ".json", ".yaml", ".yml", ".toml", ".xml", ".sql":
		return icons.Outline, s.Hex("#f59e0b")
	}
	if strings.Contains(r.ModeStr, "x") {
		return icons.Terminal, s.Hex("#34d399")
	}
	return icons.File, s.Palette.TextMuted
}

// ExtractRichDocumentPreview renders an in-memory structural & text preview for OOXML, ODF, PDF, and SVG files
// without launching external tools or writing temporary files.
func ExtractRichDocumentPreview(ext string, data []byte) (kind PreviewKind, lang string, text string, badgeInfo string, handled bool) {
	switch ext {
	case ".docx":
		if body, stats := extractDocxMarkdown(data); body != "" {
			return PreviewMarkdown, "markdown", body, stats, true
		}
	case ".xlsx":
		if body, stats := extractXlsxMarkdown(data); body != "" {
			return PreviewMarkdown, "markdown", body, stats, true
		}
	case ".pptx":
		if body, stats := extractPptxMarkdown(data); body != "" {
			return PreviewMarkdown, "markdown", body, stats, true
		}
	case ".odt", ".ods", ".odp":
		if body, stats := extractODFMarkdown(ext, data); body != "" {
			return PreviewMarkdown, "markdown", body, stats, true
		}
	case ".pdf":
		body, stats := extractPDFMarkdown(data)
		return PreviewMarkdown, "markdown", body, stats, true
	case ".svg":
		info := inspectSVGMetadata(data)
		if info != "" {
			return PreviewCode, "xml", capPreviewTextForInstantUI(data), info, true
		}
	}
	return "", "", "", "", false
}

func readZipMemberBytes(zr *zip.Reader, target string, maxBytes int64) ([]byte, bool) {
	for _, f := range zr.File {
		if f.Name == target {
			rc, err := f.Open()
			if err != nil {
				return nil, false
			}
			b, err := io.ReadAll(io.LimitReader(rc, maxBytes))
			_ = rc.Close()
			if err != nil {
				return nil, false
			}
			return b, true
		}
	}
	return nil, false
}

func extractDocxMarkdown(data []byte) (string, string) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", ""
	}
	docXML, ok := readZipMemberBytes(zr, "word/document.xml", 4<<20)
	if !ok {
		return "", ""
	}

	dec := xml.NewDecoder(bytes.NewReader(docXML))
	var paragraphs []string
	var curPara strings.Builder
	var curStyle string
	inText := false
	inTable := false
	var tableRows [][]string
	var curRow []string
	var curCell strings.Builder

	flushPara := func() {
		line := strings.TrimSpace(curPara.String())
		curPara.Reset()
		if line == "" {
			curStyle = ""
			return
		}
		if strings.HasPrefix(strings.ToLower(curStyle), "heading") {
			lvl := 2
			if len(curStyle) > 7 {
				if n, pErr := strconv.Atoi(curStyle[7:8]); pErr == nil && n >= 1 && n <= 4 {
					lvl = n
				}
			}
			paragraphs = append(paragraphs, strings.Repeat("#", lvl)+" "+line)
		} else {
			paragraphs = append(paragraphs, line)
		}
		curStyle = ""
	}

	for {
		tok, tErr := dec.Token()
		if tErr != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "tbl":
				inTable = true
				tableRows = nil
			case "tr":
				if inTable {
					curRow = nil
				}
			case "tc":
				if inTable {
					curCell.Reset()
				}
			case "pStyle":
				for _, a := range t.Attr {
					if a.Name.Local == "val" {
						curStyle = a.Value
					}
				}
			case "t", "delText":
				inText = true
			case "tab":
				if inTable {
					curCell.WriteByte(' ')
				} else {
					curPara.WriteByte(' ')
				}
			case "br":
				if inTable {
					curCell.WriteByte(' ')
				} else {
					curPara.WriteByte('\n')
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t", "delText":
				inText = false
			case "p":
				if inTable {
					if curCell.Len() > 0 && !strings.HasSuffix(curCell.String(), " ") {
						curCell.WriteByte(' ')
					}
				} else {
					flushPara()
				}
			case "tc":
				if inTable {
					val := strings.ReplaceAll(strings.TrimSpace(curCell.String()), "|", "\\|")
					curRow = append(curRow, val)
					curCell.Reset()
				}
			case "tr":
				if inTable && len(curRow) > 0 {
					tableRows = append(tableRows, curRow)
					curRow = nil
				}
			case "tbl":
				if inTable && len(tableRows) > 0 {
					paragraphs = append(paragraphs, formatMarkdownTable(tableRows, 40))
				}
				inTable = false
				tableRows = nil
			}
		case xml.CharData:
			if inText {
				if inTable {
					curCell.Write(t)
				} else {
					curPara.Write(t)
				}
			}
		}
	}
	flushPara()
	if len(paragraphs) == 0 {
		return "_Empty DOCX document body._", "DOCX · 0 paragraphs"
	}
	out := strings.Join(paragraphs, "\n\n")
	words := len(strings.Fields(out))
	return out, fmt.Sprintf("DOCX · %d paragraphs · %d words", len(paragraphs), words)
}

func formatMarkdownTable(rows [][]string, maxRows int) string {
	if len(rows) == 0 {
		return ""
	}
	cols := 0
	for _, r := range rows {
		if len(r) > cols {
			cols = len(r)
		}
	}
	if cols == 0 {
		return ""
	}
	limit := min(len(rows), maxRows)
	var sb strings.Builder
	for i := 0; i < limit; i++ {
		sb.WriteString("|")
		for c := 0; c < cols; c++ {
			cell := ""
			if c < len(rows[i]) {
				cell = rows[i][c]
			}
			sb.WriteString(" " + cell + " |")
		}
		sb.WriteByte('\n')
		if i == 0 {
			sb.WriteString("|")
			for c := 0; c < cols; c++ {
				sb.WriteString(" --- |")
			}
			sb.WriteByte('\n')
		}
	}
	if len(rows) > maxRows {
		sb.WriteString(fmt.Sprintf("\n_... %d additional rows omitted in preview._\n", len(rows)-maxRows))
	}
	return sb.String()
}

func parseXlsxSharedStrings(zr *zip.Reader) []string {
	raw, ok := readZipMemberBytes(zr, "xl/sharedStrings.xml", 4<<20)
	if !ok {
		return nil
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var out []string
	var cur strings.Builder
	inSI := false
	inT := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				inSI = true
				cur.Reset()
			case "t":
				if inSI {
					inT = true
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "si":
				out = append(out, cur.String())
				inSI = false
			}
		case xml.CharData:
			if inSI && inT {
				cur.Write(t)
			}
		}
	}
	return out
}

func xlsxColIndex(cellRef string) int {
	col := 0
	for i := 0; i < len(cellRef); i++ {
		ch := cellRef[i]
		if ch >= 'A' && ch <= 'Z' {
			col = col*26 + int(ch-'A'+1)
		} else if ch >= 'a' && ch <= 'z' {
			col = col*26 + int(ch-'a'+1)
		} else {
			break
		}
	}
	if col > 0 {
		return col - 1
	}
	return -1
}

func extractXlsxMarkdown(data []byte) (string, string) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", ""
	}
	shared := parseXlsxSharedStrings(zr)
	var sheetPaths []string
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "xl/worksheets/sheet") && strings.HasSuffix(f.Name, ".xml") {
			sheetPaths = append(sheetPaths, f.Name)
		}
	}
	slices.SortFunc(sheetPaths, compareNumericFileNames)
	if len(sheetPaths) == 0 {
		return "", ""
	}

	var sections []string
	totalRows := 0
	for idx, sp := range sheetPaths {
		if idx >= 8 {
			sections = append(sections, fmt.Sprintf("_... %d more worksheet(s) omitted._", len(sheetPaths)-idx))
			break
		}
		raw, ok := readZipMemberBytes(zr, sp, 4<<20)
		if !ok {
			continue
		}
		dec := xml.NewDecoder(bytes.NewReader(raw))
		var rows [][]string
		var curRow []string
		var cellType, cellRef string
		var curVal strings.Builder
		inV := false
		inInlineT := false

		for {
			tok, tErr := dec.Token()
			if tErr != nil {
				break
			}
			switch t := tok.(type) {
			case xml.StartElement:
				switch t.Name.Local {
				case "row":
					curRow = nil
				case "c":
					cellType = ""
					cellRef = ""
					curVal.Reset()
					for _, a := range t.Attr {
						switch a.Name.Local {
						case "t":
							cellType = a.Value
						case "r":
							cellRef = a.Value
						}
					}
				case "v":
					inV = true
				case "t":
					inInlineT = true
				}
			case xml.EndElement:
				switch t.Name.Local {
				case "v":
					inV = false
				case "t":
					inInlineT = false
				case "c":
					val := strings.TrimSpace(curVal.String())
					if cellType == "s" {
						if si, pErr := strconv.Atoi(val); pErr == nil && si >= 0 && si < len(shared) {
							val = shared[si]
						}
					}
					val = strings.ReplaceAll(strings.ReplaceAll(val, "\n", " "), "|", "\\|")
					colIdx := xlsxColIndex(cellRef)
					if colIdx < 0 || colIdx > 64 {
						colIdx = len(curRow)
					}
					for len(curRow) <= colIdx {
						curRow = append(curRow, "")
					}
					curRow[colIdx] = val
				case "row":
					if len(curRow) > 0 {
						rows = append(rows, curRow)
						if len(rows) >= 120 {
							goto doneSheet
						}
					}
				}
			case xml.CharData:
				if inV || inInlineT {
					curVal.Write(t)
				}
			}
		}
	doneSheet:
		totalRows += len(rows)
		tbl := formatMarkdownTable(rows, 80)
		if tbl == "" {
			tbl = "_Empty worksheet_"
		}
		sections = append(sections, fmt.Sprintf("## %s (%d rows)\n\n%s", strings.TrimSuffix(path.Base(sp), ".xml"), len(rows), tbl))
	}
	return strings.Join(sections, "\n\n"), fmt.Sprintf("XLSX · %d sheet(s) · %d rows", len(sheetPaths), totalRows)
}

func extractPptxMarkdown(data []byte) (string, string) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", ""
	}
	var slides []string
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "ppt/slides/slide") && strings.HasSuffix(f.Name, ".xml") {
			slides = append(slides, f.Name)
		}
	}
	slices.SortFunc(slides, compareNumericFileNames)
	if len(slides) == 0 {
		return "", ""
	}

	var sections []string
	for idx, sp := range slides {
		if idx >= 40 {
			sections = append(sections, fmt.Sprintf("_... %d additional slide(s) omitted._", len(slides)-idx))
			break
		}
		raw, ok := readZipMemberBytes(zr, sp, 1<<20)
		if !ok {
			continue
		}
		dec := xml.NewDecoder(bytes.NewReader(raw))
		var lines []string
		var curLine strings.Builder
		inT := false
		for {
			tok, tErr := dec.Token()
			if tErr != nil {
				break
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local == "t" {
					inT = true
				}
			case xml.EndElement:
				switch t.Name.Local {
				case "t":
					inT = false
				case "p":
					s := strings.TrimSpace(curLine.String())
					curLine.Reset()
					if s != "" {
						lines = append(lines, "- "+s)
					}
				}
			case xml.CharData:
				if inT {
					curLine.Write(t)
				}
			}
		}
		body := "_No text blocks on this slide._"
		if len(lines) > 0 {
			body = strings.Join(lines, "\n")
		}
		sections = append(sections, fmt.Sprintf("## Slide %d\n\n%s", idx+1, body))
	}
	return strings.Join(sections, "\n\n"), fmt.Sprintf("PPTX · %d slide(s)", len(slides))
}

func extractODFMarkdown(ext string, data []byte) (string, string) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", ""
	}
	contentXML, ok := readZipMemberBytes(zr, "content.xml", 4<<20)
	if !ok {
		return "", ""
	}
	dec := xml.NewDecoder(bytes.NewReader(contentXML))
	var blocks []string
	var cur strings.Builder
	depth := 0
	for {
		tok, tErr := dec.Token()
		if tErr != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "h", "p":
				depth++
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "h", "p":
				if depth > 0 {
					depth--
				}
				if txt := strings.TrimSpace(cur.String()); txt != "" {
					if t.Name.Local == "h" {
						blocks = append(blocks, "## "+txt)
					} else {
						blocks = append(blocks, txt)
					}
				}
				cur.Reset()
			}
		case xml.CharData:
			if depth > 0 {
				cur.Write(t)
			}
		}
	}
	if len(blocks) == 0 {
		return "_Empty OpenDocument container._", strings.ToUpper(strings.TrimPrefix(ext, ".")) + " · 0 blocks"
	}
	return strings.Join(blocks, "\n\n"), fmt.Sprintf("%s · %d paragraphs", strings.ToUpper(strings.TrimPrefix(ext, ".")), len(blocks))
}

func compareNumericFileNames(a, b string) int {
	na := extractTrailingNumber(a)
	nb := extractTrailingNumber(b)
	if na != nb {
		return na - nb
	}
	return strings.Compare(a, b)
}

func extractTrailingNumber(s string) int {
	base := strings.TrimSuffix(path.Base(s), path.Ext(s))
	i := len(base)
	for i > 0 && base[i-1] >= '0' && base[i-1] <= '9' {
		i--
	}
	if i < len(base) {
		if n, err := strconv.Atoi(base[i:]); err == nil {
			return n
		}
	}
	return 0
}

var (
	pdfVerRe    = regexp.MustCompile(`%PDF-(\d+\.\d+)`)
	pdfPageRe   = regexp.MustCompile(`/Type\s*/Page\b`)
	pdfInfoRe   = regexp.MustCompile(`/(Title|Author|Subject|Creator|Producer)\s*\(([^()\\]{1,180})\)`)
	pdfStreamRe = regexp.MustCompile(`(?s)stream\r?\n(.*?)\r?\n?endstream`)
)

func extractPDFMarkdown(data []byte) (string, string) {
	head := data
	if len(head) > 1024 {
		head = head[:1024]
	}
	ver := "1.x"
	if m := pdfVerRe.FindSubmatch(head); len(m) == 2 {
		ver = string(m[1])
	}
	pageCount := len(pdfPageRe.FindAllIndex(data, -1))
	metaLines := make([]string, 0, 5)
	seenMeta := make(map[string]bool)
	for _, m := range pdfInfoRe.FindAllSubmatch(data, 16) {
		k := string(m[1])
		v := strings.TrimSpace(string(m[2]))
		if v != "" && !seenMeta[k] {
			seenMeta[k] = true
			metaLines = append(metaLines, fmt.Sprintf("- **%s**: %s", k, v))
		}
	}

	var extractedText strings.Builder
	streams := pdfStreamRe.FindAllSubmatch(data, 64)
	for _, st := range streams {
		payload := st[1]
		if len(payload) == 0 {
			continue
		}
		decoded := payload
		if zr, zErr := zlib.NewReader(bytes.NewReader(payload)); zErr == nil {
			inf, rErr := io.ReadAll(io.LimitReader(zr, 256<<10))
			_ = zr.Close()
			if rErr == nil && len(inf) > 0 {
				decoded = inf
			}
		}
		txt := scanPDFTextOperators(decoded)
		if txt != "" {
			if extractedText.Len() > 0 {
				extractedText.WriteString("\n\n")
			}
			extractedText.WriteString(txt)
			if extractedText.Len() >= 32<<10 {
				break
			}
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("## PDF %s Document Summary\n\n", ver))
	if pageCount > 0 {
		sb.WriteString(fmt.Sprintf("- **Pages**: %d\n", pageCount))
	}
	sb.WriteString(fmt.Sprintf("- **Size**: %d bytes\n", len(data)))
	for _, ml := range metaLines {
		sb.WriteString(ml + "\n")
	}
	if body := strings.TrimSpace(extractedText.String()); body != "" {
		sb.WriteString("\n### Extracted Text Streams\n\n")
		sb.WriteString(body)
	} else {
		sb.WriteString("\n_No uncompressed or Flate-encoded literal text streams detected (document may use CID font glyphs or scanned raster images; inspect raw bytes via the Hex tab)._")
	}

	stats := fmt.Sprintf("PDF %s · %d page(s)", ver, max(pageCount, 1))
	return sb.String(), stats
}

func scanPDFTextOperators(stream []byte) string {
	var out strings.Builder
	n := len(stream)
	inString := false
	parenDepth := 0
	var cur strings.Builder
	lastWasWord := false

	flushToken := func() {
		s := strings.TrimSpace(cur.String())
		cur.Reset()
		if s == "" {
			return
		}
		printable := 0
		for _, r := range s {
			if unicode.IsPrint(r) {
				printable++
			}
		}
		if printable == 0 {
			return
		}
		if lastWasWord && out.Len() > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(s)
		lastWasWord = true
	}

	for i := 0; i < n; i++ {
		b := stream[i]
		if !inString {
			if b == '(' {
				inString = true
				parenDepth = 1
				cur.Reset()
			} else if b == 'T' && i+1 < n && (stream[i+1] == '*' || stream[i+1] == 'D' || stream[i+1] == 'd') {
				if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
					out.WriteByte('\n')
					lastWasWord = false
				}
			}
			continue
		}
		if b == '\\' && i+1 < n {
			i++
			nb := stream[i]
			switch nb {
			case 'n':
				cur.WriteByte('\n')
			case 'r':
				cur.WriteByte('\r')
			case 't':
				cur.WriteByte('\t')
			case '(', ')', '\\':
				cur.WriteByte(nb)
			default:
				cur.WriteByte(nb)
			}
			continue
		}
		if b == '(' {
			parenDepth++
			cur.WriteByte(b)
			continue
		}
		if b == ')' {
			parenDepth--
			if parenDepth <= 0 {
				inString = false
				// Only emit literals preceding Tj / ' / " / ] TJ operators when reasonable
				look := i + 1
				for look < n && (stream[look] == ' ' || stream[look] == '\t' || stream[look] == '\r' || stream[look] == '\n') {
					look++
				}
				if look+1 < n && stream[look] == 'T' && stream[look+1] == 'j' {
					flushToken()
				} else if bytes.Contains(stream[i:min(n, i+24)], []byte("TJ")) || bytes.Contains(stream[i:min(n, i+8)], []byte("'")) {
					flushToken()
				}
				cur.Reset()
				continue
			}
		}
		if b >= 0x20 && b < 0x7f {
			cur.WriteByte(b)
		}
	}
	res := strings.TrimSpace(out.String())
	if len(res) < 3 {
		return ""
	}
	return res
}

func inspectSVGMetadata(data []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var w, h, vb string
	elems := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if st, ok := tok.(xml.StartElement); ok {
			if st.Name.Local == "svg" {
				for _, a := range st.Attr {
					switch a.Name.Local {
					case "width":
						w = a.Value
					case "height":
						h = a.Value
					case "viewBox":
						vb = a.Value
					}
				}
			} else {
				elems++
			}
		}
	}
	if w == "" && h == "" && vb == "" && elems == 0 {
		return ""
	}
	dim := vb
	if w != "" || h != "" {
		dim = w + "x" + h
	}
	if dim == "" {
		dim = "vector"
	}
	return fmt.Sprintf("SVG (%s · %d primitives)", dim, elems)
}
