// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func runList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	inc := fs.String("i", "", "comma-separated include glob patterns (e.g. '*.go,*.md')")
	exc := fs.String("x", "", "comma-separated exclude glob patterns (e.g. '*.tmp,node_modules')")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector ls [-p password] [-p-file path] [-charset enc] [-i pat] [-x pat] [-json] <archive|->")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector ls: %v\n", err)
		return 1
	}

	targetPath, cleanup, err := resolveArchiveArgOrStdin(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "packvector ls: stdin: %v\n", err)
		return 1
	}
	defer cleanup()

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, targetPath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector ls: %v\n", err)
		return 1
	}
	if *enc != "" {
		sess.SetCharset(*enc)
	}
	incPats := splitFilterPatterns(*inc)
	excPats := splitFilterPatterns(*exc)

	frame, caps, _, _ := sess.ActiveLayerSnapshot()
	if *asJSON {
		type jsonEntry struct {
			Path             string `json:"path"`
			Mode             string `json:"mode"`
			UncompressedSize int64  `json:"raw_size"`
			CompressedSize   int64  `json:"comp_size"`
			Method           string `json:"method"`
			LinkTarget       string `json:"link_target,omitempty"`
		}
		var outEntries []jsonEntry
		for _, e := range frame.Entries {
			if (len(incPats) > 0 || len(excPats) > 0) && !engine.MatchesPathFilters(e.Path, incPats, excPats) {
				continue
			}
			outEntries = append(outEntries, jsonEntry{
				Path:             e.Path,
				Mode:             e.Mode.String(),
				UncompressedSize: e.UncompressedSize,
				CompressedSize:   e.CompressedSize,
				Method:           e.Method,
				LinkTarget:       e.LinkTarget,
			})
		}
		return writeJSON(stdout, map[string]any{
			"format":   caps.FormatID,
			"topology": caps.Topology.String(),
			"charset":  frame.Charset,
			"count":    len(outEntries),
			"entries":  outEntries,
		})
	}
	fmt.Fprintf(stdout, "Format: %s | Topology: %s | Charset: %s | Entries: %d\n",
		caps.FormatID, caps.Topology.String(), frame.Charset, len(frame.Entries))

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MODE\tRAW SIZE\tCOMP SIZE\tMETHOD\tPATH")
	for _, e := range frame.Entries {
		if (len(incPats) > 0 || len(excPats) > 0) && !engine.MatchesPathFilters(e.Path, incPats, excPats) {
			continue
		}
		p := e.Path
		if e.LinkTarget != "" {
			p += " -> " + e.LinkTarget
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\n",
			e.Mode.String(), e.UncompressedSize, e.CompressedSize, e.Method, p)
	}
	_ = tw.Flush()
	return 0
}

func runCat(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector cat [-p password] [-p-file path] [-charset enc] <archive> <entry-path...>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector cat: %v\n", err)
		return 1
	}
	archivePath := fs.Arg(0)
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector cat: %v\n", err)
		return 1
	}
	if *enc != "" {
		sess.SetCharset(*enc)
	}

	frame, _, _, _ := sess.ActiveLayerSnapshot()
	byPath := make(map[string]vfs.Entry, len(frame.Entries))
	for _, e := range frame.Entries {
		byPath[strings.Trim(strings.ReplaceAll(e.Path, "\\", "/"), "/")] = e
	}

	buf := vfs.GetLargeBuf()
	defer vfs.PutLargeBuf(buf)
	for _, reqPath := range fs.Args()[1:] {
		norm := strings.Trim(strings.ReplaceAll(reqPath, "\\", "/"), "/")
		e, ok := byPath[norm]
		if !ok {
			fmt.Fprintf(stderr, "packvector cat: entry %q not found in %s\n", reqPath, archivePath)
			return 1
		}
		if e.IsDir() {
			continue
		}
		rc, oErr := frame.Reader.OpenEntry(ctx, e.ID)
		if oErr != nil {
			fmt.Fprintf(stderr, "packvector cat %s: %v\n", reqPath, oErr)
			return 1
		}
		_, cpErr := io.CopyBuffer(stdout, rc, buf)
		_ = rc.Close()
		if cpErr != nil {
			fmt.Fprintf(stderr, "packvector cat %s: %v\n", reqPath, cpErr)
			return 1
		}
	}
	return 0
}

func runGrep(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("grep", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	useRegex := fs.Bool("regex", false, "interpret pattern as regular expression")
	caseSensitive := fs.Bool("case", false, "case-sensitive match")
	includeBin := fs.Bool("binary", false, "scan binary entries too")
	pathFilter := fs.String("path", "", "optional path filter glob/substring")
	extFilter := fs.String("ext", "", "comma-separated extension filter (e.g. .go,.md)")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector grep [-p pass] [-p-file path] [-regex] [-case] [-binary] [-path pat] [-ext .go,.txt] [-json] <pattern> <archive>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector grep: %v\n", err)
		return 1
	}

	pattern := fs.Arg(0)
	archivePath := fs.Arg(1)
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector grep: %v\n", err)
		return 1
	}
	if *enc != "" {
		sess.SetCharset(*enc)
	}

	res := sess.SearchContentActive(ctx, engine.SearchContentOptions{
		Query:         pattern,
		UseRegex:      *useRegex,
		CaseSensitive: *caseSensitive,
		IncludeBinary: *includeBin,
		PathFilter:    *pathFilter,
		ExtFilter:     *extFilter,
	})
	if res.QueryError != "" {
		fmt.Fprintf(stderr, "packvector grep: %s\n", res.QueryError)
		return 2
	}
	if *asJSON {
		return writeJSON(stdout, res)
	}
	for _, m := range res.Matches {
		fmt.Fprintf(stdout, "%s:%d:%s\n", m.Path, m.LineNumber, m.LineText)
	}
	fmt.Fprintf(stderr, "Matched %d line(s) across %d file(s) (scanned %d, skipped_bin=%d, skipped_large=%d) in %s\n",
		len(res.Matches), res.FilesMatched, res.FilesScanned, res.SkippedBin, res.SkippedLarge, res.Elapsed.Round(1e4))
	return 0
}

func runInfo(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	computeSHA := fs.Bool("sha256", false, "compute physical container SHA-256 digest")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector info [-p password] [-p-file path] [-sha256] [-json] <archive> [more...]")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector info: %v\n", err)
		return 1
	}

	exitCode := 0
	var jsonItems []map[string]any
	for _, arcPath := range fs.Args() {
		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
			_ = sess.Close()
			fmt.Fprintf(stderr, "packvector info %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		info, ok := sess.InspectPhysicalInfo(*computeSHA)
		meta, _, _, _ := sess.ActiveLayerMeta()
		_ = sess.Close()
		if !ok {
			fmt.Fprintf(stderr, "packvector info %s: unable to inspect archive metadata\n", arcPath)
			exitCode = 1
			continue
		}
		if *asJSON {
			item := map[string]any{
				"archive":          info.Name,
				"format":           info.FormatID,
				"topology":         info.Topology,
				"charset":          info.Charset,
				"total_entries":    info.TotalEntries,
				"regular_files":    info.RegularFiles,
				"total_dirs":       info.TotalDirs,
				"raw_bytes":        info.TotalUncompressed,
				"compressed_bytes": info.TotalCompressed,
				"saved_percent":    info.SavedPercent,
				"disk_size":        info.FileSize,
				"encrypted":        info.EncryptedEntries,
				"header_encrypted": info.HeaderEncrypted,
				"multi_volume":     info.IsMultiVolume,
				"volume_count":     info.VolumeCount,
				"sfx":              info.IsSFX,
				"writable":         info.WritableInPlace,
				"simd_engine":      simd.Capabilities().Summary(),
				"security_level":   meta.Audit.Level,
				"security_issues":  len(meta.Audit.Issues),
				"comment":          info.Comment,
				"sha256":           info.ContainerSHA256,
			}
			if fs.NArg() == 1 {
				return writeJSON(stdout, item)
			}
			jsonItems = append(jsonItems, item)
			continue
		}

		if fs.NArg() > 1 {
			fmt.Fprintf(stdout, "==> %s <==\n", arcPath)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Archive:\t%s\n", info.Name)
		fmt.Fprintf(tw, "Format:\t%s\n", info.FormatID)
		fmt.Fprintf(tw, "Topology:\t%s\n", info.Topology)
		fmt.Fprintf(tw, "Charset:\t%s\n", info.Charset)
		fmt.Fprintf(tw, "Entries:\t%d total (%d files, %d folders)\n", info.TotalEntries, info.RegularFiles, info.TotalDirs)
		fmt.Fprintf(tw, "Raw Bytes:\t%d\n", info.TotalUncompressed)
		fmt.Fprintf(tw, "Compressed:\t%d (saved %.1f%%)\n", info.TotalCompressed, info.SavedPercent)
		if info.FileSize > 0 {
			fmt.Fprintf(tw, "Disk Size:\t%d\n", info.FileSize)
		}
		fmt.Fprintf(tw, "Encrypted:\t%d entries (header_encrypted=%v)\n", info.EncryptedEntries, info.HeaderEncrypted)
		if info.IsMultiVolume {
			fmt.Fprintf(tw, "Multi-Volume:\ttrue (%d volumes)\n", info.VolumeCount)
		} else {
			fmt.Fprintf(tw, "Multi-Volume:\tfalse\n")
		}
		if info.IsSFX {
			fmt.Fprintf(tw, "Self-Extracting:\ttrue (SFX stub detected)\n")
		}
		fmt.Fprintf(tw, "Writable:\t%v\n", info.WritableInPlace)
		fmt.Fprintf(tw, "SIMD Engine:\t%s\n", simd.Capabilities().Summary())
		fmt.Fprintf(tw, "Security:\t%s (issues=%d)\n", meta.Audit.Level, len(meta.Audit.Issues))
		if info.Comment != "" {
			fmt.Fprintf(tw, "Comment:\t%s\n", info.Comment)
		}
		if info.ContainerSHA256 != "" {
			fmt.Fprintf(tw, "SHA-256:\t%s\n", info.ContainerSHA256)
		}
		_ = tw.Flush()
	}
	if *asJSON && fs.NArg() > 1 {
		if rc := writeJSON(stdout, jsonItems); rc != 0 {
			return rc
		}
	}
	return exitCode
}

func runDiff(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "shared archive password")
	pwdA := fs.String("pa", "", "password for first archive")
	pwdB := fs.String("pb", "", "password for second archive")
	exitCode := fs.Bool("exit-code", false, "exit with status 1 if any differences are found")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector diff [-p pass] [-pa passA] [-pb passB] [-exit-code] [-json] <archiveA> <archiveB>")
		return 2
	}

	passA := *pwdA
	if passA == "" {
		passA = *pwd
	}
	passB := *pwdB
	if passB == "" {
		passB = *pwd
	}

	provA, err := resolveCLIPasswordProvider(passA, "", stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector diff: %v\n", err)
		return 1
	}
	provB, err := resolveCLIPasswordProvider(passB, "", stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector diff: %v\n", err)
		return 1
	}

	sessA := engine.NewSession()
	defer sessA.Close()
	if err := sessA.OpenRootFile(ctx, fs.Arg(0), provA); err != nil {
		fmt.Fprintf(stderr, "packvector diff: open %s: %v\n", fs.Arg(0), err)
		return 1
	}

	sessB := engine.NewSession()
	defer sessB.Close()
	if err := sessB.OpenRootFile(ctx, fs.Arg(1), provB); err != nil {
		fmt.Fprintf(stderr, "packvector diff: open %s: %v\n", fs.Arg(1), err)
		return 1
	}

	report, err := engine.DiffSessions(sessA, sessB)
	if err != nil {
		fmt.Fprintf(stderr, "packvector diff: %v\n", err)
		return 1
	}

	if *asJSON {
		_ = writeJSON(stdout, report)
		if *exitCode && report.HasChanges() {
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "Diff %s -> %s | Added: %d | Removed: %d | Modified: %d | Unchanged: %d | Net Delta: %+d B\n",
		fs.Arg(0), fs.Arg(1), report.Added, report.Removed, report.Modified, report.Unchanged, report.NetSizeDelta)
	if report.HasChanges() {
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		for _, ch := range report.Entries {
			var op string
			switch ch.Kind {
			case engine.DiffAdded:
				op = "+"
			case engine.DiffRemoved:
				op = "-"
			case engine.DiffModified:
				op = "~"
			default:
				continue
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", op, ch.Path, ch.Detail)
		}
		_ = tw.Flush()
	}
	if *exitCode && report.HasChanges() {
		return 1
	}
	return 0
}

func runSearch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	useRegex := fs.Bool("regex", false, "interpret pattern as regular expression")
	caseSensitive := fs.Bool("case", false, "case-sensitive match")
	onlyEnc := fs.Bool("encrypted", false, "only match encrypted entries")
	onlyNested := fs.Bool("nested", false, "only match nested archive entries")
	extFilter := fs.String("ext", "", "comma-separated extension filter (e.g. .go,.yaml)")
	scope := fs.String("type", "all", "entry filter: all, files, dirs")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector search [-p pass] [-p-file path] [-regex] [-case] [-encrypted] [-nested] [-ext .go,.md] [-type all|files|dirs] <pattern> <archive>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector search: %v\n", err)
		return 1
	}

	pattern := fs.Arg(0)
	archivePath := fs.Arg(1)

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector search: %v\n", err)
		return 1
	}

	res := sess.SearchActive(engine.SearchOptions{
		Query:         pattern,
		UseRegex:      *useRegex,
		CaseSensitive: *caseSensitive,
		Scope:         engine.SearchEntryScope(strings.ToLower(*scope)),
		OnlyEncrypted: *onlyEnc,
		OnlyNested:    *onlyNested,
		ExtFilter:     *extFilter,
	})
	if res.QueryError != "" {
		fmt.Fprintf(stderr, "packvector search: %s\n", res.QueryError)
		return 2
	}

	fmt.Fprintf(stdout, "Matched %d entries (%d B) in %s\n", res.TotalMatched, res.TotalBytes, res.Elapsed.Round(1e3))
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, m := range res.Matches {
		kind := "FILE"
		if m.Row.IsDir {
			kind = "DIR"
		}
		fmt.Fprintf(tw, "%s\t%10d\t%s\t%s\n", kind, m.Row.RawSize, m.Row.Method, m.Row.FullPath)
	}
	_ = tw.Flush()
	return 0
}
