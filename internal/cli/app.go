// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/updater"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// IsSubcommand reports whether arg matches a headless CLI subcommand.
func IsSubcommand(arg string) bool {
	switch arg {
	case "ls", "list", "search", "find", "grep", "extract", "x", "e", "pack", "c", "add", "a", "rm", "d", "rn", "comment", "cat", "p", "test", "t", "info", "convert", "diff", "audit", "hash", "dedup", "checksum", "protect", "repair", "simd", "bench", "update", "version", "-v", "--version", "integrate", "desktop-entry", "help":
		return true
	default:
		return false
	}
}

// Run executes headless CLI operations without initializing any GPU window context.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" {
		printUsage(stdout)
		return 0
	}

	switch args[0] {
	case "ls", "list":
		return runList(ctx, args[1:], stdout, stderr)
	case "search", "find":
		return runSearch(ctx, args[1:], stdout, stderr)
	case "grep":
		return runGrep(ctx, args[1:], stdout, stderr)
	case "extract", "x":
		return runExtract(ctx, args[1:], false, stdout, stderr)
	case "e":
		return runExtract(ctx, args[1:], true, stdout, stderr)
	case "pack", "c":
		return runPack(ctx, args[1:], stdout, stderr)
	case "add", "a":
		return runAdd(ctx, args[1:], stdout, stderr)
	case "rm", "d":
		return runRemove(ctx, args[1:], stdout, stderr)
	case "rn":
		return runRename(ctx, args[1:], stdout, stderr)
	case "comment":
		return runComment(ctx, args[1:], stdout, stderr)
	case "cat", "p":
		return runCat(ctx, args[1:], stdout, stderr)
	case "test", "t":
		return runTest(ctx, args[1:], stdout, stderr)
	case "info":
		return runInfo(ctx, args[1:], stdout, stderr)
	case "convert":
		return runConvert(ctx, args[1:], stdout, stderr)
	case "diff":
		return runDiff(ctx, args[1:], stdout, stderr)
	case "audit":
		return runAudit(ctx, args[1:], stdout, stderr)
	case "hash":
		return runHash(ctx, args[1:], stdout, stderr)
	case "dedup":
		return runDedup(ctx, args[1:], stdout, stderr)
	case "checksum":
		return runChecksum(ctx, args[1:], stdout, stderr)
	case "protect":
		return runProtect(ctx, args[1:], stdout, stderr)
	case "repair":
		return runRepair(ctx, args[1:], stdout, stderr)
	case "simd":
		return runSIMD(args[1:], stdout, stderr)
	case "bench":
		return runBench(ctx, args[1:], stdout, stderr)
	case "update":
		return runUpdate(ctx, args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "%s v%s (%s)\n", updater.AppName, updater.AppVersion, simd.Capabilities().Summary())
		return 0
	case "integrate":
		return runIntegrate(args[1:], stdout, stderr)
	case "desktop-entry":
		execPath := "packvector"
		if len(args) > 1 && args[1] != "" {
			execPath = args[1]
		}
		fmt.Fprint(stdout, platform.FreedesktopEntry(execPath))
		return 0
	default:
		fmt.Fprintf(stderr, "packvector: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `PackVector - Pure-Go Zero-Wrapper Cross-Platform Archiver

Usage:
  packvector [archive]                          Open interactive GPU Workbench
  packvector --hud <archive>                    Extract immediately with floating HUD capsule
  packvector ls [-i pat] [-x pat] <file|->      List entries without extracting
  packvector search [-regex] [-ext e] <q> <f>   Search archive entries recursively without extracting
  packvector grep [-regex] [-case] <q> <f>      Search text content inside archive entries across cores
  packvector extract|x [-o dir] [-overwrite m] [-flat] [-strip N] [-delete-after] <f1> [f2..]
  packvector e [-o dir] [flags] <f1> [f2..]     Extract files flat into destination directory
  packvector pack|c -o <out|-> [-prefix d] [-sfx] [-comment s] <inputs..>
  packvector add|a [-prefix dir] <archive> <inputs..>   Add/replace paths in writable archive
  packvector rm|d <archive> <entry-paths...>            Delete files/folders in writable archive
  packvector rn <archive> <old-path> <new-base-name>    Rename entry in writable archive
  packvector comment [-set text] <archive>              Inspect or update archive comment
  packvector cat|p <archive> <entry-path...>            Stream entry payload(s) directly to stdout
  packvector test|t [-p pass] <f1> [f2..]       Stream-verify decompression and CRC-32 integrity
  packvector info [-p pass] [-sha256] <f1> [..] Display archive container metadata, ratio, SIMD, and posture
  packvector convert -o <out> [flags] <file>    Repack/encrypt/split any readable archive into target format
  packvector diff [-p pass] <fileA> <fileB>     Compare two archives in memory (added/removed/modified)
  packvector audit [-p pass] [-deep] <f1> [..]  Run static or deep YAML malware & sandbox security scan
  packvector hash [-p pass] <f1> [f2..]         Stream-verify CRC32 and compute SHA-256 in memory
  packvector dedup [-min-bytes 1] [-json] <f1> [..] Find exact duplicate files & wasted bytes
  packvector checksum [-alg sha256|crc32] [-verify sums] <f>  Generate or verify checksum manifest in memory
  packvector protect [-r 10] [-o rec] <file>    Generate SIMD Reed-Solomon (.pvrec) recovery record
  packvector repair [-rec file] [-o out] <file> Verify & repair damaged archive via SIMD Reed-Solomon
  packvector simd [-bench] [-json]              Show active Go simd/archsimd capabilities & optional throughput test
  packvector bench [-mb 16] [-json]             Run built-in multi-core archive, Reed-Solomon & SIMD benchmark
  packvector update [-channel stable|beta] [-apply] [-json]  Check or apply verified GitHub Release update
  packvector version                            Display PackVector version and active SIMD capabilities
  packvector integrate [status|install|uninstall]  Install or remove OS file-manager right-click menus
  packvector desktop-entry [exec-path]          Print Freedesktop .desktop MIME specification`)
}

func splitFilterPatterns(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func resolveArchiveArgOrStdin(arg string) (path string, cleanup func(), err error) {
	if arg != "-" {
		return arg, func() {}, nil
	}
	tmp, err := os.CreateTemp("", "packvector-stdin-*")
	if err != nil {
		return "", func() {}, err
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, os.Stdin); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", func() {}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", func() {}, err
	}
	return tmpPath, func() { _ = os.Remove(tmpPath) }, nil
}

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

func runExtract(ctx context.Context, args []string, defaultFlat bool, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("o", ".", "destination base directory")
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	inc := fs.String("i", "", "comma-separated include glob patterns")
	exc := fs.String("x", "", "comma-separated exclude glob patterns")
	smart := fs.Bool("smart-root", !defaultFlat, "automatically wrap scattered top-level entries")
	strict := fs.Bool("strict", false, "abort immediately on path traversal or escaping links")
	keepBroken := fs.Bool("keep-broken", false, "salvage damaged/truncated archives and keep partially recovered files")
	overwrite := fs.String("overwrite", "overwrite", "conflict policy: overwrite, skip, older, identical, rename, rename_existing, abort")
	flat := fs.Bool("flat", defaultFlat, "flatten paths into destination directory without creating subfolders")
	strip := fs.Int("strip", 0, "strip N leading directory path components")
	deleteAfter := fs.Bool("delete-after", false, "delete source archive volume(s) after clean extraction")
	threads := fs.Int("j", 0, "worker concurrency (0 = auto)")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector extract [-o dir] [-p pass] [-p-file path] [-overwrite mode] [-flat] [-strip N] [-delete-after] [-i pat] [-x pat] [-keep-broken] [-smart-root=true] <archive|-> [more...]")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector extract: %v\n", err)
		return 1
	}

	policy := security.ParseConflictPolicy(*overwrite)
	fastOverwrite := policy == security.ConflictPolicyOverwriteAll || policy == security.ConflictPolicyDefault

	incPats := splitFilterPatterns(*inc)
	excPats := splitFilterPatterns(*exc)
	for _, rawArg := range fs.Args() {
		targetPath, cleanup, err := resolveArchiveArgOrStdin(rawArg)
		if err != nil {
			fmt.Fprintf(stderr, "packvector extract: %s: %v\n", rawArg, err)
			return 1
		}
		res, err := engine.ExecuteDirectFileExtract(ctx, targetPath, engine.DirectExtractJob{
			BaseDestDir:     *outDir,
			UseSmartDir:     *smart && !*flat,
			CharsetOverride: *enc,
			Password:        pwdProv,
			IncludePatterns: incPats,
			ExcludePatterns: excPats,
			FlattenPaths:    *flat,
			StripComponents: max(*strip, 0),
			SourceCleanup:   *deleteAfter && rawArg != "-",
			Salvage:         *keepBroken,
			Concurrency:     max(*threads, 0),
			WriterOpts: security.RootWriterOptions{
				StrictThreats: *strict,
				FastOverwrite: fastOverwrite,
				Policy:        policy,
				KeepBroken:    *keepBroken,
			},
		})
		cleanup()
		if err != nil {
			fmt.Fprintf(stderr, "packvector extract: %s: %v\n", rawArg, err)
			return 1
		}
		fmt.Fprintf(stdout, "Extracted %s -> %s (smart_wrapped=%v, blocked_threats=%d, skipped_conflicts=%d, broken_kept=%d)\n",
			rawArg, res.FinalDestDir, res.WrappedInSub, res.SkippedThreats, res.SkippedConflicts, res.BrokenFiles)
	}
	return 0
}

func runPack(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output archive path (or '-' for stdout)")
	formatID := fs.String("format", "", "explicit format when streaming to stdout (e.g. tar, zip, 7z, cpio)")
	pwd := fs.String("p", "", "AES-256 encryption password (supported for .zip, .7z)")
	pwdFile := fs.String("p-file", "", "read encryption password from file")
	codecID := fs.String("codec", "", "inner codec override (zstd, lzma2, lzma, deflate, xz, gzip, lz4, bzip2, brotli)")
	level := fs.Int("l", 5, "compression level (0..9)")
	solid := fs.Bool("solid", false, "enable solid compression block for supported formats such as .7z")
	encHeaders := fs.Bool("encrypt-headers", false, "encrypt filenames and metadata headers (for encrypted .7z)")
	zipCrypto := fs.Bool("zipcrypto", false, "use legacy PKWARE ZipCrypto instead of AES-256 when encrypting .zip")
	splitMB := fs.Int64("split-mb", 0, "split output into N MiB volume parts (.001, .002)")
	prefix := fs.String("prefix", "", "optional directory prefix inside archive")
	createSFX := fs.Bool("sfx", false, "create pure-Go self-extracting ZIP executable stub")
	sfxTarget := fs.String("sfx-target", "auto", "SFX executable stub target (auto, posix, windows)")
	sfxBanner := fs.String("sfx-banner", "", "optional banner message displayed when SFX runs")
	comment := fs.String("comment", "", "optional archive comment")
	threads := fs.Int("j", 0, "worker concurrency (0 = auto)")
	inc := fs.String("i", "", "comma-separated include glob patterns")
	exc := fs.String("x", "", "comma-separated exclude glob patterns")
	if err := fs.Parse(args); err != nil || *outPath == "" || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector pack -o <output|-> [-format tar|zip|7z|wim|iso|cab] [-p password] [-zipcrypto] [-encrypt-headers] [-solid] [-codec zstd|lzma2|lzma|bzip2|xz] [-l 5] [-prefix dir] [-sfx] [-sfx-target auto|posix|windows] [-sfx-banner text] [-comment text] [-i pat] [-x pat] <inputs...>")
		return 2
	}

	literalPwd, err := resolveExplicitPassword(*pwd, *pwdFile)
	if err != nil {
		fmt.Fprintf(stderr, "packvector pack: %v\n", err)
		return 1
	}

	solidSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "solid" {
			solidSet = true
		}
	})
	useSolid := *solid
	if !solidSet && (strings.EqualFold(*formatID, "7z") || strings.EqualFold(*formatID, "sevenz") || strings.HasSuffix(strings.ToLower(*outPath), ".7z")) {
		useSolid = true
	}

	encMode := vfs.EncryptNone
	var pwdBytes []byte
	if literalPwd != "" {
		encMode = vfs.EncryptAES256
		if *zipCrypto {
			encMode = vfs.EncryptZipCrypto
		}
		pwdBytes = []byte(literalPwd)
	}

	job := engine.PackJob{
		OutputPath:      *outPath,
		FormatID:        *formatID,
		ArchivePrefix:   *prefix,
		CreateSFX:       *createSFX,
		SFXTarget:       *sfxTarget,
		SFXBanner:       *sfxBanner,
		Inputs:          fs.Args(),
		IncludePatterns: splitFilterPatterns(*inc),
		ExcludePatterns: splitFilterPatterns(*exc),
		Comment:         *comment,
		WriteOpts: vfs.WriteOptions{
			CodecID:        *codecID,
			Level:          *level,
			Concurrency:    max(*threads, 0),
			Encryption:     encMode,
			EncryptHeaders: *encHeaders && encMode == vfs.EncryptAES256,
			Solid:          useSolid,
			Password:       pwdBytes,
			SplitBytes:     *splitMB << 20,
		},
	}
	if *outPath == "-" {
		job.OutputWriter = stdout
		if job.FormatID == "" {
			job.FormatID = "tar"
			if job.WriteOpts.CodecID == "" {
				job.WriteOpts.CodecID = "zstd"
			}
		}
		job.OutputPath = "stdout." + job.FormatID
	}

	res, err := engine.ExecutePack(ctx, job)
	if err != nil {
		fmt.Fprintf(stderr, "packvector pack: %v\n", err)
		return 1
	}
	if *outPath != "-" {
		fmt.Fprintf(stdout, "Packed %d entries (%d raw bytes) -> %v\n",
			res.EntriesCount, res.RawBytes, res.OutputFiles)
	} else {
		fmt.Fprintf(stderr, "Packed %d entries (%d raw bytes) -> stdout\n",
			res.EntriesCount, res.RawBytes)
	}
	return 0
}

func runAdd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	prefix := fs.String("prefix", "", "destination subfolder prefix inside archive")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector add [-p password] [-p-file path] [-prefix dir] <archive> <inputs...>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector add: %v\n", err)
		return 1
	}
	archivePath := fs.Arg(0)
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector add: %v\n", err)
		return 1
	}
	added, err := sess.AddPathsToActive(ctx, *prefix, fs.Args()[1:], pwdProv, nil)
	if err != nil {
		fmt.Fprintf(stderr, "packvector add: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Added %d item(s) to %s\n", added, archivePath)
	return 0
}

func runRemove(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector rm [-p password] [-p-file path] <archive> <entry-paths...>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector rm: %v\n", err)
		return 1
	}
	archivePath := fs.Arg(0)
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector rm: %v\n", err)
		return 1
	}
	removed, err := sess.DeletePathsFromActive(ctx, fs.Args()[1:], pwdProv, nil)
	if err != nil {
		fmt.Fprintf(stderr, "packvector rm: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Removed %d entry(s) from %s\n", removed, archivePath)
	return 0
}

func runRename(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rn", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 3 {
		fmt.Fprintln(stderr, "usage: packvector rn [-p password] [-p-file path] <archive> <old-path> <new-base-name>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector rn: %v\n", err)
		return 1
	}
	archivePath := fs.Arg(0)
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector rn: %v\n", err)
		return 1
	}
	count, err := sess.RenamePathInActive(ctx, fs.Arg(1), fs.Arg(2), pwdProv, nil)
	if err != nil {
		fmt.Fprintf(stderr, "packvector rn: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Renamed %d entry(s) in %s\n", count, archivePath)
	return 0
}

func runComment(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("comment", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	setVal := fs.String("set", "", "new archive comment string (use -clear to empty)")
	clearVal := fs.Bool("clear", false, "clear existing archive comment")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: packvector comment [-p password] [-p-file path] [-set text | -clear] <archive>")
		return 2
	}

	hasSet := *clearVal
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "set" {
			hasSet = true
		}
	})

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector comment: %v\n", err)
		return 1
	}
	archivePath := fs.Arg(0)
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector comment: %v\n", err)
		return 1
	}
	if !hasSet {
		info, ok := sess.InspectPhysicalInfo(false)
		if !ok {
			fmt.Fprintln(stderr, "packvector comment: unable to inspect archive")
			return 1
		}
		if info.Comment != "" {
			fmt.Fprintln(stdout, info.Comment)
		}
		return 0
	}
	nextComment := *setVal
	if *clearVal {
		nextComment = ""
	}
	if err := sess.SetActiveComment(ctx, nextComment, pwdProv, nil); err != nil {
		fmt.Fprintf(stderr, "packvector comment: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Updated archive comment on %s\n", archivePath)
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

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	rulesFile := fs.String("rules", "", "optional YAML rules file (PackVector, Sigma, or Nuclei file format)")
	deep := fs.Bool("deep", false, "run multi-core streaming payload malware scan in memory")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector audit [-p password] [-p-file path] [-rules custom.yaml] [-deep] [-json] <archive> [more...]")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector audit: %v\n", err)
		return 1
	}

	exitCode := 0
	var jsonReports []security.AuditReport
	for _, arcPath := range fs.Args() {
		sess := engine.NewSession()
		if *rulesFile != "" {
			if _, err := sess.RuleEngine().LoadYAMLFile(*rulesFile); err != nil {
				_ = sess.Close()
				fmt.Fprintf(stderr, "packvector audit: load YAML rules: %v\n", err)
				return 1
			}
		}
		if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
			_ = sess.Close()
			fmt.Fprintf(stderr, "packvector audit %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		if *deep {
			if _, err := sess.RunDeepSecurityAudit(ctx, 0, nil); err != nil {
				_ = sess.Close()
				fmt.Fprintf(stderr, "packvector audit %s: deep scan: %v\n", arcPath, err)
				exitCode = 1
				continue
			}
		}
		frame, _, _, _ := sess.ActiveLayerSnapshot()
		rep := frame.Audit
		_ = sess.Close()

		if rep.Level == security.RiskBlocked {
			exitCode = 1
		}
		if *asJSON {
			if fs.NArg() == 1 {
				if rc := writeJSON(stdout, rep); rc != 0 {
					return rc
				}
				return exitCode
			}
			jsonReports = append(jsonReports, rep)
			continue
		}
		if fs.NArg() > 1 {
			fmt.Fprintf(stdout, "==> %s <==\n", arcPath)
		}
		fmt.Fprintf(stdout, "Security Posture: %s (entries=%d, traversals=%d, link_escapes=%d, bomb_suspects=%d, yaml_rule_hits=%d)\n",
			rep.Level, rep.TotalEntries, rep.TraversalCount, rep.LinkEscapeCount, rep.BombSuspectCount, rep.RuleHitCount)
		for _, iss := range rep.Issues {
			fmt.Fprintf(stdout, "  [%s] #%d %s: %s (%s)\n",
				iss.Severity, iss.EntryID, iss.Path, iss.Kind, iss.Detail)
		}
	}
	if *asJSON && fs.NArg() > 1 {
		if rc := writeJSON(stdout, jsonReports); rc != 0 {
			return rc
		}
	}
	return exitCode
}

func runHash(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector hash [-p password] [-p-file path] <archive> [more...]")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector hash: %v\n", err)
		return 1
	}

	exitCode := 0
	for _, arcPath := range fs.Args() {
		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
			_ = sess.Close()
			fmt.Fprintf(stderr, "packvector hash %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		frame, _, _, _ := sess.ActiveLayerSnapshot()
		rows, err := security.AuditHashes(ctx, frame.Reader, nil, 0)
		_ = sess.Close()
		if err != nil {
			fmt.Fprintf(stderr, "packvector hash %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		if fs.NArg() > 1 {
			fmt.Fprintf(stdout, "==> %s <==\n", arcPath)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "STATUS\tCRC32\tSHA256\tBYTES\tPATH")
		for _, r := range rows {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", r.Status, r.ActualCRC, r.SHA256, r.Bytes, r.Path)
		}
		_ = tw.Flush()
	}
	return exitCode
}

func runTest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector test [-p password] [-p-file path] [-charset enc] <archive> [more...]")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector test: %v\n", err)
		return 1
	}

	exitCode := 0
	for _, arcPath := range fs.Args() {
		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
			_ = sess.Close()
			fmt.Fprintf(stderr, "packvector test %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		if *enc != "" {
			sess.SetCharset(*enc)
		}
		res, err := sess.TestActiveIntegrity(ctx, nil, nil)
		_ = sess.Close()
		if err != nil {
			fmt.Fprintf(stderr, "packvector test %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		if fs.NArg() > 1 {
			fmt.Fprintf(stdout, "==> %s <==\n", arcPath)
		}
		fmt.Fprintf(stdout, "Tested %d files (%d bytes verified, %d CRC-32 checked) in %s\n",
			res.TestedFiles, res.VerifiedBytes, res.CRCChecked, res.Elapsed.Round(1e5))
		if len(res.FailedEntries) > 0 {
			for _, fail := range res.FailedEntries {
				fmt.Fprintf(stderr, "  FAIL: %s\n", fail)
			}
			exitCode = 1
			continue
		}
		fmt.Fprintln(stdout, "OK: all entries decompressed and verified cleanly")
	}
	return exitCode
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

func runConvert(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output archive path")
	srcPwd := fs.String("p", "", "source archive password")
	srcPwdFile := fs.String("p-file", "", "read source archive password from file")
	outPwd := fs.String("out-p", "", "output AES-256 encryption password (for .zip, .7z)")
	outPwdFile := fs.String("out-p-file", "", "read output AES-256 encryption password from file")
	codecID := fs.String("codec", "", "output codec override (zstd, lzma2, lzma, deflate, xz, gzip, lz4, bzip2, brotli)")
	level := fs.Int("l", 5, "compression level (0..9)")
	solid := fs.Bool("solid", false, "enable solid compression block for supported formats such as .7z")
	encHeaders := fs.Bool("encrypt-headers", false, "encrypt filenames and metadata headers (for encrypted .7z)")
	zipCrypto := fs.Bool("zipcrypto", false, "use legacy PKWARE ZipCrypto instead of AES-256 when encrypting .zip")
	splitMB := fs.Int64("split-mb", 0, "split output into N MiB volume parts")
	comment := fs.String("comment", "", "optional archive comment")
	if err := fs.Parse(args); err != nil || *outPath == "" || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector convert -o <output> [-p pass] [-p-file path] [-out-p newpass] [-zipcrypto] [-encrypt-headers] [-solid] [-codec zstd|lzma2|lzma|bzip2|xz] [-l 5] [-split-mb 0] <archive>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*srcPwd, *srcPwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector convert: %v\n", err)
		return 1
	}
	outLiteralPwd, err := resolveExplicitPassword(*outPwd, *outPwdFile)
	if err != nil {
		fmt.Fprintf(stderr, "packvector convert: %v\n", err)
		return 1
	}

	solidSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "solid" {
			solidSet = true
		}
	})
	useSolid := *solid
	if !solidSet && strings.HasSuffix(strings.ToLower(*outPath), ".7z") {
		useSolid = true
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector convert: open source: %v\n", err)
		return 1
	}

	encMode := vfs.EncryptNone
	var pwdBytes []byte
	if outLiteralPwd != "" {
		encMode = vfs.EncryptAES256
		if *zipCrypto {
			encMode = vfs.EncryptZipCrypto
		}
		pwdBytes = []byte(outLiteralPwd)
	}

	res, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: *outPath,
		Comment:    *comment,
		WriteOpts: vfs.WriteOptions{
			CodecID:        *codecID,
			Level:          *level,
			Encryption:     encMode,
			EncryptHeaders: *encHeaders && encMode == vfs.EncryptAES256,
			Solid:          useSolid,
			Password:       pwdBytes,
			SplitBytes:     *splitMB << 20,
		},
	}, pwdProv, nil)
	if err != nil {
		fmt.Fprintf(stderr, "packvector convert: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Converted %d entries (%d raw bytes) -> %v\n",
		res.EntriesCount, res.RawBytes, res.OutputFiles)
	return 0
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

func runIntegrate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("integrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	execOverride := fs.String("exec", "", "override packvector binary path in generated context menus")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector integrate [-exec /path/to/packvector] [status|install|uninstall]")
		return 2
	}

	action := "status"
	if fs.NArg() > 0 {
		action = strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	}

	var (
		rep platform.IntegrationReport
		err error
	)
	switch action {
	case "status":
		rep = platform.ContextMenuStatus()
	case "install":
		rep, err = platform.InstallContextMenus(*execOverride)
	case "uninstall", "remove":
		rep, err = platform.UninstallContextMenus()
	default:
		fmt.Fprintf(stderr, "packvector integrate: unknown action %q (use status, install, or uninstall)\n", action)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "packvector integrate %s: %v\n", action, err)
		return 1
	}

	fmt.Fprintf(stdout, "Platform: %s\nBinary:   %s\nInstalled: %d/%d\n",
		rep.Platform, rep.ExecPath, rep.InstalledCount(), len(rep.Targets))
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, t := range rep.Targets {
		state := "NOT_INSTALLED"
		if t.Installed {
			state = "INSTALLED"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", state, t.Name, t.Path)
	}
	_ = tw.Flush()
	for _, note := range rep.Notes {
		fmt.Fprintf(stdout, "Note: %s\n", note)
	}
	return 0
}

func runProtect(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outRec := fs.String("o", "", "output recovery record path (default <archive>.pvrec or <archive>.par2)")
	redundancy := fs.Int("r", 10, "Reed-Solomon redundancy percent (1..50)")
	par2Mode := fs.Bool("par2", false, "generate standard PAR 2.0 (.par2) parity volumes")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector protect [-par2] [-r 10] [-o file.pvrec|.par2] <files...>")
		return 2
	}

	if *par2Mode || strings.HasSuffix(strings.ToLower(*outRec), ".par2") {
		idxOut := *outRec
		if idxOut == "" {
			idxOut = fs.Arg(0) + ".par2"
		}
		rep, err := recovery.CreatePAR2(ctx, fs.Args(), idxOut, recovery.PAR2Options{
			RedundancyPercent: *redundancy,
		})
		if err != nil {
			fmt.Fprintf(stderr, "packvector protect (par2): %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Protected (PAR 2.0) %d file(s) -> %s + %v (%d data + %d parity slices, slice=%d B) in %s\n",
			len(rep.InputFiles), rep.IndexPath, rep.VolumePaths, rep.DataSlices, rep.ParitySlices, rep.SliceSize, rep.Elapsed.Round(1e5))
		return 0
	}

	rep, err := recovery.Create(ctx, fs.Arg(0), *outRec, recovery.CreateOptions{
		RedundancyPercent: *redundancy,
	})
	if err != nil {
		fmt.Fprintf(stderr, "packvector protect: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Protected %s -> %s (%d data + %d parity shards, %.1f%% redundancy, shard=%d B, SIMD=%s, SHA-256=%s) in %s\n",
		rep.ArchivePath, rep.RecordPath, rep.DataShards, rep.ParityShards, rep.RedundancyPct,
		rep.ShardSize, rep.SIMDUsed, hex.EncodeToString(rep.OriginalSHA256[:8]), rep.Elapsed.Round(1e5))
	return 0
}

func runRepair(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("repair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	recPath := fs.String("rec", "", "path to .pvrec or .par2 recovery record (default <archive>.pvrec)")
	outPath := fs.String("o", "", "repaired output path (default overwrites archive in-place)")
	verifyOnly := fs.Bool("verify-only", false, "verify shard integrity without writing repaired output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector repair [-rec file.pvrec|.par2] [-o repaired] [-verify-only] <archive|file.par2>")
		return 2
	}

	arcPath := fs.Arg(0)
	rp := *recPath
	if strings.HasSuffix(strings.ToLower(arcPath), ".par2") && rp == "" {
		rp = arcPath
	}
	if strings.HasSuffix(strings.ToLower(rp), ".par2") {
		vRep, err := recovery.VerifyPAR2(ctx, rp)
		if err != nil {
			fmt.Fprintf(stderr, "packvector repair (par2): verify: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "PAR2 Slices: %d/%d healthy, needed=%d, avail_parity=%d | Repairable: %v\n",
			vRep.HealthySlices, vRep.TotalDataSlices, vRep.NeededRecovery, vRep.RecoverySlices, vRep.Repairable)
		if *verifyOnly {
			if vRep.NeededRecovery > 0 {
				return 1
			}
			return 0
		}
		if vRep.NeededRecovery == 0 {
			fmt.Fprintln(stdout, "PAR2 dataset is 100% healthy — no repair needed.")
			return 0
		}
		rRep, err := recovery.RepairPAR2(ctx, rp)
		if err != nil {
			fmt.Fprintf(stderr, "packvector repair (par2): %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Repaired %d slice(s) across %v via PAR2 GF(2^16) in %s\n",
			rRep.RecoveredSlices, rRep.RepairedFiles, rRep.Elapsed.Round(1e5))
		return 0
	}

	if rp == "" {
		rp = arcPath + ".pvrec"
	}

	vRep, err := recovery.Verify(ctx, arcPath, rp)
	if err != nil {
		fmt.Fprintf(stderr, "packvector repair: verify: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Shards: %d/%d data healthy, %d/%d parity healthy | Repairable: %v\n",
		vRep.HealthyData, vRep.DataShards, vRep.HealthyParity, vRep.ParityShards, vRep.Repairable)
	if *verifyOnly {
		if len(vRep.DamagedData) > 0 {
			return 1
		}
		return 0
	}
	if len(vRep.DamagedData) == 0 {
		fmt.Fprintln(stdout, "Archive is 100% healthy — no repair needed.")
		return 0
	}

	rRep, err := recovery.Repair(ctx, arcPath, rp, *outPath)
	if err != nil {
		fmt.Fprintf(stderr, "packvector repair: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Repaired %d damaged shard(s) -> %s (%d bytes verified, SIMD=%s, SHA-256=%s) in %s\n",
		rRep.RecoveredCount, rRep.OutputPath, rRep.OriginalSize, rRep.SIMDUsed,
		hex.EncodeToString(rRep.OriginalSHA256[:8]), rRep.Elapsed.Round(1e5))
	return 0
}

func runSIMD(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("simd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	runBench := fs.Bool("bench", false, "run quick 64 MiB SIMD throughput micro-check")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector simd [-bench] [-json]")
		return 2
	}
	caps := simd.Capabilities()
	if !*asJSON {
		fmt.Fprintf(stdout, "Architecture: %s\nSIMD Backend: %s\nVector Width: %d bits\nCPU Features: %s\n",
			caps.Arch, caps.PrimarySIMD, caps.VectorBits, strings.Join(caps.Features, ", "))
	}
	if *runBench {
		const size = 64 << 10
		const iters = 1024 // 64 MiB total
		low, high := simd.BuildGF256Tables(0x53)
		dst := make([]byte, size)
		src := make([]byte, size)
		for i := range src {
			src[i] = byte(i*37 + 11)
		}
		t0 := time.Now()
		for range iters {
			simd.MulAddGF256(dst, src, &low, &high)
		}
		dGF := time.Since(t0)

		t1 := time.Now()
		for range iters {
			simd.XorBytes(dst, dst, src)
		}
		dXor := time.Since(t1)

		t2 := time.Now()
		for range iters {
			simd.ToLowerASCII(dst, src)
		}
		dLow := time.Since(t2)

		totalMB := float64(size*iters) / (1 << 20)
		gfMBs := totalMB / dGF.Seconds()
		xorMBs := totalMB / dXor.Seconds()
		lowMBs := totalMB / dLow.Seconds()
		if *asJSON {
			return writeJSON(stdout, map[string]any{
				"capabilities":    caps,
				"gf256_muladd_mb": gfMBs,
				"xor_bytes_mb":    xorMBs,
				"tolower_mb":      lowMBs,
			})
		}
		fmt.Fprintf(stdout, "Throughput (64 MiB L2-hot):\n  GF(2^8) MulAdd: %.1f MiB/s\n  XOR Bytes:      %.1f MiB/s\n  ToLowerASCII:   %.1f MiB/s\n",
			gfMBs, xorMBs, lowMBs)
		return 0
	}
	if *asJSON {
		return writeJSON(stdout, caps)
	}
	return 0
}

func selectCLICandidate(res updater.Result, pkgFilter string) (updater.CandidateAsset, error) {
	pkgFilter = strings.TrimSpace(strings.ToLower(pkgFilter))
	if pkgFilter != "" {
		for _, c := range res.Candidates {
			if strings.ToLower(string(c.Format)) == pkgFilter || strings.Contains(strings.ToLower(c.Asset.Name), pkgFilter) {
				return c, nil
			}
		}
		return updater.CandidateAsset{}, fmt.Errorf("no release asset matched -pkg=%q", pkgFilter)
	}
	if len(res.Candidates) > 0 {
		return res.Candidates[0], nil
	}
	if res.AssetName == "" || res.DownloadURL == "" {
		return updater.CandidateAsset{}, fmt.Errorf("no compatible release asset found for current platform")
	}
	_, fmtKind, _, isUni := updater.ClassifyAssetFormat(res.AssetName)
	return updater.CandidateAsset{
		Asset:       updater.ReleaseAsset{Name: res.AssetName, DownloadURL: res.DownloadURL, Size: res.AssetSize},
		Format:      fmtKind,
		IsUniversal: isUni,
		Recommended: true,
	}, nil
}

func runUpdate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ch := fs.String("channel", "stable", "update channel: stable or prerelease")
	apply := fs.Bool("apply", false, "download, verify SHA-256, and install update")
	pkgFlag := fs.String("pkg", "", "override package format or filename substring (e.g. deb, rpm, tar.gz, tar.zst)")
	dirFlag := fs.String("dir", "", "override target installation directory (portable or Windows setup)")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector update [-channel stable|prerelease] [-apply] [-pkg format] [-dir path] [-json]")
		return 2
	}

	res := updater.CheckLatestWithConfig(ctx, updater.AppVersion, updater.Config{
		Channel: updater.NormalizeChannel(*ch),
	})
	if *asJSON && !*apply {
		return writeJSON(stdout, res)
	}
	switch res.Status {
	case updater.StatusUpToDate:
		fmt.Fprintf(stdout, "PackVector v%s is up to date (channel=%s, install=%s).\n", res.CurrentVersion, res.Channel, res.Env.Method)
		return 0
	case updater.StatusNoReleaseYet:
		fmt.Fprintf(stdout, "No published release found yet on %s.\n", res.HTMLURL)
		return 0
	case updater.StatusError:
		fmt.Fprintf(stderr, "packvector update: %s\n", res.ErrorMessage)
		return 1
	case updater.StatusUpdateAvailable:
		fmt.Fprintf(stdout, "Update available: v%s -> v%s (%s)\n", res.CurrentVersion, res.LatestVersion, res.HTMLURL)
		fmt.Fprintf(stdout, "Detected install: method=%s target=%s writable=%v\n", res.Env.Method, res.Env.TargetDir, res.Env.DirWritable)
		if !*apply {
			for i, c := range res.Candidates {
				rec := ""
				if c.Recommended {
					rec = " [recommended]"
				}
				fmt.Fprintf(stdout, "  [%d] %s (%s, %d bytes)%s\n", i+1, c.Asset.Name, c.Format, c.Asset.Size, rec)
			}
			if res.Env.Method == updater.InstallFlatpak {
				fmt.Fprintln(stdout, "Updates in Flatpak are managed externally (`flatpak update io.github.scriptk1d.packvector`).")
			} else {
				fmt.Fprintln(stdout, "Run `packvector update -apply` to download, verify SHA-256, and install.")
			}
			return 0
		}
		if res.Env.Method == updater.InstallFlatpak {
			fmt.Fprintln(stderr, "packvector update: Flatpak builds must be updated via `flatpak update io.github.scriptk1d.packvector`")
			return 1
		}
		cand, err := selectCLICandidate(res, *pkgFlag)
		if err != nil {
			fmt.Fprintf(stderr, "packvector update: %v\n", err)
			return 1
		}
		dl, err := updater.DownloadAndVerifyCandidate(ctx, res, cand, nil, "", nil)
		if err != nil {
			fmt.Fprintf(stderr, "packvector update download failed: %v\n", err)
			return 1
		}
		ar, err := updater.ApplyUpdateWithOptions(ctx, dl, updater.ApplyOptions{
			BinaryName:       updater.DefaultRepo,
			TargetInstallDir: strings.TrimSpace(*dirFlag),
			AllowDowngrade:   res.IsChannelRollback,
		})
		if err != nil {
			fmt.Fprintf(stderr, "packvector update apply failed: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, ar)
		}
		fmt.Fprintf(stdout, "%s (SHA-256 verified: %s)\n", ar.Summary, dl.SHA256Hex[:16])
		return 0
	default:
		return 1
	}
}
