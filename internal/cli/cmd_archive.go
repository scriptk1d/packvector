// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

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
	unwrap := fs.Bool("recursive", false, "recursively unwrap nested archives inside extracted destination")
	unwrapAlias := fs.Bool("unwrap", false, "alias for -recursive")
	maxDepth := fs.Int("max-depth", 4, "maximum nested archive depth when -recursive is enabled (1..8)")
	deleteAfter := fs.Bool("delete-after", false, "delete source archive volume(s) after clean extraction")
	threads := fs.Int("j", 0, "worker concurrency (0 = auto)")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector extract [-o dir] [-p pass] [-p-file path] [-overwrite mode] [-flat] [-strip N] [-recursive] [-max-depth 4] [-delete-after] [-i pat] [-x pat] [-keep-broken] [-smart-root=true] <archive|-> [more...]")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector extract: %v\n", err)
		return 1
	}

	if *strip < 0 {
		fmt.Fprintf(stderr, "packvector extract: invalid -strip value %d (must be >= 0)\n", *strip)
		return 2
	}
	policy := security.ParseConflictPolicy(*overwrite)
	if strings.TrimSpace(*overwrite) != "" && policy == security.ConflictPolicyDefault {
		fmt.Fprintf(stderr, "packvector extract: unknown -overwrite policy %q\n", *overwrite)
		return 2
	}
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
			UnwrapNested:    *unwrap || *unwrapAlias,
			MaxNestedDepth:  *maxDepth,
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
		fmt.Fprintf(stdout, "Extracted %s -> %s (smart_wrapped=%v, blocked_threats=%d, skipped_conflicts=%d, broken_kept=%d, unwrapped=%d)\n",
			rawArg, res.FinalDestDir, res.WrappedInSub, res.SkippedThreats, res.SkippedConflicts, res.BrokenFiles, res.UnwrappedCount)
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
	filter := fs.String("filter", "auto", "7z preprocessing filter (auto, none, bcj, arm64, delta)")
	level := fs.Int("l", 5, "compression level (0..9)")
	solid := fs.Bool("solid", false, "enable solid compression block for supported formats such as .7z")
	encHeaders := fs.Bool("encrypt-headers", false, "encrypt filenames and metadata headers (for encrypted .7z)")
	zipCrypto := fs.Bool("zipcrypto", false, "use legacy PKWARE ZipCrypto instead of AES-256 when encrypting .zip")
	splitMB := fs.Int64("split-mb", 0, "split output into N MiB volume parts (.001, .002)")
	prefix := fs.String("prefix", "", "optional directory prefix inside archive")
	createSFX := fs.Bool("sfx", false, "create pure-Go self-extracting ZIP or 7z executable stub")
	sfxTarget := fs.String("sfx-target", "auto", "SFX executable stub target (auto, posix, windows)")
	sfxBanner := fs.String("sfx-banner", "", "optional banner message displayed when SFX runs")
	comment := fs.String("comment", "", "optional archive comment")
	threads := fs.Int("j", 0, "worker concurrency (0 = auto)")
	inc := fs.String("i", "", "comma-separated include glob patterns")
	exc := fs.String("x", "", "comma-separated exclude glob patterns")
	flat := fs.Bool("flat", false, "flatten folder hierarchy when packing (filenames only)")
	followLinks := fs.Bool("L", false, "follow symbolic links and pack target contents")
	followLinksAlias := fs.Bool("follow-symlinks", false, "alias for -L")
	testAfter := fs.Bool("test", false, "verify archive integrity after packing")
	deleteAfter := fs.Bool("delete-after", false, "delete source files after clean archive verification")
	separate := fs.Bool("separate", false, "pack each input into its own independent archive (-o sets output directory)")
	if err := fs.Parse(args); err != nil || (!*separate && *outPath == "") || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector pack -o <output|dir|-> [-format tar|zip|7z|wim|iso|cab] [-p password] [-zipcrypto] [-encrypt-headers] [-solid] [-codec zstd|lzma2|lzma|bzip2|xz] [-filter auto|none|bcj|arm64|delta] [-l 5] [-prefix dir] [-flat] [-L] [-test] [-delete-after] [-separate] [-sfx] [-sfx-target auto|posix|windows] [-sfx-banner text] [-comment text] [-i pat] [-x pat] <inputs...>")
		return 2
	}
	if *separate && *outPath == "-" {
		fmt.Fprintln(stderr, "packvector pack: cannot stream multiple separate archives to stdout")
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
	if !solidSet && isSevenZipTarget(*formatID, *outPath) {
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

	writeOpts := vfs.WriteOptions{
		CodecID:        *codecID,
		Filter:         *filter,
		Level:          *level,
		Concurrency:    max(*threads, 0),
		Encryption:     encMode,
		EncryptHeaders: *encHeaders && encMode == vfs.EncryptAES256,
		Solid:          useSolid,
		Password:       pwdBytes,
		SplitBytes:     *splitMB << 20,
	}

	if *separate {
		outDir := strings.TrimSpace(*outPath)
		eachRes, eErr := engine.ExecutePackEach(ctx, engine.PackEachJob{
			OutputDir:           outDir,
			FormatID:            *formatID,
			CreateSFX:           *createSFX,
			SFXTarget:           *sfxTarget,
			SFXBanner:           *sfxBanner,
			FlattenPaths:        *flat,
			DereferenceSymlinks: *followLinks || *followLinksAlias,
			TestAfterPack:       *testAfter,
			DeleteSources:       *deleteAfter,
			Inputs:              fs.Args(),
			IncludePatterns:     splitFilterPatterns(*inc),
			ExcludePatterns:     splitFilterPatterns(*exc),
			Comment:             *comment,
			WriteOpts:           writeOpts,
		})
		if eErr != nil {
			fmt.Fprintf(stderr, "packvector pack: %v\n", eErr)
			return 1
		}
		fmt.Fprintf(stdout, "Packed %d archive(s), %d entries (%d raw bytes) -> %v\n",
			len(eachRes.OutputFiles), eachRes.TotalEntries, eachRes.TotalRawBytes, eachRes.OutputFiles)
		return 0
	}

	job := engine.PackJob{
		OutputPath:          *outPath,
		FormatID:            *formatID,
		ArchivePrefix:       *prefix,
		CreateSFX:           *createSFX,
		SFXTarget:           *sfxTarget,
		SFXBanner:           *sfxBanner,
		FlattenPaths:        *flat,
		DereferenceSymlinks: *followLinks || *followLinksAlias,
		TestAfterPack:       *testAfter,
		DeleteSources:       *deleteAfter,
		Inputs:              fs.Args(),
		IncludePatterns:     splitFilterPatterns(*inc),
		ExcludePatterns:     splitFilterPatterns(*exc),
		Comment:             *comment,
		WriteOpts:           writeOpts,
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
		fmt.Fprintf(stdout, "Packed %d entries (%d raw bytes, verified=%v) -> %v\n",
			res.EntriesCount, res.RawBytes, res.Verified, res.OutputFiles)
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
	modeRaw := fs.String("mode", "replace", "merge mode: replace, update, freshen, sync")
	inc := fs.String("i", "", "comma-separated include glob patterns")
	exc := fs.String("x", "", "comma-separated exclude glob patterns")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector add [-p password] [-p-file path] [-prefix dir] [-mode replace|update|freshen|sync] [-i pat] [-x pat] <archive> <inputs...>")
		return 2
	}

	mode, err := engine.NormalizeAddMode(*modeRaw)
	if err != nil {
		fmt.Fprintf(stderr, "packvector add: %v\n", err)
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
	res, err := sess.AddPathsWithOptions(ctx, fs.Args()[1:], engine.AddOptions{
		ArchiveDir:      *prefix,
		Mode:            mode,
		IncludePatterns: splitFilterPatterns(*inc),
		ExcludePatterns: splitFilterPatterns(*exc),
		Password:        pwdProv,
	})
	if err != nil {
		fmt.Fprintf(stderr, "packvector add: %v\n", err)
		return 1
	}
	if mode != engine.AddModeReplace {
		fmt.Fprintf(stdout, "Updated %s (added=%d, updated=%d, skipped=%d, removed=%d)\n",
			archivePath, res.Added, res.Updated, res.Skipped, res.Removed)
	} else {
		fmt.Fprintf(stdout, "Added %d item(s) to %s\n", res.Added+res.Updated, archivePath)
	}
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
	find := fs.String("find", "", "substring or regex pattern to match in entry names")
	replace := fs.String("replace", "", "replacement text (supports {name}, {ext}, {num}, and $1/${1} with -regex)")
	useRegex := fs.Bool("regex", false, "interpret -find as a regular expression")
	caseSensitive := fs.Bool("case-sensitive", false, "match -find case-sensitively")
	caseMode := fs.String("case", "", "transform letter case (lower, upper, title)")
	prefix := fs.String("prefix", "", "prepend string to renamed names")
	suffix := fs.String("suffix", "", "append string before extension (or end with -include-ext)")
	includeExt := fs.Bool("include-ext", false, "apply -find/-replace and -case to file extensions too")
	start := fs.Int("start", 1, "counter starting value for {num}")
	step := fs.Int("step", 1, "counter step increment for {num}")
	pad := fs.Int("pad", 1, "counter zero-padding width for {num}")
	dryRun := fs.Bool("dry-run", false, "preview batch rename mappings without modifying the archive")
	asJSON := fs.Bool("json", false, "emit structured JSON preview or result")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector rn [-p password] [-p-file path] <archive> <old-path> <new-base-name>")
		fmt.Fprintln(stderr, "       packvector rn [-p password] [-find pat] [-replace text] [-regex] [-case lower|upper|title] [-prefix s] [-suffix s] [-include-ext] [-start 1] [-step 1] [-pad 1] [-dry-run] [-json] <archive> [targets/globs...]")
		return 2
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	batchMode := visited["find"] || visited["replace"] || visited["regex"] ||
		visited["case-sensitive"] || visited["case"] || visited["prefix"] ||
		visited["suffix"] || visited["include-ext"] || visited["start"] ||
		visited["step"] || visited["pad"] || visited["dry-run"] || visited["json"] ||
		fs.NArg() != 3 || (fs.NArg() >= 2 && strings.ContainsAny(fs.Arg(1), "*?["))

	if !batchMode && fs.NArg() != 3 {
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

	if !batchMode {
		count, err := sess.RenamePathInActive(ctx, fs.Arg(1), fs.Arg(2), pwdProv, nil)
		if err != nil {
			fmt.Fprintf(stderr, "packvector rn: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Renamed %d entry(s) in %s\n", count, archivePath)
		return 0
	}

	targets, err := expandArchiveTargetPatterns(sess, fs.Args()[1:])
	if err != nil {
		fmt.Fprintf(stderr, "packvector rn: %v\n", err)
		return 1
	}

	rule := engine.BatchRenameRule{
		Paths:         targets,
		Find:          *find,
		Replace:       *replace,
		UseRegex:      *useRegex,
		CaseSensitive: *caseSensitive,
		CaseMode:      *caseMode,
		Prefix:        *prefix,
		Suffix:        *suffix,
		IncludeExt:    *includeExt,
		CounterStart:  *start,
		CounterStep:   *step,
		CounterPad:    *pad,
	}

	items, err := sess.PreviewBatchRename(rule)
	if err != nil {
		fmt.Fprintf(stderr, "packvector rn: %v\n", err)
		return 1
	}

	if *dryRun {
		if *asJSON {
			var conflicts, changed int
			for _, it := range items {
				if it.Conflict != "" {
					conflicts++
				}
				if it.Changed {
					changed++
				}
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(struct {
				Archive   string                          `json:"archive"`
				DryRun    bool                            `json:"dry_run"`
				Changed   int                             `json:"changed"`
				Conflicts int                             `json:"conflicts"`
				Items     []engine.BatchRenamePreviewItem `json:"items"`
			}{
				Archive:   archivePath,
				DryRun:    true,
				Changed:   changed,
				Conflicts: conflicts,
				Items:     items,
			})
			return 0
		}
		for _, it := range items {
			switch {
			case it.Conflict != "":
				fmt.Fprintf(stdout, "CONFLICT  %s -> %s (%s)\n", it.OldPath, it.NewPath, it.Conflict)
			case it.Changed:
				fmt.Fprintf(stdout, "RENAME    %s -> %s\n", it.OldPath, it.NewPath)
			default:
				fmt.Fprintf(stdout, "UNCHANGED %s\n", it.OldPath)
			}
		}
		return 0
	}

	count, err := sess.BatchRenamePathsInActive(ctx, rule, pwdProv, nil)
	if err != nil {
		fmt.Fprintf(stderr, "packvector rn: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			Archive string                          `json:"archive"`
			Renamed int                             `json:"renamed"`
			Items   []engine.BatchRenamePreviewItem `json:"items"`
		}{
			Archive: archivePath,
			Renamed: count,
			Items:   items,
		})
		return 0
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

func runConvert(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output archive path")
	formatID := fs.String("format", "", "explicit target format override (zip, 7z, tar, cpio, etc.)")
	srcPwd := fs.String("p", "", "source archive password")
	srcPwdFile := fs.String("p-file", "", "read source archive password from file")
	outPwd := fs.String("out-p", "", "output AES-256 encryption password (for .zip, .7z)")
	outPwdFile := fs.String("out-p-file", "", "read output AES-256 encryption password from file")
	codecID := fs.String("codec", "", "output codec override (zstd, lzma2, lzma, deflate, xz, gzip, lz4, bzip2, brotli, zlib, compress, xpress, mszip, store)")
	filter := fs.String("filter", "auto", "7z preprocessing filter (auto, none, bcj, arm64, delta)")
	level := fs.Int("l", 5, "compression level (0..9)")
	solid := fs.Bool("solid", false, "enable solid compression block for supported formats such as .7z")
	encHeaders := fs.Bool("encrypt-headers", false, "encrypt filenames and metadata headers (for encrypted .7z)")
	zipCrypto := fs.Bool("zipcrypto", false, "use legacy PKWARE ZipCrypto instead of AES-256 when encrypting .zip")
	splitMB := fs.Int64("split-mb", 0, "split output into N MiB volume parts")
	createSFX := fs.Bool("sfx", false, "create pure-Go self-extracting ZIP or 7z executable stub")
	sfxTarget := fs.String("sfx-target", "auto", "SFX executable stub target (auto, posix, windows)")
	sfxBanner := fs.String("sfx-banner", "", "optional banner message displayed when SFX runs")
	createRecovery := fs.Bool("recovery", false, "also create a .pvrec recovery record alongside converted output")
	comment := fs.String("comment", "", "optional archive comment")
	if err := fs.Parse(args); err != nil || *outPath == "" || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector convert -o <output> [-format fmt] [-p pass] [-p-file path] [-out-p newpass] [-zipcrypto] [-encrypt-headers] [-solid] [-codec codec] [-filter auto|none|bcj|arm64|delta] [-l 5] [-split-mb 0] [-sfx] [-sfx-target auto|posix|windows] [-sfx-banner text] [-recovery] <archive>")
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
	if !solidSet && isSevenZipTarget(*formatID, *outPath) {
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
		OutputPath:     *outPath,
		FormatID:       *formatID,
		Comment:        *comment,
		CreateSFX:      *createSFX,
		SFXTarget:      *sfxTarget,
		SFXBanner:      *sfxBanner,
		CreateRecovery: *createRecovery,
		WriteOpts: vfs.WriteOptions{
			CodecID:        *codecID,
			Filter:         *filter,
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

func isSevenZipTarget(formatID, outPath string) bool {
	if strings.EqualFold(formatID, "7z") || strings.EqualFold(formatID, "sevenz") || strings.EqualFold(formatID, "7zip") {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(outPath))
	return strings.HasSuffix(lower, ".7z") ||
		strings.HasSuffix(lower, ".7z.sh") ||
		strings.HasSuffix(lower, ".7z.exe") ||
		strings.HasSuffix(lower, ".7z.sfx") ||
		strings.HasSuffix(lower, ".7z.run")
}

func expandArchiveTargetPatterns(sess *engine.Session, rawPatterns []string) ([]string, error) {
	if len(rawPatterns) == 0 {
		return nil, nil
	}
	frame, _, _, ok := sess.ActiveLayerSnapshot()
	if !ok {
		return nil, vfs.ErrEntryNotFound
	}

	var candidates []string
	candSeen := make(map[string]bool, len(frame.Entries))
	addCand := func(p string) {
		if p != "" && !candSeen[p] {
			candSeen[p] = true
			candidates = append(candidates, p)
		}
	}
	for i := range frame.Entries {
		cp := strings.Trim(strings.ReplaceAll(frame.Entries[i].Path, "\\", "/"), "/")
		if cp == "" {
			continue
		}
		cur := cp
		for {
			slash := strings.LastIndexByte(cur, '/')
			if slash < 0 {
				break
			}
			cur = cur[:slash]
			addCand(cur)
		}
		addCand(cp)
	}
	slices.Sort(candidates)

	var out []string
	outSeen := make(map[string]bool)
	for _, raw := range rawPatterns {
		pat := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if pat == "" {
			continue
		}
		if !strings.ContainsAny(pat, "*?[") {
			if !outSeen[pat] {
				outSeen[pat] = true
				out = append(out, pat)
			}
			continue
		}
		matchedAny := false
		for _, cand := range candidates {
			okFull, mErr := path.Match(pat, cand)
			if mErr != nil {
				return nil, fmt.Errorf("invalid glob pattern %q: %w", raw, mErr)
			}
			okBase := false
			if !okFull && !strings.Contains(pat, "/") {
				okBase, _ = path.Match(pat, path.Base(cand))
			}
			if okFull || okBase {
				matchedAny = true
				if !outSeen[cand] {
					outSeen[cand] = true
					out = append(out, cand)
				}
			}
		}
		if !matchedAny {
			return nil, fmt.Errorf("no archive entries matched %q", raw)
		}
	}
	return out, nil
}
