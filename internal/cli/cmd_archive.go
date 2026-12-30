// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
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
	createSFX := fs.Bool("sfx", false, "create pure-Go self-extracting ZIP executable stub")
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

func runConvert(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output archive path")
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
	comment := fs.String("comment", "", "optional archive comment")
	if err := fs.Parse(args); err != nil || *outPath == "" || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector convert -o <output> [-p pass] [-p-file path] [-out-p newpass] [-zipcrypto] [-encrypt-headers] [-solid] [-codec codec] [-filter auto|none|bcj|arm64|delta] [-l 5] [-split-mb 0] <archive>")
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
