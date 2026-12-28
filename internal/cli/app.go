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
	case "ls", "list", "search", "find", "extract", "x", "pack", "c", "test", "t", "info", "convert", "diff", "audit", "hash", "dedup", "checksum", "protect", "repair", "simd", "bench", "update", "version", "integrate", "desktop-entry", "help":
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
	case "extract", "x":
		return runExtract(ctx, args[1:], stdout, stderr)
	case "pack", "c":
		return runPack(ctx, args[1:], stdout, stderr)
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
	case "version":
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
  packvector extract [-o dir] [-i/-x] [-keep-broken] <f1> [f2..] Extract one or more archives safely via os.OpenRoot + MotW
  packvector pack -o <out|-> [-i/-x] <inputs..> Create archive (.tar.zst, .zip, .tar.xz, .tar.gz, .cpio)
  packvector test [-p pass] <file>              Stream-verify decompression and CRC-32 integrity
  packvector info [-p pass] [-sha256] <file>    Display archive container metadata, ratio, SIMD, and posture
  packvector convert -o <out> [flags] <file>    Repack/encrypt/split any readable archive into target format
  packvector diff [-p pass] <fileA> <fileB>     Compare two archives in memory (added/removed/modified)
  packvector audit [-p pass] [-deep] <file>     Run static or deep YAML malware & sandbox security scan
  packvector hash [-p pass] <file>              Stream-verify CRC32 and compute SHA-256 in memory
  packvector dedup [-min-bytes 1] [-json] <f>   Find exact duplicate files & wasted bytes inside archive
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
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	inc := fs.String("i", "", "comma-separated include glob patterns (e.g. '*.go,*.md')")
	exc := fs.String("x", "", "comma-separated exclude glob patterns (e.g. '*.tmp,node_modules')")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector ls [-p password] [-charset enc] [-i pat] [-x pat] [-json] <archive|->")
		return 2
	}

	targetPath, cleanup, err := resolveArchiveArgOrStdin(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "packvector ls: stdin: %v\n", err)
		return 1
	}
	defer cleanup()

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, targetPath, vfs.StaticPassword(*pwd)); err != nil {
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

func runExtract(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("o", ".", "destination base directory")
	pwd := fs.String("p", "", "archive password")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	inc := fs.String("i", "", "comma-separated include glob patterns")
	exc := fs.String("x", "", "comma-separated exclude glob patterns")
	smart := fs.Bool("smart-root", true, "automatically wrap scattered top-level entries")
	strict := fs.Bool("strict", false, "abort immediately on path traversal or escaping links")
	keepBroken := fs.Bool("keep-broken", false, "salvage damaged/truncated archives and keep partially recovered files")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector extract [-o dir] [-p password] [-i pat] [-x pat] [-keep-broken] [-smart-root=true] <archive|-> [more...]")
		return 2
	}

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
			UseSmartDir:     *smart,
			CharsetOverride: *enc,
			Password:        vfs.StaticPassword(*pwd),
			IncludePatterns: incPats,
			ExcludePatterns: excPats,
			Salvage:         *keepBroken,
			WriterOpts: security.RootWriterOptions{
				StrictThreats: *strict,
				FastOverwrite: true,
				KeepBroken:    *keepBroken,
			},
		})
		cleanup()
		if err != nil {
			fmt.Fprintf(stderr, "packvector extract: %s: %v\n", rawArg, err)
			return 1
		}
		fmt.Fprintf(stdout, "Extracted %s -> %s (smart_wrapped=%v, blocked_threats=%d, broken_kept=%d)\n",
			rawArg, res.FinalDestDir, res.WrappedInSub, res.SkippedThreats, res.BrokenFiles)
	}
	return 0
}

func runPack(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output archive path (or '-' for stdout)")
	formatID := fs.String("format", "", "explicit format when streaming to stdout (e.g. tar, zip, cpio)")
	pwd := fs.String("p", "", "AES-256 encryption password (supported for .zip)")
	codecID := fs.String("codec", "", "inner codec override (zstd, deflate, xz, gzip, lz4, bzip2, brotli)")
	level := fs.Int("l", 5, "compression level (0..9)")
	splitMB := fs.Int64("split-mb", 0, "split output into N MiB volume parts (.001, .002)")
	inc := fs.String("i", "", "comma-separated include glob patterns")
	exc := fs.String("x", "", "comma-separated exclude glob patterns")
	if err := fs.Parse(args); err != nil || *outPath == "" || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector pack -o <output|-> [-format tar] [-p password] [-codec zstd] [-l 5] [-i pat] [-x pat] <inputs...>")
		return 2
	}

	encMode := vfs.EncryptNone
	var pwdBytes []byte
	if *pwd != "" {
		encMode = vfs.EncryptAES256
		pwdBytes = []byte(*pwd)
	}

	job := engine.PackJob{
		OutputPath:      *outPath,
		FormatID:        *formatID,
		Inputs:          fs.Args(),
		IncludePatterns: splitFilterPatterns(*inc),
		ExcludePatterns: splitFilterPatterns(*exc),
		WriteOpts: vfs.WriteOptions{
			CodecID:    *codecID,
			Level:      *level,
			Encryption: encMode,
			Password:   pwdBytes,
			SplitBytes: *splitMB << 20,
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

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	rulesFile := fs.String("rules", "", "optional YAML rules file (PackVector, Sigma, or Nuclei file format)")
	deep := fs.Bool("deep", false, "run multi-core streaming payload malware scan in memory")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector audit [-p password] [-rules custom.yaml] [-deep] [-json] <archive>")
		return 2
	}

	sess := engine.NewSession()
	defer sess.Close()
	if *rulesFile != "" {
		if _, err := sess.RuleEngine().LoadYAMLFile(*rulesFile); err != nil {
			fmt.Fprintf(stderr, "packvector audit: load YAML rules: %v\n", err)
			return 1
		}
	}
	if err := sess.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(*pwd)); err != nil {
		fmt.Fprintf(stderr, "packvector audit: %v\n", err)
		return 1
	}
	if *deep {
		if _, err := sess.RunDeepSecurityAudit(ctx, 0, nil); err != nil {
			fmt.Fprintf(stderr, "packvector audit: deep scan: %v\n", err)
			return 1
		}
	}
	frame, _, _, _ := sess.ActiveLayerSnapshot()
	rep := frame.Audit
	if *asJSON {
		_ = writeJSON(stdout, rep)
		if rep.Level == security.RiskBlocked {
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "Security Posture: %s (entries=%d, traversals=%d, link_escapes=%d, bomb_suspects=%d, yaml_rule_hits=%d)\n",
		rep.Level, rep.TotalEntries, rep.TraversalCount, rep.LinkEscapeCount, rep.BombSuspectCount, rep.RuleHitCount)
	for _, iss := range rep.Issues {
		fmt.Fprintf(stdout, "  [%s] #%d %s: %s (%s)\n",
			iss.Severity, iss.EntryID, iss.Path, iss.Kind, iss.Detail)
	}
	if rep.Level == security.RiskBlocked {
		return 1
	}
	return 0
}

func runHash(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector hash [-p password] <archive>")
		return 2
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(*pwd)); err != nil {
		fmt.Fprintf(stderr, "packvector hash: %v\n", err)
		return 1
	}
	frame, _, _, _ := sess.ActiveLayerSnapshot()
	rows, err := security.AuditHashes(ctx, frame.Reader, nil, 0)
	if err != nil {
		fmt.Fprintf(stderr, "packvector hash: %v\n", err)
		return 1
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tCRC32\tSHA256\tBYTES\tPATH")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", r.Status, r.ActualCRC, r.SHA256, r.Bytes, r.Path)
	}
	_ = tw.Flush()
	return 0
}

func runTest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector test [-p password] [-charset enc] <archive>")
		return 2
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(*pwd)); err != nil {
		fmt.Fprintf(stderr, "packvector test: %v\n", err)
		return 1
	}
	if *enc != "" {
		sess.SetCharset(*enc)
	}

	res, err := sess.TestActiveIntegrity(ctx, nil, nil)
	if err != nil {
		fmt.Fprintf(stderr, "packvector test: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Tested %d files (%d bytes verified, %d CRC-32 checked) in %s\n",
		res.TestedFiles, res.VerifiedBytes, res.CRCChecked, res.Elapsed.Round(1e5))
	if len(res.FailedEntries) > 0 {
		for _, fail := range res.FailedEntries {
			fmt.Fprintf(stderr, "  FAIL: %s\n", fail)
		}
		return 1
	}
	fmt.Fprintln(stdout, "OK: all entries decompressed and verified cleanly")
	return 0
}

func runInfo(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	computeSHA := fs.Bool("sha256", false, "compute physical container SHA-256 digest")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector info [-p password] [-sha256] [-json] <archive>")
		return 2
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(*pwd)); err != nil {
		fmt.Fprintf(stderr, "packvector info: %v\n", err)
		return 1
	}
	info, ok := sess.InspectPhysicalInfo(*computeSHA)
	if !ok {
		fmt.Fprintln(stderr, "packvector info: unable to inspect archive metadata")
		return 1
	}
	meta, _, _, _ := sess.ActiveLayerMeta()
	if *asJSON {
		return writeJSON(stdout, map[string]any{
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
		})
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
	return 0
}

func runConvert(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output archive path")
	srcPwd := fs.String("p", "", "source archive password")
	outPwd := fs.String("out-p", "", "output AES-256 encryption password (for .zip)")
	codecID := fs.String("codec", "", "output codec override (zstd, deflate, xz, gzip, lz4, bzip2, brotli)")
	level := fs.Int("l", 5, "compression level (0..9)")
	splitMB := fs.Int64("split-mb", 0, "split output into N MiB volume parts")
	comment := fs.String("comment", "", "optional archive comment")
	if err := fs.Parse(args); err != nil || *outPath == "" || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector convert -o <output> [-p pass] [-out-p newpass] [-codec zstd] [-l 5] [-split-mb 0] <archive>")
		return 2
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(*srcPwd)); err != nil {
		fmt.Fprintf(stderr, "packvector convert: open source: %v\n", err)
		return 1
	}

	encMode := vfs.EncryptNone
	var pwdBytes []byte
	if *outPwd != "" {
		encMode = vfs.EncryptAES256
		pwdBytes = []byte(*outPwd)
	}

	res, err := sess.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
		OutputPath: *outPath,
		Comment:    *comment,
		WriteOpts: vfs.WriteOptions{
			CodecID:    *codecID,
			Level:      *level,
			Encryption: encMode,
			Password:   pwdBytes,
			SplitBytes: *splitMB << 20,
		},
	}, vfs.StaticPassword(*srcPwd), nil)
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

	sessA := engine.NewSession()
	defer sessA.Close()
	if err := sessA.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(passA)); err != nil {
		fmt.Fprintf(stderr, "packvector diff: open %s: %v\n", fs.Arg(0), err)
		return 1
	}

	sessB := engine.NewSession()
	defer sessB.Close()
	if err := sessB.OpenRootFile(ctx, fs.Arg(1), vfs.StaticPassword(passB)); err != nil {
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
	useRegex := fs.Bool("regex", false, "interpret pattern as regular expression")
	caseSensitive := fs.Bool("case", false, "case-sensitive match")
	onlyEnc := fs.Bool("encrypted", false, "only match encrypted entries")
	onlyNested := fs.Bool("nested", false, "only match nested archive entries")
	extFilter := fs.String("ext", "", "comma-separated extension filter (e.g. .go,.yaml)")
	scope := fs.String("type", "all", "entry filter: all, files, dirs")
	if err := fs.Parse(args); err != nil || fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: packvector search [-p pass] [-regex] [-case] [-encrypted] [-nested] [-ext .go,.md] [-type all|files|dirs] <pattern> <archive>")
		return 2
	}

	pattern := fs.Arg(0)
	archivePath := fs.Arg(1)

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, archivePath, vfs.StaticPassword(*pwd)); err != nil {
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
	outRec := fs.String("o", "", "output recovery record path (default <archive>.pvrec)")
	redundancy := fs.Int("r", 10, "Reed-Solomon redundancy percent (1..50)")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector protect [-r 10] [-o file.pvrec] <archive>")
		return 2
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
	recPath := fs.String("rec", "", "path to .pvrec recovery record (default <archive>.pvrec)")
	outPath := fs.String("o", "", "repaired output path (default overwrites archive in-place)")
	verifyOnly := fs.Bool("verify-only", false, "verify shard integrity without writing repaired output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector repair [-rec file.pvrec] [-o repaired] [-verify-only] <archive>")
		return 2
	}

	arcPath := fs.Arg(0)
	rp := *recPath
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

func runUpdate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ch := fs.String("channel", "stable", "update channel: stable or prerelease")
	apply := fs.Bool("apply", false, "download, verify SHA-256, and replace current binary")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector update [-channel stable|prerelease] [-apply] [-json]")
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
		fmt.Fprintf(stdout, "PackVector v%s is up to date (channel=%s).\n", res.CurrentVersion, res.Channel)
		return 0
	case updater.StatusNoReleaseYet:
		fmt.Fprintf(stdout, "No published release found yet on %s.\n", res.HTMLURL)
		return 0
	case updater.StatusError:
		fmt.Fprintf(stderr, "packvector update: %s\n", res.ErrorMessage)
		return 1
	case updater.StatusUpdateAvailable:
		fmt.Fprintf(stdout, "Update available: v%s -> v%s (%s)\n", res.CurrentVersion, res.LatestVersion, res.HTMLURL)
		if !*apply {
			if res.AssetName != "" {
				fmt.Fprintf(stdout, "Matched asset: %s (%d bytes)\nRun `packvector update -apply` to download, verify SHA-256, and install.\n", res.AssetName, res.AssetSize)
			}
			return 0
		}
		dl, err := updater.DownloadAndVerifyAsset(ctx, nil, res.LatestVersion, res.AssetName, res.DownloadURL, res.AssetSize, res.ChecksumsURL, nil)
		if err != nil {
			fmt.Fprintf(stderr, "packvector update download failed: %v\n", err)
			return 1
		}
		ar, err := updater.ApplyUpdate(dl, "")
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
