// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// IsSubcommand reports whether arg matches a headless CLI subcommand.
func IsSubcommand(arg string) bool {
	switch arg {
	case "ls", "list", "extract", "x", "pack", "c", "audit", "hash", "desktop-entry", "help":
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
	case "extract", "x":
		return runExtract(ctx, args[1:], stdout, stderr)
	case "pack", "c":
		return runPack(ctx, args[1:], stdout, stderr)
	case "audit":
		return runAudit(ctx, args[1:], stdout, stderr)
	case "hash":
		return runHash(ctx, args[1:], stdout, stderr)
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
  packvector ls [-p pass] [-charset enc] <file> List entries without extracting
  packvector extract [-o dir] [-p pass] <file>  Extract archive safely via os.OpenRoot + SmartRoot
  packvector pack -o <out> [-p pass] <inputs..> Create archive (.tar.zst, .zip, .tar.xz, .tar.gz, .cpio)
  packvector audit [-p pass] <file>             Run static pre-flight ZipSlip/symlink/bomb scan
  packvector hash [-p pass] <file>              Stream-verify CRC32 and compute SHA-256 in memory
  packvector desktop-entry [exec-path]          Print Freedesktop .desktop MIME specification`)
}

func runList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	enc := fs.String("charset", charset.EncodingAuto, "filename encoding override")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector ls [-p password] [-charset enc] <archive>")
		return 2
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(*pwd)); err != nil {
		fmt.Fprintf(stderr, "packvector ls: %v\n", err)
		return 1
	}
	if *enc != "" {
		sess.SetCharset(*enc)
	}
	frame, caps, _, _ := sess.ActiveLayerSnapshot()
	fmt.Fprintf(stdout, "Format: %s | Topology: %s | Charset: %s | Entries: %d\n",
		caps.FormatID, caps.Topology.String(), frame.Charset, len(frame.Entries))

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MODE\tRAW SIZE\tCOMP SIZE\tMETHOD\tPATH")
	for _, e := range frame.Entries {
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
	smart := fs.Bool("smart-root", true, "automatically wrap scattered top-level entries")
	strict := fs.Bool("strict", false, "abort immediately on path traversal or escaping links")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector extract [-o dir] [-p password] [-smart-root=true] <archive>")
		return 2
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), vfs.StaticPassword(*pwd)); err != nil {
		fmt.Fprintf(stderr, "packvector extract: %v\n", err)
		return 1
	}
	if *enc != "" {
		sess.SetCharset(*enc)
	}
	res, err := sess.ExtractActive(ctx, *outDir, *smart, nil, security.RootWriterOptions{
		StrictThreats: *strict,
	})
	if err != nil {
		fmt.Fprintf(stderr, "packvector extract: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Extracted to %s (smart_wrapped=%v, blocked_threats=%d)\n",
		res.FinalDestDir, res.WrappedInSub, res.SkippedThreats)
	return 0
}

func runPack(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output archive path")
	pwd := fs.String("p", "", "AES-256 encryption password (supported for .zip)")
	codecID := fs.String("codec", "", "inner codec override (zstd, deflate, xz, gzip, lz4, bzip2, brotli)")
	level := fs.Int("l", 5, "compression level (0..9)")
	splitMB := fs.Int64("split-mb", 0, "split output into N MiB volume parts (.001, .002)")
	if err := fs.Parse(args); err != nil || *outPath == "" || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector pack -o <output> [-p password] [-codec zstd] [-l 5] <inputs...>")
		return 2
	}

	encMode := vfs.EncryptNone
	var pwdBytes []byte
	if *pwd != "" {
		encMode = vfs.EncryptAES256
		pwdBytes = []byte(*pwd)
	}

	res, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: *outPath,
		Inputs:     fs.Args(),
		WriteOpts: vfs.WriteOptions{
			CodecID:    *codecID,
			Level:      *level,
			Encryption: encMode,
			Password:   pwdBytes,
			SplitBytes: *splitMB << 20,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "packvector pack: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Packed %d entries (%d raw bytes) -> %v\n",
		res.EntriesCount, res.RawBytes, res.OutputFiles)
	return 0
}

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	rulesFile := fs.String("rules", "", "optional YAML rules file (PackVector, Sigma, or Nuclei file format)")
	deep := fs.Bool("deep", false, "run multi-core streaming payload malware scan in memory")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector audit [-p password] [-rules custom.yaml] [-deep] <archive>")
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
