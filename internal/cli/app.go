// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/updater"
)

// IsSubcommand reports whether arg matches a headless CLI subcommand.
func IsSubcommand(arg string) bool {
	switch arg {
	case "ls", "list", "search", "find", "grep", "extract", "x", "e", "pack", "c", "add", "a", "rm", "d", "rn", "comment", "cat", "p", "test", "t", "info", "convert", "diff", "audit", "hash", "dedup", "checksum", "protect", "repair", "simd", "bench", "update", "version", "-v", "--version", "integrate", "desktop-entry", "completion", "help":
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
	case "completion":
		return runCompletion(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "packvector: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `PackVector - Fast Cross-Platform Archive Manager

Usage:
  packvector [archive]                          Open the desktop archive manager
  packvector --hud <archive>                    Extract immediately with the quick-extract capsule
  packvector ls [-i pat] [-x pat] <file|->      List archive contents without extracting
  packvector search [-regex] [-ext e] <q> <f>   Search filenames inside an archive
  packvector grep [-regex] [-case] <q> <f>      Search text content inside compressed files
  packvector extract|x [-o dir] [-overwrite m] [-flat] [-recursive] <f1> [f2..]
  packvector e [-o dir] [flags] <f1> [f2..]     Extract files directly into a single folder
  packvector pack|c -o <out|dir|-> [-prefix d] [-filter f] [-flat] [-L] [-test] [-separate] <inputs..>
  packvector add|a [-mode m] [-prefix dir] <archive> <inputs..>  Add/update/sync files
  packvector rm|d <archive> <entry-paths...>            Remove files from an archive
  packvector rn <archive> <old-path> <new-base-name>    Rename an entry inside an archive
  packvector comment [-set text] <archive>              View or edit archive comments
  packvector cat|p <archive> <entry-path...>            Print compressed file contents to stdout
  packvector test|t [-p pass] <f1> [f2..]       Verify archive integrity and check for corruption
  packvector info [-p pass] [-sha256] <f1> [..] Show archive details, compression ratio, and safety info
  packvector convert -o <out> [flags] <file>    Convert, re-compress, split, or encrypt an archive
  packvector diff [-p pass] <fileA> <fileB>     Compare two archives (added, removed, changed)
  packvector audit [-p pass] [-deep] <f1> [..]  Scan archives for suspicious files and security risks
  packvector hash [-p pass] <f1> [f2..]         Compute CRC-32 and SHA-256 digests of archive contents
  packvector dedup [-min-bytes 1] [-json] <f1> [..] Find duplicate files and wasted space
  packvector checksum [-alg sha256|crc32] [-verify sums] <f>  Generate or verify checksum files
  packvector protect [-r 10] [-o rec] <file>    Create a recovery record (.pvrec) for damage protection
  packvector repair [-rec file] [-o out] <file> Verify and repair a damaged archive using .pvrec/.par2
  packvector bench [-mb 16] [-json]             Run an archive compression and recovery speed test
  packvector update [-channel stable|beta] [-apply] [-json]  Check for or install PackVector updates
  packvector version                            Show PackVector version info
  packvector integrate [status|install|uninstall]  Add or remove file manager right-click menu entries
  packvector completion [bash|zsh|fish|powershell] Print shell autocompletion script`)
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
