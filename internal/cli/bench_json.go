// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
)

func writeJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return 1
	}
	return 0
}

func runBench(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sizeMB := fs.Int("mb", 8, "synthetic mixed corpus size in MiB (1..128)")
	category := fs.String("category", "all", "category filter: all, codec, container, filesystem, security, simd")
	full := fs.Bool("full", false, "run slow codecs/containers on full corpus size instead of fast bounded sample")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector bench [-mb 8] [-category all|codec|container|filesystem|security|simd] [-full] [-json]")
		return 2
	}
	mb := min(max(*sizeMB, 1), 128)
	cat := engine.NormalizeBenchCategory(*category)

	rep, err := engine.RunBenchmarkSuite(ctx, engine.BenchSuiteOptions{
		CorpusMiB:   mb,
		Category:    cat,
		IncludeSlow: *full,
	})
	if err != nil {
		fmt.Fprintf(stderr, "packvector bench: %v\n", err)
		return 1
	}

	if *asJSON {
		return writeJSON(stdout, rep)
	}

	fmt.Fprintf(stdout, "PackVector Comprehensive Benchmark | %s | %d threads | SIMD: %s (%d-bit) | Corpus: %d MiB mixed | Total: %.1f ms\n\n",
		rep.Arch, rep.CPUs, rep.SIMDBackend, rep.VectorBits, rep.CorpusMiB, rep.ElapsedMs)
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CATEGORY\tWORKLOAD\tPACK / SPEED\tEXTRACT\tRATIO\tFILES/S\tALLOC\tELAPSED")
	for _, m := range rep.Metrics {
		packCol := "-"
		extCol := "-"
		ratioCol := "-"
		rateCol := "-"
		allocCol := "-"
		if m.PackMBs > 0 {
			packCol = fmt.Sprintf("%.1f MiB/s", m.PackMBs)
		} else if m.Throughput > 0 {
			packCol = fmt.Sprintf("%.1f MiB/s", m.Throughput)
		}
		if m.ExtractMBs > 0 {
			extCol = fmt.Sprintf("%.1f MiB/s", m.ExtractMBs)
		}
		if m.RatioPct > 0 {
			ratioCol = fmt.Sprintf("%.1f%%", m.RatioPct)
		}
		if m.FilesPerSec > 0 {
			if m.FilesPerSec >= 1000 {
				rateCol = fmt.Sprintf("%.1fk/s", m.FilesPerSec/1000.0)
			} else {
				rateCol = fmt.Sprintf("%.0f/s", m.FilesPerSec)
			}
		}
		if m.AllocKiB > 0 {
			if m.AllocKiB >= 1024 {
				allocCol = fmt.Sprintf("%.1f MiB", float64(m.AllocKiB)/1024.0)
			} else {
				allocCol = fmt.Sprintf("%d KiB", m.AllocKiB)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%.1f ms\n",
			m.Category, m.Name, packCol, extCol, ratioCol, rateCol, allocCol, m.ElapsedMs)
	}
	_ = tw.Flush()
	return 0
}

func runDedup(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dedup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	minBytes := fs.Int64("min-bytes", 1, "ignore files smaller than N bytes")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector dedup [-p password] [-p-file path] [-min-bytes 1] [-json] <archive> [more...]")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector dedup: %v\n", err)
		return 1
	}

	exitCode := 0
	var jsonReports []engine.DedupReport
	for _, arcPath := range fs.Args() {
		sess := engine.NewSession()
		if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
			_ = sess.Close()
			fmt.Fprintf(stderr, "packvector dedup %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		rep, err := sess.FindDuplicatesActive(ctx, *minBytes)
		_ = sess.Close()
		if err != nil {
			fmt.Fprintf(stderr, "packvector dedup %s: %v\n", arcPath, err)
			exitCode = 1
			continue
		}
		if *asJSON {
			if fs.NArg() == 1 {
				return writeJSON(stdout, rep)
			}
			jsonReports = append(jsonReports, rep)
			continue
		}
		if fs.NArg() > 1 {
			fmt.Fprintf(stdout, "==> %s <==\n", arcPath)
		}
		fmt.Fprintf(stdout, "Scanned %d files (%d size-colliding hashed) in %.1f ms | Duplicate groups: %d | Redundant files: %d | Wasted: %d B\n",
			rep.TotalFiles, rep.CandidatesHashed, rep.ElapsedMs, rep.DuplicateGroups, rep.DuplicateFiles, rep.WastedBytes)
		for _, g := range rep.Groups {
			fmt.Fprintf(stdout, "\n  [%s] %dx %d B (wasted %d B)\n", g.SHA256[:16], g.Count, g.FileSize, g.WastedBytes)
			for _, p := range g.Paths {
				fmt.Fprintf(stdout, "    - %s\n", p)
			}
		}
	}
	if *asJSON && fs.NArg() > 1 {
		if rc := writeJSON(stdout, jsonReports); rc != 0 {
			return rc
		}
	}
	return exitCode
}

func runChecksum(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("checksum", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pwd := fs.String("p", "", "archive password")
	pwdFile := fs.String("p-file", "", "read password from file")
	alg := fs.String("alg", "sha256", "checksum algorithm: sha256 or crc32")
	verifyPath := fs.String("verify", "", "verify archive entries against an existing manifest file")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: packvector checksum [-p password] [-p-file path] [-alg sha256|crc32] [-verify sums.txt] <archive>")
		return 2
	}

	pwdProv, err := resolveCLIPasswordProvider(*pwd, *pwdFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "packvector checksum: %v\n", err)
		return 1
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, fs.Arg(0), pwdProv); err != nil {
		fmt.Fprintf(stderr, "packvector checksum: %v\n", err)
		return 1
	}

	frame, _, _, _ := sess.ActiveLayerSnapshot()
	rows, err := security.AuditHashes(ctx, frame.Reader, nil, 0)
	if err != nil {
		fmt.Fprintf(stderr, "packvector checksum: %v\n", err)
		return 1
	}

	useCRC := strings.EqualFold(*alg, "crc32")
	byPath := make(map[string]string, len(rows))
	for _, r := range rows {
		val := strings.ToLower(r.SHA256)
		if useCRC {
			val = strings.ToLower(r.ActualCRC)
		}
		byPath[r.Path] = val
		if *verifyPath == "" {
			fmt.Fprintf(stdout, "%s  %s\n", val, r.Path)
		}
	}
	if *verifyPath == "" {
		return 0
	}

	mf, err := os.Open(*verifyPath)
	if err != nil {
		fmt.Fprintf(stderr, "packvector checksum: open manifest: %v\n", err)
		return 1
	}
	defer mf.Close()

	checked, failed := 0, 0
	sc := bufio.NewScanner(mf)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, "  ", 2)
		if len(fields) != 2 {
			fields = strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
		}
		want := strings.ToLower(strings.TrimSpace(fields[0]))
		rel := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		checked++
		got, ok := byPath[rel]
		if !ok {
			failed++
			fmt.Fprintf(stdout, "MISSING  %s\n", rel)
			continue
		}
		if got != want {
			failed++
			fmt.Fprintf(stdout, "FAILED   %s (got %s, want %s)\n", rel, got, want)
			continue
		}
		fmt.Fprintf(stdout, "OK       %s\n", rel)
	}
	if failed > 0 {
		fmt.Fprintf(stderr, "packvector checksum: %d/%d entries FAILED verification\n", failed, checked)
		return 1
	}
	fmt.Fprintf(stdout, "Verified %d/%d entries OK\n", checked, checked)
	return 0
}
