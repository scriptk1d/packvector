// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/recovery"
)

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
