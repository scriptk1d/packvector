// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func writeJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return 1
	}
	return 0
}

type benchMetric struct {
	Name       string  `json:"name"`
	PackMBs    float64 `json:"pack_mb_s,omitempty"`
	ExtractMBs float64 `json:"extract_mb_s,omitempty"`
	Throughput float64 `json:"throughput_mb_s,omitempty"`
	RatioPct   float64 `json:"ratio_pct,omitempty"`
	ElapsedMs  float64 `json:"elapsed_ms"`
}

type benchReport struct {
	Arch        string        `json:"arch"`
	CPUs        int           `json:"cpus"`
	SIMDBackend string        `json:"simd_backend"`
	CorpusMiB   int           `json:"corpus_mib"`
	Metrics     []benchMetric `json:"metrics"`
}

func runBench(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sizeMB := fs.Int("mb", 16, "synthetic mixed corpus size in MiB (1..256)")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "usage: packvector bench [-mb 16] [-json]")
		return 2
	}
	mb := min(max(*sizeMB, 1), 256)

	tmp, err := os.MkdirTemp("", "packvector-bench-*")
	if err != nil {
		fmt.Fprintf(stderr, "packvector bench: tempdir: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmp)

	// Generate a realistic mixed corpus (70% structured source-like text + 30% incompressible binary).
	srcDir := filepath.Join(tmp, "corpus")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "packvector bench: mkdir: %v\n", err)
		return 1
	}

	totalBytes := int64(mb) << 20
	textTotal := (totalBytes * 70) / 100
	binTotal := totalBytes - textTotal

	const numTextFiles = 32
	perText := int(textTotal / numTextFiles)
	textSeed := []byte("package packvector\n// Pure-Go SIMD accelerated archival & security inspection engine.\nfunc ProcessBlock(dst, src []byte, level int) int {\n\tfor i := range src { dst[i] ^= src[i] }\n\treturn len(src)\n}\n")
	for i := range numTextFiles {
		buf := make([]byte, 0, perText+64)
		for len(buf) < perText {
			buf = append(buf, textSeed...)
			buf = fmt.Appendf(buf, "// shard-%02d-offset-%d\n", i, len(buf))
		}
		if err := os.WriteFile(filepath.Join(srcDir, fmt.Sprintf("module_%02d.go", i)), buf[:perText], 0o644); err != nil {
			fmt.Fprintf(stderr, "packvector bench: write corpus: %v\n", err)
			return 1
		}
	}
	binData := make([]byte, binTotal)
	_, _ = rand.Read(binData)
	if err := os.WriteFile(filepath.Join(srcDir, "payload.bin"), binData, 0o644); err != nil {
		fmt.Fprintf(stderr, "packvector bench: write binary: %v\n", err)
		return 1
	}

	caps := simd.Capabilities()
	rep := benchReport{
		Arch:        caps.Arch,
		CPUs:        runtime.GOMAXPROCS(0),
		SIMDBackend: caps.PrimarySIMD,
		CorpusMiB:   mb,
	}

	totalMiB := float64(totalBytes) / (1 << 20)
	runContainerCase := func(label, outName string, wOpts vfs.WriteOptions) {
		arcPath := filepath.Join(tmp, outName)
		t0 := time.Now()
		_, err := engine.ExecutePack(ctx, engine.PackJob{
			OutputPath: arcPath,
			Inputs:     []string{srcDir},
			WriteOpts:  wOpts,
		})
		packDur := time.Since(t0)
		if err != nil {
			return
		}
		st, _ := os.Stat(arcPath)
		ratio := 100.0
		if st != nil && totalBytes > 0 {
			ratio = float64(st.Size()) * 100.0 / float64(totalBytes)
		}

		extDir := filepath.Join(tmp, "ext-"+outName)
		t1 := time.Now()
		_, extErr := engine.ExecuteDirectFileExtract(ctx, arcPath, engine.DirectExtractJob{
			BaseDestDir: extDir,
			UseSmartDir: false,
			Password:    vfs.StaticPassword(string(wOpts.Password)),
			WriterOpts:  security.RootWriterOptions{FastOverwrite: true},
		})
		extDur := time.Since(t1)
		_ = os.RemoveAll(extDir)
		if extErr != nil {
			return
		}

		rep.Metrics = append(rep.Metrics, benchMetric{
			Name:       label,
			PackMBs:    totalMiB / max(packDur.Seconds(), 1e-6),
			ExtractMBs: totalMiB / max(extDur.Seconds(), 1e-6),
			RatioPct:   ratio,
			ElapsedMs:  float64((packDur + extDur).Microseconds()) / 1000.0,
		})
	}

	runContainerCase(".tar.zst (Zstd L3)", "bench.tar.zst", vfs.WriteOptions{CodecID: "zstd", Level: 3})
	runContainerCase(".zip (Deflate L5)", "bench.zip", vfs.WriteOptions{Level: 5})
	runContainerCase(".zip (AES-256 + Deflate)", "bench-aes.zip", vfs.WriteOptions{
		Level:      5,
		Encryption: vfs.EncryptAES256,
		Password:   []byte("PackVectorBench!"),
	})

	// Reed-Solomon SIMD recovery benchmark over the generated .tar.zst archive.
	zstPath := filepath.Join(tmp, "bench.tar.zst")
	if st, sErr := os.Stat(zstPath); sErr == nil && st.Size() > 0 {
		t0 := time.Now()
		if _, err := recovery.Create(ctx, zstPath, zstPath+".pvrec", recovery.CreateOptions{RedundancyPercent: 10}); err == nil {
			dur := time.Since(t0)
			rep.Metrics = append(rep.Metrics, benchMetric{
				Name:       "Recovery (.pvrec 10% SIMD)",
				Throughput: (float64(st.Size()) / (1 << 20)) / max(dur.Seconds(), 1e-6),
				ElapsedMs:  float64(dur.Microseconds()) / 1000.0,
			})
		}
	}

	// L2-hot SIMD micro-kernels (64 MiB each)
	const blk = 64 << 10
	const iters = 1024
	totalSIMD := float64(blk*iters) / (1 << 20)
	low, high := simd.BuildGF256Tables(0x53)
	dst := make([]byte, blk)
	src := make([]byte, blk)
	for i := range src {
		src[i] = byte(i*37 + 13)
	}

	tGF := time.Now()
	for range iters {
		simd.MulAddGF256(dst, src, &low, &high)
	}
	dGF := time.Since(tGF)
	rep.Metrics = append(rep.Metrics, benchMetric{
		Name:       "SIMD GF(2^8) MulAdd",
		Throughput: totalSIMD / max(dGF.Seconds(), 1e-6),
		ElapsedMs:  float64(dGF.Microseconds()) / 1000.0,
	})

	tScan := time.Now()
	needle := []byte("powershell")
	for range iters {
		_ = simd.ContainsFoldASCII(src, needle)
	}
	dScan := time.Since(tScan)
	rep.Metrics = append(rep.Metrics, benchMetric{
		Name:       "SIMD ContainsFoldASCII",
		Throughput: totalSIMD / max(dScan.Seconds(), 1e-6),
		ElapsedMs:  float64(dScan.Microseconds()) / 1000.0,
	})

	if *asJSON {
		return writeJSON(stdout, rep)
	}

	fmt.Fprintf(stdout, "PackVector Built-in Benchmark | %s | %d threads | SIMD: %s | Corpus: %d MiB mixed\n\n",
		rep.Arch, rep.CPUs, rep.SIMDBackend, rep.CorpusMiB)
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "WORKLOAD\tPACK / THROUGHPUT\tEXTRACT\tSIZE RATIO\tELAPSED")
	for _, m := range rep.Metrics {
		if m.PackMBs > 0 {
			fmt.Fprintf(tw, "%s\t%.1f MiB/s\t%.1f MiB/s\t%.1f%%\t%.1f ms\n",
				m.Name, m.PackMBs, m.ExtractMBs, m.RatioPct, m.ElapsedMs)
		} else {
			fmt.Fprintf(tw, "%s\t%.1f MiB/s\t-\t-\t%.1f ms\n",
				m.Name, m.Throughput, m.ElapsedMs)
		}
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
