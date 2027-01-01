// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"context"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"

	_ "github.com/scriptk1d/packvector/pkg/codec/brotli"
	_ "github.com/scriptk1d/packvector/pkg/codec/bzip2"
	_ "github.com/scriptk1d/packvector/pkg/codec/deflate"
	_ "github.com/scriptk1d/packvector/pkg/codec/gzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lz4"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzip"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzo"
	_ "github.com/scriptk1d/packvector/pkg/codec/lzw"
	_ "github.com/scriptk1d/packvector/pkg/codec/pbzx"
	_ "github.com/scriptk1d/packvector/pkg/codec/s2"
	_ "github.com/scriptk1d/packvector/pkg/codec/xz"
	_ "github.com/scriptk1d/packvector/pkg/codec/zstd"

	_ "github.com/scriptk1d/packvector/pkg/format/ar"
	_ "github.com/scriptk1d/packvector/pkg/format/arj"
	_ "github.com/scriptk1d/packvector/pkg/format/asar"
	_ "github.com/scriptk1d/packvector/pkg/format/big"
	_ "github.com/scriptk1d/packvector/pkg/format/bsa"
	_ "github.com/scriptk1d/packvector/pkg/format/cab"
	_ "github.com/scriptk1d/packvector/pkg/format/cfb"
	_ "github.com/scriptk1d/packvector/pkg/format/cpio"
	_ "github.com/scriptk1d/packvector/pkg/format/cramfs"
	_ "github.com/scriptk1d/packvector/pkg/format/deb"
	_ "github.com/scriptk1d/packvector/pkg/format/erofs"
	_ "github.com/scriptk1d/packvector/pkg/format/exfat"
	_ "github.com/scriptk1d/packvector/pkg/format/ext4"
	_ "github.com/scriptk1d/packvector/pkg/format/fat"
	_ "github.com/scriptk1d/packvector/pkg/format/hfsplus"
	_ "github.com/scriptk1d/packvector/pkg/format/iso"
	_ "github.com/scriptk1d/packvector/pkg/format/lzh"
	_ "github.com/scriptk1d/packvector/pkg/format/mar"
	_ "github.com/scriptk1d/packvector/pkg/format/ntfs"
	_ "github.com/scriptk1d/packvector/pkg/format/pak"
	_ "github.com/scriptk1d/packvector/pkg/format/pck"
	_ "github.com/scriptk1d/packvector/pkg/format/rar"
	_ "github.com/scriptk1d/packvector/pkg/format/rawstream"
	_ "github.com/scriptk1d/packvector/pkg/format/romfs"
	_ "github.com/scriptk1d/packvector/pkg/format/rpm"
	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
	_ "github.com/scriptk1d/packvector/pkg/format/squashfs"
	_ "github.com/scriptk1d/packvector/pkg/format/tar"
	_ "github.com/scriptk1d/packvector/pkg/format/udf"
	_ "github.com/scriptk1d/packvector/pkg/format/vpk"
	_ "github.com/scriptk1d/packvector/pkg/format/wad"
	_ "github.com/scriptk1d/packvector/pkg/format/warc"
	_ "github.com/scriptk1d/packvector/pkg/format/wim"
	_ "github.com/scriptk1d/packvector/pkg/format/xar"
	_ "github.com/scriptk1d/packvector/pkg/format/zip"
)

func TestRunBenchmarkSuiteCoversAllCategoriesAndMetrics(t *testing.T) {
	ctx := context.Background()
	rep, err := engine.RunBenchmarkSuite(ctx, engine.BenchSuiteOptions{
		CorpusMiB:   1,
		Category:    engine.BenchCatAll,
		IncludeSlow: false,
	})
	if err != nil {
		t.Fatalf("RunBenchmarkSuite failed: %v", err)
	}
	if rep.Arch == "" || rep.CPUs <= 0 || rep.SIMDBackend == "" {
		t.Fatalf("expected hardware capabilities populated, got %+v", rep)
	}

	catCounts := map[engine.BenchCategory]int{}
	seenNames := map[string]engine.BenchMetric{}
	for _, m := range rep.Metrics {
		catCounts[m.Category]++
		seenNames[m.Name] = m
		if m.ElapsedMs < 0 {
			t.Errorf("metric %q reported negative elapsed ms: %+v", m.Name, m)
		}
		if m.PackMBs <= 0 && m.Throughput <= 0 {
			t.Errorf("metric %q missing throughput measurement: %+v", m.Name, m)
		}
	}

	for _, wantCat := range []engine.BenchCategory{
		engine.BenchCatCodec,
		engine.BenchCatContainer,
		engine.BenchCatFilesystem,
		engine.BenchCatSecurity,
		engine.BenchCatSIMD,
	} {
		if catCounts[wantCat] == 0 {
			t.Errorf("missing benchmark metrics for category %q", wantCat)
		}
	}

	if m, ok := seenNames["codec/zstd"]; !ok || m.RatioPct <= 0 || m.ExtractMBs <= 0 {
		t.Errorf("missing or incomplete codec/zstd metric: %+v", m)
	}
	if m, ok := seenNames["codec/lzip"]; !ok || m.ExtractMBs <= 0 {
		t.Errorf("missing or incomplete codec/lzip metric: %+v", m)
	}
	if m, ok := seenNames[".tar.zst (Zstd L3)"]; !ok || m.FilesPerSec <= 0 || m.RatioPct <= 0 {
		t.Errorf("missing files/s or ratio on .tar.zst: %+v", m)
	}
	if _, ok := seenNames[".ext4 (Linux)"]; !ok {
		t.Errorf("missing filesystem benchmark .ext4 (Linux)")
	}
	if m, ok := seenNames["YAML Security Audit (4096 entries)"]; !ok || m.FilesPerSec <= 0 {
		t.Errorf("missing YAML audit benchmark metric: %+v", m)
	}

	// Verify category-filtered invocation returns only that category.
	onlySIMD, err := engine.RunBenchmarkSuite(ctx, engine.BenchSuiteOptions{
		CorpusMiB: 1,
		Category:  engine.BenchCatSIMD,
	})
	if err != nil {
		t.Fatalf("RunBenchmarkSuite(simd) failed: %v", err)
	}
	if len(onlySIMD.Metrics) < 5 {
		t.Fatalf("expected >=5 SIMD benchmarks, got %d", len(onlySIMD.Metrics))
	}
	for _, m := range onlySIMD.Metrics {
		if m.Category != engine.BenchCatSIMD || !strings.HasPrefix(m.Name, "SIMD ") {
			t.Errorf("unexpected metric in simd-only report: %+v", m)
		}
	}
}
