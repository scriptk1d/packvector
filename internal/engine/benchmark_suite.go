// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/recovery"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// BenchCategory partitions benchmark metrics into domain families.
type BenchCategory string

const (
	BenchCatAll        BenchCategory = "all"
	BenchCatCodec      BenchCategory = "codec"
	BenchCatContainer  BenchCategory = "container"
	BenchCatFilesystem BenchCategory = "filesystem"
	BenchCatSecurity   BenchCategory = "security"
	BenchCatSIMD       BenchCategory = "simd"
)

// BenchMetric holds full throughput, ratio, entry rate, memory allocation, and elapsed timing
// for a single measured codec, container, filesystem image, security primitive, or SIMD kernel.
type BenchMetric struct {
	Category    BenchCategory `json:"category"`
	Name        string        `json:"name"`
	Detail      string        `json:"detail,omitempty"`
	PackMBs     float64       `json:"pack_mb_s,omitempty"`
	ExtractMBs  float64       `json:"extract_mb_s,omitempty"`
	Throughput  float64       `json:"throughput_mb_s,omitempty"`
	RatioPct    float64       `json:"ratio_pct,omitempty"`
	FilesPerSec float64       `json:"files_per_sec,omitempty"`
	AllocKiB    int64         `json:"alloc_kib,omitempty"`
	ElapsedMs   float64       `json:"elapsed_ms"`
}

// BenchSuiteOptions configures RunBenchmarkSuite.
type BenchSuiteOptions struct {
	CorpusMiB   int
	Category    BenchCategory
	IncludeSlow bool
	OnProgress  func(done, total int, current string)
}

// BenchSuiteReport contains hardware info plus every measured workload across all selected categories.
type BenchSuiteReport struct {
	Arch        string        `json:"arch"`
	CPUs        int           `json:"cpus"`
	SIMDBackend string        `json:"simd_backend"`
	VectorBits  int           `json:"vector_bits"`
	Features    []string      `json:"simd_features,omitempty"`
	CorpusMiB   int           `json:"corpus_mib"`
	ElapsedMs   float64       `json:"elapsed_ms"`
	Metrics     []BenchMetric `json:"metrics"`
}

// NormalizeBenchCategory normalizes user-entered category filters.
func NormalizeBenchCategory(raw string) BenchCategory {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return BenchCatAll
	case "codec", "codecs", "stream":
		return BenchCatCodec
	case "container", "containers", "archive", "archives":
		return BenchCatContainer
	case "filesystem", "filesystems", "fs", "disk":
		return BenchCatFilesystem
	case "security", "crypto", "recovery", "audit":
		return BenchCatSecurity
	case "simd", "kernel", "kernels":
		return BenchCatSIMD
	default:
		return BenchCatAll
	}
}

func wantBenchCat(filter, target BenchCategory) bool {
	return filter == "" || filter == BenchCatAll || filter == target
}

func readTotalAllocBytes() uint64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.TotalAlloc
}

func buildMixedBenchBuffer(size int) []byte {
	if size <= 0 {
		return nil
	}
	textSize := (size * 70) / 100
	binSize := size - textSize
	seed := []byte("package packvector\n// Pure-Go SIMD accelerated archival & security inspection engine.\nfunc ProcessBlock(dst, src []byte, level int) int {\n\tfor i := range src { dst[i] ^= src[i] }\n\treturn len(src)\n}\n")
	out := make([]byte, 0, size+256)
	for len(out) < textSize {
		out = append(out, seed...)
		out = fmt.Appendf(out, "// record-offset=%d\n", len(out))
	}
	out = out[:textSize]
	binPart := make([]byte, binSize)
	_, _ = rand.Read(binPart)
	return append(out, binPart...)
}

func buildMixedCorpusTree(baseDir string, totalBytes int64, files int) (int64, int, error) {
	srcDir := filepath.Join(baseDir, "corpus")
	subDir := filepath.Join(srcDir, "assets")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		return 0, 0, err
	}
	files = max(files, 2)
	textTotal := (totalBytes * 70) / 100
	binTotal := totalBytes - textTotal
	perFile := max(int(textTotal)/files, 128)
	seed := []byte("package packvector\n// Pure-Go SIMD accelerated archival & security inspection engine.\nfunc ComputeHash(dst, src []byte, round int) int {\n\tfor i := range src { dst[i] ^= src[i] }\n\treturn len(src)\n}\n")
	var actual int64
	for i := range files {
		buf := make([]byte, 0, perFile+128)
		for len(buf) < perFile {
			buf = append(buf, seed...)
			buf = fmt.Appendf(buf, "// shard-%02d-off-%d\n", i, len(buf))
		}
		target := filepath.Join(srcDir, fmt.Sprintf("module_%02d.go", i))
		if i%4 == 3 {
			target = filepath.Join(subDir, fmt.Sprintf("submod_%02d.go", i))
		}
		if err := os.WriteFile(target, buf[:perFile], 0o644); err != nil {
			return 0, 0, err
		}
		actual += int64(perFile)
	}
	binA := make([]byte, max(int(binTotal/2), 64))
	binB := make([]byte, max(int(binTotal)-len(binA), 64))
	_, _ = rand.Read(binA)
	_, _ = rand.Read(binB)
	if err := os.WriteFile(filepath.Join(subDir, "payload_a.bin"), binA, 0o644); err != nil {
		return 0, 0, err
	}
	if err := os.WriteFile(filepath.Join(subDir, "payload_b.bin"), binB, 0o644); err != nil {
		return 0, 0, err
	}
	actual += int64(len(binA) + len(binB))
	return actual, files + 2, nil
}

func codecBenchProfile(id string) (level int, detail string, heavy bool) {
	switch id {
	case "zstd":
		return 3, "L3 multi-core", false
	case "lz4":
		return 3, "L3 block", false
	case "s2":
		return 3, "high-speed", false
	case "deflate":
		return 5, "L5 RFC 1951", false
	case "gzip":
		return 5, "L5 CRC32", false
	case "brotli":
		return 4, "Q4 dictionary", true
	case "bzip2":
		return 5, "L5 BWT", true
	case "lzip":
		return 3, "L3 LZMA CRC32", true
	case "lzma":
		return 3, "L3 single-stream", true
	case "xz":
		return 3, "L3 LZMA2 multi-core", true
	case "pbzx":
		return 3, "16 MiB XZ chunks", true
	case "compress":
		return 0, "LZW 12-16 bit", true
	default:
		return 3, "default", false
	}
}

func hasRegisteredWriter(formatID string) bool {
	for _, drv := range vfs.DefaultRegistry.Drivers() {
		if wCaps, ok := drv.WriterCaps(); ok && strings.EqualFold(wCaps.FormatID, formatID) {
			return true
		}
	}
	return false
}

// RunBenchmarkSuite benchmarks all registered stream codecs, archive containers,
// writable filesystem/disk image drivers, security/crypto/recovery primitives, and SIMD kernels.
func RunBenchmarkSuite(ctx context.Context, opts BenchSuiteOptions) (BenchSuiteReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	suiteStart := time.Now()
	mb := min(max(opts.CorpusMiB, 1), 128)
	catFilter := NormalizeBenchCategory(string(opts.Category))

	caps := simd.Capabilities()
	rep := BenchSuiteReport{
		Arch:        caps.Arch,
		CPUs:        runtime.GOMAXPROCS(0),
		SIMDBackend: caps.PrimarySIMD,
		VectorBits:  caps.VectorBits,
		Features:    caps.Features,
		CorpusMiB:   mb,
	}

	reportProgress := func(done, total int, label string) {
		if opts.OnProgress != nil {
			opts.OnProgress(done, total, label)
		}
	}

	// Build shared buffers cleanly only when needed.
	fullBufBytes := min(mb<<20, 8<<20)
	var rawBuf []byte
	if wantBenchCat(catFilter, BenchCatCodec) || wantBenchCat(catFilter, BenchCatSecurity) {
		rawBuf = buildMixedBenchBuffer(fullBufBytes)
	}

	type archiveBenchSpec struct {
		cat      BenchCategory
		name     string
		detail   string
		driverID string
		codecReq string
		fileName string
		wOpts    vfs.WriteOptions
		heavy    bool
	}

	containerSpecs := []archiveBenchSpec{
		// Streaming tar + codec matrix
		{BenchCatContainer, ".tar (Store)", "uncompressed POSIX tar", "tar", "", "b.tar", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".tar.zst (Zstd L3)", "multi-core zstd", "tar", "zstd", "b.tar.zst", vfs.WriteOptions{CodecID: "zstd", Level: 3}, false},
		{BenchCatContainer, ".tar.lz4 (LZ4 L3)", "fast frame lz4", "tar", "lz4", "b.tar.lz4", vfs.WriteOptions{CodecID: "lz4", Level: 3}, false},
		{BenchCatContainer, ".tar.lzo (LZO1X)", "parallel tar+lzo", "tar", "lzo", "b.tar.lzo", vfs.WriteOptions{CodecID: "lzo", Level: 5}, false},
		{BenchCatContainer, ".tar.s2 (S2)", "high-throughput s2", "tar", "s2", "b.tar.s2", vfs.WriteOptions{CodecID: "s2", Level: 3}, false},
		{BenchCatContainer, ".tar.gz (Gzip L5)", "deflate + CRC32", "tar", "gzip", "b.tar.gz", vfs.WriteOptions{CodecID: "gzip", Level: 5}, false},
		{BenchCatContainer, ".tar.bz2 (Bzip2 L5)", "Burrows-Wheeler", "tar", "bzip2", "b.tar.bz2", vfs.WriteOptions{CodecID: "bzip2", Level: 5}, true},
		{BenchCatContainer, ".tar.xz (XZ L3)", "parallel LZMA2 blocks", "tar", "xz", "b.tar.xz", vfs.WriteOptions{CodecID: "xz", Level: 3}, true},
		{BenchCatContainer, ".tar.lz (LZIP L3)", "GNU LZMA + CRC32", "tar", "lzip", "b.tar.lz", vfs.WriteOptions{CodecID: "lzip", Level: 3}, true},
		// Random-access & commercial containers
		{BenchCatContainer, ".zip (Deflate L5)", "batch worker pool", "zip", "", "b_def.zip", vfs.WriteOptions{CodecID: "deflate", Level: 5}, false},
		{BenchCatContainer, ".zip (Zstd L5)", "method 93 Zstandard", "zip", "zstd", "b_zst.zip", vfs.WriteOptions{CodecID: "zstd", Level: 5}, false},
		{BenchCatContainer, ".zip (AES-256)", "WinZip AE-2 + Deflate", "zip", "", "b_aes.zip", vfs.WriteOptions{CodecID: "deflate", Level: 5, Encryption: vfs.EncryptAES256, Password: []byte("PackVectorBench!26")}, false},
		{BenchCatContainer, ".zip (ZipCrypto)", "legacy stream cipher", "zip", "", "b_zc.zip", vfs.WriteOptions{CodecID: "deflate", Level: 5, Encryption: vfs.EncryptZipCrypto, Password: []byte("PackVectorBench!26")}, false},
		{BenchCatContainer, ".7z (LZMA2 Solid)", "solid folder compression", "7z", "", "b_lzma2.7z", vfs.WriteOptions{CodecID: "lzma2", Level: 5, Solid: true}, true},
		{BenchCatContainer, ".7z (Zstd Solid)", "7z zstd solid", "7z", "zstd", "b_zst.7z", vfs.WriteOptions{CodecID: "zstd", Level: 5, Solid: true}, false},
		{BenchCatContainer, ".7z (AES-256 Header+Data)", "encrypted 7z headers", "7z", "", "b_aes.7z", vfs.WriteOptions{CodecID: "lzma2", Level: 3, Solid: true, Encryption: vfs.EncryptAES256, EncryptHeaders: true, Password: []byte("PackVectorBench!26")}, true},
		{BenchCatContainer, ".cpio (Newc)", "SVR4 CRC cpio", "cpio", "", "b.cpio", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".ar (GNU/BSD)", "static archive container", "ar", "", "b.ar", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".cab (MSZIP)", "Microsoft Cabinet", "cab", "", "b.cab", vfs.WriteOptions{CodecID: "mszip", Level: 5}, true},
		{BenchCatContainer, ".wim (XPRESS)", "Windows Imaging", "wim", "", "b.wim", vfs.WriteOptions{CodecID: "xpress", Level: 5}, false},
		{BenchCatContainer, ".xar (Zlib)", "XML TOC + zlib heap", "xar", "", "b.xar", vfs.WriteOptions{CodecID: "zlib", Level: 5}, false},
		{BenchCatContainer, ".deb (Zstd)", "Debian ar/tar.zst", "deb", "zstd", "b.deb", vfs.WriteOptions{CodecID: "zstd", Level: 3}, false},
		{BenchCatContainer, ".rpm (Zstd)", "RPM v4 cpio.zst", "rpm", "zstd", "b.rpm", vfs.WriteOptions{CodecID: "zstd", Level: 3}, false},
		{BenchCatContainer, ".lzh (LH5)", "LHA Huffman LZSS", "lzh", "", "b.lzh", vfs.WriteOptions{Level: 5}, true},
		{BenchCatContainer, ".arj (Method 1)", "ARJ LZ77 Huffman", "arj", "", "b.arj", vfs.WriteOptions{Level: 5}, true},
		{BenchCatContainer, ".cfb (Compound)", "OLE2 structured storage", "cfb", "", "b.cfb", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".asar (App Archive)", "Pickle JSON + SHA-256", "asar", "", "b.asar", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".big (EA BIGF)", "BIGF table + random access", "big", "", "b.big", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".bsa (Bethesda BSA)", "BSA v104 hash + zlib", "bsa", "", "b.bsa", vfs.WriteOptions{Level: 6}, true},
		{BenchCatContainer, ".mar (Mozilla MAR1)", "MAR1 index + POSIX modes", "mar", "", "b.mar", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".pck (Godot PCK v2)", "GDPC v2 + parallel MD5", "pck", "", "b.pck", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".vpk (Valve VPK v2)", "VPK v2 tree + CRC-32", "vpk", "", "b.vpk", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".pak (Quake PACK)", "id Tech PACK table", "pak", "", "b.pak", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".wad (WAD3/IWAD)", "WAD3/IWAD lump table", "wad", "", "b.wad", vfs.WriteOptions{}, false},
		{BenchCatContainer, ".warc (ISO 28500)", "Web ARChive 1.1", "warc", "", "b.warc", vfs.WriteOptions{}, false},
		// Writable filesystem & disk images
		{BenchCatFilesystem, ".squashfs (Zstd)", "4K-128K block SquashFS", "squashfs", "zstd", "b_zst.squashfs", vfs.WriteOptions{CodecID: "zstd", Level: 3}, false},
		{BenchCatFilesystem, ".squashfs (Gzip)", "gzip SquashFS", "squashfs", "gzip", "b_gz.squashfs", vfs.WriteOptions{CodecID: "gzip", Level: 5}, false},
		{BenchCatFilesystem, ".erofs (Compact)", "immutable EROFS", "erofs", "", "b.erofs", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".cramfs (Zlib ROMFS)", "4 KiB zlib ROMFS", "cramfs", "", "b.cramfs", vfs.WriteOptions{Level: 5}, false},
		{BenchCatFilesystem, ".romfs (Linux ROMFS)", "16-byte aligned ROMFS", "romfs", "", "b.romfs", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".iso (ISO-9660/RR)", "Rock Ridge + Joliet", "iso", "", "b.iso", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".udf (ECMA-167)", "optical/disk UDF", "udf", "", "b.udf", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".ext4 (Linux)", "extents + CRC32c", "ext4", "", "b.ext4", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".fat (FAT32)", "DOS/EFI FAT32", "fat", "", "b.fat", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".exfat (Flash)", "64-bit Upcase exFAT", "exfat", "", "b.exfat", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".hfs (HFS+)", "Apple B-tree catalog", "hfsplus", "", "b.hfs", vfs.WriteOptions{}, false},
		{BenchCatFilesystem, ".ntfs (Windows)", "MFT $DATA residents", "ntfs", "", "b.ntfs", vfs.WriteOptions{}, false},
	}

	var activeArchiveSpecs []archiveBenchSpec
	for _, sp := range containerSpecs {
		if !wantBenchCat(catFilter, sp.cat) {
			continue
		}
		if !hasRegisteredWriter(sp.driverID) {
			continue
		}
		if sp.codecReq != "" {
			if _, ok := codec.Get(sp.codecReq); !ok {
				continue
			}
		}
		activeArchiveSpecs = append(activeArchiveSpecs, sp)
	}

	registeredCodecs := codec.DefaultRegistry.All()
	totalSteps := 0
	if wantBenchCat(catFilter, BenchCatCodec) {
		totalSteps += len(registeredCodecs)
	}
	totalSteps += len(activeArchiveSpecs)
	if wantBenchCat(catFilter, BenchCatSecurity) {
		totalSteps += 5
	}
	if wantBenchCat(catFilter, BenchCatSIMD) {
		totalSteps += 10
	}
	stepDone := 0

	// 1. Stream Codecs
	if wantBenchCat(catFilter, BenchCatCodec) {
		var decBuf bytes.Buffer
		for _, sc := range registeredCodecs {
			if ctx.Err() != nil {
				break
			}
			id := sc.ID()
			level, detail, heavy := codecBenchProfile(id)
			stepDone++
			reportProgress(stepDone, totalSteps, "codec:"+id)

			sample := rawBuf
			if heavy && !opts.IncludeSlow && len(sample) > 512<<10 {
				sample = sample[:512<<10]
			}
			rawMiB := float64(len(sample)) / (1 << 20)

			var compBuf bytes.Buffer
			compBuf.Grow(len(sample)/2 + 4096)

			alloc0 := readTotalAllocBytes()
			t0 := time.Now()
			w, err := sc.NewWriter(&compBuf, codec.Options{Level: level, Concurrency: runtime.GOMAXPROCS(0), SizeHint: int64(len(sample))})
			if err != nil {
				continue
			}
			_, wErr := w.Write(sample)
			cErr := w.Close()
			dComp := time.Since(t0)
			if wErr != nil || cErr != nil {
				continue
			}

			compBytes := compBuf.Bytes()
			ratioPct := float64(len(compBytes)) * 100.0 / float64(max(len(sample), 1))

			decBuf.Reset()
			t1 := time.Now()
			var rc io.ReadCloser
			if rac, ok := sc.(codec.RandomAccessStreamCodec); ok {
				rc, err = rac.NewReaderAt(bytes.NewReader(compBytes), int64(len(compBytes)), runtime.GOMAXPROCS(0))
			} else {
				rc, err = sc.NewReader(bytes.NewReader(compBytes), runtime.GOMAXPROCS(0))
			}
			if err != nil {
				continue
			}
			_, rErr := io.Copy(&decBuf, rc)
			_ = rc.Close()
			dDec := time.Since(t1)
			alloc1 := readTotalAllocBytes()
			if rErr != nil {
				continue
			}

			allocKiB := int64(0)
			if alloc1 > alloc0 {
				allocKiB = int64((alloc1 - alloc0) / 1024)
			}
			rep.Metrics = append(rep.Metrics, BenchMetric{
				Category:   BenchCatCodec,
				Name:       fmt.Sprintf("codec/%s", id),
				Detail:     detail,
				PackMBs:    rawMiB / max(dComp.Seconds(), 1e-6),
				ExtractMBs: rawMiB / max(dDec.Seconds(), 1e-6),
				RatioPct:   ratioPct,
				AllocKiB:   allocKiB,
				ElapsedMs:  float64((dComp + dDec).Microseconds()) / 1000.0,
			})
		}
	}

	// Build temporary corpora for container / filesystem / security benchmarks
	var tmpDir, fullSrcDir, compactSrcDir string
	var fullBytes, compactBytes int64
	var fullFiles, compactFiles int
	if len(activeArchiveSpecs) > 0 || wantBenchCat(catFilter, BenchCatSecurity) {
		var err error
		tmpDir, err = os.MkdirTemp("", "packvector-suite-*")
		if err != nil {
			return rep, err
		}
		defer os.RemoveAll(tmpDir)

		fullRoot := filepath.Join(tmpDir, "full")
		fullBytes, fullFiles, err = buildMixedCorpusTree(fullRoot, int64(mb)<<20, 16)
		if err != nil {
			return rep, err
		}
		fullSrcDir = filepath.Join(fullRoot, "corpus")

		compactTarget := min(int64(mb)<<20, 512<<10)
		compactRoot := filepath.Join(tmpDir, "compact")
		compactBytes, compactFiles, err = buildMixedCorpusTree(compactRoot, compactTarget, 8)
		if err != nil {
			return rep, err
		}
		compactSrcDir = filepath.Join(compactRoot, "corpus")
	}

	// 2 & 3. Archive Containers + Writable Filesystems
	var sampleZipPath string
	var sampleZstPath string
	for i, sp := range activeArchiveSpecs {
		if ctx.Err() != nil {
			break
		}
		stepDone++
		reportProgress(stepDone, totalSteps, sp.name)

		useDir := fullSrcDir
		rawBytes := fullBytes
		numFiles := fullFiles
		if sp.heavy && !opts.IncludeSlow && compactBytes < fullBytes {
			useDir = compactSrcDir
			rawBytes = compactBytes
			numFiles = compactFiles
		}
		rawMiB := float64(rawBytes) / (1 << 20)
		arcPath := filepath.Join(tmpDir, fmt.Sprintf("arc_%02d_%s", i, sp.fileName))

		alloc0 := readTotalAllocBytes()
		t0 := time.Now()
		_, err := ExecutePack(ctx, PackJob{
			OutputPath: arcPath,
			Inputs:     []string{useDir},
			WriteOpts:  sp.wOpts,
		})
		dPack := time.Since(t0)
		if err != nil {
			continue
		}
		st, err := os.Stat(arcPath)
		if err != nil {
			continue
		}
		ratioPct := float64(st.Size()) * 100.0 / float64(max(rawBytes, 1))

		extDir := filepath.Join(tmpDir, fmt.Sprintf("ext_%02d", i))
		t1 := time.Now()
		_, extErr := ExecuteDirectFileExtract(ctx, arcPath, DirectExtractJob{
			BaseDestDir: extDir,
			UseSmartDir: false,
			Password:    vfs.StaticPassword(string(sp.wOpts.Password)),
			WriterOpts:  security.RootWriterOptions{FastOverwrite: true},
		})
		dExt := time.Since(t1)
		alloc1 := readTotalAllocBytes()
		_ = os.RemoveAll(extDir)
		if extErr != nil {
			_ = os.Remove(arcPath)
			continue
		}

		if sp.fileName == "b_def.zip" && sampleZipPath == "" {
			sampleZipPath = arcPath
		} else if sp.fileName == "b.tar.zst" && sampleZstPath == "" {
			sampleZstPath = arcPath
		} else {
			_ = os.Remove(arcPath)
		}

		allocKiB := int64(0)
		if alloc1 > alloc0 {
			allocKiB = int64((alloc1 - alloc0) / 1024)
		}
		totalSecs := max((dPack + dExt).Seconds(), 1e-6)
		rep.Metrics = append(rep.Metrics, BenchMetric{
			Category:    sp.cat,
			Name:        sp.name,
			Detail:      sp.detail,
			PackMBs:     rawMiB / max(dPack.Seconds(), 1e-6),
			ExtractMBs:  rawMiB / max(dExt.Seconds(), 1e-6),
			RatioPct:    ratioPct,
			FilesPerSec: (float64(numFiles) * 2.0) / totalSecs,
			AllocKiB:    allocKiB,
			ElapsedMs:   float64((dPack + dExt).Microseconds()) / 1000.0,
		})
	}

	// 4. Security, Encryption, Hashing, Recovery & Audit
	if wantBenchCat(catFilter, BenchCatSecurity) {
		secMiB := float64(len(rawBuf)) / (1 << 20)

		// 4a. .pvrec Reed-Solomon Create + Verify
		stepDone++
		reportProgress(stepDone, totalSteps, "Recovery (.pvrec)")
		recTarget := sampleZstPath
		if recTarget == "" {
			recTarget = filepath.Join(tmpDir, "sec_sample.bin")
			_ = os.WriteFile(recTarget, rawBuf, 0o644)
		}
		if st, err := os.Stat(recTarget); err == nil && st.Size() > 0 {
			pvrecPath := recTarget + ".pvrec"
			alloc0 := readTotalAllocBytes()
			t0 := time.Now()
			_, cErr := recovery.Create(ctx, recTarget, pvrecPath, recovery.CreateOptions{RedundancyPercent: 10})
			dCreate := time.Since(t0)
			if cErr == nil {
				t1 := time.Now()
				_, vErr := recovery.Verify(ctx, recTarget, pvrecPath)
				dVerify := time.Since(t1)
				alloc1 := readTotalAllocBytes()
				if vErr == nil {
					fileMiB := float64(st.Size()) / (1 << 20)
					allocKiB := int64(0)
					if alloc1 > alloc0 {
						allocKiB = int64((alloc1 - alloc0) / 1024)
					}
					rep.Metrics = append(rep.Metrics, BenchMetric{
						Category:   BenchCatSecurity,
						Name:       "Recovery Record (.pvrec 10%)",
						Detail:     "RS-GF(2^8) SIMD create + verify",
						PackMBs:    fileMiB / max(dCreate.Seconds(), 1e-6),
						ExtractMBs: fileMiB / max(dVerify.Seconds(), 1e-6),
						RatioPct:   10.0,
						AllocKiB:   allocKiB,
						ElapsedMs:  float64((dCreate + dVerify).Microseconds()) / 1000.0,
					})
				}
			}
			_ = os.Remove(pvrecPath)
		}

		// 4b. AES-256-CTR Encryption + Decryption
		stepDone++
		reportProgress(stepDone, totalSteps, "AES-256-CTR")
		var key [32]byte
		var iv [aes.BlockSize]byte
		if blk, err := aes.NewCipher(key[:]); err == nil {
			cipherBuf := make([]byte, len(rawBuf))
			plainOut := make([]byte, len(rawBuf))
			t0 := time.Now()
			cipher.NewCTR(blk, iv[:]).XORKeyStream(cipherBuf, rawBuf)
			dEnc := time.Since(t0)
			t1 := time.Now()
			cipher.NewCTR(blk, iv[:]).XORKeyStream(plainOut, cipherBuf)
			dDec := time.Since(t1)
			rep.Metrics = append(rep.Metrics, BenchMetric{
				Category:   BenchCatSecurity,
				Name:       "AES-256-CTR Stream Cipher",
				Detail:     "256-bit hardware AES-NI / ARMv8",
				PackMBs:    secMiB / max(dEnc.Seconds(), 1e-6),
				ExtractMBs: secMiB / max(dDec.Seconds(), 1e-6),
				ElapsedMs:  float64((dEnc + dDec).Microseconds()) / 1000.0,
			})
		}

		// 4c. SHA-256 Integrity Hashing
		stepDone++
		reportProgress(stepDone, totalSteps, "SHA-256")
		tSha := time.Now()
		_ = sha256.Sum256(rawBuf)
		dSha := time.Since(tSha)
		rep.Metrics = append(rep.Metrics, BenchMetric{
			Category:   BenchCatSecurity,
			Name:       "SHA-256 Content Digest",
			Detail:     "SHA-NI / ARMv8 crypto hash",
			Throughput: secMiB / max(dSha.Seconds(), 1e-6),
			ElapsedMs:  float64(dSha.Microseconds()) / 1000.0,
		})

		// 4d. CRC-32C / Castagnoli & IEEE Checksum
		stepDone++
		reportProgress(stepDone, totalSteps, "CRC-32 IEEE")
		tCRC := time.Now()
		_ = crc32.ChecksumIEEE(rawBuf)
		dCRC := time.Since(tCRC)
		rep.Metrics = append(rep.Metrics, BenchMetric{
			Category:   BenchCatSecurity,
			Name:       "CRC-32 Integrity Checksum",
			Detail:     "hardware PCLMUL / slicing-by-8",
			Throughput: secMiB / max(dCRC.Seconds(), 1e-6),
			ElapsedMs:  float64(dCRC.Microseconds()) / 1000.0,
		})

		// 4e. YAML Malware & Path-Safety Engine Audit + Optional Incremental ZIP Edit
		stepDone++
		reportProgress(stepDone, totalSteps, "YAML Rule Audit")
		ruleEng := security.NewRuleEngine()
		synthEntries := make([]vfs.Entry, 0, 4096)
		for idx := range 4096 {
			synthEntries = append(synthEntries, vfs.Entry{
				ID:               vfs.EntryID(idx + 1),
				Path:             fmt.Sprintf("pkg/sub_%02d/file_%04d.go", idx%32, idx),
				UncompressedSize: 8192,
				CompressedSize:   2048,
			})
		}
		alloc0 := readTotalAllocBytes()
		tAud := time.Now()
		_ = security.ScanEntriesWithEngine(synthEntries, 100.0, ruleEng)
		dAud := time.Since(tAud)
		alloc1 := readTotalAllocBytes()
		allocKiB := int64(0)
		if alloc1 > alloc0 {
			allocKiB = int64((alloc1 - alloc0) / 1024)
		}
		rep.Metrics = append(rep.Metrics, BenchMetric{
			Category:    BenchCatSecurity,
			Name:        "YAML Security Audit (4096 entries)",
			Detail:      "path traversal + bomb + builtin rules",
			Throughput:  (float64(len(synthEntries)*8192) / (1 << 20)) / max(dAud.Seconds(), 1e-6),
			FilesPerSec: float64(len(synthEntries)) / max(dAud.Seconds(), 1e-6),
			AllocKiB:    allocKiB,
			ElapsedMs:   float64(dAud.Microseconds()) / 1000.0,
		})

		if sampleZipPath != "" {
			patchPath := filepath.Join(tmpDir, "incr_patch.txt")
			_ = os.WriteFile(patchPath, []byte("incremental-edit-4k-"+strings.Repeat("p", 4000)), 0o644)
			sess := NewSession()
			if err := sess.OpenRootFile(ctx, sampleZipPath, nil); err == nil {
				tInc := time.Now()
				_, addErr := sess.AddPathsWithOptions(ctx, []string{patchPath}, AddOptions{ArchiveDir: "updated"})
				dInc := time.Since(tInc)
				_ = sess.Close()
				if addErr == nil {
					rep.Metrics = append(rep.Metrics, BenchMetric{
						Category:  BenchCatSecurity,
						Name:      "Incremental ZIP Append (Raw Copy)",
						Detail:    "zero-recompress central directory rewrite",
						PackMBs:   float64(fullBytes) / (1 << 20) / max(dInc.Seconds(), 1e-6),
						ElapsedMs: float64(dInc.Microseconds()) / 1000.0,
					})
				}
			}
		}
	}

	// 5. All Hardware SIMD Kernels (64 MiB L2-hot working set)
	if wantBenchCat(catFilter, BenchCatSIMD) {
		const blk = 64 << 10
		const iters = 1024
		totalSIMD := float64(blk*iters) / (1 << 20)
		low, high := simd.BuildGF256Tables(0x53)
		dst := make([]byte, blk)
		src := make([]byte, blk)
		zeroBuf := make([]byte, blk)
		asciiBuf := make([]byte, blk)
		for i := range src {
			src[i] = byte(i*37 + 13)
			if i%97 == 0 {
				src[i] = '\n'
			}
			asciiBuf[i] = byte(32 + (i % 95))
		}
		var hist [256]uint64
		nlOff := make([]int, 0, 1024)
		needle := []byte("powershell")

		runSIMD := func(name, detail string, fn func()) {
			stepDone++
			reportProgress(stepDone, totalSteps, name)
			t0 := time.Now()
			for range iters {
				fn()
			}
			d := time.Since(t0)
			rep.Metrics = append(rep.Metrics, BenchMetric{
				Category:   BenchCatSIMD,
				Name:       name,
				Detail:     detail,
				Throughput: totalSIMD / max(d.Seconds(), 1e-6),
				ElapsedMs:  float64(d.Microseconds()) / 1000.0,
			})
		}

		runSIMD("SIMD MulAddGF256 (RS Parity)", "64 KiB x 1024", func() { simd.MulAddGF256(dst, src, &low, &high) })
		runSIMD("SIMD XorBytes", "64 KiB x 1024", func() { simd.XorBytes(dst, src, src) })
		runSIMD("SIMD ContainsFoldASCII", "case-insensitive scan", func() { _ = simd.ContainsFoldASCII(src, needle) })
		runSIMD("SIMD ToLowerASCII", "branchless lowercase", func() { simd.ToLowerASCII(dst, src) })
		runSIMD("SIMD ByteHistogram256", "256-bin entropy stats", func() { simd.ByteHistogram256(src, &hist) })
		runSIMD("SIMD ShannonEntropy", "histogram + log2", func() { _ = simd.ShannonEntropy(src) })
		runSIMD("SIMD CountByte", "newline/sentinel count", func() { _ = simd.CountByte(src, '\n') })
		runSIMD("SIMD IsAllZero", "sparse hole detect", func() { _ = simd.IsAllZero(zeroBuf) })
		runSIMD("SIMD IsValidASCII", "charset prefilter", func() { _ = simd.IsValidASCII(asciiBuf) })
		runSIMD("SIMD IndexNewlines", "text preview indexer", func() { nlOff = simd.IndexNewlines(src, nlOff[:0], 0) })
	}

	rep.ElapsedMs = float64(time.Since(suiteStart).Microseconds()) / 1000.0
	return rep, nil
}
