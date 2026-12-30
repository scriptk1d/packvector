# PackVector Benchmarks

> Empirical CPU, throughput, allocation, and `pprof` flamegraph measurements across PackVector's AVX-512 / AVX2 Goasm SIMD kernels, `pkg/lzmafast` parallel engine, 11 stream codecs, 22 writable archive & filesystem containers, Reed-Solomon `.pvrec` recovery records, and zero-recompression incremental editing pipelines.

---

## 1. Test Environment & Methodology

| Parameter | Value |
| :--- | :--- |
| **OS / Architecture** | `linux/amd64` (4 vCPUs, NUMA Node 0) |
| **CPU** | `Intel(R) Xeon(R) CPU @ 2.00GHz` |
| **Hardware ISA** | `AVX-512F/DQ/CD/BW/VL`, `AVX2`, `AES-NI`, `PCLMULQDQ`, `BMI2` |
| **Go Toolchain** | Go `1.27.5` (`CGO_ENABLED=0`, tested under `GOEXPERIMENT=simd`, default `!goexperiment.simd`, and `-tags purego`) |
| **Synthetic Mixed Corpus** | `70%` structured source-like text + `30%` high-entropy `crypto/rand` binary payload (prevents inflated zero-fill ratios) |
| **Container Benchmark Scope** | End-to-end **disk directory read -> archive write** (`Pack`) and **archive open -> kernel-confined `os.OpenRoot` extraction to disk** (`Extract`) |

> Note: Throughput is computed over uncompressed source bytes (`1 MiB = 1,048,576 B`, `MB/s = 10^6 B/s` in standard Go `testing.B` output; CLI `bench` reports `MiB/s`).

---

## 2. Optimization Gains Guided by `pprof` Flamegraphs

Iterative CPU and `alloc_space` `pprof` flamegraphs isolated bottlenecks across rolling-hash LZMA matchfinding, single-threaded XZ/PBZX/BZip2/CAB/LZH/ARJ decode loops, unpooled codec/spool allocations, sequential PBKDF2-HMAC-SHA1, and uncoalesced tiny `pread` sector I/O:

| Workload | Before Optimization | After Optimization | Speedup / Alloc Gain | Primary Engineering Optimization |
| :--- | :---: | :---: | :---: | :--- |
| **`7z_lzma2` Pack (`8 MiB`)** | `4.2 MB/s` (`60.4k allocs`) | **`520.9 MB/s`** (`959 allocs`) | **124.0x faster** (`-98%` allocs) | Zero-alloc [pkg/lzmafast](file:///home/antigravity/scriptk1d/packvector/pkg/lzmafast) parallel Hash4 + `CTZ64` matchlen |
| **`pbzx` Compress (`4 MiB`)** | `4.3 MB/s` (`26.9k allocs`) | **`371.5 MB/s`** (`56 allocs`) | **86.4x faster** (`-99.8%` allocs) | `512 KiB` parallel chunks + `lzmafast` & incompressible bypass |
| **`xz` Compress (`4 MiB`)** | `4.5 MB/s` (`26.0k allocs`) | **`344.0 MB/s`** (`75 allocs`) | **76.4x faster** (`31.09% -> 30.66%` ratio) | Parallel XZ 1.0.4 blocks + pooled flat range coder |
| **`tar.xz` Pack (`8 MiB`)** | `5.4 MB/s` (`62.3k allocs`) | **`233.5 MB/s`** (`1.3k allocs`) | **43.2x faster** (`-97.8%` allocs) | Multi-block XZ pipeline + zero rolling-hash allocs |
| **`cab_mszip` Extract (`8 MiB`)** | `61.4 MB/s` (`60.9 MB/op`) | **`2,040.8 MB/s`** (`365 KB/op`) | **33.2x faster** (`167x` less alloc) | Pooled `flate` readers & CFDATA buffers + parallel folder decode |
| **`arj_m1` Extract (`8 MiB`)** | `69.2 MB/s` | **`2,035.4 MB/s`** (`170 KB/op`) | **29.4x faster** | 64-bit MSB bit-reader + 12-bit 2-level LUT + `ExtractBatch` |
| **`lzh_lh5` Extract (`8 MiB`)** | `65.4 MB/s` | **`1,243.6 MB/s`** (`177 KB/op`) | **19.0x faster** | Slicing-by-8 CRC-16 + 12-bit LUT + parallel `ExtractBatch` |
| **`zstd` Decompress (`4 MiB`)** | `156.3 MB/s` (`27.5 MiB/op`) | **`2,883.8 MB/s`** (`45 KB/op`) | **18.5x faster** (`640x` less alloc) | `WithDecoderConcurrency(1)` + pooled `DecodeAll` fast path |
| **`GOEXPERIMENT=simd` `HasZeroByte`** | `8,667 MB/s` | **`94,536 MB/s`** | **10.9x faster** (`112.4 GB/s` def) | 512-bit AVX-512F+BW Goasm dispatch across all `!purego` builds |
| **`cfb` Extract (`8 MiB`)** | `251.2 MB/s` | **`2,851.2 MB/s`** (`215 KB/op`) | **11.4x faster** | Coalesced up to `1 MiB` contiguous FAT/sector `ReadAt` extents |
| **`fat` Extract (`8 MiB`)** | `257.7 MB/s` | **`2,589.7 MB/s`** (`212 KB/op`) | **10.1x faster** | Coalesced FAT16/32 cluster-run reads + lazy 64 KiB read-ahead |
| **`cab_mszip` Pack (`8 MiB`)** | `47.6 MB/s` (`31.3 MB/op`) | **`453.4 MB/s`** (`1.3 MB/op`) | **9.5x faster** (`24x` less alloc) | Parallel `WriteBatch` CFDATA + pooled `cabSpool` |
| **`WinZip` CTR & PBKDF2-SHA1** | `176 MB/s` / `3.58 ms` | **`2,613–4,000 MB/s`** / **`0.48 ms`** | **15x CTR** / **7.4x PBKDF2 (`0 allocs`)** | Pipelined AES-NI `aesCTRBlocks8Asm` + 4-way AVX2 `pbkdf2HMACSHA1_4xAVX2Asm` |
| **`tar.bz2` Extract (`8 MiB`)** | `17.2 MB/s` | **`94.3 MB/s`** (`2.0 MB/op`) | **5.5x faster** | Bit-aligned BZip2 magic scanner + parallel 10-bit LUT decode |
| **`iso` Pack (`8 MiB`)** | `135.6 MB/s` (`36.7 MB/op`) | **`706.6 MB/s`** (`290 KB/op`) | **5.2x faster** (`126x` less alloc) | 512 KiB `sync.Pool` slab spool replacing `bytes.Buffer` growth |
| **`deb_zstd` Extract (`8 MiB`)** | `179.3 MB/s` (`36.7 MB/op`) | **`915.7 MB/s`** (`1.9 MB/op`) | **5.1x faster** (`19x` less alloc) | `ExtractDirect` AR streaming + `ConsumeBufferedEntry` + pooled Zstd |
| **`wim_xpress` Extract (`8 MiB`)** | `548.3 MB/s` (`17.5 MB/op`) | **`2,211.5 MB/s`** (`155 KB/op`) | **4.0x faster** (`113x` less alloc) | 11-bit XPRESS LUT + bucketed slab pool + parallel chunks |
| **`zip_aes256` Extract (`32 MiB`)** | `267.8 MiB/s` | **`848.5 MiB/s`** | **3.2x faster** | 4x AVX2 PBKDF2 + pooled CTR/HMAC + parallel `OpenEntry` |

---

## 3. Built-In 32 MiB End-to-End CLI Benchmark

Executed directly with the compiled binary via `packvector bench -mb 32` (`4` worker threads, AVX-512F/BW Goasm active):

| Workload | Pack / Throughput | Extract Speed | Output Size Ratio | Total Elapsed |
| :--- | :---: | :---: | :---: | :---: |
| **`.zip` (Deflate Level 5)** | **`268.3 MiB/s`** | **`2,088.5 MiB/s`** | `31.3%` | `134.6 ms` |
| **`.zip` (AES-256 + Deflate Level 5)** | **`238.9 MiB/s`** | **`848.5 MiB/s`** | `31.3%` | `171.7 ms` |
| **`.tar.zst` (Zstd Level 3)** | `161.5 MiB/s` | **`905.4 MiB/s`** | `30.4%` | `233.5 ms` |
| **Recovery Record (`.pvrec` 10% Parity, SIMD)** | `250.1 MiB/s` | — | `+10%` sidecar | `38.9 ms` |
| **SIMD `GF(2^8)` `MulAdd` (64 MiB L2-hot)** | **`23,103.3 MiB/s`** | — | — | `2.8 ms` |
| **SIMD `ContainsFoldASCII` (64 MiB L2-hot)** | **`24,627.1 MiB/s`** | — | — | `2.6 ms` |

---

## 4. SIMD Acceleration Kernels (`pkg/simd`, 64 KiB Buffer)

Measured via `go test -run=^$ -bench=. -benchmem ./pkg/simd` (`512-bit AVX-512F+BW` Goasm with automatic AVX2 Goasm, pure-Go scalar, and `-tags purego` fallbacks):

| Kernel | AVX-512 Goasm (Default / `GOEXPERIMENT=simd`) | Baseline Scalar / Stdlib | Speedup vs Baseline | Alloc / Op |
| :--- | :---: | :---: | :---: | :---: |
| **`HasZeroByte`** | **`112,430.7 MB/s`** / `94,536.3 MB/s` | `2,525.2 MB/s` (scalar) | **44.5x** | `0 B / 0 allocs` |
| **`IsValidASCII`** | `99,722.2 MB/s` / **`104,972.3 MB/s`** | — | — | `0 B / 0 allocs` |
| **`HasControlOrNonASCII`** | `99,200.8 MB/s` / **`104,860.9 MB/s`** | — | — | `0 B / 0 allocs` |
| **`CountByte`** | **`70,924.3 MB/s`** / `64,566.3 MB/s` | — | — | `0 B / 0 allocs` |
| **`EqualPrefixLen`** | `48,507.7 MB/s` / **`50,198.5 MB/s`** | — | — | `0 B / 0 allocs` |
| **`ToLowerASCII`** | `31,369.3 MB/s` / **`31,925.7 MB/s`** | `2,482.8 MB/s` (scalar) | **12.9x** | `0 B / 0 allocs` |
| **`ToLowerASCII` vs stdlib** | **`31,925.7 MB/s`** | `420.3 MB/s` (`bytes.ToLower`) | **76.0x** | `0 B` vs `65,536 B / 1` |
| **`ContainsFoldASCII`** | **`30,767.6 MB/s`** / `28,192.2 MB/s` | `424.5 MB/s` (`ToLower`+`Contains`) | **72.5x** | `0 B` vs `65,536 B / 1` |
| **`MulAddGF256` (Erasure)** | `23,368.6 MB/s` / **`26,445.5 MB/s`** | `706.5 MB/s` (scalar) | **37.4x** | `0 B / 0 allocs` |
| **`XorBytes`** | `19,443.9 MB/s` / **`21,290.6 MB/s`** | `1,114.4 MB/s` (scalar) | **19.1x** | `0 B / 0 allocs` |
| **`ShannonEntropy` (8-bank ASM)** | **`1,665.9 MB/s`** / `1,782.2 MB/s` (rep) | — | — | `0 B / 0 allocs` |

Standalone CLI `packvector simd -bench` (`64 MiB L2-hot`): `XOR Bytes = 37,149.5 MiB/s`, `ToLowerASCII = 32,962.7 MiB/s`, `GF(2^8) MulAdd = 31,349.3 MiB/s`.

---

## 5. Stream Codecs (`pkg/codec/*`, 4 MiB Mixed Corpus)

Measured via `BenchmarkStreamCodecs` in [benchmark_test.go](file:///home/antigravity/scriptk1d/packvector/internal/engine/benchmark_test.go) across all 11 registered codecs (total suite `alloc_space` dropped `9.73 GB -> 785 MB`, **-91.9%**):

| Codec | Level | Ratio | Compress Speed | Decompress Speed | Decompress Allocs / Op |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`s2`** | 3 | `32.39%` | **`2,501.7 MB/s`** | **`3,523.8 MB/s`** | `4.6 KiB / 2` |
| **`deflate`** | 5 | `31.35%` | `556.7 MB/s` | **`4,085.4 MB/s`** | **`81 B / 2`** |
| **`zstd`** | 3 | **`31.00%`** | **`748.4 MB/s`** | **`2,883.8 MB/s`** | `44.4 KiB / 2` |
| **`gzip`** (parallel) | 5 | `31.35%` | **`986.7 MB/s`** | **`1,759.3 MB/s`** | `6.1 KiB / 44` |
| **`lz4`** | 3 | `32.35%` | `438.9 MB/s` | **`2,308.1 MB/s`** | `27.5 KiB / 18` |
| **`pbzx`** (multi-chunk `lzmafast`) | 3 | **`30.65%`** | **`371.5 MB/s`** | **`497.4 MB/s`** | `278 KiB / 36` |
| **`xz`** (multi-block `lzmafast`) | 3 | **`30.66%`** | **`344.0 MB/s`** | **`538.9 MB/s`** | `41.0 KiB / 79` |
| **`brotli`** | 4 | **`30.76%`** | `50.7 MB/s` | `229.9 MB/s` | `124 KiB / 5` |
| **`compress`** (Unix `.Z` LZC) | L16 | `39.63%` | `46.8 MB/s` | **`164.9 MB/s`** | `20.1 KiB / 3` |
| **`bzip2`** (parallel blocks) | 5 | `31.74%` | `15.9 MB/s` | **`85.3 MB/s`** | `172 KiB / 9` |
| **`lzma`** (`.lzma` standalone) | 3 | `31.12%` | **`23.3 MB/s`** | **`34.2 MB/s`** | **`740 B / 5`** |

`pkg/lzmafast` standalone `4 MiB` LZMA2 block microbenchmark: **`384.4–395.2 MB/s`** encode (`0 allocs/op` at L5), **`406.9–426.2 MB/s`** decode (`~550 B/op`, `30.04%` ratio).

---

## 6. End-to-End Archive & Filesystem Containers (8 MiB Tree, Full Disk I/O + Security Sandbox)

Measured via `BenchmarkContainersPackAndExtract` in [benchmark_test.go](file:///home/antigravity/scriptk1d/packvector/internal/engine/benchmark_test.go) (`18` files across nested folders, `70%` code + `30%` incompressible binary, writing to real temp files and extracting through `security.RootWriter` / `os.OpenRoot`).

### 6.1 Compressed & Standard Archive Containers

| Container / Preset | Size Ratio | Pack Speed (`Pack`) | Extract Speed (`Extract`) | Key Architectural Trait |
| :--- | :---: | :---: | :---: | :--- |
| **`zip` (Deflate L5)** | `31.66%` | **`439.3 MB/s`** | **`2,466.3 MB/s`** | Pooled slab `WriteBatch` + offset-sorted worker fan-out |
| **`zip` (Zstd L5)** | `31.11%` | `356.0 MB/s` | **`1,392.1 MB/s`** | Multi-core `BatchArchiveWriter` + pooled Zstd decode |
| **`zip` (AES-256 + Deflate)** | `31.68%` | **`355.7 MB/s`** | **`794.5 MB/s`** | 4x AVX2 PBKDF2-HMAC-SHA1 + pipelined AES-NI CTR (`WinZip AE-2`) |
| **`7z` (LZMA2 L5)** | `30.75%` | **`520.9 MB/s`** | **`403.4 MB/s`** | Zero-alloc `pkg/lzmafast` parallel blocks (`0.73 MB/op` pack) |
| **`7z` (Zstd L5, Solid)** | **`30.45%`** | **`401.0 MB/s`** | **`684.9 MB/s`** | Pooled solid encoders + streaming CRC `OpenEntry` (`-97%` alloc) |
| **`squashfs` (Zstd L3)** | `31.15%` | **`800.2 MB/s`** | **`1,220.3 MB/s`** | Parallel 128 KiB block compressor + pooled `DecodeAll` extract |
| **`cab` (MSZIP L5)** | `32.09%` | **`453.4 MB/s`** | **`2,040.8 MB/s`** | Parallel 32 KiB CFDATA pack/decode + pooled `flate` & arenas |
| **`wim` (XPRESS L5)** | `32.74%` | **`134.4 MB/s`** | **`2,211.5 MB/s`** | Stamped hash + 11-bit XPRESS LUT + parallel `ExtractBatch` |
| **`arj` (Method 1 L5)** | `31.64%` | **`104.7 MB/s`** | **`2,035.4 MB/s`** | 64-bit MSB LUT + flat match scan + parallel `ExtractBatch` |
| **`lzh` (`-lh5-` L5)** | `31.41%` | **`111.1 MB/s`** | **`1,243.6 MB/s`** | Slicing-by-8 CRC-16 + 12-bit LUT + parallel `ExtractBatch` |
| **`xar` (Zlib L5)** | `31.66%` | **`374.6 MB/s`** | **`1,132.9 MB/s`** | 4-stage parallel `WriteBatch` + per-entry dual SHA-1 |
| **`tar.gz` (Gzip L5)** | `31.70%` | **`324.6 MB/s`** | **`1,001.3 MB/s`** | Pooled `pgzip` + buffered parallel `ConsumeBufferedEntry` |
| **`deb` (Zstd L3)** | `30.49%` | **`328.9 MB/s`** | **`915.7 MB/s`** | Single-pass `ExtractDirect` AR streaming + pooled `debHybridSpool` |
| **`tar.zst` (Zstd L3)** | **`30.48%`** | **`246.8 MB/s`** | **`641.3 MB/s`** | Reaches **`905.4 MiB/s`** extract at `32 MiB`; `ExtractDirect` pipeline |
| **`tar.xz` (XZ L3)** | `31.02%` | **`233.5 MB/s`** | **`617.0 MB/s`** | Multi-block parallel `pkg/lzmafast` XZ stream |
| **`tar.bz2` (BZip2 L5)** | `31.91%` | `21.1 MB/s` | **`94.3 MB/s`** | Pooled `dsnet` chunks + parallel BZip2 block decode |
| **`tar.Z` (Unix LZC)** | `44.60%` | `52.2 MB/s` | **`171.7 MB/s`** | Compact 512 KiB L2-hot hash table + 8-code fast unpacker |
| **`cfb` (OLE2 v3 Store)** | `100.9%` | **`542.2 MB/s`** | **`2,851.2 MB/s`** | 512 KiB slab spool + coalesced contiguous FAT extent reads |
| **`ar` (Store)** | `100.0%` | **`385.5 MB/s`** | **`2,714.6 MB/s`** | Classic Unix archive (`ar`) |
| **`cpio` (Store)** | `100.0%` | **`417.6 MB/s`** | **`2,324.1 MB/s`** | SVR4 `newc` format |

### 6.2 Filesystem & Optical Disk Images (`Write` + `Extract`)

| Image Format | Size Overhead | Image Build (`Pack`) | Image Extract (`Extract`) | Key Architectural Trait |
| :--- | :---: | :---: | :---: | :--- |
| **`exfat`** | `101.1%` | **`542.2 MB/s`** | **`3,341.4 MB/s`** | 512 KiB slab spool + coalesced extent reads & Up-case CRC32 |
| **`ext4`** | `101.4%` | **`500.0 MB/s`** | **`2,908.7 MB/s`** | Slab spool + reused `itable` + fast single-extent `SectionReader` |
| **`hfsplus` (HFS+ v4)** | `100.8%` | `286.8 MB/s` | **`2,709.4 MB/s`** | Multi-level Catalog B-Tree + Alternate Volume Header |
| **`udf` (UDF 1.02)** | `107.2%` | `268.4 MB/s` | **`2,666.3 MB/s`** | ECMA-167 VRS/AVDP/VDS/LVID descriptors + CRC-ITU |
| **`fat` (FAT16/FAT32)** | `101.0%` | **`584.3 MB/s`** | **`2,589.7 MB/s`** | Slab spool + coalesced cluster runs + 64 KiB read-ahead |
| **`iso` (ISO-9660/Joliet)** | `101.0%` | **`706.6 MB/s`** | **`2,588.7 MB/s`** | Slab spool (`0.29 MB/op`) + Joliet/Rock Ridge batched VD scan |
| **`erofs`** | `100.4%` | **`596.4 MB/s`** | **`2,471.3 MB/s`** | 4 KiB blocks, compact/extended inodes & sorted dirents |
| **`squashfs` (Gzip L5)** | `31.74%` | **`484.4 MB/s`** | **`1,514.4 MB/s`** | Parallel 128 KiB block pipeline + pooled `zlib` decode |
| **`squashfs` (Zstd L3)** | **`31.15%`** | **`800.2 MB/s`** | **`1,220.3 MB/s`** | Parallel 128 KiB block pipeline + pooled `DecodeAll` extract |

```mermaid
xychart-beta
    title "Pack vs Extract Speed Across Leading Writable Formats (8 MiB Mixed Corpus, MB/s)"
    x-axis ["exfat", "ext4", "cfb", "fat", "iso", "zip (deflate)", "cab (mszip)", "wim", "arj", "squashfs (zstd)"]
    y-axis "Throughput (MB/s)" 0 --> 3500
    bar [542, 500, 542, 584, 707, 439, 453, 134, 105, 800]
    bar [3341, 2909, 2851, 2590, 2589, 2466, 2041, 2212, 2035, 1220]
```

---

## 7. Incremental Archive Editing: Zero-Recompression vs Full Rewrite

Adding a `4 KiB` file into an existing `16 MiB` archive (`BenchmarkInPlaceIncrementalAdd`):

| Operation | Latency (`ms / op`) | Effective Throughput | Heap Allocated / Op | Allocs / Op |
| :--- | :---: | :---: | :---: | :---: |
| **`.zip` In-Place Add (`RawEntryCopier` Pass-Through)** | **`20.46 ms`** | **`819.8 MB/s`** | **`0.67 MiB`** | `1,244` |
| **`.tar.zst` In-Place Add (Pooled Stream Rewrite)** | **`66.25 ms`** | **`253.3 MB/s`** | **`11.0 MiB`** | `2,478` |

`tar.zst` rewrite heap allocation dropped **13.9x** (`152.8 MiB -> 11.0 MiB`) and throughput nearly doubled (`133.1 -> 253.3 MB/s`), while `RawEntryCopier` preserves sub-`1 MiB` heap overhead by copying unmodified compressed ZIP payloads verbatim.

---

## 8. Cryptographic & Recovery Primitives

Measured via `go test -run=^$ -bench=. ./pkg/recovery ./pkg/format/zip`:

| Component | Workload | Throughput / Latency | Allocations |
| :--- | :--- | :---: | :---: |
| **WinZip AE-2 CTR Core (ASM AES-128)** | `BenchmarkWinZipAESCTR/ASM/128` | **`4,000.4 MB/s`** | `0 B / 0 allocs` |
| **WinZip AE-2 CTR Core (ASM AES-256)** | `BenchmarkWinZipCTR4MiB` | **`2,613.7 MB/s`** (`2,953 MB/s` peak) | `0 B / 0 allocs` |
| **WinZip 4x-AVX2 PBKDF2-HMAC-SHA1** | `BenchmarkWinZipPBKDF2_AES256/Default` | **`485.2 us`** (`7.4x` vs `3.58 ms` stdlib) | **`0 B / 0 allocs`** |
| **ZIP AES-256 + HMAC-SHA1 Encrypt** | `BenchmarkAES256Encrypt4MiB` (pipelined CTR+MAC) | **`413.7 MB/s`** (`516.8 MB/s` peak) | `4.0 MiB / 10` |
| **`.pvrec` Reed-Solomon Create** | `BenchmarkRecoveryCreate_8MiB` (dedup read + AVX-512 GF256) | **`251.2 MB/s`** | **`577 KiB / 89`** |

---

## 9. How to Reproduce Locally

Run the built-in CLI benchmark (recommended quick check):

```bash
packvector bench -mb 32
packvector bench -mb 32 -json
packvector simd -bench
```

Run the Go microbenchmark and full container/codec suites from source (including fallback modes):

```bash
# 1. SIMD (AVX-512/AVX2 Goasm), Fast-LZMA, Recovery & ZIP AES-256 kernels
CGO_ENABLED=0 GOEXPERIMENT=simd go test -run=^$ -bench=. -benchmem ./pkg/simd ./pkg/lzmafast ./pkg/recovery ./pkg/format/zip
CGO_ENABLED=0 go test -run=^$ -bench=. -benchmem ./pkg/simd ./pkg/format/zip

# 2. All 11 codecs + 22 writable container/filesystem formats + incremental raw-copy benchmark
CGO_ENABLED=0 GOEXPERIMENT=simd go test -run=^$ -bench=. -benchmem -benchtime=500ms ./internal/engine

# 3. Verify pure-Go (-tags purego) & default fallbacks
CGO_ENABLED=0 go test -tags purego -count=1 ./pkg/simd ./pkg/lzmafast ./pkg/format/zip ./pkg/codec/...
```
