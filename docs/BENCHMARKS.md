# PackVector Benchmarks

> Empirical CPU, throughput, allocation, and `pprof` flamegraph measurements across PackVector's AVX-512 / AVX2 Goasm SIMD kernels, `pkg/lzmafast` parallel engine, 11 stream codecs, 23 writable archive & filesystem containers, Reed-Solomon `.pvrec` recovery records, and zero-recompression incremental editing pipelines.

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

Iterative CPU and `alloc_space` `pprof` flamegraphs isolated bottlenecks across rolling-hash LZMA matchfinding, single-threaded XZ/PBZX/BZip2/CAB/LZH/ARJ decode loops, unpooled codec/spool allocations, sequential PBKDF2-HMAC-SHA1, uncoalesced tiny `pread` sector I/O, and non-solid container recompression:

| Workload | Before Optimization | After Optimization | Speedup / Alloc Gain | Primary Engineering Optimization |
| :--- | :---: | :---: | :---: | :--- |
| **`pbzx` Compress (`4 MiB`)** | `4.3 MB/s` (`26.9k allocs`) | **`684.7 MB/s`** (`54 allocs`) | **159.2x faster** (`-99.8%` allocs) | `512 KiB` parallel chunks + `lzmafast` progressive `litStreak` strides |
| **`7z_lzma2` Pack (`8 MiB`)** | `4.2 MB/s` (`60.4k allocs`) | **`613.9 MB/s`** (`959 allocs`) | **146.2x faster** (`-98.4%` allocs) | Zero-alloc [pkg/lzmafast](../pkg/lzmafast) parallel Hash4 + `CTZ64` matchlen |
| **`xz` Compress (`4 MiB`)** | `4.5 MB/s` (`26.0k allocs`) | **`574.9 MB/s`** (`76 allocs`) | **127.8x faster** (`31.09% -> 30.67%` ratio) | Parallel XZ 1.0.4 blocks + pooled flat range coder & `probUpdateTable` |
| **`tar.xz` Pack (`8 MiB`)** | `5.4 MB/s` (`62.3k allocs`) | **`233.5 MB/s`** (`1.3k allocs`) | **43.2x faster** (`-97.8%` allocs) | Multi-block XZ pipeline + zero rolling-hash allocs |
| **`cab_mszip` Extract (`8 MiB`)** | `61.4 MB/s` (`60.9 MB/op`) | **`2,040.8 MB/s`** (`365 KB/op`) | **33.2x faster** (`167x` less alloc) | Pooled `flate` readers & CFDATA buffers + parallel folder decode |
| **Non-solid `.7z` Edit (`RawCopy`)** | `49.2 MB/s` (`127.9 ms`) | **`1,538.6 MB/s`** (`4.09 ms`) | **31.3x faster** | Folder-level `vfs.RawEntryCopier` zero-recompression passthrough |
| **`arj_m1` Extract (`8 MiB`)** | `69.2 MB/s` | **`2,035.4 MB/s`** (`170 KB/op`) | **29.4x faster** | 64-bit MSB bit-reader + 12-bit 2-level LUT + `ExtractBatch` |
| **`lzh_lh5` Extract (`8 MiB`)** | `65.4 MB/s` | **`1,243.6 MB/s`** (`177 KB/op`) | **19.0x faster** | Slicing-by-8 CRC-16 + 12-bit LUT + parallel `ExtractBatch` |
| **`zstd` Decompress (`4 MiB`)** | `156.3 MB/s` (`27.5 MiB/op`) | **`2,883.8 MB/s`** (`45 KB/op`) | **18.5x faster** (`640x` less alloc) | `WithDecoderConcurrency(1)` + pooled `DecodeAll` fast path |
| **`GOEXPERIMENT=simd` `HasZeroByte`** | `8,667 MB/s` | **`94,536 MB/s`** | **10.9x faster** (`112.4 GB/s` def) | 512-bit AVX-512F+BW Goasm dispatch across all `!purego` builds |
| **`cfb` Extract (`8 MiB`)** | `251.2 MB/s` | **`2,851.2 MB/s`** (`215 KB/op`) | **11.4x faster** | Coalesced up to `1 MiB` contiguous FAT/sector `ReadAt` extents |
| **`fat` Extract (`8 MiB`)** | `257.7 MB/s` | **`2,589.7 MB/s`** (`212 KB/op`) | **10.1x faster** | Coalesced FAT16/32 cluster-run reads + lazy 64 KiB read-ahead |
| **`cab_mszip` Pack (`8 MiB`)** | `47.6 MB/s` (`31.3 MB/op`) | **`453.4 MB/s`** (`1.3 MB/op`) | **9.5x faster** (`24x` less alloc) | Parallel `WriteBatch` CFDATA + pooled `cabSpool` |
| **`udf` / `hfsplus` Pack (`8 MiB`)** | `268–287 MB/s` (`16.5 MiB/op`) | **`609–625 MB/s`** (`226–228 KiB/op`) | **2.2x faster** (**~99% less alloc**) | Pooled `512 KiB` hybrid slab spools + single-pass metadata layout |
| **`WinZip` CTR & PBKDF2-SHA1** | `176 MB/s` / `3.58 ms` | **`2,613–4,000 MB/s`** / **`0.48 ms`** | **15x CTR** / **7.4x PBKDF2 (`0 allocs`)** | Pipelined AES-NI `aesCTRBlocks8Asm` + 4-way AVX2 `pbkdf2HMACSHA1_4xAVX2Asm` |
| **`zip_deflate` Pack (`8 MiB`)** | `439.3 MB/s` | **`772.9 MB/s`** (`356 KiB/op`) | **1.8x faster** | Direct `zipStreamWriter` (`ReadFromAt` + pooled 1 MiB writer + arena) |
| **`tar.bz2` Extract (`8 MiB`)** | `17.2 MB/s` | **`94.3 MB/s`** (`2.0 MB/op`) | **5.5x faster** | Bit-aligned BZip2 magic scanner + parallel 10-bit LUT decode |
| **`iso` Pack (`8 MiB`)** | `135.6 MB/s` (`36.7 MB/op`) | **`706.6 MB/s`** (`290 KB/op`) | **5.2x faster** (`126x` less alloc) | 512 KiB `sync.Pool` slab spool replacing `bytes.Buffer` growth |
| **`deb_zstd` Extract (`8 MiB`)** | `179.3 MB/s` (`36.7 MB/op`) | **`915.7 MB/s`** (`1.9 MB/op`) | **5.1x faster** (`19x` less alloc) | `ExtractDirect` AR streaming + `ConsumeBufferedEntry` + pooled Zstd |
| **`wim_xpress` Extract (`8 MiB`)** | `548.3 MB/s` (`17.5 MB/op`) | **`2,211.5 MB/s`** (`155 KB/op`) | **4.0x faster** (`113x` less alloc) | 11-bit XPRESS LUT + bucketed slab pool + parallel chunks |
| **`lzma` Standalone (`4 MiB`)** | `23.3 / 34.2 MB/s` | **`65.2 / 55.5 MB/s`** (`3–5 allocs`) | **2.8x enc / 1.6x dec** | Unrolled `litBurst0` + padded 4 KiB prob LUT + 4 MiB batch window |
| **`zip_aes256` Extract (`32 MiB`)** | `267.8 MiB/s` | **`848.5 MiB/s`** | **3.2x faster** | 4x AVX2 PBKDF2 + pooled CTR/HMAC + parallel `OpenEntry` |

---

## 3. Built-In 5-Category CLI Benchmark Suite (`packvector bench -full -json`)

Executed directly with the compiled binary via `packvector bench -full -json` (`8 MiB` synthetic mixed corpus, `2` CPUs, `AVX-512 (Goasm)`, `512`-bit vectors, total elapsed `2843.5 ms`):

### 3.1 Stream Codecs (`codec`)

| Workload | Detail | Pack / Compress | Extract / Decompress | Size Ratio | Elapsed |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`codec/brotli`** | Q4 dictionary | `118.3 MiB/s` | `233.1 MiB/s` | `30.7%` | `102.0 ms` |
| **`codec/bzip2`** | L5 BWT | `20.3 MiB/s` | `98.8 MiB/s` | `31.7%` | `474.6 ms` |
| **`codec/compress`** | LZW 12-16 bit | `105.1 MiB/s` | `312.6 MiB/s` | `39.4%` | `101.7 ms` |
| **`codec/deflate`** | L5 RFC 1951 | `1,056.5 MiB/s` | `2,643.8 MiB/s` | `31.3%` | `10.6 ms` |
| **`codec/gzip`** | L5 CRC32 | `860.4 MiB/s` | `1,884.3 MiB/s` | `31.3%` | `13.5 ms` |
| **`codec/lz4`** | L3 block | `484.5 MiB/s` | `920.7 MiB/s` | `32.4%` | `25.2 ms` |
| **`codec/lzip`** | L3 LZMA CRC32 | `130.7 MiB/s` | `108.8 MiB/s` | `31.0%` | `134.8 ms` |
| **`codec/lzma`** | L3 single-stream | `116.4 MiB/s` | `93.0 MiB/s` | `30.9%` | `154.7 ms` |
| **`codec/pbzx`** | 16 MiB XZ chunks | `710.4 MiB/s` | `1,235.6 MiB/s` | `30.6%` | `17.7 ms` |
| **`codec/s2`** | high-speed | `1,050.0 MiB/s` | `2,226.8 MiB/s` | `32.3%` | `11.2 ms` |
| **`codec/xz`** | L3 LZMA2 multi-core | `783.9 MiB/s` | `1,327.8 MiB/s` | `30.6%` | `16.2 ms` |
| **`codec/zstd`** | L3 multi-core | `450.1 MiB/s` | `849.9 MiB/s` | `31.0%` | `27.2 ms` |

### 3.2 Archive Containers (`container`)

| Workload | Detail | Pack / Compress | Extract / Decompress | Size Ratio | Elapsed |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`.tar (Store)`** | uncompressed POSIX tar | `47.8 MiB/s` | `1,800.0 MiB/s` | `100.4%` | `171.8 ms` |
| **`.tar.zst (Zstd L3)`** | multi-core zstd | `502.6 MiB/s` | `782.2 MiB/s` | `30.4%` | `26.1 ms` |
| **`.tar.lz4 (LZ4 L3)`** | fast frame lz4 | `489.9 MiB/s` | `1,084.1 MiB/s` | `38.8%` | `23.7 ms` |
| **`.tar.s2 (S2)`** | high-throughput s2 | `1,171.9 MiB/s` | `1,351.0 MiB/s` | `33.3%` | `12.7 ms` |
| **`.tar.gz (Gzip L5)`** | deflate + CRC32 | `750.9 MiB/s` | `1,205.5 MiB/s` | `31.3%` | `17.3 ms` |
| **`.tar.bz2 (Bzip2 L5)`** | Burrows-Wheeler | `21.9 MiB/s` | `89.6 MiB/s` | `31.7%` | `455.3 ms` |
| **`.tar.xz (XZ L3)`** | parallel LZMA2 blocks | `540.2 MiB/s` | `916.2 MiB/s` | `30.6%` | `23.5 ms` |
| **`.tar.lz (LZIP L3)`** | GNU LZMA + CRC32 | `117.3 MiB/s` | `107.0 MiB/s` | `30.7%` | `143.0 ms` |
| **`.zip (Deflate L5)`** | batch worker pool | `1,078.2 MiB/s` | `2,916.2 MiB/s` | `31.3%` | `10.2 ms` |
| **`.zip (Zstd L5)`** | method 93 Zstandard | `524.3 MiB/s` | `1,834.1 MiB/s` | `30.8%` | `19.6 ms` |
| **`.zip (AES-256)`** | WinZip AE-2 + Deflate | `828.3 MiB/s` | `1,330.0 MiB/s` | `31.3%` | `15.7 ms` |
| **`.zip (ZipCrypto)`** | legacy stream cipher | `866.3 MiB/s` | `614.7 MiB/s` | `31.3%` | `22.2 ms` |
| **`.7z (LZMA2 Solid)`** | solid folder compression | `814.2 MiB/s` | `716.0 MiB/s` | `30.5%` | `21.0 ms` |
| **`.7z (Zstd Solid)`** | 7z zstd solid | `420.1 MiB/s` | `871.1 MiB/s` | `30.4%` | `28.2 ms` |
| **`.7z (AES-256 Header+Data)`** | encrypted 7z headers | `244.0 MiB/s` | `100.3 MiB/s` | `30.6%` | `112.6 ms` |
| **`.cpio (Newc)`** | SVR4 CRC cpio | `1,559.0 MiB/s` | `1,817.9 MiB/s` | `100.0%` | `9.5 ms` |
| **`.ar (GNU/BSD)`** | static archive container | `1,569.7 MiB/s` | `2,501.1 MiB/s` | `100.0%` | `8.3 ms` |
| **`.cab (MSZIP)`** | Microsoft Cabinet | `298.4 MiB/s` | `1,224.5 MiB/s` | `31.8%` | `33.3 ms` |
| **`.wim (XPRESS)`** | Windows Imaging | `204.4 MiB/s` | `2,254.6 MiB/s` | `32.4%` | `42.7 ms` |
| **`.xar (Zlib)`** | XML TOC + zlib heap | `534.6 MiB/s` | `1,357.5 MiB/s` | `31.3%` | `20.9 ms` |
| **`.deb (Zstd)`** | Debian ar/tar.zst | `410.6 MiB/s` | `1,194.9 MiB/s` | `30.4%` | `26.2 ms` |
| **`.rpm (Zstd)`** | RPM v4 cpio.zst | `356.0 MiB/s` | `645.1 MiB/s` | `30.5%` | `34.9 ms` |
| **`.lzh (LH5)`** | LHA Huffman LZSS | `219.2 MiB/s` | `1,246.3 MiB/s` | `31.1%` | `42.9 ms` |
| **`.arj (Method 1)`** | ARJ LZ77 Huffman | `151.9 MiB/s` | `2,612.7 MiB/s` | `31.2%` | `55.7 ms` |
| **`.cfb (Compound)`** | OLE2 structured storage | `989.8 MiB/s` | `2,414.4 MiB/s` | `100.9%` | `11.4 ms` |

### 3.3 Filesystem & Disk Images (`filesystem`)

| Workload | Detail | Pack / Compress | Extract / Decompress | Size Ratio | Elapsed |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`.squashfs (Zstd)`** | 4K-128K block SquashFS | `965.3 MiB/s` | `2,593.8 MiB/s` | `30.9%` | `11.4 ms` |
| **`.squashfs (Gzip)`** | gzip SquashFS | `823.4 MiB/s` | `1,980.1 MiB/s` | `31.4%` | `13.8 ms` |
| **`.erofs (Compact)`** | immutable EROFS | `1,694.7 MiB/s` | `2,632.1 MiB/s` | `100.3%` | `7.8 ms` |
| **`.iso (ISO-9660/RR)`** | Rock Ridge + Joliet | `456.4 MiB/s` | `2,782.7 MiB/s` | `101.0%` | `20.4 ms` |
| **`.udf (ECMA-167)`** | optical/disk UDF | `1,038.5 MiB/s` | `2,751.7 MiB/s` | `107.2%` | `10.6 ms` |
| **`.ext4 (Linux)`** | extents + CRC32c | `1,178.7 MiB/s` | `3,021.2 MiB/s` | `101.4%` | `9.4 ms` |
| **`.fat (FAT32)`** | DOS/EFI FAT32 | `368.6 MiB/s` | `2,524.0 MiB/s` | `101.0%` | `24.9 ms` |
| **`.exfat (Flash)`** | 64-bit Upcase exFAT | `960.5 MiB/s` | `2,542.5 MiB/s` | `101.1%` | `11.5 ms` |
| **`.hfs (HFS+)`** | Apple B-tree catalog | `1,160.7 MiB/s` | `2,244.0 MiB/s` | `100.8%` | `10.5 ms` |
| **`.ntfs (Windows)`** | MFT $DATA residents | `400.9 MiB/s` | `3,133.6 MiB/s` | `103.1%` | `22.5 ms` |

### 3.4 Security, Crypto & Recovery (`security`)

| Workload | Detail | Pack / Throughput | Extract / Verify | Elapsed |
| :--- | :--- | :---: | :---: | :---: |
| **`Recovery Record (.pvrec 10%)`** | RS-GF(2^8) SIMD create + verify | `323.6 MiB/s` | `2,050.9 MiB/s` | `8.7 ms` |
| **`AES-256-CTR Stream Cipher`** | 256-bit hardware AES-NI / ARMv8 | `3,432.9 MiB/s` | `4,145.9 MiB/s` | `4.3 ms` |
| **`SHA-256 Content Digest`** | SHA-NI / ARMv8 crypto hash | `1,032.0 MiB/s` | — | `7.8 ms` |
| **`CRC-32 Integrity Checksum`** | hardware PCLMUL / slicing-by-8 | `18,699.3 MiB/s` | — | `0.4 ms` |
| **`YAML Security Audit (4096 entries)`** | path traversal + bomb + builtin rules | `8,418.2 MiB/s` | — | `3.8 ms` |
| **`Incremental ZIP Append (Raw Copy)`** | zero-recompress central directory rewrite | `4,365.3 MiB/s` | — | `1.8 ms` |

### 3.5 SIMD Kernels (`simd`)

| Kernel | Detail | Throughput | Elapsed |
| :--- | :--- | :---: | :---: |
| **`SIMD MulAddGF256 (RS Parity)`** | 64 KiB x 1024 | `30,848.6 MiB/s` | `2.1 ms` |
| **`SIMD XorBytes`** | 64 KiB x 1024 | `27,910.3 MiB/s` | `2.3 ms` |
| **`SIMD ContainsFoldASCII`** | case-insensitive scan | `44,066.9 MiB/s` | `1.5 ms` |
| **`SIMD ToLowerASCII`** | branchless lowercase | `32,418.7 MiB/s` | `2.0 ms` |
| **`SIMD ByteHistogram256`** | 256-bin entropy stats | `3,634.7 MiB/s` | `17.6 ms` |
| **`SIMD ShannonEntropy`** | histogram + log2 | `3,470.0 MiB/s` | `18.4 ms` |
| **`SIMD CountByte`** | newline/sentinel count | `84,909.0 MiB/s` | `0.8 ms` |
| **`SIMD IsAllZero`** | sparse hole detect | `15,406,836.8 MiB/s` | `0.0 ms` |
| **`SIMD IsValidASCII`** | charset prefilter | `15,058,823.5 MiB/s` | `0.0 ms` |
| **`SIMD IndexNewlines`** | text preview indexer | `9,237.6 MiB/s` | `6.9 ms` |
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

Measured via `BenchmarkStreamCodecs` in [benchmark_test.go](../internal/engine/benchmark_test.go) across all 11 registered codecs (total suite `alloc_space` dropped `9.73 GB -> 785 MB`, **-91.9%**):

| Codec | Level | Ratio | Compress Speed | Decompress Speed | Decompress Allocs / Op |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`s2`** | 3 | `32.39%` | **`2,501.7 MB/s`** | **`3,523.8 MB/s`** | `4.6 KiB / 2` |
| **`deflate`** | 5 | `31.35%` | `556.7 MB/s` | **`4,085.4 MB/s`** | **`81 B / 2`** |
| **`zstd`** | 3 | **`31.00%`** | **`748.4 MB/s`** | **`2,883.8 MB/s`** | `44.4 KiB / 2` |
| **`gzip`** (parallel) | 5 | `31.35%` | **`986.7 MB/s`** | **`1,759.3 MB/s`** | `6.1 KiB / 44` |
| **`lz4`** | 3 | `32.35%` | `438.9 MB/s` | **`2,308.1 MB/s`** | `27.5 KiB / 18` |
| **`pbzx`** (multi-chunk `lzmafast`) | 3 | **`30.65%`** | **`684.7 MB/s`** | **`693.2 MB/s`** | `286 KiB / 36` |
| **`xz`** (multi-block `lzmafast`) | 3 | **`30.67%`** | **`574.9 MB/s`** | **`768.6 MB/s`** | **`27.3 KiB / 79`** |
| **`brotli`** | 4 | **`30.76%`** | `50.7 MB/s` | `229.9 MB/s` | `124 KiB / 5` |
| **`compress`** (Unix `.Z` LZC) | L16 | `39.63%` | `46.8 MB/s` | **`164.9 MB/s`** | `20.1 KiB / 3` |
| **`bzip2`** (parallel blocks) | 5 | `31.74%` | `15.9 MB/s` | **`85.3 MB/s`** | `172 KiB / 9` |
| **`lzma`** (`.lzma` standalone) | 3 | `31.13%` | **`65.2 MB/s`** | **`55.5 MB/s`** | `142 KiB / 5` (`3` enc) |

`pkg/lzmafast` unrolled `litBurst0` + padded `4 KiB` prob LUT + progressive `litStreak` strides push `XZ`/`PBZX` encode/decode to **`575–769 MB/s`** and boost standalone single-stream `.lzma` by **`2.8x`** encode / **`1.6x`** decode.

---

## 6. End-to-End Archive & Filesystem Containers (8 MiB Tree, Full Disk I/O + Security Sandbox)

Measured via `BenchmarkContainersPackAndExtract` in [benchmark_test.go](../internal/engine/benchmark_test.go) (`18` files across nested folders, `70%` code + `30%` incompressible binary, writing to real temp files and extracting through `security.RootWriter` / `os.OpenRoot`).

### 6.1 Compressed & Standard Archive Containers

| Container / Preset | Size Ratio | Pack Speed (`Pack`) | Extract Speed (`Extract`) | Key Architectural Trait |
| :--- | :---: | :---: | :---: | :--- |
| **`zip` (Deflate L5)** | `31.66%` | **`772.9 MB/s`** | **`2,466.3 MB/s`** | Zero-copy `zipStreamWriter` (`ReadFromAt` + 1 MiB pooled writer) |
| **`zip` (Zstd L5)** | `31.11%` | `356.0 MB/s` | **`1,392.1 MB/s`** | Multi-core `BatchArchiveWriter` + pooled Zstd decode |
| **`zip` (AES-256 + Deflate)** | `31.68%` | **`355.7 MB/s`** | **`794.5 MB/s`** | 4x AVX2 PBKDF2-HMAC-SHA1 + pipelined AES-NI CTR (`WinZip AE-2`) |
| **`7z` (LZMA2 L5)** | `30.76%` | **`613.9 MB/s`** | **`403.4 MB/s`** | Zero-alloc `pkg/lzmafast` parallel blocks (`0.76 MB/op` pack) |
| **`7z` (Zstd L5, Solid)** | **`30.45%`** | **`401.0 MB/s`** | **`708.5 MB/s`** | Pooled solid encoders + streaming CRC `OpenEntry` (`-97%` alloc) |
| **`squashfs` (Zstd L3)** | `31.15%` | **`800.2 MB/s`** | **`1,220.3 MB/s`** | Parallel 128 KiB block compressor + pooled `DecodeAll` extract |
| **`cab` (MSZIP L5)** | `32.09%` | **`453.4 MB/s`** | **`2,040.8 MB/s`** | Parallel 32 KiB CFDATA pack/decode + pooled `flate` & arenas |
| **`wim` (XPRESS L5)** | `32.74%` | **`134.4 MB/s`** | **`2,211.5 MB/s`** | Stamped hash + 11-bit XPRESS LUT + parallel `ExtractBatch` |
| **`arj` (Method 1 L5)** | `31.64%` | **`104.7 MB/s`** | **`2,035.4 MB/s`** | 64-bit MSB LUT + flat match scan + parallel `ExtractBatch` |
| **`lzh` (`-lh5-` L5)** | `31.41%` | **`111.1 MB/s`** | **`1,243.6 MB/s`** | Slicing-by-8 CRC-16 + 12-bit LUT + parallel `ExtractBatch` |
| **`xar` (Zlib L5)** | `31.66%` | **`374.6 MB/s`** | **`1,132.9 MB/s`** | 4-stage parallel `WriteBatch` + per-entry dual SHA-1 |
| **`tar.gz` (Gzip L5)** | `31.70%` | **`324.6 MB/s`** | **`1,001.3 MB/s`** | Pooled `pgzip` + buffered parallel `ConsumeBufferedEntry` |
| **`deb` (Zstd L3)** | `30.49%` | **`328.9 MB/s`** | **`915.7 MB/s`** | Single-pass `ExtractDirect` AR streaming + pooled `debHybridSpool` |
| **`rpm` (v4 CPIO + Zstd L3)** | `30.50%` | **`172.8 MB/s`** | **`563.8 MB/s`** | Lead + SHA256/MD5/Size sigs + immutable header + SVR4 `newc` |
| **`tar.zst` (Zstd L3)** | **`30.48%`** | **`246.8 MB/s`** | **`641.3 MB/s`** | Reaches **`905.4 MiB/s`** extract at `32 MiB`; `ExtractDirect` pipeline |
| **`tar.xz` (XZ L3)** | `31.02%` | **`233.5 MB/s`** | **`617.0 MB/s`** | Multi-block parallel `pkg/lzmafast` XZ stream |
| **`tar.bz2` (BZip2 L5)** | `31.91%` | `21.1 MB/s` | **`94.3 MB/s`** | Pooled `dsnet` chunks + parallel BZip2 block decode |
| **`tar.Z` (Unix LZC)** | `44.60%` | `52.2 MB/s` | **`171.7 MB/s`** | Compact 512 KiB L2-hot hash table + 8-code fast unpacker |
| **`cfb` (OLE2 v3 Store)** | `100.9%` | **`542.2 MB/s`** | **`2,851.2 MB/s`** | 512 KiB slab spool + coalesced contiguous FAT extent reads |
| **`ar` (Store)** | `100.0%` | **`678.9 MB/s`** | **`2,986.3 MB/s`** | Pooled 512 KiB `arSpool` (`0.18 MB/op`) + `WriteBatch` |
| **`cpio` (Store)** | `100.0%` | **`734.7 MB/s`** | **`1,979.8 MB/s`** | Pooled 512 KiB `cpioSpool` (`0.11 MB/op`) + SVR4 `newc` |

### 6.2 Filesystem & Optical Disk Images (`Write` + `Extract`)

| Image Format | Size Overhead | Image Build (`Pack`) | Image Extract (`Extract`) | Key Architectural Trait |
| :--- | :---: | :---: | :---: | :--- |
| **`exfat`** | `101.1%` | **`542.2 MB/s`** | **`3,341.4 MB/s`** | 512 KiB slab spool + coalesced extent reads & Up-case CRC32 |
| **`ext4`** | `101.4%` | **`500.0 MB/s`** | **`2,908.7 MB/s`** | Slab spool + reused `itable` + fast single-extent `SectionReader` |
| **`udf` (UDF 1.02)** | `107.2%` | **`624.6 MB/s`** | **`2,888.0 MB/s`** | Pooled `udfSpool` (`0.22 MB/op`, `-98.6%` alloc) + ECMA-167 descriptors |
| **`hfsplus` (HFS+ v4)** | `100.8%` | **`608.5 MB/s`** | **`2,711.3 MB/s`** | Pooled `hfsSpool` (`0.22 MB/op`, `-98.6%` alloc) + Catalog B-Tree |
| **`fat` (FAT16/FAT32)** | `101.0%` | **`584.3 MB/s`** | **`2,589.7 MB/s`** | Slab spool + coalesced cluster runs + 64 KiB read-ahead |
| **`iso` (ISO-9660/Joliet)** | `101.0%` | **`706.6 MB/s`** | **`2,588.7 MB/s`** | Slab spool (`0.29 MB/op`) + Joliet/Rock Ridge batched VD scan |
| **`ntfs` (NTFS v3.1)** | `103.1%` | **`587.2 MB/s`** | **`2,524.7 MB/s`** | `4 KiB` cluster `$MFT` + USA fixup + `$INDEX_ALLOCATION` B-Tree (`0.23 MB/op`) |
| **`erofs`** | `100.4%` | **`596.4 MB/s`** | **`2,471.3 MB/s`** | 4 KiB blocks, compact/extended inodes & sorted dirents |
| **`squashfs` (Gzip L5)** | `31.74%` | **`484.4 MB/s`** | **`1,514.4 MB/s`** | Parallel 128 KiB block pipeline + pooled `zlib` decode |
| **`squashfs` (Zstd L3)** | **`31.15%`** | **`800.2 MB/s`** | **`1,220.3 MB/s`** | Parallel 128 KiB block pipeline + pooled `DecodeAll` extract |

```mermaid
xychart-beta
    title "Pack vs Extract Speed Across Leading Writable Formats (8 MiB Mixed Corpus, MB/s)"
    x-axis ["exfat", "udf", "ntfs", "hfsplus", "ext4", "iso", "zip (deflate)", "7z (lzma2)", "rpm (zstd)", "squashfs (zstd)"]
    y-axis "Throughput (MB/s)" 0 --> 3500
    bar [542, 625, 587, 609, 500, 707, 773, 614, 173, 800]
    bar [3341, 2888, 2525, 2711, 2909, 2589, 2466, 403, 564, 1220]
```

---

## 7. Incremental Archive Editing: Zero-Recompression vs Full Rewrite

Adding a `4 KiB` file into an existing `16 MiB` archive (`BenchmarkInPlaceIncrementalAdd`, plus `BenchmarkSevenZipNonSolidRawCopy`):

| Operation | Latency (`ms / op`) | Effective Throughput | Heap Allocated / Op | Allocs / Op |
| :--- | :---: | :---: | :---: | :---: |
| **Non-Solid `.7z` In-Place Add (`RawEntryCopier` Pass-Through)** | **`18.73 ms`** (`4.09 ms` core) | **`895.7 MB/s`** (**`1,538.6 MB/s`** driver) | **`0.48 MiB`** | `1,714` |
| **`.zip` In-Place Add (`RawEntryCopier` Pass-Through)** | **`18.86 ms`** | **`889.5 MB/s`** | **`0.57 MiB`** | **`983`** |
| **`.tar.zst` In-Place Add (Pooled Stream Rewrite)** | **`64.87 ms`** | **`258.6 MB/s`** | `19.9 MiB` | `2,470` |

Driver-level `BenchmarkSevenZipNonSolidRawCopy` confirms **`1,538.6 MB/s`** (`4.09 ms`, passthrough) vs **`49.2 MB/s`** (`127.9 ms`, full LZMA2 recompression) = **`31.3x` faster** (`5.1x` on `zstd`: `1,551.8 MB/s` vs `303.9 MB/s`), while [pkg/vfs](../pkg/vfs) `RawEntryCopier` keeps unmodified `.zip` and non-solid `.7z` folders untouched with sub-`0.6 MiB` heap overhead.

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
packvector bench -full
packvector bench -full -json
packvector bench -mb 8 -category all -json
packvector simd -bench
```

Run the Go microbenchmark and full container/codec suites from source (including fallback modes):

```bash
# 1. SIMD (AVX-512/AVX2 Goasm), Fast-LZMA, Recovery & ZIP AES-256 kernels
CGO_ENABLED=0 GOEXPERIMENT=simd go test -run=^$ -bench=. -benchmem ./pkg/simd ./pkg/lzmafast ./pkg/recovery ./pkg/format/zip
CGO_ENABLED=0 go test -run=^$ -bench=. -benchmem ./pkg/simd ./pkg/format/zip

# 2. All 11 codecs + 23 writable container/filesystem formats + incremental raw-copy benchmarks
CGO_ENABLED=0 GOEXPERIMENT=simd go test -run=^$ -bench=. -benchmem -benchtime=500ms ./internal/engine
CGO_ENABLED=0 GOEXPERIMENT=simd go test -run=^$ -bench=BenchmarkSevenZipNonSolidRawCopy -benchmem -benchtime=500ms ./pkg/format/sevenz

# 3. Verify pure-Go (-tags purego) & default fallbacks
CGO_ENABLED=0 go test -tags purego -count=1 ./pkg/simd ./pkg/lzmafast ./pkg/format/zip ./pkg/codec/...
```
