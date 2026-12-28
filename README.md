# PackVector

**PackVector** is a pure-Go (`CGO_ENABLED=0`), zero-wrapper cross-platform GPU desktop and CLI archive manager built on Go 1.27's official [`simd/archsimd`](https://pkg.go.dev/simd), [`github.com/scriptk1d/nothing`](https://github.com/scriptk1d/nothing) (`v0.5.1`), and [`github.com/egoist/mygo`](https://github.com/egoist/mygo).

Unlike traditional graphical archivers that shell out to external CLI binaries (`7z`, `unrar`, `tar`, `unzip`) or pull in heavy desktop toolkit dependencies (Qt6 / GTK4 / WebView), PackVector compiles into a **single standalone executable** across Linux, macOS, and Windows with pure-Go in-process streaming codecs, hardware SIMD acceleration, Reed-Solomon fault-tolerant recovery, and kernel-confined extraction.

## Core Design Principles

1. **Pure-Go `simd/archsimd` Multi-Arch Acceleration (`GOEXPERIMENT=simd`)**: Zero hand-written assembly and zero `unsafe` — uses Go's official standard library `simd/archsimd` (AMD64 AVX-512 / AVX2 / SSE and ARM64 NEON, with bit-exact scalar fallback) to accelerate GF(2^8) Reed-Solomon parity (>22 GB/s), zero-allocation case-insensitive malware payload scanning (`ContainsFoldASCII`, >24 GB/s), byte counting (`CountByte`, >39 GB/s), sparse hole detection (`IsAllZero`), binary probing (`HasZeroByte`, >52 GB/s), and XOR streams.
2. **O(1) Pre-Indexed & Virtualized `Archive-as-VFS`**: Mounts 100k+ entry archives, split multi-volume sets (`.001/.002/...`, `.z01/.zip`, `.part1.rar`), self-extracting SFX containers, and unlimited-size nested archives (in-memory up to 64 MiB with automatic temp-file spooling beyond 64 MiB). Compressed `.tar.*` streams populate a 32 MiB contiguous preview arena during indexing for instant O(1) previewing. Includes global recursive search (`Ctrl+F`), in-memory archive diff (`Ctrl+D`), duplicate file waste analysis, and zero-temp-file code/Markdown/JSON/Image/Hex inspection & editing.
3. **Fault-Tolerant Recovery (`.pvrec`) & Salvage**: Built-in SIMD Cauchy Reed-Solomon recovery records (`protect` / `repair` CLI and GUI modal) verify and repair arbitrarily corrupted or truncated archives byte-for-byte with SHA-256 verification. Damaged ZIP archives missing an EOCD fall back automatically to local-header (`PK\x03\x04`) salvage mode and `-keep-broken` extraction.
4. **YAML Malware Engine, `os.OpenRoot` Sandbox & Hardened Extraction**: Multi-threaded YAML threat scanner natively compatible with **PackVector YAML**, **Sigma**, and **Nuclei `file:`** rules, paired with `os.OpenRoot` kernel-confined extraction, CVE-2025-4517/11001 chained symlink escape & cycle blocking, streaming magic-byte extension spoofing detection (PE/ELF/Mach-O/shebang), NTFS ADS/DOS reserved name/BiDi RLO blocking, cross-platform **Mark-of-the-Web (MotW)** propagation (Windows `:Zone.Identifier`, macOS `com.apple.quarantine`, Linux `user.xdg.origin.url`), safe `user.*` xattr preservation, and SIMD sparse-file hole skipping.
5. **Composable Square-Cornered Workbench & 4-Locale UX**: Strictly square-cornered (`CornerRadius: 0`) frameless desktop workbench with full English, Simplified Chinese, Traditional Chinese, and Japanese localization, unified popover context menus, desktop shortcuts + mouse Back/Forward, built-in multi-core & SIMD Benchmark modal, and OS file-manager context menu integration (`packvector integrate install`).

## Supported Formats

| Category | Formats | Read / Inspect / Extract | Create / Pack |
| :--- | :--- | :--- | :--- |
| **Universal Containers** | `ZIP` / `ZIP64` (`.zip`, `.jar`, `.whl`, `.apk`, `.ipa`, `.xpi`, `.nupkg`) | Deflate, Zstd (Method 93), WinZip AE-1/AE-2 (`AES-128/192/256`), ZipCrypto, broken-ZIP local-header salvage | Multi-core Deflate, Zstd (Method 93), WinZip AE-2 (`AES-256`), split volumes |
| **Unix Tarballs** | `.tar`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.lz4`, `.tar.bz2`, `.tar.br`, `.tar.s2`, `.tar.Z` | USTAR / GNU / PAX, symlinks, hardlinks, `user.*` xattrs, single-pass direct extract, 32 MiB preview cache | PAX + all 8 pure-Go stream codecs + `user.*` xattrs + split volumes |
| **Solid Archives** | `7-Zip` (`.7z`, `.7z.001`, SFX), `RAR4` / `RAR5` (`.rar`, `.part1.rar`), `CAB` (`.cab`) | Solid blocks, AES-256 encrypted headers, multi-volume stitching, MSZIP/Store CAB | Read-only (new high-ratio archives target `.tar.zst` or `.tar.xz`) |
| **Disk & System Images** | `ISO 9660` (`.iso` + Joliet + Rock Ridge), `SquashFS v4` (`.squashfs`, `.sqfs`, Linux `.AppImage`), `EROFS` (`.erofs`), `FAT12/16/32` (`.img`, `.vfat` + VFAT LFN), `exFAT` (`.exfat`, `.img`), `NTFS` (`.ntfs`, `.img`), `EXT2/3/4` (`.ext4`, `.img` + extents) — all transparently unwrapping **GPT/MBR** partition tables, **Android Sparse (`.simg`)**, **Microsoft VHD Fixed/Dynamic (`.vhd`)**, **QEMU QCOW2 v2/v3 (`.qcow2`)**, and **Apple DMG UDIF (`.dmg`)** | O(1) random-access browsing, preview, audit & extraction | Read-only |
| **Installers & Packages** | `XAR` / macOS `.pkg`, `OLE2` / `CFBF` (`.msi`, `.msp`, `.doc`, `.xls`, `.ppt`, `.msg`), `DEB` (`.deb`, `.udeb`, `.ipk`), `RPM` (`.rpm`), `CPIO`, `AR` | Full container/stream inspection, metadata & nested payload browsing | `CPIO` (`.cpio.*`) and `AR` |
| **Raw Compressed Streams** | `.zst`, `.gz`, `.xz`, `.lzma`, `.lz4`, `.bz2`, `.br`, `.s2` / `.sz`, Unix `.Z` (LZW) | Single-entry VFS stream inspection and extraction | All 8 pure-Go stream codecs |

## Building & Running (`CGO_ENABLED=0`)

```bash
# Recommended: build with Go 1.27 official simd/archsimd acceleration
GOEXPERIMENT=simd CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector

# Windows (GUI subsystem — no black console window on double-click; CLI auto-attaches to parent terminal)
GOEXPERIMENT=simd CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o packvector.exe ./cmd/packvector

# Standard build without GOEXPERIMENT=simd also compiles cleanly with scalar fallback
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector

# Launch interactive GPU Workbench
./packvector
./packvector release.tar.zst

# Launch frameless Quick-Extract HUD floating capsule
./packvector --hud release.tar.zst

# Headless CLI (supports -json, -i/-x glob filters, and '-' stdin/stdout)
./packvector ls -i "*.go" -json release.tar.zst
./packvector search "*.toml" release.tar.zst
./packvector info -sha256 -json release.tar.zst
./packvector test release.tar.zst
./packvector extract -o ./out -i "*.md" -keep-broken archive.zip
./packvector pack -o backup.tar.zst -x "*.tmp" ./project
./packvector convert -o release-encrypted.zip -out-p "secret" release.tar.zst
./packvector diff -json release-v1.tar.zst release-v2.tar.zst
./packvector audit -deep -json suspicious.msi
./packvector dedup -json release.tar.zst
./packvector checksum -alg sha256 release.tar.zst > SHA256SUMS.txt
./packvector checksum -verify SHA256SUMS.txt release.tar.zst
./packvector protect -r 15 release.tar.zst
./packvector repair release.tar.zst
./packvector simd -bench
./packvector bench -mb 16
./packvector integrate install
```

## License

Dual-licensed under `MIT AND LicenseRef-MITNC-1.0` (see [`LICENSE`](./LICENSE)).
