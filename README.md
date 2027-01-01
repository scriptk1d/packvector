<div align="center">

<img src="./assets/icon.png" alt="PackVector logo" width="96" height="96" />

# PackVector

**Fast, Self-Contained Cross-Platform Archive Manager — Browse, Preview, Search, Encrypt, Repair, and Safely Extract Everything in One Standalone App**

[![CI](https://github.com/scriptk1d/packvector/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/packvector/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/packvector?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/packvector/releases)
[![License](https://img.shields.io/badge/License-MIT%20%26%20MITNC--1.0-red)](./LICENSE)

**English** · [Chinese (Simplified)](./README.zh-CN.md)

[Capabilities](#what-you-can-do) · [Supported Formats](#supported-formats) · [Benchmarks](#benchmarks) · [Quick Start](#quick-start) · [User Manual](./docs/USER_MANUAL.md) · [Command Line](#command-line-usage) · [Developer Docs](./docs/ARCHITECTURE.md) · [Releases](https://github.com/scriptk1d/packvector/releases)

</div>

---

**PackVector** gives you a complete desktop archive manager and command-line toolset for **Windows**, **macOS**, and **Linux** inside a single self-contained app — with **zero extra tools or runtime plug-ins** to install:

1. **Desktop Archive Workbench**: Inspect massive archives, multi-volume sets, disk images, and archives nested inside archives without unpacking first. Preview code, Markdown, JSON trees, images, or hex dumps in place, search names or file contents across entries, compare two archives side by side, find duplicate files wasting space, and manage saved archive passwords securely.
2. **Safety, Recovery & Quick-Extract**: Protect important archives against disk bit-rot or broken downloads using compact `.pvrec` recovery records, salvage readable files from damaged ZIP archives, screen suspicious files with customizable security rules before unpacking, and drop files straight onto the frameless Quick-Extract capsule for instant unpacking.

---

## What You Can Do

| Workflow | Highlights |
| :--- | :--- |
| **Browse & Preview Before Extracting** | Open single archives, split volumes (`.001/.002/...`, `.z01/.zip`, `.part1.rar`), self-extracting archives, and nested archives directly; preview syntax-highlighted code, formatted Markdown, structured JSON, images, or hex bytes in place; edit text/hex entries or batch-rename files inside writable archives without round-tripping manually |
| **Create, Encrypt, Split & Convert** | Create `.zip`, `.7z`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.lz`, `.tar.lz4`, `.tar.bz2`, and self-extracting (`.zip` / `.7z`) installers; protect archives with strong AES-256 encryption, encrypted headers, and `.pvrec` recovery records; split large backups across fixed volume sizes; and convert between formats in one step |
| **Search, Compare & Clean Up Space** | Find matching file paths (`Ctrl+F`) or search text inside compressed files across the entire archive; inspect visual diffs (`Ctrl+D`) between two archive versions (added, removed, changed); locate exact duplicate files wasting space; and strip unwanted OS clutter (`.DS_Store`, `Thumbs.db`) |
| **Protect & Repair Damaged Archives** | Generate `.pvrec` recovery records (`Protect & Repair`) to verify archive health and repair corrupted or truncated files byte-for-byte; salvage recoverable files even from broken ZIP archives missing directory headers |
| **Safe Extraction & Security Screening** | Prevent files from scattering across your folder with Smart Folder extraction; guard against disguised executables and unsafe paths; preserve download origin warnings across platforms; and run built-in or custom security rules (compatible with Sigma and Nuclei rules) before trusting an archive |
| **Desktop Ergonomics & Updates** | Clean square-cornered desktop workspace localized in **English**, **Simplified Chinese**, **Traditional Chinese**, and **Japanese**; customizable split panes, dark/light themes, mouse Back/Forward navigation, right-click file manager context menu integration, built-in speed benchmark, and verified in-app updates (`.deb`, `.rpm`, `/opt`, Windows Installer, macOS `.app`) |

---

## Supported Formats

| Category | Formats | Open / Preview / Extract | Create / Edit / Convert |
| :--- | :--- | :--- | :--- |
| **Universal Archives** | `ZIP` / `ZIP64` (`.zip`, `.jar`, `.whl`, `.apk`, `.ipa`, `.xpi`, `.nupkg`), `LZH` (`.lzh`, `.lha`), `ARJ` (`.arj`) | Yes (encryption, multi-volume sets & damaged ZIP salvage) | Yes (create, convert, split & edit; AES-256 / ZipCrypto & SFX for ZIP) |
| **Unix Archives** | `.tar`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.lz`, `.tar.lz4`, `.tar.bz2`, `.tar.br`, `.tar.s2`, `.tar.lzma`, `.tar.Z` | Yes (including symlinks, hardlinks & permissions) | Yes (create, convert, split & edit across all codecs) |
| **High-Ratio & Enterprise** | `7-Zip` (`.7z`, `.7z.001`, SFX), `CAB` (`.cab`), `WIM` (`.wim`), `RAR4` / `RAR5` (`.rar`, `.part1.rar`) | Yes (encrypted headers & multi-volume sets) | `7z` (with SFX & fast block editing), `CAB` & `WIM` support create, convert & edit; `RAR` is read-only (convert to writable formats) |
| **Packages & Containers** | `.deb` / `.ipk`, `.rpm`, `.xar` / `.pkg`, `.cpio` (including `.cpio.lz`), `.ar`, `.cfb` / `.ole` / `.msi` | Browse, inspect & extract payloads | `.deb`, `.rpm`, `.xar`, `.cpio`, `.ar` & `.cfb` support create, convert & edit |
| **Disk & Filesystem Images** | `.iso`, `.udf`, `.squashfs`/`.sqfs`/`.snap`, `.erofs`, `.ext4`/`.ext3`/`.ext2`, `.fat`/`.vfat`, `.exfat`, `.hfs`/`.hfsx`, `.ntfs`; wrapped `.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.dmg`, `.simg`, `.AppImage` | Browse, preview, scan & extract files directly | Standalone `.iso`, `.udf`, `.squashfs`, `.erofs`, `.ext4`, `.fat`, `.exfat`, `.hfs` & `.ntfs` support create, convert & edit; wrapped disk/app containers stay read-only |
| **Single-File Streams** | `.zst`, `.gz`, `.xz`, `.lz`, `.lzma`, `.lz4`, `.bz2`, `.br`, `.s2` / `.sz`, `.Z` | Inspect & decompress directly | All supported codecs (including `.lz` & `.Z`) |

---

## Benchmarks

Head-to-head end-to-end CLI comparison on **Linux 6.12 (`Intel Xeon 6985P-C`, 2 vCPUs)** comparing **PackVector v0.10.1** (standalone binary, zero external dependencies) against **KDE Ark 22.12.3** (`ark -b`, batch mode) and standalone system CLI tools (**Info-ZIP `zip 3.0` / `unzip 6.0`**, **GNU `tar 1.34` + `zstd 1.5.4 -T0`**, **GNU `tar 1.34` + `gzip 1.12`**, and **7-Zip `26.02`**).

**Test corpora**:
- **256 MiB mixed corpus**: 96 MiB varied JSON logs + 96 MiB varied source code + 64 MiB binary data.
- **64 MiB mixed corpus (`7z`)**: 48 MiB varied JSON logs + 16 MiB binary data.
- **10,000 small files (`40 MiB`)**: 10,000 x 4 KiB files spread across 100 directories.
- **Fair extraction**: All tools extract the **exact same archive** produced by the native CLI tool, with extracted file count and total byte count verified identical on every run (median of repeated runs).

| Workload | PackVector v0.10.1 | KDE Ark 22.12.3 | Native CLI Tool | vs Ark | vs CLI |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **ZIP 256 MiB — Pack** | **947 ms** (`270.3 MB/s`, 99.4 MB) | 8,722 ms (`29.4 MB/s`, 98.7 MB) | 4,075 ms (`62.8 MB/s`, 99.5 MB) · `zip` | **9.21x** | **4.30x** |
| **ZIP 256 MiB — Extract** | **1,008 ms** (`254.1 MB/s`) | 1,000 ms (`256.0 MB/s`) | 1,508 ms (`169.7 MB/s`) · `unzip` | 0.99x | **1.50x** |
| **TAR.ZST 256 MiB — Pack** | **683 ms** (`375.1 MB/s`, 98.9 MB) | 2,399 ms (`106.7 MB/s`, 99.0 MB) | 660 ms (`388.2 MB/s`, 98.6 MB) · `tar+zstd` | **3.51x** | 0.97x |
| **TAR.ZST 256 MiB — Extract** | **1,765 ms** (`145.0 MB/s`) | 1,792 ms (`142.8 MB/s`) | 1,492 ms (`171.6 MB/s`) · `tar+zstd` | **1.02x** | 0.85x |
| **TAR.GZ 256 MiB — Pack** | **748 ms** (`342.1 MB/s`, 99.4 MB) | 3,538 ms (`72.4 MB/s`, 99.5 MB) | 4,462 ms (`57.4 MB/s`, 99.5 MB) · `tar+gzip` | **4.73x** | **5.96x** |
| **TAR.GZ 256 MiB — Extract** | **559 ms** (`457.7 MB/s`) | 1,037 ms (`246.8 MB/s`) | 2,095 ms (`122.2 MB/s`) · `tar+gzip` | **1.85x** | **3.75x** |
| **7z 64 MiB — Pack**\* | **491 ms** (`130.4 MB/s`, 27.5 MB) | 37,946 ms (`1.7 MB/s`, 15.4 MB) | 43,899 ms (`1.5 MB/s`, 15.4 MB) · `7z` | **77.31x** | **89.44x** |
| **7z 64 MiB — Extract** | **556 ms** (`115.2 MB/s`) | 623 ms (`102.7 MB/s`) | 480 ms (`133.3 MB/s`) · `7z` | **1.12x** | 0.86x |
| **ZIP 10,000 files — Pack** | **353 ms** (`113.4 MB/s`, 1.80 MB) | 900 ms (`44.4 MB/s`, 1.80 MB) | 334 ms (`119.9 MB/s`, 2.30 MB) · `zip` | **2.55x** | 0.95x |
| **ZIP 10,000 files — Extract** | **488 ms** (`81.9 MB/s`) | 878 ms (`45.5 MB/s`) | 453 ms (`88.3 MB/s`) · `unzip` | **1.80x** | 0.93x |
| **TAR.ZST 10,000 files — Pack** | **377 ms** (`106.1 MB/s`, 0.29 MB) | 477 ms (`83.9 MB/s`, 0.19 MB) | 112 ms (`356.4 MB/s`, 0.19 MB) · `tar+zstd` | **1.26x** | 0.30x |
| **TAR.ZST 10,000 files — Extract** | **639 ms** (`62.6 MB/s`) | 847 ms (`47.2 MB/s`) | 297 ms (`134.8 MB/s`) · `tar+zstd` | **1.33x** | 0.46x |
| **Cold Startup (`version`)** | **9.0 ms** (21.6 MB RSS) | 27.7 ms (22.8 MB RSS) | — | **3.1x** | — |

\* *Default presets: 7-Zip `26.02` and Ark default to high-ratio solid LZMA2 (15.4 MB output, ~38–44 s), whereas PackVector's default balanced `.7z` preset prioritizes interactive speed (27.5 MB output, 0.49 s); on extraction of the exact same LZMA2 `.7z` archive created by 7-Zip `26.02`, PackVector reaches 115.2 MB/s (1.12x faster than Ark, 86% of 7-Zip `26.02`). On 10,000-file `.tar.zst` archives, `tar+zstd` streams directly without per-entry path-confinement and security screening.*

For codec-level throughput and recovery benchmarks, see **[Performance Benchmarks](./docs/BENCHMARKS.md)**.

---

## Quick Start

### 1. Download & Install

Download the package for your operating system from **[GitHub Releases](https://github.com/scriptk1d/packvector/releases)**:

- **Windows**: Run `packvector-v*-windows-amd64-setup.exe` (or `arm64-setup.exe`), or unzip the `*-windows-*-portable.zip` package.
- **macOS**: Open the `.dmg` disk image or `.app.zip` bundle and drag **PackVector.app** into **Applications**.
- **Linux**: Install the `.deb` (Debian/Ubuntu) or `.rpm` (Fedora/RHEL) package, or unpack the `.tar.gz` bundle.
- **In-App Updates**: Open **Help -> Check for Updates** inside the desktop app (or run `packvector update -apply`) to download verified updates, pick packages, and upgrade cleanly across user and system folders.

### 2. Launch Desktop App, Quick-Extract & Context Menu

```bash
# Launch the desktop archive manager (optionally opening an archive immediately)
packvector
packvector release.tar.zst

# Open the frameless Quick-Extract floating capsule
packvector --hud release.tar.zst

# Add PackVector to your file manager right-click menu
packvector integrate install
```

### Command-Line Usage

```bash
# List, search & verify archives without extracting
packvector ls -i "*.go" -json release.tar.zst
packvector search "*.toml" release.tar.zst
packvector grep "token" release.tar.zst
packvector info -sha256 release.tar.zst
packvector test release.tar.zst
packvector audit -deep suspicious.msi
packvector diff release-v1.tar.zst release-v2.tar.zst
packvector dedup release.tar.zst

# Extract, create & convert archives
packvector extract -o ./out -i "*.md" -keep-broken archive.zip
packvector pack -o backup.tar.zst -x "*.tmp" ./project
packvector convert -o release-encrypted.zip -out-p "secret" release.tar.zst

# Protect archives with recovery records & verify checksums
packvector protect -r 10 important.tar.zst
packvector repair important.tar.zst
packvector checksum -alg sha256 release.tar.zst > SHA256SUMS.txt
packvector checksum -verify SHA256SUMS.txt release.tar.zst

# Run built-in speed benchmark & check for updates
packvector bench -mb 16
packvector update
```

---

## Documentation

- **[User Manual](./docs/USER_MANUAL.md)** — Visual guide to browsing, Grid/List views, creating & encrypting archives, search, security audits, recovery records, and shortcuts.
- **[Architecture & Developer Guide](./docs/ARCHITECTURE.md)** — Internal engineering design, security model, building from source, and contributor verification workflows.
- **[Performance Benchmarks](./docs/BENCHMARKS.md)** — Measured throughput and compression ratio data across codecs, containers, filesystem images, and incremental edits.
- **[GitHub Releases](https://github.com/scriptk1d/packvector/releases)** — Pre-built installers, packages, checksums, and release notes.

---

## License & Copyright

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d)).

This project is dual-licensed under **`MIT AND LicenseRef-MITNC-1.0`** (see [`LICENSE`](./LICENSE)).
