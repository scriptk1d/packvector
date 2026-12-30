<div align="center">

<img src="./assets/icon.png" alt="PackVector logo" width="96" height="96" />

# PackVector

**Fast, Self-Contained Cross-Platform Archive Manager — Browse, Preview, Search, Encrypt, Repair, and Safely Extract Everything in One Standalone App**

[![CI](https://github.com/scriptk1d/packvector/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/packvector/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/packvector?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/packvector/releases)
[![License](https://img.shields.io/badge/License-MIT%20%26%20MITNC--1.0-red)](./LICENSE)

[Capabilities](#what-you-can-do) · [Supported Formats](#supported-formats) · [Quick Start](#quick-start) · [User Manual](./docs/USER_MANUAL.md) · [Command Line](#command-line-usage) · [Developer Docs](./docs/ARCHITECTURE.md) · [Releases](https://github.com/scriptk1d/packvector/releases)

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
