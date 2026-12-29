# PackVector Architecture & Developer Guide

This document covers the internal engineering architecture, security model, building from source, and verification workflows for **PackVector** developers and contributors.

## Technology Stack

- **Language & Build Profile**: Pure Go 1.27 with `CGO_ENABLED=0` and zero external wrapper binaries (`7z`, `unrar`, `tar`, `unzip`) or heavy desktop toolkits (`Qt`, `GTK`, `WebView`).
- **Vector Acceleration (`GOEXPERIMENT=simd`)**: Uses Go's official standard library [`simd/archsimd`](https://pkg.go.dev/simd) (AMD64 AVX-512 / AVX2 / SSE and ARM64 NEON, with bit-exact scalar fallback when built without `GOEXPERIMENT=simd`) without hand-written assembly or `unsafe`.
- **Desktop UI Layer**: Built on [`github.com/egoist/mygo`](https://github.com/egoist/mygo) and [`github.com/scriptk1d/nothing`](https://github.com/scriptk1d/nothing) (`v0.6.0`), including shared online updater primitives in `github.com/scriptk1d/nothing/updater`.

## Core Engineering Components

### 1. Hardware `simd/archsimd` Kernels (`pkg/simd`)

- Accelerates GF(2^8) Galois-field Cauchy Reed-Solomon parity computation, zero-allocation case-insensitive byte pattern matching (`ContainsFoldASCII`), byte counting (`CountByte`), sparse zero-block probing (`IsAllZero`), binary NUL detection (`HasZeroByte`), and XOR transforms.
- Compiles cleanly both with `GOEXPERIMENT=simd` and in scalar fallback mode without `GOEXPERIMENT=simd`.

### 2. O(1) Indexed Archive VFS (`pkg/vfs`, `internal/engine`)

- Pre-indexes archive containers and multi-volume sets for constant-time entry lookup.
- Compressed `.tar.*` streams populate a 32 MiB contiguous preview arena during indexing for instant previewing without temporary files.
- Nested archives open in memory up to 64 MiB and automatically spool to private temporary storage beyond 64 MiB.
- Includes parallel content search, in-memory archive diffing, and size-grouped SHA-256 duplicate analysis.

### 3. Recovery Records & Salvage (`pkg/recovery`, `pkg/format/zip`)

- Implements GF(2^8) Cauchy Reed-Solomon erasure coding for `.pvrec` sidecar recovery files and supports `.par2` verification/repair.
- Damaged ZIP containers missing an End-of-Central-Directory (EOCD) record fall back to local file header (`PK\x03\x04`) scanning for salvage extraction.

### 4. Security Engine & Confined Extraction (`internal/security`)

- **YAML Threat Scanner**: Multi-threaded detection engine compatible with PackVector YAML, Sigma, and Nuclei `file:` rules.
- **Confined Root Writing**: Extraction writes inside Go's `os.OpenRoot` kernel-confined directory handles with defense against symlink escape chains (CVE-2025-4517/11001), traversal, NTFS ADS, DOS reserved device names, and BiDi override characters.
- **Streaming Spoofing Detection & MotW**: Inspects magic bytes (PE / ELF / Mach-O / shebang) during extraction and propagates Mark-of-the-Web metadata (`:Zone.Identifier` on Windows, `com.apple.quarantine` on macOS, `user.xdg.origin.url` on Linux) alongside safe `user.*` extended attributes and sparse-file hole skipping.

### 5. Cross-Platform Self-Updater (`pkg/updater`)

- Reuses `github.com/scriptk1d/nothing/updater` for GitHub Releases queries, changelog distillation, runtime environment detection (`.deb`, `.rpm`, `AppImage`, `Flatpak`, non-writable `/opt` or `/usr/local/bin` portable installs, macOS `.app`, Windows Installer/Portable), and post-exit relaunch.
- Enforces fail-closed `SHA256SUMS.txt` verification and extends apply handlers with `.tar.zst`/`.tzst` extraction, macOS `.app.zip`/`.dmg`, world-readable `/tmp` `.deb`/`.rpm` staging for `_apt` sandboxes, and non-writable Linux directory elevation (`sudo -S -k`, `sudo -n`, `pkexec`).

## Building from Source

```bash
# Recommended: build with Go 1.27 official simd/archsimd acceleration
GOEXPERIMENT=simd CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector

# Windows GUI subsystem build (auto-attaches console when invoked from CLI)
GOEXPERIMENT=simd CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w -H=windowsgui" -o packvector.exe ./cmd/packvector

# Scalar fallback build (no GOEXPERIMENT=simd)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector
```

## Verification & Developer CLI

```bash
# Static checks & full pure-Go test suite
CGO_ENABLED=0 GOEXPERIMENT=simd go vet ./...
CGO_ENABLED=0 GOEXPERIMENT=simd go test -count=1 ./...

# Inspect active CPU SIMD capabilities & kernel micro-benchmarks
./packvector simd -bench -json

# Print effective SIMD and runtime capabilities
./packvector version
```
