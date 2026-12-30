# PackVector Project Handoff

> **Baseline**: `main` @ `f0ff468` (Tag: `v0.8.1`)  
> **Date**: 2026-12-29  
> **Status**: Working tree was clean at handoff baseline. All prior requested tasks and fixes have been committed, pushed, and released. `v0.8.1` CI and Release pipelines are green across all platforms.

---

## 1. Baseline & Environment

| Item | Current Value |
| :--- | :--- |
| **Repository** | `https://github.com/scriptk1d/packvector` |
| **Current Version** | `v0.8.1` ([`mygo.json`](../mygo.json#L5) and [`pkg/updater/updater.go`](../pkg/updater/updater.go#L20) both set to `0.8.1`) |
| **Latest Release** | `https://github.com/scriptk1d/packvector/releases/tag/v0.8.1` (25 assets; Release run `52683064267`, 7/7 passed) |
| **Latest CI** | `main` CI run `52683060631`, 5/5 passed (`ubuntu-latest`, `macos-26-intel`, `windows-latest`) |
| **Go Toolchain** | Go `1.27.5` |
| **Default Flags** | `CGO_ENABLED=0 GOEXPERIMENT=simd` (also supports default scalar build and `-tags purego`) |
| **Active Tasks / Subagents** | None |

---

## 2. Completed Work

### 2.1 Release Milestones (`v0.5.x` -> `v0.8.1`)
- **`v0.5.4` - `v0.6.1`**: Full-platform GitHub Actions CI & MyGo Release pipeline, single-instance IPC handoff, multi-tab desktop workbench, Windows PE/POSIX SFX stubs, `.pvrec`/`.par2` recovery records, and Windows IPC / PAR2 handle-close fixes.
- **`v0.6.2` - `v0.6.3`**:
  - Reused `github.com/scriptk1d/nothing/updater` in [`pkg/updater`](../pkg/updater/updater.go) with `DEB`/`RPM`/`AppImage`/`Flatpak`/`/opt` detection, SHA-256 verification, and `sudo`/`pkexec` elevation prompts.
  - Separated end-user documentation ([`README.md`](../README.md)) from developer documentation ([`docs/ARCHITECTURE.md`](./ARCHITECTURE.md)).
  - Architecture refactor (`be339ed`): decomposed `internal/engine`, `internal/cli`, `internal/ui` state controllers, and views for low coupling and high cohesion.
- **`v0.7.0` - `v0.7.2`**:
  - Expanded read/write parity across format drivers: **23 of 24 drivers writable** (create, convert, edit); `rar` remains read-only.
  - Flamegraph-guided performance overhaul: introduced [`pkg/simd`](../pkg/simd) (AVX-512F+BW / AVX2 Goasm + scalar fallback) and [`pkg/lzmafast`](../pkg/lzmafast) (parallel LZMA/LZMA2/XZ/PBZX), 4x AVX2 PBKDF2-HMAC-SHA1, AES-NI CTR, pooled buffers, and `RawEntryCopier` zero-recompression passthrough (up to **100x+ speedups**, see [`docs/BENCHMARKS.md`](./BENCHMARKS.md)).
  - Restored missing macOS window controls (close/minimize/maximize) on frameless windows; bypassed unsigned RPM GPG verification while keeping SHA-256 checks.
- **`v0.8.0`** (`262b7e1`, `16ecf87`):
  - Added GNU `LZIP` (`pkg/codec/lzip`), multi-folder solid `.7z` passthrough (`SolidFolderCopier`), `.7z` SFX + convert-with-`.pvrec`, and atomic batch multi-rename ([`internal/engine/mutator_batch_rename.go`](../internal/engine/mutator_batch_rename.go)).
  - Resolved **5 UX/functional issues**:
    1. **Traditional multi-select & marquee selection**: `Ctrl`/`Cmd`+Click toggle, `Shift`+Click range, and Left-Drag marquee box selection in List and Grid views ([`internal/ui/state_selection.go`](../internal/ui/state_selection.go)).
    2. **Disabled unsupported controls**: properly disabled and dimmed toolbar buttons, menus, preview Edit tab, Hex Edit toggle, archive comment save, and command palette entries when read-only or unavailable.
    3. **Drop choice modal on open archive**: dropping host files/folders onto a window with an active archive prompts Add to Current Directory vs Create New Archive vs Open/Batch Extract ([`internal/ui/modals_drop_choice.go`](../internal/ui/modals_drop_choice.go)), localized across all 4 locales.
    4. **Multi-partition disk image discovery**: discovers all GPT/MBR+EBR/APM partitions (including unformatted/swap entries and UTF-16LE GPT names) and mounts them as top-level nodes in the left directory tree ([`pkg/vfs/partition.go`](../pkg/vfs/partition.go), [`pkg/vfs/partition_reader.go`](../pkg/vfs/partition_reader.go)).
    5. **Comprehensive benchmark suite**: unified 5-category suite (`codec`, `container`, `filesystem`, `security`, `simd`) shared by engine, CLI (`packvector bench`), and GUI Benchmark modal ([`internal/engine/benchmark_suite.go`](../internal/engine/benchmark_suite.go)).
  - **Official 7-Zip 26.00 interoperability fix** (`16ecf87`): omitted `UnpackInfo::kCRC` in [`pkg/format/sevenz/writer.go`](../pkg/format/sevenz/writer.go) whenever `SubStreamsInfo::kCRC` carries all digests, resolving `Headers Error`.
- **`v0.8.1`** (`1b8437b`, `f0ff468`):
  - Cross-platform test fixes: guarded POSIX executable-bit assertion on Windows, relaxed `ElapsedMs < 0` check for coarse Windows timer resolution, and switched `ui.Ctrl` to `ui.Cmd` for macOS multi-select toggle.
  - Fixed extended format selector overflow in Create Archive and Encrypt/Convert modals: widened both modals to `740px` (`MaxWidth(95%)`), added wrapping selector `renderSquareSegmentedWrap` ([`internal/ui/dialogs_pack.go`](../internal/ui/dialogs_pack.go), [`internal/ui/modals_winrar.go`](../internal/ui/modals_winrar.go)), and added `TestPackAndEncryptModalExtendedFormatsStayWithinBounds`.

### 2.2 Core Inventory
- **Format drivers (`pkg/format/*`, 24 isolated packages)**:
  - **23 writable**: `ar`, `arj`, `cab`, `cfb`, `cpio`, `deb`, `erofs`, `exfat`, `ext4`, `fat`, `hfsplus`, `iso`, `lzh`, `ntfs`, `rawstream`, `rpm`, `sevenz`, `squashfs`, `tar`, `udf`, `wim`, `xar`, `zip`.
  - **1 read-only**: `rar` (RAR4/RAR5 read and convert).
- **Stream codecs (`pkg/codec/*`, 11 packages / 12 codecs, all Read/Write)**: `brotli`, `bzip2`, `deflate`, `gzip` (parallel), `lz4`, `lzip` (parallel multi-member), `lzw` (Unix `.Z`), `pbzx`, `s2`, `xz` (`xz` / `lzma`), `zstd`.
- **Security & recovery**: `os.OpenRoot` confinement, symlink/traversal/ADS/DOS-name/BiDi guards, YAML/Sigma/Nuclei payload rule engine, MotW & safe `user.*` xattr propagation, `.pvrec` Reed-Solomon GF(2^8) and `.par2` verification/repair.
- **Quality gates**: `hygiene_test.go` (SPDX headers, zero CJK in repo files, zero sibling coupling, headless core isolation, 1000-line ceiling on non-test files), `i18n` parity tests (`en`/`zh-CN`/`zh-TW`/`ja`), 10-target cross-compile, `-race` checks, and `-tags purego` regression tests.

---

## 3. Incomplete Items & Known Limitations

### 3.1 Feature & Format Boundaries
- **RAR write support**: [`pkg/format/rar`](../pkg/format/rar) is read-only (proprietary format; users can convert to writable formats).
- **In-place edits on wrapped virtual disks and partitioned images**: `.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.dmg`, `.simg`, `.AppImage`, and partitioned `.img` volumes support browse/preview/scan/extract, not direct in-place mutation.
- **ARJ SFX offset probing**: [`pkg/format/arj/driver.go`](../pkg/format/arj/driver.go#L186) currently parses only from offset 0 (comment notes future SFX stub search).
- **RPM GPG signature verification**: skipped for unsigned packages since `v0.7.2` while preserving SHA-256/MD5/Size checks.
- **Code signing & notarization**: intentionally disabled per current constraint (macOS/Windows release binaries are unsigned).

### 3.2 Documentation Drift & Technical Debt
- **Stale sections in [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md)**:
  - Line 177 still states `pkg/simd` is `"without hand-written assembly or unsafe"`, whereas [`pkg/simd/simd_avx512_amd64.s`](../pkg/simd/simd_avx512_amd64.s), [`pkg/simd/simd_avx2_amd64.s`](../pkg/simd/simd_avx2_amd64.s), and [`pkg/lzmafast/matchlen_amd64.s`](../pkg/lzmafast/matchlen_amd64.s) are now present.
  - Component descriptions have not yet been updated for all `v0.8.0`/`v0.8.1` additions (`benchmark_suite.go`, `state_selection.go`, `modals_drop_choice.go`, `partition_reader.go`, `pkg/codec/lzip`).
- **Stale CLI output in [`docs/BENCHMARKS.md`](./BENCHMARKS.md)**: Section 3 still reflects the pre-`v0.8.0` `32 MiB` CLI table rather than the full 5-category suite.
- **Non-test files approaching the `1000`-line `hygiene_test.go` limit**:
  - [`internal/ui/view_audit.go`](../internal/ui/view_audit.go): `976` lines
  - [`internal/security/scanner.go`](../internal/security/scanner.go): `955` lines
  - [`internal/ui/state_preview.go`](../internal/ui/state_preview.go): `937` lines
  - [`internal/ui/settings.go`](../internal/ui/settings.go): `936` lines
  - [`internal/ui/state_transfer.go`](../internal/ui/state_transfer.go): `932` lines
  - [`internal/engine/packer.go`](../internal/engine/packer.go): `923` lines
  - [`internal/ui/modals_winrar.go`](../internal/ui/modals_winrar.go): `896` lines
- **Untracked local `*.test` binaries** (gitignored) may remain in a local root (`bzip2.test`, `engine.test`, `lzw.test`, `recovery.test`, `sevenz.test`, `simd.test`, `xz.test`, `zip.test`, ~66 MB total). Safe to remove locally.

### 3.3 Remaining Performance & Interop Opportunities
- **Slower codec/container paths** (per [`docs/BENCHMARKS.md`](./BENCHMARKS.md#L94-L106)):
  - `bzip2`: `15.9 MB/s` compress, `85.3 MB/s` decompress (`tar.bz2` is the slowest container path).
  - `brotli`: `50.7 MB/s` compress, `229.9 MB/s` decompress.
  - Standalone `.lzma`: `65.2 MB/s` compress, `55.5 MB/s` decompress.
  - `rpm` (Zstd L3): `172.8 MB/s` pack (room to approach `deb` at `328.9 MB/s`).
- **External tool interop CI coverage**: Linux CI verifies official `7-Zip 26.00`; coverage can be expanded to `GNU tar`/`bsdtar`, `unzip`, `squashfs-tools`, `e2fsprogs`, `lzip`, and macOS Archive Utility.

---

## 4. Roadmap & Next Steps

### P0 - Short-Term Cleanup
1. **Refresh docs**: update [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md) (Goasm SIMD details + `v0.8.0`/`v0.8.1` modules) and regenerate [`docs/BENCHMARKS.md`](./BENCHMARKS.md) Section 3 from `packvector bench -full -json`.
2. **Split high-watermark files**: refactor `view_audit.go`, `scanner.go`, `state_preview.go`, `settings.go`, `state_transfer.go`, and `packer.go` before adding new features to them.
3. **Remove stray local `*.test` binaries** from the repo root.

### P1 - Medium-Term Quality & Performance
1. **Expand external interop matrix in CI**: cross-verify generated archives/images with `GNU tar`/`bsdtar`, `unzip`, `mksquashfs`/`unsquashfs`, `fsck.ext4`/`debugfs`, and `lzip`.
2. **Target slower codec/format paths**: parallelize `bzip2` compression blocks, optimize `rpm` packing buffers/hashing, and profile `brotli` and standalone `.lzma`.
3. **Security & fuzzing polish**: add ARJ SFX stub probing, optional RPM GPG keyring verification, and expanded fuzz seeds in [`fuzz_formats_test.go`](../fuzz_formats_test.go) covering `lzip`, multi-partition disks, and malformed NTFS/EXT4/HFS+ images.

### P2 - Long-Term Product Outlook
1. **Writable image workflows**: evaluate partition-level export/rebuild for `.img` volumes and a streamlined wizard for lossless conversion from read-only formats to `7z`/`zip`/`tar.zst`.
2. **Large-archive & HiDPI UI polish**: stress-test tree/table/marquee performance at 100k+ entries and audit modal bounds/wrapping across locales and HiDPI scales.
3. **Release signing & package distribution** (when requested): enable macOS Developer ID signing/notarization and Windows Authenticode signing in [`.github/workflows/release.yml`](../.github/workflows/release.yml), plus APT/RPM/AUR/Flatpak repository publishing.

---

## 5. Constraints & Verification Commands

### Standing Constraints
- Do **not** spawn subagents unless explicitly requested again.
- Do **not** enable code signing.
- Keep user-facing docs ([`README.md`](../README.md)) free of technical-stack jargon; keep implementation details in `docs/`.
- Keep repository `.go`/`.md`/`.yml`/`.yaml` files free of CJK characters (enforced by [`hygiene_test.go`](../hygiene_test.go)).
- Keep `AppVersion` in [`pkg/updater/updater.go`](../pkg/updater/updater.go#L20) identical to `version` in [`mygo.json`](../mygo.json#L5) on every release.

### Standard Verification Commands
```bash
gofmt -l .
CGO_ENABLED=0 GOEXPERIMENT=simd go vet ./...
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 GOEXPERIMENT=simd go test -count=1 -timeout 300s ./...
CGO_ENABLED=0 go test -tags purego -count=1 ./pkg/vfs ./pkg/format/... ./internal/...
CGO_ENABLED=1 GOEXPERIMENT=simd go test -race -count=1 ./pkg/vfs ./internal/engine ./internal/cli ./internal/ui
go run ./cmd/packvector bench -mb 4 -category all -json
```
