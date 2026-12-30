# PackVector Architecture and Developer Guide

This document explains how **PackVector** is structured internally, how every component works and connects, what architectural isolation rules enforce zero cross-driver coupling, and how to build, test, and benchmark the project from source.

---

## 1. System Overview & Dependency Architecture

PackVector is organized as a strict layered monorepo built in pure Go (`CGO_ENABLED=0`, Go 1.27):

- **Registration without coupling**: Individual format drivers (`pkg/format/*`) and stream codecs (`pkg/codec/*`) never import one another. `cmd/packvector/register.go` (and test harnesses) blank-imports all drivers and codecs so they self-register into `vfs.DefaultRegistry` and `codec.DefaultRegistry`.
- **Headless core isolation**: `hygiene_test.go` (`TestZeroSiblingCouplingAndHeadlessEngineIsolation`) statically parses Go imports across `pkg/*`, `internal/charset`, `internal/security`, `internal/engine`, and `internal/cli` to enforce that core archival, security, and CLI layers do not pull in desktop GUI frameworks (`mygo`, `internal/ui`, or UI widget subpackages of `nothing`). The sole intentional exception is `pkg/updater`, which reuses the shared `github.com/scriptk1d/nothing/updater` module.

```mermaid
flowchart TD
    Entry["cmd/packvector (main.go + register.go)"]

    subgraph Delivery["Delivery & Presentation Layer"]
        UI["internal/ui (Workbench GUI + HUD + Modals)"]
        CLI["internal/cli (Headless Subcommands)"]
        Platform["internal/platform (IPC + OS Context Menus + Shell Ext)"]
        Icon["internal/appicon (XDG / Window / Dock Icons)"]
        I18n["internal/i18n (en / zh-CN / zh-TW / ja Catalogs)"]
    end

    subgraph Orchestration["Engine, Security & Charset Layer"]
        Engine["internal/engine (Session + Dispatcher + Mutator + Search/Diff/Dedup)"]
        Security["internal/security (ScanEntries + YAML/Sigma/Nuclei + RootWriter + SmartRoot + MotW)"]
        Charset["internal/charset (SIMD Detection + Codepage Transcoding)"]
    end

    subgraph Core["VFS Abstraction, Recovery & Hardware Layer"]
        VFS["pkg/vfs (Registry + FormatDriver + ArchiveReader + Volume + Disk Wrappers)"]
        Formats["pkg/format/* (24 Isolated Container & FS Drivers)"]
        Codecs["pkg/codec/* (pkg/codec Registry + 12 Stream Codecs)"]
        Recovery["pkg/recovery (.pvrec / .par2 Parity & Repair)"]
        SIMD["pkg/simd (AVX-512/AVX2 Goasm + simd/archsimd + Scalar)"]
        Updater["pkg/updater (Reuses nothing/updater + SHA-256 + Elevation)"]
    end

    Entry --> CLI
    Entry --> UI
    Entry --> Icon
    Entry --> Platform
    Entry --> Formats
    Entry --> Codecs

    UI --> Engine
    UI --> Security
    UI --> Recovery
    UI --> Updater
    UI --> Platform
    UI --> I18n

    CLI --> Engine
    CLI --> Security
    CLI --> Recovery
    CLI --> Updater
    CLI --> Platform

    Engine --> VFS
    Engine --> Security
    Engine --> Charset
    Engine --> Codecs
    Engine --> SIMD

    Security --> VFS
    Security --> SIMD
    Charset --> VFS
    Charset --> SIMD
    Recovery --> SIMD
    Formats --> VFS
    Formats --> Codecs
    Codecs --> SIMD
```

---

## 2. Startup Dispatch & Runtime Modes

Every invocation enters through [`cmd/packvector/main.go`](../cmd/packvector/main.go), which cleans stale updater temporary files and selects one of three execution modes:

```mermaid
flowchart TD
    Start["cmd/packvector main()"] --> Cleanup["updater.CleanupStaleUpdateArtifacts()"]
    Cleanup --> IsCLI{"Args match cli.IsSubcommand or -h / -v?"}

    IsCLI -- "Yes" --> AttachCon["attachParentConsoleForCLI() on Windows"]
    AttachCon --> RunCLI["cli.Run(ctx, args) Headless Exit"]

    IsCLI -- "No" --> ParseFlags["Parse -hud / -pack-hud / -pack-dialog / -extract-to / -new-window"]
    ParseFlags --> HUD{"-hud or -pack-hud with targets?"}

    HUD -- "Yes" --> LaunchHUD["Frameless Quick-Extract / Quick-Pack HUD Window"]
    HUD -- "No" --> SingleInst{"!newWindow and platform.TrySendIPC() succeeds?"}

    SingleInst -- "Yes" --> ForwardExit["Forward open / extract-to / pack-dialog IPC message and exit"]
    SingleInst -- "No" --> StartIPC["Start platform.StartIPCServer() + ui.NewWorkbench()"]
    StartIPC --> Ready["mygo.App.OnReady() -> BootstrapAppIcon + Frameless Window"]
    Ready --> BgCheck["3s delayed background updater.CheckLatestWithConfig()"]
```

- **Windows GUI Subsystem with CLI Console Support**: Release Windows binaries build with `-H=windowsgui` (no flash console window when double-clicked from Explorer). When started from a terminal with CLI arguments, `attachParentConsoleForCLI()` reattaches stdout/stderr to the parent console.
- **Single-Instance IPC Handoff (`internal/platform`)**: Double-clicking additional archives in the OS file manager sends an `IPCMessage` (`open`, `extract-to`, `pack-dialog`, or `focus`) over a Unix domain socket / Windows named pipe to the active window instead of spawning duplicate heavyweight processes.

---

## 3. Component Responsibilities & Internal Interfaces

### 3.1 Stream Codecs (`pkg/codec` & `pkg/codec/*`)
- Every compression algorithm implements `codec.StreamCodec` (`ID`, `Extensions`, `MatchMagic`, `NewReader`, `NewWriter`).
- Seekable multi-block decoders such as XZ also implement `codec.RandomAccessStreamCodec` (`NewReaderAt`) to fan out block decompression across CPU cores.
- **11 Registered Codec Packages (12 Codecs, all Read/Write)**: `brotli`, `bzip2`, `deflate`, `gzip` (parallel), `lz4`, `lzip` (parallel multi-member GNU `.lz` backed by `pkg/lzmafast`), `lzw` (Unix `.Z` LZC), `pbzx`, `s2`, `xz` (`xz` / `lzma`), and `zstd`.

### 3.2 Virtual Filesystem & Storage Layering (`pkg/vfs` & `pkg/format/*`)
All 24 container and filesystem drivers compile independently under `pkg/format/*` and connect strictly through `pkg/vfs`:

- **`vfs.ProbeContext` & `vfs.FormatDriver`**: The registry reads header and trailer slices once into `ProbeContext` and calls `Probe(ctx, p)` across registered drivers, picking the highest confidence score.
- **`vfs.ArchiveReader` & `vfs.ArchiveWriter`**: Unified read and write contracts (`fs.FS`, `io.Closer`, `Caps()`, `Comment()`, `Entries()`, `OpenEntry(ctx, id)`, `ExtractBatch(ctx, targets, sink)`, `WriterCaps()`, `Create(ctx, w, opts)`). 24 drivers expose unified read support (`23` writable drivers with full create, convert, and edit: `zip`, `7z`, `tar`, `cpio`, `ar`, `cab`, `wim`, `iso`, `udf`, `xar`, `deb`, `rpm`, `lzh`, `arj`, `cfb`, `squashfs`, `erofs`, `ext4`, `fat`, `exfat`, `hfsplus`, `ntfs`, plus single-stream `rawstream`), while `rar` (as well as wrapped disk containers `.vhd`/`.vhdx`/`.qcow2`/`.vmdk`/`.dmg`/`.simg`/`.AppImage` and partitioned `.img` volumes) remains read-only for in-place mutations.
- **`vfs.DirectExtractDriver`**: Fast-path extension for sequential compressed archives (`.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.lz`, `.cpio.*`) that streams entries straight into an `EntrySink` in a single pass without buffering a full header index first (`engine.ExecuteDirectFileExtract`).
- **`vfs.BatchArchiveWriter`, `RawEntryCopier` & `SolidFolderCopier`**: Supports creating new archives/images and copy-on-write mutation (`mutator.go`, `mutator_nested.go`, `mutator_batch_rename.go`, `mutator_convert.go`, `mutator_convert_ext.go`) preserving untouched single entries via `RawEntryCopier` and entire untouched solid `.7z` blocks via `SolidFolderCopier` before appending trailing solid folders. For `.7z` archives (`pkg/format/sevenz`), `WriteOptions.Filter` supports `auto` (PE/ELF/Mach-O magic detection), `bcj` (x86/x64), `arm64`, `delta`, and `none` preprocessing chained ahead of Ultra-scale (`16–64 MiB`) LZMA2 dictionaries and optional AES-256 encryption.
- **Transparent Container & Image Unwrapping (`pkg/vfs`)**: Before invoking a filesystem or archive `FormatDriver`, `pkg/vfs` transparently unwraps:
  1. Multi-volume sets (`volume.go`: `.001/.002/...`, `.z01/.zip`, `.part1.rar`, SFX stubs).
  2. Virtual disk containers (`qcow2.go`, `vhd.go`, `vhdx.go`, `vmdk.go`, `dmg.go`, `simg.go`).
  3. Partition tables (`partition.go`, `partition_reader.go`: discovers all GPT / MBR+EBR / APM partitions—including unformatted/swap entries and UTF-16LE GPT names—and exposes them as top-level virtual directory nodes via `multiPartitionReader` backed by seekable regions for `fat`, `exfat`, `ntfs`, `ext4`, `hfsplus`, `iso`, `udf`, `squashfs`, `erofs`, or `wim`).

### 3.3 Core Engine (`internal/engine`)
- **`engine.Session` (`session.go`, `session_query.go`, `session_ops.go`, `unwrap.go`)**: Manages a stack of mounted archive layers (`layerIndex`) cleanly separated by concern:
  - **`session.go`**: Mount lifecycle, nested layer drill (`<= 64 MiB` in-memory or private `0700` spool), compressed sequential preview arena (`32 MiB`), and entry lookups.
  - **`session_query.go`**: O(1) directory tree index building (`buildLayerIndex`), virtual table row queries, space/codec breakdowns, and largest-file rankings.
  - **`session_ops.go` & `unwrap.go`**: Charset diff/re-decoding, scoped security audit dispatch, entry preview reading, batch extraction orchestration, and optional bounded BFS recursive nested-archive unwrapping (`MaxNestedDepth` cap up to 8 levels with canonical loop prevention and inherited security sandbox policies).
- **Topology-Aware Extraction Dispatcher (`dispatcher.go`, `dispatcher_direct.go`)**: Routes `ExtractBatch` based on `ReaderCaps().Topology`:
  - `TopologyRandomAccess` (e.g., ZIP, ISO, FAT/EXT4/NTFS): Groups small files (`<= 4 MiB`) and large files (`> 4 MiB`) sorted by physical offset and fans them across parallel worker goroutines.
  - `TopologySolidStream` (e.g., 7z, RAR): Partitions work by independent solid stream ID so solid blocks decompress sequentially without lock contention while separate blocks decode in parallel.
  - `TopologySequential` (e.g., `.tar.*`, `.cpio.*`): Uses a single-pass pipelined stream demuxer (`dispatcher_direct.go`) with asynchronous bounded disk write queues (`32 MiB` cap) and pooled `64 KiB` buffers.
- **Analytics, Mutation, Packing & Benchmarks (`packer.go`, `packer_collect.go`, `packer_batch.go`, `mutator.go`, `mutator_batch_rename.go`, `mutator_convert.go`, `password_book.go`, `search.go`, `diff.go`, `dedup.go`, `sfx.go`, `benchmark_suite.go`)**: Handles folder/file packing with glob include/exclude filtering, flattened path packing, loop-safe symlink dereferencing, post-pack integrity verification and guarded source cleanup (`TestAfterPack`, `DeleteSources`), separate archive generation (`ExecutePackEach`), smart incremental editing (`replace`, `update`, `freshen`, `sync` via `AddPathsWithOptions` and `SolidFolderCopier`/`RawEntryCopier` block passthrough), atomic pattern/regex/case/counter batch multi-rename (`PreviewBatchRename` / `BatchRenamePathsInActive`), encryption (`AES-256` WinZip AE-2 / ZipCrypto / 7z encrypted headers), format conversion with optional `.pvrec` generation, integrity verification, MRU password book management, multi-core content grep, in-memory archive diffing, duplicate SHA-256 grouping, self-extracting `.zip` / `.7z` stubs, and the unified 5-category benchmark suite (`benchmark_suite.go`: `codec`, `container`, `filesystem`, `security`, `simd`) shared by the engine, CLI (`packvector bench`), and GUI Benchmark modal.

### 3.4 Data Flow: Opening, Screening, and Safely Extracting an Archive

```mermaid
flowchart LR
    Input["Archive File / Split Volumes / Disk Image"] --> Layer1["vfs/volume.go (Multi-Volume + SFX Stitch)"]
    Layer1 --> Layer2["vfs/{qcow2,vhd,vhdx,vmdk,dmg,simg} + partition.go"]
    Layer2 --> Probe["vfs.DefaultRegistry.Probe()"]

    Probe -- "DirectExtractDriver Fast Path" --> Direct["Single-Pass Stream Decode"]
    Probe -- "Indexed Open" --> Reader["vfs.ArchiveReader -> engine.Session Layer Stack"]

    Reader --> StaticScan["security.ScanEntriesWithEngine() (Static Path/Link/Ratio + YAML Header Rules)"]
    Reader --> Topology{"ReaderCaps().Topology"}

    Topology -- "RandomAccess" --> WorkersRA["Offset-Sorted Parallel Workers"]
    Topology -- "SolidStream" --> WorkersSolid["Per-StreamID Sequential Workers"]
    Topology -- "Sequential" --> Pipelined["Single-Pass Demuxer + Bounded Async Write Queue"]

    Direct --> Sink
    WorkersRA --> Sink["security.RootWriter (vfs.EntrySink)"]
    WorkersSolid --> Sink
    Pipelined --> Sink

    subgraph ConfinedWrite["Confined Disk Extraction Pipeline"]
        Sink --> Smart["SmartRoot Folder Resolution + Conflict Policy"]
        Smart --> Rules["Streaming Magic-Byte Spoof Check + YAML/Sigma/Nuclei Payload Scan"]
        Rules --> OpenRoot["os.OpenRoot() Symlink/Traversal/ADS/DOS-Name Guard"]
        OpenRoot --> DiskOut["Target Files + Sparse Zero Skip + MotW + Safe user.* xattr"]
    end
```

### 3.5 Security Sandbox & Rule Engine (`internal/security`)
- **`scanner.go`, `scanner_stream.go`, `yaml_rules.go`, `yaml_rules_matcher.go` & `yaml_rules_compiler.go`**: Separates pre-flight static entry analysis (`scanner.go`), parallel streaming hash/payload auditing and extension-spoofing detection (`scanner_stream.go`), rule registry CRUD (`yaml_rules.go`), YAML/Sigma/Nuclei parsing & regex compilation (`yaml_rules_compiler.go`), and SIMD payload/entropy scanning (`yaml_rules_matcher.go`) over `builtin_rules.yaml` and user-imported rules.
- **`rootwriter.go`, `rootwriter_finalize.go` & `smartroot.go`**:
  - Enforces kernel-confined filesystem access via Go's `os.OpenRoot`, stopping pre-existing symlink escape targets, chained symlink traversal (`CVE-2025-4517` / `CVE-2025-11001` patterns), relative `..` escapes, NTFS Alternate Data Streams, DOS reserved device names, trailing-dot/space spoofing, and BiDi override filenames.
  - Detects spoofed executable headers (PE / ELF / Mach-O / script shebangs disguised with benign extensions) and decompression bombs exceeding configured ratio/total caps.
  - Isolates conflict prompt/auto-rename resolution, post-write deferred hardlink/symlink/permission finalization, and SIMD `IsAllZero` sparse hole writing into `rootwriter_finalize.go`, while propagating Mark-of-the-Web (`motw_*.go`) and safe `user.*` extended attributes (`xattr_*.go`).

### 3.6 SIMD Acceleration, Fast LZMA & Fault-Tolerant Recovery (`pkg/simd`, `pkg/lzmafast`, `pkg/recovery`)
- **`pkg/simd`**: Dispatches 512-bit AVX-512F+BW (`simd_avx512_amd64.s`) and 256-bit AVX2 (`simd_avx2_amd64.s`) Goasm kernels on AMD64 across all `!purego` builds, complemented by Go 1.27 `simd/archsimd` under `GOEXPERIMENT=simd` (AMD64 and ARM64 NEON) and bit-exact pure-Go scalar fallbacks under `-tags purego` or CPUs without vector extensions. Accelerates `MulAddGF256`, `XorBytes`, `ContainsFoldASCII`, `CountByte`, `HasZeroByte`, `IsAllZero`, `IsValidASCII`, `HasControlOrNonASCII`, `EqualPrefixLen`, `ToLowerASCII`, `ByteHistogram256`, `ShannonEntropy`, and `IndexNewlines`.
- **`pkg/lzmafast`**: Parallel LZMA / LZMA2 / XZ / PBZX / LZIP engine using pooled flat range coders, progressive literal strides, and AVX2 match-length scanning (`matchlen_amd64.s`) with scalar `CTZ64` fallback.
- **`pkg/recovery`**: Encodes and repairs sidecar `.pvrec` files (`PVREC001` header + `K` data shards + `M` parity shards using Cauchy GF(2^8) erasure coding over `64 KiB` cache-friendly stripes with full-file SHA-256 verification) as well as `.par2` verification/repair. Damaged ZIP containers missing an End-of-Central-Directory record fall back to `PK\x03\x04` local header salvage inside `pkg/format/zip`.

### 3.7 Cross-Platform Self-Updater (`pkg/updater`)
`pkg/updater` reuses `github.com/scriptk1d/nothing/updater` (`CheckLatest`, `DetectRuntimeEnvironment`, `RankCandidateAssets`, `DownloadUpdate`, `ParseConciseChangelog`, `ApplyUpdate`, `SpawnDetachedRelaunchAfterPIDExit`) and adds PackVector-specific policies:

```mermaid
sequenceDiagram
    participant UI as "UI (updater_ctrl.go) / CLI (cmd_system.go)"
    participant Upd as "pkg/updater (wraps nothing/updater)"
    participant GH as "GitHub Releases + SHA256SUMS.txt"
    participant OS as "OS / sudo / pkexec / Setup"

    UI->>Upd: CheckLatestWithConfig(channel)
    Upd->>Upd: DetectRuntimeEnvironment (DEB, RPM, AppImage, Flatpak, /opt, Win, macOS)
    Upd->>GH: Query Releases API (HTML fallback on rate limit)
    GH-->>Upd: Version + Ranked CandidateAsset[]
    Upd-->>UI: Result (NeedsAssetChoice if ambiguous Linux/portable)

    UI->>Upd: DownloadAndVerifyCandidate(res, cand)
    Upd->>GH: Stream package into 0700 temp dir + fetch SHA256SUMS.txt
    Note over Upd: Fail-closed if SHA256SUMS.txt missing or asset hash mismatches
    Upd-->>UI: Verified DownloadedUpdate

    UI->>Upd: ApplyUpdateWithOptions(dl, opts)
    alt Linux .deb / .rpm / Read-Only Dir (e.g. /opt)
        Upd->>OS: Stage world-readable pkg or binary -> sudo -S -k / sudo -n / pkexec
    else Windows Setup / MSI / Portable ZIP
        Upd->>OS: Silent (/S /D=target) or Interactive Wizard / Atomic replace
    else macOS .app.zip / .dmg or Writable Tar (.tar.gz / .tar.zst)
        Upd->>OS: ditto + clear quarantine or extract + atomic swap
    end
    OS-->>Upd: ApplyResult(RelaunchBin)
    Upd->>OS: SpawnDetachedRelaunchAfterPIDExit(pid, RelaunchBin)
```

### 3.8 Desktop Workbench, CLI, i18n & OS Integration (`internal/ui`, `internal/cli`, `internal/i18n`, `internal/platform`)
- **Desktop Workbench State Decomposition (`internal/ui/state*.go`)**: `ui.Workbench` (`state.go`) composes dedicated embedded state controllers (`BrowserState` in `state_browser.go` + `state_selection.go` for multi-select and marquee box selection, `PreviewControllerState` in `state_preview.go` + `state_preview_edit.go`, `TransferModalState` in `state_transfer.go` + `state_transfer_open.go` + `state_transfer_extract.go` + `state_mutate.go` + `state_batch_rename.go`, `AuditRuleState` in `state_audit.go`, `ToolsState` in `state_tools.go`, `PreferencesState` in `settings.go`, and `NativeDialogHooks`), preserving promoted signal access while keeping each controller domain focused.
- **Modular Single-Concern Views (`internal/ui`)**: Built with `github.com/egoist/mygo` and `github.com/scriptk1d/nothing` (`layout` split tree, `table`, `tree`, `code`, `hexview`, `markdown`, `input`, `feedback`, `palette`). View rendering is isolated by surface (`view_workbench_shell.go`, `view_browser_toolbar.go`, `view_command_palette.go`, `view_browser_menus.go`, `view_dir_tree.go`, `view_browser_table.go`, `view_structure.go`, `view_audit.go`, `view_audit_rules.go`, `view_settings.go`, `preview_pane.go`, `preview_code.go`, `preview_binary.go`, `dialogs_pack.go`, `dialogs_extract_prompts.go`, `modals_winrar.go`, `modals_info_rules.go`, `modals_batch_rename.go`, `modals_drop_choice.go`, `hud_capsule.go`, `modal_search.go`, `modal_diff.go`, `tabs_state.go`, `tabs_view.go`, `updater_ctrl.go`, `about_modal.go`). Heavy indexing, search, audit, benchmarking, and update downloads run asynchronously and post reactive snapshots onto the UI thread (`ctx.Post`).
- **Headless CLI Domain Split (`internal/cli`)**: `app.go` handles top-level command dispatch and stdin spooling, delegating cleanly to `cmd_browse.go` (`ls`, `cat`, `grep`, `info`, `diff`, `search`), `cmd_archive.go` (`extract -recursive`, `pack -filter -sfx`, `add -mode`, `rm`, `rn` single and `-find/-replace/-regex/-case/-prefix/-suffix/-dry-run/-json`, `comment`, `convert -format -filter -sfx -recovery`), `cmd_security.go` (`audit`, `hash`, `test`, `protect`, `repair`), `bench_json.go` (`bench -mb -category -full -json`), and `cmd_system.go` (`integrate`, `simd`, `update`, `completion`).
- **Localization (`internal/i18n`)**: Embeds JSON translation catalogs (`en`, `zh-CN`, `zh-TW`, `ja`), tested strictly by `internal/i18n/i18n_test.go` for complete key parity and identical `fmt` verb signatures.
- **OS Integration (`internal/platform`, `internal/appicon`)**: Registers right-click context menus (`integrate`), exports Windows 11 Sparse Package / macOS Finder extension bundles, and embeds PNG/SVG/ICO/ICNS branding assets for Linux XDG/GTK4, Windows taskbar/EXE, and macOS Dock.

---

## 4. Building & Verification Workflow (For Contributors)

### Build from Source

```bash
# Recommended: build with Go 1.27 official simd/archsimd acceleration
GOEXPERIMENT=simd CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector

# Windows GUI subsystem build (attaches parent console when run from CLI)
GOEXPERIMENT=simd CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w -H=windowsgui" -o packvector.exe ./cmd/packvector

# Default Goasm build without GOEXPERIMENT=simd
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector

# Pure-Go scalar fallback build (disables Goasm SIMD kernels)
CGO_ENABLED=0 go build -tags purego -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector
```

### Verification & Architecture Hygiene Gates

```bash
# Format, static vet, and full test suite (includes hygiene, fuzz seeds, security, UI, CLI)
gofmt -l .
CGO_ENABLED=0 GOEXPERIMENT=simd go vet ./...
CGO_ENABLED=0 GOEXPERIMENT=simd go test -count=1 ./...

# Check architecture isolation, strict layering DAG, modularity ceiling, & zero-CJK gates directly
CGO_ENABLED=0 GOEXPERIMENT=simd go test -count=1 -run 'TestZero|TestStrict' .

# Print CPU SIMD detection & run low-level GF(2^8)/pattern micro-benchmarks
./packvector simd -bench -json
./packvector version
```
