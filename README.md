# PackVector

**PackVector** is a pure-Go (`CGO_ENABLED=0`), zero-wrapper cross-platform GPU desktop and CLI archive manager built on [`github.com/scriptk1d/nothing`](https://github.com/scriptk1d/nothing) (`v0.4.1`) and [`github.com/egoist/mygo`](https://github.com/egoist/mygo).

Unlike traditional Linux graphical archivers that shell out to fragile external CLI binaries (`7z`, `unrar`, `tar`, `unzip`) or pull in heavy desktop toolkit dependencies (Qt6 / GTK4 / WebView), PackVector compiles into a **single standalone executable** across Linux, macOS, and Windows with in-process streaming codecs and kernel-confined extraction.

## Core Design Principles

1. **O(1) Pre-Indexed & Virtualized `Archive-as-VFS`**: Mounts 100k+ entry archives without random local-header disk seeks; directory trees stay **collapsed by default** and render via virtualized `ui.List` rows (`O(visible)`), with on-demand collapsible or floating code/Markdown/JSON/HexView inspection and zero temporary `/tmp` files.
2. **YAML Malware Engine & `os.OpenRoot` Sandbox**: Ships with a multi-threaded YAML threat detection engine natively compatible with **PackVector YAML**, **Sigma**, and **Nuclei `file:`** malware rules (detecting double-extension masquerading, PE/ELF headers disguised inside documents, webshells, encoded PowerShell cradles, reverse shells, and persistence targets) alongside ZipSlip/symlink/bomb pre-flight gates and `os.OpenRoot` kernel-confined extraction.
3. **Composable Square-Cornered Workbench & Zero-Path-Input UX**: Strictly square-cornered (`CornerRadius: 0`) frameless desktop geometry where every panel (`Directory Tree`, `Archive Files`, `Inspector Preview`, `Space Analytics`, `YAML Security Audit`, `Transfers`) can be freely docked, split, swapped, collapsed, floated, or popped out to independent OS windows. All file/folder workflows use native OS file choosers, whole-window drag-and-drop, and on-demand password prompts — zero manual path typing.
4. **Topology-Aware Multi-Core Throughput**:
   - **RandomAccess (`ZIP`, `AR`)**: Pooled `zstd` codecs, multi-core `WriteBatch` (`CreateRaw`) parallel ZIP packing, and offset-sorted parallel extraction/hashing workers.
   - **SolidStream (`7z`)**: Grouped by `StreamID` so independent solid dictionary blocks execute concurrently across CPU cores.
   - **Sequential (`TAR.*`, `CPIO.*`, `RAR4/RAR5`)**: Single-pass demuxing backed by multi-frame parallel `zstd` and `pgzip` stream codecs.
5. **Zero-Fork Native WinZip AE-1 / AE-2 (`AES-256`) & Legacy Charset Healer**: Native `PBKDF2-HMAC-SHA1` + `AES-256-CTR` + `HMAC-SHA1-80` ZIP encryption and zero-I/O `GB18030` / `Shift-JIS` / `Big5` / `EUC-KR` / `CP437` filename transcoding.

## Supported Formats

| Category | Formats | Read / Inspect / Extract | Create / Pack |
| :--- | :--- | :--- | :--- |
| **Universal Containers** | `ZIP` / `ZIP64` (`.zip`, `.jar`, `.whl`, `.apk`) | Deflate, Zstd (Method 93), WinZip AE-1/AE-2 (`AES-128/192/256`), legacy ZipCrypto | Deflate, Zstd (Method 93), WinZip AE-2 (`AES-256`), split volumes |
| **Unix Tarballs** | `.tar`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.lz4`, `.tar.bz2`, `.tar.br`, `.tar.s2` | USTAR / GNU / PAX headers, symlinks, hardlinks, xattrs, nanosecond `mtime` | PAX headers + all 8 pure-Go stream codecs + split volumes |
| **Solid Archives** | `7-Zip` (`.7z`, `.7z.001`, SFX), `RAR4` / `RAR5` (`.rar`) | Solid blocks, AES-256 encrypted headers, multi-volume parts | Read-only (new high-ratio archives target `.tar.zst` or `.tar.xz`) |
| **System Packages** | Debian (`.deb`, `.udeb`, `.ipk`), RPM (`.rpm`), `CPIO` (`newc`), `AR` (`.ar`, `.a`) | Unified `DEBIAN/` + rootfs and `RPM-META/package.json` + CPIO inspection | `CPIO` (`.cpio`, `.cpio.zst`, `.cpio.gz`, `.cpio.xz`) and `AR` |
| **Raw Compressed Streams** | `.zst`, `.gz`, `.xz`, `.lzma`, `.lz4`, `.bz2`, `.br`, `.s2` / `.sz` | Single-entry VFS stream inspection and extraction | All 8 pure-Go stream codecs |

## Building & Running (`CGO_ENABLED=0`)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packvector ./cmd/packvector

# Launch interactive GPU Workbench (mounts built-in sample archive when no path is given)
./packvector
./packvector release.tar.zst

# Launch frameless Quick-Extract HUD floating capsule (ideal for file-manager context menus)
./packvector --hud release.tar.zst

# Headless CLI mode (skips GPU initialization completely)
./packvector ls release.tar.zst
./packvector audit suspicious.zip
./packvector hash release.tar.zst
./packvector extract -o ./out -p "secret" encrypted.zip
./packvector pack -o backup.tar.zst ./project
./packvector desktop-entry /usr/local/bin/packvector > ~/.local/share/applications/packvector.desktop
```

## License

Dual-licensed under `MIT AND LicenseRef-MITNC-1.0` (see [`LICENSE`](./LICENSE)).
