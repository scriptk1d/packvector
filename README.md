# Void

**Void** is a pure-Go (`CGO_ENABLED=0`), zero-wrapper cross-platform GPU desktop and CLI archive manager built on [`github.com/scriptk1d/nothing`](https://github.com/scriptk1d/nothing) (`v0.4.1`) and [`github.com/egoist/mygo`](https://github.com/egoist/mygo).

Unlike traditional Linux graphical archivers that shell out to fragile external CLI binaries (`7z`, `unrar`, `tar`, `unzip`) or pull in heavy desktop toolkit dependencies (Qt6 / GTK4 / WebView), Void compiles into a **single standalone executable** across Linux, macOS, and Windows with in-process streaming codecs and kernel-confined extraction.

## Core Design Principles

1. **Inspect-First Virtual Filesystem (`Archive-as-VFS`)**: Browse 100k+ entries instantaneously, preview source code (`nothing/code`), CommonMark + GFM documents (`nothing/markdown`), JSON trees (`nothing/inspector`), or 16-byte/row binary headers (`nothing/hexview`), and double-click nested archives (e.g., `bundle.zip -> rootfs.tar.zst -> bin/void-agent`) directly in memory with **zero temporary `/tmp` files**.
2. **Deterministic Pre-Flight Security & `os.OpenRoot` Sandbox**: Every archive undergoes zero-I/O static threat scanning (ZipSlip `../` traversal, escaping symbolic/hard links, privileged `setuid`/`setgid` bits, and high expansion ratios) before extraction. Disk writes are strictly confined inside Go's `os.OpenRoot` handle with a real-time decompression bomb circuit breaker (`bombGuardReader`), deferred link materialization, bottom-up reverse-topological directory `mtime`/permission restoration, and **SmartRoot** anti-scatter folder protection.
3. **Topology-Aware Multi-Core Throughput**:
   - **RandomAccess (`ZIP`, `AR`)**: Offset-sorted dual-bucket (`>= 4 MiB` dedicated large streams + `64`-entry small-file batches) parallel worker pool.
   - **SolidStream (`7z`)**: Grouped by `StreamID` so each solid dictionary block decompresses in a single monotonic pass while independent solid blocks execute concurrently across CPU cores.
   - **Sequential (`TAR.*`, `CPIO.*`, `RAR4/RAR5`)**: Single-pass demuxing backed by multi-frame parallel `zstd` and `pgzip` stream codecs.
4. **Zero-Fork Native WinZip AE-1 / AE-2 (`AES-256`)**: Built directly over `klauspost/compress/zip` (`OpenRaw` / `CreateRaw`) and Go's standard `crypto/*` primitives (`PBKDF2-HMAC-SHA1`, little-endian `AES-256-CTR`, constant-time `HMAC-SHA1-80`), retaining full upstream Zip64 and security updates without stale `archive/zip` forks.
5. **Zero-I/O Legacy Filename Charset Healer**: Preserves raw header bytes (`RawName`) to auto-detect and live-preview `GB18030`, `Shift-JIS`, `Big5`, `EUC-KR`, `CP437`, and `UTF-8` transcoding side-by-side (`nothing/inspector.DiffViewer`) in `< 2 ms` without re-reading disk.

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
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o void ./cmd/void

# Launch interactive GPU Workbench (mounts built-in sample archive when no path is given)
./void
./void release.tar.zst

# Launch frameless Quick-Extract HUD floating capsule (ideal for file-manager context menus)
./void --hud release.tar.zst

# Headless CLI mode (skips GPU initialization completely)
./void ls release.tar.zst
./void audit suspicious.zip
./void hash release.tar.zst
./void extract -o ./out -p "secret" encrypted.zip
./void pack -o backup.tar.zst ./project
./void desktop-entry /usr/local/bin/void > ~/.local/share/applications/void.desktop
```

## License

Dual-licensed under `MIT AND LicenseRef-MITNC-1.0` (see [`LICENSE`](./LICENSE)).
