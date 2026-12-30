# PackVector User Manual

PackVector is a self-contained cross-platform archive manager for Windows, macOS, and Linux. It lets you browse, preview, search, create, encrypt, convert, audit, repair, and safely extract archives and disk images without installing extra tools or add-ons.

## Table of Contents

1. [Getting Started & Workspace](#1-getting-started--workspace)
2. [Browsing, Previewing & Grid View](#2-browsing-previewing--grid-view)
3. [Creating Archives & Self-Extracting Packages](#3-creating-archives--self-extracting-packages)
4. [Encrypting & Converting Archives](#4-encrypting--converting-archives)
5. [Drag-and-Drop Workflows](#5-drag-and-drop-workflows)
6. [Searching Inside Archives & Properties](#6-searching-inside-archives--properties)
7. [Structure & Space Analytics](#7-structure--space-analytics)
8. [Security Audit & Custom Rules](#8-security-audit--custom-rules)
9. [Recovery Records & Damaged Archive Salvage](#9-recovery-records--damaged-archive-salvage)
10. [Benchmark, Settings & Updates](#10-benchmark-settings--updates)
11. [Keyboard Shortcuts & Command-Line Reference](#11-keyboard-shortcuts--command-line-reference)

---

## 1. Getting Started & Workspace

Launch PackVector from your application menu, double-click an associated archive, or run `packvector` from a terminal. When no archive is open, the welcome workspace gives you immediate access to open an existing archive, create a new one, or drag and drop files directly onto the window.

![PackVector Welcome Workspace](./screenshots/01_home_empty.png)

### Main Layout

- **Top Toolbar**: Quick buttons for **Open**, **Extract Here**, **Extract To**, **Create**, and the **More Tools** (`...`) menu (Convert, Compare, Protect & Repair, Salvage, Properties, Benchmark, About).
- **Address Bar & Filter**: Navigate folder history (`Back`, `Forward`, `Up`), see the active archive path and security status badge, or filter the current directory in real time.
- **Left Navigation Rail**: Switch between **Browser**, **Structure & Space Analytics**, **Security Audit**, and **Settings**.
- **Workspace Tabs**: Open multiple archives side by side in tabs, or toggle **Dual Pane** mode to compare two archives or copy entries between them.

---

## 2. Browsing, Previewing & Grid View

Open any supported archive, multi-volume set (`.001`, `.z01`, `.part1.rar`), package (`.deb`, `.rpm`, `.msi`), or disk image (`.iso`, `.ext4`, `.qcow2`, `.vhdx`, `.dmg`) to inspect its contents without extracting to disk first.

### List View & Live Preview

In **List** mode, the left tree shows the folder hierarchy, the center table lists file sizes, compressed sizes, ratios, formats, permissions, CRC-32 checksums, and modification times, and the right pane previews the selected file in place.

![Archive Browser List View and Preview](./screenshots/02_browser_list_preview.png)

- **Instant Previews**: View syntax-highlighted source code, rendered Markdown, structured JSON trees, images, or raw hex dumps directly inside the preview pane.
- **In-Place Editing**: For writable archive formats, edit text or hex entries, add files, delete items, or batch-rename entries without manually extracting and repacking.
- **Nested Archives**: Double-click an archive stored inside another archive to open and inspect it seamlessly.

### Grid View

Click the **Grid / List** toggle above the file list to switch to **Grid** mode for visual browsing with large folder and file tiles.

![Archive Browser Grid View](./screenshots/03_browser_grid.png)

- **Single-click** any card to select it, or use the top-left checkbox on each card for multi-selection.
- **Double-click** a folder card to open that folder, or double-click a file card to open its preview.
- Click the view toggle again at any time to switch back to the detailed table view.

---

## 3. Creating Archives & Self-Extracting Packages

Click **+ New** in the top toolbar (or press `Ctrl+N`) to open the **Create Archive** dialog.

![Create Archive Modal](./screenshots/04_modal_create_archive.png)

### Step-by-Step

1. **Add Items**: Drag and drop files or folders into the drop area, or click **Add Files...** / **Add Folder...**.
2. **Choose Format**: Pick a common format card (`.tar.zst`, `.zip`, `.zip (Zstd)`, `.7z`, `.tar.xz`, `.tar.gz`, `.tar.bz2`) or expand additional archive, package, and filesystem image formats (`.deb`, `.rpm`, `.xar`, `.lzh`, `.arj`, `.cab`, `.wim`, `.cfb`, `.tar.Z`, `.tar.lz`, `.iso`, `.udf`, `.squashfs`, `.erofs`, `.ext4`, `.fat`, `.exfat`, `.hfs`, `.ntfs`).
3. **Compression Level & Split Size**: Choose a preset from **Store (No Compression)** to **Smallest Size**, and optionally split large backups into fixed-size volumes (`100M`, `700M`, `2G`, `4092M`, `4480M`, or custom MB).
4. **Archive Options**:
   - **Pack each item into a separate archive** for batch archiving.
   - **Flatten paths** to store files without nested directory folders.
   - **Follow symlinks** to archive the target file contents.
   - **Verify integrity after packing** and optionally **Delete source files after verification**.
   - **Generate .pvrec recovery record** to protect the archive against future storage corruption.
5. **Exclusion Rules**: Filter out unwanted build artifacts or temporary files (for example `*.tmp, .git, node_modules`).

### Encryption & Self-Extracting (SFX) Options

When you select `.zip` or `.7z`, encryption and self-extracting options appear automatically.

![Create Archive 7z Encryption and SFX Options](./screenshots/05_modal_create_archive_7z.png)

- **Password Protection**: Enter and confirm a password to enable strong AES-256 encryption. For `.7z`, you can also enable **Encrypt file names** so the file list stays hidden until unlocked.
- **Self-Extracting Archive (SFX)**: Turn on **Create Self-Extracting (SFX)** to package the archive as a runnable installer for Windows, macOS, or Linux recipients who do not have an archive tool installed.

---

## 4. Encrypting & Converting Archives

Open **More Tools (`...`) -> Encrypt / Convert Archive** to re-pack an open archive into another format, add or change encryption, split into volumes, or attach a `.pvrec` recovery record in one step.

![Encrypt and Convert Archive Modal](./screenshots/06_modal_encrypt_convert.png)

- Convert read-only formats (such as `.rar`) into editable, high-compression formats like `.tar.zst`, `.zip`, or `.7z`.
- Apply a new password, switch compression levels, or generate a self-extracting archive without leaving the current workspace.

---

## 5. Drag-and-Drop Workflows

When you drag files or folders onto an open archive window, PackVector asks how you want to handle them so you never accidentally overwrite or scatter files.

![Drag and Drop Action Choice Modal](./screenshots/14_modal_drop_choice.png)

- **Add to Current Archive**: Insert the dropped files into the active directory of the open writable archive.
- **Create New Archive**: Open the Create Archive dialog pre-loaded with the dropped items.
- **Open as Archive**: If you dropped an archive file, open it in a new workspace tab.

For one-step unpacking without opening the full desktop window, launch the floating Quick-Extract capsule with `packvector --hud <archive>`.

---

## 6. Searching Inside Archives & Properties

### Recursive Search & Content Grep

Click the **Search** icon in the top bar (or press `Ctrl+F`) to search across every folder in the active archive.

![Recursive Archive Search Modal](./screenshots/15_modal_search.png)

- **Filename Search**: Quickly locate files by name or pattern across deeply nested directories.
- **Search Contents**: Enable the content toggle to scan inside compressed text files without extracting the archive.
- **Case Sensitive**: Toggle exact letter-case matching when searching code or identifiers.
- Click any result row to jump straight to that file in the browser.

### Archive Properties & Comments

Open **More Tools (`...`) -> Archive Properties** to inspect archive format details, entry counts, total uncompressed vs. compressed size, compression ratio, cryptographic checksums, and embedded archive comments.

![Archive Properties Modal](./screenshots/13_modal_archive_info.png)

---

## 7. Structure & Space Analytics

Select **Structure** in the left navigation rail to see where archive space is spent.

![Structure and Space Analytics View](./screenshots/07_view_structure.png)

- **Size Breakdown**: Identify the largest folders and file categories at a glance.
- **Duplicate Finder**: Detect identical files stored multiple times inside an archive so you can reclaim wasted space.
- **OS Clutter Cleanup**: Spot hidden system files such as `.DS_Store` and `Thumbs.db`.

---

## 8. Security Audit & Custom Rules

Select **Security Audit** in the left navigation rail (or click the security badge in the address bar) to review potential risks before extracting an unfamiliar archive.

![Security Audit View](./screenshots/08_view_security_audit.png)

- **Pre-Extraction Screening**: Flags unsafe path traversal entries, suspicious executables, unexpected symlinks, and unusually high compression ratios.
- **Smart Folder Protection**: Prevents archives with many top-level files from scattering directly into your destination folder.
- **Custom Rules**: Load and run your own security rules (compatible with Sigma and Nuclei rule sets) alongside PackVector's built-in checks.

---

## 9. Recovery Records & Damaged Archive Salvage

### Protect & Repair (`.pvrec`)

Open **More Tools (`...`) -> Recovery Record** to create or verify `.pvrec` protection files for important backups.

![Recovery Record Protect and Repair Modal](./screenshots/12_modal_recovery.png)

- **Generate Recovery Record**: Store a compact redundancy file next to your archive (adjustable redundancy percentage).
- **Verify & Repair**: Check an archive against its `.pvrec` record and reconstruct damaged or truncated bytes if storage media or a transfer introduces errors.

### Salvage Damaged Archives

If you have a broken or incomplete ZIP archive without a recovery record, open **More Tools (`...`) -> Salvage Damaged Archive**.

![Damaged Archive Salvage Modal](./screenshots/11_modal_salvage.png)

- Scans the damaged file directly for intact local entries even when the central directory is missing or corrupted.
- Lists every recoverable file and lets you extract clean entries to a safe output folder.

---

## 10. Benchmark, Settings & Updates

### Performance Benchmark

Open **More Tools (`...`) -> Benchmark** to measure compression and decompression throughput on your machine across built-in formats.

![Performance Benchmark Modal](./screenshots/10_modal_benchmark.png)

- Compare real-world speed (MB/s), compression ratio, and elapsed time for each format before choosing a default for large backups.

### Settings & Preferences

Select **Settings** in the left navigation rail to customize PackVector.

![Settings and Preferences View](./screenshots/09_view_settings.png)

- **Appearance & Language**: Switch between Dark and Light themes and choose **English**, **Simplified Chinese**, **Traditional Chinese**, or **Japanese**.
- **Extraction Defaults**: Configure Smart Folder behavior, overwrite policy, and default compression format/level.
- **System Integration**: Install or remove file manager right-click menu entries and manage saved archive passwords.

### About & Updates

Open **More Tools (`...`) -> About** to check your installed version, view license details, and check for verified updates.

![About and Updates Modal](./screenshots/16_modal_about.png)

- Click **Check for Updates** to download verified release packages and upgrade in place.

---

## 11. Keyboard Shortcuts & Command-Line Reference

### Common Desktop Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+O` | Open an archive |
| `Ctrl+N` | Create a new archive |
| `Ctrl+F` | Open recursive archive search |
| `Ctrl+D` | Compare two archives (Dual Pane / Diff) |
| `Backspace` / `Alt+Up` | Go to parent folder |
| `Alt+Left` / `Alt+Right` | Navigate folder history Back / Forward |
| `F5` | Refresh current archive view |
| `Esc` | Close active dialog or search overlay |

### Command-Line Quick Reference

PackVector includes a full command-line interface in the same executable:

```bash
# Inspect and search archives
packvector ls release.tar.zst
packvector search "*.json" release.tar.zst
packvector grep "version" release.tar.zst
packvector info -sha256 release.tar.zst
packvector test release.tar.zst
packvector audit -deep package.zip
packvector diff v1.tar.zst v2.tar.zst
packvector dedup release.tar.zst

# Extract, create, and convert
packvector extract -o ./output archive.zip
packvector pack -o backup.tar.zst -x "*.tmp" ./my-folder
packvector convert -o secure.7z -out-p "secret" backup.tar.zst

# Protect, repair, and verify checksums
packvector protect -r 10 backup.tar.zst
packvector repair backup.tar.zst
packvector checksum -alg sha256 backup.tar.zst > SHA256SUMS.txt
packvector checksum -verify SHA256SUMS.txt backup.tar.zst

# Utilities
packvector bench -mb 16
packvector integrate install
packvector update
```
