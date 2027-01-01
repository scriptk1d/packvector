<div align="center">

<img src="./assets/icon.png" alt="PackVector logo" width="96" height="96" />

# PackVector

**高速、独立跨平台归档管理器 — 在单个独立应用中完成浏览、预览、搜索、加密、修复与安全解压**

[![CI](https://github.com/scriptk1d/packvector/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/packvector/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/packvector?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/packvector/releases)
[![License](https://img.shields.io/badge/License-MIT%20%26%20MITNC--1.0-red)](./LICENSE)

[English](./README.md) · **简体中文**

[核心能力](#核心能力) · [支持格式](#支持格式) · [性能基准对比](#性能基准对比) · [快速开始](#快速开始) · [用户手册](./docs/USER_MANUAL.md) · [命令行用法](#命令行用法) · [开发文档](./docs/ARCHITECTURE.md) · [发布版本](https://github.com/scriptk1d/packvector/releases)

</div>

---

**PackVector** 在单个自包含应用中为 **Windows**、**macOS** 和 **Linux** 提供完整的桌面归档管理器与命令行工具集，**无需额外安装任何外部工具或运行时插件**：

1. **桌面归档工作台**：无需提前解压即可直接浏览超大型归档、分卷集合、磁盘镜像以及嵌套归档；原地预览语法高亮代码、Markdown、结构化 JSON、图片或十六进制视图；跨条目搜索文件名或压缩包内文本；并排对比两个归档的差异、查找重复文件，并安全管理归档密码。
2. **安全防护、修复与快捷解压**：使用紧凑的 `.pvrec` 恢复记录保护重要归档免受磁盘位翻转或下载损坏，支持从受损 ZIP 归档中抢救可读文件；解压前通过内置或自定义安全规则筛查可疑文件；也可直接将压缩包拖放到无边框快捷解压悬浮胶囊中即时解包。

---

## 核心能力

| 使用场景 | 亮点功能 |
| :--- | :--- |
| **免解压浏览与原地预览** | 直接打开单卷、多卷分卷（`.001/.002/...`、`.z01/.zip`、`.part1.rar`）、自解压包与嵌套归档；原地预览代码、Markdown、JSON、图片和十六进制字节；直接在可写归档内编辑文本/十六进制条目或批量重命名，无需手动反复解包重压 |
| **创建、加密、分卷与转换** | 创建 `.zip`、`.7z`、`.tar.zst`、`.tar.gz`、`.tar.xz`、`.tar.lz`、`.tar.lz4`、`.tar.bz2` 与自解压包（`.zip` / `.7z`）；支持强 AES-256 加密、加密文件头与 `.pvrec` 恢复记录；支持按固定卷大小切分大型备份，以及一键格式转换 |
| **搜索、对比与空间清理** | 按路径筛选（`Ctrl+F`）或直接搜索压缩包内文本内容；可视化对比两个版本归档的新增、删除与变更（`Ctrl+D`）；快速定位占用空间的重复文件，并自动清理 `.DS_Store`、`Thumbs.db` 等系统杂项 |
| **受损归档保护与修复** | 生成 `.pvrec` 恢复记录校验归档健康度，按字节无损修复损坏或截断的归档；即使 ZIP 目录头损坏也能抢救可恢复文件 |
| **安全解压与威胁筛查** | 智能目录提取避免文件散落；自动拦截伪装可执行文件与不安全路径；跨平台保留下载来源标记；支持内置及自定义安全规则（兼容 Sigma 与 Nuclei 规则） |
| **桌面交互体验与更新** | 工业方角桌面界面，内置**英文**、**简体中文**、**繁体中文**和**日文**四语界面；支持分栏视图、深浅主题、鼠标前进/后退导航、文件管理器右键菜单集成、内置性能测速与应用内安全更新（`.deb`、`.rpm`、`/opt`、Windows 安装包、macOS `.app`） |

---

## 支持格式

| 类别 | 格式 | 打开 / 预览 / 解压 | 创建 / 编辑 / 转换 |
| :--- | :--- | :--- | :--- |
| **通用归档** | `ZIP` / `ZIP64`（`.zip`、`.jar`、`.whl`、`.apk`、`.ipa`、`.xpi`、`.nupkg`）、`LZH`（`.lzh`、`.lha`）、`ARJ`（`.arj`） | 支持（含加密、分卷与受损 ZIP 抢救） | 支持（创建、转换、分卷与编辑；ZIP 支持 AES-256 / ZipCrypto 与自解压） |
| **Unix 归档** | `.tar`、`.tar.zst`、`.tar.gz`、`.tar.xz`、`.tar.lz`、`.tar.lz4`、`.tar.bz2`、`.tar.br`、`.tar.s2`、`.tar.lzma`、`.tar.Z` | 支持（含符号链接、硬链接与权限） | 支持全编解码创建、转换、分卷与编辑 |
| **高压缩比与企业格式** | `7-Zip`（`.7z`、`.7z.001`、自解压）、`CAB`（`.cab`）、`WIM`（`.wim`）、`RAR4` / `RAR5`（`.rar`、`.part1.rar`） | 支持（含加密文件头与多卷分卷） | `7z`（含自解压与快速块级编辑）、`CAB`、`WIM` 支持创建/转换/编辑；`RAR` 只读（可一键转换为可写格式） |
| **软件包与容器** | `.deb` / `.ipk`、`.rpm`、`.xar` / `.pkg`、`.cpio`（含 `.cpio.lz`）、`.ar`、`.cfb` / `.ole` / `.msi` | 浏览、检查并解压内容 | `.deb`、`.rpm`、`.xar`、`.cpio`、`.ar` 与 `.cfb` 支持创建、转换与编辑 |
| **磁盘与文件系统镜像** | `.iso`、`.udf`、`.squashfs`/`.sqfs`/`.snap`、`.erofs`、`.ext4`/`.ext3`/`.ext2`、`.fat`/`.vfat`、`.exfat`、`.hfs`/`.hfsx`、`.ntfs`；封装格式 `.vhd`、`.vhdx`、`.qcow2`、`.vmdk`、`.dmg`、`.simg`、`.AppImage` | 直接浏览、预览、扫描与解压文件 | 独立 `.iso`、`.udf`、`.squashfs`、`.erofs`、`.ext4`、`.fat`、`.exfat`、`.hfs` 与 `.ntfs` 支持创建/转换/编辑；封装磁盘/应用容器为只读 |
| **游戏与资源归档** | Bethesda `.bsa`（v104/v105）、EA `.big`（BIGF/BIG4）、Valve `.vpk`、Quake `.pak`、WAD `.wad`、Godot `.pck`、Electron `.asar`、Mozilla `.mar`、Web `.warc`、RomFS `.romfs` | 支持直接浏览与提取 | `.bsa`、`.big`、`.vpk`、`.pak`、`.wad`、`.pck`、`.asar`、`.mar`、`.warc`、`.romfs` 支持创建与转换 |
| **单文件压缩流** | `.zst`、`.gz`、`.xz`、`.lz`、`.lzma`、`.lz4`、`.bz2`、`.br`、`.s2` / `.sz`、`.Z` | 直接检视与解压 | 支持全部编解码（含 `.lz` 与 `.Z`） |

---

## 性能基准对比

在 **Linux 6.12（`Intel Xeon 6985P-C`，2 vCPUs）** 环境下进行的端到端命令行实测，将 **PackVector v0.10.1**（单个独立二进制，零外部依赖）与 **KDE Ark 22.12.3**（`ark -b` 批处理模式）以及系统原生命令行工具（**Info-ZIP `zip 3.0` / `unzip 6.0`**、**GNU `tar 1.34` + `zstd 1.5.4 -T0`**、**GNU `tar 1.34` + `gzip 1.12`**、**7-Zip `26.02`**）同场对比。

**测试语料**：
- **256 MiB 真实混合语料**：96 MiB 变化字段 JSON 日志 + 96 MiB 变化源码 + 64 MiB 二进制数据。
- **64 MiB 混合语料（`7z`）**：48 MiB 变化 JSON 日志 + 16 MiB 二进制数据。
- **10,000 小文件（`40 MiB`）**：分布在 100 个目录下的 10,000 × 4 KiB 文件。
- **公平解压规则**：所有工具均解压**同一个由原生 CLI 工具生成的归档**，每轮逐一校验解压后的文件总数与总字节数完全一致（取多次运行中位数）。

| 测试场景 | PackVector v0.10.1 | KDE Ark 22.12.3 | 原生 CLI 工具 | 相对 Ark | 相对 CLI |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **ZIP 256 MiB — 打包** | **947 ms**（`270.3 MB/s`，99.4 MB） | 8,722 ms（`29.4 MB/s`，98.7 MB） | 4,075 ms（`62.8 MB/s`，99.5 MB）· `zip` | **9.21x** | **4.30x** |
| **ZIP 256 MiB — 解压** | **1,008 ms**（`254.1 MB/s`） | 1,000 ms（`256.0 MB/s`） | 1,508 ms（`169.7 MB/s`）· `unzip` | 0.99x | **1.50x** |
| **TAR.ZST 256 MiB — 打包** | **683 ms**（`375.1 MB/s`，98.9 MB） | 2,399 ms（`106.7 MB/s`，99.0 MB） | 660 ms（`388.2 MB/s`，98.6 MB）· `tar+zstd` | **3.51x** | 0.97x |
| **TAR.ZST 256 MiB — 解压** | **1,765 ms**（`145.0 MB/s`） | 1,792 ms（`142.8 MB/s`） | 1,492 ms（`171.6 MB/s`）· `tar+zstd` | **1.02x** | 0.85x |
| **TAR.GZ 256 MiB — 打包** | **748 ms**（`342.1 MB/s`，99.4 MB） | 3,538 ms（`72.4 MB/s`，99.5 MB） | 4,462 ms（`57.4 MB/s`，99.5 MB）· `tar+gzip` | **4.73x** | **5.96x** |
| **TAR.GZ 256 MiB — 解压** | **559 ms**（`457.7 MB/s`） | 1,037 ms（`246.8 MB/s`） | 2,095 ms（`122.2 MB/s`）· `tar+gzip` | **1.85x** | **3.75x** |
| **7z 64 MiB — 打包**\* | **491 ms**（`130.4 MB/s`，27.5 MB） | 37,946 ms（`1.7 MB/s`，15.4 MB） | 43,899 ms（`1.5 MB/s`，15.4 MB）· `7z` | **77.31x** | **89.44x** |
| **7z 64 MiB — 解压** | **556 ms**（`115.2 MB/s`） | 623 ms（`102.7 MB/s`） | 480 ms（`133.3 MB/s`）· `7z` | **1.12x** | 0.86x |
| **ZIP 10,000 小文件 — 打包** | **353 ms**（`113.4 MB/s`，1.80 MB） | 900 ms（`44.4 MB/s`，1.80 MB） | 334 ms（`119.9 MB/s`，2.30 MB）· `zip` | **2.55x** | 0.95x |
| **ZIP 10,000 小文件 — 解压** | **488 ms**（`81.9 MB/s`） | 878 ms（`45.5 MB/s`） | 453 ms（`88.3 MB/s`）· `unzip` | **1.80x** | 0.93x |
| **TAR.ZST 10,000 小文件 — 打包** | **377 ms**（`106.1 MB/s`，0.29 MB） | 477 ms（`83.9 MB/s`，0.19 MB） | 112 ms（`356.4 MB/s`，0.19 MB）· `tar+zstd` | **1.26x** | 0.30x |
| **TAR.ZST 10,000 小文件 — 解压** | **639 ms**（`62.6 MB/s`） | 847 ms（`47.2 MB/s`） | 297 ms（`134.8 MB/s`）· `tar+zstd` | **1.33x** | 0.46x |
| **冷启动延迟（`version`）** | **9.0 ms**（21.6 MB 峰值内存） | 27.7 ms（22.8 MB 峰值内存） | — | **3.1x** | — |

\* *默认预设说明：7-Zip `26.02` 与 Ark 默认采用高压缩比固实 LZMA2（输出 15.4 MB，耗时约 38–44 秒），而 PackVector 默认均衡 `.7z` 预设优先兼顾交互速度（输出 27.5 MB，耗时 0.49 秒）；解压同一个由 7-Zip `26.02` 生成的 LZMA2 `.7z` 归档时，PackVector 达到 115.2 MB/s（比 Ark 快 1.12x，达到 7-Zip `26.02` 的 86%）。在 10,000 小文件 `.tar.zst` 场景下，原生 `tar+zstd` 直接流式读写，不执行逐条目路径安全审计与目录沙箱隔离。*

更多编解码吞吐、压缩率与修复性能数据，请查看 **[性能基准报告](./docs/BENCHMARKS.md)**。

---

## 快速开始

### 1. 下载与安装

从 **[GitHub Releases](https://github.com/scriptk1d/packvector/releases)** 下载对应平台的安装包：

- **Windows**：运行 `packvector-v*-windows-amd64-setup.exe`（或 `arm64-setup.exe`），或解压 `*-windows-*-portable.zip` 便携版。
- **macOS**：打开 `.dmg` 镜像或 `.app.zip`，将 **PackVector.app** 拖入 **Applications**。
- **Linux**：安装 `.deb`（Debian/Ubuntu）或 `.rpm`（Fedora/RHEL）包，或解压 `.tar.gz` 压缩包。
- **应用内更新**：在桌面端点击 **帮助 -> 检查更新**（或运行 `packvector update -apply`）自动校验并升级。

### 2. 启动桌面端、快捷解压与右键菜单

```bash
# 启动桌面归档管理器（可直接传入归档文件立即打开）
packvector
packvector release.tar.zst

# 启动无边框快捷解压悬浮胶囊
packvector --hud release.tar.zst

# 将 PackVector 注册到系统文件管理器右键菜单
packvector integrate install
```

### 命令行用法

```bash
# 无需解压即可列举、搜索与校验归档
packvector ls -i "*.go" -json release.tar.zst
packvector search "*.toml" release.tar.zst
packvector grep "token" release.tar.zst
packvector info -sha256 release.tar.zst
packvector test release.tar.zst
packvector audit -deep suspicious.msi
packvector diff release-v1.tar.zst release-v2.tar.zst
packvector dedup release.tar.zst

# 解压、打包与格式转换
packvector extract -o ./out -i "*.md" -keep-broken archive.zip
packvector pack -o backup.tar.zst -x "*.tmp" ./project
packvector convert -o release-encrypted.zip -out-p "secret" release.tar.zst

# 恢复记录保护与校验和验证
packvector protect -r 10 important.tar.zst
packvector repair important.tar.zst
packvector checksum -alg sha256 release.tar.zst > SHA256SUMS.txt
packvector checksum -verify SHA256SUMS.txt release.tar.zst

# 内置测速与检查更新
packvector bench -mb 16
packvector update
```

---

## 文档导航

- **[用户手册](./docs/USER_MANUAL.md)** — 桌面浏览、加密归档、搜索、安全审计、恢复记录与快捷键指南。
- **[架构与开发指南](./docs/ARCHITECTURE.md)** — 内部架构设计、安全模型、源码构建与测试规范。
- **[性能基准报告](./docs/BENCHMARKS.md)** — 编解码、容器、文件系统镜像与增量编辑的详细吞吐数据。
- **[GitHub Releases](https://github.com/scriptk1d/packvector/releases)** — 预编译安装包、校验和与版本说明。

---

## 许可证与版权

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d)).

本项目采用 **`MIT AND LicenseRef-MITNC-1.0`** 双重许可（详见 [`LICENSE`](./LICENSE)）。
