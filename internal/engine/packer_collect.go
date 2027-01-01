// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func normalizePackFormatAndCodec(outputPath, explicitFormat string, opts vfs.WriteOptions) (string, vfs.WriteOptions) {
	out := opts
	out.Password = append([]byte(nil), opts.Password...)
	lower := strings.ToLower(outputPath)

	inferTable := []struct {
		suffix   string
		formatID string
		codecID  string
	}{
		{".tar.zst", "tar", "zstd"},
		{".tzst", "tar", "zstd"},
		{".tar.gz", "tar", "gzip"},
		{".tgz", "tar", "gzip"},
		{".tar.xz", "tar", "xz"},
		{".txz", "tar", "xz"},
		{".tar.bz2", "tar", "bzip2"},
		{".tbz2", "tar", "bzip2"},
		{".tar.lz4", "tar", "lz4"},
		{".tar.lzo", "tar", "lzo"},
		{".tzo", "tar", "lzo"},
		{".tar.br", "tar", "brotli"},
		{".tar.s2", "tar", "s2"},
		{".tar.lzma", "tar", "lzma"},
		{".tar.lz", "tar", "lzip"},
		{".tlz", "tar", "lzma"},
		{".tar.z", "tar", "compress"},
		{".taz", "tar", "compress"},
		{".tar", "tar", ""},
		{".cpio.zst", "cpio", "zstd"},
		{".cpio.gz", "cpio", "gzip"},
		{".cpio.xz", "cpio", "xz"},
		{".cpio.bz2", "cpio", "bzip2"},
		{".cpio.lz4", "cpio", "lz4"},
		{".cpio.br", "cpio", "brotli"},
		{".cpio.lzma", "cpio", "lzma"},
		{".cpio.lz", "cpio", "lzip"},
		{".cpio.s2", "cpio", "s2"},
		{".cpio.z", "cpio", "compress"},
		{".cpio", "cpio", ""},
		{".7z.sh", "7z", out.CodecID},
		{".7z.exe", "7z", out.CodecID},
		{".7z.sfx", "7z", out.CodecID},
		{".7z.run", "7z", out.CodecID},
		{".zip.sh", "zip", out.CodecID},
		{".zip.exe", "zip", out.CodecID},
		{".zip.sfx", "zip", out.CodecID},
		{".zip", "zip", out.CodecID},
		{".7z", "7z", out.CodecID},
		{".wim", "wim", out.CodecID},
		{".iso", "iso", ""},
		{".udf", "udf", ""},
		{".cab", "cab", out.CodecID},
		{".sfx", "zip", out.CodecID},
		{".ar", "ar", ""},
		{".asar", "asar", ""},
		{".big", "big", ""},
		{".bsa", "bsa", ""},
		{".mar", "mar", ""},
		{".pck", "pck", ""},
		{".vpk", "vpk", ""},
		{".pak", "pak", ""},
		{".wad", "wad", ""},
		{".warc", "warc", ""},
		{".xar", "xar", out.CodecID},
		{".deb", "deb", out.CodecID},
		{".ipk", "deb", out.CodecID},
		{".lzh", "lzh", out.CodecID},
		{".lha", "lzh", out.CodecID},
		{".pma", "lzh", out.CodecID},
		{".arj", "arj", out.CodecID},
		{".cfb", "cfb", ""},
		{".ole", "cfb", ""},
		{".msi", "cfb", ""},
		{".squashfs", "squashfs", out.CodecID},
		{".sqfs", "squashfs", out.CodecID},
		{".sfs", "squashfs", out.CodecID},
		{".snap", "squashfs", out.CodecID},
		{".erofs", "erofs", ""},
		{".cramfs", "cramfs", ""},
		{".romfs", "romfs", ""},
		{".ext4", "ext4", ""},
		{".ext3", "ext4", ""},
		{".ext2", "ext4", ""},
		{".fat", "fat", ""},
		{".vfat", "fat", ""},
		{".ima", "fat", ""},
		{".exfat", "exfat", ""},
		{".hfsplus", "hfsplus", ""},
		{".hfsx", "hfsplus", ""},
		{".hfs", "hfsplus", ""},
		{".rpm", "rpm", out.CodecID},
		{".ntfs", "ntfs", ""},
	}
	if explicitFormat != "" {
		norm := strings.ToLower(strings.TrimSpace(explicitFormat))
		switch norm {
		case "sevenz", "7zip":
			return "7z", out
		case "sqfs", "sfs":
			return "squashfs", out
		case "vfat", "ima":
			return "fat", out
		case "hfs", "hfsx":
			return "hfsplus", out
		case "lha", "pma":
			return "lzh", out
		case "ole":
			return "cfb", out
		case "ipk":
			return "deb", out
		case "compress", "lzw", "z":
			if out.CodecID == "" {
				out.CodecID = "compress"
			}
			return "rawstream", out
		default:
			return norm, out
		}
	}
	for _, row := range inferTable {
		if strings.HasSuffix(lower, row.suffix) {
			if out.CodecID == "" {
				out.CodecID = row.codecID
			}
			return row.formatID, out
		}
	}
	if sc, ok := codec.DefaultRegistry.Detect(nil, outputPath, true); ok {
		if out.CodecID == "" {
			out.CodecID = sc.ID()
		}
		return "rawstream", out
	}
	return outputPath, out
}

func collectPackItems(inputs []string) ([]sourceFileItem, int64, error) {
	return collectPackItemsFiltered(inputs, "", "")
}

func collectPackItemsWithPrefix(inputs []string, archivePrefix string) ([]sourceFileItem, int64, error) {
	return collectPackItemsFiltered(inputs, "", archivePrefix)
}

func canonicalExcludePath(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if realP, rErr := filepath.EvalSymlinks(abs); rErr == nil {
		return realP
	}
	if parentReal, pErr := filepath.EvalSymlinks(filepath.Dir(abs)); pErr == nil {
		return filepath.Join(parentReal, filepath.Base(abs))
	}
	return abs
}

type collectPackOpts struct {
	excludeOutPath      string
	archivePrefix       string
	flattenPaths        bool
	dereferenceSymlinks bool
	preserveXattrs      bool
}

func collectPackItemsFiltered(inputs []string, excludeOutPath, archivePrefix string) ([]sourceFileItem, int64, error) {
	return collectPackItemsWithOpts(inputs, collectPackOpts{
		excludeOutPath: excludeOutPath,
		archivePrefix:  archivePrefix,
	})
}

func collectPackItemsWithOpts(inputs []string, opts collectPackOpts) ([]sourceFileItem, int64, error) {
	cleanPrefix := strings.Trim(strings.ReplaceAll(opts.archivePrefix, "\\", "/"), "/")
	if cleanPrefix == ".." || strings.Contains(cleanPrefix, "/..") || strings.HasPrefix(cleanPrefix, "../") {
		return nil, 0, fmt.Errorf("engine/pack: invalid archive prefix %q", opts.archivePrefix)
	}
	absExclude := canonicalExcludePath(opts.excludeOutPath)
	absExcludeBase := ""
	if absExclude != "" {
		absExcludeBase = filepath.Base(absExclude)
	}

	var (
		items      []sourceFileItem
		totalBytes int64
		seenRel    = make(map[string]bool)
		seenFlat   = make(map[string]string)
	)
	for _, rawInput := range inputs {
		cleanIn := filepath.Clean(rawInput)
		if absExclude != "" && canonicalExcludePath(cleanIn) == absExclude {
			return nil, 0, fmt.Errorf("engine/pack: output path %q cannot be included as an input", opts.excludeOutPath)
		}
		rootRel := filepath.Base(cleanIn)
		if cleanIn == "." {
			rootRel = "."
		}
		ancestors := make(map[string]bool)
		if err := walkPackInputTree(cleanIn, rootRel, nil, cleanPrefix, absExclude, absExcludeBase, opts, ancestors, seenRel, seenFlat, &items, &totalBytes); err != nil {
			return nil, 0, err
		}
	}
	return items, totalBytes, nil
}

func walkPackInputTree(
	curPath string,
	relPath string,
	dirEntry fs.DirEntry,
	cleanPrefix string,
	absExclude string,
	absExcludeBase string,
	opts collectPackOpts,
	ancestors map[string]bool,
	seenRel map[string]bool,
	seenFlat map[string]string,
	items *[]sourceFileItem,
	totalBytes *int64,
) error {
	var (
		info fs.FileInfo
		err  error
	)
	if dirEntry != nil {
		info, err = dirEntry.Info()
	} else {
		info, err = os.Lstat(curPath)
	}
	if err != nil {
		return err
	}
	isSymlink := info.Mode()&fs.ModeSymlink != 0
	if absExclude != "" && (isSymlink || info.IsDir() || filepath.Base(curPath) == absExcludeBase) {
		if canonicalExcludePath(curPath) == absExclude {
			return nil
		}
	}
	if isSymlink && opts.dereferenceSymlinks {
		resolvedInfo, sErr := os.Stat(curPath)
		if sErr != nil {
			return sErr
		}
		info = resolvedInfo
		isSymlink = false
	}

	if info.IsDir() {
		canonDir := canonicalExcludePath(curPath)
		if ancestors[canonDir] {
			return nil
		}
		ancestors[canonDir] = true
		defer delete(ancestors, canonDir)
	}

	slashRel := filepath.ToSlash(relPath)
	if slashRel != "." && slashRel != "" {
		slashRel = strings.TrimLeft(slashRel, "/")
		if slashRel == ".." || strings.HasPrefix(slashRel, "../") || strings.Contains(slashRel, "/../") {
			return fmt.Errorf("engine/pack: unsafe relative input path %q", relPath)
		}
		if opts.flattenPaths {
			if info.IsDir() {
				goto descendOnly
			}
			slashRel = path.Base(slashRel)
		}
		if cleanPrefix != "" {
			slashRel = cleanPrefix + "/" + slashRel
		}
		if opts.flattenPaths {
			if prevSrc, dup := seenFlat[slashRel]; dup && prevSrc != curPath {
				return fmt.Errorf("engine/pack: flattened filename collision for %q (%s vs %s)", slashRel, prevSrc, curPath)
			}
			seenFlat[slashRel] = curPath
		}
		if !seenRel[slashRel] {
			seenRel[slashRel] = true
			hdr := vfs.EntryHeader{
				Path:    slashRel,
				ModTime: info.ModTime(),
				Mode:    info.Mode(),
				UID:     0,
				GID:     0,
			}
			if isSymlink {
				target, lErr := os.Readlink(curPath)
				if lErr != nil {
					return lErr
				}
				hdr.LinkTarget = filepath.ToSlash(target)
				*items = append(*items, sourceFileItem{diskPath: curPath, hdr: hdr})
			} else if info.Mode().IsRegular() {
				hdr.UncompressedSize = info.Size()
				if opts.preserveXattrs {
					hdr.Xattrs = security.ReadSafeUserXattrs(curPath)
				}
				*totalBytes += info.Size()
				*items = append(*items, sourceFileItem{diskPath: curPath, hdr: hdr})
			} else if info.IsDir() {
				*items = append(*items, sourceFileItem{diskPath: curPath, hdr: hdr})
			}
		}
	}

descendOnly:
	if !info.IsDir() {
		return nil
	}
	dirEntries, rErr := os.ReadDir(curPath)
	if rErr != nil {
		return rErr
	}
	for _, de := range dirEntries {
		name := de.Name()
		childPath := curPath + string(filepath.Separator) + name
		childRel := name
		if relPath != "." && relPath != "" {
			childRel = relPath + "/" + name
		}
		if wErr := walkPackInputTree(childPath, childRel, de, cleanPrefix, absExclude, absExcludeBase, opts, ancestors, seenRel, seenFlat, items, totalBytes); wErr != nil {
			return wErr
		}
	}
	return nil
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }
