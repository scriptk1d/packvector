// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// PackEachJob configures compressing each input path into its own independent archive file.
type PackEachJob struct {
	OutputDir           string
	FormatID            string
	Extension           string
	CreateSFX           bool
	SFXTarget           string
	SFXBanner           string
	FlattenPaths        bool
	DereferenceSymlinks bool
	TestAfterPack       bool
	DeleteSources       bool
	Inputs              []string
	IncludePatterns     []string
	ExcludePatterns     []string
	WriteOpts           vfs.WriteOptions
	Comment             string
	Telemetry           *Telemetry
}

// PackEachResult aggregates all archives created by ExecutePackEach.
type PackEachResult struct {
	Results        []PackResult
	OutputFiles    []string
	TotalEntries   int
	TotalRawBytes  int64
	SourcesDeleted int
}

// ExecutePackEach compresses each path in job.Inputs into an independent archive named after the input item.
// When job.OutputDir is empty, each archive is written next to its input path.
func ExecutePackEach(ctx context.Context, job PackEachJob) (PackEachResult, error) {
	var agg PackEachResult
	if len(job.Inputs) == 0 {
		return agg, fmt.Errorf("engine/pack: at least one input path is required")
	}

	ext := strings.TrimSpace(job.Extension)
	if ext == "" {
		ext = inferPackExtension(job.FormatID, job.WriteOpts.CodecID, job.CreateSFX, job.SFXTarget)
	}
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}

	seenOut := make(map[string]bool, len(job.Inputs))
	for _, rawIn := range job.Inputs {
		if err := ctx.Err(); err != nil {
			return agg, err
		}
		cleanIn := filepath.Clean(rawIn)
		st, err := os.Stat(cleanIn)
		if err != nil {
			return agg, err
		}

		outDir := strings.TrimSpace(job.OutputDir)
		if outDir == "" {
			outDir = filepath.Dir(cleanIn)
		}

		base := filepath.Base(cleanIn)
		stem := base
		if !st.IsDir() {
			trimmed := strings.TrimSuffix(base, filepath.Ext(base))
			if trimmed != "" {
				stem = trimmed
			}
		}
		outPath := filepath.Join(outDir, stem+ext)
		if seenOut[outPath] {
			for n := 2; ; n++ {
				cand := filepath.Join(outDir, fmt.Sprintf("%s-%d%s", stem, n, ext))
				if !seenOut[cand] {
					outPath = cand
					break
				}
			}
		}
		seenOut[outPath] = true

		res, pErr := ExecutePack(ctx, PackJob{
			OutputPath:          outPath,
			FormatID:            job.FormatID,
			CreateSFX:           job.CreateSFX,
			SFXTarget:           job.SFXTarget,
			SFXBanner:           job.SFXBanner,
			FlattenPaths:        job.FlattenPaths,
			DereferenceSymlinks: job.DereferenceSymlinks,
			TestAfterPack:       job.TestAfterPack,
			DeleteSources:       job.DeleteSources,
			Inputs:              []string{cleanIn},
			IncludePatterns:     job.IncludePatterns,
			ExcludePatterns:     job.ExcludePatterns,
			WriteOpts:           job.WriteOpts,
			Comment:             job.Comment,
			Telemetry:           job.Telemetry,
		})
		if pErr != nil {
			return agg, pErr
		}
		agg.Results = append(agg.Results, res)
		agg.OutputFiles = append(agg.OutputFiles, res.OutputFiles...)
		agg.TotalEntries += res.EntriesCount
		agg.TotalRawBytes += res.RawBytes
		agg.SourcesDeleted += res.SourcesDeleted
	}
	return agg, nil
}

func inferPackExtension(formatID, codecID string, createSFX bool, sfxTarget string) string {
	if createSFX {
		switch strings.ToLower(strings.TrimSpace(sfxTarget)) {
		case "windows":
			return ".exe"
		case "posix":
			return ".sh"
		default:
			return ".sfx"
		}
	}
	fid := strings.ToLower(strings.TrimSpace(formatID))
	cid := strings.ToLower(strings.TrimSpace(codecID))
	switch fid {
	case "7z", "sevenz", "7zip":
		return ".7z"
	case "zip":
		return ".zip"
	case "tar":
		switch cid {
		case "zstd":
			return ".tar.zst"
		case "gzip":
			return ".tar.gz"
		case "xz":
			return ".tar.xz"
		case "bzip2", "bz2":
			return ".tar.bz2"
		case "lz4":
			return ".tar.lz4"
		case "lzo":
			return ".tar.lzo"
		case "brotli", "br":
			return ".tar.br"
		case "s2":
			return ".tar.s2"
		case "lzma":
			return ".tar.lzma"
		case "lzip", "lz":
			return ".tar.lz"
		case "compress", "lzw", "z":
			return ".tar.Z"
		default:
			return ".tar"
		}
	case "wim":
		return ".wim"
	case "iso":
		return ".iso"
	case "udf":
		return ".udf"
	case "cab":
		return ".cab"
	case "cpio":
		return ".cpio"
	case "ar":
		return ".ar"
	case "asar":
		return ".asar"
	case "xar":
		return ".xar"
	case "deb", "ipk":
		return ".deb"
	case "lzh", "lha", "pma":
		return ".lzh"
	case "arj":
		return ".arj"
	case "cfb", "ole":
		return ".cfb"
	case "big":
		return ".big"
	case "bsa":
		return ".bsa"
	case "mar":
		return ".mar"
	case "pck":
		return ".pck"
	case "vpk":
		return ".vpk"
	case "pak":
		return ".pak"
	case "wad":
		return ".wad"
	case "warc":
		return ".warc"
	case "squashfs", "sqfs", "sfs":
		return ".squashfs"
	case "erofs":
		return ".erofs"
	case "cramfs":
		return ".cramfs"
	case "romfs":
		return ".romfs"
	case "ext4":
		return ".ext4"
	case "fat", "vfat":
		return ".fat"
	case "exfat":
		return ".exfat"
	case "hfsplus", "hfs", "hfsx":
		return ".hfs"
	case "rpm":
		return ".rpm"
	case "ntfs":
		return ".ntfs"
	default:
		return ".tar.zst"
	}
}

func verifyPackedArchiveFile(ctx context.Context, outputPath string, pwd []byte) error {
	sess := NewSession()
	defer sess.Close()
	var pwdProv vfs.PasswordProvider
	if len(pwd) > 0 {
		secret := string(pwd)
		pwdProv = vfs.StaticPassword(secret)
	}
	if err := sess.OpenRootFile(ctx, outputPath, pwdProv); err != nil {
		return fmt.Errorf("engine/pack: verify open %s: %w", filepath.Base(outputPath), err)
	}
	rep, err := sess.TestActiveIntegrity(ctx, nil, nil)
	if err != nil {
		return fmt.Errorf("engine/pack: verify %s: %w", filepath.Base(outputPath), err)
	}
	if len(rep.FailedEntries) > 0 {
		return fmt.Errorf("engine/pack: verify %s detected %d damaged entry(s) (%s)",
			filepath.Base(outputPath), len(rep.FailedEntries), rep.FailedEntries[0])
	}
	return nil
}

func safeDeletePackedInputs(inputs []string, outputs []string) int {
	protected := make([]string, 0, len(outputs))
	for _, o := range outputs {
		if canon := canonicalExcludePath(o); canon != "" {
			protected = append(protected, canon)
		}
	}
	deleted := 0
	for _, rawIn := range inputs {
		cleanIn := filepath.Clean(rawIn)
		if cleanIn == "" || cleanIn == "." || cleanIn == ".." || cleanIn == string(filepath.Separator) {
			continue
		}
		canonIn := canonicalExcludePath(cleanIn)
		isProtected := false
		for _, p := range protected {
			if canonIn == p || strings.HasPrefix(p, canonIn+string(filepath.Separator)) {
				isProtected = true
				break
			}
		}
		if isProtected {
			continue
		}
		if err := os.RemoveAll(cleanIn); err == nil {
			deleted++
		}
	}
	return deleted
}
