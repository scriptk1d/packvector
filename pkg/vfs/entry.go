// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"io/fs"
	"path"
	"strings"
	"time"
)

// EntryID is a dense zero-based identifier (0 .. N-1) for entries within an opened archive.
type EntryID uint32

// TopologyKind classifies the physical data layout of an archive container,
// guiding the concurrency model chosen by the extraction dispatcher.
type TopologyKind uint8

const (
	// TopologyRandomAccess indicates independent entries addressable by byte offset (e.g., ZIP).
	TopologyRandomAccess TopologyKind = iota + 1

	// TopologySolidStream indicates multiple entries sharing compression dictionaries within solid blocks (e.g., 7z, RAR).
	TopologySolidStream

	// TopologySequential indicates a linear byte stream without random entry seeking (e.g., .tar.zst, .tar.gz, .cpio).
	TopologySequential
)

// IsSolid reports whether the topology uses shared solid compression blocks.
func (k TopologyKind) IsSolid() bool {
	return k == TopologySolidStream
}

// String returns a concise human-readable topology name.
func (k TopologyKind) String() string {
	switch k {
	case TopologyRandomAccess:
		return "RandomAccess"
	case TopologySolidStream:
		return "SolidStream"
	case TopologySequential:
		return "Sequential"
	default:
		return "Unknown"
	}
}

// EntryFlags packs boolean entry attributes into a compact 16-bit bitmask.
type EntryFlags uint16

const (
	EntryFlagEncrypted     EntryFlags = 1 << iota // Entry payload is encrypted
	EntryFlagHeaderCrypt                          // Archive directory header itself was encrypted
	EntryFlagSolid                                // Entry resides inside a solid stream block
	EntryFlagRawUTF8                              // Format explicitly flagged the filename as valid UTF-8
	EntryFlagHasCRC32                             // Header carries an authoritative CRC-32 checksum
	EntryFlagMultiVolume                          // Entry spans across multiple split volume files
	EntryFlagNestedHint                           // Filename suggests an inner nested archive container
	EntryFlagThreatFlagged                        // Static scanner flagged path traversal or escaping link
)

// Entry represents an indexed node inside an opened archive.
// RawName retains the unmodified header bytes so live character-set switching in the UI
// re-decodes Path in memory without touching disk I/O.
type Entry struct {
	ID               EntryID
	StreamID         int32
	RawName          []byte
	Path             string
	LinkTarget       string
	UncompressedSize int64
	CompressedSize   int64
	PhysicalOffset   int64
	ModTime          time.Time
	Mode             fs.FileMode
	UID              int
	GID              int
	CRC32            uint32
	Method           string
	Flags            EntryFlags
	Xattrs           map[string][]byte
}

// IsDir reports whether the entry represents a directory.
func (e *Entry) IsDir() bool {
	return e.Mode.IsDir()
}

// IsSymlink reports whether the entry represents a symbolic link.
func (e *Entry) IsSymlink() bool {
	return e.Mode&fs.ModeSymlink != 0
}

// IsHardlink reports whether the entry represents a hard link to another archive member.
func (e *Entry) IsHardlink() bool {
	return !e.IsSymlink() && e.LinkTarget != ""
}

// CompressionRatio returns the saved space ratio in percent [0, 100], or 0 when unavailable.
func (e *Entry) CompressionRatio() float64 {
	if e.UncompressedSize <= 0 || e.CompressedSize < 0 || e.CompressedSize >= e.UncompressedSize {
		return 0
	}
	return (1.0 - float64(e.CompressedSize)/float64(e.UncompressedSize)) * 100.0
}

// EntryHeader carries metadata when creating a new entry inside an ArchiveWriter.
type EntryHeader struct {
	Path             string
	LinkTarget       string
	UncompressedSize int64
	ModTime          time.Time
	Mode             fs.FileMode
	UID              int
	GID              int
	Xattrs           map[string][]byte
	ForceStore       bool
}

var nestedExtensions = []string{
	".zip", ".tar", ".tgz", ".tzst", ".txz", ".tbz2",
	".tar.gz", ".tar.zst", ".tar.xz", ".tar.bz2", ".tar.lz4", ".tar.br",
	".7z", ".rar", ".deb", ".rpm", ".ar", ".cpio", ".whl", ".jar", ".war", ".ear", ".apk", ".aab", ".crx", ".vsix", ".epub", ".cbz", ".cbr", ".cb7",
	".iso", ".udf", ".hfs", ".hfsx", ".squashfs", ".sqfs", ".sfs", ".appimage",
	".cab", ".xar", ".pkg", ".img", ".simg", ".vhd", ".vhdx", ".qcow2", ".vmdk", ".vdi", ".dmg", ".asar", ".vpk", ".pak", ".wad", ".warc", ".cramfs", ".romfs", ".lzo", ".tzo",
	".fat", ".vfat", ".ima", ".exfat", ".ntfs", ".ext4", ".ext3", ".ext2", ".erofs",
	".msi", ".msp", ".msg", ".wim", ".swm", ".lzh", ".lha", ".arj", ".pbzx",
	".gz", ".zst", ".xz", ".lzma", ".lz4", ".bz2", ".br", ".z",
}

// LooksLikeNestedArchive reports whether p carries a recognized archive or compressed stream suffix.
func LooksLikeNestedArchive(p string) bool {
	lower := strings.ToLower(path.Base(p))
	for _, ext := range nestedExtensions {
		if strings.HasSuffix(lower, ext) && len(lower) > len(ext) {
			return true
		}
	}
	return false
}

var alreadyCompressedExts = map[string]bool{
	".zip": true, ".7z": true, ".rar": true, ".zst": true, ".gz": true, ".xz": true,
	".lz4": true, ".bz2": true, ".br": true, ".jpg": true, ".jpeg": true, ".png": true,
	".webp": true, ".gif": true, ".mp4": true, ".mkv": true, ".webm": true, ".mp3": true,
	".flac": true, ".ogg": true, ".woff2": true,
}

// IsIncompressibleExt reports whether p has a file extension that rarely benefits from secondary compression.
func IsIncompressibleExt(p string) bool {
	return alreadyCompressedExts[strings.ToLower(path.Ext(p))]
}
