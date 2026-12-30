// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/format/erofs"
	_ "github.com/scriptk1d/packvector/pkg/format/exfat"
	_ "github.com/scriptk1d/packvector/pkg/format/ext4"
	_ "github.com/scriptk1d/packvector/pkg/format/fat"
	_ "github.com/scriptk1d/packvector/pkg/format/hfsplus"
	_ "github.com/scriptk1d/packvector/pkg/format/ntfs"
)

func buildFilesystemBytes(t *testing.T, formatID string, files map[string]string) []byte {
	t.Helper()
	ctx := t.Context()
	var buf bytes.Buffer
	aw, err := vfs.DefaultRegistry.Create(ctx, formatID, &buf, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create(%s): %v", formatID, err)
	}
	for p, content := range files {
		w, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             p,
			UncompressedSize: int64(len(content)),
			Mode:             0o644,
		})
		if err != nil {
			t.Fatalf("CreateEntry(%s/%s): %v", formatID, p, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("Write(%s/%s): %v", formatID, p, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close(%s/%s): %v", formatID, p, err)
		}
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close(%s writer): %v", formatID, err)
	}
	return buf.Bytes()
}

func padTo512(b []byte) []byte {
	rem := len(b) % 512
	if rem == 0 {
		return b
	}
	out := make([]byte, len(b)+(512-rem))
	copy(out, b)
	return out
}

func encodeUTF16LEName(s string) []byte {
	out := make([]byte, len(s)*2)
	for i, r := range []rune(s) {
		if i*2+1 < len(out) {
			binary.LittleEndian.PutUint16(out[i*2:i*2+2], uint16(r))
		}
	}
	return out
}

func TestMultiPartitionGPTDiskExposesAllPartitionsInTreeAndExtracts(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	p1Bytes := padTo512(buildFilesystemBytes(t, "fat", map[string]string{
		"EFI/BOOT/startup.nsh": "echo EFI boot",
	}))
	p2Bytes := padTo512(buildFilesystemBytes(t, "ext4", map[string]string{
		"etc/hostname": "packvector-node\n",
	}))
	p3Bytes := padTo512(buildFilesystemBytes(t, "ntfs", map[string]string{
		"Windows/win.ini": "[fonts]\n",
	}))

	// Build a GPT 512-sector disk image containing all 3 filesystem partitions + a 4th swap partition.
	const p1LBA = 34
	p1Secs := len(p1Bytes) / 512
	p2LBA := p1LBA + p1Secs
	p2Secs := len(p2Bytes) / 512
	p3LBA := p2LBA + p2Secs
	p3Secs := len(p3Bytes) / 512
	p4LBA := p3LBA + p3Secs
	const p4Secs = 8
	totalSecs := p4LBA + p4Secs + 4

	disk := make([]byte, totalSecs*512)
	// Protective MBR + GPT header at LBA 1
	disk[510], disk[511] = 0x55, 0xaa
	disk[446+4] = 0xee
	binary.LittleEndian.PutUint32(disk[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(disk[446+12:446+16], uint32(totalSecs-1))

	gpt := disk[512:1024]
	copy(gpt[0:8], "EFI PART")
	binary.LittleEndian.PutUint64(gpt[72:80], 2)   // PartEntryLBA = 2 (offset 1024)
	binary.LittleEndian.PutUint32(gpt[80:84], 4)   // 4 entries
	binary.LittleEndian.PutUint32(gpt[84:88], 128) // 128 bytes/entry

	writeGPTEnt := func(slot int, firstLBA, secs int, tag byte, name string) {
		e := disk[1024+slot*128 : 1024+(slot+1)*128]
		e[0] = tag
		e[16] = byte(slot + 1)
		binary.LittleEndian.PutUint64(e[32:40], uint64(firstLBA))
		binary.LittleEndian.PutUint64(e[40:48], uint64(firstLBA+secs-1))
		copy(e[56:128], encodeUTF16LEName(name))
	}
	writeGPTEnt(0, p1LBA, p1Secs, 0x28, "EFI System")
	writeGPTEnt(1, p2LBA, p2Secs, 0x83, "Linux Root")
	writeGPTEnt(2, p3LBA, p3Secs, 0x07, "Windows Data")
	writeGPTEnt(3, p4LBA, p4Secs, 0x82, "Linux Swap")

	copy(disk[p1LBA*512:], p1Bytes)
	copy(disk[p2LBA*512:], p2Bytes)
	copy(disk[p3LBA*512:], p3Bytes)

	imgPath := filepath.Join(tmp, "multiboot.img")
	if err := os.WriteFile(imgPath, disk, 0o644); err != nil {
		t.Fatal(err)
	}

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, imgPath, nil); err != nil {
		t.Fatalf("OpenRootFile multi-partition disk: %v", err)
	}

	nodes := sess.VisibleDirectoryNodes(map[string]bool{"": true})
	var topLabels []string
	for _, n := range nodes {
		if n.Depth == 1 {
			topLabels = append(topLabels, n.Name)
		}
	}
	if len(topLabels) != 4 {
		t.Fatalf("expected all 4 GPT partitions visible in left tree, got %v (all=%+v)", topLabels, nodes)
	}
	joined := strings.Join(topLabels, " | ")
	for _, want := range []string{"EFI System (FAT)", "Linux Root (EXT4)", "Windows Data (NTFS)", "Linux Swap"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing partition %q in tree labels: %s", want, joined)
		}
	}

	writable, fmtID, _ := sess.CanMutateInPlace()
	if writable || fmtID != "disk" {
		t.Fatalf("expected partitioned disk to be read-only with format=disk, got writable=%v fmt=%q", writable, fmtID)
	}

	// Verify reading and full extraction from all readable partitions.
	outDir := filepath.Join(tmp, "out")
	if _, err := engine.ExecuteDirectFileExtract(ctx, imgPath, engine.DirectExtractJob{
		BaseDestDir: outDir,
		UseSmartDir: false,
		WriterOpts:  security.RootWriterOptions{FastOverwrite: true},
	}); err != nil {
		t.Fatalf("ExecuteDirectFileExtract partitioned disk: %v", err)
	}

	findExtracted := func(relSuffix, want string) {
		var matched bool
		_ = filepath.WalkDir(outDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(filepath.ToSlash(p), relSuffix) {
				b, rErr := os.ReadFile(p)
				if rErr == nil && string(b) == want {
					matched = true
				}
			}
			return nil
		})
		if !matched {
			t.Fatalf("expected extracted file ending in %q with content %q", relSuffix, want)
		}
	}
	findExtracted("EFI/BOOT/startup.nsh", "echo EFI boot")
	findExtracted("etc/hostname", "packvector-node\n")
	findExtracted("Windows/win.ini", "[fonts]\n")
}
