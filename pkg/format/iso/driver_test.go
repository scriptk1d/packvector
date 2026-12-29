// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package iso

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildDirRec(name []byte, lba, size uint32, isDir bool, su []byte) []byte {
	recLen := 33 + len(name)
	if len(name)%2 == 0 {
		recLen++
	}
	recLen += len(su)
	if recLen%2 == 1 {
		recLen++
	}
	b := make([]byte, recLen)
	b[0] = byte(recLen)
	binary.LittleEndian.PutUint32(b[2:6], lba)
	binary.BigEndian.PutUint32(b[6:10], lba)
	binary.LittleEndian.PutUint32(b[10:14], size)
	binary.BigEndian.PutUint32(b[14:18], size)
	b[18] = 126 // 2026
	b[19] = 12
	b[20] = 28
	if isDir {
		b[25] = 0x02
	}
	b[32] = byte(len(name))
	copy(b[33:], name)
	suOff := 33 + len(name)
	if len(name)%2 == 0 {
		suOff++
	}
	copy(b[suOff:], su)
	return b
}

func encodeUCS2BE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.BigEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func TestISO9660JolietAndRockRidge(t *testing.T) {
	// Construct a minimal valid 22-sector ISO 9660 image with PVD + Joliet SVD + file payload.
	const sectorSize = 2048
	img := make([]byte, 24*sectorSize)

	payload := []byte("PackVector ISO 9660 Pure-Go Random Access Payload!")
	copy(img[21*sectorSize:], payload)

	// Sector 19: PVD root directory (with Rock Ridge NM + PX)
	var pvdRoot bytes.Buffer
	pvdRoot.Write(buildDirRec([]byte{0x00}, 19, sectorSize, true, nil))
	pvdRoot.Write(buildDirRec([]byte{0x01}, 19, sectorSize, true, nil))
	// Rock Ridge NM field for "Long_File_Name.txt"
	rrName := "Long_File_Name.txt"
	nm := append([]byte{'N', 'M', byte(5 + len(rrName)), 1, 0}, []byte(rrName)...)
	pvdRoot.Write(buildDirRec([]byte("LONG_FIL.TXT;1"), 21, uint32(len(payload)), false, nm))
	copy(img[19*sectorSize:], pvdRoot.Bytes())

	// Sector 20: Joliet root directory
	var jolietRoot bytes.Buffer
	jolietRoot.Write(buildDirRec([]byte{0x00}, 20, sectorSize, true, nil))
	jolietRoot.Write(buildDirRec([]byte{0x01}, 20, sectorSize, true, nil))
	jolietRoot.Write(buildDirRec(encodeUCS2BE("Joliet_Unicode_File.txt;1"), 21, uint32(len(payload)), false, nil))
	copy(img[20*sectorSize:], jolietRoot.Bytes())

	// Sector 16: PVD
	pvd := img[16*sectorSize : 17*sectorSize]
	pvd[0] = 1
	copy(pvd[1:6], "CD001")
	pvd[6] = 1
	copy(pvd[40:72], "PACKVECTOR_ISO_TEST")
	binary.LittleEndian.PutUint16(pvd[128:130], sectorSize)
	copy(pvd[156:], buildDirRec([]byte{0x00}, 19, uint32(pvdRoot.Len()), true, nil))

	// Sector 17: Joliet SVD
	svd := img[17*sectorSize : 18*sectorSize]
	svd[0] = 2
	copy(svd[1:6], "CD001")
	svd[6] = 1
	copy(svd[88:91], "%/E")
	binary.LittleEndian.PutUint16(svd[128:130], sectorSize)
	copy(svd[156:], buildDirRec([]byte{0x00}, 20, uint32(jolietRoot.Len()), true, nil))

	// Sector 18: Terminator
	term := img[18*sectorSize : 19*sectorSize]
	term[0] = 255
	copy(term[1:6], "CD001")
	term[6] = 1

	ctx := context.Background()
	r := bytes.NewReader(img)
	probe := vfs.BuildProbeContext("disk.iso", int64(len(img)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected ISO probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "disk.iso", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open ISO: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PACKVECTOR_ISO_TEST" {
		t.Fatalf("unexpected volume label %q", ar.Comment())
	}
	entries := ar.Entries()
	if len(entries) != 1 || entries[0].Path != "Long_File_Name.txt" {
		t.Fatalf("expected Rock Ridge filename Long_File_Name.txt, got %+v", entries)
	}
	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q", string(got))
	}

	// Now clear Rock Ridge NM from sector 19 so Joliet SVD takes over!
	var plainPVD bytes.Buffer
	plainPVD.Write(buildDirRec([]byte{0x00}, 19, sectorSize, true, nil))
	plainPVD.Write(buildDirRec([]byte{0x01}, 19, sectorSize, true, nil))
	plainPVD.Write(buildDirRec([]byte("SHORT.TXT;1"), 21, uint32(len(payload)), false, nil))
	clear(img[19*sectorSize : 20*sectorSize])
	copy(img[19*sectorSize:], plainPVD.Bytes())

	ar2, err := (Driver{}).Open(ctx, bytes.NewReader(img), vfs.OpenOptions{Name: "disk.iso", Size: int64(len(img))})
	if err != nil {
		t.Fatalf("Open Joliet ISO: %v", err)
	}
	defer ar2.Close()
	if len(ar2.Entries()) != 1 || ar2.Entries()[0].Path != "Joliet_Unicode_File.txt" {
		t.Fatalf("expected Joliet filename Joliet_Unicode_File.txt, got %+v", ar2.Entries())
	}
}

func TestISOWriteRoundTrip(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok || caps.FormatID != "iso" {
		t.Fatalf("unexpected ISO WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	var out bytes.Buffer
	w, err := drv.Create(ctx, &out, vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("Create ISO: %v", err)
	}
	if sw, ok := w.(interface{ SetComment(string) error }); ok {
		_ = sw.SetComment("PV_ISO_WRITE")
	}

	mtime := time.Date(2025, 6, 15, 12, 30, 0, 0, time.UTC)
	uniName := "docs/caf\u00e9-\u03b1\u03b2.txt"
	files := map[string]struct {
		body []byte
		mode fs.FileMode
	}{
		"README.md":            {body: []byte("hello iso world\n"), mode: 0o644},
		"bin/tool.sh":          {body: bytes.Repeat([]byte("#!/bin/sh\necho ok\n"), 200), mode: 0o755},
		"nested/deep/empty.db": {body: nil, mode: 0o600},
		uniName:                {body: []byte("unicode joliet & rock ridge payload"), mode: 0o644},
	}

	// Add enough entries in one directory to cross a 2048-byte sector boundary cleanly.
	for i := range 45 {
		name := fmt.Sprintf("many/entry_%03d_with_longer_rock_ridge_filename.dat", i)
		files[name] = struct {
			body []byte
			mode fs.FileMode
		}{
			body: []byte(fmt.Sprintf("payload-%03d", i)),
			mode: 0o644,
		}
	}

	for name, spec := range files {
		wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
			Path:             name,
			UncompressedSize: int64(len(spec.body)),
			Mode:             spec.mode,
			ModTime:          mtime,
		})
		if cErr != nil {
			t.Fatalf("CreateEntry(%s): %v", name, cErr)
		}
		if len(spec.body) > 0 {
			if _, wErr := wc.Write(spec.body); wErr != nil {
				t.Fatalf("Write(%s): %v", name, wErr)
			}
		}
		if clErr := wc.Close(); clErr != nil {
			t.Fatalf("Close(%s): %v", name, clErr)
		}
	}

	// Add symlink entry.
	symWC, err := w.CreateEntry(ctx, vfs.EntryHeader{
		Path:       "bin/current-tool",
		Mode:       fs.ModeSymlink | 0o777,
		LinkTarget: "tool.sh",
		ModTime:    mtime,
	})
	if err != nil {
		t.Fatalf("CreateEntry(symlink): %v", err)
	}
	_ = symWC.Close()

	if err := w.Close(); err != nil {
		t.Fatalf("Close ISO writer: %v", err)
	}

	raw := out.Bytes()
	r := bytes.NewReader(raw)
	if sc := drv.Probe(ctx, vfs.BuildProbeContext("out.iso", int64(len(raw)), r)); sc != 100 {
		t.Fatalf("expected ISO probe 100, got %d", sc)
	}

	ar, err := drv.Open(ctx, r, vfs.OpenOptions{Name: "out.iso", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open written ISO: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PV_ISO_WRITE" {
		t.Fatalf("unexpected volume label %q", ar.Comment())
	}

	byPath := make(map[string]vfs.Entry)
	for _, e := range ar.Entries() {
		byPath[e.Path] = e
	}

	for name, spec := range files {
		e, ok := byPath[name]
		if !ok {
			t.Fatalf("missing written entry %q", name)
		}
		if e.UncompressedSize != int64(len(spec.body)) {
			t.Fatalf("entry %q size = %d, want %d", name, e.UncompressedSize, len(spec.body))
		}
		if e.Mode.Perm() != spec.mode.Perm() {
			t.Fatalf("entry %q perm = %o, want %o", name, e.Mode.Perm(), spec.mode.Perm())
		}
		rc, oErr := ar.OpenEntry(ctx, e.ID)
		if oErr != nil {
			t.Fatalf("OpenEntry(%s): %v", name, oErr)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, spec.body) {
			t.Fatalf("content mismatch for %q", name)
		}
	}

	sym, ok := byPath["bin/current-tool"]
	if !ok || !sym.IsSymlink() || sym.LinkTarget != "tool.sh" {
		t.Fatalf("unexpected symlink entry: ok=%v entry=%+v", ok, sym)
	}

	// Verify SVD Joliet descriptor at sector 17 carries UTF-16BE escape & root directory.
	if string(raw[17*2048+88:17*2048+91]) != "%/E" {
		t.Fatalf("missing Joliet SVD %%/E signature at sector 17")
	}

	// Verify the Joliet tree independently by clearing Rock Ridge signatures from PVD root record sector.
	jolImg := append([]byte(nil), raw...)
	pvdRootLBA := binary.LittleEndian.Uint32(jolImg[16*2048+156+2 : 16*2048+156+6])
	secStart := int(pvdRootLBA) * 2048
	// Truncate root "." system use area to mark PVD root as plain ISO 9660 (forcing Joliet SVD path).
	rec0Len := int(jolImg[secStart])
	if rec0Len > 34 {
		// Shift ".." record or zero SUSP bytes in root "." sector
		for i := 34; i < rec0Len; i++ {
			jolImg[secStart+i] = 0
		}
	}
	arJol, jErr := drv.Open(ctx, bytes.NewReader(jolImg), vfs.OpenOptions{Name: "joliet.iso", Size: int64(len(jolImg))})
	if jErr != nil {
		t.Fatalf("Open Joliet tree: %v", jErr)
	}
	defer arJol.Close()
	jolFound := false
	for _, je := range arJol.Entries() {
		if je.Path == uniName {
			jolFound = true
			rc, rErr := arJol.OpenEntry(ctx, je.ID)
			if rErr != nil {
				t.Fatalf("OpenEntry Joliet %s: %v", uniName, rErr)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, files[uniName].body) {
				t.Fatalf("Joliet payload mismatch")
			}
		}
	}
	if !jolFound {
		t.Fatalf("Joliet tree missing Unicode entry %q", uniName)
	}
}
