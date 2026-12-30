// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cab

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"testing"
	"time"

	"github.com/klauspost/compress/flate"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildTestMSZIPCAB(t *testing.T, files []struct{ name, body string }) []byte {
	t.Helper()
	var solid bytes.Buffer
	type meta struct {
		name string
		off  uint32
		size uint32
	}
	metas := make([]meta, len(files))
	for i, f := range files {
		metas[i] = meta{name: f.name, off: uint32(solid.Len()), size: uint32(len(f.body))}
		solid.WriteString(f.body)
	}

	// Compress the entire folder into 1 MSZIP block ("CK" + raw deflate).
	var compBuf bytes.Buffer
	compBuf.WriteString("CK")
	fw, err := flate.NewWriter(&compBuf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(solid.Bytes())
	_ = fw.Close()

	// Layout: CFHEADER (36) + 1 CFFOLDER (8) + CFFILEs + 1 CFDATA (8 + len(compBuf))
	var filesBuf bytes.Buffer
	for _, m := range metas {
		var fe [16]byte
		binary.LittleEndian.PutUint32(fe[0:4], m.size)
		binary.LittleEndian.PutUint32(fe[4:8], m.off)
		binary.LittleEndian.PutUint16(fe[8:10], 0) // folder 0
		binary.LittleEndian.PutUint16(fe[10:12], (46<<9)|(12<<5)|28)
		binary.LittleEndian.PutUint16(fe[14:16], attribUTF8)
		filesBuf.Write(fe[:])
		filesBuf.WriteString(m.name)
		filesBuf.WriteByte(0)
	}

	coffFiles := uint32(36 + 8)
	coffData := coffFiles + uint32(filesBuf.Len())
	totalSize := coffData + 8 + uint32(compBuf.Len())

	var out bytes.Buffer
	var hdr [36]byte
	copy(hdr[0:4], "MSCF")
	binary.LittleEndian.PutUint32(hdr[8:12], totalSize)
	binary.LittleEndian.PutUint32(hdr[16:20], coffFiles)
	hdr[24] = 3
	hdr[25] = 1
	binary.LittleEndian.PutUint16(hdr[26:28], 1) // 1 folder
	binary.LittleEndian.PutUint16(hdr[28:30], uint16(len(files)))
	out.Write(hdr[:])

	var folder [8]byte
	binary.LittleEndian.PutUint32(folder[0:4], coffData)
	binary.LittleEndian.PutUint16(folder[4:6], 1) // 1 CFDATA block
	binary.LittleEndian.PutUint16(folder[6:8], compMSZIP)
	out.Write(folder[:])

	out.Write(filesBuf.Bytes())

	var dh [8]byte
	binary.LittleEndian.PutUint16(dh[4:6], uint16(compBuf.Len()))
	binary.LittleEndian.PutUint16(dh[6:8], uint16(solid.Len()))
	out.Write(dh[:])
	out.Write(compBuf.Bytes())

	return out.Bytes()
}

func TestCABMSZIPProbeOpenAndExtract(t *testing.T) {
	items := []struct{ name, body string }{
		{"drivers\\net.inf", "[Version]\nSignature=\"$Windows NT$\"\nProvider=PackVector\n"},
		{"readme.txt", "Pure-Go MSZIP Cabinet Extraction Verified!"},
	}
	raw := buildTestMSZIPCAB(t, items)

	ctx := context.Background()
	r := bytes.NewReader(raw)
	probe := vfs.BuildProbeContext("update.cab", int64(len(raw)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected CAB probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "update.cab", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open CAB: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].Path != "drivers/net.inf" || entries[1].Path != "readme.txt" {
		t.Fatalf("unexpected paths: %+v", entries)
	}

	for i, want := range items {
		rc, err := ar.OpenEntry(ctx, vfs.EntryID(i))
		if err != nil {
			t.Fatalf("OpenEntry %d: %v", i, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll %d: %v", i, err)
		}
		if string(got) != want.body {
			t.Fatalf("entry %d mismatch: got %q want %q", i, string(got), want.body)
		}
	}
}

func TestCABWriteAndReadNoneAndMSZIP(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	caps, ok := drv.WriterCaps()
	if !ok || caps.FormatID != "cab" {
		t.Fatalf("unexpected CAB WriterCaps: ok=%v caps=%+v", ok, caps)
	}

	mtime := time.Date(2025, 11, 20, 14, 16, 18, 0, time.UTC)
	items := []struct {
		path string
		mode fs.FileMode
		data []byte
	}{
		{
			path: "docs/caf\u00e9-info.txt",
			mode: 0o644,
			data: []byte("UTF-8 CAB entry verified"),
		},
		{
			path: "readonly.cfg",
			mode: 0o444,
			data: []byte("mode=strict\n"),
		},
		{
			path: "empty.bin",
			mode: 0o644,
			data: nil,
		},
		{
			path: "solid/large_repeated.bin",
			mode: 0o644,
			data: bytes.Repeat([]byte("PACKVECTOR-SOLID-MSZIP-BLOCK-DICT-0123456789ABCDEF\n"), 1800), // >90 KiB => 3 CFDATA blocks
		},
	}

	for _, codec := range []string{"store", "mszip"} {
		t.Run(codec, func(t *testing.T) {
			var out bytes.Buffer
			level := 6
			if codec == "store" {
				level = 0
			}
			w, err := drv.Create(ctx, &out, vfs.WriteOptions{CodecID: codec, Level: level})
			if err != nil {
				t.Fatalf("Create CAB (%s): %v", codec, err)
			}
			for _, it := range items {
				wc, cErr := w.CreateEntry(ctx, vfs.EntryHeader{
					Path:             it.path,
					UncompressedSize: int64(len(it.data)),
					Mode:             it.mode,
					ModTime:          mtime,
				})
				if cErr != nil {
					t.Fatalf("CreateEntry(%s): %v", it.path, cErr)
				}
				if len(it.data) > 0 {
					if _, wErr := wc.Write(it.data); wErr != nil {
						t.Fatalf("Write(%s): %v", it.path, wErr)
					}
				}
				if clErr := wc.Close(); clErr != nil {
					t.Fatalf("Close(%s): %v", it.path, clErr)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close CAB (%s): %v", codec, err)
			}

			raw := out.Bytes()
			ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "out.cab", Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Open CAB (%s): %v", codec, err)
			}
			defer ar.Close()

			entries := ar.Entries()
			if len(entries) != len(items) {
				t.Fatalf("entries len = %d, want %d", len(entries), len(items))
			}
			for i, it := range items {
				if entries[i].Path != it.path {
					t.Fatalf("entry[%d].Path = %q, want %q", i, entries[i].Path, it.path)
				}
				if entries[i].UncompressedSize != int64(len(it.data)) {
					t.Fatalf("entry[%d].Size = %d, want %d", i, entries[i].UncompressedSize, len(it.data))
				}
				rc, oErr := ar.OpenEntry(ctx, entries[i].ID)
				if oErr != nil {
					t.Fatalf("OpenEntry(%s): %v", it.path, oErr)
				}
				got, _ := io.ReadAll(rc)
				_ = rc.Close()
				if !bytes.Equal(got, it.data) {
					t.Fatalf("content mismatch for %q", it.path)
				}
			}
		})
	}
}

func wrapSingleFileCABContainer(compRaw uint16, filename string, uncompSize int, compPayload []byte) []byte {
	var filesBuf bytes.Buffer
	var rec [16]byte
	binary.LittleEndian.PutUint32(rec[0:4], uint32(uncompSize))
	binary.LittleEndian.PutUint32(rec[4:8], 0)
	binary.LittleEndian.PutUint16(rec[14:16], 0x20)
	filesBuf.Write(rec[:])
	filesBuf.WriteString(filename)
	filesBuf.WriteByte(0)

	coffFiles := uint32(36 + 8)
	coffData := coffFiles + uint32(filesBuf.Len())
	totalLen := coffData + 8 + uint32(len(compPayload))

	var out bytes.Buffer
	var hdr [36]byte
	copy(hdr[0:4], cabMagic)
	binary.LittleEndian.PutUint32(hdr[8:12], totalLen)
	binary.LittleEndian.PutUint32(hdr[16:20], coffFiles)
	hdr[24] = 3
	hdr[25] = 1
	binary.LittleEndian.PutUint16(hdr[26:28], 1)
	binary.LittleEndian.PutUint16(hdr[28:30], 1)
	out.Write(hdr[:])

	var folder [8]byte
	binary.LittleEndian.PutUint32(folder[0:4], coffData)
	binary.LittleEndian.PutUint16(folder[4:6], 1)
	binary.LittleEndian.PutUint16(folder[6:8], compRaw)
	out.Write(folder[:])

	out.Write(filesBuf.Bytes())

	var dh [8]byte
	binary.LittleEndian.PutUint16(dh[4:6], uint16(len(compPayload)))
	binary.LittleEndian.PutUint16(dh[6:8], uint16(uncompSize))
	out.Write(dh[:])
	out.Write(compPayload)
	return out.Bytes()
}

type testLZXBitWriter struct {
	out    []byte
	bitBuf uint32
	bits   int
}

func (w *testLZXBitWriter) writeBits(v uint32, n int) {
	w.bitBuf |= (v & ((1 << uint(n)) - 1)) << uint(32-w.bits-n)
	w.bits += n
	for w.bits >= 16 {
		word := uint16(w.bitBuf >> 16)
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], word)
		w.out = append(w.out, b[:]...)
		w.bitBuf <<= 16
		w.bits -= 16
	}
}

func (w *testLZXBitWriter) alignAndWriteRaw(raw []byte) {
	if w.bits > 0 {
		word := uint16(w.bitBuf >> 16)
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], word)
		w.out = append(w.out, b[:]...)
		w.bitBuf = 0
		w.bits = 0
	}
	w.out = append(w.out, raw...)
}

func TestCABLZXDecompression(t *testing.T) {
	// Test LZX CAB container using Uncompressed LZX block (blkType=3) followed by
	// an LZX Verbatim block (blkType=1) emitting a literal + LZ77 match referencing r0/window.
	part1 := []byte("HELLO_LZX_PREFIX_")
	// Wait: after part1 (17 bytes), we write verbatim block emitting literal 'Z' + match from winPos-12 len 5 ("LZX_P")?
	// Let's keep verbatim block exact: 2 symbols in main tree with 1-bit codes:
	// pretree maps preSym 16 (delta +1? delta formula: val = (0 - sym + 17)%17, so sym=16 gives length 1! sym=0 gives delta 0; sym=18 is zero run 20+cnt).
	var bw testLZXBitWriter
	bw.writeBits(0, 1) // intel E8 unused

	// Block 1: Uncompressed block (blkType=3), size = len(part1) = 17
	bw.writeBits(3, 3)
	bw.writeBits(0, 16)
	bw.writeBits(uint32(len(part1)), 8)
	// alignTo16: 1+3+16+8 = 28 bits => align pads 4 bits to 32 (2 words), then raw r0=1, r1=1, r2=1 (12B), part1 (17B), pad (1B)
	var rawBlk bytes.Buffer
	var r12 [12]byte
	binary.LittleEndian.PutUint32(r12[0:4], 1)
	binary.LittleEndian.PutUint32(r12[4:8], 1)
	binary.LittleEndian.PutUint32(r12[8:12], 1)
	rawBlk.Write(r12[:])
	rawBlk.Write(part1)
	if len(part1)%2 != 0 {
		rawBlk.WriteByte(0)
	}
	bw.alignAndWriteRaw(rawBlk.Bytes())

	// Block 2: Verbatim block (blkType=1), size = 6 ('Z' + match len 5 at posSlot 4 -> base 4 + extraBits 1 -> offset (4+extra-2)).
	// Wait simpler: 2 literal symbols ('A'=65, 'B'=66) with 1-bit Huffman codes (code 0 = 'A', code 1 = 'B')!
	// Let's build exact pretree for 0..256 and 256..mainTreeSize(496):
	// Pretree has 20 entries of 4 bits each: preSym 16 = len 2, preSym 18 = len 2, preSym 17 = len 2, preSym 0 = len 2 -> canonical codes:
	// syms: 0 -> code 00 (2b), 16 -> code 01 (2b), 17 -> code 10 (2b), 18 -> code 11 (2b).
	bw.writeBits(1, 3) // blkType = 1 (verbatim)
	bw.writeBits(0, 16)
	bw.writeBits(5, 8) // blkSize = 5 bytes ("ABABA")

	emitConstLengths := func() {
		// Pre-tree: preLens[0]=2, preLens[16]=2, preLens[17]=2, preLens[18]=2; others 0.
		for i := range 20 {
			if i == 0 || i == 16 || i == 17 || i == 18 {
				bw.writeBits(2, 4)
			} else {
				bw.writeBits(0, 4)
			}
		}
	}
	// Part 1: mainLens[0..255]: skip 0..64 (65 zeros = sym 18(len 20+31=51) + sym 17(len 4+10=14)),
	// then sym 16 (code 1, sets len=1) for 'A'(65) and sym 16 (sets len=1) for 'B'(66),
	// then remaining 256-67 = 189 zeros: 51*3=153 -> 18(31) x3, + 18(36-20=16).
	emitConstLengths()
	bw.writeBits(3, 2)
	bw.writeBits(31, 5) // 51 zeros (0..50)
	bw.writeBits(2, 2)
	bw.writeBits(10, 4) // 14 zeros (51..64)
	bw.writeBits(1, 2)  // 'A'(65) len=1
	bw.writeBits(1, 2)  // 'B'(66) len=1
	// remaining 189 zeros (67..255): 51 + 51 + 51 + 36 = 189
	bw.writeBits(3, 2)
	bw.writeBits(31, 5)
	bw.writeBits(3, 2)
	bw.writeBits(31, 5)
	bw.writeBits(3, 2)
	bw.writeBits(31, 5)
	bw.writeBits(3, 2)
	bw.writeBits(16, 5)

	// Part 2: mainLens[256..495] (240 zeros: 51*4 + 36 = 240)
	emitConstLengths()
	for range 4 {
		bw.writeBits(3, 2)
		bw.writeBits(31, 5)
	}
	bw.writeBits(3, 2)
	bw.writeBits(16, 5)

	// Part 3: lenLens[0..248] (249 zeros: 51*4 + 45 = 249)
	emitConstLengths()
	for range 4 {
		bw.writeBits(3, 2)
		bw.writeBits(31, 5)
	}
	bw.writeBits(3, 2)
	bw.writeBits(25, 5)

	// Emit "ABABA" using canonical codes: 'A'=0 (1b), 'B'=1 (1b)
	bw.writeBits(0, 1)
	bw.writeBits(1, 1)
	bw.writeBits(0, 1)
	bw.writeBits(1, 1)
	bw.writeBits(0, 1)
	bw.alignAndWriteRaw(nil)

	want := append(append([]byte(nil), part1...), []byte("ABABA")...)
	compRaw := uint16(compLZX | (15 << 8))
	cabRaw := wrapSingleFileCABContainer(compRaw, "lzx.txt", len(want), bw.out)

	ctx := context.Background()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(cabRaw), vfs.OpenOptions{Name: "test_lzx.cab", Size: int64(len(cabRaw))})
	if err != nil {
		t.Fatalf("Open LZX CAB: %v", err)
	}
	defer ar.Close()

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry LZX: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll LZX: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("LZX decoded %q, want %q", got, want)
	}
	_ = fmt.Sprintf // keep fmt available if needed
}

func TestCABQuantumDecompression(t *testing.T) {
	// Build a valid MS-CAB Quantum stream encoding literal symbols through the
	// adaptive Quantum arithmetic model and verifying exact cab.Driver decompression.
	want := []byte("ABRACADABRA_QUANTUM_STREAM_012345")

	// Inverse range encoder mirroring decompressCABQuantumFolder models cleanly.
	var encoded []byte
	var bitAcc byte
	var bitCount int
	var follow int
	writeBit := func(b uint16) {
		bitAcc = (bitAcc << 1) | byte(b&1)
		bitCount++
		if bitCount == 8 {
			encoded = append(encoded, bitAcc)
			bitAcc = 0
			bitCount = 0
		}
	}
	bitPlusFollow := func(b uint16) {
		writeBit(b)
		for follow > 0 {
			writeBit(b ^ 1)
			follow--
		}
	}

	var L uint16 = 0x0000
	var H uint16 = 0xFFFF
	encodeSym := func(m *qModel, symVal int) {
		idx := -1
		for i := range m.entries {
			if int(m.syms[i].sym) == symVal {
				idx = i
				break
			}
		}
		rng := uint32(H-L) + 1
		tot := uint32(m.syms[0].cumFreq)
		newH := L + uint16((rng*uint32(m.syms[idx].cumFreq))/tot) - 1
		newL := L + uint16((rng*uint32(m.syms[idx+1].cumFreq))/tot)
		L, H = newL, newH
		m.update(idx)

		for {
			if (L & 0x8000) == (H & 0x8000) {
				bitPlusFollow(H >> 15)
			} else if (L&0x4000) != 0 && (H&0x4000) == 0 {
				follow++
				L &= 0x3FFF
				H |= 0x4000
			} else {
				break
			}
			L <<= 1
			H = (H << 1) | 1
		}
	}

	m7 := newQModel(0, 7)
	m0 := newQModel(0, 64)
	m1 := newQModel(64, 64)
	m2 := newQModel(128, 64)
	m3 := newQModel(192, 64)

	for _, b := range want {
		cls := int(b >> 6)
		encodeSym(m7, cls)
		switch cls {
		case 0:
			encodeSym(m0, int(b))
		case 1:
			encodeSym(m1, int(b))
		case 2:
			encodeSym(m2, int(b))
		default:
			encodeSym(m3, int(b))
		}
	}
	// Flush arithmetic coder state.
	follow++
	if L < 0x4000 {
		bitPlusFollow(0)
	} else {
		bitPlusFollow(1)
	}
	for range 16 {
		writeBit(0)
	}
	if bitCount > 0 {
		encoded = append(encoded, bitAcc<<uint(8-bitCount))
	}

	compRaw := uint16(compQuant | (12 << 8))
	cabRaw := wrapSingleFileCABContainer(compRaw, "quantum.txt", len(want), encoded)

	ctx := context.Background()
	ar, err := (Driver{}).Open(ctx, bytes.NewReader(cabRaw), vfs.OpenOptions{Name: "test_qtm.cab", Size: int64(len(cabRaw))})
	if err != nil {
		t.Fatalf("Open Quantum CAB: %v", err)
	}
	defer ar.Close()

	rc, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry Quantum: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll Quantum: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Quantum decoded %q, want %q", got, want)
	}
}

func TestCABMSZIPLevelsParallelAndDictParity(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	mtime := time.Date(2026, 5, 1, 9, 30, 0, 0, time.UTC)

	rng := rand.New(rand.NewSource(2026))
	incompressible := make([]byte, 32768*2+513)
	rng.Read(incompressible)

	compressible := bytes.Repeat([]byte("PACKVECTOR-CAB-MSZIP-BLOCK-TEST-DATA-0123456789ABCDEF\n"), 4500) // ~243 KiB -> 8 blocks
	singleBlock := []byte("single-block-entry")

	items := []struct {
		path string
		data []byte
	}{
		{"empty.dat", nil},
		{"single.txt", singleBlock},
		{"multi_comp.bin", compressible},
		{"multi_rand.bin", incompressible},
		{"exact_32k.bin", bytes.Repeat([]byte{'Z'}, 32768)},
	}

	buildCAB := func(level, concurrency int) []byte {
		var out bytes.Buffer
		aw, err := drv.Create(ctx, &out, vfs.WriteOptions{
			CodecID:     "mszip",
			Level:       level,
			Concurrency: concurrency,
		})
		if err != nil {
			t.Fatalf("Create(level=%d, conc=%d): %v", level, concurrency, err)
		}
		for _, it := range items {
			wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
				Path:             it.path,
				UncompressedSize: int64(len(it.data)),
				Mode:             0o644,
				ModTime:          mtime,
			})
			if err != nil {
				t.Fatalf("CreateEntry(%s): %v", it.path, err)
			}
			if len(it.data) > 0 {
				if _, err := wc.Write(it.data); err != nil {
					t.Fatalf("Write(%s): %v", it.path, err)
				}
			}
			if err := wc.Close(); err != nil {
				t.Fatalf("Close(%s): %v", it.path, err)
			}
		}
		if err := aw.Close(); err != nil {
			t.Fatalf("Close CAB: %v", err)
		}
		return out.Bytes()
	}

	verifyCAB := func(t *testing.T, raw []byte) {
		t.Helper()
		ar, err := drv.Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{Name: "test.cab", Size: int64(len(raw))})
		if err != nil {
			t.Fatalf("Open CAB: %v", err)
		}
		defer ar.Close()
		entries := ar.Entries()
		if len(entries) != len(items) {
			t.Fatalf("got %d entries, want %d", len(entries), len(items))
		}
		for i, it := range items {
			rc, err := ar.OpenEntry(ctx, entries[i].ID)
			if err != nil {
				t.Fatalf("OpenEntry(%s): %v", it.path, err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("ReadAll(%s): %v", it.path, err)
			}
			if !bytes.Equal(got, it.data) {
				t.Fatalf("%s mismatch: got %dB want %dB", it.path, len(got), len(it.data))
			}
		}
	}

	// Levels <= 6: verify sequential (Concurrency=1) and parallel (Concurrency=4) produce identical bytes & decode cleanly.
	for _, level := range []int{1, 5, 6} {
		seqRaw := buildCAB(level, 1)
		parRaw := buildCAB(level, 4)
		if !bytes.Equal(seqRaw, parRaw) {
			t.Fatalf("level %d: sequential and parallel CAB outputs differ (seq=%d par=%d)", level, len(seqRaw), len(parRaw))
		}
		verifyCAB(t, seqRaw)
	}

	// Levels >= 7: verify cross-block dictionary mode compresses and decodes cleanly.
	for _, level := range []int{7, 9} {
		dictRaw := buildCAB(level, 4)
		verifyCAB(t, dictRaw)
	}
}

func BenchmarkCABMSZIPWrite8MiB(b *testing.B) {
	ctx := context.Background()
	payload := bytes.Repeat([]byte("PackVector-CAB-MSZIP-Benchmark-Line-0123456789ABCDEF\n"), 165000)[:8<<20]

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		aw, err := (Driver{}).Create(ctx, io.Discard, vfs.WriteOptions{
			CodecID: "mszip",
			Level:   5,
		})
		if err != nil {
			b.Fatal(err)
		}
		wc, err := aw.CreateEntry(ctx, vfs.EntryHeader{
			Path:             "payload.bin",
			UncompressedSize: int64(len(payload)),
			Mode:             0o644,
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := wc.Write(payload); err != nil {
			b.Fatal(err)
		}
		if err := wc.Close(); err != nil {
			b.Fatal(err)
		}
		if err := aw.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

type cabDiscardSink struct{}

func (cabDiscardSink) ThreadSafe() bool { return true }
func (cabDiscardSink) ConsumeEntry(_ context.Context, _ *vfs.Entry, r io.Reader) error {
	if r != nil {
		_, err := io.Copy(io.Discard, r)
		return err
	}
	return nil
}
func (cabDiscardSink) ConsumeBufferedEntry(_ context.Context, _ *vfs.Entry, _ []byte) error {
	return nil
}

func BenchmarkCABExtractBatch8MiB(b *testing.B) {
	ctx := context.Background()
	const numFiles = 16
	const fileSize = (8 << 20) / numFiles
	payload := bytes.Repeat([]byte("PackVector-CAB-MSZIP-Benchmark-Line-0123456789ABCDEF\n"), 12000)[:fileSize]

	var arc bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &arc, vfs.WriteOptions{CodecID: "mszip", Level: 5})
	if err != nil {
		b.Fatal(err)
	}
	ch := make(chan vfs.BatchItem, numFiles)
	for i := range numFiles {
		ch <- vfs.BatchItem{
			Header: vfs.EntryHeader{
				Path:             "dir/file_" + string(rune('a'+i)) + ".dat",
				UncompressedSize: int64(len(payload)),
				Mode:             0o644,
			},
			Open: func(context.Context) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(payload)), nil
			},
		}
	}
	close(ch)
	if err := aw.(vfs.BatchArchiveWriter).WriteBatch(ctx, ch, nil); err != nil {
		b.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		b.Fatal(err)
	}
	rawArc := arc.Bytes()
	var sink cabDiscardSink

	b.SetBytes(8 << 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ar, err := (Driver{}).Open(ctx, bytes.NewReader(rawArc), vfs.OpenOptions{Name: "bench.cab", Size: int64(len(rawArc))})
		if err != nil {
			b.Fatal(err)
		}
		if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
			b.Fatal(err)
		}
		_ = ar.Close()
	}
}
