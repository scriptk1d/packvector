// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzh

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func computeCRC16ARC(data []byte) uint16 {
	var c uint16
	for _, b := range data {
		c = crc16Table[(c^uint16(b))&0xff] ^ (c >> 8)
	}
	return c
}

type bitWriterMSB struct {
	buf    bytes.Buffer
	acc    uint32
	bitCnt uint8
}

func (w *bitWriterMSB) writeBits(val uint32, n uint8) {
	for i := int(n) - 1; i >= 0; i-- {
		bit := (val >> uint(i)) & 1
		w.acc = (w.acc << 1) | bit
		w.bitCnt++
		if w.bitCnt == 8 {
			w.buf.WriteByte(byte(w.acc))
			w.acc = 0
			w.bitCnt = 0
		}
	}
}

func (w *bitWriterMSB) flush() []byte {
	if w.bitCnt > 0 {
		w.buf.WriteByte(byte(w.acc << (8 - w.bitCnt)))
	}
	return w.buf.Bytes()
}

func buildLHAHeaderLevel0(method string, rawName []byte, origSize int, compPayload []byte, crc16 uint16) []byte {
	var hdr bytes.Buffer
	hdr.WriteString(method)
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(len(compPayload)))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(origSize))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(0x50210000)) // DOS time
	hdr.WriteByte(0x20)                                             // attr
	hdr.WriteByte(0x00)                                             // level 0
	hdr.WriteByte(byte(len(rawName)))
	hdr.Write(rawName)
	_ = binary.Write(&hdr, binary.LittleEndian, crc16)

	body := hdr.Bytes()
	var sum byte
	for _, b := range body {
		sum += b
	}
	out := make([]byte, 0, 2+len(body)+len(compPayload))
	out = append(out, byte(len(body)), sum)
	out = append(out, body...)
	out = append(out, compPayload...)
	return out
}

func encodeConstantLH5Block(plain []byte) []byte {
	// Single-block -lh5- bitstream emitting literal 'A' followed by an LZSS match of len(plain)-1 at dist 0!
	var bw bitWriterMSB
	bw.writeBits(2, 16) // 2 tokens: literal 'A', then match of length len(plain)-1 at offset 0

	// T tree (const 3 -> literal len 1) -> nt=0, c=3? No, wait: let's encode simple constant trees for C & P:
	// T tree: n=0 -> const symbol = 3 (means every C entry read via T returns sym 3 -> len = 3-2 = 1 bit)
	// Better: C tree n=0 -> const won't emit both 'A' and match sym! Use simple explicit C tree with 2 symbols:
	// 'A' (65) len=1 (code 0), and match sym (256 + len(plain)-1 - 3) len=1 (code 1)!
	// T tree needs to emit: skip 65 zeros (sym 2: 20 + 45=65 -> wait: sym 2 = 20 + 9bits -> 65-20 = 45!), then sym 3 (len 1), then skip remaining (256 + len - 3 - 66), then sym 3 (len 1)!
	// Easier: T tree with 2 symbols of length 1: sym 2 (code 0) and sym 3 (code 1)!
	// Wait: readPTTree(nt=19, nBit=5, special=3) checks i==3 for extra 2-bit skip!
	// If n=4: i=0 (sym 0 -> len 0), i=1 (sym 1 -> len 0), i=2 (sym 2 -> len 1), i=3 (sym 3 -> len 1), special skip 0!
	bw.writeBits(4, 5) // n=4 for T tree
	bw.writeBits(0, 3) // sym 0: 0
	bw.writeBits(0, 3) // sym 1: 0
	bw.writeBits(1, 3) // sym 2: 1 (run >= 20 zeros)
	bw.writeBits(0, 2) // special skip 0 at i=3 (before sym 3)
	bw.writeBits(1, 3) // sym 3: 1 (bitlen = 1)

	// C tree: code 0 => T sym 2 (skip 20+9bits), code 1 => T sym 3 (bitlen = 1)
	matchSym := 256 + (len(plain) - 1) - 3
	nC := matchSym + 1
	bw.writeBits(uint32(nC), 9)
	// Skip 65 indices: T sym 2 (code 0) + 9-bit count (65 - 20 = 45)
	bw.writeBits(0, 1)
	bw.writeBits(45, 9)
	// Index 65 ('A'): T sym 3 (code 1) -> len 1
	bw.writeBits(1, 1)
	// Skip from 66 up to matchSym: delta = matchSym - 66
	skip2 := matchSym - 66
	bw.writeBits(0, 1)
	bw.writeBits(uint32(skip2-20), 9)
	// Index matchSym: T sym 3 (code 1) -> len 1
	bw.writeBits(1, 1)

	// P tree: n=0 -> const symbol 0 (dist = 0)
	bw.writeBits(0, 4)
	bw.writeBits(0, 4)

	// Token 0: literal 'A' -> canonical code 0 (1 bit)
	bw.writeBits(0, 1)
	// Token 1: matchSym -> canonical code 1 (1 bit), followed by P const symbol (0 bits since isConst=true!)
	bw.writeBits(1, 1)

	return bw.flush()
}

func TestLZHStoreLH5ShiftJISAndCRC16(t *testing.T) {
	storeData := []byte("PackVector LZH Store Payload")
	// Raw Shift-JIS bytes with 0x5C trail byte ("\x95\x5c.txt") preserved in Entry.RawName
	sjisRaw := []byte{0x95, 0x5c, '.', 't', 'x', 't'}
	ent0 := buildLHAHeaderLevel0("-lh0-", sjisRaw, len(storeData), storeData, computeCRC16ARC(storeData))

	lh5Plain := bytes.Repeat([]byte("A"), 120)
	lh5Comp := encodeConstantLH5Block(lh5Plain)
	ent1 := buildLHAHeaderLevel0("-lh5-", []byte("repeated.bin"), len(lh5Plain), lh5Comp, computeCRC16ARC(lh5Plain))

	archive := append(ent0, ent1...)
	archive = append(archive, 0) // LZH end marker

	ctx := context.Background()
	r := bytes.NewReader(archive)
	probe := vfs.BuildProbeContext("test.lzh", int64(len(archive)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc < 95 {
		t.Fatalf("expected LZH probe >= 95, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "test.lzh", Size: int64(len(archive))})
	if err != nil {
		t.Fatalf("Open LZH: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if !bytes.Equal(entries[0].RawName, sjisRaw) || entries[0].Flags&vfs.EntryFlagRawUTF8 != 0 {
		t.Fatalf("expected raw non-UTF8 Shift-JIS bytes preserved without EntryFlagRawUTF8, got %+v", entries[0])
	}

	// Verify entry 0 (-lh0-)
	rc0, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry 0: %v", err)
	}
	got0, err := io.ReadAll(rc0)
	_ = rc0.Close()
	if err != nil || !bytes.Equal(got0, storeData) {
		t.Fatalf("-lh0- mismatch: got %q err=%v", got0, err)
	}

	// Verify entry 1 (-lh5-)
	rc1, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatalf("OpenEntry 1: %v", err)
	}
	got1, err := io.ReadAll(rc1)
	_ = rc1.Close()
	if err != nil || !bytes.Equal(got1, lh5Plain) {
		t.Fatalf("-lh5- mismatch: got %d bytes (%q) err=%v", len(got1), got1, err)
	}

	// Corrupt 1 byte in store payload and confirm CRC-16 error triggers
	bad := append([]byte(nil), archive...)
	bad[2+len(ent0)-len(storeData)-2-1+2] ^= 0xff // flip inside ent0 payload
	badAr, err := (Driver{}).Open(ctx, bytes.NewReader(bad), vfs.OpenOptions{Name: "bad.lzh", Size: int64(len(bad))})
	if err != nil {
		t.Fatalf("Open bad LZH: %v", err)
	}
	defer badAr.Close()
	badRC, err := badAr.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatalf("OpenEntry bad: %v", err)
	}
	_, rErr := io.ReadAll(badRC)
	_ = badRC.Close()
	if !errors.Is(rErr, vfs.ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on corrupted LZH CRC-16, got %v", rErr)
	}
}

func TestUpdateCRC16Parity(t *testing.T) {
	rng := uint32(0x12345678)
	buf := make([]byte, 2048)
	for i := range buf {
		rng = rng*1664525 + 1013904223
		buf[i] = byte(rng >> 24)
	}
	for n := 0; n <= 128; n++ {
		want := computeCRC16ARC(buf[:n])
		got := updateCRC16(0, buf[:n])
		if got != want {
			t.Fatalf("CRC-16 mismatch at len %d: want %04X got %04X", n, want, got)
		}
	}
	wantFull := computeCRC16ARC(buf)
	gotFull := updateCRC16(0, buf)
	if gotFull != wantFull {
		t.Fatalf("CRC-16 mismatch at 2048: want %04X got %04X", wantFull, gotFull)
	}
}

type lzhDiscardSink struct{}

func (lzhDiscardSink) ThreadSafe() bool { return true }
func (lzhDiscardSink) ConsumeEntry(_ context.Context, _ *vfs.Entry, r io.Reader) error {
	if r != nil {
		_, err := io.Copy(io.Discard, r)
		return err
	}
	return nil
}
func (lzhDiscardSink) ConsumeBufferedEntry(_ context.Context, _ *vfs.Entry, _ []byte) error {
	return nil
}

func BenchmarkLZHExtractBatch8MiB(b *testing.B) {
	ctx := context.Background()
	const numFiles = 16
	const fileSize = (8 << 20) / numFiles
	payload := bytes.Repeat([]byte("PackVector-LZH-LH5-Benchmark-Line-0123456789ABCDEF\n"), 12000)[:fileSize]

	var arc bytes.Buffer
	aw, err := (Driver{}).Create(ctx, &arc, vfs.WriteOptions{Level: 5})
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
	var sink lzhDiscardSink

	b.SetBytes(8 << 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ar, err := (Driver{}).Open(ctx, bytes.NewReader(rawArc), vfs.OpenOptions{Name: "bench.lzh", Size: int64(len(rawArc))})
		if err != nil {
			b.Fatal(err)
		}
		if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
			b.Fatal(err)
		}
		_ = ar.Close()
	}
}
