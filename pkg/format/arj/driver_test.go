// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package arj

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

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

func buildARJHeader(method uint8, fileType uint8, name, comment string, origSize uint32, compData []byte, origCRC uint32) []byte {
	var basic bytes.Buffer
	basic.WriteByte(30) // firstHdrSize
	basic.WriteByte(11) // archiverVer
	basic.WriteByte(1)  // minExtractVer
	basic.WriteByte(2)  // UNIX hostOS
	basic.WriteByte(0)  // flags
	basic.WriteByte(method)
	basic.WriteByte(fileType)
	basic.WriteByte(0)
	_ = binary.Write(&basic, binary.LittleEndian, uint32(0x50210000)) // DOS ts
	_ = binary.Write(&basic, binary.LittleEndian, uint32(len(compData)))
	_ = binary.Write(&basic, binary.LittleEndian, origSize)
	_ = binary.Write(&basic, binary.LittleEndian, origCRC)
	_ = binary.Write(&basic, binary.LittleEndian, uint16(0))
	_ = binary.Write(&basic, binary.LittleEndian, uint16(0o100644))
	_ = binary.Write(&basic, binary.LittleEndian, uint16(0))
	basic.WriteString(name)
	basic.WriteByte(0)
	basic.WriteString(comment)
	basic.WriteByte(0)

	bBytes := basic.Bytes()
	var out bytes.Buffer
	out.WriteByte(arjMagic0)
	out.WriteByte(arjMagic1)
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(bBytes)))
	out.Write(bBytes)
	_ = binary.Write(&out, binary.LittleEndian, crc32.ChecksumIEEE(bBytes))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // no extended header
	out.Write(compData)
	return out.Bytes()
}

func encodeARJMethod4Repeated(ch byte, repeatLen int) []byte {
	// Emit literal byte (width 0 -> '0' bit + 8 bits), then Method 4 match for (repeatLen - 1) at dist 0!
	var bw bitWriterMSB
	bw.writeBits(0, 1) // decodeLen width=0
	bw.writeBits(uint32(ch), 8)
	// Match len = repeatLen - 1 -> c = matchLen - 2 = repeatLen - 3
	// Choose width=5 (`111110`): base (32-1) = 31 + 5 bits => covers c in [31..62]
	wantC := repeatLen - 3
	bw.writeBits(0b111110, 6) // width 5
	bw.writeBits(uint32(wantC-31), 5)
	// Ptr: dist=0 -> width=0 ('0' bit + 9 zero bits)
	bw.writeBits(0, 1)
	bw.writeBits(0, 9)
	return bw.flush()
}

func TestARJStoreMethod4CommentAndCRC32(t *testing.T) {
	storePayload := []byte("PackVector ARJ Store Test File")
	m4Payload := bytes.Repeat([]byte("Z"), 50) // matchLen = 49, wantC = 47
	m4Comp := encodeARJMethod4Repeated('Z', len(m4Payload))

	var arc bytes.Buffer
	arc.Write(buildARJHeader(0, 2, "archive.arj", "PackVector ARJ Archive Comment", 0, nil, 0))
	arc.Write(buildARJHeader(0, 0, "hello.txt", "", uint32(len(storePayload)), storePayload, crc32.ChecksumIEEE(storePayload)))
	arc.Write(buildARJHeader(4, 0, "fast4.bin", "", uint32(len(m4Payload)), m4Comp, crc32.ChecksumIEEE(m4Payload)))
	arc.Write([]byte{arjMagic0, arjMagic1, 0, 0}) // End of ARJ

	raw := arc.Bytes()
	ctx := context.Background()
	r := bytes.NewReader(raw)
	probe := vfs.BuildProbeContext("archive.arj", int64(len(raw)), r)
	if sc := (Driver{}).Probe(ctx, probe); sc != 100 {
		t.Fatalf("expected ARJ probe score 100, got %d", sc)
	}

	ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "archive.arj", Size: int64(len(raw))})
	if err != nil {
		t.Fatalf("Open ARJ: %v", err)
	}
	defer ar.Close()

	if ar.Comment() != "PackVector ARJ Archive Comment" {
		t.Fatalf("unexpected ARJ comment: %q", ar.Comment())
	}
	if len(ar.Entries()) != 2 {
		t.Fatalf("expected 2 ARJ entries, got %d", len(ar.Entries()))
	}

	rc0, err := ar.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got0, err := io.ReadAll(rc0)
	_ = rc0.Close()
	if err != nil || !bytes.Equal(got0, storePayload) {
		t.Fatalf("ARJ Method 0 mismatch: got %q err=%v", got0, err)
	}

	rc1, err := ar.OpenEntry(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	got1, err := io.ReadAll(rc1)
	_ = rc1.Close()
	if err != nil || !bytes.Equal(got1, m4Payload) {
		t.Fatalf("ARJ Method 4 mismatch: got %d bytes (%q) err=%v", len(got1), got1, err)
	}

	// Corrupt 1 byte inside hello.txt payload -> CRC-32 error expected
	bad := append([]byte(nil), raw...)
	loc := bytes.Index(bad, storePayload)
	bad[loc] ^= 0xff
	badAr, err := (Driver{}).Open(ctx, bytes.NewReader(bad), vfs.OpenOptions{Name: "bad.arj", Size: int64(len(bad))})
	if err != nil {
		t.Fatal(err)
	}
	defer badAr.Close()
	badRC, err := badAr.OpenEntry(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, rErr := io.ReadAll(badRC)
	_ = badRC.Close()
	if !errors.Is(rErr, vfs.ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on corrupted ARJ payload, got %v", rErr)
	}
}

type arjDiscardSink struct{}

func (arjDiscardSink) ThreadSafe() bool { return true }
func (arjDiscardSink) ConsumeEntry(_ context.Context, _ *vfs.Entry, r io.Reader) error {
	if r != nil {
		_, err := io.Copy(io.Discard, r)
		return err
	}
	return nil
}
func (arjDiscardSink) ConsumeBufferedEntry(_ context.Context, _ *vfs.Entry, _ []byte) error {
	return nil
}

func BenchmarkARJExtractBatch8MiB(b *testing.B) {
	ctx := context.Background()
	const numFiles = 16
	const fileSize = (8 << 20) / numFiles
	payload := bytes.Repeat([]byte("PackVector-ARJ-M1-Benchmark-Line-0123456789ABCDEF\n"), 12000)[:fileSize]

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
	var sink arjDiscardSink

	b.SetBytes(8 << 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ar, err := (Driver{}).Open(ctx, bytes.NewReader(rawArc), vfs.OpenOptions{Name: "bench.arj", Size: int64(len(rawArc))})
		if err != nil {
			b.Fatal(err)
		}
		if err := ar.ExtractBatch(ctx, nil, sink); err != nil {
			b.Fatal(err)
		}
		_ = ar.Close()
	}
}

func TestARJSFXOffsetProbingAndExtraction(t *testing.T) {
	ctx := context.Background()
	storePayload := []byte("PackVector ARJ SFX Payload Data 0123456789")

	var arc bytes.Buffer
	arc.Write(buildARJHeader(0, 2, "sfx_inner.arj", "SFX Main Comment", 0, nil, 0))
	arc.Write(buildARJHeader(0, 0, "docs/readme.txt", "", uint32(len(storePayload)), storePayload, crc32.ChecksumIEEE(storePayload)))
	arc.Write([]byte{arjMagic0, arjMagic1, 0, 0})
	arjBytes := arc.Bytes()

	cases := []struct {
		name      string
		stubSize  int
		expectSFX bool
	}{
		{name: "small_mz_stub_within_probe_header", stubSize: 512, expectSFX: true},
		{name: "chunk_boundary_straddling_stub", stubSize: (64 << 10), expectSFX: true},
		{name: "large_mz_stub_80kib", stubSize: 80 << 10, expectSFX: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := make([]byte, tc.stubSize)
			stub[0], stub[1] = 'M', 'Z'
			// Plant decoy 0x60 0xEA bytes with invalid CRC inside the stub.
			copy(stub[64:], []byte{arjMagic0, arjMagic1, 0x30, 0x00, 0xde, 0xad, 0xbe, 0xef})
			// Plant a valid file header (not main header, type 0) inside the stub as a decoy.
			decoyFileHdr := buildARJHeader(0, 0, "decoy.txt", "", 0, nil, 0)
			if len(stub) > 128+len(decoyFileHdr) {
				copy(stub[128:], decoyFileHdr)
			}

			raw := append(stub, arjBytes...)
			r := bytes.NewReader(raw)
			probe := vfs.BuildProbeContext("installer.exe", int64(len(raw)), r)
			if sc := (Driver{}).Probe(ctx, probe); sc != 94 {
				t.Fatalf("expected ARJ SFX probe score 94, got %d", sc)
			}

			ar, err := (Driver{}).Open(ctx, r, vfs.OpenOptions{Name: "installer.exe", Size: int64(len(raw))})
			if err != nil {
				t.Fatalf("Open ARJ SFX: %v", err)
			}
			defer ar.Close()

			if ar.Caps().IsSFX != tc.expectSFX {
				t.Fatalf("expected IsSFX=%v, got %v", tc.expectSFX, ar.Caps().IsSFX)
			}
			if ar.Comment() != "SFX Main Comment" {
				t.Fatalf("unexpected SFX comment: %q", ar.Comment())
			}
			if len(ar.Entries()) != 1 || ar.Entries()[0].Path != "docs/readme.txt" {
				t.Fatalf("unexpected SFX entries: %+v", ar.Entries())
			}
			rc, err := ar.OpenEntry(ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || !bytes.Equal(got, storePayload) {
				t.Fatalf("SFX payload mismatch: got %q err=%v", got, err)
			}
		})
	}

	// Corrupt stub with decoy magic but no valid ARJ main header must fail cleanly.
	corruptStub := make([]byte, 4096)
	corruptStub[0], corruptStub[1] = 'M', 'Z'
	copy(corruptStub[100:], []byte{arjMagic0, arjMagic1, 0x20, 0x00, 0x11, 0x22, 0x33, 0x44})
	probe := vfs.BuildProbeContext("not_arj.exe", int64(len(corruptStub)), bytes.NewReader(corruptStub))
	if sc := (Driver{}).Probe(ctx, probe); sc != 0 {
		t.Fatalf("expected probe score 0 for corrupt stub, got %d", sc)
	}
	if _, err := (Driver{}).Open(ctx, bytes.NewReader(corruptStub), vfs.OpenOptions{Name: "not_arj.exe", Size: int64(len(corruptStub))}); !errors.Is(err, vfs.ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive for corrupt stub, got %v", err)
	}
}
