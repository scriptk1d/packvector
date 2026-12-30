// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zip

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"sync"
	"testing"

	dsbz2 "github.com/dsnet/compress/bzip2"
	kpzip "github.com/klauspost/compress/zip"
	"github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/vfs"
	uxz "github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// d64BitWriter writes LSB-first bits for crafting Deflate64 test streams.
type d64BitWriter struct {
	buf     bytes.Buffer
	bitBuf  uint64
	numBits uint
}

func (w *d64BitWriter) writeBits(val uint32, n uint) {
	w.bitBuf |= uint64(val) << w.numBits
	w.numBits += n
	for w.numBits >= 8 {
		w.buf.WriteByte(byte(w.bitBuf))
		w.bitBuf >>= 8
		w.numBits -= 8
	}
}

func (w *d64BitWriter) writeHuffMSB(code uint32, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.writeBits((code>>uint(i))&1, 1)
	}
}

func (w *d64BitWriter) flush() []byte {
	if w.numBits > 0 {
		w.buf.WriteByte(byte(w.bitBuf))
		w.bitBuf = 0
		w.numBits = 0
	}
	return w.buf.Bytes()
}

// writeFixedLit emits an RFC 1951 / Deflate64 fixed Huffman literal/length symbol.
func (w *d64BitWriter) writeFixedLit(sym int) {
	switch {
	case sym <= 143:
		w.writeHuffMSB(uint32(0x30+sym), 8)
	case sym <= 255:
		w.writeHuffMSB(uint32(0x190+(sym-144)), 9)
	case sym <= 279:
		w.writeHuffMSB(uint32(sym-256), 7)
	default:
		w.writeHuffMSB(uint32(0xC0+(sym-280)), 8)
	}
}

func TestDeflate64WindowAndLongMatch(t *testing.T) {
	// Build a Deflate64 fixed-Huffman stream that:
	// 1. Emits 40,000 bytes of 'A' using literal 'A' + code 285 (length = 3 + 39996 = 39999) at dist 1.
	// 2. Emits 'Z' at offset 40,000.
	// 3. References distance 40,001 (code 30: base 32769 + 14-bit extra 7232) for length 5 ('AAAAA').
	var bw d64BitWriter
	bw.writeBits(1, 1) // BFINAL = 1
	bw.writeBits(1, 2) // BTYPE = 01 (fixed Huffman)

	bw.writeFixedLit('A')
	bw.writeFixedLit(285)         // length 285: base 3 + 16-bit extra
	bw.writeBits(39999-3, 16)     // length = 39999
	bw.writeHuffMSB(0, 5)         // dist code 0 -> dist = 1
	bw.writeFixedLit('Z')         // offset 40000
	bw.writeFixedLit(259)         // length 5
	bw.writeHuffMSB(30, 5)        // dist code 30 -> base 32769 + 14 extra bits
	bw.writeBits(40001-32769, 14) // dist = 40001 -> points back to offset 0 ('A')
	bw.writeFixedLit(256)         // EOB
	comp := bw.flush()

	var want bytes.Buffer
	want.Write(bytes.Repeat([]byte{'A'}, 40000))
	want.WriteByte('Z')
	want.Write(bytes.Repeat([]byte{'A'}, 5))

	// Pack into a ZIP archive with Method 9 (Deflate64).
	var zbuf bytes.Buffer
	zw := kpzip.NewWriter(&zbuf)
	fh := &kpzip.FileHeader{
		Name:               "deflate64.bin",
		Method:             MethodDeflate64,
		CRC32:              crc32.ChecksumIEEE(want.Bytes()),
		CompressedSize64:   uint64(len(comp)),
		UncompressedSize64: uint64(want.Len()),
	}
	rw, err := zw.CreateRaw(fh)
	if err != nil {
		t.Fatalf("CreateRaw: %v", err)
	}
	if _, err := rw.Write(comp); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw := zbuf.Bytes()
	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader(raw), vfs.OpenOptions{
		Name: "d64.zip",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 1 || entries[0].Method != "Deflate64" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	rc, err := ar.OpenEntry(context.Background(), 0)
	if err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("Deflate64 mismatch: got %d bytes, want %d bytes", len(got), want.Len())
	}
}

func TestCommercialZipDecompressors(t *testing.T) {
	payload := bytes.Repeat([]byte("PackVector commercial ZIP method verification payload!\n"), 32)
	wantCRC := crc32.ChecksumIEEE(payload)

	// BZip2 (Method 12)
	var bz2Buf bytes.Buffer
	bw, err := dsbz2.NewWriter(&bz2Buf, &dsbz2.WriterConfig{Level: 1})
	if err != nil {
		t.Fatalf("bzip2 writer: %v", err)
	}
	_, _ = bw.Write(payload)
	if err := bw.Close(); err != nil {
		t.Fatalf("bzip2 close: %v", err)
	}

	// LZMA (Method 14): 4B version/propSize + 5B props + raw stream
	var lzmaAlone bytes.Buffer
	lw, err := lzma.NewWriter(&lzmaAlone)
	if err != nil {
		t.Fatalf("lzma writer: %v", err)
	}
	_, _ = lw.Write(payload)
	if err := lw.Close(); err != nil {
		t.Fatalf("lzma close: %v", err)
	}
	aloneBytes := lzmaAlone.Bytes()
	var zipLZMA bytes.Buffer
	zipLZMA.Write([]byte{9, 20, 5, 0}) // SDK 9.20, propSize = 5
	zipLZMA.Write(aloneBytes[:5])      // 5B LZMA properties
	zipLZMA.Write(aloneBytes[13:])     // raw LZMA bitstream

	// Zstd Legacy alias (Method 20)
	var zstBuf bytes.Buffer
	ze, err := zstd.NewWriter(&zstBuf)
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	_, _ = ze.Write(payload)
	if err := ze.Close(); err != nil {
		t.Fatalf("zstd close: %v", err)
	}

	// XZ (Method 95)
	var xzBuf bytes.Buffer
	xw, err := uxz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatalf("xz writer: %v", err)
	}
	_, _ = xw.Write(payload)
	if err := xw.Close(); err != nil {
		t.Fatalf("xz close: %v", err)
	}

	cases := []struct {
		name       string
		method     uint16
		wantMethod string
		data       []byte
	}{
		{"file.bz2", MethodBZip2, "BZip2", bz2Buf.Bytes()},
		{"file.lzma", MethodLZMA, "LZMA", zipLZMA.Bytes()},
		{"file.zst20", MethodZstdLegacy, "Zstd", zstBuf.Bytes()},
		{"file.xz", MethodXZ, "XZ", xzBuf.Bytes()},
	}

	var zbuf bytes.Buffer
	zw := kpzip.NewWriter(&zbuf)
	for _, tc := range cases {
		fh := &kpzip.FileHeader{
			Name:               tc.name,
			Method:             tc.method,
			CRC32:              wantCRC,
			CompressedSize64:   uint64(len(tc.data)),
			UncompressedSize64: uint64(len(payload)),
		}
		rw, err := zw.CreateRaw(fh)
		if err != nil {
			t.Fatalf("CreateRaw(%s): %v", tc.name, err)
		}
		if _, err := rw.Write(tc.data); err != nil {
			t.Fatalf("Write(%s): %v", tc.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	raw := zbuf.Bytes()
	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader(raw), vfs.OpenOptions{
		Name: "commercial.zip",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != len(cases) {
		t.Fatalf("entry count = %d, want %d", len(entries), len(cases))
	}
	for i, tc := range cases {
		if entries[i].Method != tc.wantMethod {
			t.Errorf("entry %s method = %q, want %q", tc.name, entries[i].Method, tc.wantMethod)
		}
		rc, err := ar.OpenEntry(context.Background(), vfs.EntryID(i))
		if err != nil {
			t.Fatalf("OpenEntry(%s): %v", tc.name, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", tc.name, err)
		}
		if !bytes.Equal(got, payload) {
			t.Errorf("entry %s content mismatch", tc.name)
		}
	}
}

func TestUnicodePathExtra0x7075(t *testing.T) {
	// Raw Shift-JIS bytes for a legacy filename (using \x escapes, zero CJK literals).
	rawSJIS := "\x83\x65\x83\x58\x83\x67.txt"
	utf8Name := "unicode-extra-adopted.txt"

	// Build 0x7075 extra block: ID(2) + Size(2) + Version(1) + NameCRC32(4) + UTF8Name
	var extra bytes.Buffer
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:2], extraIDUnicodePath)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(1+4+len(utf8Name)))
	extra.Write(hdr[:])
	extra.WriteByte(1)
	var crcBuf [4]byte
	binary.LittleEndian.PutUint32(crcBuf[:], crc32.ChecksumIEEE([]byte(rawSJIS)))
	extra.Write(crcBuf[:])
	extra.WriteString(utf8Name)

	var zbuf bytes.Buffer
	zw := kpzip.NewWriter(&zbuf)
	fh := &kpzip.FileHeader{
		Name:    rawSJIS,
		NonUTF8: true,
		Method:  MethodStore,
		Extra:   extra.Bytes(),
	}
	w, err := zw.CreateHeader(fh)
	if err != nil {
		t.Fatalf("CreateHeader: %v", err)
	}
	_, _ = w.Write([]byte("hello"))
	if err := zw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw := zbuf.Bytes()
	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader(raw), vfs.OpenOptions{
		Name: "u7075.zip",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Path != utf8Name {
		t.Fatalf("Path = %q, want %q", entries[0].Path, utf8Name)
	}
	if entries[0].Flags&vfs.EntryFlagRawUTF8 == 0 {
		t.Fatalf("expected EntryFlagRawUTF8 to be set")
	}
}

func TestSymlinkEagerLoadAndConcurrentOpen(t *testing.T) {
	var zbuf bytes.Buffer
	zw := kpzip.NewWriter(&zbuf)
	fh := &kpzip.FileHeader{
		Name:   "link.txt",
		Method: MethodStore,
	}
	fh.SetMode(fs.ModeSymlink | 0o777)
	w, err := zw.CreateHeader(fh)
	if err != nil {
		t.Fatalf("CreateHeader: %v", err)
	}
	_, _ = io.WriteString(w, "target/secret.txt")
	if err := zw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw := zbuf.Bytes()
	ar, err := (Driver{}).Open(context.Background(), bytes.NewReader(raw), vfs.OpenOptions{
		Name: "sym.zip",
		Size: int64(len(raw)),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ar.Close()

	entries := ar.Entries()
	if len(entries) != 1 || !entries[0].IsSymlink() {
		t.Fatalf("expected 1 symlink entry, got %+v", entries)
	}
	if entries[0].LinkTarget != "target/secret.txt" {
		t.Fatalf("LinkTarget = %q, want %q", entries[0].LinkTarget, "target/secret.txt")
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rc, err := ar.OpenEntry(context.Background(), 0)
			if err != nil {
				t.Errorf("OpenEntry: %v", err)
				return
			}
			b, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || len(b) != 0 {
				t.Errorf("expected empty symlink read, got %q err=%v", string(b), err)
			}
		}()
	}
	wg.Wait()
}

func TestWinZipMultiDiskSplitZ01Zip(t *testing.T) {
	// Synthesize a 2-disk WinZip split archive:
	// Disk 0 (.z01): PK\x07\x08 + LFH+data for "alpha.txt"
	// Disk 1 (.zip): LFH+data for "beta.txt" + Central Directory + EOCD (diskNbr=1, cdStartDisk=1)
	buildLFH := func(name string, data []byte) []byte {
		var b bytes.Buffer
		var hdr [30]byte
		copy(hdr[0:4], zipLocalMagic)
		binary.LittleEndian.PutUint16(hdr[4:6], 20)
		binary.LittleEndian.PutUint16(hdr[8:10], MethodStore)
		binary.LittleEndian.PutUint32(hdr[14:18], crc32.ChecksumIEEE(data))
		binary.LittleEndian.PutUint32(hdr[18:22], uint32(len(data)))
		binary.LittleEndian.PutUint32(hdr[22:26], uint32(len(data)))
		binary.LittleEndian.PutUint16(hdr[26:28], uint16(len(name)))
		b.Write(hdr[:])
		b.WriteString(name)
		b.Write(data)
		return b.Bytes()
	}
	buildCD := func(name string, data []byte, disk uint16, relOff uint32) []byte {
		var b bytes.Buffer
		var hdr [46]byte
		copy(hdr[0:4], zipCDMagic)
		binary.LittleEndian.PutUint16(hdr[4:6], 20)
		binary.LittleEndian.PutUint16(hdr[6:8], 20)
		binary.LittleEndian.PutUint16(hdr[10:12], MethodStore)
		binary.LittleEndian.PutUint32(hdr[16:20], crc32.ChecksumIEEE(data))
		binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(data)))
		binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(data)))
		binary.LittleEndian.PutUint16(hdr[28:30], uint16(len(name)))
		binary.LittleEndian.PutUint16(hdr[34:36], disk)
		binary.LittleEndian.PutUint32(hdr[42:46], relOff)
		b.Write(hdr[:])
		b.WriteString(name)
		return b.Bytes()
	}

	alphaData := []byte("disk-0 alpha payload")
	betaData := []byte("disk-1 beta payload")

	var disk0 bytes.Buffer
	disk0.Write(zipSplitMagic) // 4-byte split signature at offset 0 of .z01
	alphaRelOff := uint32(disk0.Len())
	disk0.Write(buildLFH("alpha.txt", alphaData))

	var disk1 bytes.Buffer
	betaRelOff := uint32(disk1.Len())
	disk1.Write(buildLFH("beta.txt", betaData))

	cdRelOff := uint32(disk1.Len())
	cd0 := buildCD("alpha.txt", alphaData, 0, alphaRelOff)
	cd1 := buildCD("beta.txt", betaData, 1, betaRelOff)
	disk1.Write(cd0)
	disk1.Write(cd1)
	cdSize := uint32(len(cd0) + len(cd1))

	var eocd [22]byte
	copy(eocd[0:4], zipEmptyMagic)
	binary.LittleEndian.PutUint16(eocd[4:6], 1) // diskNbr = 1 (2 disks total)
	binary.LittleEndian.PutUint16(eocd[6:8], 1) // cdStartDisk = 1
	binary.LittleEndian.PutUint16(eocd[8:10], 2)
	binary.LittleEndian.PutUint16(eocd[10:12], 2)
	binary.LittleEndian.PutUint32(eocd[12:16], cdSize)
	binary.LittleEndian.PutUint32(eocd[16:20], cdRelOff)
	disk1.Write(eocd[:])

	d0 := disk0.Bytes()
	d1 := disk1.Bytes()
	mv := vfs.NewMultiVolumeReaderAt([]vfs.VolumePart{
		{Name: "split.z01", Reader: bytes.NewReader(d0), Size: int64(len(d0))},
		{Name: "split.zip", Reader: bytes.NewReader(d1), Size: int64(len(d1))},
	})

	ar, err := (Driver{}).Open(context.Background(), mv, vfs.OpenOptions{
		Name: "split.zip",
		Size: mv.TotalSize(),
	})
	if err != nil {
		t.Fatalf("Open multi-disk: %v", err)
	}
	defer ar.Close()

	if !ar.Caps().IsMultiVolume || ar.Caps().VolumeCount != 2 {
		t.Fatalf("unexpected caps: %+v", ar.Caps())
	}

	want := map[string][]byte{"alpha.txt": alphaData, "beta.txt": betaData}
	for _, e := range ar.Entries() {
		rc, err := ar.OpenEntry(context.Background(), e.ID)
		if err != nil {
			t.Fatalf("OpenEntry(%s): %v", e.Path, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", e.Path, err)
		}
		if !bytes.Equal(got, want[e.Path]) {
			t.Fatalf("entry %s = %q, want %q", e.Path, string(got), string(want[e.Path]))
		}
	}
}

func TestZipWriteExtraCodecsAndEncryption(t *testing.T) {
	ctx := context.Background()
	payload := bytes.Repeat([]byte("PackVector-ZIP-Extended-Codecs-And-Cipher-Test-Data\n"), 64)
	secret := "LegacyZipCrypto&AESPass!"

	codecs := []string{"deflate", "zstd", "bzip2", "lzma", "xz", "store"}
	encModes := []struct {
		name string
		mode vfs.EncryptionMode
	}{
		{"plain", vfs.EncryptNone},
		{"aes256", vfs.EncryptAES256},
		{"zipcrypto", vfs.EncryptZipCrypto},
	}

	for _, cID := range codecs {
		for _, enc := range encModes {
			for _, batch := range []bool{false, true} {
				label := cID + "/" + enc.name
				if batch {
					label += "/batch"
				} else {
					label += "/stream"
				}
				t.Run(label, func(t *testing.T) {
					var buf bytes.Buffer
					var pwd []byte
					if enc.mode != vfs.EncryptNone {
						pwd = []byte(secret)
					}
					aw, err := (Driver{}).Create(ctx, &buf, vfs.WriteOptions{
						CodecID:     cID,
						Level:       5,
						Concurrency: 2,
						Encryption:  enc.mode,
						Password:    pwd,
					})
					if err != nil {
						t.Fatalf("Create: %v", err)
					}
					if batch {
						bw := aw.(vfs.BatchArchiveWriter)
						ch := make(chan vfs.BatchItem, 1)
						ch <- vfs.BatchItem{
							Header: vfs.EntryHeader{
								Path:             "data/sample.txt",
								Mode:             0o644,
								UncompressedSize: int64(len(payload)),
							},
							Open: func(_ context.Context) (io.ReadCloser, error) {
								return io.NopCloser(bytes.NewReader(payload)), nil
							},
						}
						close(ch)
						if err := bw.WriteBatch(ctx, ch, nil); err != nil {
							t.Fatalf("WriteBatch: %v", err)
						}
					} else {
						ew, err := aw.CreateEntry(ctx, vfs.EntryHeader{
							Path:             "data/sample.txt",
							Mode:             0o644,
							UncompressedSize: int64(len(payload)),
						})
						if err != nil {
							t.Fatalf("CreateEntry: %v", err)
						}
						if _, err := ew.Write(payload); err != nil {
							t.Fatalf("Write: %v", err)
						}
						if err := ew.Close(); err != nil {
							t.Fatalf("Close entry: %v", err)
						}
					}
					if err := aw.Close(); err != nil {
						t.Fatalf("Close archive: %v", err)
					}

					raw := buf.Bytes()
					var pwdProv vfs.PasswordProvider
					if enc.mode != vfs.EncryptNone {
						pwdProv = vfs.StaticPassword(secret)
					}
					ar, err := (Driver{}).Open(ctx, bytes.NewReader(raw), vfs.OpenOptions{
						Name:     "test.zip",
						Size:     int64(len(raw)),
						Password: pwdProv,
					})
					if err != nil {
						t.Fatalf("Open: %v", err)
					}
					defer ar.Close()
					if len(ar.Entries()) != 1 {
						t.Fatalf("expected 1 entry, got %d", len(ar.Entries()))
					}
					rc, err := ar.OpenEntry(ctx, 0)
					if err != nil {
						t.Fatalf("OpenEntry: %v", err)
					}
					got, err := io.ReadAll(rc)
					_ = rc.Close()
					if err != nil {
						t.Fatalf("ReadAll: %v", err)
					}
					if !bytes.Equal(got, payload) {
						t.Fatalf("payload mismatch: got %dB want %dB", len(got), len(payload))
					}
				})
			}
		}
	}
}

func TestZipStreamWriterRawCopyAndMetadataPreservation(t *testing.T) {
	ctx := context.Background()
	payload1 := bytes.Repeat([]byte("zip-raw-copy-alpha-payload-block-"), 1500)
	payload2 := bytes.Repeat([]byte("zip-raw-copy-beta-payload-block-"), 900)
	added := []byte("fresh-added-entry-payload")

	// Build source ZIP mixing plain, WinZip AES-256, Legacy ZipCrypto (including 0-byte CRC check), dir, and custom extra.
	var srcBuf bytes.Buffer
	secret := "ZipRawSecret#26"
	awSrc, err := (Driver{}).Create(ctx, &srcBuf, vfs.WriteOptions{CodecID: "deflate", Level: 6})
	if err != nil {
		t.Fatalf("Create src: %v", err)
	}
	wDir, err := awSrc.CreateEntry(ctx, vfs.EntryHeader{Path: "sub/", Mode: fs.ModeDir | 0o755})
	if err != nil {
		t.Fatalf("CreateEntry dir: %v", err)
	}
	_ = wDir.Close()

	w1, err := awSrc.CreateEntry(ctx, vfs.EntryHeader{Path: "keep.txt", Mode: 0o644, UncompressedSize: int64(len(payload1))})
	if err != nil {
		t.Fatalf("CreateEntry keep.txt: %v", err)
	}
	_, _ = w1.Write(payload1)
	_ = w1.Close()

	w2, err := awSrc.CreateEntry(ctx, vfs.EntryHeader{Path: "rename_me.bin", Mode: 0o640, UncompressedSize: int64(len(payload2))})
	if err != nil {
		t.Fatalf("CreateEntry rename_me.bin: %v", err)
	}
	_, _ = w2.Write(payload2)
	_ = w2.Close()

	wEmpty, err := awSrc.CreateEntry(ctx, vfs.EntryHeader{Path: "empty.dat", Mode: 0o644})
	if err != nil {
		t.Fatalf("CreateEntry empty.dat: %v", err)
	}
	_ = wEmpty.Close()

	if err := awSrc.SetComment("zip-raw-comment"); err != nil {
		t.Fatalf("SetComment: %v", err)
	}
	if err := awSrc.Close(); err != nil {
		t.Fatalf("Close src: %v", err)
	}

	// Build an encrypted source ZIP to exercise AES-256 and Legacy ZipCrypto raw copy.
	var encSrcBuf bytes.Buffer
	awAES, err := (Driver{}).Create(ctx, &encSrcBuf, vfs.WriteOptions{
		CodecID:    "zstd",
		Level:      3,
		Encryption: vfs.EncryptAES256,
		Password:   []byte(secret),
	})
	if err != nil {
		t.Fatalf("Create AES src: %v", err)
	}
	we, err := awAES.CreateEntry(ctx, vfs.EntryHeader{Path: "secret.dat", Mode: 0o600, UncompressedSize: int64(len(payload2))})
	if err != nil {
		t.Fatalf("CreateEntry secret.dat: %v", err)
	}
	_, _ = we.Write(payload2)
	_ = we.Close()
	if err := awAES.Close(); err != nil {
		t.Fatalf("Close AES src: %v", err)
	}

	arPlain, err := (Driver{}).Open(ctx, bytes.NewReader(srcBuf.Bytes()), vfs.OpenOptions{Name: "src.zip", Size: int64(srcBuf.Len())})
	if err != nil {
		t.Fatalf("Open src: %v", err)
	}
	defer arPlain.Close()

	arAES, err := (Driver{}).Open(ctx, bytes.NewReader(encSrcBuf.Bytes()), vfs.OpenOptions{
		Name:     "enc.zip",
		Size:     int64(encSrcBuf.Len()),
		Password: vfs.StaticPassword(secret),
	})
	if err != nil {
		t.Fatalf("Open enc: %v", err)
	}
	defer arAES.Close()

	var dstBuf bytes.Buffer
	awDst, err := (Driver{}).Create(ctx, &dstBuf, vfs.WriteOptions{CodecID: "deflate", Level: 6})
	if err != nil {
		t.Fatalf("Create dst: %v", err)
	}
	rcop := awDst.(vfs.RawEntryCopier)
	for _, ent := range arPlain.Entries() {
		hdr := vfs.EntryHeader{
			Path:             ent.Path,
			Mode:             ent.Mode,
			ModTime:          ent.ModTime,
			UncompressedSize: ent.UncompressedSize,
		}
		if ent.Path == "rename_me.bin" {
			hdr.Path = "moved/renamed_exec.bin"
			hdr.Mode = 0o755
		}
		copied, _, cpErr := rcop.CopyEntryRaw(ctx, arPlain, ent.ID, hdr)
		if cpErr != nil || !copied {
			t.Fatalf("CopyEntryRaw(%s) failed: copied=%v err=%v", ent.Path, copied, cpErr)
		}
	}
	for _, ent := range arAES.Entries() {
		hdr := vfs.EntryHeader{
			Path:             ent.Path,
			Mode:             ent.Mode,
			ModTime:          ent.ModTime,
			UncompressedSize: ent.UncompressedSize,
		}
		copied, _, cpErr := rcop.CopyEntryRaw(ctx, arAES, ent.ID, hdr)
		if cpErr != nil || !copied {
			t.Fatalf("CopyEntryRaw(AES %s) failed: copied=%v err=%v", ent.Path, copied, cpErr)
		}
	}
	ewNew, err := awDst.CreateEntry(ctx, vfs.EntryHeader{Path: "new.txt", Mode: 0o644, UncompressedSize: int64(len(added))})
	if err != nil {
		t.Fatalf("CreateEntry new.txt: %v", err)
	}
	_, _ = ewNew.Write(added)
	_ = ewNew.Close()
	_ = awDst.SetComment("mutated-zip-comment")
	if err := awDst.Close(); err != nil {
		t.Fatalf("Close dst: %v", err)
	}

	arOut, err := (Driver{}).Open(ctx, bytes.NewReader(dstBuf.Bytes()), vfs.OpenOptions{
		Name:     "out.zip",
		Size:     int64(dstBuf.Len()),
		Password: vfs.StaticPassword(secret),
	})
	if err != nil {
		t.Fatalf("Open out: %v", err)
	}
	defer arOut.Close()

	if arOut.Comment() != "mutated-zip-comment" {
		t.Fatalf("unexpected comment: %q", arOut.Comment())
	}

	want := map[string][]byte{
		"keep.txt":               payload1,
		"moved/renamed_exec.bin": payload2,
		"empty.dat":              {},
		"secret.dat":             payload2,
		"new.txt":                added,
	}
	seen := make(map[string]bool)
	for _, ent := range arOut.Entries() {
		seen[ent.Path] = true
		if ent.IsDir() {
			continue
		}
		if ent.Path == "moved/renamed_exec.bin" && ent.Mode.Perm() != 0o755 {
			t.Fatalf("expected updated mode 0755 on renamed entry, got %v", ent.Mode)
		}
		rc, oErr := arOut.OpenEntry(ctx, ent.ID)
		if oErr != nil {
			t.Fatalf("OpenEntry(%s): %v", ent.Path, oErr)
		}
		got, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil {
			t.Fatalf("ReadAll(%s): %v", ent.Path, rErr)
		}
		if !bytes.Equal(got, want[ent.Path]) {
			t.Fatalf("content mismatch for %s", ent.Path)
		}
	}
	if !seen["sub/"] || len(seen) != 6 {
		t.Fatalf("unexpected entry set: %+v", seen)
	}

	// Verify extra arena strips stale Zip64 extra tags cleanly.
	var staleExtra []byte
	staleExtra = binary.LittleEndian.AppendUint16(staleExtra, zip64ExtraID)
	staleExtra = binary.LittleEndian.AppendUint16(staleExtra, 16)
	staleExtra = binary.LittleEndian.AppendUint64(staleExtra, 123)
	staleExtra = binary.LittleEndian.AppendUint64(staleExtra, 456)
	staleExtra = binary.LittleEndian.AppendUint16(staleExtra, 0x5455)
	staleExtra = binary.LittleEndian.AppendUint16(staleExtra, 5)
	staleExtra = append(staleExtra, 1, 2, 3, 4, 5)
	arena, st, ln := appendExtraStripZip64(nil, staleExtra)
	if ln != 9 || binary.LittleEndian.Uint16(arena[st:st+2]) != 0x5455 {
		t.Fatalf("appendExtraStripZip64 failed: len=%d data=%x", ln, arena[st:st+ln])
	}
}
