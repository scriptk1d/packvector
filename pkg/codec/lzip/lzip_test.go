// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzip

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os/exec"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/pkg/codec"
	"github.com/ulikunitz/xz/lzma"
)

type plainReader struct {
	r io.Reader
}

func (p plainReader) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

type byteAtATimeReader struct {
	r io.Reader
}

func (b byteAtATimeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return b.r.Read(p[:1])
}

type failAfterNWriter struct {
	rem int
	err error
}

func (f *failAfterNWriter) Write(p []byte) (int, error) {
	if f.rem <= 0 {
		return 0, f.err
	}
	if len(p) > f.rem {
		n := f.rem
		f.rem = 0
		return n, f.err
	}
	f.rem -= len(p)
	return len(p), nil
}

func makePayload(n int) []byte {
	out := make([]byte, n)
	seed := []byte("packvector-lzip-codec-test-line-0123456789abcdef\n")
	pos := 0
	textLimit := (n * 7) / 10
	for pos < textLimit {
		k := copy(out[pos:textLimit], seed)
		pos += k
		if pos+8 < textLimit {
			binary.LittleEndian.PutUint64(out[pos:], uint64(pos))
			pos += 8
		}
	}
	if pos < n {
		_, _ = rand.Read(out[pos:])
	}
	return out
}

func TestLzipMatchMagicAndDictByte(t *testing.T) {
	d := Driver{}
	if d.ID() != "lzip" {
		t.Fatalf("ID = %q", d.ID())
	}
	if got := d.Extensions(); len(got) != 1 || got[0] != ".lz" {
		t.Fatalf("Extensions = %v", got)
	}

	cases := []struct {
		name string
		hdr  []byte
		want bool
	}{
		{"valid_4k", []byte{'L', 'Z', 'I', 'P', 1, 12}, true},
		{"valid_1m", []byte{'L', 'Z', 'I', 'P', 1, 20}, true},
		{"valid_8m", []byte{'L', 'Z', 'I', 'P', 1, 23}, true},
		{"valid_480m", []byte{'L', 'Z', 'I', 'P', 1, (1 << 5) | 29}, true},
		{"valid_512m", []byte{'L', 'Z', 'I', 'P', 1, 29}, true},
		{"too_short", []byte{'L', 'Z', 'I', 'P', 1}, false},
		{"bad_magic", []byte{'L', 'Z', 'I', 'X', 1, 20}, false},
		{"bad_version_0", []byte{'L', 'Z', 'I', 'P', 0, 20}, false},
		{"bad_version_2", []byte{'L', 'Z', 'I', 'P', 2, 20}, false},
		{"dict_base_11", []byte{'L', 'Z', 'I', 'P', 1, 11}, false},
		{"dict_base_30", []byte{'L', 'Z', 'I', 'P', 1, 30}, false},
		{"dict_base_12_sub_1", []byte{'L', 'Z', 'I', 'P', 1, (1 << 5) | 12}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := d.MatchMagic(tc.hdr); got != tc.want {
				t.Fatalf("MatchMagic(%x) = %v, want %v", tc.hdr, got, tc.want)
			}
		})
	}

	for _, want := range []int{0, 4096, 4097, 5000, 64 << 10, 1 << 20, 4 << 20, 8 << 20, 16 << 20, 512 << 20} {
		ds, dictSize := encodeLzipDictByte(want)
		decoded, err := decodeLzipDictByte(ds)
		if err != nil {
			t.Fatalf("encode/decode dict %d failed: %v", want, err)
		}
		if decoded != dictSize {
			t.Fatalf("dict %d mismatch: %d != %d", want, decoded, dictSize)
		}
		if want >= 4096 && want <= 512<<20 && int(dictSize) < want {
			t.Fatalf("encoded dict %d < want %d", dictSize, want)
		}
	}
}

func TestLzipEmptyAndSmallRoundTrips(t *testing.T) {
	d := Driver{}
	corpus := [][]byte{
		{},
		{0x00},
		[]byte("hello GNU lzip!"),
		bytes.Repeat([]byte("ABCD"), 1000),
		makePayload(128 << 10),
	}

	for _, raw := range corpus {
		for _, conc := range []int{1, 4} {
			for _, lvl := range []int{0, 1, 5, 9} {
				var buf bytes.Buffer
				w, err := d.NewWriter(&buf, codec.Options{
					Level:       lvl,
					Concurrency: conc,
					SizeHint:    int64(len(raw)),
				})
				if err != nil {
					t.Fatalf("NewWriter(len=%d,conc=%d,lvl=%d): %v", len(raw), conc, lvl, err)
				}
				if len(raw) > 0 {
					if _, err := w.Write(raw); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				if err := w.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("second Close: %v", err)
				}

				enc := buf.Bytes()
				if !d.MatchMagic(enc) {
					t.Fatalf("MatchMagic failed on len=%d encoded=%x", len(raw), enc[:min(len(enc), 8)])
				}

				// 1. Streaming plainReader (hides ReaderAt).
				rc, err := d.NewReader(plainReader{r: bytes.NewReader(enc)}, conc)
				if err != nil {
					t.Fatalf("NewReader: %v", err)
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil || !bytes.Equal(got, raw) {
					t.Fatalf("stream roundtrip mismatch (len=%d,conc=%d,lvl=%d): err=%v got=%d", len(raw), conc, lvl, err, len(got))
				}

				// 2. RandomAccess ReaderAt.
				ra, err := d.NewReaderAt(bytes.NewReader(enc), int64(len(enc)), conc)
				if err != nil {
					t.Fatalf("NewReaderAt: %v", err)
				}
				gotRA, err := io.ReadAll(ra)
				_ = ra.Close()
				if err != nil || !bytes.Equal(gotRA, raw) {
					t.Fatalf("ReaderAt roundtrip mismatch (len=%d,conc=%d,lvl=%d): err=%v got=%d", len(raw), conc, lvl, err, len(gotRA))
				}
			}
		}
	}
}

func TestLzipParallelMultiMemberAndByteStream(t *testing.T) {
	d := Driver{}
	// 5.5 MiB at Level 1 (2 MiB chunkSize) produces >= 3 independent members.
	raw := makePayload((5 << 20) + (512 << 10))

	var buf bytes.Buffer
	w, err := d.NewWriter(&buf, codec.Options{Level: 1, Concurrency: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	// Write in irregular slice sizes crossing chunk boundaries.
	for off := 0; off < len(raw); {
		step := min(131071, len(raw)-off)
		if _, err := w.Write(raw[off : off+step]); err != nil {
			t.Fatalf("Write: %v", err)
		}
		off += step
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	enc := buf.Bytes()
	spans, ok := parseLzipMembers(bytes.NewReader(enc), int64(len(enc)))
	if !ok || len(spans) < 3 {
		t.Fatalf("expected >= 3 members in parallel LZIP stream, got ok=%v count=%d", ok, len(spans))
	}

	// Parallel NewReaderAt decode.
	ra, err := d.NewReaderAt(bytes.NewReader(enc), int64(len(enc)), 4)
	if err != nil {
		t.Fatalf("NewReaderAt: %v", err)
	}
	gotRA, err := io.ReadAll(ra)
	_ = ra.Close()
	if err != nil || !bytes.Equal(gotRA, raw) {
		t.Fatalf("NewReaderAt mismatch: err=%v len=%d want=%d", err, len(gotRA), len(raw))
	}

	// Streaming NewReader over plainReader with small read buffer.
	rs, err := d.NewReader(plainReader{r: bytes.NewReader(enc)}, 4)
	if err != nil {
		t.Fatalf("NewReader plain: %v", err)
	}
	var out bytes.Buffer
	tmp := make([]byte, 4093)
	for {
		n, rErr := rs.Read(tmp)
		if n > 0 {
			out.Write(tmp[:n])
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			_ = rs.Close()
			t.Fatalf("stream Read: %v", rErr)
		}
	}
	_ = rs.Close()
	if !bytes.Equal(out.Bytes(), raw) {
		t.Fatalf("plain stream mismatch: len=%d want=%d", out.Len(), len(raw))
	}
}

func TestLzipConcatenatedMembersAndPadding(t *testing.T) {
	d := Driver{}
	parts := [][]byte{
		[]byte("member-one-data\n"),
		{}, // empty member in middle
		bytes.Repeat([]byte("member-three-"), 1500),
		[]byte("final-member"),
	}

	var concat bytes.Buffer
	var want bytes.Buffer
	for _, p := range parts {
		want.Write(p)
		w, err := d.NewWriter(&concat, codec.Options{Level: 3, Concurrency: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(p) > 0 {
			if _, err := w.Write(p); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}

	enc := concat.Bytes()
	spans, ok := parseLzipMembers(bytes.NewReader(enc), int64(len(enc)))
	if !ok || len(spans) != len(parts) {
		t.Fatalf("expected %d spans, got ok=%v len=%d", len(parts), ok, len(spans))
	}

	// Test 1-byte-at-a-time streaming reader across member boundaries.
	rs, err := d.NewReader(byteAtATimeReader{r: bytes.NewReader(enc)}, 1)
	if err != nil {
		t.Fatal(err)
	}
	got1, err := io.ReadAll(rs)
	_ = rs.Close()
	if err != nil || !bytes.Equal(got1, want.Bytes()) {
		t.Fatalf("1-byte concatenated read failed: err=%v len=%d want=%d", err, len(got1), want.Len())
	}

	// Test NewReaderAt parallel decode including empty middle member.
	ra, err := d.NewReaderAt(bytes.NewReader(enc), int64(len(enc)), 4)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := io.ReadAll(ra)
	_ = ra.Close()
	if err != nil || !bytes.Equal(got2, want.Bytes()) {
		t.Fatalf("ReaderAt concatenated read failed: err=%v len=%d want=%d", err, len(got2), want.Len())
	}

	// Test trailing zero padding (e.g. 512-byte blocking) is accepted gracefully.
	padded := append(append([]byte(nil), enc...), make([]byte, 64)...)
	for _, rcFn := range []func() (io.ReadCloser, error){
		func() (io.ReadCloser, error) { return d.NewReader(plainReader{r: bytes.NewReader(padded)}, 1) },
		func() (io.ReadCloser, error) { return d.NewReaderAt(bytes.NewReader(padded), int64(len(padded)), 4) },
	} {
		rc, err := rcFn()
		if err != nil {
			t.Fatalf("padded open: %v", err)
		}
		gotP, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(gotP, want.Bytes()) {
			t.Fatalf("padded read failed: err=%v len=%d want=%d", err, len(gotP), want.Len())
		}
	}
}

func TestLzipCorruptionAndErrorCases(t *testing.T) {
	d := Driver{}
	raw := bytes.Repeat([]byte("corruption-check-lzip-payload-"), 200)

	var buf bytes.Buffer
	w, err := d.NewWriter(&buf, codec.Options{Level: 3, Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(raw)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	valid := buf.Bytes()

	// Build 2-member valid archive too.
	two := append(append([]byte(nil), valid...), valid...)

	mutateTrailer := func(src []byte, offFromEnd int, delta byte) []byte {
		out := append([]byte(nil), src...)
		out[len(out)-offFromEnd] ^= delta
		return out
	}

	badCases := []struct {
		name string
		data []byte
	}{
		{"empty_file", []byte{}},
		{"bad_magic", []byte("NOPE\x01\x14")},
		{"truncated_header", valid[:4]},
		{"truncated_payload", valid[:len(valid)-25]},
		{"truncated_trailer", valid[:len(valid)-5]},
		{"crc_mismatch_1m", mutateTrailer(valid, 20, 0x01)},
		{"datasize_mismatch_1m", mutateTrailer(valid, 12, 0x01)},
		{"membersize_mismatch_1m", mutateTrailer(valid, 8, 0x01)},
		{"payload_bitflip_1m", func() []byte {
			c := append([]byte(nil), valid...)
			c[len(c)/2] ^= 0xff
			return c
		}()},
		{"trailing_garbage", append(append([]byte(nil), valid...), []byte("GARBAGE")...)},
		{"trailing_zero_then_garbage", append(append([]byte(nil), valid...), 0x00, 0x00, 'X')},
		{"crc_mismatch_2m", mutateTrailer(two, 20, 0x80)},
		{"datasize_mismatch_2m", mutateTrailer(two, 12, 0x02)},
		{"membersize_mismatch_2m", mutateTrailer(two, 8, 0x02)},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			// Streaming plainReader.
			if rc, err := d.NewReader(plainReader{r: bytes.NewReader(tc.data)}, 1); err == nil {
				_, rErr := io.ReadAll(rc)
				_ = rc.Close()
				if rErr == nil {
					t.Fatalf("NewReader(%s): expected error, got nil", tc.name)
				}
			}
			// RandomAccess ReaderAt.
			if ra, err := d.NewReaderAt(bytes.NewReader(tc.data), int64(len(tc.data)), 4); err == nil {
				_, rErr := io.ReadAll(ra)
				_ = ra.Close()
				if rErr == nil {
					t.Fatalf("NewReaderAt(%s): expected error, got nil", tc.name)
				}
			}
		})
	}

	// Nil and lifecycle error checks.
	if _, err := d.NewReader(nil, 1); err == nil {
		t.Fatal("expected error for nil reader")
	}
	if _, err := d.NewReaderAt(nil, 0, 1); err == nil {
		t.Fatal("expected error for nil readerAt")
	}
	if _, err := d.NewReaderAt(bytes.NewReader(valid), -1, 1); err == nil {
		t.Fatal("expected error for negative size")
	}
	if _, err := d.NewWriter(nil, codec.Options{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	var b2 bytes.Buffer
	w2, err := d.NewWriter(&b2, codec.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_ = w2.Close()
	if _, err := w2.Write([]byte("after close")); err == nil {
		t.Fatal("expected error writing after close")
	}
}

func TestLzipEarlyWriteErrorAndPartialClose(t *testing.T) {
	d := Driver{}
	sentinel := errors.New("disk full")

	for _, conc := range []int{1, 4} {
		fw := &failAfterNWriter{rem: 16, err: sentinel}
		pw, err := d.NewWriter(fw, codec.Options{Level: 1, Concurrency: conc})
		if err == nil {
			var writeErr error
			chunk := bytes.Repeat([]byte("ABCDEFGH"), 512<<10) // 4 MiB
			for range 3 {
				if _, wErr := pw.Write(chunk); wErr != nil {
					writeErr = wErr
					break
				}
			}
			closeErr := pw.Close()
			if !errors.Is(writeErr, sentinel) && !errors.Is(closeErr, sentinel) {
				t.Fatalf("conc=%d: expected sentinel error, got writeErr=%v closeErr=%v", conc, writeErr, closeErr)
			}
		}
	}

	// Partial read + early Close on multi-member parallel ReaderAt must not deadlock or leak.
	big := makePayload(5 << 20)
	var enc bytes.Buffer
	w, err := d.NewWriter(&enc, codec.Options{Level: 1, Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(big)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	ra, err := d.NewReaderAt(bytes.NewReader(enc.Bytes()), int64(enc.Len()), 4)
	if err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 32)
	if _, err := io.ReadFull(ra, head); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(head, big[:32]) {
		t.Fatal("partial prefix mismatch")
	}
	if err := ra.Close(); err != nil {
		t.Fatalf("early Close: %v", err)
	}
}

func TestLzipConcurrentStress(t *testing.T) {
	d := Driver{}
	payloads := [][]byte{
		nil,
		[]byte("small lzip payload"),
		makePayload(160 << 10),
	}
	var wg sync.WaitGroup
	wg.Add(8)
	for g := range 8 {
		go func(id int) {
			defer wg.Done()
			conc := []int{0, 1, 2, 4}[id%4]
			lvl := []int{1, 5, 9}[id%3]
			for i := range 5 {
				src := payloads[(id+i)%len(payloads)]
				var buf bytes.Buffer
				w, err := d.NewWriter(&buf, codec.Options{Level: lvl, Concurrency: conc})
				if err != nil {
					t.Errorf("NewWriter: %v", err)
					return
				}
				if _, err := w.Write(src); err != nil {
					t.Errorf("Write: %v", err)
					return
				}
				if err := w.Close(); err != nil {
					t.Errorf("Close: %v", err)
					return
				}
				rc, err := d.NewReader(bytes.NewReader(buf.Bytes()), conc)
				if err != nil {
					t.Errorf("NewReader: %v", err)
					return
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Errorf("ReadAll: %v", err)
					return
				}
				if !bytes.Equal(got, src) {
					t.Errorf("mismatch len %d vs %d", len(got), len(src))
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestLzipExternalBinaryInteropIfAvailable(t *testing.T) {
	lzipBin, err := exec.LookPath("lzip")
	if err != nil {
		t.Logf("lzip binary not installed; skipping external CLI interop check (%v)", err)
		return
	}

	d := Driver{}
	sample := makePayload(256 << 10)

	// 1. PackVector -> system lzip -d
	var enc bytes.Buffer
	w, err := d.NewWriter(&enc, codec.Options{Level: 3, Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(sample)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(lzipBin, "-d", "-c")
	cmd.Stdin = bytes.NewReader(enc.Bytes())
	gotSys, err := cmd.Output()
	if err != nil || !bytes.Equal(gotSys, sample) {
		t.Fatalf("system lzip -d failed: err=%v len=%d", err, len(gotSys))
	}

	// 2. system lzip -> PackVector
	cmd2 := exec.Command(lzipBin, "-6", "-c")
	cmd2.Stdin = bytes.NewReader(sample)
	sysLZ, err := cmd2.Output()
	if err != nil {
		t.Fatalf("system lzip encode failed: %v", err)
	}
	rc, err := d.NewReader(bytes.NewReader(sysLZ), 4)
	if err != nil {
		t.Fatal(err)
	}
	gotPV, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(gotPV, sample) {
		t.Fatalf("PackVector decode of system lzip failed: err=%v len=%d", err, len(gotPV))
	}
}

func TestLzipIndependentLZMAInterop(t *testing.T) {
	d := Driver{}
	samples := [][]byte{
		{},
		[]byte("independent reference LZMA1 <-> GNU LZIP v1 framing verification\n"),
		makePayload(192 << 10),
	}

	for _, raw := range samples {
		// 1. PackVector LZIP -> strip 6B LZIP header & 20B trailer, verify raw LZMA1+EOS decodes via ulikunitz/xz/lzma.
		var enc bytes.Buffer
		w, err := d.NewWriter(&enc, codec.Options{Level: 3, Concurrency: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > 0 {
			_, _ = w.Write(raw)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		b := enc.Bytes()
		if len(b) < lzipMinMemberSize {
			t.Fatalf("encoded member too small: %d", len(b))
		}
		dictSize, err := decodeLzipDictByte(b[5])
		if err != nil {
			t.Fatalf("decodeLzipDictByte: %v", err)
		}
		var lzmaHdr [13]byte
		lzmaHdr[0] = 0x5D
		binary.LittleEndian.PutUint32(lzmaHdr[1:5], dictSize)
		binary.LittleEndian.PutUint64(lzmaHdr[5:13], ^uint64(0))
		alone := append(append([]byte(nil), lzmaHdr[:]...), b[lzipHeaderSize:len(b)-lzipTrailerSize]...)
		lr, err := lzma.NewReader(bytes.NewReader(alone))
		if err != nil {
			t.Fatalf("ulikunitz lzma.NewReader: %v", err)
		}
		gotRef, err := io.ReadAll(lr)
		if err != nil || !bytes.Equal(gotRef, raw) {
			t.Fatalf("ulikunitz decode mismatch: err=%v len=%d want=%d", err, len(gotRef), len(raw))
		}

		// 2. ulikunitz/xz/lzma -> re-wrap raw LZMA1+EOS into GNU LZIP member, decode via PackVector LZIP.
		var refBuf bytes.Buffer
		uw, err := lzma.WriterConfig{
			Properties: &lzma.Properties{LC: 3, LP: 0, PB: 2},
			DictCap:    64 << 10,
			Matcher:    lzma.HashTable4,
		}.NewWriter(&refBuf)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > 0 {
			_, _ = uw.Write(raw)
		}
		if err := uw.Close(); err != nil {
			t.Fatal(err)
		}
		rawLZMA := refBuf.Bytes()[13:]
		dsByte, _ := encodeLzipDictByte(64 << 10)
		var lzipMember bytes.Buffer
		lzipMember.Write([]byte{'L', 'Z', 'I', 'P', lzipVersion, dsByte})
		lzipMember.Write(rawLZMA)
		var tr [20]byte
		binary.LittleEndian.PutUint32(tr[0:4], crc32.ChecksumIEEE(raw))
		binary.LittleEndian.PutUint64(tr[4:12], uint64(len(raw)))
		binary.LittleEndian.PutUint64(tr[12:20], uint64(lzipHeaderSize+len(rawLZMA)+lzipTrailerSize))
		lzipMember.Write(tr[:])

		rc, err := d.NewReader(plainReader{r: bytes.NewReader(lzipMember.Bytes())}, 1)
		if err != nil {
			t.Fatalf("PackVector NewReader on reference LZIP: %v", err)
		}
		gotPV, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(gotPV, raw) {
			t.Fatalf("PackVector decode reference LZIP mismatch: err=%v len=%d want=%d", err, len(gotPV), len(raw))
		}
	}
}
