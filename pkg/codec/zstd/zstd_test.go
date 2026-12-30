// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package zstd

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"

	kpzstd "github.com/klauspost/compress/zstd"
	"github.com/scriptk1d/packvector/pkg/codec"
)

type streamOnlyReader struct {
	r io.Reader
}

func (s streamOnlyReader) Read(p []byte) (int, error) {
	return s.r.Read(p)
}

type failingWriter struct {
	failAfter int
	written   int
	err       error
}

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.written+len(p) > f.failAfter {
		return 0, f.err
	}
	f.written += len(p)
	return len(p), nil
}

func TestZstdRoundTripLevelsAndDecoderPool(t *testing.T) {
	drv := Driver{}
	if !drv.MatchMagic([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00}) || drv.MatchMagic([]byte{0x28, 0xb5}) {
		t.Fatal("unexpected zstd MatchMagic result")
	}

	raw := bytes.Repeat([]byte("PackVector-Zstd-SIMD-Window-Stream\n"), 600)
	for _, lvl := range []int{1, 3, 6, 9} {
		var compressed bytes.Buffer
		w, err := drv.NewWriter(&compressed, codec.Options{Level: lvl, Concurrency: 2})
		if err != nil {
			t.Fatalf("NewWriter level %d: %v", lvl, err)
		}
		if _, err := w.Write(raw); err != nil {
			t.Fatalf("Write level %d: %v", lvl, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close level %d: %v", lvl, err)
		}
		if !drv.MatchMagic(compressed.Bytes()) {
			t.Fatalf("expected zstd magic in encoded output at level %d", lvl)
		}

		rc, err := drv.NewReader(bytes.NewReader(compressed.Bytes()), 2)
		if err != nil {
			t.Fatalf("NewReader level %d: %v", lvl, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll level %d: %v", lvl, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("mismatch at level %d: got %d want %d", lvl, len(got), len(raw))
		}
	}
}

func TestZstdPoolReuseParityAndIdempotentClose(t *testing.T) {
	drv := Driver{}

	payloads := [][]byte{
		{},
		[]byte("tiny"),
		bytes.Repeat([]byte("PackVector-Zstd-Reuse-Small-Frame-0123456789\n"), 64),
		bytes.Repeat([]byte("PackVector-Zstd-Reuse-Large-Stream-Payload-ABCDEFGHIJKLMNOP\n"), 8192),
	}

	for _, conc := range []int{1, 2, 0} {
		for _, lvl := range []int{0, 1, 5, 8, 10} {
			for round := range 3 {
				for idx, raw := range payloads {
					var comp bytes.Buffer
					w, err := drv.NewWriter(&comp, codec.Options{Level: lvl, Concurrency: conc})
					if err != nil {
						t.Fatalf("conc=%d lvl=%d round=%d idx=%d NewWriter: %v", conc, lvl, round, idx, err)
					}
					if len(raw) > 0 {
						half := len(raw) / 2
						if _, err := w.Write(raw[:half]); err != nil {
							t.Fatalf("Write 1: %v", err)
						}
						if _, err := w.Write(raw[half:]); err != nil {
							t.Fatalf("Write 2: %v", err)
						}
					}
					if err := w.Close(); err != nil {
						t.Fatalf("Close 1: %v", err)
					}
					if err := w.Close(); err != nil {
						t.Fatalf("Close 2 (idempotent): %v", err)
					}
					if _, err := w.Write([]byte("after-close")); !errors.Is(err, kpzstd.ErrEncoderClosed) {
						t.Fatalf("Write after Close = %v, want %v", err, kpzstd.ErrEncoderClosed)
					}

					// Test both *bytes.Buffer (sync decode fast path) and streamOnlyReader (streaming path).
					for _, useStreamOnly := range []bool{false, true} {
						var src io.Reader
						if useStreamOnly {
							src = streamOnlyReader{r: bytes.NewReader(comp.Bytes())}
						} else {
							src = bytes.NewBuffer(comp.Bytes())
						}
						rc, err := drv.NewReader(src, conc)
						if err != nil {
							t.Fatalf("NewReader: %v", err)
						}
						got, err := io.ReadAll(rc)
						if err != nil {
							_ = rc.Close()
							t.Fatalf("ReadAll conc=%d lvl=%d streamOnly=%v: %v", conc, lvl, useStreamOnly, err)
						}
						if err := rc.Close(); err != nil {
							t.Fatalf("Reader Close 1: %v", err)
						}
						if err := rc.Close(); err != nil {
							t.Fatalf("Reader Close 2 (idempotent): %v", err)
						}
						if _, err := rc.Read(make([]byte, 8)); !errors.Is(err, kpzstd.ErrDecoderClosed) {
							t.Fatalf("Read after Close = %v, want %v", err, kpzstd.ErrDecoderClosed)
						}
						if !bytes.Equal(got, raw) {
							t.Fatalf("decode mismatch conc=%d lvl=%d round=%d idx=%d streamOnly=%v: got %d want %d",
								conc, lvl, round, idx, useStreamOnly, len(got), len(raw))
						}
					}
				}
			}
		}
	}
}

func TestZstdPoolConcurrentSafety(t *testing.T) {
	drv := Driver{}
	const goroutines = 12
	const iters = 16

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := range goroutines {
		go func(gid int) {
			defer wg.Done()
			levels := []int{1, 3, 7, 9}
			concs := []int{1, 2, 4}
			for i := range iters {
				lvl := levels[(gid+i)%len(levels)]
				conc := concs[(gid+i)%len(concs)]
				raw := bytes.Repeat([]byte{byte('A' + (gid+i)%26), 'z', 's', 't', 'd', '\n'}, 1024+i*13)

				var comp bytes.Buffer
				w, err := drv.NewWriter(&comp, codec.Options{Level: lvl, Concurrency: conc})
				if err != nil {
					t.Errorf("g=%d i=%d NewWriter: %v", gid, i, err)
					return
				}
				if _, err := w.Write(raw); err != nil {
					t.Errorf("g=%d i=%d Write: %v", gid, i, err)
					_ = w.Close()
					return
				}
				if err := w.Close(); err != nil {
					t.Errorf("g=%d i=%d Close: %v", gid, i, err)
					return
				}

				rc, err := drv.NewReader(streamOnlyReader{r: bytes.NewReader(comp.Bytes())}, conc)
				if err != nil {
					t.Errorf("g=%d i=%d NewReader: %v", gid, i, err)
					return
				}
				var out bytes.Buffer
				if _, err := io.Copy(&out, rc); err != nil {
					t.Errorf("g=%d i=%d Copy: %v", gid, i, err)
					_ = rc.Close()
					return
				}
				if err := rc.Close(); err != nil {
					t.Errorf("g=%d i=%d rc.Close: %v", gid, i, err)
					return
				}
				if !bytes.Equal(out.Bytes(), raw) {
					t.Errorf("g=%d i=%d round-trip mismatch", gid, i)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestZstdPartialReadCloseSafety(t *testing.T) {
	drv := Driver{}

	// Build a multi-frame stream (~1 MiB) so concurrent frame decoder spawns worker goroutines.
	var multiFrame bytes.Buffer
	var expectedFull bytes.Buffer
	for i := range 6 {
		chunk := bytes.Repeat([]byte{byte('0' + i), 'f', 'r', 'a', 'm', 'e', '\n'}, 24000)
		expectedFull.Write(chunk)
		w, err := drv.NewWriter(&multiFrame, codec.Options{Level: 3, Concurrency: 1})
		if err != nil {
			t.Fatalf("NewWriter frame %d: %v", i, err)
		}
		if _, err := w.Write(chunk); err != nil {
			t.Fatalf("Write frame %d: %v", i, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close frame %d: %v", i, err)
		}
	}

	encoded := multiFrame.Bytes()
	followUpPayload := bytes.Repeat([]byte("clean-stream-after-partial-close\n"), 2048)
	var followUpComp bytes.Buffer
	fw, err := drv.NewWriter(&followUpComp, codec.Options{Level: 3, Concurrency: 2})
	if err != nil {
		t.Fatalf("NewWriter followUp: %v", err)
	}
	_, _ = fw.Write(followUpPayload)
	if err := fw.Close(); err != nil {
		t.Fatalf("Close followUp: %v", err)
	}

	for _, conc := range []int{1, 4} {
		for round := range 5 {
			rc, err := drv.NewReader(streamOnlyReader{r: bytes.NewReader(encoded)}, conc)
			if err != nil {
				t.Fatalf("conc=%d round=%d NewReader: %v", conc, round, err)
			}
			var head [19]byte
			n, err := io.ReadFull(rc, head[:])
			if err != nil || n != len(head) {
				_ = rc.Close()
				t.Fatalf("conc=%d round=%d partial ReadFull: n=%d err=%v", conc, round, n, err)
			}
			if !bytes.Equal(head[:], expectedFull.Bytes()[:19]) {
				_ = rc.Close()
				t.Fatalf("conc=%d round=%d partial head mismatch", conc, round)
			}
			if err := rc.Close(); err != nil {
				t.Fatalf("conc=%d round=%d partial Close: %v", conc, round, err)
			}
			if err := rc.Close(); err != nil {
				t.Fatalf("conc=%d round=%d partial second Close: %v", conc, round, err)
			}

			// Reacquire from pool and decode a completely different stream cleanly.
			rc2, err := drv.NewReader(streamOnlyReader{r: bytes.NewReader(followUpComp.Bytes())}, conc)
			if err != nil {
				t.Fatalf("conc=%d round=%d NewReader 2: %v", conc, round, err)
			}
			got, err := io.ReadAll(rc2)
			_ = rc2.Close()
			if err != nil {
				t.Fatalf("conc=%d round=%d ReadAll 2: %v", conc, round, err)
			}
			if !bytes.Equal(got, followUpPayload) {
				t.Fatalf("conc=%d round=%d followUp mismatch after partial close: got %d want %d", conc, round, len(got), len(followUpPayload))
			}
		}
	}
}

func TestZstdErrorAndBrokenDecoderHandling(t *testing.T) {
	drv := Driver{}

	// 1. Nil writer rejected cleanly.
	if _, err := drv.NewWriter(nil, codec.Options{}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	// 2. Nil reader fails cleanly on Read and closes idempotently.
	nilRC, err := drv.NewReader(nil, 1)
	if err != nil {
		t.Fatalf("NewReader(nil): %v", err)
	}
	if _, rErr := nilRC.Read(make([]byte, 16)); !errors.Is(rErr, kpzstd.ErrDecoderNilInput) {
		t.Fatalf("Read on nil reader: got %v, want %v", rErr, kpzstd.ErrDecoderNilInput)
	}
	if err := nilRC.Close(); err != nil {
		t.Fatalf("Close on nil reader: %v", err)
	}

	// 3. Corrupt stream read fails, Close succeeds, and subsequent valid decode works.
	corruptRC, err := drv.NewReader(streamOnlyReader{r: bytes.NewReader([]byte("not-a-valid-zstd-stream"))}, 2)
	if err != nil {
		t.Fatalf("NewReader(corrupt): %v", err)
	}
	if _, err := io.ReadAll(corruptRC); err == nil {
		t.Fatal("expected error reading corrupt zstd stream")
	}
	if err := corruptRC.Close(); err != nil {
		t.Fatalf("Close after corrupt read: %v", err)
	}

	// 4. Writer error does not poison pool.
	wantErr := errors.New("disk full")
	fw := &failingWriter{failAfter: 8, err: wantErr}
	w, err := drv.NewWriter(fw, codec.Options{Level: 3, Concurrency: 2})
	if err != nil {
		t.Fatalf("NewWriter failingWriter: %v", err)
	}
	_, wErr := w.Write(bytes.Repeat([]byte("abc123"), 40000))
	cErr := w.Close()
	if wErr == nil && cErr == nil {
		t.Fatal("expected write or close error from failingWriter")
	}

	// Subsequent healthy write/read with same pool key works.
	var okBuf bytes.Buffer
	okW, err := drv.NewWriter(&okBuf, codec.Options{Level: 3, Concurrency: 2})
	if err != nil {
		t.Fatalf("NewWriter recovery: %v", err)
	}
	msg := []byte("healthy-after-error-recovery")
	if _, err := okW.Write(msg); err != nil {
		t.Fatalf("Write recovery: %v", err)
	}
	if err := okW.Close(); err != nil {
		t.Fatalf("Close recovery: %v", err)
	}
	okRC, err := drv.NewReader(bytes.NewReader(okBuf.Bytes()), 2)
	if err != nil {
		t.Fatalf("NewReader recovery: %v", err)
	}
	got, err := io.ReadAll(okRC)
	_ = okRC.Close()
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("recovery round-trip failed: got=%q err=%v", got, err)
	}

	// 5. Broken decoder in pool (Reset fails) must not be reused or re-pooled.
	pool := getZstdDecPool(1)
	brokenDec, err := kpzstd.NewReader(nil, kpzstd.WithDecoderConcurrency(1))
	if err != nil {
		t.Fatalf("kpzstd.NewReader: %v", err)
	}
	brokenDec.Close() // Force ErrDecoderClosed on subsequent Reset.
	pool.Put(brokenDec)

	rc, err := drv.NewReader(bytes.NewReader(okBuf.Bytes()), 1)
	if err != nil {
		t.Fatalf("NewReader with broken pooled decoder: %v", err)
	}
	got, err = io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("decode after discarding broken pooled decoder failed: got=%q err=%v", got, err)
	}

	// 6. Decoder broken before Close() must return error on Close() and NOT re-enter pool.
	rc2, err := drv.NewReader(bytes.NewReader(okBuf.Bytes()), 1)
	if err != nil {
		t.Fatalf("NewReader rc2: %v", err)
	}
	pr := rc2.(*pooledZstdReader)
	pr.dec.Close() // Sabotage underlying decoder so Reset(nil) fails.
	if err := rc2.Close(); !errors.Is(err, kpzstd.ErrDecoderClosed) {
		t.Fatalf("Close on broken decoder = %v, want %v", err, kpzstd.ErrDecoderClosed)
	}
}
